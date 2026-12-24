/**
 * npm Audit API Client
 * Handles communication with npm registry's bulk advisory endpoint
 */

import type { NpmConfig } from "@repo/core"
import {
  CONFIG_DEFAULTS,
  PERFORMANCE,
  logger,
  mapSettledWithConcurrency,
  withRetry,
} from "@repo/core"

import { NPM_AUDIT_API, HTTP } from "./constants.js"
import type { NpmAdvisory, NpmAuditRequest } from "./schema.js"
import { NpmAuditResponseSchema } from "./schema.js"

const NPM_HTTP_STATUS_REGEX = /^npm registry returned (\d{3}):/

/** Retry transient errors (5xx, 408, 429, network); fail fast on other 4xx client errors. */
function shouldRetryNpmError(error: Error): boolean {
  const match = NPM_HTTP_STATUS_REGEX.exec(error.message)
  if (!match) return true
  const status = Number(match[1])
  if (status === 408 || status === 429) return true
  return status < 400 || status >= 500
}

/** npm Audit Client interface */
export interface NpmAuditClient {
  queryVulnerabilities(packages: Bun.Security.Package[]): Promise<NpmAdvisory[]>
}

/** Options for creating npm audit client */
export interface CreateNpmAuditClientOptions {
  npm?: NpmConfig
  /** When true, throw on internal errors (batch/query failures) instead of continuing with partial results */
  failOnScannerError?: boolean
}

/**
 * Create an npm Audit API Client
 * Handles communication with npm registry's bulk advisory endpoint
 */
export function createNpmAuditClient(options: CreateNpmAuditClientOptions = {}): NpmAuditClient {
  const npmConfig = options.npm ?? CONFIG_DEFAULTS.npm
  const registryUrl = npmConfig.registryUrl ?? NPM_AUDIT_API.REGISTRY_URL
  const timeout = npmConfig.timeoutMs ?? NPM_AUDIT_API.TIMEOUT_MS
  const failOnError = options.failOnScannerError ?? false

  /**
   * Execute bulk advisory query with gzip compression
   */
  async function executeBulkQuery(payload: NpmAuditRequest): Promise<NpmAdvisory[]> {
    const packageCount = Object.keys(payload).length
    const versionCount = Object.values(payload).reduce((sum, versions) => sum + versions.length, 0)

    logger.debug(`Querying ${packageCount} packages with ${versionCount} versions`)

    // Compress payload with gzip
    const jsonPayload = JSON.stringify(payload)
    const compressedPayload = Bun.gzipSync(jsonPayload)

    const response = await withRetry(
      async () => {
        const url = `${registryUrl}${NPM_AUDIT_API.BULK_ADVISORY_PATH}`
        const res = await fetch(url, {
          method: "POST",
          headers: {
            "Content-Type": HTTP.CONTENT_TYPE,
            "Content-Encoding": HTTP.CONTENT_ENCODING,
            "User-Agent": HTTP.USER_AGENT,
            Accept: HTTP.CONTENT_TYPE,
          },
          body: compressedPayload,
          signal: AbortSignal.timeout(timeout),
        })

        if (!res.ok) {
          throw new Error(`npm registry returned ${res.status}: ${res.statusText}`)
        }

        return res
      },
      `npm audit query (${packageCount} packages)`,
      {
        maxAttempts: NPM_AUDIT_API.MAX_RETRY_ATTEMPTS + 1,
        delayMs: NPM_AUDIT_API.RETRY_DELAY_MS,
        shouldRetry: shouldRetryNpmError,
      },
    )

    const data = await response.json()

    // Parse response: package name -> advisory array
    const parsedResponse = NpmAuditResponseSchema.parse(data)

    // Flatten all advisory arrays into a single list
    const advisories: NpmAdvisory[] = []
    for (const [packageName, packageAdvisories] of Object.entries(parsedResponse)) {
      // Attach package name to each advisory for matching
      for (const advisory of packageAdvisories) {
        advisories.push({
          ...advisory,
          name: advisory.name || packageName,
        })
      }
    }

    logger.debug(`Found ${advisories.length} advisories for ${packageCount} packages`)

    return advisories
  }

  /**
   * Query packages in batches with bounded concurrency when count exceeds max
   */
  async function queryInBatches(packages: Bun.Security.Package[]): Promise<NpmAdvisory[]> {
    const batches: { startIndex: number; batch: Bun.Security.Package[] }[] = []
    const batchSize = NPM_AUDIT_API.MAX_PACKAGES_PER_REQUEST

    for (let i = 0; i < packages.length; i += batchSize) {
      batches.push({ startIndex: i, batch: packages.slice(i, i + batchSize) })
    }

    const results = await mapSettledWithConcurrency(
      batches,
      PERFORMANCE.MAX_CONCURRENT_DETAILS,
      async ({ startIndex, batch }) => {
        try {
          return await executeBulkQuery(buildRequestPayload(batch))
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error)

          // Strict mode: rethrow instead of continuing with next batch
          if (failOnError) {
            logger.error(`Batch query failed for ${batch.length} packages (strict mode)`, {
              error: message,
              startIndex,
            })
            throw error
          }

          logger.error(`Batch query failed for ${batch.length} packages`, {
            error: message,
            startIndex,
          })
          // Continue with other batches rather than failing completely
          return []
        }
      },
      { stopOnError: failOnError },
    )

    const advisories: NpmAdvisory[] = []
    for (const result of results) {
      if (result.status === "fulfilled") {
        advisories.push(...result.value)
      } else {
        throw result.reason
      }
    }

    return advisories
  }

  /**
   * Query vulnerabilities for multiple packages
   * Uses npm's bulk advisory endpoint
   */
  async function queryVulnerabilities(packages: Bun.Security.Package[]): Promise<NpmAdvisory[]> {
    if (packages.length === 0) {
      return []
    }

    // Deduplicate packages by name@version
    const uniquePackages = deduplicatePackages(packages)
    logger.debug(`Scanning ${uniquePackages.length} unique packages (${packages.length} total)`)

    // Process in batches if needed
    if (uniquePackages.length > NPM_AUDIT_API.MAX_PACKAGES_PER_REQUEST) {
      return await queryInBatches(uniquePackages)
    }

    // Build request payload: { "package-name": ["version1", "version2"] }
    const requestPayload = buildRequestPayload(uniquePackages)

    // Single query - wrap with error handling for strict mode
    try {
      return await executeBulkQuery(requestPayload)
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)

      // Strict mode: rethrow instead of returning empty
      if (failOnError) {
        logger.error(`Bulk query failed (strict mode)`, {
          error: message,
          packageCount: uniquePackages.length,
        })
        throw error
      }

      logger.error(`Bulk query failed`, {
        error: message,
        packageCount: uniquePackages.length,
      })
      // Return empty array in lenient mode
      return []
    }
  }

  return {
    queryVulnerabilities,
  }
}

/**
 * Deduplicate packages by name@version to avoid redundant queries
 */
function deduplicatePackages(packages: Bun.Security.Package[]): Bun.Security.Package[] {
  const packageMap = new Map<string, Bun.Security.Package>()

  for (const pkg of packages) {
    const key = `${pkg.name}@${pkg.version}`
    if (!packageMap.has(key)) {
      packageMap.set(key, pkg)
    }
  }

  const uniquePackages = Array.from(packageMap.values())

  if (uniquePackages.length < packages.length) {
    logger.debug(
      `Deduplicated ${packages.length} packages to ${uniquePackages.length} unique packages`,
    )
  }

  return uniquePackages
}

/**
 * Build npm audit request payload
 * Groups packages by name and collects their versions
 */
function buildRequestPayload(packages: Bun.Security.Package[]): NpmAuditRequest {
  const byName = new Map<string, string[]>()

  for (const pkg of packages) {
    let versions = byName.get(pkg.name)
    if (!versions) {
      versions = []
      byName.set(pkg.name, versions)
    }
    if (!versions.includes(pkg.version)) {
      versions.push(pkg.version)
    }
  }

  return Object.fromEntries(byName)
}
