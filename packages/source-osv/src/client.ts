import type { OsvConfig } from "@repo/core"
import { OSV_API, HTTP, PERFORMANCE, CONFIG_DEFAULTS, withRetry, logger } from "@repo/core"
import type { OSVQuery, OSVBatchResponse, OSVVulnerability } from "./schema.js"
import { OSVResponseSchema, OSVBatchResponseSchema, OSVVulnerabilitySchema } from "./schema.js"

/** A vulnerability returned by OSV for this exact npm package and version. */
export interface OSVMatch {
  package: Bun.Security.Package
  vulnerability: OSVVulnerability
}

export interface OSVClient {
  queryMatches(packages: Bun.Security.Package[]): Promise<OSVMatch[]>
}

export interface CreateOSVClientOptions {
  osv?: OsvConfig
  /** Reject incomplete scans instead of returning available findings. */
  failOnScannerError?: boolean
}

interface PendingQuery {
  package: Bun.Security.Package
  query: OSVQuery
  seenTokens: Set<string>
}

/** Query OSV while retaining the package association established by each response. */
export function createOSVClient(options: CreateOSVClientOptions = {}): OSVClient {
  const osvConfig = options.osv ?? CONFIG_DEFAULTS.osv
  const baseUrl = osvConfig.apiBaseUrl ?? OSV_API.BASE_URL
  const timeout = osvConfig.timeoutMs ?? OSV_API.TIMEOUT_MS
  const useBatch = !(osvConfig.disableBatch ?? false)
  const failOnError = options.failOnScannerError ?? false

  function handleFailure(context: string, error: unknown): void {
    logger.warn(context, { error: error instanceof Error ? error.message : String(error) })
    if (failOnError) throw error
  }

  async function request<T>(
    path: string,
    decode: (data: unknown) => T,
    body?: unknown,
  ): Promise<T> {
    return await withRetry(async () => {
      const response = await fetch(`${baseUrl}${path}`, {
        method: body === undefined ? "GET" : "POST",
        headers: { "Content-Type": HTTP.CONTENT_TYPE, "User-Agent": HTTP.USER_AGENT },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(timeout),
      })
      if (!response.ok) {
        throw new Error(`OSV API returned ${response.status}: ${response.statusText}`)
      }
      return decode(await response.json())
    }, `OSV ${path}`)
  }

  function createQuery(pkg: Bun.Security.Package): OSVQuery {
    return {
      package: { name: pkg.name, ecosystem: OSV_API.DEFAULT_ECOSYSTEM },
      version: pkg.version,
    }
  }

  async function executeBatchQuery(queries: OSVQuery[]): Promise<OSVBatchResponse["results"]> {
    const parsed = await request("/querybatch", (data) => OSVBatchResponseSchema.parse(data), {
      queries,
    })
    // An omitted result shifts every subsequent association. Never guess which query it belongs to.
    if (parsed.results.length !== queries.length) {
      throw new Error(
        `OSV batch returned ${parsed.results.length} results for ${queries.length} queries`,
      )
    }
    return parsed.results
  }

  async function fetchVulnerabilityDetails(ids: string[]): Promise<Map<string, OSVVulnerability>> {
    const vulnerabilities = new Map<string, OSVVulnerability>()
    const uniqueIds = [...new Set(ids)]
    for (let i = 0; i < uniqueIds.length; i += PERFORMANCE.MAX_CONCURRENT_DETAILS) {
      const chunk = uniqueIds.slice(i, i + PERFORMANCE.MAX_CONCURRENT_DETAILS)
      const results = await Promise.allSettled(
        chunk.map((id) =>
          request(`/vulns/${encodeURIComponent(id)}`, (data) => {
            const vuln = OSVVulnerabilitySchema.parse(data)
            if (vuln.id !== id)
              throw new Error(`OSV detail ID ${vuln.id} does not match requested ID ${id}`)
            return vuln
          }),
        ),
      )
      for (const result of results) {
        if (result.status === "fulfilled") vulnerabilities.set(result.value.id, result.value)
        else handleFailure("Failed to fetch vulnerability details", result.reason)
      }
    }
    return vulnerabilities
  }

  /** Record a page against its original packages and queue only unfinished queries. */
  function collectBatchPage(
    pending: PendingQuery[],
    results: OSVBatchResponse["results"],
    idsByPackage: Map<Bun.Security.Package, Set<string>>,
  ): PendingQuery[] {
    const next: PendingQuery[] = []
    for (const [index, entry] of pending.entries()) {
      // executeBatchQuery guarantees exactly one result per pending query.
      const result = results[index]!
      const ids = idsByPackage.get(entry.package) ?? new Set<string>()
      for (const vuln of result.vulns ?? []) ids.add(vuln.id)
      idsByPackage.set(entry.package, ids)

      const token = result.next_page_token
      if (!token) continue
      if (entry.seenTokens.has(token)) {
        handleFailure(
          `OSV pagination failed for ${entry.package.name}`,
          new Error("OSV repeated a pagination token"),
        )
        continue
      }
      entry.seenTokens.add(token)
      next.push({ ...entry, query: { ...entry.query, page_token: token } })
    }
    return next
  }

  async function queryWithBatch(packages: Bun.Security.Package[]): Promise<OSVMatch[]> {
    const idsByPackage = new Map<Bun.Security.Package, Set<string>>()
    for (let i = 0; i < packages.length; i += OSV_API.MAX_BATCH_SIZE) {
      let pending: PendingQuery[] = packages.slice(i, i + OSV_API.MAX_BATCH_SIZE).map((pkg) => ({
        package: pkg,
        query: createQuery(pkg),
        seenTokens: new Set<string>(),
      }))

      while (pending.length > 0) {
        let results: OSVBatchResponse["results"]
        try {
          results = await executeBatchQuery(pending.map((entry) => entry.query))
        } catch (error) {
          handleFailure("OSV batch query failed", error)
          break
        }
        pending = collectBatchPage(pending, results, idsByPackage)
      }
    }

    const details = await fetchVulnerabilityDetails(
      [...idsByPackage.values()].flatMap((ids) => [...ids]),
    )
    const matches: OSVMatch[] = []
    for (const [pkg, ids] of idsByPackage) {
      for (const id of ids) {
        const vulnerability = details.get(id)
        if (vulnerability) matches.push({ package: pkg, vulnerability })
      }
    }
    return matches
  }

  async function querySinglePackage(pkg: Bun.Security.Package): Promise<OSVMatch[]> {
    const vulnerabilities = new Map<string, OSVVulnerability>()
    let query = createQuery(pkg)
    const seenTokens = new Set<string>()
    while (true) {
      try {
        const parsed = await request("/query", (data) => OSVResponseSchema.parse(data), query)
        for (const vulnerability of parsed.vulns ?? [])
          vulnerabilities.set(vulnerability.id, vulnerability)
        const token = parsed.next_page_token
        if (!token) break
        if (seenTokens.has(token)) throw new Error("OSV repeated a pagination token")
        seenTokens.add(token)
        query = { ...query, page_token: token }
      } catch (error) {
        handleFailure(`OSV query failed for ${pkg.name}@${pkg.version}`, error)
        break
      }
    }
    return [...vulnerabilities.values()].map((vulnerability) => ({ package: pkg, vulnerability }))
  }

  async function queryMatches(packages: Bun.Security.Package[]): Promise<OSVMatch[]> {
    const uniquePackages = [
      ...new Map(packages.map((pkg) => [`${pkg.name}@${pkg.version}`, pkg])).values(),
    ]
    if (useBatch && uniquePackages.length > 1) return await queryWithBatch(uniquePackages)

    const matches: OSVMatch[] = []
    for (let i = 0; i < uniquePackages.length; i += PERFORMANCE.MAX_CONCURRENT_DETAILS) {
      const chunk = uniquePackages.slice(i, i + PERFORMANCE.MAX_CONCURRENT_DETAILS)
      const results = await Promise.allSettled(chunk.map(querySinglePackage))
      for (const result of results) {
        if (result.status === "fulfilled") matches.push(...result.value)
        // querySinglePackage already logged the failure and applied strict mode.
        else throw result.reason
      }
    }
    return matches
  }

  return { queryMatches }
}
