import type { SecurityAdvisory, VulnerabilitySource } from "@repo/core"
import { logger } from "@repo/core"

/** Multi-source scanner interface */
export interface MultiSourceScanner {
  scan(packages: Bun.Security.Package[]): Promise<SecurityAdvisory[]>
}

/** Options for multi-source scanner */
export interface MultiSourceScannerOptions {
  /** When true, throw if any configured source fails */
  failOnScannerError?: boolean
}

/**
 * Create a scanner that queries multiple vulnerability sources in parallel
 * Deduplicates results by ID/alias and takes highest severity for duplicates
 */
export function createMultiSourceScanner(
  sources: VulnerabilitySource[],
  options?: MultiSourceScannerOptions,
): MultiSourceScanner {
  if (sources.length === 0) {
    throw new Error("MultiSourceScanner requires at least one source")
  }

  const failOnError = options?.failOnScannerError ?? false

  async function scan(packages: Bun.Security.Package[]): Promise<SecurityAdvisory[]> {
    const sourceNames = sources.map((s) => s.name).join(", ")
    logger.info(`Scanning with sources: ${sourceNames}`)

    // Query all sources in parallel
    // Wrap each scan call in an async boundary so synchronous throws become rejected
    // promises captured by Promise.allSettled (instead of escaping during map())
    const results = await Promise.allSettled(
      sources.map((source) => Promise.resolve().then(() => source.scan(packages))),
    )

    // Collect all advisories and track failures
    const allAdvisories: SecurityAdvisory[] = []
    const failures: Array<{ name: string; error: string }> = []

    for (const [i, result] of results.entries()) {
      const source = sources[i]
      if (!source) continue

      if (result.status === "fulfilled") {
        logger.debug(`[${source.name}] Found ${result.value.length} advisories`)
        allAdvisories.push(...result.value)
      } else {
        const errorMessage =
          result.reason instanceof Error ? result.reason.message : String(result.reason)
        logger.error(`[${source.name}] Scan failed`, { error: errorMessage })
        failures.push({ name: source.name, error: errorMessage })
      }
    }

    if (failOnError && failures.length > 0) {
      const details = failures.map((f) => `${f.name}: ${f.error}`).join("; ")
      throw new Error(
        `bun-scan: scan failed for ${failures.length === 1 ? "source" : "sources"} ` +
          `${failures.map((f) => `"${f.name}"`).join(", ")}. ` +
          `Details: ${details}. ` +
          `failOnScannerError=true requires all configured sources to succeed.`,
      )
    }

    return deduplicateAdvisories(allAdvisories)
  }

  return {
    scan,
  }
}

/**
 * Compare severity levels - returns true if a is higher severity than b
 */
function isHigherSeverity(a: SecurityAdvisory["level"], b: SecurityAdvisory["level"]): boolean {
  const priority: Record<string, number> = { fatal: 2, warn: 1 }
  return (priority[a] ?? 0) > (priority[b] ?? 0)
}

interface AdvisoryGroup {
  winner: SecurityAdvisory
  keys: Set<string>
}

function advisoryKeys(advisory: SecurityAdvisory): string[] {
  return [advisory.id, ...advisory.aliases].map((id) => `${advisory.package}:${id}`)
}

function pickHigherSeverity(a: SecurityAdvisory, b: SecurityAdvisory): SecurityAdvisory {
  return isHigherSeverity(b.level, a.level) ? b : a
}

function mergeIntoGroup(target: AdvisoryGroup, source: AdvisoryGroup): void {
  target.winner = pickHigherSeverity(target.winner, source.winner)
  for (const key of source.keys) {
    target.keys.add(key)
  }
}

function collectMatchingGroups(
  keys: readonly string[],
  keyToGroup: ReadonlyMap<string, AdvisoryGroup>,
): AdvisoryGroup[] {
  const seen = new Set<AdvisoryGroup>()
  for (const key of keys) {
    const existing = keyToGroup.get(key)
    if (existing) seen.add(existing)
  }
  return [...seen]
}

/**
 * Deduplicate advisories by package + any overlapping id/alias
 * When duplicates exist, keep the one with highest severity (fatal > warn)
 */
function deduplicateAdvisories(advisories: SecurityAdvisory[]): SecurityAdvisory[] {
  const keyToGroup = new Map<string, AdvisoryGroup>()

  for (const advisory of advisories) {
    const keys = advisoryKeys(advisory)
    const [merged, ...rest] = collectMatchingGroups(keys, keyToGroup)
    const group = merged ?? { winner: advisory, keys: new Set<string>() }

    for (const other of rest) {
      mergeIntoGroup(group, other)
    }
    group.winner = pickHigherSeverity(group.winner, advisory)

    for (const key of keys) {
      group.keys.add(key)
    }
    for (const key of group.keys) {
      keyToGroup.set(key, group)
    }
  }

  return Array.from(new Set(keyToGroup.values()), (group) => group.winner)
}
