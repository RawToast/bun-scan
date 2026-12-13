import { logger } from "@repo/core"

import type { OSVAffected } from "./schema.js"

type OSVRange = NonNullable<OSVAffected["ranges"]>[number]

/**
 * Check if a package version is affected by an OSV vulnerability
 * Handles complex OSV range formats including introduced/fixed/last_affected events
 */
export function isPackageAffected(pkg: Bun.Security.Package, affected: OSVAffected): boolean {
  // Bun packages belong to npm; identical names in other ecosystems are unrelated.
  if (affected.package.ecosystem !== "npm" || affected.package.name !== pkg.name) {
    return false
  }

  // Check explicit versions list first (fastest path)
  if (affected.versions?.includes(pkg.version)) {
    logger.debug(`Package ${pkg.name}@${pkg.version} found in explicit versions list`)
    return true
  }

  // Check version ranges
  if (affected.ranges) {
    for (const range of affected.ranges) {
      if (isVersionInRange(pkg.version, range)) {
        return true
      }
    }
  }

  return false
}

/**
 * Check if a version falls within an OSV range
 * Supports SEMVER and other range types
 */
function isVersionInRange(version: string, range: OSVRange): boolean {
  if (!range.events || range.events.length === 0) {
    return false
  }

  if (range.type === "SEMVER") {
    return isVersionInSemverRange(version, range)
  }

  // For non-SEMVER ranges (GIT, ECOSYSTEM), we can't reliably compare
  logger.debug(`Unsupported range type: ${range.type}`, { range })
  return false
}

/** Each fixed or last_affected event closes one interval. A final interval can be open. */
function buildSemverRange(events: OSVRange["events"]): string {
  const intervals: string[] = []
  let lower = ""
  for (const event of events) {
    if (event.introduced) {
      if (lower) intervals.push(lower)
      lower = event.introduced === "0" ? "*" : `>=${event.introduced}`
    }
    if (event.fixed) {
      intervals.push(`${lower} <${event.fixed}`.trimStart())
      lower = ""
    }
    if (event.last_affected) {
      intervals.push(`${lower} <=${event.last_affected}`.trimStart())
      lower = ""
    }
  }
  if (lower) intervals.push(lower)
  return intervals.join(" || ")
}

function isVersionInSemverRange(version: string, range: OSVRange): boolean {
  try {
    const combinedRange = buildSemverRange(range.events)
    if (!combinedRange) return false

    logger.debug(`Checking ${version} against range: ${combinedRange}`)

    return Bun.semver.satisfies(version, combinedRange)
  } catch (error) {
    logger.warn(`Failed to parse semver range`, {
      version,
      range: range.events,
      error: error instanceof Error ? error.message : String(error),
    })
    return false
  }
}
