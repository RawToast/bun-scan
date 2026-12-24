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

type SemverEventKind = "fixed" | "introduced" | "last_affected"

interface SemverEvent {
  kind: SemverEventKind
  version: string
}

const EVENT_KIND_ORDER: Record<SemverEventKind, number> = {
  fixed: 0,
  introduced: 1,
  last_affected: 2,
}

function compareOsvVersion(a: string, b: string): number {
  if (a === "0" && b === "0") return 0
  if (a === "0") return -1
  if (b === "0") return 1
  return Bun.semver.order(a, b)
}

function collectSemverEvents(events: OSVRange["events"]): SemverEvent[] {
  const tagged: SemverEvent[] = []
  for (const event of events) {
    if (event.introduced) tagged.push({ kind: "introduced", version: event.introduced })
    if (event.fixed) tagged.push({ kind: "fixed", version: event.fixed })
    if (event.last_affected) tagged.push({ kind: "last_affected", version: event.last_affected })
  }
  return tagged.toSorted(
    (a, b) =>
      compareOsvVersion(a.version, b.version) ||
      EVENT_KIND_ORDER[a.kind] - EVENT_KIND_ORDER[b.kind],
  )
}

function applySemverEvent(affected: boolean, event: SemverEvent, version: string): boolean {
  const cmp = event.version === "0" ? -1 : Bun.semver.order(event.version, version)
  if (event.kind === "introduced" && cmp <= 0) return true
  if (event.kind === "fixed" && cmp <= 0) return false
  if (event.kind === "last_affected" && cmp < 0) return false
  return affected
}

function isVersionInSemverRange(version: string, range: OSVRange): boolean {
  try {
    // Validate the candidate package version before evaluating events.
    Bun.semver.order(version, version)
    const events = collectSemverEvents(range.events)
    let affected = false
    for (const event of events) {
      affected = applySemverEvent(affected, event, version)
    }
    return affected
  } catch (error) {
    logger.warn(`Failed to parse semver range`, {
      version,
      range: range.events,
      error: error instanceof Error ? error.message : String(error),
    })
    return false
  }
}
