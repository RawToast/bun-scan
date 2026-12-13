import type { OSVVulnerability } from "./schema.js"
import type { OSVMatch } from "./client.js"
import { isPackageAffected } from "./semver.js"
import { mapSeverityToLevel } from "./severity.js"
import {
  type IgnoreConfig,
  type SecurityAdvisory,
  compileIgnoreConfig,
  shouldIgnoreVulnerability,
  SECURITY,
  logger,
} from "@repo/core"

/** Hostname regex for URL parsing - avoids expensive new URL() calls */
const HOSTNAME_REGEX = /^https?:\/\/([^/:?#]+)(?::\d+)?(?:[/?#]|$)/

/** Known CVE reference hosts for prioritization */
const CVE_HOSTS = new Set(["cve.mitre.org", "nvd.nist.gov"])

/** Vulnerability Processor interface */
export interface VulnerabilityProcessor {
  processMatches(matches: OSVMatch[]): SecurityAdvisory[]
  processVulnerabilities(
    vulnerabilities: OSVVulnerability[],
    packages: Bun.Security.Package[],
  ): SecurityAdvisory[]
}

function groupPackagesByName(
  packages: Bun.Security.Package[],
): Map<string, Bun.Security.Package[]> {
  const groups = new Map<string, Bun.Security.Package[]>()
  for (const pkg of packages) {
    const group = groups.get(pkg.name)
    if (group) group.push(pkg)
    else groups.set(pkg.name, [pkg])
  }
  return groups
}

/**
 * Create a vulnerability processor
 * Handles vulnerability-to-package matching and advisory generation
 */
export function createVulnerabilityProcessor(
  ignoreConfig: IgnoreConfig = {},
): VulnerabilityProcessor {
  const compiledIgnoreConfig = compileIgnoreConfig(ignoreConfig)

  /**
   * Get the best URL to reference for this vulnerability
   * Prioritizes official references and known vulnerability databases
   */
  function getVulnerabilityUrl(vuln: OSVVulnerability): string | null {
    if (!vuln.references || vuln.references.length === 0) {
      return null
    }

    // Prioritize official advisory URLs
    const advisoryRef = vuln.references.find(
      (ref) => ref.type === "ADVISORY" || ref.url.includes("github.com/advisories"),
    )
    if (advisoryRef) {
      return advisoryRef.url
    }

    // Then CVE URLs (Issue 3 optimization: regex instead of new URL())
    const cveRef = vuln.references.find((ref) => {
      const match = ref.url.match(HOSTNAME_REGEX)
      const hostname = match?.[1]?.toLowerCase()
      return hostname ? CVE_HOSTS.has(hostname) : false
    })
    if (cveRef) {
      return cveRef.url
    }

    // Fall back to first reference
    return vuln.references[0]?.url || null
  }

  /**
   * Get a descriptive summary of the vulnerability
   * Uses summary, details, or fallback description
   */
  function getVulnerabilityDescription(vuln: OSVVulnerability): string | null {
    // Prefer concise summary
    if (vuln.summary?.trim()) {
      return vuln.summary.trim()
    }

    // Fall back to details (truncated if too long)
    if (vuln.details?.trim()) {
      const details = vuln.details.trim()
      if (details.length <= SECURITY.MAX_DESCRIPTION_LENGTH) {
        return details
      }
      // Truncate long details to first sentence or max length
      const firstSentence = details.match(/^[^.!?]*[.!?]/)?.[0]
      if (firstSentence && firstSentence.length <= SECURITY.MAX_DESCRIPTION_LENGTH) {
        return firstSentence
      }
      return `${details.substring(0, SECURITY.MAX_DESCRIPTION_LENGTH - 3)}...`
    }

    // No description available
    return null
  }

  /**
   * Create a Bun security advisory from an OSV vulnerability and affected package
   */
  function createAdvisory(vuln: OSVVulnerability, pkg: Bun.Security.Package): SecurityAdvisory {
    const level = mapSeverityToLevel(vuln)
    const url = getVulnerabilityUrl(vuln)
    const description = getVulnerabilityDescription(vuln)

    return {
      id: vuln.id,
      message: vuln.summary || vuln.details || vuln.id,
      level,
      package: pkg.name,
      url,
      description,
      aliases: vuln.aliases ?? [],
    }
  }

  /** Apply reporting policy to matches already confirmed by OSV. */
  function processMatches(matches: OSVMatch[]): SecurityAdvisory[] {
    const advisories: SecurityAdvisory[] = []
    const processedPairs = new Set<string>()
    for (const { package: pkg, vulnerability: vuln } of matches) {
      // Bun reports by package name. Retain exact versions until this conversion.
      const pairKey = `${vuln.id}:${pkg.name}`
      if (processedPairs.has(pairKey)) continue
      processedPairs.add(pairKey)

      const ignored = shouldIgnoreVulnerability(
        vuln.id,
        vuln.aliases,
        pkg.name,
        compiledIgnoreConfig,
      )
      if (ignored.ignored) {
        logger.debug(`Ignoring ${vuln.id} for ${pkg.name}: ${ignored.reason}`)
        continue
      }
      advisories.push(createAdvisory(vuln, pkg))
    }
    return advisories
  }

  /**
   * Match standalone vulnerability records locally when no query association exists.
   * The scanner uses processMatches to preserve OSV's authoritative query results.
   */
  function processVulnerabilities(
    vulnerabilities: OSVVulnerability[],
    packages: Bun.Security.Package[],
  ): SecurityAdvisory[] {
    const packagesByName = groupPackagesByName(packages)
    const matches: OSVMatch[] = []
    for (const vulnerability of vulnerabilities) {
      for (const affected of vulnerability.affected ?? []) {
        for (const pkg of packagesByName.get(affected.package.name) ?? []) {
          if (isPackageAffected(pkg, affected)) matches.push({ package: pkg, vulnerability })
        }
      }
    }
    return processMatches(matches)
  }

  return { processMatches, processVulnerabilities }
}
