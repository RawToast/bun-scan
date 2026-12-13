import { CVSS20, CVSS30, CVSS31, CVSS40 } from "@pandatix/js-cvss"
import type { FatalSeverity } from "@repo/core"
import { SECURITY, logger } from "@repo/core"

import type { OSVVulnerability } from "./schema.js"

/**
 * Map OSV vulnerability data to Bun security advisory level
 * Uses multiple data sources: database_specific.severity, CVSS scores, etc.
 */
export function mapSeverityToLevel(vuln: OSVVulnerability): "fatal" | "warn" {
  // Check database_specific.severity first (most authoritative)
  const dbSeverity: unknown = vuln.database_specific?.severity
  if (dbSeverity && isFatalSeverity(dbSeverity)) {
    logger.debug(`Vulnerability ${vuln.id} marked fatal due to database severity: ${dbSeverity}`)
    return "fatal"
  }

  // Check CVSS scores if available
  if (vuln.severity) {
    const cvssScore = extractHighestCVSSScore(vuln.severity)
    if (cvssScore !== null && cvssScore >= SECURITY.CVSS_FATAL_THRESHOLD) {
      logger.debug(`Vulnerability ${vuln.id} marked fatal due to CVSS score: ${cvssScore}`)
      return "fatal"
    }
  }

  // Default to warning level for all other cases
  logger.debug(`Vulnerability ${vuln.id} marked as warning (default)`)
  return "warn"
}

/**
 * Check if a severity string represents a fatal level
 */
function isFatalSeverity(severity: unknown): severity is FatalSeverity {
  return (
    typeof severity === "string" && SECURITY.FATAL_SEVERITIES.some((fatal) => fatal === severity)
  )
}

/**
 * Extract the highest CVSS score from severity array
 * Supports CVSS v2, v3.0, v3.1, and v4.0 formats
 */
function extractHighestCVSSScore(severities: OSVVulnerability["severity"]): number | null {
  if (!Array.isArray(severities)) return null

  let highestScore: number | null = null

  for (const severity of severities) {
    if (!["CVSS_V2", "CVSS_V3", "CVSS_V4"].includes(severity.type)) continue

    const score = parseCVSSScore(severity.score, severity.type)
    if (score !== null && (highestScore === null || score > highestScore)) {
      highestScore = score
    }
  }

  return highestScore
}

/** Validate the full v4 vector, then score only base metrics as we do for v2 and v3. */
function cvss4BaseScore(value: string): number {
  const vector = new CVSS40(value)
  const base = new CVSS40()
  for (const metric of ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]) {
    base.Set(metric, vector.Get(metric))
  }
  return base.Score()
}

function scoreVector(value: string, type: string): number | null {
  if (type === "CVSS_V2") return new CVSS20(value).BaseScore()
  if (type === "CVSS_V3" && value.startsWith("CVSS:3.0/")) return new CVSS30(value).BaseScore()
  if (type === "CVSS_V3" && value.startsWith("CVSS:3.1/")) return new CVSS31(value).BaseScore()
  if (type === "CVSS_V4" && value.startsWith("CVSS:4.0/")) return cvss4BaseScore(value)
  return null
}

/**
 * Calculate vector scores or validate a complete numeric score.
 */
function parseCVSSScore(scoreString: string, type: string): number | null {
  try {
    const value = scoreString.trim()
    const score = /^\d+(?:\.\d+)?$/.test(value) ? Number(value) : scoreVector(value, type)
    if (score === null) return null
    if (Number.isFinite(score) && score >= 0 && score <= 10) return score

    logger.debug(`Failed to parse CVSS score`, { type, scoreString })
    return null
  } catch (error) {
    logger.warn(`Error parsing CVSS score`, {
      type,
      scoreString,
      error: error instanceof Error ? error.message : String(error),
    })
    return null
  }
}
