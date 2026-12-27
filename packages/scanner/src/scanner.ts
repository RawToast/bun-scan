import type { SecurityAdvisory } from "@repo/core"
import { ENV, loadConfig, logger, CONFIG_DEFAULTS, parseEnvBoolean } from "@repo/core"

import { BloodStrictError, scanWithBloodBinary, selectBloodBinary } from "./blood-engine.js"
import { createSources } from "./sources/factory.js"
import { createMultiSourceScanner } from "./sources/multi.js"

/** Print warnings locally when Bun should only prompt for fatal advisories. */
function reportWarningsLocally(advisories: SecurityAdvisory[]): SecurityAdvisory[] {
  const fatals: SecurityAdvisory[] = []
  for (const advisory of advisories) {
    if (advisory.level === "fatal") {
      fatals.push(advisory)
      continue
    }
    const urlSuffix = advisory.url ? `: ${advisory.url}` : ""
    logger.warn(`[ADVISORY] ${advisory.package}: ${advisory.message}${urlSuffix}`)
  }

  const warnings = advisories.length - fatals.length
  if (warnings > 0) {
    logger.debug(
      `${warnings} warning-level advisories printed (not reported to bun due to bunReportWarnings=false)`,
    )
  }
  return fatals
}

/**
 * Bun Security Scanner with configurable vulnerability sources
 * Supports OSV.dev, npm Registry, or both
 */
export const scanner = {
  version: "1",

  async scan(
    this: void,
    { packages }: Parameters<Bun.Security.Scanner["scan"]>[0],
  ): Promise<SecurityAdvisory[]> {
    // Config loading itself can fail before the merged settings are available.
    let failOnScannerError = parseEnvBoolean(ENV.FAIL_ON_SCANNER_ERROR) === true

    try {
      logger.debug(`Starting vulnerability scan for ${packages.length} packages`)

      const bloodBinary = selectBloodBinary()
      if (bloodBinary !== null) {
        logger.debug(`Delegating scan to native Blood engine (${bloodBinary})`)
        return await scanWithBloodBinary(bloodBinary, packages)
      }

      const config = await loadConfig()
      failOnScannerError = config.failOnScannerError ?? failOnScannerError
      const bunReportWarnings = config.bunReportWarnings ?? CONFIG_DEFAULTS.bunReportWarnings
      const sources = createSources(config.source ?? "osv", config, failOnScannerError)

      // Scan with all configured sources
      const multiScanner = createMultiSourceScanner(sources, { failOnScannerError })
      const advisories = await multiScanner.scan(packages)

      logger.info(
        `Scan completed: ${advisories.length} advisories found for ${packages.length} packages`,
      )

      return bunReportWarnings ? advisories : reportWarningsLocally(advisories)
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)

      // Strict mode: re-throw to block install (fail-closed)
      // In strict mode, the error IS the intended behavior - don't log as "unexpected"
      if (failOnScannerError || error instanceof BloodStrictError) {
        logger.error("Scanner error in strict mode — failing scan", {
          error: message,
        })
        throw error
      }

      // Lenient mode: log as unexpected (we're swallowing the error)
      logger.error("Scanner encountered an unexpected error", {
        error: message,
      })

      // Fail-safe: allow installation to proceed on scanner errors
      return []
    }
  },
} satisfies Bun.Security.Scanner
