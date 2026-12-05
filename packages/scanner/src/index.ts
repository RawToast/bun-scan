/// <reference types="bun-types" />
import "@repo/core"
import type { SecurityAdvisory } from "@repo/core"
import { ENV, loadConfig, logger, CONFIG_DEFAULTS, parseEnvBoolean } from "@repo/core"
import { createSources } from "./sources/factory.js"
import { createMultiSourceScanner } from "./sources/multi.js"

// Re-export types and utilities from core for programmatic users
export type {
  Config,
  IgnoreConfig,
  IgnorePackageRule,
  FatalSeverity,
  SecurityAdvisory,
  SourceType,
  VulnerabilitySource,
  Logger,
  LogLevel,
  LogContext,
  RetryConfig,
  OsvConfig,
  NpmConfig,
} from "@repo/core"

export {
  loadConfig,
  ConfigSchema,
  IgnoreConfigSchema,
  compileIgnoreConfig,
  shouldIgnoreVulnerability,
  logger,
  createLogger,
  withRetry,
  DEFAULT_RETRY_CONFIG,
  DEFAULT_SOURCE,
  CONFIG_DEFAULTS,
} from "@repo/core"

// Re-export source factories for advanced usage
export { createOSVSource } from "@repo/source-osv"
export { createNpmSource } from "@repo/source-npm"

// Export scanner-specific utilities
export { createSource, createSources } from "./sources/factory.js"
export { createMultiSourceScanner } from "./sources/multi.js"
export type { MultiSourceScanner, MultiSourceScannerOptions } from "./sources/multi.js"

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
    // Resolve strict mode from env first (bootstrap — always available)
    // Env var is the escape hatch and overrides config file later
    let failOnScannerError = parseEnvBoolean(ENV.FAIL_ON_SCANNER_ERROR) === true

    try {
      logger.debug(`Starting vulnerability scan for ${packages.length} packages`)

      // Load configuration (includes source and ignore rules)
      const config = await loadConfig()
      const bunReportWarnings = config.bunReportWarnings ?? CONFIG_DEFAULTS.bunReportWarnings

      // Update from config, but env var still overrides (escape hatch pattern)
      // Config file value is used only if env var is not set
      if (parseEnvBoolean(ENV.FAIL_ON_SCANNER_ERROR) === undefined) {
        failOnScannerError = config.failOnScannerError ?? failOnScannerError
      }

      // Create vulnerability sources based on config
      const sources = createSources(config.source ?? "osv", config, failOnScannerError)

      // Scan with all configured sources
      const multiScanner = createMultiSourceScanner(sources, { failOnScannerError })
      const advisories = await multiScanner.scan(packages)

      logger.info(
        `Scan completed: ${advisories.length} advisories found for ${packages.length} packages`,
      )

      // Filter warnings if bunReportWarnings is false
      if (!bunReportWarnings) {
        const warnings = advisories.filter((a) => a.level === "warn")
        const fatals = advisories.filter((a) => a.level === "fatal")

        if (warnings.length > 0) {
          // Print warnings but don't report to bun (no prompt)
          for (const warning of warnings) {
            const urlSuffix = warning.url ? `: ${warning.url}` : ""
            logger.warn(`[ADVISORY] ${warning.package}: ${warning.message}${urlSuffix}`)
          }
          logger.debug(
            `${warnings.length} warning-level advisories printed (not reported to bun due to bunReportWarnings=false)`,
          )
        }

        // Only return fatal advisories to bun
        return fatals
      }

      return advisories
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)

      // Strict mode: re-throw to block install (fail-closed)
      // In strict mode, the error IS the intended behavior - don't log as "unexpected"
      if (failOnScannerError) {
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

// CLI entry point
if (import.meta.main) {
  const { runCli } = await import("./cli.js")
  await runCli()
}
