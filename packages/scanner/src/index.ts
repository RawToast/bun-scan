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

export { scanner } from "./scanner.js"

// CLI entry point
if (import.meta.main) {
  const { runCli } = await import("./cli.js")
  await runCli()
}
