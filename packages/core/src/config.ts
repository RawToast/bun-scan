import type { Infer } from "@repo/validate"
import {
  array,
  boolean,
  enumeration,
  fallback,
  number,
  object,
  optional,
  record,
  string,
  ValidationError,
} from "@repo/validate"

import { ENV, OSV_API } from "./constants.js"
import { logger } from "./logger.js"
import { DEFAULT_SOURCE } from "./types.js"

/**
 * Default configuration values
 */
export const CONFIG_DEFAULTS = {
  logLevel: "info" as const,
  bunReportWarnings: true,
  failOnScannerError: false,
  osv: {
    apiBaseUrl: OSV_API.BASE_URL,
    timeoutMs: OSV_API.TIMEOUT_MS,
    disableBatch: false,
  },
  npm: {
    registryUrl: "https://registry.npmjs.org",
    timeoutMs: 30_000,
  },
} as const

/**
 * Schema for package-specific ignore rules
 */
const IgnorePackageRuleSchema = object({
  /** Vulnerability IDs to ignore for this package (CVE-*, GHSA-*) */
  vulnerabilities: optional(array(string())),
  /** Ignore until this date (ISO 8601 format) - for temporary ignores */
  until: optional(string()),
  /** Reason for ignoring (for documentation) */
  reason: optional(string()),
})

/**
 * Schema for the ignore configuration file (legacy)
 */
export const IgnoreConfigSchema = object({
  /** Vulnerability IDs to ignore globally (CVE-*, GHSA-*) */
  ignore: optional(array(string())),
  /** Package-specific ignore rules */
  packages: optional(record(IgnorePackageRuleSchema)),
})

export type IgnoreConfig = Infer<typeof IgnoreConfigSchema>

/**
 * Schema for OSV source configuration
 */
const OsvConfigSchema = object({
  /** OSV API base URL */
  apiBaseUrl: optional(string()),
  /** Request timeout in milliseconds */
  timeoutMs: optional(number()),
  /** Disable batch queries (use individual queries) */
  disableBatch: optional(boolean()),
})

/**
 * Schema for npm source configuration
 */
const NpmConfigSchema = object({
  /** npm registry URL */
  registryUrl: optional(string()),
  /** Request timeout in milliseconds */
  timeoutMs: optional(number()),
})

/**
 * Schema for the full configuration file including source selection
 */
export const ConfigSchema = object({
  /** Vulnerability data source */
  source: optional(fallback(enumeration(["osv", "npm", "both"]), DEFAULT_SOURCE)),
  /** Vulnerability IDs to ignore globally (CVE-*, GHSA-*) */
  ignore: optional(array(string())),
  /** Package-specific ignore rules */
  packages: optional(record(IgnorePackageRuleSchema)),
  /** Logging level */
  logLevel: optional(enumeration(["debug", "info", "warn", "error"])),
  /** Report warnings to Bun (causes install prompt). Set false to print only. */
  bunReportWarnings: optional(boolean()),
  /** Fail on scanner errors (block install). Env var overrides config file (escape hatch). */
  failOnScannerError: optional(boolean()),
  /** OSV source configuration */
  osv: optional(OsvConfigSchema),
  /** npm source configuration */
  npm: optional(NpmConfigSchema),
})

export type Config = Infer<typeof ConfigSchema>
export type IgnorePackageRule = Infer<typeof IgnorePackageRuleSchema>
export type OsvConfig = Infer<typeof OsvConfigSchema>
export type NpmConfig = Infer<typeof NpmConfigSchema>

/**
 * Compiled package rule with Set for O(1) vulnerability lookups
 */
export type CompiledPackageRule = {
  vulnerabilitiesSet: Set<string>
  until?: string
  reason?: string
}

/**
 * Compiled ignore config with Sets for O(1) lookups (Issue 2 optimization)
 */
export type CompiledIgnoreConfig = {
  ignoreSet: Set<string>
  packages: Map<string, CompiledPackageRule>
}

/**
 * Compile an IgnoreConfig into a CompiledIgnoreConfig with Set-based lookups
 */
export function compileIgnoreConfig(config: IgnoreConfig): CompiledIgnoreConfig {
  const ignoreSet = new Set(config.ignore ?? [])
  const packages = new Map<string, CompiledPackageRule>()

  for (const [name, rule] of Object.entries(config.packages ?? {})) {
    packages.set(name, {
      vulnerabilitiesSet: new Set(rule.vulnerabilities ?? []),
      until: rule.until,
      reason: rule.reason,
    })
  }

  return { ignoreSet, packages }
}

/**
 * Default config file names to search for (in order of priority)
 */
const CONFIG_FILES = [".bun-scan.json", ".bun-scan.config.json"] as const

/**
 * Parse env string to number, returning undefined if invalid or unset
 */
function parseEnvNumber(envVar: string): number | undefined {
  const raw = Bun.env[envVar]?.trim()
  if (!raw) return undefined
  const parsed = Number(raw)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : undefined
}

/**
 * Parse env string to boolean, returning undefined if unset
 * Treats "true" (case-insensitive) as true, "false" as false
 */
export function parseEnvBoolean(envVar: string): boolean | undefined {
  const value = Bun.env[envVar]
  if (!value) return undefined
  const lower = value.toLowerCase()
  if (lower === "true") return true
  if (lower === "false") return false
  return undefined
}

/**
 * Parse env string to log level, returning undefined if invalid or unset
 */
function parseEnvLogLevel(envVar: string): Config["logLevel"] | undefined {
  const value = Bun.env[envVar]?.toLowerCase()
  if (!value) return undefined
  if (value === "debug" || value === "info" || value === "warn" || value === "error") {
    return value
  }
  return undefined
}

/** File settings override environment defaults, except for the strict-mode switch. */
function mergeConfig(file: Config = {}): Config {
  return {
    source: DEFAULT_SOURCE,
    logLevel: parseEnvLogLevel(ENV.LOG_LEVEL) ?? CONFIG_DEFAULTS.logLevel,
    bunReportWarnings: CONFIG_DEFAULTS.bunReportWarnings,
    ...file,
    failOnScannerError:
      parseEnvBoolean(ENV.FAIL_ON_SCANNER_ERROR) ??
      file.failOnScannerError ??
      CONFIG_DEFAULTS.failOnScannerError,
    osv: {
      apiBaseUrl: Bun.env[ENV.API_BASE_URL] || CONFIG_DEFAULTS.osv.apiBaseUrl,
      timeoutMs: parseEnvNumber(ENV.TIMEOUT_MS) ?? CONFIG_DEFAULTS.osv.timeoutMs,
      disableBatch: parseEnvBoolean(ENV.DISABLE_BATCH) ?? CONFIG_DEFAULTS.osv.disableBatch,
      ...file.osv,
    },
    npm: {
      registryUrl: Bun.env["NPM_SCANNER_REGISTRY_URL"] || CONFIG_DEFAULTS.npm.registryUrl,
      timeoutMs: parseEnvNumber("NPM_SCANNER_TIMEOUT_MS") ?? CONFIG_DEFAULTS.npm.timeoutMs,
      ...file.npm,
    },
  }
}

/**
 * Load full configuration from the current working directory
 * Merges: defaults → environment variables → config file
 *
 * When BUN_SCAN_FAIL_ON_SCANNER_ERROR=true, config parse/read errors are fatal.
 */
export async function loadConfig(): Promise<Config> {
  const strictBootstrap = parseEnvBoolean(ENV.FAIL_ON_SCANNER_ERROR) === true

  for (const filename of CONFIG_FILES) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- config files are checked sequentially in priority order with short-circuiting
    const config = await tryLoadConfigFile(filename, strictBootstrap)
    if (config) {
      return mergeConfig(config)
    }
  }

  // No config file found - use defaults + env
  return mergeConfig()
}

function isMissingFile(error: unknown): boolean {
  if (!(error instanceof Error)) return false
  return "code" in error ? error.code === "ENOENT" : error.message.includes("No such file")
}

async function tryLoadConfigFile(filename: string, strict: boolean): Promise<Config | null> {
  try {
    const file = Bun.file(filename)
    if (!(await file.exists())) return null

    const parsed = ConfigSchema.parse(await file.json())
    logger.debug(`Loaded configuration from ${filename}`)
    logConfigStats(parsed)
    return parsed
  } catch (error) {
    handleConfigError(filename, error, strict)
    return null
  }
}

function handleConfigError(filename: string, error: unknown, strict: boolean): void {
  // A file can disappear between exists() and json(), even in strict mode.
  if (isMissingFile(error)) {
    if (!strict) logger.debug(`Config file ${filename} not found (race condition handled)`)
    return
  }

  const message = error instanceof Error ? error.message : String(error)
  const context = { error: message, stack: error instanceof Error ? error.stack : undefined }
  if (strict) {
    logger.error(`Failed to read config file ${filename}`, context)
    throw new Error(
      `bun-scan: failed to load config file ${filename}: ${message}. ` +
        `BUN_SCAN_FAIL_ON_SCANNER_ERROR=true makes config errors fatal.`,
    )
  }

  if (error instanceof ValidationError) {
    logger.warn(`Invalid config in ${filename}`, {
      errors: error.issues.map((e) => `${e.path.join(".")}: ${e.message}`),
    })
  } else if (error instanceof SyntaxError) {
    logger.warn(`Failed to parse ${filename} as JSON`, { error: message })
  } else {
    logger.warn(`Failed to read config file ${filename}`, context)
  }
}

/**
 * Log statistics about the loaded configuration
 */
function logConfigStats(config: Config): void {
  const globalIgnores = config.ignore?.length ?? 0
  const packageRules = Object.keys(config.packages ?? {}).length
  const source = config.source ?? DEFAULT_SOURCE

  if (globalIgnores > 0 || packageRules > 0) {
    logger.debug(`Configuration loaded`, {
      source,
      globalIgnores,
      packageRules,
    })
  }
}

const ISO_EXPIRY_DATE =
  /^(\d{4})-(\d{2})-(\d{2})(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2}))?$/

function parseExpiryTimestamp(until: string): number | null {
  const trimmed = until.trim()
  const match = ISO_EXPIRY_DATE.exec(trimmed)
  if (!match) return null

  const year = Number(match[1])
  const month = Number(match[2])
  const day = Number(match[3])
  const calendarDate = new Date(Date.UTC(year, month - 1, day))
  if (
    calendarDate.getUTCFullYear() !== year ||
    calendarDate.getUTCMonth() + 1 !== month ||
    calendarDate.getUTCDate() !== day
  ) {
    return null
  }

  const timestamp = new Date(trimmed).getTime()
  return Number.isFinite(timestamp) ? timestamp : null
}

/**
 * Check if a vulnerability should be ignored based on the compiled config
 * Uses Set.has() for O(1) lookups instead of Array.includes() O(n)
 */
export function shouldIgnoreVulnerability(
  vulnId: string,
  vulnAliases: string[] | undefined,
  packageName: string | undefined,
  config: CompiledIgnoreConfig,
): { ignored: boolean; reason?: string } {
  // Get all IDs to check (primary ID + aliases)
  const idsToCheck = [vulnId, ...(vulnAliases ?? [])]

  const globalId = idsToCheck.find((id) => config.ignoreSet.has(id))
  if (globalId !== undefined) {
    return { ignored: true, reason: `globally ignored (${globalId})` }
  }

  const rule = packageName ? config.packages.get(packageName) : undefined
  if (!rule) return { ignored: false }

  if (rule.until !== undefined) {
    const expiry = parseExpiryTimestamp(rule.until)
    if (expiry === null) {
      logger.warn(`Invalid ignore expiry date "${rule.until}" for ${packageName}`)
      return { ignored: false }
    }
    if (expiry < Date.now()) {
      logger.debug(`Ignore rule for ${packageName} expired on ${rule.until}`)
      return { ignored: false }
    }
  }

  const id = idsToCheck.find((candidate) => rule.vulnerabilitiesSet.has(candidate))
  if (id === undefined) return { ignored: false }

  const reason = rule.reason ? `package rule: ${rule.reason}` : `ignored for ${packageName} (${id})`
  return { ignored: true, reason }
}
