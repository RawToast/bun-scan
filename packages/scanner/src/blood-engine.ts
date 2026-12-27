import { existsSync } from "node:fs"
import { resolve } from "node:path"

import type { SecurityAdvisory } from "@repo/core"
import { logger } from "@repo/core"
import { array, enumeration, object, optional, string } from "@repo/validate"

const BloodAdvisorySchema = object({
  id: string(),
  package: string(),
  level: enumeration(["fatal", "warn"]),
  message: string(),
  url: optional(string()),
  description: optional(string()),
  aliases: array(string()),
})

const BloodAdvisoryListSchema = array(BloodAdvisorySchema)

/**
 * Error indicating the Blood engine intentionally failed closed (strict mode or missing forced binary).
 */
export class BloodStrictError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "BloodStrictError"
  }
}

/**
 * Resolve the platform-specific native Blood binary if available.
 * Lookup order:
 *   1. `BUN_SCAN_BLOOD_BIN` explicit override
 *   2. Bundled binary in `dist/bin/bun-scan-<platform>-<arch>` (npm package)
 */
export function resolveBloodBinary(): string | null {
  const envBin = Bun.env["BUN_SCAN_BLOOD_BIN"]?.trim()
  if (envBin) {
    return existsSync(envBin) ? envBin : null
  }

  const binaryName = `bun-scan-${process.platform}-${process.arch}`
  const bundled = resolve(import.meta.dir, "bin", binaryName)
  if (existsSync(bundled)) {
    return bundled
  }

  return null
}

/**
 * Determine whether the current scan should execute through the native Blood engine.
 * - `BUN_SCAN_ENGINE=ts` forces the TypeScript engine.
 * - `BUN_SCAN_ENGINE=blood` requires the Blood binary and throws if unavailable.
 * - Default uses Blood whenever a native binary is present, falling back to TypeScript otherwise.
 */
export function selectBloodBinary(): string | null {
  const mode = Bun.env["BUN_SCAN_ENGINE"]?.trim().toLowerCase()
  if (mode === "ts") {
    return null
  }

  const binary = resolveBloodBinary()
  if (mode === "blood" && binary === null) {
    throw new BloodStrictError(
      `bun-scan: BUN_SCAN_ENGINE=blood was requested, but no native Blood binary was found for ${process.platform}-${process.arch}`,
    )
  }

  return binary
}

function forwardBloodStderr(stderr: string): void {
  for (const line of stderr.split("\n")) {
    const trimmed = line.trim()
    if (!trimmed) continue
    if (trimmed.startsWith("[ADVISORY]")) {
      logger.warn(trimmed)
    } else if (trimmed.startsWith("[IGNORED]")) {
      logger.info(trimmed)
    } else {
      logger.debug(`[blood] ${trimmed}`)
    }
  }
}

/**
 * Run a vulnerability scan by piping packages as JSON to `bun-scan-blood stdin`.
 */
export async function scanWithBloodBinary(
  binaryPath: string,
  packages: readonly Bun.Security.Package[],
): Promise<SecurityAdvisory[]> {
  if (packages.length === 0) return []

  const payload = JSON.stringify(packages.map((pkg) => ({ name: pkg.name, version: pkg.version })))

  const proc = Bun.spawn([binaryPath, "stdin"], {
    stdin: new TextEncoder().encode(payload),
    stdout: "pipe",
    stderr: "pipe",
    env: process.env,
  })

  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ])

  if (stderr.trim().length > 0) {
    forwardBloodStderr(stderr)
  }

  if (exitCode !== 0) {
    const trimmed = stderr.trim()
    const message = trimmed || `bun-scan blood binary exited with code ${exitCode}`
    if (trimmed.includes("bun-scan scan failed:") || trimmed.includes("bun-scan config error:")) {
      throw new BloodStrictError(message)
    }
    throw new Error(message)
  }

  const raw: unknown = JSON.parse(stdout.trim() || "[]")
  const parsed = BloodAdvisoryListSchema.parse(raw)
  return parsed.map((item) => ({
    id: item.id,
    package: item.package,
    level: item.level,
    message: item.message,
    url: item.url ?? null,
    description: item.description ?? null,
    aliases: item.aliases,
  }))
}

/**
 * Execute the native Blood CLI binary with inherited stdio.
 */
export async function runBloodCli(binaryPath: string, args: string[]): Promise<number> {
  const proc = Bun.spawn([binaryPath, ...args], {
    stdin: "inherit",
    stdout: "inherit",
    stderr: "inherit",
    env: process.env,
  })
  return await proc.exited
}
