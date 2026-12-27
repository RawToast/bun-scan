import { resolve } from "node:path"

export interface BloodShimOptions {
  binaryPath?: string
  configDir?: string
  source?: "osv" | "npm" | "both"
  apiUrl?: string
  registryUrl?: string
  strict?: boolean
  noBatch?: boolean
  maxRetries?: number
  allowInsecureLocal?: boolean
  env?: Record<string, string | undefined>
}

const DEFAULT_BIN = resolve(import.meta.dir, "..", "bun-scan-blood")

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null
}

function parseBloodAdvisories(raw: unknown): Bun.Security.Advisory[] {
  if (!Array.isArray(raw)) {
    throw new Error("bun-scan-blood returned non-array JSON payload")
  }
  const advisories: Bun.Security.Advisory[] = []
  for (const item of raw) {
    if (!isRecord(item)) continue
    const { level, package: pkg, message } = item
    if ((level !== "fatal" && level !== "warn") || typeof pkg !== "string") continue
    const url = typeof item.url === "string" ? item.url : null
    const description =
      typeof item.description === "string"
        ? item.description
        : typeof message === "string"
          ? message
          : null
    advisories.push({ level, package: pkg, url, description })
  }
  return advisories
}

function buildBloodArgs(binaryPath: string, options: BloodShimOptions): string[] {
  const args = [binaryPath, "stdin"]
  const valueFlags: ReadonlyArray<readonly [string, string | undefined]> = [
    ["--config-dir", options.configDir],
    ["--source", options.source],
    ["--api-url", options.apiUrl],
    ["--registry", options.registryUrl],
    ["--max-retries", options.maxRetries === undefined ? undefined : String(options.maxRetries)],
  ]
  for (const [flag, value] of valueFlags) {
    if (value !== undefined) args.push(flag, value)
  }
  if (options.strict) args.push("--strict")
  if (options.noBatch) args.push("--no-batch")
  if (options.allowInsecureLocal) args.push("--allow-insecure-local")
  return args
}

function isStrictMode(options: BloodShimOptions, env: Record<string, string | undefined>): boolean {
  if (options.strict === true) return true
  return (env.BUN_SCAN_FAIL_ON_SCANNER_ERROR?.toLowerCase() ?? "") === "true"
}

/**
 * Create a `Bun.Security.Scanner` backed by the native Blood binary over JSON stdio.
 */
export function createBloodScanner(options: BloodShimOptions = {}): Bun.Security.Scanner {
  const binaryPath = options.binaryPath ?? Bun.env.BUN_SCAN_BLOOD_BIN ?? DEFAULT_BIN

  return {
    version: "1",

    async scan({ packages }): Promise<Bun.Security.Advisory[]> {
      if (packages.length === 0) return []

      const payload = JSON.stringify(
        packages.map((pkg) => ({ name: pkg.name, version: pkg.version })),
      )
      const childEnv: Record<string, string | undefined> = { ...process.env, ...options.env }
      const proc = Bun.spawn(buildBloodArgs(binaryPath, options), {
        stdin: new TextEncoder().encode(payload),
        stdout: "pipe",
        stderr: "pipe",
        env: childEnv,
      })

      const [stdout, stderr, exitCode] = await Promise.all([
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
        proc.exited,
      ])

      if (stderr.trim().length > 0) process.stderr.write(stderr)

      if (exitCode !== 0) {
        const message = stderr.trim() || `bun-scan-blood exited with code ${exitCode}`
        if (isStrictMode(options, childEnv)) throw new Error(message)
        return []
      }

      const raw: unknown = JSON.parse(stdout.trim() || "[]")
      return parseBloodAdvisories(raw)
    },
  }
}

export const scanner: Bun.Security.Scanner = createBloodScanner()
