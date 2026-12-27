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
    const level = item.level
    const pkg = item.package
    const message = item.message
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

/**
 * Create a `Bun.Security.Scanner` backed by the native Blood binary over JSON stdio.
 */
export function createBloodScanner(options: BloodShimOptions = {}): Bun.Security.Scanner {
  const binaryPath = options.binaryPath ?? Bun.env.BUN_SCAN_BLOOD_BIN ?? DEFAULT_BIN

  return {
    version: "1",

    async scan({ packages }): Promise<Bun.Security.Advisory[]> {
      if (packages.length === 0) return []

      const args = [binaryPath, "stdin"]
      if (options.configDir) args.push("--config-dir", options.configDir)
      if (options.source) args.push("--source", options.source)
      if (options.apiUrl) args.push("--api-url", options.apiUrl)
      if (options.registryUrl) args.push("--registry", options.registryUrl)
      if (options.strict) args.push("--strict")
      if (options.noBatch) args.push("--no-batch")
      if (options.maxRetries !== undefined) args.push("--max-retries", String(options.maxRetries))
      if (options.allowInsecureLocal) args.push("--allow-insecure-local")

      const payload = JSON.stringify(
        packages.map((pkg) => ({ name: pkg.name, version: pkg.version })),
      )
      const childEnv: Record<string, string | undefined> = { ...process.env, ...options.env }

      const proc = Bun.spawn(args, {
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

      if (stderr.trim().length > 0) {
        process.stderr.write(stderr)
      }

      const failStrict =
        options.strict === true ||
        (childEnv.BUN_SCAN_FAIL_ON_SCANNER_ERROR?.toLowerCase() ?? "") === "true"

      if (exitCode !== 0) {
        const message = stderr.trim() || `bun-scan-blood exited with code ${exitCode}`
        if (failStrict) throw new Error(message)
        return []
      }

      const raw: unknown = JSON.parse(stdout.trim() || "[]")
      return parseBloodAdvisories(raw)
    },
  }
}

export const scanner: Bun.Security.Scanner = createBloodScanner()
