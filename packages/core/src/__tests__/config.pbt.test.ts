import { afterEach, describe, expect } from "bun:test"

import { gen, property } from "@anomaly/tear/pbt"
import { propTest } from "@anomaly/tear/pbt/bun"

import { compileIgnoreConfig, loadConfig, shouldIgnoreVulnerability } from "../config.js"
import { ENV } from "../constants.js"

const envKeysToReset = [
  ENV.TIMEOUT_MS,
  ENV.LOG_LEVEL,
  ENV.DISABLE_BATCH,
  ENV.FAIL_ON_SCANNER_ERROR,
  "NPM_SCANNER_TIMEOUT_MS",
] as const

const trickyTimeoutStrings = gen.oneOf(
  gen.constantFrom("", "   ", "0", "-1", "-500", "NaN", "Infinity", "-Infinity", "1000", "30000"),
  gen.int({ min: -1000, max: 100_000 }).map(String),
  gen.string({ maxLength: 12 }),
)

const dateUntilGen = gen.oneOf(
  gen.constant(undefined),
  gen.constant("2020-01-01T00:00:00Z"),
  gen.constant("2099-01-01T00:00:00Z"),
  gen.constant("not-a-valid-date"),
  gen.constant("2025-13-45"),
  gen.string({ maxLength: 16 }),
)

function restoreEnv(snapshot: Map<string, string | undefined>): void {
  for (const [key, value] of snapshot) {
    if (value === undefined) delete Bun.env[key]
    else Bun.env[key] = value
  }
}

describe("config property tests", () => {
  const savedEnv = new Map<string, string | undefined>()

  afterEach(() => {
    restoreEnv(savedEnv)
    savedEnv.clear()
  })

  propTest(
    "loadConfig always produces positive finite timeouts regardless of env var values",
    { maxRuns: 200 },
    property(trickyTimeoutStrings, trickyTimeoutStrings, async (osvTimeout, npmTimeout) => {
      for (const key of envKeysToReset) {
        if (!savedEnv.has(key)) savedEnv.set(key, Bun.env[key])
      }
      Bun.env[ENV.TIMEOUT_MS] = osvTimeout
      Bun.env["NPM_SCANNER_TIMEOUT_MS"] = npmTimeout

      const config = await loadConfig()
      const resolvedOsv = config.osv?.timeoutMs
      const resolvedNpm = config.npm?.timeoutMs

      expect(typeof resolvedOsv).toBe("number")
      expect(Number.isFinite(resolvedOsv)).toBe(true)
      expect(resolvedOsv).toBeGreaterThan(0)

      expect(typeof resolvedNpm).toBe("number")
      expect(Number.isFinite(resolvedNpm)).toBe(true)
      expect(resolvedNpm).toBeGreaterThan(0)
    }),
  )

  propTest(
    "shouldIgnoreVulnerability treats malformed until dates as not actively suppressing",
    { maxRuns: 200 },
    property(
      gen.constantFrom("CVE-1", "CVE-2", "GHSA-1"),
      gen.uniqueArray(gen.constantFrom("CVE-1", "CVE-2", "GHSA-1"), { maxLength: 2 }),
      dateUntilGen,
      (vulnId, aliases, until) => {
        const compiled = compileIgnoreConfig({
          packages: {
            "pkg-a": {
              vulnerabilities: ["CVE-1"],
              ...(until !== undefined ? { until } : {}),
            },
          },
        })

        const result = shouldIgnoreVulnerability(vulnId, aliases, "pkg-a", compiled)
        const matchesId = vulnId === "CVE-1" || aliases.includes("CVE-1")
        if (!matchesId) {
          expect(result.ignored).toBe(false)
          return
        }

        if (until === undefined) {
          expect(result.ignored).toBe(true)
          return
        }

        const parsedTime = new Date(until).getTime()
        const isValidFuture = Number.isFinite(parsedTime) && parsedTime >= Date.now()
        expect(result.ignored).toBe(isValidFuture)
      },
    ),
  )
})
