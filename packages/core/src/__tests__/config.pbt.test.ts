import { afterEach, describe, expect } from "bun:test"

import { gen, property } from "@anomaly/tear/pbt"
import { propTest } from "@anomaly/tear/pbt/bun"

import {
  compileIgnoreConfig,
  CONFIG_DEFAULTS,
  loadConfig,
  shouldIgnoreVulnerability,
} from "../config.js"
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
  gen.constant("2099-01-01"),
  gen.constant("2099-01-01T00:00:00Z"),
  gen.constant("2099-01-01T12:30:00+09:00"),
  gen.constant("2099-02-31"),
  gen.constant("2099-02-29"),
  gen.constant("2099-04-31T00:00:00Z"),
  gen.constant("2096-02-29T12:00:00Z"),
  gen.constant("02/31/2099"),
  gen.constant("Feb 31 2099"),
  gen.constant("12/31/2099"),
  gen.constant("2099/02/31"),
  gen.constant("not-a-valid-date"),
  gen.constant("2025-13-45"),
  gen.string({ maxLength: 16 }),
)

const ISO_EXPIRY_DATE =
  /^(\d{4})-(\d{2})-(\d{2})(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2}))?$/

function isValidIsoExpiry(raw: string): boolean {
  const match = ISO_EXPIRY_DATE.exec(raw.trim())
  if (!match) return false
  const year = Number(match[1])
  const month = Number(match[2])
  const day = Number(match[3])
  const date = new Date(Date.UTC(year, month - 1, day))
  return (
    date.getUTCFullYear() === year && date.getUTCMonth() + 1 === month && date.getUTCDate() === day
  )
}

function expectedTimeout(raw: string, fallback: number): number {
  const trimmed = raw.trim()
  if (!trimmed) return fallback
  const parsed = Number(trimmed)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback
}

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
      expect(config.osv?.timeoutMs).toBe(expectedTimeout(osvTimeout, CONFIG_DEFAULTS.osv.timeoutMs))
      expect(config.npm?.timeoutMs).toBe(expectedTimeout(npmTimeout, CONFIG_DEFAULTS.npm.timeoutMs))
    }),
  )

  propTest(
    "shouldIgnoreVulnerability treats malformed and impossible calendar until dates as not suppressing",
    { maxRuns: 250 },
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

        const parsedTime = new Date(until.trim()).getTime()
        const isValidFuture =
          isValidIsoExpiry(until) && Number.isFinite(parsedTime) && parsedTime >= Date.now()
        expect(result.ignored).toBe(isValidFuture)
      },
    ),
  )
})
