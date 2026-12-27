import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { createMultiSourceScanner } from "../../../packages/scanner/src/sources/multi.ts"
import { createNpmSource } from "../../../packages/source-npm/src/index.ts"
import { createOSVSource } from "../../../packages/source-osv/src/index.ts"
import { array, object, optional, record, string } from "../../../packages/validate/src/index.ts"
import { createBloodScanner } from "./scanner.ts"

const SingleQuerySchema = object({
  package: optional(object({ name: string() })),
  page_token: optional(string()),
})

const BatchQuerySchema = object({
  queries: array(SingleQuerySchema),
})

const NpmRequestSchema = record(array(string()))

interface NormalizedResult {
  package: string
  level: "fatal" | "warn"
  url: string | null
}

function normalize(advisories: Bun.Security.Advisory[]): NormalizedResult[] {
  return advisories
    .map((a) => ({ package: a.package, level: a.level, url: a.url ?? null }))
    .toSorted(
      (a, b) =>
        a.package.localeCompare(b.package) ||
        a.level.localeCompare(b.level) ||
        (a.url ?? "").localeCompare(b.url ?? ""),
    )
}

function makePkg(name: string, version: string): Bun.Security.Package {
  return {
    name,
    version,
    requestedRange: version,
    tarball: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
  }
}

let server: ReturnType<typeof Bun.serve>
let baseUrl: string
let failMode: "none" | "osv-500" = "none"
let osvRequestCount = 0
let fixtureDir: string

const OSV_VULNS: Record<string, Record<string, unknown>> = {
  "GHSA-CVSS3-FATAL": {
    id: "GHSA-CVSS3-FATAL",
    summary: "Critical RCE via CVSS 3.1",
    aliases: ["CVE-2026-0001"],
    severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
    references: [
      { type: "WEB", url: "https://example.com/post" },
      { type: "ADVISORY", url: "https://github.com/advisories/GHSA-cvss3-fatal" },
    ],
  },
  "GHSA-CVSS4-FATAL": {
    id: "GHSA-CVSS4-FATAL",
    summary: "High severity via CVSS 4.0 base score despite optional E:U",
    aliases: ["CVE-2026-0002"],
    severity: [
      {
        type: "CVSS_V4",
        score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:H/SC:N/SI:N/SA:N/E:U",
      },
    ],
    references: [{ type: "WEB", url: "https://nvd.nist.gov/vuln/detail/CVE-2026-0002" }],
  },
  "GHSA-LOW-WARN": {
    id: "GHSA-LOW-WARN",
    summary: "Low severity warning",
    aliases: ["CVE-2026-0003"],
    database_specific: { severity: "LOW" },
    references: [{ type: "WEB", url: "https://example.com/low" }],
  },
}

const NPM_BULK_FIXTURE: Record<string, unknown[]> = {
  "alpha-pkg": [
    {
      id: 900001,
      title: "Critical RCE via CVSS 3.1",
      severity: "critical",
      vulnerable_versions: ">=1.0.0 <1.5.0",
      url: "https://github.com/advisories/GHSA-cvss3-fatal",
      cves: ["CVE-2026-0001"],
    },
  ],
  "gamma-pkg": [
    {
      id: 900002,
      title: "npm-only moderate issue",
      severity: "moderate",
      vulnerable_versions: "<2.0.0",
      url: "https://github.com/advisories/GHSA-npm1-only-0001",
      cves: ["CVE-2026-0004"],
    },
    {
      id: 900003,
      title: "Out-of-range old issue",
      severity: "critical",
      vulnerable_versions: "<1.0.0",
      url: "https://github.com/advisories/GHSA-old0-0000-0000",
    },
  ],
}

beforeAll(() => {
  process.env.BUN_SCAN_LOG_LEVEL = "error"
  fixtureDir = mkdtempSync(join(tmpdir(), "bun-scan-diff-"))

  server = Bun.serve({
    port: 0,
    async fetch(req) {
      const url = new URL(req.url)

      if (url.pathname === "/v1/query") {
        osvRequestCount++
        if (failMode === "osv-500") return new Response("boom", { status: 500 })
        const body = SingleQuerySchema.parse(await req.json())
        if (body.package?.name === "alpha-pkg") {
          if (!body.page_token) {
            return Response.json({
              vulns: [OSV_VULNS["GHSA-CVSS3-FATAL"]],
              next_page_token: "page-2",
            })
          }
          return Response.json({ vulns: [OSV_VULNS["GHSA-LOW-WARN"]] })
        }
        return Response.json({})
      }

      if (url.pathname === "/v1/querybatch") {
        osvRequestCount++
        if (failMode === "osv-500") return new Response("boom", { status: 500 })
        const body = BatchQuerySchema.parse(await req.json())
        const results = body.queries.map((q) => {
          if (q.package?.name === "alpha-pkg") {
            if (!q.page_token) {
              return {
                vulns: [{ id: "GHSA-CVSS3-FATAL", modified: "2026-01-01T00:00:00Z" }],
                next_page_token: "batch-p2",
              }
            }
            return {
              vulns: [{ id: "GHSA-LOW-WARN", modified: "2026-01-01T00:00:00Z" }],
            }
          }
          if (q.package?.name === "beta-pkg") {
            return {
              vulns: [{ id: "GHSA-CVSS4-FATAL", modified: "2026-01-01T00:00:00Z" }],
            }
          }
          return {}
        })
        return Response.json({ results })
      }

      if (url.pathname.startsWith("/v1/vulns/")) {
        osvRequestCount++
        if (failMode === "osv-500") return new Response("boom", { status: 500 })
        const id = decodeURIComponent(url.pathname.slice("/v1/vulns/".length))
        const vuln = OSV_VULNS[id]
        if (!vuln) return new Response("not found", { status: 404 })
        return Response.json(vuln)
      }

      if (url.pathname === "/-/npm/v1/security/advisories/bulk") {
        const raw = new Uint8Array(await req.arrayBuffer())
        const encoding = req.headers.get("content-encoding")
        const decoded =
          encoding === "gzip"
            ? new TextDecoder().decode(Bun.gunzipSync(raw))
            : new TextDecoder().decode(raw)
        const parsedJson: unknown = JSON.parse(decoded)
        const requested = NpmRequestSchema.parse(parsedJson)
        const out: Record<string, unknown> = {}
        for (const name of Object.keys(requested)) {
          const entry = NPM_BULK_FIXTURE[name]
          if (entry !== undefined) {
            out[name] = entry
          }
        }
        return Response.json(out)
      }

      return new Response("not found", { status: 404 })
    },
  })

  baseUrl = `http://127.0.0.1:${server.port}`
})

afterAll(async () => {
  await server.stop(true)
  rmSync(fixtureDir, { recursive: true, force: true })
})

describe("Differential parity: TypeScript bun-scan vs Blood native binary", () => {
  test("OSV multi-package batch + pagination + CVSS v3/v4 matches identically", async () => {
    failMode = "none"
    const packages = [
      makePkg("alpha-pkg", "1.2.0"),
      makePkg("beta-pkg", "2.0.0"),
      makePkg("clean-pkg", "3.0.0"),
    ]

    const tsSource = createOSVSource({
      osv: { apiBaseUrl: `${baseUrl}/v1` },
      failOnScannerError: true,
    })
    const bloodScanner = createBloodScanner({
      source: "osv",
      apiUrl: `${baseUrl}/v1`,
      configDir: fixtureDir,
      strict: true,
      maxRetries: 0,
      allowInsecureLocal: true,
    })

    const [tsAdvisories, bloodAdvisories] = await Promise.all([
      tsSource.scan(packages),
      bloodScanner.scan({ packages }),
    ])

    expect(normalize(bloodAdvisories)).toEqual(normalize(tsAdvisories))
    expect(bloodAdvisories).toHaveLength(3)
  })

  test("npm Registry gzipped bulk scan + SemVer range matching matches identically", async () => {
    failMode = "none"
    const packages = [makePkg("alpha-pkg", "1.2.0"), makePkg("gamma-pkg", "1.5.0")]

    const tsSource = createNpmSource({
      npm: { registryUrl: baseUrl },
      failOnScannerError: true,
    })
    const bloodScanner = createBloodScanner({
      source: "npm",
      registryUrl: baseUrl,
      configDir: fixtureDir,
      strict: true,
      maxRetries: 0,
      allowInsecureLocal: true,
    })

    const [tsAdvisories, bloodAdvisories] = await Promise.all([
      tsSource.scan(packages),
      bloodScanner.scan({ packages }),
    ])

    expect(normalize(bloodAdvisories)).toEqual(normalize(tsAdvisories))
    expect(bloodAdvisories).toHaveLength(2)
  })

  test("multi-source both runs OSV + npm and deduplicates overlapping advisories identically", async () => {
    failMode = "none"
    const packages = [
      makePkg("alpha-pkg", "1.2.0"),
      makePkg("beta-pkg", "2.0.0"),
      makePkg("gamma-pkg", "1.5.0"),
    ]

    const tsMulti = createMultiSourceScanner(
      [
        createOSVSource({ osv: { apiBaseUrl: `${baseUrl}/v1` }, failOnScannerError: true }),
        createNpmSource({ npm: { registryUrl: baseUrl }, failOnScannerError: true }),
      ],
      { failOnScannerError: true },
    )
    const bloodScanner = createBloodScanner({
      source: "both",
      apiUrl: `${baseUrl}/v1`,
      registryUrl: baseUrl,
      configDir: fixtureDir,
      strict: true,
      maxRetries: 0,
      allowInsecureLocal: true,
    })

    const [tsAdvisories, bloodAdvisories] = await Promise.all([
      tsMulti.scan(packages),
      bloodScanner.scan({ packages }),
    ])

    expect(normalize(bloodAdvisories)).toEqual(normalize(tsAdvisories))
    expect(bloodAdvisories).toHaveLength(4)
  })

  test("config file ignores and bunReportWarnings=false work through the Bun shim", async () => {
    failMode = "none"
    const cfgDir = mkdtempSync(join(tmpdir(), "bun-scan-cfg-"))
    try {
      writeFileSync(
        join(cfgDir, ".bun-scan.json"),
        JSON.stringify({
          bunReportWarnings: false,
          ignore: ["CVE-2026-0002"],
        }),
      )

      const packages = [makePkg("alpha-pkg", "1.2.0"), makePkg("beta-pkg", "2.0.0")]
      const bloodScanner = createBloodScanner({
        source: "osv",
        apiUrl: `${baseUrl}/v1`,
        configDir: cfgDir,
        strict: true,
        maxRetries: 0,
        allowInsecureLocal: true,
      })

      const advisories = await bloodScanner.scan({ packages })
      expect(advisories).toHaveLength(1)
      expect(advisories[0]?.package).toBe("alpha-pkg")
      expect(advisories[0]?.level).toBe("fatal")
    } finally {
      rmSync(cfgDir, { recursive: true, force: true })
    }
  })

  test("strict mode throws on HTTP 500 while lenient mode returns empty array", async () => {
    failMode = "osv-500"
    const packages = [makePkg("alpha-pkg", "1.2.0")]

    const strictScanner = createBloodScanner({
      source: "osv",
      apiUrl: `${baseUrl}/v1`,
      configDir: fixtureDir,
      strict: true,
      maxRetries: 0,
      allowInsecureLocal: true,
    })
    const lenientScanner = createBloodScanner({
      source: "osv",
      apiUrl: `${baseUrl}/v1`,
      configDir: fixtureDir,
      strict: false,
      maxRetries: 0,
      allowInsecureLocal: true,
    })

    await expect(strictScanner.scan({ packages })).rejects.toThrow()
    expect(await lenientScanner.scan({ packages })).toEqual([])
    failMode = "none"
  })

  test("global SQLite cache serves warm Blood scans with zero OSV HTTP requests", async () => {
    failMode = "none"
    const cacheDir = mkdtempSync(join(tmpdir(), "bun-scan-sqlite-"))
    try {
      const packages = [makePkg("alpha-pkg", "1.2.0"), makePkg("beta-pkg", "2.0.0")]
      const cachedScanner = createBloodScanner({
        source: "osv",
        apiUrl: `${baseUrl}/v1`,
        configDir: fixtureDir,
        strict: true,
        maxRetries: 0,
        allowInsecureLocal: true,
        env: {
          BUN_SCAN_CACHE: "on",
          BUN_SCAN_CACHE_DIR: cacheDir,
        },
      })

      osvRequestCount = 0
      const cold = await cachedScanner.scan({ packages })
      expect(cold).toHaveLength(3)
      expect(osvRequestCount).toBeGreaterThan(0)

      const countAfterCold = osvRequestCount
      const warm = await cachedScanner.scan({ packages })
      expect(normalize(warm)).toEqual(normalize(cold))
      // Warm scan hit cache-v1.sqlite directly and made ZERO HTTP requests!
      expect(osvRequestCount).toBe(countAfterCold)
    } finally {
      rmSync(cacheDir, { recursive: true, force: true })
    }
  })
})
