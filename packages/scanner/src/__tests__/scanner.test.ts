import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, spyOn, test } from "bun:test"
import { mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { logger, resetSleep, setSleep } from "@repo/core"
import { OSVBatchQuerySchema, OSVQuerySchema } from "@repo/source-osv"
import type { OSVQuery, OSVVulnerability } from "@repo/source-osv"
import { scanner } from ".."

const ENV_VAR = "BUN_SCAN_FAIL_ON_SCANNER_ERROR"

/**
 * Helper to clean up config files for test filesystem isolation
 */
async function cleanupConfigFiles(): Promise<void> {
  const files = [".bun-scan.json", ".bun-scan.config.json"]
  for (const file of files) {
    const f = Bun.file(file)
    if (await f.exists()) {
      const { unlink } = await import("node:fs/promises")
      await unlink(file).catch(() => {})
    }
  }
}

describe("Scanner", () => {
  let originalEnvValue: string | undefined
  let server: Bun.Server<undefined>
  let testDirectory: string
  const originalDirectory = process.cwd()
  let failRequests = false
  let queries: OSVQuery[] = []
  const fixtures = new Map<string, OSVVulnerability>(
    ["test-package@1.0.0", "lodash@4.17.20", "express@4.18.0", "axios@1.5.0"].map((key) => [
      key,
      {
        id: `fixture-${key}`,
        summary: `Vulnerability in ${key}`,
        modified: "2026-01-01T00:00:00Z",
        database_specific: { severity: "HIGH" },
      },
    ]),
  )

  function findVulnerabilities(query: OSVQuery): OSVVulnerability[] {
    queries.push(query)
    const vulnerability = fixtures.get(`${query.package?.name}@${query.version}`)
    return vulnerability ? [vulnerability] : []
  }

  beforeAll(async () => {
    testDirectory = await mkdtemp(join(tmpdir(), "bun-scan-scanner-test-"))
    process.chdir(testDirectory)
    server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        if (failRequests) return new Response("fixture query failure", { status: 400 })
        const path = new URL(request.url).pathname
        if (path === "/query") {
          const query = OSVQuerySchema.parse(await request.json())
          return Response.json({ vulns: findVulnerabilities(query) })
        }
        if (path === "/querybatch") {
          const batch = OSVBatchQuerySchema.parse(await request.json())
          return Response.json({
            results: batch.queries.map((query) => ({
              vulns: findVulnerabilities(query).map(({ id, modified }) => ({ id, modified })),
            })),
          })
        }
        if (path.startsWith("/vulns/")) {
          const id = decodeURIComponent(path.slice("/vulns/".length))
          const vulnerability = [...fixtures.values()].find((vuln) => vuln.id === id)
          if (vulnerability) return Response.json(vulnerability)
        }
        return new Response("unknown fixture request", { status: 404 })
      },
    })
  })

  afterAll(async () => {
    await server.stop(true)
    process.chdir(originalDirectory)
    await rm(testDirectory, { recursive: true, force: true })
  })

  beforeEach(async () => {
    // Snapshot the original env value for test isolation
    originalEnvValue = Bun.env[ENV_VAR]
    delete Bun.env[ENV_VAR]
    // Ensure filesystem isolation - remove any ambient config files
    await cleanupConfigFiles()
    failRequests = false
    queries = []
    await Bun.write(
      ".bun-scan.json",
      JSON.stringify({
        source: "osv",
        osv: {
          apiBaseUrl: server.url.href.replace(/\/$/, ""),
          disableBatch: false,
          timeoutMs: 1000,
        },
      }),
    )
  })

  afterEach(async () => {
    // Restore the original env value instead of just deleting
    if (originalEnvValue === undefined) {
      delete Bun.env[ENV_VAR]
    } else {
      Bun.env[ENV_VAR] = originalEnvValue
    }
    await cleanupConfigFiles()
  })

  describe("Interface Compliance", () => {
    test("implements Bun.Security.Scanner interface", () => {
      expect(scanner).toBeDefined()
      expect(scanner.version).toBeDefined()
      expect(scanner.scan).toBeDefined()
    })

    test("has correct version", () => {
      expect(scanner.version).toBe("1")
    })

    test("scan is a function", () => {
      expect(typeof scanner.scan).toBe("function")
    })

    test("scan accepts packages parameter", () => {
      expect(scanner.scan.length).toBe(1)
    })
  })

  test("logs warnings and only returns fatal advisories when bunReportWarnings is false", async () => {
    await Bun.write(
      ".bun-scan.json",
      JSON.stringify({
        bunReportWarnings: false,
        osv: { apiBaseUrl: server.url.origin, disableBatch: false },
      }),
    )
    fixtures.set("warning@1.0.0", {
      id: "fixture-warning",
      summary: "Review this package",
      modified: "2026-01-01T00:00:00Z",
      references: [{ type: "ADVISORY", url: "https://example.org/advisory" }],
    })
    const warn = spyOn(logger, "warn")
    try {
      const packages = ["warning", "test-package"].map((name) => ({
        name,
        version: "1.0.0",
        requestedRange: "1.0.0",
        tarball: "",
      }))
      const result = await scanner.scan({ packages })
      expect(result.map((advisory) => advisory.package)).toEqual(["test-package"])
      expect(warn).toHaveBeenCalledWith(
        "[ADVISORY] warning: Review this package: https://example.org/advisory",
      )
    } finally {
      warn.mockRestore()
      fixtures.delete("warning@1.0.0")
    }
  })

  describe("Input Validation", () => {
    test("handles empty package list", async () => {
      const result = await scanner.scan({ packages: [] })

      expect(Array.isArray(result)).toBe(true)
      expect(result.length).toBe(0)
    })

    test("handles single package", async () => {
      const packages: Bun.Security.Package[] = [
        {
          name: "safe-package",
          version: "1.0.0",
          requestedRange: "^1.0.0",
          tarball: "https://registry.npmjs.org/safe-package/-/safe-package-1.0.0.tgz",
        },
      ]

      const result = await scanner.scan({ packages })

      expect(result).toEqual([])
      expect(queries.map((query) => query.package?.name)).toEqual(["safe-package"])
    })

    test("returns array of security advisories", async () => {
      const packages: Bun.Security.Package[] = [
        {
          name: "test-package",
          version: "1.0.0",
          requestedRange: "^1.0.0",
          tarball: "https://registry.npmjs.org/test-package/-/test-package-1.0.0.tgz",
        },
      ]

      const result = await scanner.scan({ packages })

      expect(result.map((advisory) => advisory.id)).toEqual(["fixture-test-package@1.0.0"])

      // Each advisory should have required fields
      for (const advisory of result) {
        expect(advisory).toHaveProperty("id")
        expect(advisory).toHaveProperty("message")
        expect(advisory).toHaveProperty("level")
        expect(["fatal", "warn"]).toContain(advisory.level)
      }
    })
  })

  describe("Package Deduplication", () => {
    test("handles duplicate packages", async () => {
      const packages: Bun.Security.Package[] = [
        {
          name: "lodash",
          version: "4.17.21",
          requestedRange: "^4.0.0",
          tarball: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
        },
        {
          name: "lodash",
          version: "4.17.21",
          requestedRange: "^4.17.0",
          tarball: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
        },
      ]

      const result = await scanner.scan({ packages })

      expect(result).toEqual([])
      expect(queries.map((query) => [query.package?.name, query.version])).toEqual([
        ["lodash", "4.17.21"],
      ])
    })

    test("handles different versions of same package", async () => {
      const packages: Bun.Security.Package[] = [
        {
          name: "lodash",
          version: "4.17.20",
          requestedRange: "^4.0.0",
          tarball: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
        },
        {
          name: "lodash",
          version: "4.17.21",
          requestedRange: "^4.0.0",
          tarball: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
        },
      ]

      const result = await scanner.scan({ packages })

      expect(result.map((advisory) => advisory.id)).toEqual(["fixture-lodash@4.17.20"])
      expect(queries.map((query) => query.version)).toEqual(["4.17.20", "4.17.21"])
    })
  })

  describe("Multiple Packages", () => {
    test("scans multiple different packages", async () => {
      const packages: Bun.Security.Package[] = [
        {
          name: "express",
          version: "4.18.0",
          requestedRange: "^4.0.0",
          tarball: "https://registry.npmjs.org/express/-/express-4.18.0.tgz",
        },
        {
          name: "lodash",
          version: "4.17.21",
          requestedRange: "^4.0.0",
          tarball: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
        },
        {
          name: "axios",
          version: "1.5.0",
          requestedRange: "^1.0.0",
          tarball: "https://registry.npmjs.org/axios/-/axios-1.5.0.tgz",
        },
      ]

      const result = await scanner.scan({ packages })

      expect(result.map(({ id, package: name, level }) => ({ id, package: name, level }))).toEqual([
        { id: "fixture-express@4.18.0", package: "express", level: "fatal" },
        { id: "fixture-axios@1.5.0", package: "axios", level: "fatal" },
      ])
      expect(queries.map((query) => query.package?.name)).toEqual(["express", "lodash", "axios"])
    })

    test("handles large package list", async () => {
      const packages: Bun.Security.Package[] = []

      for (let i = 0; i < 50; i++) {
        packages.push({
          name: `package-${i}`,
          version: "1.0.0",
          requestedRange: "^1.0.0",
          tarball: `https://registry.npmjs.org/package-${i}/-/package-${i}-1.0.0.tgz`,
        })
      }

      const result = await scanner.scan({ packages })

      expect(result).toEqual([])
      expect(queries).toHaveLength(50)
    })
  })

  describe("Fail-Safe Behavior", () => {
    beforeEach(() => {
      failRequests = true
    })

    test("returns empty array on error (fail-safe)", async () => {
      const packages: Bun.Security.Package[] = [
        {
          name: "test",
          version: "1.0.0",
          requestedRange: "^1.0.0",
          tarball: "https://registry.npmjs.org/test/-/test-1.0.0.tgz",
        },
      ]

      const result = await scanner.scan({ packages })

      expect(result).toEqual([])
    })

    test("does not throw on query errors in lenient mode", async () => {
      const packages: Bun.Security.Package[] = [
        {
          name: "any-package",
          version: "1.0.0",
          requestedRange: "^1.0.0",
          tarball: "https://registry.npmjs.org/any-package/-/any-package-1.0.0.tgz",
        },
      ]

      await expect(scanner.scan({ packages })).resolves.toEqual([])
    })
  })

  describe("Advisory Structure", () => {
    test("advisories have required fields", async () => {
      const packages: Bun.Security.Package[] = [
        {
          name: "test-package",
          version: "1.0.0",
          requestedRange: "^1.0.0",
          tarball: "https://registry.npmjs.org/test-package/-/test-package-1.0.0.tgz",
        },
      ]

      const result = await scanner.scan({ packages })

      expect(result).toHaveLength(1)
      for (const advisory of result) {
        // Required fields per SecurityAdvisory (extends Bun.Security.Advisory)
        expect(typeof advisory.id).toBe("string")
        expect(typeof advisory.message).toBe("string")
        expect(["fatal", "warn"]).toContain(advisory.level)

        // Optional fields
        if (advisory.url) {
          expect(typeof advisory.url).toBe("string")
        }
      }
    })

    test("advisory IDs are unique", async () => {
      const packages: Bun.Security.Package[] = [
        {
          name: "lodash",
          version: "4.17.20",
          requestedRange: "^4.0.0",
          tarball: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
        },
      ]

      const result = await scanner.scan({ packages })

      const ids = result.map((advisory) => advisory.id)
      const uniqueIds = [...new Set(ids)]

      expect(ids).toEqual(["fixture-lodash@4.17.20"])
      expect(ids.length).toBe(uniqueIds.length)
    })
  })

  describe("Edge Cases", () => {
    test("handles package with unusual characters in name", async () => {
      const packages: Bun.Security.Package[] = [
        {
          name: "@scope/package-name",
          version: "1.0.0",
          requestedRange: "^1.0.0",
          tarball: "https://registry.npmjs.org/@scope/package-name/-/package-name-1.0.0.tgz",
        },
      ]

      const result = await scanner.scan({ packages })

      expect(result).toEqual([])
      expect(queries.map((query) => [query.package?.name, query.version])).toEqual(
        packages.map((pkg) => [pkg.name, pkg.version]),
      )
    })

    test("handles pre-release versions", async () => {
      const packages: Bun.Security.Package[] = [
        {
          name: "package",
          version: "1.0.0-beta.1",
          requestedRange: "^1.0.0-beta",
          tarball: "https://registry.npmjs.org/package/-/package-1.0.0-beta.1.tgz",
        },
      ]

      const result = await scanner.scan({ packages })

      expect(result).toEqual([])
      expect(queries.map((query) => [query.package?.name, query.version])).toEqual(
        packages.map((pkg) => [pkg.name, pkg.version]),
      )
    })

    test("handles version with build metadata", async () => {
      const packages: Bun.Security.Package[] = [
        {
          name: "package",
          version: "1.0.0+build.123",
          requestedRange: "^1.0.0",
          tarball: "https://registry.npmjs.org/package/-/package-1.0.0+build.123.tgz",
        },
      ]

      const result = await scanner.scan({ packages })

      expect(result).toEqual([])
      expect(queries.map((query) => [query.package?.name, query.version])).toEqual(
        packages.map((pkg) => [pkg.name, pkg.version]),
      )
    })
  })

  describe("Performance", () => {
    test("completes within reasonable time for small package list", async () => {
      const packages: Bun.Security.Package[] = [
        {
          name: "express",
          version: "4.18.0",
          requestedRange: "^4.0.0",
          tarball: "https://registry.npmjs.org/express/-/express-4.18.0.tgz",
        },
      ]

      const start = Date.now()
      await scanner.scan({ packages })
      const duration = Date.now() - start

      // Should complete within 30 seconds
      expect(duration).toBeLessThan(30000)
    }, 35000) // 35 second timeout for this test
  })

  describe("failOnScannerError behavior", () => {
    beforeAll(() => setSleep(() => Promise.resolve()))
    afterAll(() => resetSleep())

    test("re-throws scanner errors when failOnScannerError is true in config", async () => {
      await Bun.write(
        ".bun-scan.json",
        JSON.stringify({
          failOnScannerError: true,
          source: "npm",
          npm: { registryUrl: "http://127.0.0.1:1", timeoutMs: 1000 },
        }),
      )

      const packages: Bun.Security.Package[] = [
        {
          name: "test-pkg",
          version: "1.0.0",
          requestedRange: "^1.0.0",
          tarball: "https://registry.npmjs.org/test-pkg/-/test-pkg-1.0.0.tgz",
        },
      ]

      await expect(scanner.scan({ packages })).rejects.toThrow()
    }, 5000)

    test("re-throws scanner errors when env var is set", async () => {
      Bun.env[ENV_VAR] = "true"
      await Bun.write(
        ".bun-scan.json",
        JSON.stringify({
          source: "npm",
          npm: { registryUrl: "http://127.0.0.1:1", timeoutMs: 1000 },
        }),
      )

      const packages: Bun.Security.Package[] = [
        {
          name: "test-pkg",
          version: "1.0.0",
          requestedRange: "^1.0.0",
          tarball: "https://registry.npmjs.org/test-pkg/-/test-pkg-1.0.0.tgz",
        },
      ]

      await expect(scanner.scan({ packages })).rejects.toThrow()
    }, 5000)

    test("does not throw when failOnScannerError is false (default)", async () => {
      await Bun.write(
        ".bun-scan.json",
        JSON.stringify({
          source: "npm",
          npm: { registryUrl: "http://127.0.0.1:1", timeoutMs: 1000 },
        }),
      )

      const packages: Bun.Security.Package[] = [
        {
          name: "test-pkg",
          version: "1.0.0",
          requestedRange: "^1.0.0",
          tarball: "https://registry.npmjs.org/test-pkg/-/test-pkg-1.0.0.tgz",
        },
      ]

      const result = await scanner.scan({ packages })
      expect(result).toEqual([])
    }, 5000)

    test("re-throws on malformed config when env var is set (bootstrap path)", async () => {
      Bun.env[ENV_VAR] = "true"
      await Bun.write(".bun-scan.json", "{ invalid json")

      const packages: Bun.Security.Package[] = [
        {
          name: "test-pkg",
          version: "1.0.0",
          requestedRange: "^1.0.0",
          tarball: "https://registry.npmjs.org/test-pkg/-/test-pkg-1.0.0.tgz",
        },
      ]

      await expect(scanner.scan({ packages })).rejects.toThrow(/failed to load config/)
    })

    test("env var overrides config file when they disagree (config=false, env=true)", async () => {
      // Config file says: failOnScannerError = false
      // Env var says: BUN_SCAN_FAIL_ON_SCANNER_ERROR = true
      // Env should win - scanner should throw
      await Bun.write(
        ".bun-scan.json",
        JSON.stringify({
          failOnScannerError: false,
          source: "npm",
          npm: { registryUrl: "http://127.0.0.1:1", timeoutMs: 1000 },
        }),
      )
      Bun.env[ENV_VAR] = "true"

      const packages: Bun.Security.Package[] = [
        {
          name: "test-pkg",
          version: "1.0.0",
          requestedRange: "^1.0.0",
          tarball: "https://registry.npmjs.org/test-pkg/-/test-pkg-1.0.0.tgz",
        },
      ]

      // Env wins: scanner should throw because env=true overrides config=false
      await expect(scanner.scan({ packages })).rejects.toThrow()
    }, 5000)
  })
})
