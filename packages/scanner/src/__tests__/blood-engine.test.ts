import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { existsSync } from "node:fs"
import { mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

import { resolveBloodBinary, selectBloodBinary } from "../blood-engine.js"
import { scanner } from "../scanner.js"

const LOCAL_BLOOD_BIN = resolve(import.meta.dir, "../../../../blood/bun-scan-blood")

describe("Blood engine delegation", () => {
  let origEngine: string | undefined
  let origBin: string | undefined
  let origInsecure: string | undefined
  let origStrict: string | undefined

  beforeEach(() => {
    origEngine = Bun.env["BUN_SCAN_ENGINE"]
    origBin = Bun.env["BUN_SCAN_BLOOD_BIN"]
    origInsecure = Bun.env["BUN_SCAN_ALLOW_INSECURE_LOCAL"]
    origStrict = Bun.env["BUN_SCAN_FAIL_ON_SCANNER_ERROR"]
    delete Bun.env["BUN_SCAN_ENGINE"]
    delete Bun.env["BUN_SCAN_BLOOD_BIN"]
    delete Bun.env["BUN_SCAN_ALLOW_INSECURE_LOCAL"]
    delete Bun.env["BUN_SCAN_FAIL_ON_SCANNER_ERROR"]
  })

  afterEach(() => {
    if (origEngine === undefined) delete Bun.env["BUN_SCAN_ENGINE"]
    else Bun.env["BUN_SCAN_ENGINE"] = origEngine

    if (origBin === undefined) delete Bun.env["BUN_SCAN_BLOOD_BIN"]
    else Bun.env["BUN_SCAN_BLOOD_BIN"] = origBin

    if (origInsecure === undefined) delete Bun.env["BUN_SCAN_ALLOW_INSECURE_LOCAL"]
    else Bun.env["BUN_SCAN_ALLOW_INSECURE_LOCAL"] = origInsecure

    if (origStrict === undefined) delete Bun.env["BUN_SCAN_FAIL_ON_SCANNER_ERROR"]
    else Bun.env["BUN_SCAN_FAIL_ON_SCANNER_ERROR"] = origStrict
  })

  test("BUN_SCAN_ENGINE=ts disables Blood delegation even when binary path is set", () => {
    Bun.env["BUN_SCAN_BLOOD_BIN"] = LOCAL_BLOOD_BIN
    Bun.env["BUN_SCAN_ENGINE"] = "ts"
    expect(selectBloodBinary()).toBeNull()
  })

  test("BUN_SCAN_ENGINE=blood throws when binary is missing", () => {
    Bun.env["BUN_SCAN_BLOOD_BIN"] = "/nonexistent/bun-scan-blood"
    Bun.env["BUN_SCAN_ENGINE"] = "blood"
    expect(resolveBloodBinary()).toBeNull()
    expect(() => selectBloodBinary()).toThrow(/no native Blood binary/)
  })

  test("scanner.scan delegates to Blood binary when available", async () => {
    if (!existsSync(LOCAL_BLOOD_BIN)) {
      return
    }

    const workDir = await mkdtemp(join(tmpdir(), "bun-scan-blood-engine-"))
    const origCwd = process.cwd()
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        const path = new URL(req.url).pathname
        if (path === "/v1/query") {
          return Response.json({
            vulns: [
              {
                id: "GHSA-BLOOD-WIRE-1",
                summary: "Delegated Blood finding",
                database_specific: { severity: "CRITICAL" },
                references: [{ type: "ADVISORY", url: "https://github.com/advisories/GHSA-1" }],
              },
            ],
          })
        }
        return new Response("not found", { status: 404 })
      },
    })

    try {
      process.chdir(workDir)
      await Bun.write(
        join(workDir, ".bun-scan.json"),
        JSON.stringify({
          osv: { apiBaseUrl: `${server.url.origin}/v1` },
        }),
      )
      Bun.env["BUN_SCAN_BLOOD_BIN"] = LOCAL_BLOOD_BIN
      Bun.env["BUN_SCAN_ENGINE"] = "blood"
      Bun.env["BUN_SCAN_ALLOW_INSECURE_LOCAL"] = "true"
      Bun.env["BUN_SCAN_FAIL_ON_SCANNER_ERROR"] = "true"

      const advisories = await scanner.scan({
        packages: [
          {
            name: "demo-pkg",
            version: "1.0.0",
            requestedRange: "1.0.0",
            tarball: "https://registry.npmjs.org/demo-pkg/-/demo-pkg-1.0.0.tgz",
          },
        ],
      })

      expect(advisories).toHaveLength(1)
      expect(advisories[0]?.id).toBe("GHSA-BLOOD-WIRE-1")
      expect(advisories[0]?.level).toBe("fatal")
      expect(advisories[0]?.package).toBe("demo-pkg")
    } finally {
      process.chdir(origCwd)
      await server.stop(true)
      await rm(workDir, { recursive: true, force: true })
    }
  })
})
