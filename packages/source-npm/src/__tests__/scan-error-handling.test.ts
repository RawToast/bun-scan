import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test"
import { logger } from "@repo/core"
import * as clientModule from "../client.js"
import { createNpmSource } from "../index.js"

const makePackage = (name: string, version: string): Bun.Security.Package => ({
  name,
  version,
  tarball: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
  requestedRange: "*",
})

describe("NpmSource scan error handling", () => {
  let originalLogLevel: string | undefined

  beforeEach(() => {
    originalLogLevel = Bun.env.BUN_SCAN_LOG_LEVEL
    Bun.env.BUN_SCAN_LOG_LEVEL = "error"
  })

  afterEach(() => {
    if (originalLogLevel === undefined) {
      delete Bun.env.BUN_SCAN_LOG_LEVEL
    } else {
      Bun.env.BUN_SCAN_LOG_LEVEL = originalLogLevel
    }
  })

  test("returns empty array when queryVulnerabilities throws", async () => {
    const clientSpy = spyOn(clientModule, "createNpmAuditClient").mockReturnValue({
      queryVulnerabilities: async () => {
        throw new Error("npm registry returned 503: Service Unavailable")
      },
    })
    const errorSpy = spyOn(logger, "error").mockImplementation(() => {})

    try {
      const source = createNpmSource({})
      const result = await source.scan([makePackage("left-pad", "1.0.0")])

      expect(result).toEqual([])

      const scanFailure = errorSpy.mock.calls.find(([message]) =>
        String(message).includes("[npm] Scan failed"),
      )
      expect(scanFailure).toBeDefined()
      expect(String(scanFailure?.[0])).toContain("npm registry returned 503: Service Unavailable")
      expect(scanFailure?.[1]).toMatchObject({
        error: "npm registry returned 503: Service Unavailable",
        packageCount: 1,
      })
    } finally {
      clientSpy.mockRestore()
      errorSpy.mockRestore()
    }
  })

  test("returns empty array when queryVulnerabilities throws a non-Error", async () => {
    const clientSpy = spyOn(clientModule, "createNpmAuditClient").mockReturnValue({
      queryVulnerabilities: async () => {
        throw "audit endpoint unavailable"
      },
    })
    const errorSpy = spyOn(logger, "error").mockImplementation(() => {})

    try {
      const source = createNpmSource({})
      const result = await source.scan([
        makePackage("left-pad", "1.0.0"),
        makePackage("ms", "2.0.0"),
      ])

      expect(result).toEqual([])

      const scanFailure = errorSpy.mock.calls.find(([message]) =>
        String(message).includes("[npm] Scan failed"),
      )
      expect(scanFailure).toBeDefined()
      expect(String(scanFailure?.[0])).toContain("audit endpoint unavailable")
      expect(scanFailure?.[1]).toMatchObject({
        error: "audit endpoint unavailable",
        packageCount: 2,
      })
    } finally {
      clientSpy.mockRestore()
      errorSpy.mockRestore()
    }
  })

  test("rethrows when failOnScannerError is true", async () => {
    const clientSpy = spyOn(clientModule, "createNpmAuditClient").mockReturnValue({
      queryVulnerabilities: async () => {
        throw new Error("npm registry returned 503: Service Unavailable")
      },
    })
    const errorSpy = spyOn(logger, "error").mockImplementation(() => {})

    try {
      const source = createNpmSource({ failOnScannerError: true })
      await expect(source.scan([makePackage("left-pad", "1.0.0")])).rejects.toThrow(
        "npm registry returned 503: Service Unavailable",
      )

      const scanFailure = errorSpy.mock.calls.find(([message]) =>
        String(message).includes("[npm] Scan failed"),
      )
      expect(scanFailure).toBeDefined()
    } finally {
      clientSpy.mockRestore()
      errorSpy.mockRestore()
    }
  })
})
