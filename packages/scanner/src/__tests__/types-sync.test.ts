import { describe, expect, test } from "bun:test"

import type * as PublishedTypes from "../../types/index.js"
import * as scannerExports from "../index.js"

// Compile-time checks verifying src/index.ts stays assignable to hand-written types/index.d.ts
// Generic conditional signatures are required to compare types for exact equality.
type Equal<A, B> =
  // oxlint-disable-next-line typescript/no-unnecessary-type-parameters
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false
type Assert<T extends true> = T

type _CheckConfig = Assert<Equal<scannerExports.Config, PublishedTypes.Config>>
type _CheckIgnoreConfig = Assert<Equal<scannerExports.IgnoreConfig, PublishedTypes.IgnoreConfig>>
type _CheckIgnorePackageRule = Assert<
  Equal<scannerExports.IgnorePackageRule, PublishedTypes.IgnorePackageRule>
>
type _CheckOsvConfig = Assert<Equal<scannerExports.OsvConfig, PublishedTypes.OsvConfig>>
type _CheckNpmConfig = Assert<Equal<scannerExports.NpmConfig, PublishedTypes.NpmConfig>>
const scannerSync: typeof PublishedTypes.scanner = scannerExports.scanner

/**
 * This test ensures the hand-written types/index.d.ts stays in sync
 * with the actual exports from src/index.ts
 *
 * If this test fails, update types/index.d.ts to match the new exports
 */
describe("Types Sync", () => {
  // List of all exports that should be in types/index.d.ts
  const expectedExports = [
    // Core values
    "DEFAULT_SOURCE",
    "DEFAULT_RETRY_CONFIG",
    "logger",
    "scanner",

    // Core functions
    "loadConfig",
    "compileIgnoreConfig",
    "shouldIgnoreVulnerability",
    "createLogger",
    "withRetry",

    // Source factories
    "createOSVSource",
    "createNpmSource",
    "createSource",
    "createSources",
    "createMultiSourceScanner",

    "CONFIG_DEFAULTS",
  ]

  test("all expected exports exist in scanner module", () => {
    const actualExports = Object.keys(scannerExports)

    for (const exportName of expectedExports) {
      expect(actualExports).toContain(exportName)
    }
  })

  test("no unexpected exports in scanner module", () => {
    const actualExports = Object.keys(scannerExports)

    // These are the only exports we expect
    // If new exports are added, add them to expectedExports AND types/index.d.ts
    for (const exportName of actualExports) {
      expect(expectedExports).toContain(exportName)
    }
  })

  test("scanner has correct interface", () => {
    expect(scannerSync).toBe(scannerExports.scanner)
    expect(scannerExports.scanner).toBeDefined()
    expect(scannerExports.scanner.version).toBe("1")
    expect(typeof scannerExports.scanner.scan).toBe("function")
  })

  test("factory functions are callable", () => {
    expect(typeof scannerExports.createOSVSource).toBe("function")
    expect(typeof scannerExports.createNpmSource).toBe("function")
    expect(typeof scannerExports.createSource).toBe("function")
    expect(typeof scannerExports.createSources).toBe("function")
    expect(typeof scannerExports.createMultiSourceScanner).toBe("function")
  })

  test("config functions are callable", () => {
    expect(typeof scannerExports.loadConfig).toBe("function")
    expect(typeof scannerExports.compileIgnoreConfig).toBe("function")
    expect(typeof scannerExports.shouldIgnoreVulnerability).toBe("function")
  })

  test("logger is properly exported", () => {
    expect(scannerExports.logger).toBeDefined()
    expect(typeof scannerExports.logger.debug).toBe("function")
    expect(typeof scannerExports.logger.info).toBe("function")
    expect(typeof scannerExports.logger.warn).toBe("function")
    expect(typeof scannerExports.logger.error).toBe("function")
  })
})
