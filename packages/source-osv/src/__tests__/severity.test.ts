import { describe, expect, test } from "bun:test"

import type { OSVVulnerability } from "../schema.js"
import { mapSeverityToLevel } from "../severity.js"

describe("mapSeverityToLevel", () => {
  describe("database_specific.severity", () => {
    test("returns fatal for CRITICAL severity", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-001",
        database_specific: { severity: "CRITICAL" },
      }
      expect(mapSeverityToLevel(vuln)).toBe("fatal")
    })

    test("returns fatal for HIGH severity", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-002",
        database_specific: { severity: "HIGH" },
      }
      expect(mapSeverityToLevel(vuln)).toBe("fatal")
    })

    test("returns warn for MEDIUM severity", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-003",
        database_specific: { severity: "MEDIUM" },
      }
      expect(mapSeverityToLevel(vuln)).toBe("warn")
    })

    test("returns warn for LOW severity", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-004",
        database_specific: { severity: "LOW" },
      }
      expect(mapSeverityToLevel(vuln)).toBe("warn")
    })

    test("returns warn for unknown severity", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-005",
        database_specific: { severity: "UNKNOWN" },
      }
      expect(mapSeverityToLevel(vuln)).toBe("warn")
    })
  })

  describe("CVSS scores", () => {
    test("returns fatal for CVSS score >= 7.0", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-006",
        severity: [{ type: "CVSS_V3", score: "7.5" }],
      }
      expect(mapSeverityToLevel(vuln)).toBe("fatal")
    })

    test("returns warn for CVSS score < 7.0", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-007",
        severity: [{ type: "CVSS_V3", score: "6.9" }],
      }
      expect(mapSeverityToLevel(vuln)).toBe("warn")
    })

    test("returns fatal for exactly 7.0", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-008",
        severity: [{ type: "CVSS_V3", score: "7.0" }],
      }
      expect(mapSeverityToLevel(vuln)).toBe("fatal")
    })

    test("uses highest CVSS score when multiple present", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-009",
        severity: [
          { type: "CVSS_V2", score: "5.0" },
          { type: "CVSS_V3", score: "8.0" },
        ],
      }
      expect(mapSeverityToLevel(vuln)).toBe("fatal")
    })

    test("handles CVSS vector strings", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-010",
        severity: [
          {
            type: "CVSS_V3",
            score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
          },
        ],
      }
      expect(mapSeverityToLevel(vuln)).toBe("fatal")
    })

    test.each([
      ["CVSS_V2", "AV:N/AC:L/Au:N/C:C/I:C/A:C", "fatal"],
      ["CVSS_V2", "AV:L/AC:H/Au:M/C:P/I:N/A:N", "warn"],
      ["CVSS_V3", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "fatal"],
      ["CVSS_V3", "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", "warn"],
      ["CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", "fatal"],
      ["CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", "warn"],
    ] as const)("scores %s vector %s as %s", (type, score, level) => {
      expect(mapSeverityToLevel({ id: "vector", severity: [{ type, score }] })).toBe(level)
    })

    test.each(["/E:U", "/MVC:N/MVI:N/MVA:N"])(
      "uses v4 base severity despite optional metrics %s",
      (optionalMetrics) => {
        const score =
          "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:H/SC:N/SI:N/SA:N" + optionalMetrics
        expect(
          mapSeverityToLevel({ id: "base-score", severity: [{ type: "CVSS_V4", score }] }),
        ).toBe("fatal")
      },
    )

    test("validates optional v4 metrics before calculating base severity", () => {
      const score = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:H/SC:N/SI:N/SA:N/E:invalid"
      expect(
        mapSeverityToLevel({ id: "invalid-optional", severity: [{ type: "CVSS_V4", score }] }),
      ).toBe("warn")
    })

    test.each([
      "9.8garbage",
      "11",
      "Infinity",
      "CVSS:3.1/AV:N/9.8",
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/9.8",
    ])("does not extract a score from malformed input %s", (score) => {
      expect(mapSeverityToLevel({ id: "invalid", severity: [{ type: "CVSS_V3", score }] })).toBe(
        "warn",
      )
    })
  })

  describe("priority", () => {
    test("falls back to CVSS when database_specific is non-fatal", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-011",
        database_specific: { severity: "LOW" },
        severity: [{ type: "CVSS_V3", score: "9.0" }],
      }
      // database_specific.severity is LOW (non-fatal), so we evaluate CVSS
      expect(mapSeverityToLevel(vuln)).toBe("fatal")
    })

    test("database_specific fatal takes precedence over CVSS", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-012",
        database_specific: { severity: "CRITICAL" },
        severity: [{ type: "CVSS_V3", score: "3.0" }],
      }
      // CRITICAL in database_specific returns fatal immediately
      expect(mapSeverityToLevel(vuln)).toBe("fatal")
    })
  })

  describe("defaults", () => {
    test("returns warn when no severity info", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-013",
      }
      expect(mapSeverityToLevel(vuln)).toBe("warn")
    })

    test("returns warn for empty database_specific", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-014",
        database_specific: {},
      }
      expect(mapSeverityToLevel(vuln)).toBe("warn")
    })

    test("returns warn for non-CVSS severity types", () => {
      const vuln: OSVVulnerability = {
        id: "TEST-015",
        severity: [{ type: "OTHER", score: "severe" }],
      }
      expect(mapSeverityToLevel(vuln)).toBe("warn")
    })
  })
})
