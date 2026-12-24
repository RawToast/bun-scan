import { describe, expect } from "bun:test"

import { gen, property } from "@anomaly/tear/pbt"
import { propTest } from "@anomaly/tear/pbt/bun"
import { ValidationError } from "@repo/validate"

import { OSVBatchResponseSchema, OSVVulnerabilitySchema } from "../schema.js"
import { isPackageAffected } from "../semver.js"
import { mapSeverityToLevel } from "../severity.js"

const semverGen = gen
  .tuple(gen.int({ min: 0, max: 5 }), gen.int({ min: 0, max: 5 }), gen.int({ min: 0, max: 5 }))
  .map(([major, minor, patch]) => `${major}.${minor}.${patch}`)

function compareSemver(a: string, b: string): number {
  const partsA = a.split(".").map(Number)
  const partsB = b.split(".").map(Number)
  for (let i = 0; i < 3; i++) {
    const diff = (partsA[i] ?? 0) - (partsB[i] ?? 0)
    if (diff !== 0) return diff
  }
  return 0
}

const fuzzedPayloadGen = gen.recursive<unknown>(
  gen.oneOf(
    gen.constant(null),
    gen.constant(undefined),
    gen.bool(),
    gen.int({ min: -100, max: 100 }),
    gen.float64(),
    gen.string({ maxLength: 16 }),
  ),
  (self) =>
    gen.oneOf(
      gen.array(self, { maxLength: 4 }),
      gen.dictionary(
        gen.oneOf(
          gen.constantFrom("id", "vulns", "results", "next_page_token", "modified", "__proto__"),
          gen.string({ maxLength: 8 }),
        ),
        self,
        { maxLength: 4 },
      ),
    ),
  { maxDepth: 3 },
)

function compareEventVersion(a: string, b: string): number {
  if (a === "0" && b === "0") return 0
  if (a === "0") return -1
  if (b === "0") return 1
  return compareSemver(a, b)
}

type TaggedOsvEvent = { kind: "introduced" | "fixed" | "last_affected"; ver: string }

const OSV_EVENT_KIND_ORDER: Record<TaggedOsvEvent["kind"], number> = {
  fixed: 0,
  introduced: 1,
  last_affected: 2,
}

function tagAndSortOsvEvents(
  events: readonly { introduced?: string; fixed?: string; last_affected?: string }[],
): TaggedOsvEvent[] {
  const tagged: TaggedOsvEvent[] = []
  for (const event of events) {
    if (event.introduced) tagged.push({ kind: "introduced", ver: event.introduced })
    if (event.fixed) tagged.push({ kind: "fixed", ver: event.fixed })
    if (event.last_affected) tagged.push({ kind: "last_affected", ver: event.last_affected })
  }
  return tagged.toSorted(
    (a, b) =>
      compareEventVersion(a.ver, b.ver) ||
      OSV_EVENT_KIND_ORDER[a.kind] - OSV_EVENT_KIND_ORDER[b.kind],
  )
}

/**
 * Reference OSV SEMVER specification oracle:
 * Events may appear in any order and include consecutive introduced/fixed events.
 * A version v is affected iff there is an introduced <= v with no intervening fixed <= v
 * or last_affected < v.
 */
function osvSemverSpecOracle(
  version: string,
  events: readonly { introduced?: string; fixed?: string; last_affected?: string }[],
): boolean {
  let affected = false
  for (const event of tagAndSortOsvEvents(events)) {
    const cmp = event.ver === "0" ? -1 : compareSemver(event.ver, version)
    if (event.kind === "introduced" && cmp <= 0) affected = true
    else if (event.kind === "fixed" && cmp <= 0) affected = false
    else if (event.kind === "last_affected" && cmp < 0) affected = false
  }
  return affected
}

const rawOsvEventGen = gen.oneOf(
  gen.record({ introduced: gen.oneOf(gen.constant("0"), semverGen) }),
  gen.record({ fixed: semverGen }),
  gen.record({ last_affected: semverGen }),
)

describe("@repo/source-osv property tests", () => {
  propTest(
    "isPackageAffected matches OSV SEMVER spec for arbitrary/unsorted event lists",
    { maxRuns: 500 },
    property(
      semverGen,
      gen.array(rawOsvEventGen, { minLength: 1, maxLength: 6 }),
      (version, events) => {
        const expected = osvSemverSpecOracle(version, events)
        const actual = isPackageAffected(
          {
            name: "demo",
            version,
            tarball: "https://example.test/demo.tgz",
            requestedRange: "*",
          },
          {
            package: { name: "demo", ecosystem: "npm" },
            ranges: [{ type: "SEMVER", events }],
          },
        )
        expect(actual).toBe(expected)
      },
    ),
  )

  propTest(
    "isPackageAffected unions overlapping intervals across multiple OSV SEMVER ranges",
    { maxRuns: 500 },
    property(
      semverGen,
      gen.array(
        gen.record({
          low: gen.oneOf(gen.constant("0"), semverGen),
          high: gen.option(semverGen, { nil: undefined }),
          inclusive: gen.bool(),
        }),
        { minLength: 1, maxLength: 3 },
      ),
      (version, rawIntervals) => {
        const intervals = rawIntervals.filter(
          (interval) =>
            interval.high === undefined ||
            interval.low === "0" ||
            (interval.inclusive
              ? compareSemver(interval.low, interval.high) <= 0
              : compareSemver(interval.low, interval.high) < 0),
        )
        if (intervals.length === 0) return

        const ranges = intervals.map((interval) => ({
          type: "SEMVER",
          events: [
            { introduced: interval.low },
            ...(interval.high === undefined
              ? []
              : [interval.inclusive ? { last_affected: interval.high } : { fixed: interval.high }]),
          ],
        }))

        const expectedAffected = intervals.some((interval) => {
          const geLow = interval.low === "0" || compareSemver(version, interval.low) >= 0
          const leHigh =
            interval.high === undefined
              ? true
              : interval.inclusive
                ? compareSemver(version, interval.high) <= 0
                : compareSemver(version, interval.high) < 0
          return geLow && leHigh
        })

        const actual = isPackageAffected(
          {
            name: "demo",
            version,
            tarball: "https://example.test/demo.tgz",
            requestedRange: "*",
          },
          {
            package: { name: "demo", ecosystem: "npm" },
            ranges,
          },
        )

        expect(actual).toBe(expectedAffected)
      },
    ),
  )

  propTest(
    "mapSeverityToLevel never throws and respects fatal severity rules on fuzzed inputs",
    { maxRuns: 500 },
    property(
      gen.option(
        gen.oneOf(
          gen.constantFrom("CRITICAL", "HIGH", "MODERATE", "LOW"),
          gen.string({ maxLength: 12 }),
        ),
        { nil: undefined },
      ),
      gen.array(
        gen.record({
          type: gen.oneOf(
            gen.constantFrom("CVSS_V2", "CVSS_V3", "CVSS_V4", "OTHER"),
            gen.string({ maxLength: 8 }),
          ),
          score: gen.oneOf(
            gen.string({ maxLength: 36 }),
            gen.int({ min: -50, max: 150 }).map((n) => (n / 10).toFixed(1)),
            gen.constantFrom(
              "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
              "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
              "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
              "AV:N/AC:L/Au:N/C:P/I:P/A:P",
              "CVSS:3.1/BROKEN",
              "7.0",
              "6.9",
              "10.0",
              "10.1",
            ),
          ),
        }),
        { maxLength: 4 },
      ),
      (dbSeverity, severities) => {
        const level = mapSeverityToLevel({
          id: "OSV-TEST-1",
          database_specific: dbSeverity !== undefined ? { severity: dbSeverity } : undefined,
          severity: severities,
        })
        expect(["fatal", "warn"]).toContain(level)
        if (dbSeverity === "CRITICAL" || dbSeverity === "HIGH") {
          expect(level).toBe("fatal")
        }
      },
    ),
  )

  propTest(
    "OSV response schemas only emit data or ValidationError on arbitrary payloads",
    { maxRuns: 400 },
    property(fuzzedPayloadGen, (payload) => {
      for (const schema of [OSVVulnerabilitySchema, OSVBatchResponseSchema]) {
        const result = schema.safeParse(payload)
        if (!result.success) {
          expect(result.error).toBeInstanceOf(ValidationError)
        }
      }
    }),
  )
})
