import { describe, expect } from "bun:test"

import { gen, property } from "@anomaly/tear/pbt"
import { propTest } from "@anomaly/tear/pbt/bun"
import type { SecurityAdvisory, VulnerabilitySource } from "@repo/core"

import { createMultiSourceScanner } from "../sources/multi.js"

const pkgNameGen = gen.constantFrom("pkg-a", "pkg-b")
const vulnIdGen = gen.constantFrom("CVE-1", "CVE-2", "CVE-3", "GHSA-1", "GHSA-2", "GHSA-3")

const advisoryGen = gen.record({
  id: vulnIdGen,
  package: pkgNameGen,
  level: gen.constantFrom("warn" as const, "fatal" as const),
  aliases: gen.uniqueArray(vulnIdGen, { maxLength: 3 }),
})

function toSecurityAdvisory(raw: {
  id: string
  package: string
  level: "warn" | "fatal"
  aliases: string[]
}): SecurityAdvisory {
  return {
    id: raw.id,
    message: raw.id,
    level: raw.level,
    package: raw.package,
    url: null,
    description: null,
    aliases: raw.aliases.filter((alias) => alias !== raw.id),
  }
}

interface EquivalenceComponent {
  pkg: string
  ids: Set<string>
  hasFatal: boolean
}

function mergeComponent(target: EquivalenceComponent, source: EquivalenceComponent): void {
  for (const id of source.ids) target.ids.add(id)
  target.hasFatal = target.hasFatal || source.hasFatal
}

function componentsOverlap(a: EquivalenceComponent, b: EquivalenceComponent): boolean {
  return a.pkg === b.pkg && [...a.ids].some((id) => b.ids.has(id))
}

/** Reference oracle: connected components of advisories sharing any ID/alias per package. */
function referenceComponents(advisories: SecurityAdvisory[]): EquivalenceComponent[] {
  let components: EquivalenceComponent[] = []
  for (const adv of advisories) {
    const incoming: EquivalenceComponent = {
      pkg: adv.package,
      ids: new Set([adv.id, ...adv.aliases]),
      hasFatal: adv.level === "fatal",
    }
    const remaining: EquivalenceComponent[] = []
    for (const existing of components) {
      if (componentsOverlap(incoming, existing)) mergeComponent(incoming, existing)
      else remaining.push(existing)
    }
    remaining.push(incoming)
    components = remaining
  }
  return components
}

describe("MultiSourceScanner property tests", () => {
  propTest(
    "deduplication is transitive, order-independent, and preserves fatal severity",
    { maxRuns: 400 },
    property(gen.array(advisoryGen, { maxLength: 8 }), async (rawAdvisories) => {
      const advisories = rawAdvisories.map(toSecurityAdvisory)
      const forwardSource: VulnerabilitySource = {
        name: "forward",
        scan: () => Promise.resolve(advisories),
      }
      const reverseSource: VulnerabilitySource = {
        name: "reverse",
        scan: () => Promise.resolve(advisories.toReversed()),
      }

      const forward = await createMultiSourceScanner([forwardSource]).scan([])
      const reversed = await createMultiSourceScanner([reverseSource]).scan([])

      const expected = referenceComponents(advisories)
      expect(forward).toHaveLength(expected.length)
      expect(reversed).toHaveLength(expected.length)

      for (const component of expected) {
        const matchingForward = forward.filter(
          (advisory) =>
            advisory.package === component.pkg &&
            [advisory.id, ...advisory.aliases].some((id) => component.ids.has(id)),
        )
        const matchingReverse = reversed.filter(
          (advisory) =>
            advisory.package === component.pkg &&
            [advisory.id, ...advisory.aliases].some((id) => component.ids.has(id)),
        )

        expect(matchingForward).toHaveLength(1)
        expect(matchingReverse).toHaveLength(1)

        const expectedLevel = component.hasFatal ? "fatal" : "warn"
        expect(matchingForward[0]?.level).toBe(expectedLevel)
        expect(matchingReverse[0]?.level).toBe(expectedLevel)
      }
    }),
  )
})
