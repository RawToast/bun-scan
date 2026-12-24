import { afterEach, beforeEach, describe, expect, spyOn } from "bun:test"

import { gen, property } from "@anomaly/tear/pbt"
import { propTest } from "@anomaly/tear/pbt/bun"
import type { SecurityAdvisory, VulnerabilitySource } from "@repo/core"
import { logger } from "@repo/core"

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

function delayTicks(ticks: number): Promise<void> {
  if (ticks <= 0) return Promise.resolve()
  return Promise.resolve().then(() => delayTicks(ticks - 1))
}

interface SourceBehavior {
  kind: "ok" | "asyncFail" | "syncFail"
  ticks: number
  advisories: Array<{
    id: string
    package: string
    level: "warn" | "fatal"
    aliases: string[]
  }>
}

const sourceBehaviorGen = gen.record({
  kind: gen.constantFrom<"ok" | "asyncFail" | "syncFail">("ok", "asyncFail", "syncFail"),
  ticks: gen.int({ min: 0, max: 3 }),
  advisories: gen.array(advisoryGen, { maxLength: 3 }),
})

function buildMockSource(index: number, behavior: SourceBehavior): VulnerabilitySource {
  const name = `src-${index}`
  if (behavior.kind === "syncFail") {
    return {
      name,
      scan() {
        throw new Error(`sync-boom-${index}`)
      },
    }
  }
  if (behavior.kind === "asyncFail") {
    return {
      name,
      async scan() {
        await delayTicks(behavior.ticks)
        throw new Error(`async-boom-${index}`)
      },
    }
  }
  return {
    name,
    async scan() {
      await delayTicks(behavior.ticks)
      return behavior.advisories.map(toSecurityAdvisory)
    },
  }
}

describe("MultiSourceScanner property tests", () => {
  let restoreErrorLog: (() => void) | undefined

  beforeEach(() => {
    const spy = spyOn(logger, "error").mockImplementation(() => {})
    restoreErrorLog = () => spy.mockRestore()
  })

  afterEach(() => {
    restoreErrorLog?.()
    restoreErrorLog = undefined
  })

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

  propTest(
    "parallel sources handle mixed sync/async failures consistently in strict and lenient modes",
    { maxRuns: 300 },
    property(
      gen.array(sourceBehaviorGen, { minLength: 1, maxLength: 6 }),
      gen.bool(),
      async (behaviors, failOnScannerError) => {
        const sources = behaviors.map((behavior, index) => buildMockSource(index, behavior))
        const failing = behaviors
          .map((behavior, index) => ({ behavior, index }))
          .filter(({ behavior }) => behavior.kind !== "ok")
        const survivingAdvisories = behaviors
          .filter((behavior) => behavior.kind === "ok")
          .flatMap((behavior) => behavior.advisories.map(toSecurityAdvisory))

        const run = createMultiSourceScanner(sources, { failOnScannerError }).scan([])

        if (failOnScannerError && failing.length > 0) {
          let caught: unknown
          try {
            await run
          } catch (error) {
            caught = error
          }
          expect(caught).toBeInstanceOf(Error)
          if (caught instanceof Error) {
            for (const { behavior, index } of failing) {
              expect(caught.message).toContain(`src-${index}`)
              const expectedReason =
                behavior.kind === "syncFail" ? `sync-boom-${index}` : `async-boom-${index}`
              expect(caught.message).toContain(expectedReason)
            }
          }
          return
        }

        const result = await run
        const expected = referenceComponents(survivingAdvisories)
        expect(result).toHaveLength(expected.length)
      },
    ),
  )
})
