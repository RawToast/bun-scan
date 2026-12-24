import { afterEach, beforeEach, describe, expect, spyOn } from "bun:test"

import { gen, property } from "@anomaly/tear/pbt"
import { propTest } from "@anomaly/tear/pbt/bun"
import { fetchInputUrl, logger, OSV_API, resetSleep, setSleep } from "@repo/core"

import { createOSVClient } from "../client.js"
import { OSVBatchQuerySchema, OSVQuerySchema } from "../schema.js"
import type { OSVQuery, OSVVulnerability } from "../schema.js"

const BASE_URL = "https://osv.pbt.test/v1"
const PKG_NAMES = ["pkg-a", "pkg-b", "pkg-c", "pkg-d"] as const
const VERSIONS = ["1.0.0", "2.0.0"] as const
const VULN_IDS = ["V-1", "V-2", "V-3", "V-4", "V-5", "V-6"] as const

interface PackageSpec {
  name: string
  version: string
}

type BatchFault =
  | { kind: "none" }
  | { kind: "transient500"; count: number }
  | { kind: "http400" }
  | { kind: "truncated" }
  | { kind: "repeatToken" }

type DetailFault =
  | { kind: "none" }
  | { kind: "transient500"; count: number }
  | { kind: "http400" }
  | { kind: "mismatchedId" }

function makePackage(spec: PackageSpec): Bun.Security.Package {
  return {
    name: spec.name,
    version: spec.version,
    requestedRange: spec.version,
    tarball: `https://registry.npmjs.org/${spec.name}/-/${spec.name}-${spec.version}.tgz`,
  }
}

function pkgKey(name: string, version: string): string {
  return `${name}@${version}`
}

function makeDetail(id: string): OSVVulnerability {
  return {
    id,
    summary: `Summary for ${id}`,
    database_specific: { severity: "HIGH" },
  }
}

function delayTicks(ticks: number): Promise<void> {
  if (ticks <= 0) return Promise.resolve()
  return Promise.resolve().then(() => delayTicks(ticks - 1))
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  })
}

function normalizeMatches(
  matches: Array<{ package: Bun.Security.Package; vulnerability: OSVVulnerability }>,
): string[] {
  return matches
    .map((m) => `${pkgKey(m.package.name, m.package.version)}:${m.vulnerability.id}`)
    .toSorted()
}

function expectedMatches(
  packages: readonly Bun.Security.Package[],
  pagesByPkg: ReadonlyMap<string, readonly (readonly string[])[]>,
): string[] {
  const uniqueKeys = new Set(packages.map((p) => pkgKey(p.name, p.version)))
  const pairs = new Set<string>()
  for (const key of uniqueKeys) {
    for (const page of pagesByPkg.get(key) ?? []) {
      for (const id of page) pairs.add(`${key}:${id}`)
    }
  }
  return [...pairs].toSorted()
}

function decodePageIndex(token: string | undefined): number {
  if (!token) return 0
  const parsed = Number(token.split(":")[1])
  return Number.isInteger(parsed) && parsed >= 0 ? parsed : 0
}

function encodePageToken(key: string, pageIndex: number): string {
  return `${key}:${pageIndex}`
}

function lookupBatchEntry(
  query: OSVQuery,
  pagesByPkg: ReadonlyMap<string, readonly (readonly string[])[]>,
  repeatToken: boolean,
): { vulns?: Array<{ id: string; modified: string }>; next_page_token?: string } {
  const key = pkgKey(query.package?.name ?? "", query.version ?? "")
  const pages = pagesByPkg.get(key) ?? []
  const pageIndex = decodePageIndex(query.page_token)
  const ids = pages[pageIndex] ?? []
  const hasNext = pageIndex + 1 < pages.length
  const nextToken = repeatToken
    ? "stuck-token"
    : hasNext
      ? encodePageToken(key, pageIndex + 1)
      : undefined
  return {
    ...(ids.length > 0
      ? { vulns: ids.map((id) => ({ id, modified: "2026-01-01T00:00:00Z" })) }
      : {}),
    ...(nextToken ? { next_page_token: nextToken } : {}),
  }
}

function lookupSingleEntry(
  query: OSVQuery,
  pagesByPkg: ReadonlyMap<string, readonly (readonly string[])[]>,
  repeatToken: boolean,
): { vulns?: OSVVulnerability[]; next_page_token?: string } {
  const key = pkgKey(query.package?.name ?? "", query.version ?? "")
  const pages = pagesByPkg.get(key) ?? []
  const pageIndex = decodePageIndex(query.page_token)
  const ids = pages[pageIndex] ?? []
  const hasNext = pageIndex + 1 < pages.length
  const nextToken = repeatToken
    ? "stuck-token"
    : hasNext
      ? encodePageToken(key, pageIndex + 1)
      : undefined
  return {
    ...(ids.length > 0 ? { vulns: ids.map(makeDetail) } : {}),
    ...(nextToken ? { next_page_token: nextToken } : {}),
  }
}

interface MockServerOptions {
  pagesByPkg: ReadonlyMap<string, readonly (readonly string[])[]>
  detailTicks?: ReadonlyMap<string, number>
  batchFault?: BatchFault
  batchFaultStartCall?: number
  detailFaults?: ReadonlyMap<string, DetailFault>
  singleFault?: BatchFault
}

interface MockServerStats {
  detailFetches: Map<string, number>
  totalRequests: number
  batchFaultTriggered: boolean
}

function maybeFaultResponse(
  fault: BatchFault | DetailFault | undefined,
  faultAttempt: number,
): Response | null {
  if (!fault || fault.kind === "none" || faultAttempt <= 0) return null
  if (fault.kind === "http400") return new Response("bad request", { status: 400 })
  if (fault.kind === "transient500" && faultAttempt <= fault.count) {
    return new Response("server error", { status: 500 })
  }
  return null
}

function parseJsonBody(init?: RequestInit): unknown {
  return typeof init?.body === "string" ? JSON.parse(init.body) : {}
}

function createMockFetch(options: MockServerOptions): {
  fetchMock: (input: string | Request | URL, init?: RequestInit) => Promise<Response>
  stats: MockServerStats
} {
  const stats: MockServerStats = {
    detailFetches: new Map(),
    totalRequests: 0,
    batchFaultTriggered: false,
  }
  const faultStart = options.batchFaultStartCall ?? 1
  let batchCalls = 0
  let singleCalls = 0

  function handleBatch(init?: RequestInit): Response {
    batchCalls++
    const faultActive = batchCalls >= faultStart
    const faultAttempt = batchCalls - faultStart + 1
    if (faultActive && options.batchFault && options.batchFault.kind !== "none") {
      stats.batchFaultTriggered = true
    }
    const faultRes = maybeFaultResponse(options.batchFault, faultAttempt)
    if (faultRes) return faultRes

    const { queries } = OSVBatchQuerySchema.parse(parseJsonBody(init))
    const repeat = faultActive && options.batchFault?.kind === "repeatToken"
    const results = queries.map((query) => lookupBatchEntry(query, options.pagesByPkg, repeat))
    if (faultActive && options.batchFault?.kind === "truncated" && results.length > 0) {
      return jsonResponse({ results: results.slice(0, results.length - 1) })
    }
    return jsonResponse({ results })
  }

  function handleSingle(init?: RequestInit): Response {
    singleCalls++
    const faultRes = maybeFaultResponse(options.singleFault, singleCalls)
    if (faultRes) return faultRes

    const query = OSVQuerySchema.parse(parseJsonBody(init))
    const repeat = options.singleFault?.kind === "repeatToken"
    return jsonResponse(lookupSingleEntry(query, options.pagesByPkg, repeat))
  }

  async function handleDetail(id: string): Promise<Response> {
    const count = (stats.detailFetches.get(id) ?? 0) + 1
    stats.detailFetches.set(id, count)
    await delayTicks(options.detailTicks?.get(id) ?? 0)

    const fault = options.detailFaults?.get(id)
    const faultRes = maybeFaultResponse(fault, count)
    if (faultRes) return faultRes

    const returnedId = fault?.kind === "mismatchedId" ? `${id}-wrong` : id
    return jsonResponse(makeDetail(returnedId))
  }

  async function fetchMock(input: string | Request | URL, init?: RequestInit): Promise<Response> {
    stats.totalRequests++
    const path = new URL(fetchInputUrl(input)).pathname.replace(/^\/v1/, "")
    if (path === "/querybatch") return handleBatch(init)
    if (path === "/query") return handleSingle(init)
    if (path.startsWith("/vulns/")) {
      return await handleDetail(decodeURIComponent(path.slice("/vulns/".length)))
    }
    return new Response("not found", { status: 404 })
  }

  return { fetchMock, stats }
}

async function withMockedFetch<T>(
  options: MockServerOptions,
  run: (stats: MockServerStats) => Promise<T>,
): Promise<T> {
  const { fetchMock, stats } = createMockFetch(options)
  const typedFetch: typeof globalThis.fetch = Object.assign(fetchMock, {
    preconnect: () => {},
  })
  const spy = spyOn(globalThis, "fetch").mockImplementation(typedFetch)
  try {
    return await run(stats)
  } finally {
    spy.mockRestore()
  }
}

const packageSpecGen = gen.record({
  name: gen.constantFrom(...PKG_NAMES),
  version: gen.constantFrom(...VERSIONS),
})

const pageGen = gen.uniqueArray(gen.constantFrom(...VULN_IDS), { maxLength: 3 })
const pagesListGen = gen.array(pageGen, { minLength: 1, maxLength: 3 })

const batchFaultGen = gen.oneOf(
  gen.constant<BatchFault>({ kind: "none" }),
  gen.constant<BatchFault>({ kind: "http400" }),
  gen.constant<BatchFault>({ kind: "truncated" }),
  gen.constant<BatchFault>({ kind: "repeatToken" }),
  gen.record({
    kind: gen.constant("transient500" as const),
    count: gen.int({ min: 1, max: 4 }),
  }),
)

const detailFaultGen = gen.oneOf(
  gen.constant<DetailFault>({ kind: "none" }),
  gen.constant<DetailFault>({ kind: "http400" }),
  gen.constant<DetailFault>({ kind: "mismatchedId" }),
  gen.record({
    kind: gen.constant("transient500" as const),
    count: gen.int({ min: 1, max: 4 }),
  }),
)

function buildDatasetMap(
  specs: readonly PackageSpec[],
  pageLists: readonly (readonly (readonly string[])[])[],
): Map<string, readonly (readonly string[])[]> {
  const map = new Map<string, readonly (readonly string[])[]>()
  for (const [index, spec] of specs.entries()) {
    const key = pkgKey(spec.name, spec.version)
    if (!map.has(key)) {
      map.set(key, pageLists[index % pageLists.length] ?? [[]])
    }
  }
  return map
}

function isBatchFaultUnrecoverable(fault: BatchFault): boolean {
  if (fault.kind === "none") return false
  if (fault.kind === "transient500") return fault.count > OSV_API.MAX_RETRY_ATTEMPTS
  return true
}

function isDetailFaultUnrecoverable(fault: DetailFault): boolean {
  if (fault.kind === "none") return false
  if (fault.kind === "transient500") return fault.count > OSV_API.MAX_RETRY_ATTEMPTS
  return true
}

async function verifyBatchSingleEquivalence(
  specs: PackageSpec[],
  pageLists: string[][][],
  ticksList: number[],
): Promise<void> {
  setSleep(() => Promise.resolve())
  const packages = specs.map(makePackage)
  const pagesByPkg = buildDatasetMap(specs, pageLists)
  const detailTicks = new Map<string, number>(
    VULN_IDS.map((id, index) => [id, ticksList[index % ticksList.length] ?? 0]),
  )
  const expected = expectedMatches(packages, pagesByPkg)

  const batchResult = await withMockedFetch({ pagesByPkg, detailTicks }, async (stats) => {
    const matches = await createOSVClient({
      osv: { apiBaseUrl: BASE_URL, disableBatch: false },
      failOnScannerError: true,
    }).queryMatches(packages)
    for (const count of stats.detailFetches.values()) {
      expect(count).toBe(1)
    }
    return normalizeMatches(matches)
  })

  const singleResult = await withMockedFetch({ pagesByPkg, detailTicks }, async () => {
    const matches = await createOSVClient({
      osv: { apiBaseUrl: BASE_URL, disableBatch: true },
      failOnScannerError: true,
    }).queryMatches(packages)
    return normalizeMatches(matches)
  })

  expect(batchResult).toEqual(expected)
  expect(singleResult).toEqual(expected)
}

async function verifyBatchFaultInjection(
  specs: PackageSpec[],
  pageLists: string[][][],
  batchFault: BatchFault,
  batchFaultStartCall: number,
  detailFault: DetailFault,
  faultTargetVuln: string,
  failOnScannerError: boolean,
): Promise<void> {
  setSleep(() => Promise.resolve())
  const packages = specs.map(makePackage)
  const uniqueKeys = new Set(packages.map((p) => pkgKey(p.name, p.version)))
  if (uniqueKeys.size < 2) return

  const pagesByPkg = buildDatasetMap(specs, pageLists)
  const maxPages = Math.max(...[...pagesByPkg.values()].map((pages) => pages.length))
  const expected = expectedMatches(packages, pagesByPkg)
  const expectedSet = new Set(expected)
  const targetPresent = expected.some((pair) => pair.endsWith(`:${faultTargetVuln}`))
  const detailFaults = new Map<string, DetailFault>([[faultTargetVuln, detailFault]])

  const batchFaultWillFire = batchFaultStartCall <= maxPages
  const batchUnrecoverable = batchFaultWillFire && isBatchFaultUnrecoverable(batchFault)
  const detailUnrecoverable =
    !batchUnrecoverable && targetPresent && isDetailFaultUnrecoverable(detailFault)
  const hasUnrecoverableFault = batchUnrecoverable || detailUnrecoverable

  await withMockedFetch(
    { pagesByPkg, batchFault, batchFaultStartCall, detailFaults },
    async (stats) => {
      const run = createOSVClient({
        osv: { apiBaseUrl: BASE_URL, disableBatch: false },
        failOnScannerError,
      }).queryMatches(packages)

      if (hasUnrecoverableFault && failOnScannerError) {
        await expect(run).rejects.toThrow()
      } else {
        const actual = normalizeMatches(await run)
        if (!hasUnrecoverableFault) {
          expect(actual).toEqual(expected)
        } else {
          for (const pair of actual) {
            expect(expectedSet.has(pair)).toBe(true)
          }
        }
      }

      // Repeated tokens or retries must always terminate within a small bounded number of requests
      expect(stats.totalRequests).toBeLessThan(60)
    },
  )
}

async function verifySingleFaultInjection(
  spec: PackageSpec,
  pages: string[][],
  singleFault: BatchFault,
  failOnScannerError: boolean,
): Promise<void> {
  setSleep(() => Promise.resolve())
  const pkg = makePackage(spec)
  const pagesByPkg = new Map([[pkgKey(spec.name, spec.version), pages]])
  const expected = expectedMatches([pkg], pagesByPkg)
  const expectedSet = new Set(expected)
  const effectiveFault: BatchFault =
    singleFault.kind === "truncated" ? { kind: "none" } : singleFault
  const unrecoverable = isBatchFaultUnrecoverable(effectiveFault)

  await withMockedFetch({ pagesByPkg, singleFault: effectiveFault }, async (stats) => {
    const run = createOSVClient({
      osv: { apiBaseUrl: BASE_URL, disableBatch: true },
      failOnScannerError,
    }).queryMatches([pkg])

    if (unrecoverable && failOnScannerError) {
      await expect(run).rejects.toThrow()
    } else {
      const actual = normalizeMatches(await run)
      if (!unrecoverable) {
        expect(actual).toEqual(expected)
      } else {
        for (const pair of actual) {
          expect(expectedSet.has(pair)).toBe(true)
        }
      }
    }

    expect(stats.totalRequests).toBeLessThan(30)
  })
}

describe("OSVClient async property tests", () => {
  let restoreErrorLog: (() => void) | undefined

  beforeEach(() => {
    const spy = spyOn(logger, "error").mockImplementation(() => {})
    restoreErrorLog = () => spy.mockRestore()
  })

  afterEach(() => {
    restoreErrorLog?.()
    restoreErrorLog = undefined
    resetSleep()
  })

  propTest(
    "batch and single-query modes return identical matches across multi-page datasets",
    { maxRuns: 200 },
    property(
      gen.array(packageSpecGen, { minLength: 0, maxLength: 8 }),
      gen.array(pagesListGen, { minLength: 1, maxLength: 4 }),
      gen.array(gen.int({ min: 0, max: 3 }), { minLength: 1, maxLength: 6 }),
      verifyBatchSingleEquivalence,
    ),
  )

  propTest(
    "batch mode handles transient retries, permanent faults, and token loops safely",
    { maxRuns: 250 },
    property(
      gen.array(packageSpecGen, { minLength: 2, maxLength: 6 }),
      gen.array(pagesListGen, { minLength: 1, maxLength: 4 }),
      batchFaultGen,
      gen.int({ min: 1, max: 3 }),
      detailFaultGen,
      gen.constantFrom(...VULN_IDS),
      gen.bool(),
      verifyBatchFaultInjection,
    ),
  )

  propTest(
    "single-query mode handles pagination, retries, and repeated tokens safely",
    { maxRuns: 200 },
    property(packageSpecGen, pagesListGen, batchFaultGen, gen.bool(), verifySingleFaultInjection),
  )
})
