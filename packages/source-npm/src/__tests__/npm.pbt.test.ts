import { afterEach, beforeEach, describe, expect, spyOn } from "bun:test"

import { gen, property } from "@anomaly/tear/pbt"
import { propTest } from "@anomaly/tear/pbt/bun"
import { fetchInputUrl, logger, resetSleep, setSleep } from "@repo/core"
import { ValidationError } from "@repo/validate"

import { createNpmAuditClient } from "../client.js"
import { NPM_AUDIT_API } from "../constants.js"
import { createAdvisoryProcessor } from "../processor.js"
import type { NpmAdvisory, NpmAuditRequest } from "../schema.js"
import { NpmAuditRequestSchema, NpmAuditResponseSchema } from "../schema.js"

const REGISTRY_URL = "https://registry.pbt.test"
const PKG_NAMES = ["alpha", "beta", "gamma", "constructor", "toString"] as const
const VERSIONS = ["1.0.0", "2.0.0", "3.0.0"] as const
const SEVERITIES = ["critical", "high", "moderate", "low", "info"] as const

interface PackageSpec {
  name: string
  version: string
}

type NpmFault =
  | { kind: "none" }
  | { kind: "transient"; status: 408 | 429 | 500; count: number }
  | { kind: "http4xx"; status: 400 | 401 | 403 | 404 | 422 }
  | { kind: "malformedJson" }

function makePackage(spec: PackageSpec): Bun.Security.Package {
  return {
    name: spec.name,
    version: spec.version,
    requestedRange: spec.version,
    tarball: `${REGISTRY_URL}/${spec.name}/-/${spec.name}-${spec.version}.tgz`,
  }
}

function makeNpmAdvisory(
  id: number,
  pkgName: string,
  severity: NpmAdvisory["severity"],
): NpmAdvisory {
  return {
    id,
    title: `Advisory ${id}`,
    name: pkgName,
    severity,
    vulnerable_versions: ">=1.0.0 <3.0.0",
    url: `https://github.com/advisories/GHSA-1111-2222-${String(id).padStart(4, "0")}`,
    cves: [`CVE-2026-${id}`],
  }
}

function decodeGzipPayload(body: RequestInit["body"]): NpmAuditRequest {
  if (!(body instanceof Uint8Array)) {
    throw new Error("Expected gzipped Uint8Array request body")
  }
  const text = new TextDecoder().decode(Bun.gunzipSync(new Uint8Array(body)))
  return NpmAuditRequestSchema.parse(JSON.parse(text))
}

const packageSpecGen = gen.record({
  name: gen.constantFrom(...PKG_NAMES),
  version: gen.constantFrom(...VERSIONS),
})

const npmFaultGen = gen.oneOf(
  gen.constant<NpmFault>({ kind: "none" }),
  gen.record({
    kind: gen.constant("http4xx" as const),
    status: gen.constantFrom<400 | 401 | 403 | 404 | 422>(400, 401, 403, 404, 422),
  }),
  gen.constant<NpmFault>({ kind: "malformedJson" }),
  gen.record({
    kind: gen.constant("transient" as const),
    status: gen.constantFrom<408 | 429 | 500>(408, 429, 500),
    count: gen.int({ min: 1, max: 4 }),
  }),
)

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
          gen.constantFrom("id", "title", "severity", "vulnerable_versions", "url", "__proto__"),
          gen.string({ maxLength: 8 }),
        ),
        self,
        { maxLength: 4 },
      ),
    ),
  { maxDepth: 3 },
)

function buildFaultResponse(fault: NpmFault, attempt: number): Response | null {
  if (fault.kind === "none") return null
  if (fault.kind === "http4xx") return new Response("client error", { status: fault.status })
  if (fault.kind === "malformedJson") return new Response("{not-json", { status: 200 })
  if (fault.kind === "transient" && attempt <= fault.count) {
    return new Response("transient error", { status: fault.status })
  }
  return null
}

function isNpmFaultUnrecoverable(fault: NpmFault): boolean {
  if (fault.kind === "none") return false
  if (fault.kind === "transient") return fault.count > NPM_AUDIT_API.MAX_RETRY_ATTEMPTS
  return true
}

async function verifyNpmBulkClient(
  specs: PackageSpec[],
  fault: NpmFault,
  failOnScannerError: boolean,
): Promise<void> {
  setSleep(() => Promise.resolve())
  const packages = specs.map(makePackage)
  const expectedByPkg = new Map<string, Set<string>>()
  for (const pkg of packages) {
    const versions = expectedByPkg.get(pkg.name) ?? new Set<string>()
    versions.add(pkg.version)
    expectedByPkg.set(pkg.name, versions)
  }

  let attempts = 0
  const observed: { decodedRequest: NpmAuditRequest | undefined } = { decodedRequest: undefined }
  const mockFetch: typeof globalThis.fetch = Object.assign(
    (input: string | Request | URL, init?: RequestInit): Promise<Response> => {
      attempts++
      const url = fetchInputUrl(input)
      expect(url).toBe(`${REGISTRY_URL}${NPM_AUDIT_API.BULK_ADVISORY_PATH}`)
      const decoded = decodeGzipPayload(init?.body)
      observed.decodedRequest = decoded

      const faultRes = buildFaultResponse(fault, attempts)
      if (faultRes) return Promise.resolve(faultRes)

      const responseBody: Record<string, NpmAdvisory[]> = {}
      let nextId = 100
      for (const name of Object.keys(decoded)) {
        responseBody[name] = [makeNpmAdvisory(nextId++, name, "high")]
      }
      return Promise.resolve(
        new Response(JSON.stringify(responseBody), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )
    },
    { preconnect: () => {} },
  )

  const spy = spyOn(globalThis, "fetch").mockImplementation(mockFetch)
  try {
    const run = createNpmAuditClient({
      npm: { registryUrl: REGISTRY_URL },
      failOnScannerError,
    }).queryVulnerabilities(packages)

    if (packages.length === 0) {
      expect(await run).toEqual([])
      expect(attempts).toBe(0)
      return
    }

    const unrecoverable = isNpmFaultUnrecoverable(fault)
    if (unrecoverable && failOnScannerError) {
      await expect(run).rejects.toThrow()
    } else if (unrecoverable) {
      expect(await run).toEqual([])
    } else {
      const advisories = await run
      expect(advisories).toHaveLength(expectedByPkg.size)
      expect(observed.decodedRequest).toBeDefined()
      for (const [name, versions] of expectedByPkg) {
        const sentVersions = observed.decodedRequest?.[name] ?? []
        expect(sentVersions.toSorted()).toEqual([...versions].toSorted())
      }
    }

    if (fault.kind === "http4xx") {
      // Non-retryable 4xx client errors (400/401/403/404/422) must fail fast on attempt 1
      expect(attempts).toBe(1)
    }
  } finally {
    spy.mockRestore()
  }
}

describe("@repo/source-npm property tests", () => {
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
    "NpmAuditClient deduplicates, gzips, handles special names, and respects fault/retry rules",
    { maxRuns: 250 },
    property(
      gen.array(packageSpecGen, { minLength: 0, maxLength: 8 }),
      npmFaultGen,
      gen.bool(),
      verifyNpmBulkClient,
    ),
  )

  propTest(
    "AdvisoryProcessor emits each affected (id, package) advisory exactly once and omits unaffected packages",
    { maxRuns: 200 },
    property(
      gen.array(
        gen.record({
          name: gen.constantFrom("alpha", "beta", "gamma"),
          version: gen.constantFrom("1.0.0", "1.5.0", "2.0.0", "3.0.0"),
        }),
        { minLength: 1, maxLength: 8 },
      ),
      gen.constantFrom(...SEVERITIES),
      (specs, severity) => {
        const packages = specs.map(makePackage)
        const advisories = [
          makeNpmAdvisory(101, "alpha", severity),
          makeNpmAdvisory(102, "beta", severity),
        ]
        const result = createAdvisoryProcessor({}).processAdvisories(advisories, packages)
        const actualKeys = result.map((adv) => `${adv.id}:${adv.package}`).toSorted()

        const expectedKeys: string[] = []
        if (specs.some((spec) => spec.name === "alpha" && spec.version !== "3.0.0")) {
          expectedKeys.push("101:alpha")
        }
        if (specs.some((spec) => spec.name === "beta" && spec.version !== "3.0.0")) {
          expectedKeys.push("102:beta")
        }

        expect(actualKeys).toEqual(expectedKeys)
      },
    ),
  )

  propTest(
    "NpmAuditResponseSchema only returns data or ValidationError on arbitrary payloads",
    { maxRuns: 300 },
    property(fuzzedPayloadGen, (payload) => {
      const res = NpmAuditResponseSchema.safeParse(payload)
      if (!res.success) {
        expect(res.error).toBeInstanceOf(ValidationError)
      }
    }),
  )
})
