import { describe, expect, test } from "bun:test"

import { createOSVClient } from "../client.js"
import { createOSVSource } from "../index.js"
import { createVulnerabilityProcessor } from "../processor.js"
import { OSVBatchQuerySchema, OSVQuerySchema } from "../schema.js"
import type { OSVQuery, OSVVulnerability } from "../schema.js"

const pkg = (name: string, version = "1.0.0"): Bun.Security.Package => ({
  name,
  version,
  requestedRange: version,
  tarball: `https://registry.npmjs.org/${name}/-/${version}.tgz`,
})

const ref = (id: string) => ({ id, modified: "2026-01-01T00:00:00Z" })
const detail = (id: string): OSVVulnerability => ({
  id,
  summary: id,
  database_specific: { severity: "HIGH" },
})

async function withServer(
  fetch: (request: Request) => Response | Promise<Response>,
  run: (apiBaseUrl: string) => void | Promise<void>,
): Promise<void> {
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch })
  try {
    await Promise.resolve(run(server.url.href.replace(/\/$/, "")))
  } finally {
    await server.stop(true)
  }
}

describe("OSV query regressions", () => {
  test("keeps exact batch matches instead of rematching other packages in the detail record", async () => {
    const vulnerability: OSVVulnerability = {
      ...detail("matched"),
      affected: [
        {
          package: { name: "target", ecosystem: "npm" },
          ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }],
        },
        { package: { name: "other", ecosystem: "npm" }, versions: ["1.0.0"] },
      ],
    }
    await withServer(
      (request) => {
        if (new URL(request.url).pathname === "/querybatch") {
          return Response.json({ results: [{ vulns: [ref("matched")] }, {}, {}] })
        }
        return Response.json(vulnerability)
      },
      async (apiBaseUrl) => {
        const matches = await createOSVClient({
          osv: { apiBaseUrl },
          failOnScannerError: true,
        }).queryMatches([pkg("target"), pkg("target", "2.0.0"), pkg("other")])
        expect(matches.map((match) => [match.package.name, match.package.version])).toEqual([
          ["target", "1.0.0"],
        ])
        const result = await createOSVSource({
          osv: { apiBaseUrl },
          failOnScannerError: true,
        }).scan([pkg("target"), pkg("target", "2.0.0"), pkg("other")])
        expect(result.map(({ id, package: name }) => [id, name])).toEqual([["matched", "target"]])
      },
    )
  })

  test("keeps individual query matches without affected metadata and still applies alias ignores", async () => {
    await withServer(
      async (request) => {
        const query = OSVQuerySchema.parse(await request.json())
        expect(query.package?.name).toBe("target")
        return Response.json({
          vulns: [detail("kept"), { ...detail("ignored"), aliases: ["CVE-ignored"] }],
        })
      },
      async (apiBaseUrl) => {
        const result = await createOSVSource({
          osv: { apiBaseUrl },
          ignore: { ignore: ["CVE-ignored"] },
          failOnScannerError: true,
        }).scan([pkg("target")])
        expect(result.map(({ id, package: name }) => [id, name])).toEqual([["kept", "target"]])
      },
    )
  })

  test("follows each batch token with its original package and fetches shared details once", async () => {
    const batches: OSVQuery[][] = []
    const details: string[] = []
    await withServer(
      async (request) => {
        const path = new URL(request.url).pathname
        if (path === "/querybatch") {
          const { queries } = OSVBatchQuerySchema.parse(await request.json())
          batches.push(queries)
          if (batches.length === 1)
            return Response.json({
              results: [
                { next_page_token: "a-next" },
                { vulns: [ref("shared")], next_page_token: "b-next" },
                {},
              ],
            })
          if (batches.length === 2)
            return Response.json({
              results: [{ vulns: [ref("shared"), ref("a-only")] }, { next_page_token: "b-last" }],
            })
          return Response.json({ results: [{ vulns: [ref("b-only"), ref("shared")] }] })
        }
        const id = path.slice("/vulns/".length)
        details.push(id)
        return Response.json(detail(id))
      },
      async (apiBaseUrl) => {
        const result = await createOSVSource({
          osv: { apiBaseUrl },
          failOnScannerError: true,
        }).scan([pkg("a"), pkg("b", "2.0.0"), pkg("clean")])
        expect(
          batches.map((queries) => queries.map((q) => [q.package?.name, q.version, q.page_token])),
        ).toEqual([
          [
            ["a", "1.0.0", undefined],
            ["b", "2.0.0", undefined],
            ["clean", "1.0.0", undefined],
          ],
          [
            ["a", "1.0.0", "a-next"],
            ["b", "2.0.0", "b-next"],
          ],
          [["b", "2.0.0", "b-last"]],
        ])
        expect(result.map((a) => `${a.package}:${a.id}`).toSorted()).toEqual([
          "a:a-only",
          "a:shared",
          "b:b-only",
          "b:shared",
        ])
        expect(details.toSorted()).toEqual(["a-only", "b-only", "shared"])
      },
    )
  })

  test.each([true, false])(
    "handles a later batch page failure with strict mode %s",
    async (strict) => {
      let batchCount = 0
      await withServer(
        (request) => {
          if (new URL(request.url).pathname === "/querybatch") {
            batchCount++
            if (batchCount > 1) return new Response("bad page", { status: 400 })
            return Response.json({
              results: [
                { vulns: [ref("first")], next_page_token: "next" },
                { vulns: [ref("complete")] },
              ],
            })
          }
          return Response.json(detail(new URL(request.url).pathname.slice("/vulns/".length)))
        },
        async (apiBaseUrl) => {
          const scan = createOSVSource({ osv: { apiBaseUrl }, failOnScannerError: strict }).scan([
            pkg("a"),
            pkg("b"),
          ])
          if (strict) await expect(scan).rejects.toThrow("400")
          else
            expect((await scan).map((a) => `${a.package}:${a.id}`).toSorted()).toEqual([
              "a:first",
              "b:complete",
            ])
          expect(batchCount).toBe(2)
        },
      )
    },
  )

  test("rejects a truncated batch response in strict mode", async () => {
    await withServer(
      () => Response.json({ results: [{}] }),
      async (apiBaseUrl) => {
        await expect(
          createOSVSource({ osv: { apiBaseUrl }, failOnScannerError: true }).scan([
            pkg("a"),
            pkg("b"),
          ]),
        ).rejects.toThrow("results")
      },
    )
  })

  test("rejects a repeated batch token instead of looping indefinitely", async () => {
    let requests = 0
    await withServer(
      () => {
        requests++
        if (requests > 2) return new Response("loop escaped test bound", { status: 400 })
        return Response.json({
          results:
            requests === 1 ? [{ next_page_token: "same" }, {}] : [{ next_page_token: "same" }],
        })
      },
      async (apiBaseUrl) => {
        await expect(
          createOSVSource({ osv: { apiBaseUrl }, failOnScannerError: true }).scan([
            pkg("a"),
            pkg("b"),
          ]),
        ).rejects.toThrow("pagination token")
        expect(requests).toBe(2)
      },
    )
  })

  test("local affected matching does not confuse packages from other ecosystems", () => {
    const vulnerability: OSVVulnerability = {
      ...detail("python-only"),
      affected: [{ package: { name: "same-name", ecosystem: "PyPI" }, versions: ["1.0.0"] }],
    }
    expect(
      createVulnerabilityProcessor().processVulnerabilities([vulnerability], [pkg("same-name")]),
    ).toEqual([])
  })

  test("retains associations across batches larger than the API limit", async () => {
    const sizes: number[] = []
    await withServer(
      async (request) => {
        if (new URL(request.url).pathname === "/querybatch") {
          const { queries } = OSVBatchQuerySchema.parse(await request.json())
          sizes.push(queries.length)
          return Response.json({
            results: queries.map((query) =>
              query.package?.name === "pkg-1000" ? { vulns: [ref("last-package")] } : {},
            ),
          })
        }
        return Response.json(detail("last-package"))
      },
      async (apiBaseUrl) => {
        const packages = Array.from({ length: 1001 }, (_, i) => pkg(`pkg-${i}`))
        const result = await createOSVSource({
          osv: { apiBaseUrl },
          failOnScannerError: true,
        }).scan(packages)
        expect(sizes.toSorted((a, b) => b - a)).toEqual([1000, 1])
        expect(result.map((a) => a.package)).toEqual(["pkg-1000"])
      },
    )
  })

  test.each([true, false])(
    "preserves successful detail lookups with strict mode %s",
    async (strict) => {
      await withServer(
        (request) => {
          const path = new URL(request.url).pathname
          if (path === "/querybatch")
            return Response.json({
              results: [{ vulns: [ref("good")] }, { vulns: [ref("failed")] }],
            })
          if (path === "/vulns/failed") return new Response("invalid request", { status: 400 })
          return Response.json(detail("good"))
        },
        async (apiBaseUrl) => {
          const scan = createOSVSource({ osv: { apiBaseUrl }, failOnScannerError: strict }).scan([
            pkg("a"),
            pkg("b"),
          ])
          if (strict) await expect(scan).rejects.toThrow("400")
          else expect((await scan).map((a) => `${a.package}:${a.id}`)).toEqual(["a:good"])
        },
      )
    },
  )

  test("follows individual query pages without rematching or duplicating records", async () => {
    const queries: OSVQuery[] = []
    await withServer(
      async (request) => {
        queries.push(OSVQuerySchema.parse(await request.json()))
        return Response.json(
          queries.length === 1
            ? { vulns: [detail("first")], next_page_token: "next" }
            : { vulns: [detail("first"), detail("second")] },
        )
      },
      async (apiBaseUrl) => {
        const result = await createOSVSource({
          osv: { apiBaseUrl },
          failOnScannerError: true,
        }).scan([pkg("target")])
        expect(queries.map((q) => [q.package?.name, q.version, q.page_token])).toEqual([
          ["target", "1.0.0", undefined],
          ["target", "1.0.0", "next"],
        ])
        expect(result.map((a) => a.id)).toEqual(["first", "second"])
      },
    )
  })

  test.each([true, false])(
    "retries malformed detail responses with strict mode %s",
    async (strict) => {
      let detailRequests = 0
      await withServer(
        (request) => {
          if (new URL(request.url).pathname === "/querybatch")
            return Response.json({ results: [{ vulns: [ref("recovered")] }, {}] })
          detailRequests++
          return Response.json(detailRequests === 1 ? {} : detail("recovered"))
        },
        async (apiBaseUrl) => {
          const result = await createOSVSource({
            osv: { apiBaseUrl },
            failOnScannerError: strict,
          }).scan([pkg("target"), pkg("clean")])
          expect(result.map((a) => [a.package, a.id])).toEqual([["target", "recovered"]])
          expect(detailRequests).toBe(2)
        },
      )
    },
  )
})
