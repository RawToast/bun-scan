import { describe, expect, test } from "bun:test"

import { fetchInputUrl } from "../fetch-input.js"

describe("fetchInputUrl", () => {
  test("returns string inputs unchanged", () => {
    expect(fetchInputUrl("https://example.com/querybatch")).toBe("https://example.com/querybatch")
  })

  test("uses href for URL objects", () => {
    expect(fetchInputUrl(new URL("https://api.osv.dev/v1/querybatch"))).toBe(
      "https://api.osv.dev/v1/querybatch",
    )
  })

  test("uses request.url for Request objects", () => {
    const request = new Request("https://registry.npmjs.org/-/npm/v1/security/advisories/bulk")
    expect(fetchInputUrl(request)).toBe(
      "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk",
    )
  })
})
