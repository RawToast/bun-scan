import { expect, test } from "bun:test"

import type { OSVAffected } from "../schema.js"
import { isPackageAffected } from "../semver.js"

const affected: OSVAffected = {
  package: { name: "example", ecosystem: "npm" },
  ranges: [
    {
      type: "SEMVER",
      events: [
        { introduced: "0" },
        { fixed: "1.0.0" },
        { introduced: "2.0.0" },
        { last_affected: "2.1.0" },
        { introduced: "3.0.0" },
      ],
    },
  ],
}

test.each([
  ["0.9.9", true],
  ["1.0.0", false],
  ["2.0.0", true],
  ["2.1.0", true],
  ["2.1.1", false],
  ["3.0.0", true],
  ["4.0.0", true],
] as const)("checks %s against disjoint OSV intervals", (version, expected) => {
  const pkg = { name: "example", version, requestedRange: version, tarball: "" }
  expect(isPackageAffected(pkg, affected)).toBe(expected)
})
