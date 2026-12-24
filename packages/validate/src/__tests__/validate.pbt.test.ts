/// <reference types="bun-types" />
import { describe, expect } from "bun:test"

import { gen, property } from "@anomaly/tear/pbt"
import { propTest } from "@anomaly/tear/pbt/bun"

import type { Schema } from "../index.js"
import {
  any,
  array,
  boolean,
  enumeration,
  fallback,
  nullable,
  number,
  object,
  optional,
  record,
  string,
  union,
  unknown,
  ValidationError,
} from "../index.js"

const trickyKeyGen = gen.frequency([
  [4, gen.string({ maxLength: 12 })],
  [
    2,
    gen.constantFrom(
      "__proto__",
      "constructor",
      "prototype",
      "toString",
      "valueOf",
      "hasOwnProperty",
      "",
      "0",
      "length",
    ),
  ],
])

const jsonValueGen = gen.recursive<unknown>(
  gen.oneOf(
    gen.constant(null),
    gen.bool(),
    gen.int({ min: -1000, max: 1000 }),
    gen.float64(),
    gen.string({ maxLength: 24 }),
  ),
  (self) =>
    gen.oneOf(
      gen.array(self, { maxLength: 5 }),
      gen.dictionary(trickyKeyGen, self, { maxLength: 5 }),
    ),
  { maxDepth: 3 },
)

const nullProtoSample: unknown = Object.assign(Object.create(null), { id: "null-proto" })
const inheritedSample: unknown = Object.create({ id: "inherited", flag: true })
const boxedStringSample: unknown = Object("boxed")
const boxedNumberSample: unknown = Object(42)

const exoticValueGen = gen.oneOf(
  jsonValueGen,
  gen.constant(undefined),
  gen.constant(Number.NaN),
  gen.constant(Number.POSITIVE_INFINITY),
  gen.constant(Number.NEGATIVE_INFINITY),
  gen.constant(-0),
  gen.constant(Symbol("tear")),
  gen.constant(new Date(0)),
  gen.constant(new Map([["a", 1]])),
  gen.constant(new Set([1, 2])),
  gen.constant(/abc/),
  gen.constant(nullProtoSample),
  gen.constant(inheritedSample),
  gen.constant(boxedStringSample),
  gen.constant(boxedNumberSample),
)

const TestObjectSchema = object({
  id: union([string(), number()]),
  flag: optional(boolean()),
  mode: fallback(enumeration(["osv", "npm", "both"]), "osv"),
  note: optional(nullable(string())),
  tags: optional(array(string())),
  meta: optional(record(union([string(), number(), boolean()]))),
  raw: optional(unknown()),
  anyVal: optional(any()),
})

const validTestObjectGen = gen.record({
  id: gen.oneOf(gen.string({ maxLength: 16 }), gen.int({ min: -1000, max: 1000 })),
  flag: gen.option(gen.bool(), { nil: undefined }),
  mode: gen.oneOf(gen.constantFrom("osv", "npm", "both"), gen.string({ maxLength: 8 }), gen.int()),
  note: gen.option(gen.option(gen.string({ maxLength: 16 })), { nil: undefined }),
  tags: gen.option(gen.array(gen.string({ maxLength: 12 }), { maxLength: 5 }), { nil: undefined }),
  meta: gen.option(
    gen.dictionary(
      trickyKeyGen,
      gen.oneOf(gen.string({ maxLength: 8 }), gen.int({ min: -50, max: 50 }), gen.bool()),
      { maxLength: 4 },
    ),
    { nil: undefined },
  ),
  extraUnknownKey: gen.option(jsonValueGen, { nil: undefined }),
})

function assertParseSafeParseEquivalence<T>(schema: Schema<T>, input: unknown): void {
  const safe = schema.safeParse(input)
  if (safe.success) {
    const parsed = schema.parse(input)
    expect(parsed).toEqual(safe.data)
  } else {
    expect(safe.error).toBeInstanceOf(ValidationError)
    let caught: unknown
    try {
      schema.parse(input)
    } catch (error) {
      caught = error
    }
    expect(caught).toBeInstanceOf(ValidationError)
    if (caught instanceof ValidationError) {
      expect(caught.issues).toEqual(safe.error.issues)
    }
  }
}

describe("@repo/validate property tests", () => {
  propTest(
    "parse() and safeParse() always agree on arbitrary exotic values",
    { maxRuns: 500 },
    property(exoticValueGen, (input) => {
      assertParseSafeParseEquivalence(TestObjectSchema, input)
      assertParseSafeParseEquivalence(string(), input)
      assertParseSafeParseEquivalence(number(), input)
      assertParseSafeParseEquivalence(boolean(), input)
      assertParseSafeParseEquivalence(array(string()), input)
      assertParseSafeParseEquivalence(record(number()), input)
      assertParseSafeParseEquivalence(union([string(), number()]), input)
    }),
  )

  propTest(
    "parsing valid objects is idempotent, strips unknown keys, and never mutates input",
    { maxRuns: 500 },
    property(validTestObjectGen, (raw) => {
      const input: Record<string, unknown> = {}
      for (const [key, value] of Object.entries(raw)) {
        if (value !== undefined) {
          input[key] = value
        }
      }
      const snapshot = structuredClone(input)

      const first = TestObjectSchema.parse(input)
      const second = TestObjectSchema.parse(first)

      expect(second).toEqual(first)
      expect(input).toEqual(snapshot)
      expect("extraUnknownKey" in first).toBe(false)
      expect(["osv", "npm", "both"]).toContain(first.mode)
    }),
  )

  propTest(
    "JSON-parsed objects with __proto__ and special keys never pollute Object.prototype",
    { maxRuns: 400 },
    property(
      gen.array(gen.tuple(trickyKeyGen, gen.oneOf(gen.string({ maxLength: 8 }), gen.int())), {
        maxLength: 8,
      }),
      (entries) => {
        const json = `{${entries
          .map(([key, value]) => `${JSON.stringify(key)}:${JSON.stringify(value)}`)
          .join(",")}}`
        const parsedJson: unknown = JSON.parse(json)

        const recSchema = record(union([string(), number()]))
        const recResult = recSchema.safeParse(parsedJson)
        if (recResult.success) {
          expect(Object.getPrototypeOf(recResult.data)).toBe(Object.prototype)
          expect(Object.prototype.hasOwnProperty.call(recResult.data, "__proto__")).toBe(false)
        }

        const objSchema = object({
          constructor: optional(union([string(), number()])),
          toString: optional(union([string(), number()])),
        })
        const objResult = objSchema.safeParse(parsedJson)
        if (objResult.success) {
          expect(Object.getPrototypeOf(objResult.data)).toBe(Object.prototype)
          expect(Object.prototype.hasOwnProperty.call(objResult.data, "__proto__")).toBe(false)
        }

        expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined()
      },
    ),
  )

  propTest(
    "fallback() always succeeds and union([A, B]) accepts iff either branch accepts",
    { maxRuns: 400 },
    property(exoticValueGen, (input) => {
      const enumSchema = enumeration(["osv", "npm", "both"])
      const withFallback = fallback(enumSchema, "osv")
      const fallbackResult = withFallback.safeParse(input)
      expect(fallbackResult.success).toBe(true)
      if (fallbackResult.success) {
        expect(enumSchema.safeParse(fallbackResult.data).success).toBe(true)
      }

      const strSchema = string()
      const numSchema = number()
      const combined = union([strSchema, numSchema])
      expect(combined.safeParse(input).success).toBe(
        strSchema.safeParse(input).success || numSchema.safeParse(input).success,
      )
    }),
  )

  propTest(
    "array() collects exact failing index paths for every invalid element",
    { maxRuns: 400 },
    property(
      gen.array(
        gen.oneOf(
          gen.int({ min: -100, max: 100 }),
          gen.string({ maxLength: 8 }),
          gen.constant(Number.NaN),
        ),
        { maxLength: 10 },
      ),
      (arr) => {
        const res = array(number()).safeParse(arr)
        const expectedBadIndices = arr
          .map((value, index) => (typeof value === "number" && Number.isFinite(value) ? -1 : index))
          .filter((index) => index >= 0)

        if (expectedBadIndices.length === 0) {
          expect(res.success).toBe(true)
        } else {
          expect(res.success).toBe(false)
          if (!res.success) {
            expect(res.error.issues.map((issue) => issue.path)).toEqual(
              expectedBadIndices.map((index) => [index]),
            )
          }
        }
      },
    ),
  )
})
