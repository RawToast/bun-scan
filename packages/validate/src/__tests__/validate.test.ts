/// <reference types="bun-types" />
import { describe, expect, test } from "bun:test"

import type { Infer, Schema } from "../index.js"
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

describe("@repo/validate", () => {
  describe("primitives", () => {
    test("string() accepts strings and rejects non-strings", () => {
      const s = string()
      expect(s.parse("")).toBe("")
      expect(s.parse("hello")).toBe("hello")
      expect(s.parse("🚀 unicode \u0000")).toBe("🚀 unicode \u0000")

      for (const bad of [0, 123, true, false, null, undefined, {}, [], Symbol("x")]) {
        const res = s.safeParse(bad)
        expect(res.success).toBe(false)
        if (!res.success) {
          expect(res.error).toBeInstanceOf(ValidationError)
          expect(res.error.issues[0]?.path).toEqual([])
        }
      }
    })

    test("number() accepts finite numbers and rejects NaN/Infinity/non-numbers", () => {
      const n = number()
      expect(n.parse(0)).toBe(0)
      expect(n.parse(-0)).toBe(-0)
      expect(n.parse(42)).toBe(42)
      expect(n.parse(-3.14)).toBe(-3.14)
      expect(n.parse(Number.MAX_SAFE_INTEGER)).toBe(Number.MAX_SAFE_INTEGER)

      for (const bad of [NaN, Infinity, -Infinity, "42", true, null, undefined, {}, []]) {
        const res = n.safeParse(bad)
        expect(res.success).toBe(false)
      }

      const nanRes = n.safeParse(NaN)
      expect(nanRes.success).toBe(false)
      if (!nanRes.success) {
        expect(nanRes.error.message).toContain("NaN")
      }

      const infRes = n.safeParse(Infinity)
      expect(infRes.success).toBe(false)
      if (!infRes.success) {
        expect(infRes.error.message).toContain("Infinity")
      }
    })

    test("boolean() accepts booleans and rejects non-booleans", () => {
      const b = boolean()
      expect(b.parse(true)).toBe(true)
      expect(b.parse(false)).toBe(false)

      for (const bad of ["true", "false", 0, 1, null, undefined, {}, []]) {
        expect(b.safeParse(bad).success).toBe(false)
      }
    })

    test("any() and unknown() accept all values", () => {
      const a = any()
      const u = unknown()
      const values = [null, undefined, 0, NaN, "str", true, { a: 1 }, [1, 2]]
      for (const val of values) {
        expect(a.parse(val)).toBe(val)
        expect(u.parse(val)).toBe(val)
      }
    })

    test("enumeration() accepts only listed literals", () => {
      const e = enumeration(["osv", "npm", "both"])
      expect(e.parse("osv")).toBe("osv")
      expect(e.parse("npm")).toBe("npm")
      expect(e.parse("both")).toBe("both")

      for (const bad of [
        "OSV",
        "other",
        "",
        "toString",
        "constructor",
        "__proto__",
        123,
        null,
        undefined,
      ]) {
        const res = e.safeParse(bad)
        expect(res.success).toBe(false)
      }
    })
  })

  describe("wrappers", () => {
    test("optional() allows undefined and validates defined values", () => {
      const s = optional(string())
      expect(s.parse(undefined)).toBeUndefined()
      expect(s.parse("ok")).toBe("ok")
      expect(s.safeParse(null).success).toBe(false)
      expect(s.safeParse(123).success).toBe(false)
    })

    test("nullable() allows null and validates non-null values", () => {
      const s = nullable(string())
      expect(s.parse(null)).toBeNull()
      expect(s.parse("ok")).toBe("ok")
      expect(s.safeParse(undefined).success).toBe(false)
      expect(s.safeParse(123).success).toBe(false)
    })

    test("optional(nullable()) allows undefined, null, and valid values", () => {
      const s = optional(nullable(string()))
      expect(s.parse(undefined)).toBeUndefined()
      expect(s.parse(null)).toBeNull()
      expect(s.parse("CVSS:3.1/AV:N")).toBe("CVSS:3.1/AV:N")
      expect(s.safeParse(42).success).toBe(false)
    })

    test("fallback() returns default on failure and preserves valid values", () => {
      const s = fallback(enumeration(["osv", "npm", "both"]), "osv")
      expect(s.parse("npm")).toBe("npm")
      expect(s.parse("invalid")).toBe("osv")
      expect(s.parse(123)).toBe("osv")
      expect(s.parse(null)).toBe("osv")
      expect(s.parse(undefined)).toBe("osv")
    })

    test("optional(fallback()) keeps undefined as undefined and falls back on invalid", () => {
      const s = optional(fallback(enumeration(["osv", "npm", "both"]), "osv"))
      expect(s.parse(undefined)).toBeUndefined()
      expect(s.parse("both")).toBe("both")
      expect(s.parse("invalid")).toBe("osv")
      expect(s.parse(null)).toBe("osv")
    })
  })

  describe("array()", () => {
    test("validates arrays and rejects non-arrays", () => {
      const a = array(string())
      expect(a.parse([])).toEqual([])
      expect(a.parse(["a", "b"])).toEqual(["a", "b"])

      for (const bad of ["abc", 123, null, undefined, {}, { length: 0 }]) {
        expect(a.safeParse(bad).success).toBe(false)
      }
    })

    test("collects all element issues with index paths", () => {
      const a = array(number())
      const res = a.safeParse([1, "two", 3, null, NaN])
      expect(res.success).toBe(false)
      if (!res.success) {
        expect(res.error.issues).toHaveLength(3)
        expect(res.error.issues.map((i) => i.path)).toEqual([[1], [3], [4]])
      }
    })
  })

  describe("record()", () => {
    test("validates plain object dictionaries", () => {
      const r = record(array(string()))
      expect(r.parse({})).toEqual({})
      expect(r.parse({ lodash: ["4.17.20"], express: ["4.18.0"] })).toEqual({
        lodash: ["4.17.20"],
        express: ["4.18.0"],
      })
    })

    test("rejects non-plain objects", () => {
      const r = record(string())
      for (const bad of [null, undefined, [], "str", 42, true, new Date(), /regex/, new Map()]) {
        expect(r.safeParse(bad).success).toBe(false)
      }
    })

    test("accepts null-prototype objects", () => {
      const r = record(string())
      const input: unknown = Object.assign(Object.create(null), { a: "1" })
      expect(r.parse(input)).toEqual({ a: "1" })
    })

    test("collects issues with key paths", () => {
      const r = record(number())
      const res = r.safeParse({ ok: 1, bad1: "x", bad2: false })
      expect(res.success).toBe(false)
      if (!res.success) {
        expect(res.error.issues.map((i) => i.path)).toEqual([["bad1"], ["bad2"]])
      }
    })

    test("skips __proto__ own property safely without failing or polluting prototype", () => {
      const r = record(object({ polluted: boolean() }))
      const input: unknown = JSON.parse('{"__proto__":{"polluted":true},"safe":{"polluted":false}}')
      const parsed = r.parse(input)

      expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined()
      expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype)
      expect(Object.prototype.hasOwnProperty.call(parsed, "__proto__")).toBe(false)
      expect(parsed).toEqual({ safe: { polluted: false } })

      // Even an invalid __proto__ entry is ignored (matches Zod v4 record behavior)
      const invalidProto: unknown = JSON.parse('{"__proto__":42,"safe":{"polluted":false}}')
      expect(r.parse(invalidProto)).toEqual({ safe: { polluted: false } })
    })
  })

  describe("object()", () => {
    const UserSchema = object({
      id: string(),
      age: optional(number()),
      tags: optional(array(string())),
    })
    type User = Infer<typeof UserSchema>

    test("validates required and optional fields and strips unknown keys", () => {
      const parsed: User = UserSchema.parse({
        id: "u1",
        age: 30,
        extra: "ignored",
      })
      expect(parsed).toEqual({ id: "u1", age: 30 })
      expect("extra" in parsed).toBe(false)
      expect("tags" in parsed).toBe(false)
    })

    test("omits missing optional keys rather than setting undefined", () => {
      const parsed = UserSchema.parse({ id: "u2" })
      expect(parsed).toEqual({ id: "u2" })
      expect(Object.keys(parsed)).toEqual(["id"])
    })

    test("does not read inherited prototype properties", () => {
      const proto = { id: "inherited" }
      const obj: unknown = Object.create(proto)
      const res = UserSchema.safeParse(obj)
      expect(res.success).toBe(false)
    })

    test("rejects non-plain objects", () => {
      for (const bad of [null, undefined, [], "str", 123, false, new Date(), new Set()]) {
        expect(UserSchema.safeParse(bad).success).toBe(false)
      }
    })

    test("accepts null-prototype objects and strips own __proto__ keys safely", () => {
      const nullProto: unknown = Object.assign(Object.create(null), { id: "u3", extra: true })
      expect(UserSchema.parse(nullProto)).toEqual({ id: "u3" })

      const withProto: unknown = JSON.parse('{"id":"u4","__proto__":{"polluted":true}}')
      const parsed = UserSchema.parse(withProto)
      expect(parsed).toEqual({ id: "u4" })
      expect(Object.prototype.hasOwnProperty.call(parsed, "__proto__")).toBe(false)
      expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined()
    })

    test("any() and unknown() are required keys unless wrapped in optional()", () => {
      const Shape = object({
        reqAny: any(),
        reqUnknown: unknown(),
        optAny: optional(any()),
        optUnknown: optional(unknown()),
      })
      type ShapeType = Infer<typeof Shape>

      // Compile-time check: reqAny and reqUnknown must be required keys, opt* must be optional
      type AssertRequired<T, K extends keyof T> =
        // oxlint-disable-next-line typescript/no-generated-empty-object-type -- An empty shape intentionally tests whether the key can be omitted.
        Record<never, never> extends Pick<T, K> ? never : true
      type AssertOptional<T, K extends keyof T> =
        // oxlint-disable-next-line typescript/no-generated-empty-object-type -- An empty shape intentionally tests whether the key can be omitted.
        Record<never, never> extends Pick<T, K> ? true : never
      const checks: [
        AssertRequired<ShapeType, "reqAny">,
        AssertRequired<ShapeType, "reqUnknown">,
        AssertOptional<ShapeType, "optAny">,
        AssertOptional<ShapeType, "optUnknown">,
      ] = [true, true, true, true]
      expect(checks).toEqual([true, true, true, true])

      const parsed = Shape.parse({ reqAny: 1, reqUnknown: "x" })
      expect(parsed).toEqual({ reqAny: 1, reqUnknown: "x" })

      // Missing required any()/unknown() keys fail at runtime
      const missingRes = Shape.safeParse({})
      expect(missingRes.success).toBe(false)
      if (!missingRes.success) {
        expect(missingRes.error.issues).toEqual([
          { path: ["reqAny"], message: "Required" },
          { path: ["reqUnknown"], message: "Required" },
        ])
      }

      // Explicitly supplied undefined satisfies required any()/unknown() keys
      const explicitUndefined = Shape.parse({ reqAny: undefined, reqUnknown: undefined })
      expect(explicitUndefined).toEqual({ reqAny: undefined, reqUnknown: undefined })
      expect(Object.prototype.hasOwnProperty.call(explicitUndefined, "reqAny")).toBe(true)
      expect(Object.prototype.hasOwnProperty.call(explicitUndefined, "reqUnknown")).toBe(true)
    })

    test("reports nested paths accurately across multiple fields", () => {
      const NestedSchema = object({
        osv: optional(
          object({
            apiBaseUrl: optional(string()),
            timeoutMs: optional(number()),
          }),
        ),
        items: array(object({ name: string() })),
      })

      const res = NestedSchema.safeParse({
        osv: { apiBaseUrl: 123, timeoutMs: "fast" },
        items: [{ name: "ok" }, { name: 99 }],
      })

      expect(res.success).toBe(false)
      if (!res.success) {
        expect(res.error.issues.map((i) => i.path)).toEqual([
          ["osv", "apiBaseUrl"],
          ["osv", "timeoutMs"],
          ["items", 1, "name"],
        ])
        expect(res.error.message).toContain("osv.apiBaseUrl")
        expect(res.error.message).toContain("items.1.name")
      }
    })
  })

  describe("union()", () => {
    test("matches first valid branch and rejects non-finite numbers", () => {
      const IdSchema = union([string(), number()])
      expect(IdSchema.parse("GHSA-1234")).toBe("GHSA-1234")
      expect(IdSchema.parse(42)).toBe(42)
      expect(IdSchema.safeParse(true).success).toBe(false)
      expect(IdSchema.safeParse(null).success).toBe(false)
      expect(IdSchema.safeParse(NaN).success).toBe(false)
      expect(IdSchema.safeParse(Infinity).success).toBe(false)
      expect(IdSchema.safeParse(-Infinity).success).toBe(false)
    })

    test("supports string or string[] and preserves nested paths in errors", () => {
      const Advisory = object({
        cwe: union([string(), array(string())]),
      })
      expect(Advisory.parse({ cwe: "CWE-79" })).toEqual({ cwe: "CWE-79" })
      expect(Advisory.parse({ cwe: ["CWE-79", "CWE-89"] })).toEqual({ cwe: ["CWE-79", "CWE-89"] })

      const res = Advisory.safeParse({ cwe: ["CWE-79", 123] })
      expect(res.success).toBe(false)
      if (!res.success) {
        expect(res.error.issues[0]?.path).toEqual(["cwe"])
        expect(res.error.issues[0]?.message).toContain("1: Expected string, received number")
      }
    })
  })

  describe("ValidationError and parse() behavior", () => {
    test("parse() throws ValidationError with structured issues", () => {
      const s = object({ name: string() })
      expect(() => s.parse({ name: 42 })).toThrow(ValidationError)

      try {
        s.parse({ name: 42 })
      } catch (err) {
        expect(err).toBeInstanceOf(Error)
        expect(err).toBeInstanceOf(ValidationError)
        if (err instanceof ValidationError) {
          expect(err.name).toBe("ValidationError")
          expect(err.issues).toEqual([
            { path: ["name"], message: "Expected string, received number" },
          ])
        }
      }
    })

    test("composes with custom Schema implementations lacking internal symbol", () => {
      const positiveNumber: Schema<number> = {
        parse(input: unknown): number {
          if (typeof input === "number" && input > 0) return input
          throw new ValidationError([{ path: [], message: "Expected positive number" }])
        },
        safeParse(input: unknown) {
          if (typeof input === "number" && input > 0) {
            return { success: true, data: input }
          }
          return {
            success: false,
            error: new ValidationError([{ path: [], message: "Expected positive number" }]),
          }
        },
      }

      const wrapper = object({ count: positiveNumber })
      expect(wrapper.parse({ count: 5 })).toEqual({ count: 5 })
      const res = wrapper.safeParse({ count: -1 })
      expect(res.success).toBe(false)
      if (!res.success) {
        expect(res.error.issues).toEqual([{ path: ["count"], message: "Expected positive number" }])
      }
    })
  })
})
