/**
 * Zero-dependency runtime schema validation for bun-scan.
 * Provides composable validators with full TypeScript type inference.
 */

export interface ValidationIssue {
  path: (string | number)[]
  message: string
}

export class ValidationError extends Error {
  readonly issues: ValidationIssue[]

  constructor(issues: ValidationIssue[]) {
    const summary = issues
      .map((issue) =>
        issue.path.length > 0 ? `${issue.path.join(".")}: ${issue.message}` : issue.message,
      )
      .join("; ")
    super(summary || "Validation failed")
    this.name = "ValidationError"
    this.issues = issues
  }
}

export type SafeParseResult<T> =
  | { success: true; data: T }
  | { success: false; error: ValidationError }

export interface Schema<T> {
  parse(input: unknown): T
  safeParse(input: unknown): SafeParseResult<T>
}

const OPTIONAL_BRAND: unique symbol = Symbol("validate.optional")
const FALLBACK_BRAND: unique symbol = Symbol("validate.fallback")

export interface OptionalSchema<T> extends Schema<T | undefined> {
  readonly [OPTIONAL_BRAND]: true
}

export type Infer<S> = S extends Schema<infer T> ? T : never

type ParseOutcome<T> = { ok: true; value: T } | { ok: false; issues: ValidationIssue[] }

const PARSE_FN = Symbol("validate.parse")

interface InternalSchema<T> extends Schema<T> {
  readonly [PARSE_FN]: (input: unknown, path: (string | number)[]) => ParseOutcome<T>
  readonly [OPTIONAL_BRAND]?: true
  readonly [FALLBACK_BRAND]?: true
}

function createSchema<T>(
  parseFn: (input: unknown, path: (string | number)[]) => ParseOutcome<T>,
): Schema<T> {
  const schema: InternalSchema<T> = {
    [PARSE_FN]: parseFn,
    parse(input: unknown): T {
      const outcome = parseFn(input, [])
      if (!outcome.ok) {
        throw new ValidationError(outcome.issues)
      }
      return outcome.value
    },
    safeParse(input: unknown): SafeParseResult<T> {
      const outcome = parseFn(input, [])
      if (!outcome.ok) {
        return { success: false, error: new ValidationError(outcome.issues) }
      }
      return { success: true, data: outcome.value }
    },
  }
  return schema
}

function runSchema<T>(
  schema: Schema<T>,
  input: unknown,
  path: (string | number)[],
): ParseOutcome<T> {
  const internal = schema as Partial<InternalSchema<T>>
  if (typeof internal[PARSE_FN] === "function") {
    return internal[PARSE_FN](input, path)
  }
  const result = schema.safeParse(input)
  if (result.success) {
    return { ok: true, value: result.data }
  }
  return {
    ok: false,
    issues: result.error.issues.map((issue) => ({
      path: [...path, ...issue.path],
      message: issue.message,
    })),
  }
}

function describeType(value: unknown): string {
  if (value === null) return "null"
  if (Array.isArray(value)) return "array"
  if (typeof value === "number" && Number.isNaN(value)) return "NaN"
  if (typeof value === "number" && !Number.isFinite(value)) return String(value)
  return typeof value
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false
  }
  const proto: unknown = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

function setOwnProperty(target: Record<string, unknown>, key: string, value: unknown): void {
  if (key === "__proto__") {
    Object.defineProperty(target, key, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    })
  } else {
    target[key] = value
  }
}

/** Validate a string value */
export function string(): Schema<string> {
  return createSchema((input, path) => {
    if (typeof input === "string") {
      return { ok: true, value: input }
    }
    return {
      ok: false,
      issues: [{ path, message: `Expected string, received ${describeType(input)}` }],
    }
  })
}

/** Validate a finite number value (rejects NaN, Infinity, -Infinity) */
export function number(): Schema<number> {
  return createSchema((input, path) => {
    if (typeof input === "number" && Number.isFinite(input)) {
      return { ok: true, value: input }
    }
    return {
      ok: false,
      issues: [{ path, message: `Expected finite number, received ${describeType(input)}` }],
    }
  })
}

/** Validate a boolean value */
export function boolean(): Schema<boolean> {
  return createSchema((input, path) => {
    if (typeof input === "boolean") {
      return { ok: true, value: input }
    }
    return {
      ok: false,
      issues: [{ path, message: `Expected boolean, received ${describeType(input)}` }],
    }
  })
}

/** Accept any value without validation */
export function any(): Schema<any> {
  return createSchema((input) => ({ ok: true, value: input }))
}

/** Accept any value as unknown */
export function unknown(): Schema<unknown> {
  return createSchema((input) => ({ ok: true, value: input }))
}

/** Validate a value against a fixed set of string literals */
export function enumeration<const T extends readonly [string, ...string[]]>(
  values: T,
): Schema<T[number]> {
  const allowed = new Set<string>(values)
  const expected = values.map((v) => JSON.stringify(v)).join(" | ")
  return createSchema((input, path) => {
    if (typeof input === "string" && allowed.has(input)) {
      return { ok: true, value: input as T[number] }
    }
    return {
      ok: false,
      issues: [{ path, message: `Expected ${expected}, received ${describeType(input)}` }],
    }
  })
}

/** Allow undefined in addition to the wrapped schema */
export function optional<T>(schema: Schema<T>): OptionalSchema<T> {
  const wrapped = createSchema<T | undefined>((input, path) => {
    if (input === undefined) {
      return { ok: true, value: undefined }
    }
    return runSchema(schema, input, path)
  })
  return Object.assign(wrapped, { [OPTIONAL_BRAND]: true as const })
}

/** Allow null in addition to the wrapped schema */
export function nullable<T>(schema: Schema<T>): Schema<T | null> {
  return createSchema<T | null>((input, path) => {
    if (input === null) {
      return { ok: true, value: null }
    }
    return runSchema(schema, input, path)
  })
}

/** Return a fallback value if the wrapped schema fails validation */
export function fallback<T>(schema: Schema<T>, defaultValue: T): Schema<T> {
  const wrapped = createSchema((input, path) => {
    const outcome = runSchema(schema, input, path)
    if (outcome.ok) {
      return outcome
    }
    return { ok: true, value: defaultValue }
  })
  return Object.assign(wrapped, { [FALLBACK_BRAND]: true as const })
}

/** Validate an array where every element matches the item schema */
export function array<T>(itemSchema: Schema<T>): Schema<T[]> {
  return createSchema((input, path) => {
    if (!Array.isArray(input)) {
      return {
        ok: false,
        issues: [{ path, message: `Expected array, received ${describeType(input)}` }],
      }
    }

    const result: T[] = []
    const issues: ValidationIssue[] = []

    for (let i = 0; i < input.length; i++) {
      const outcome = runSchema(itemSchema, input[i], [...path, i])
      if (outcome.ok) {
        result.push(outcome.value)
      } else {
        issues.push(...outcome.issues)
      }
    }

    if (issues.length > 0) {
      return { ok: false, issues }
    }
    return { ok: true, value: result }
  })
}

/** Validate a plain object dictionary with string keys and validated values */
export function record<V>(valueSchema: Schema<V>): Schema<Record<string, V>> {
  return createSchema((input, path) => {
    if (!isPlainRecord(input)) {
      return {
        ok: false,
        issues: [{ path, message: `Expected object, received ${describeType(input)}` }],
      }
    }

    const result: Record<string, V> = {}
    const issues: ValidationIssue[] = []

    for (const key of Object.keys(input)) {
      if (key === "__proto__") {
        continue
      }
      const outcome = runSchema(valueSchema, input[key], [...path, key])
      if (outcome.ok) {
        setOwnProperty(result, key, outcome.value)
      } else {
        issues.push(...outcome.issues)
      }
    }

    if (issues.length > 0) {
      return { ok: false, issues }
    }
    return { ok: true, value: result }
  })
}

type OptionalKeys<S extends Record<string, Schema<unknown>>> = {
  [K in keyof S]: S[K] extends OptionalSchema<unknown> ? K : never
}[keyof S]

type RequiredKeys<S extends Record<string, Schema<unknown>>> = Exclude<keyof S, OptionalKeys<S>>

type Flatten<T> = { [K in keyof T]: T[K] } & {}

type RawShapeOutput<S extends Record<string, Schema<unknown>>> = {
  [K in keyof S]: Infer<S[K]>
}

export type ObjectOutput<S extends Record<string, Schema<unknown>>> = Flatten<
  { [K in RequiredKeys<S>]: RawShapeOutput<S>[K] } & {
    [K in OptionalKeys<S>]?: RawShapeOutput<S>[K]
  }
>

/** Validate a plain object matching a fixed shape (unknown keys are stripped) */
export function object<S extends Record<string, Schema<unknown>>>(
  shape: S,
): Schema<ObjectOutput<S>> {
  const keys = Object.keys(shape)

  return createSchema((input, path) => {
    if (!isPlainRecord(input)) {
      return {
        ok: false,
        issues: [{ path, message: `Expected object, received ${describeType(input)}` }],
      }
    }

    const result: Record<string, unknown> = {}
    const issues: ValidationIssue[] = []

    for (const key of keys) {
      const fieldSchema = shape[key]!
      const internal = fieldSchema as Partial<InternalSchema<unknown>>
      const isOptional = internal[OPTIONAL_BRAND] === true
      const hasFallback = internal[FALLBACK_BRAND] === true
      const hasKey = Object.prototype.hasOwnProperty.call(input, key)
      const rawValue = hasKey ? input[key] : undefined
      const outcome = runSchema(fieldSchema, rawValue, [...path, key])

      if (outcome.ok) {
        if (!hasKey && !isOptional && !hasFallback && outcome.value === undefined) {
          issues.push({ path: [...path, key], message: "Required" })
        } else if (hasKey || outcome.value !== undefined) {
          setOwnProperty(result, key, outcome.value)
        }
      } else {
        issues.push(...outcome.issues)
      }
    }

    if (issues.length > 0) {
      return { ok: false, issues }
    }
    // Every key in shape S has been validated and populated onto result above.
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion
    return { ok: true, value: result as ObjectOutput<S> }
  })
}

/** Validate a value against multiple candidate schemas (first match wins) */
export function union<
  const T extends readonly [Schema<unknown>, Schema<unknown>, ...Schema<unknown>[]],
>(schemas: T): Schema<Infer<T[number]>> {
  return createSchema((input, path) => {
    const branchMessages: string[] = []

    for (const schema of schemas) {
      const outcome = runSchema(schema, input, path)
      if (outcome.ok) {
        // outcome.value came from a member of schemas (T[number]).
        // oxlint-disable-next-line typescript/no-unsafe-type-assertion
        return { ok: true, value: outcome.value as Infer<T[number]> }
      }
      const firstIssue = outcome.issues[0]
      if (firstIssue) {
        const relPath = firstIssue.path.slice(path.length)
        const prefix = relPath.length > 0 ? `${relPath.join(".")}: ` : ""
        branchMessages.push(`${prefix}${firstIssue.message}`)
      }
    }

    return {
      ok: false,
      issues: [
        {
          path,
          message: `Invalid union value (${branchMessages.join(" or ")})`,
        },
      ],
    }
  })
}
