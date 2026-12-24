import { afterEach, beforeEach, describe, expect, spyOn } from "bun:test"

import { gen, property } from "@anomaly/tear/pbt"
import { propTest } from "@anomaly/tear/pbt/bun"

import { logger } from "../logger.js"
import { DEFAULT_RETRY_CONFIG, resetSleep, setSleep, withRetry } from "../retry.js"

type OutcomeKind = "ok" | "retryable" | "fatal" | "nonError"

interface StepOutcome {
  kind: OutcomeKind
  tag: number
}

const outcomeGen = gen.record({
  kind: gen.constantFrom<OutcomeKind>("ok", "retryable", "fatal", "nonError"),
  tag: gen.int({ min: 0, max: 99 }),
})

function expectedBackoffs(attempts: number, delayMs: number): number[] {
  return Array.from({ length: Math.max(0, attempts - 1) }, (_, index) => delayMs * 1.5 ** index)
}

function predictOutcome(
  outcomes: readonly StepOutcome[],
  maxAttempts: number,
):
  | { ok: true; value: string; attempts: number }
  | { ok: false; message: string; attempts: number } {
  let lastMessage = "Unknown error"
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const step = outcomes[Math.min(attempt - 1, outcomes.length - 1)]
    if (!step) break
    if (step.kind === "ok") {
      return { ok: true, value: `ok-${step.tag}`, attempts: attempt }
    }
    if (step.kind === "fatal") {
      return { ok: false, message: `fatal:${step.tag}`, attempts: attempt }
    }
    lastMessage = step.kind === "nonError" ? `raw-${step.tag}` : `retryable:${step.tag}`
  }
  return { ok: false, message: lastMessage, attempts: maxAttempts }
}

function executeStep(step: StepOutcome): Promise<string> {
  if (step.kind === "ok") return Promise.resolve(`ok-${step.tag}`)
  if (step.kind === "fatal") return Promise.reject(new Error(`fatal:${step.tag}`))
  if (step.kind === "nonError") {
    // Throw a non-Error value to verify withRetry wraps it into Error(String(error))
    return Promise.reject(`raw-${step.tag}`)
  }
  return Promise.reject(new Error(`retryable:${step.tag}`))
}

async function verifyRetrySchedule(
  outcomes: StepOutcome[],
  maxAttempts: number,
  delayMs: number,
): Promise<void> {
  const delays: number[] = []
  let attempts = 0
  setSleep((ms) => {
    delays.push(ms)
    return Promise.resolve()
  })

  const expected = predictOutcome(outcomes, maxAttempts)
  const run = withRetry(
    () => {
      const step = outcomes[Math.min(attempts, outcomes.length - 1)]
      attempts++
      if (!step) return Promise.reject(new Error("missing step"))
      return executeStep(step)
    },
    "pbt-retry",
    {
      maxAttempts,
      delayMs,
      shouldRetry: (error) => !error.message.startsWith("fatal:"),
    },
  )

  if (expected.ok) {
    expect(await run).toBe(expected.value)
  } else {
    let caught: unknown
    try {
      await run
    } catch (error) {
      caught = error
    }
    expect(caught).toBeInstanceOf(Error)
    if (caught instanceof Error) {
      expect(caught.message).toBe(expected.message)
    }
  }

  expect(attempts).toBe(expected.attempts)
  expect(delays).toEqual(expectedBackoffs(expected.attempts, delayMs))
}

async function verifyDefaultRetryPolicy(status: number, succeedOnAttempt: number): Promise<void> {
  const delays: number[] = []
  let attempts = 0
  setSleep((ms) => {
    delays.push(ms)
    return Promise.resolve()
  })

  const nonRetryable = status === 400 || status === 401 || status === 403 || status === 404
  const run = withRetry(() => {
    attempts++
    if (attempts === succeedOnAttempt) return Promise.resolve("recovered")
    return Promise.reject(new Error(`API returned ${status}: failure`))
  }, "pbt-default-policy")

  const willRecover =
    succeedOnAttempt === 1 ||
    (!nonRetryable && succeedOnAttempt <= DEFAULT_RETRY_CONFIG.maxAttempts)
  const expectedAttempts = willRecover
    ? succeedOnAttempt
    : nonRetryable
      ? 1
      : DEFAULT_RETRY_CONFIG.maxAttempts

  if (willRecover) {
    expect(await run).toBe("recovered")
  } else {
    await expect(run).rejects.toThrow(`API returned ${status}`)
  }

  expect(attempts).toBe(expectedAttempts)
  expect(delays).toEqual(expectedBackoffs(expectedAttempts, DEFAULT_RETRY_CONFIG.delayMs))
}

describe("withRetry property tests", () => {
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
    "honors maxAttempts, shouldRetry, error wrapping, and exponential backoff",
    { maxRuns: 400 },
    property(
      gen.array(outcomeGen, { minLength: 1, maxLength: 8 }),
      gen.int({ min: 1, max: 6 }),
      gen.int({ min: 1, max: 500 }),
      verifyRetrySchedule,
    ),
  )

  propTest(
    "DEFAULT_RETRY_CONFIG short-circuits 400/401/403/404 and retries 429/5xx",
    { maxRuns: 200 },
    property(
      gen.constantFrom(400, 401, 403, 404, 408, 429, 500, 502, 503, 504),
      gen.int({ min: 1, max: 5 }),
      verifyDefaultRetryPolicy,
    ),
  )
})
