import { describe, expect } from "bun:test"

import { gen, property } from "@anomaly/tear/pbt"
import { propTest } from "@anomaly/tear/pbt/bun"

import { mapSettledWithConcurrency } from "../concurrency.js"

interface ScheduledTask {
  ticks: number
  fail: boolean
}

async function yieldTicks(ticks: number): Promise<void> {
  for (let tick = 0; tick < ticks; tick++) {
    await Promise.resolve()
  }
}

function expectSettledOutcome(
  result: PromiseSettledResult<number> | undefined,
  task: ScheduledTask,
  index: number,
  expectedValue: number,
): void {
  if (!task.fail) {
    expect(result).toEqual({ status: "fulfilled", value: expectedValue })
    return
  }
  expect(result?.status).toBe("rejected")
  if (result?.status !== "rejected") return
  expect(result.reason).toBeInstanceOf(Error)
  if (result.reason instanceof Error) {
    expect(result.reason.message).toBe(`fail-${index}`)
  }
}

async function verifyOrderedConcurrency(
  tasks: ScheduledTask[],
  concurrency: number,
): Promise<void> {
  let inFlight = 0
  let maxInFlight = 0
  const expectedLimit =
    tasks.length === 0 ? 0 : Math.max(1, Math.min(Math.floor(concurrency), tasks.length))

  const results = await mapSettledWithConcurrency(tasks, concurrency, async (task, index) => {
    inFlight++
    maxInFlight = Math.max(maxInFlight, inFlight)
    try {
      await yieldTicks(task.ticks)
      if (task.fail) throw new Error(`fail-${index}`)
      return index * 10
    } finally {
      inFlight--
    }
  })

  expect(inFlight).toBe(0)
  expect(maxInFlight).toBeLessThanOrEqual(expectedLimit)
  expect(results).toHaveLength(tasks.length)

  for (const [index, task] of tasks.entries()) {
    expectSettledOutcome(results[index], task, index, index * 10)
  }
}

async function verifyStopOnError(tasks: ScheduledTask[], concurrency: number): Promise<void> {
  let inFlight = 0
  let maxInFlight = 0
  let rejectionSettled = false
  let startedAfterSettledRejection = false
  const startedIndices: number[] = []
  const expectedLimit = Math.min(concurrency, tasks.length)

  const results = await mapSettledWithConcurrency(
    tasks,
    concurrency,
    async (task, index) => {
      if (rejectionSettled) startedAfterSettledRejection = true
      startedIndices.push(index)
      inFlight++
      maxInFlight = Math.max(maxInFlight, inFlight)
      try {
        await yieldTicks(task.ticks)
        if (task.fail) {
          queueMicrotask(() => {
            rejectionSettled = true
          })
          throw new Error(`fail-${index}`)
        }
        return index
      } finally {
        inFlight--
      }
    },
    { stopOnError: true },
  )

  expect(inFlight).toBe(0)
  expect(maxInFlight).toBeLessThanOrEqual(expectedLimit)
  expect(startedAfterSettledRejection).toBe(false)

  const orderedStarted = startedIndices.toSorted((a, b) => a - b)
  expect(results).toHaveLength(orderedStarted.length)
  for (const [resultIndex, taskIndex] of orderedStarted.entries()) {
    const task = tasks[taskIndex]
    if (!task) continue
    expectSettledOutcome(results[resultIndex], task, taskIndex, taskIndex)
  }

  const hasFailure = tasks.some((task) => task.fail)
  if (!hasFailure) {
    expect(results).toHaveLength(tasks.length)
  } else {
    expect(results.some((result) => result.status === "rejected")).toBe(true)
  }
}

describe("mapSettledWithConcurrency property tests", () => {
  propTest(
    "enforces concurrency cap and preserves input order across randomized async schedules",
    { maxRuns: 300 },
    property(
      gen.array(gen.record({ ticks: gen.int({ min: 0, max: 5 }), fail: gen.bool() }), {
        maxLength: 12,
      }),
      gen.int({ min: -2, max: 8 }),
      verifyOrderedConcurrency,
    ),
  )

  propTest(
    "stopOnError starts no new tasks after a rejection settles and settles all started work",
    { maxRuns: 300 },
    property(
      gen.array(gen.record({ ticks: gen.int({ min: 1, max: 5 }), fail: gen.bool() }), {
        maxLength: 12,
      }),
      gen.int({ min: 1, max: 6 }),
      verifyStopOnError,
    ),
  )
})
