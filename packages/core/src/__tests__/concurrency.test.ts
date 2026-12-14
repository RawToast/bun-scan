import { describe, expect, test } from "bun:test"

import { mapSettledWithConcurrency } from "../concurrency.js"

describe("mapSettledWithConcurrency", () => {
  test("returns empty array for empty input", async () => {
    const results = await mapSettledWithConcurrency([], 5, (item: number) =>
      Promise.resolve(item * 2),
    )
    expect(results).toEqual([])
  })

  test("preserves input order even when items resolve out of order", async () => {
    const delays = [30, 5, 20, 1]
    const results = await mapSettledWithConcurrency(delays, 4, async (ms, index) => {
      await new Promise((resolve) => setTimeout(resolve, ms))
      return `item-${index}`
    })

    expect(results).toEqual([
      { status: "fulfilled", value: "item-0" },
      { status: "fulfilled", value: "item-1" },
      { status: "fulfilled", value: "item-2" },
      { status: "fulfilled", value: "item-3" },
    ])
  })

  test("enforces concurrency cap and starts next item without waiting for stragglers", async () => {
    let inFlight = 0
    let maxInFlight = 0
    const started: number[] = []
    let releaseStraggler: (() => void) | undefined

    const promise = mapSettledWithConcurrency([0, 1, 2, 3], 2, async (item) => {
      started.push(item)
      inFlight++
      maxInFlight = Math.max(maxInFlight, inFlight)
      try {
        if (item === 0) {
          await new Promise<void>((resolve) => {
            releaseStraggler = resolve
          })
        } else {
          await new Promise((resolve) => setTimeout(resolve, 5))
        }
        return item
      } finally {
        inFlight--
      }
    })

    // Wait long enough for items 1, 2, 3 to finish on slot 2 while item 0 is still blocked
    await new Promise((resolve) => setTimeout(resolve, 40))
    expect(started).toEqual([0, 1, 2, 3])
    expect(maxInFlight).toBe(2)

    releaseStraggler?.()
    const results = await promise
    expect(results).toEqual([
      { status: "fulfilled", value: 0 },
      { status: "fulfilled", value: 1 },
      { status: "fulfilled", value: 2 },
      { status: "fulfilled", value: 3 },
    ])
  })

  test("collects all rejections when stopOnError is false", async () => {
    const results = await mapSettledWithConcurrency([1, 2, 3], 2, (item) => {
      if (item === 2) return Promise.reject(new Error("boom"))
      return Promise.resolve(item * 10)
    })

    expect(results[0]).toEqual({ status: "fulfilled", value: 10 })
    expect(results[1]?.status).toBe("rejected")
    expect(results[2]).toEqual({ status: "fulfilled", value: 30 })
  })

  test("stops starting new items after first error when stopOnError is true", async () => {
    const started: number[] = []
    const results = await mapSettledWithConcurrency(
      [0, 1, 2, 3, 4],
      1,
      (item) => {
        started.push(item)
        if (item === 1) return Promise.reject(new Error("stop here"))
        return Promise.resolve(item)
      },
      { stopOnError: true },
    )

    expect(started).toEqual([0, 1])
    expect(results).toHaveLength(2)
    expect(results[0]).toEqual({ status: "fulfilled", value: 0 })
    expect(results[1]?.status).toBe("rejected")
  })
})
