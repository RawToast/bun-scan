/**
 * Options for bounded-concurrency async iteration
 */
export interface ConcurrencyOptions {
  /** Stop starting new tasks after the first rejection (in-flight tasks still settle). */
  stopOnError?: boolean
}

/**
 * Execute an async mapper over items with a sliding-window concurrency limit,
 * returning settled results in input order.
 *
 * Unlike chunked Promise.allSettled loops, a single slow or retried task does
 * not stall remaining slots from advancing to the next queued item.
 */
export async function mapSettledWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  mapper: (item: T, index: number) => Promise<R>,
  options: ConcurrencyOptions = {},
): Promise<PromiseSettledResult<R>[]> {
  if (items.length === 0) return []

  const stopOnError = options.stopOnError ?? false
  const normalizedConcurrency = Number.isFinite(concurrency) ? Math.floor(concurrency) : 1
  const limit = Math.max(1, Math.min(normalizedConcurrency, items.length))
  const results = Array.from<PromiseSettledResult<R> | undefined>({ length: items.length })
  const iterator = items.entries()
  let stopped = false

  async function runWorker(): Promise<void> {
    for (const [index, item] of iterator) {
      if (stopped) return
      try {
        // oxlint-disable-next-line eslint/no-await-in-loop -- sliding-window worker pulls the next item as soon as a slot frees up
        const value = await mapper(item, index)
        results[index] = { status: "fulfilled", value }
      } catch (reason) {
        results[index] = { status: "rejected", reason }
        if (stopOnError) {
          stopped = true
          return
        }
      }
    }
  }

  await Promise.all(Array.from({ length: limit }, () => runWorker()))

  const settled: PromiseSettledResult<R>[] = []
  for (const result of results) {
    if (result !== undefined) settled.push(result)
  }
  return settled
}
