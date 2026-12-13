/** `fetch()` first argument as typed in the DOM lib. */
export type FetchInput = string | Request | URL

/** Stable URL string for routing mocks; avoids `Request#toString()` → `[object Object]`. */
export function fetchInputUrl(input: FetchInput): string {
  if (typeof input === "string") {
    return input
  }
  if (input instanceof Request) {
    return input.url
  }
  return input.href
}
