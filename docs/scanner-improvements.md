# Scanner improvement backlog

Status: initial correctness fixes implemented on `regression-fixes`, 2026-12-05; remaining items proposed. This backlog combines source review, independent Astra 6.2 and Claude Opus 5.5 assessments, and focused reproductions. See the [Effect rewrite proposal](effect-rewrite.md) for implementation direction.

The comparison used bun-scan at `22eb3cfbbebc50452d4585dc4e5d986d0a245824` and [muneebs/bun-security-scanner at `2d86589`](https://github.com/muneebs/bun-security-scanner/tree/2d86589ab89ba4bdfd82fc8b168de6472ff28431). Shared ancestry is unconfirmed.

## Correctness before new features

- [x] Calculate CVSS scores from standard vectors. Our [severity parser](../packages/source-osv/src/severity.ts) previously returned `warn` for the standard 9.8 vector without a separate severity label; the test's appended `/9.8` hid the problem. It now uses pinned `@pandatix/js-cvss` for v2, v3.0, v3.1, and v4.0 vectors. Numeric scores must be complete and within 0–10. The scoring library and its MIT notice are included in the published artifact.
- [x] Preserve the association between each OSV query and its returned vulnerability IDs. The [client](../packages/source-osv/src/client.ts) now returns exact package/version matches; the [processor](../packages/source-osv/src/processor.ts) applies policy without rematching them. Previously, an OSV-confirmed hit with only an `ECOSYSTEM` range disappeared in strict mode. The peer [preserves the association](https://github.com/muneebs/bun-security-scanner/blob/2d86589ab89ba4bdfd82fc8b168de6472ff28431/src/osv.ts#L15-L54).
- [x] Follow each OSV batch result's `next_page_token`, including token-only pages. Pending queries retain their original package identity. Strict mode rejects truncated responses, repeated tokens, and failed pages or details; lenient mode logs failures and preserves available findings.
- [x] Keep ecosystem and exact package version in internal finding identity. API queries explicitly use npm and retain the queried version until Bun advisory conversion. Standalone local matching now rejects other ecosystems. A synthetic same-name PyPI entry previously produced an npm advisory.
- [ ] Distinguish a complete lookup with no findings from a failed or incomplete lookup. Lenient policy may return available findings, but must retain failure information internally.

## Persistent caching

See the [global cache implementation plan](global-cache-plan.md) for the proposed local, cross-repository cache and council review.

The peer caches per package version, with a configurable 24-hour TTL and a bypass switch. Its [scanner](https://github.com/muneebs/bun-security-scanner/blob/2d86589ab89ba4bdfd82fc8b168de6472ff28431/src/scanner.ts) applies current ignore rules after cache retrieval. Preserve that separation.

The peer's detail client converts any unsuccessful HTTP response into `null`. Its backend then stores an empty advisory list. A reproduction returned no findings on an HTTP 503 in strict mode, persisted the empty result, and made zero requests on a second scan. See [detail fetching](https://github.com/muneebs/bun-security-scanner/blob/2d86589ab89ba4bdfd82fc8b168de6472ff28431/src/client.ts#L68-L71) and [cache storage](https://github.com/muneebs/bun-security-scanner/blob/2d86589ab89ba4bdfd82fc8b168de6472ff28431/src/cache.ts).

Required properties:

- [ ] Persist only complete, validated results, including successful empty results.
- [ ] Cache source findings before ignore and warning policies. Reevaluate policy on every scan.
- [ ] Include schema version, source, endpoint, relevant organization or registry context, ecosystem, package name, and version in cache identity. Never store credential values.
- [ ] Use a cache directory outside the checkout by default. CI must not trust cache data supplied by an untrusted checkout.
- [ ] Reject future timestamps and expired entries. Provide bypass, bounded retention, pruning, and visible cache age and hit counts.
- [ ] Define safe concurrent writes and process-exit behaviour. The peer shares one temporary filename and does not await writes.
- [ ] Treat TTL as a freshness tradeoff. An immutable package can acquire newly discovered vulnerabilities at any time.

## Visibility and policy

- [ ] Show ignored findings and their reasons at a normal logging level. Current [OSV suppression logging](../packages/source-osv/src/processor.ts) is debug-only. Warn about missing reasons and invalid expiry dates.
- [ ] Consider an explicit automatic warning mode for non-interactive use. Claude favoured an automatic default; Astra preferred explicit policy. Keep current `bunReportWarnings` behaviour until a deliberate policy change is accepted.
- [ ] Consider a status line on interactive stderr, with clean non-interactive logs.

Retain ID-and-alias ignore matching. The peer extracts IDs from advisory URLs, which can fail for arbitrary reference links. Retain response validation, bounded concurrency, retry behaviour, and OSV plus npm source merging.

## Optional Snyk source

The peer has a real Snyk adapter with per-package requests, bounded concurrency, rate limiting, and retries for HTTP 429. It selects OSV or Snyk; bun-scan can support combinations through its existing source architecture.

- [ ] Confirm demand and access with a real Snyk account before implementation. [Snyk authentication documentation](https://docs.snyk.io/developer-tools/snyk-api/authentication-for-api) requires Enterprise API access.
- [ ] Investigate the documented batch endpoint and its account restrictions before adopting per-package requests. See the [Issues API reference](https://docs.snyk.io/developer-tools/snyk-api/reference/issues).
- [ ] Validate responses, follow pagination, preserve IDs and CVE aliases, and select relevant issue types. CWE identifiers are weakness categories, not vulnerability aliases.
- [ ] Encode scoped npm PURLs correctly. The peer removes the scope's `@`; the [PURL specification](https://github.com/package-url/purl-spec/blob/main/types/npm-definition.json) preserves it as `%40`.
- [ ] Parse both forms of `Retry-After`, distinguish missing coverage from a clean scan, and retain successful work when another package fails.

Do not copy the peer's loose version-prefix filter as a correctness rule. Its claimed whole-batch rejection of workspace or range specifiers was not reproduced in Claude's live OSV check. Define supported package identities and report skipped inputs explicitly if filtering becomes necessary.

## Proposed sequence

1. Add deterministic regressions for known correctness gaps.
2. Fix CVSS scoring, preserve OSV query associations, and handle pagination.
3. Improve suppression visibility.
4. Add a cache that accepts only complete results.
5. Add optional Snyk support after confirming API access and coverage value.

Review findings are evidence for these changes, not evidence that every proposed feature is already implemented.

## Verification of initial fixes

The new regressions failed before implementation. [Query regressions](../packages/source-osv/src/__tests__/query-regressions.test.ts) use a local HTTP server to exercise exact query associations, per-query pagination, shared detail deduplication, more than 1,000 packages, malformed responses, strict and lenient failures, and ecosystem separation. [Severity tests](../packages/source-osv/src/__tests__/severity.test.ts) cover standard vectors and malformed scores.

`bun check` passed: formatting, lint, compilation, and 228 tests across all four packages. The built, packed scanner was also exercised through actual `bun install` calls against a temporary local registry and OSV fixture server: clean installs succeeded; CVSS-only and paginated fatal findings blocked installation; query failures blocked strict installs and allowed lenient installs with warnings. These checks do not establish the proposed complete/incomplete result model or cache safety; both remain outstanding.

## Review follow-up

Independent Astra 6.2 and Claude Opus 5.5 reviews checked the implementation. Astra identified a detail-response retry regression: schema validation had moved outside the retry callback. Response decoding now runs inside the shared request retry boundary, and local-server tests prove recovery from a malformed first response in both strict and lenient modes.

Both reviewers noted that CVSS v4's `Score()` includes supplied threat and environmental metrics, unlike the v2/v3 base-score calls. The scanner now consistently uses base severity. It validates the complete v4 vector before copying its mandatory metrics into a calculator with default optional metrics. Tests cover threat and environmental overrides plus invalid optional metrics. This is an explicit scanner policy; [FIRST distinguishes base-only scoring from scoring with threat and environmental metrics](https://www.first.org/cvss/v4.0/).

The duplicate individual-query warning in strict mode and the stale client-method example in `AGENTS.md` were also corrected. Optional support for parenthesized v2 input remains out of scope because it is not OSV's vector format. Future work can consider a total pagination budget, per-package fallback after failed batches, and severity recorded under individual affected entries. These were not introduced by the fixes.

CI exposed a live-network dependency in the scanner integration tests: the multiple-package test exceeded Bun's five-second limit while querying OSV. Those tests now use a local HTTP fixture and a temporary config directory. Exact findings and query assertions prevent empty fallback results from passing unnoticed. A verification run with external HTTP requests forbidden passed all 24 scanner tests.
