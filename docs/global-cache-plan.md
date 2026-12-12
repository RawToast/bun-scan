# Global OSV cache implementation plan

Status: initial council review complete and amendments reconciled, 2026-12-06. The revised plan has not received a second review. Implementation has not started. Baseline: merged PR #34, `dd22ea5`. Related: [scanner backlog](scanner-improvements.md) and [Effect proposal](effect-rewrite.md).

## Goal and first-release scope

Reuse recent OSV results across local installs and repositories for the same user. A warm scan should make no OSV requests for fresh, completely checked package versions. CI may have an empty or disposable cache; correctness must not depend on CI persistence.

Start with OSV only. Keep npm scanning, the public `VulnerabilitySource.scan` contract, and Bun's advisory interface unchanged. Do not introduce Effect, background refresh, an offline mode, distributed locking, or CI cache upload/download in this work.

The primary global opt-in is `export BUN_SCAN_CACHE=on` in the user's shell profile. The proposed project configuration below is an alternative for repositories that want to enable OSV caching for their users. The top-level `cache` block controls only OSV in v1; docs and logs must say so explicitly.

```json
{
  "cache": {
    "enabled": true,
    "maxAgeSeconds": 3600
  }
}
```

The first release defaults to disabled to avoid silently changing advisory freshness for existing users. Proposed TTL when enabled: one hour for both empty and nonempty complete results. Validate a finite positive integer, at most 86400 seconds. New vulnerabilities can be published against unchanged package versions during this window. Strict mode accepts fresh complete cache hits; strict describes lookup completeness, not a promise of live data.

`BUN_SCAN_CACHE=off|on|refresh` overrides the project setting. `off` performs no cache reads or writes; `refresh` skips reads but writes newly completed results. `BUN_SCAN_CACHE_DIR` is an optional absolute global directory override, primarily for tests and controlled environments. Relative overrides are rejected as cache configuration errors; they never resolve against the checkout. Cache mode overrides do not change ignore or scanner-error policy. Do not infer cache mode from `CI` or TTY presence.

Document cache mode as a second explicit exception to the existing file-over-environment precedence, alongside `failOnScannerError`.

Validate the optional cache settings independently of existing configuration. Invalid cache settings or environment overrides warn and disable persistence for that scan, while retaining the project's valid source, ignores, and `failOnScannerError` setting. Do not let the existing whole-file Zod failure path discard these settings because a new TTL or cache mode was invalid. Malformed JSON remains subject to existing bootstrap policy.

Separate the public JSON settings from resolved runtime settings. Resolve `{ enabled?, maxAgeSeconds? }` and environment overrides once into an internal discriminated `off` or enabled/refresh configuration with a validated directory and TTL. Pass that result down; the storage adapter must not independently reread ambient environment variables. No cache-config exception may escape into the scanner's catch-and-return-empty path. Programmatic source options pass through the same resolver with documented precedence, while clock/store injection remains private.

## Global location and trust

Proposed defaults:

- macOS: `~/Library/Caches/bun-scan`.
- Linux and other Unix: absolute `$XDG_CACHE_HOME/bun-scan`, otherwise `~/.cache/bun-scan`. Ignore relative XDG values as specified by the [XDG directory standard](https://specifications.freedesktop.org/basedir/latest/).
- Windows: absolute `%LOCALAPPDATA%/bun-scan/Cache`; if no usable user location exists, disable persistence for the scan rather than use the working directory.

On every platform, lack of a usable absolute user location disables persistence; never fall back to the checkout. Treat an empty `BUN_SCAN_CACHE_DIR` as unset. Use explicit `path.posix`/`path.win32` helpers so the resolver can be tested across platforms on one host. Windows paths must be drive-qualified or complete UNC paths, not merely rooted on an unspecified drive. Test missing/relative home locations, empty overrides, drive-relative paths, and UNC paths.

Resolve the location in a small pure function with platform/environment inputs. The project JSON cannot set a cache path. Create user-only directory/file permissions where supported. Before opening, reject a symlink at the cache directory or database path and reject ownership mismatches where owner IDs are available. Do not claim race-proof no-follow opening unless the chosen Bun API actually supports it. No cache artifact belongs in the checkout or package tarball. The directory is trusted local state; this is not protection against malicious code already running as the same user.

Never store authentication material. Namespace results by the effective source endpoint after configuration/environment merging. Endpoints with URL credentials, query parameters, or fragments bypass persistent caching in v1; retain normal online scanning. Custom credential-free HTTP(S) endpoints can cache under their own namespace. A fake endpoint in one repository must not populate the public OSV namespace. Preserve current request URL construction. Derive identity from parsed effective request URLs, preserving path case and trailing/doubled slash distinctions; do not trim two different request paths into the same namespace or change transport behavior merely to simplify keys.

Invalid or non-HTTP(S) URLs are ineligible. Check parsed username/password and the presence of a userinfo delimiter in the raw authority, including empty userinfo such as `https://:@host`. Canonical URL parsing may normalize scheme, hostname, and default ports, but path distinctions remain intact.

Transport trust is also part of eligibility. Disable persistent reads and writes when TLS verification is explicitly disabled or proxy/custom-trust settings can change the authority serving an endpoint. Conservatively bypass on `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, their lowercase forms, and `NODE_TLS_REJECT_UNAUTHORIZED=0` in v1; do not serialize proxy credentials. Before the cache PR, inspect Bun's supported trust settings and run a packed install-host experiment showing which project `.env` values reach the scanner. Cover any additional supported transport overrides in the bypass policy. This experiment is a prerequisite, not an assumption that project environment files are isolated.

## Required result model

The current private OSV client returns `OSVMatch[]`; a failed lookup in lenient mode can look identical to a clean lookup. Replace that internal contract with a report containing one result per unique queried npm package version:

```typescript
type PackageLookup =
  | {
      kind: "complete"
      package: PackageIdentity
      queryStartedAtMs: number
      vulnerabilities: OSVVulnerability[]
    }
  | {
      kind: "incomplete"
      package: PackageIdentity
      vulnerabilities: OSVVulnerability[]
      failures: [LookupFailure, ...LookupFailure[]]
    }
```

`PackageIdentity` contains ecosystem, exact package name, and exact version. `LookupFailure` identifies query/page/detail stage and diagnostic information. Types shown here are design sketches. Resolve final schema-derived types during implementation. Unknown defects must not be converted to complete empty results.

Use a structured tuple serialization for internal package deduplication as well as persistent identity; avoid ambiguous name/version concatenation. Require nonempty vulnerability IDs at both query-reference and detail boundaries.

Completeness rules:

- A package is complete only after all its query pages have been validated and every referenced detail has been retrieved and validated.
- Validate response envelopes before declaring completeness. The current page schemas strip unknown keys, so a 200 error envelope or response intended for another endpoint can become `{}`. Explicitly allow a genuine empty object, but reject undocumented root/page keys, wrong-endpoint shapes, and invalid known fields. Keep vulnerability-record validation separate so this does not indiscriminately reject extra advisory metadata. Add tests for each ambiguous shape on both single-query responses and batch items.
- An empty complete query result is cacheable. A token-only page is not the end of a query.
- A batch request failure marks its pending packages incomplete; already finished packages retain their outcomes. A response-length mismatch provides no safe index mapping for that response.
- A failed shared detail marks every package referencing that ID incomplete. Packages with unrelated successful details remain complete.
- Repeated page tokens, invalid payloads, exhausted retries, and interrupted pagination cannot produce complete results. Add a finite per-query page budget so unique-token loops also terminate with an incomplete outcome; propose 100 pages, documented and tested. A continuation token on page 100 means incomplete, even if that page also contains valid findings.
- Single and batch query paths produce the same report semantics, deduplicate package queries and details, and retain bounded network concurrency.

Remove the private client's strict-mode policy throws. Replace `failOnScannerError` there with a scheduling option such as `stopOnFailure`, enabled by the source for strict scans. On the first exhausted/terminal failure, stop starting new query chunks, continuation pages, or detail chunks. Allow the bounded in-flight chunk to settle, then return a report covering every requested package; unfinished/unstarted packages are incomplete with an explicit skipped-after-failure reason. Do not issue extra requests merely to finish cache entries after strict failure. This preserves fail-fast scheduling during outages while retaining any work already complete.

The OSV source applies strict/lenient policy after obtaining the report. Strict throws if any requested package is incomplete. Lenient continues scheduling and emits available findings while reporting missing coverage. Successful complete packages may be cached even if another package makes the overall strict scan fail. Cached and live vulnerabilities go through current ignore, severity, and advisory conversion logic on every invocation. Internal report migration must not change published scan signatures.

Mixed cached/live records can represent different snapshots of the same advisory. The current processor keeps the first `(advisory ID, package name)` record, which could let a cached warning for version A hide a live fatal for version B. Apply current ignore rules to every match first, then deduplicate eligible records using highest severity, merging their aliases and selecting metadata deterministically. Keep version identity until conversion. Cover both package orders and cache-hit/miss orders; inserting cache hits first must not change the install decision.

## What to cache and how to key it

Store decoded OSV vulnerability records for each complete package lookup. Do not cache Bun advisories, ignore decisions, warning suppression, or error results. Preserve source fields used by current processing; bump the cache format when decoding semantics require more data.

Persist an explicit versioned projection rather than entire affected-version lists: `id`, `summary`, `details`, `aliases`, `references`, `severity`, `database_specific`, `modified`, `published`, and `withdrawn`. Exact query association is already captured by package identity. The current matched-record processor does not need `affected`, `credits`, or unrelated metadata. Use a dedicated schema derived from the source schema, and verify live/projected records produce identical current output. If future policy reads omitted fields, expand the projection and invalidate the format. Measure encoded UTF-8 bytes using `Buffer.byteLength` or a byte buffer, never JavaScript string length.

Batch results store validated detail records; single-query results store records embedded in query pages. Both use `OSVVulnerabilitySchema`. Keep a format-contract fixture covering the persisted schema fields and make a schema-field change fail that fixture until the cache-format decision is updated deliberately.

Identity is a structured tuple of cache format version, source name, normalized endpoint, ecosystem, exact package name, and exact version. Hash its canonical serialization for lookup and store/validate the identity alongside the payload. Never build filesystem paths from package names. Ignore rules, severity policy, timeout, and batch-disable settings do not change source-result identity.

Only exact versions are eligible for persistent caching. Range/protocol/unresolved inputs continue through current online behavior without persistence. Add an explicit eligibility helper instead of changing query filtering or interpreting CLI version ranges as resolved versions.

Eligibility uses strict SemVer `major.minor.patch`, optionally followed by valid prerelease and build identifiers. Reject leading `v`, whitespace, ranges, wildcards, and protocol specifiers for caching without changing their online behavior. Preserve the exact accepted string in the key, including build metadata; do not collapse differently queried version strings.

The CLI currently strips `^`/`~` and reconstructs exact-looking inputs. Preserve that provenance at the CLI boundary. For v1, bypass persistence for the entire `scan package.json` command, whose inputs are not resolved installed versions; exact `test package@version` commands remain eligible. Actual Bun installs remain eligible when Bun supplies an exact resolved version even if `requestedRange` contains a range. Do not infer eligibility from `requestedRange` alone.

Store `queryStartedAtMs`, not write completion time, as the freshness origin. Long scans must not reset the age of their first page. A read is fresh only when the timestamp is finite, nonnegative, not in the future, and `nowMs - queryStartedAtMs < maxAgeSeconds * 1000`. Reject expired, malformed, identity-mismatched, and unknown-format entries as misses. Do not extend TTL on reads. Validate the stored record with Zod, including payload size before JSON decoding.

The timestamp is an integer Unix epoch millisecond value, captured immediately before the package's first page request, before any retry delay. Packages in the same initial batch share its timestamp. Later chunks receive their own start time. Clock injection and conversion from seconds to milliseconds must be explicit in tests.

No stale fallback in v1. If refresh fails, use that scan's normal strict/lenient failure handling; never silently substitute expired findings or describe incomplete results as clean. A complete result that has already exceeded the current TTL by scan completion need not be persisted.

## Storage and concurrent installs

Choose SQLite through [Bun's built-in `bun:sqlite`](https://bun.sh/docs/runtime/sqlite), without an ORM or new runtime dependency. It supports transactions; its API is synchronous, so keep operations bounded and never hold a transaction across a network request.

Alternative considered: one atomic JSON file per key. It avoids database locks and WAL management, and an older overwrite carrying its original timestamp can still satisfy the TTL contract. SQLite is preferred for reading many keys together and enforcing size/eviction accounting without directory walks. It also makes newer-result preference atomic. A single JSON index is rejected because unrelated package writes would contend through read-modify-write operations.

Use `cache-v1.sqlite` with an entries table keyed by the identity hash, validated identity, query start time, and UTF-8 payload as a BLOB. Use WAL, short transactions, parameterized statements, and a small bounded busy timeout, proposed 50 ms per operation with a 250 ms cumulative persistence-work budget per scan, measured with a monotonic clock. These are starting values to validate in the install-host experiment. Stop optional persistence work when that budget is exhausted and query remaining misses online. Keep already validated hits. Opening, maintenance, and closing count toward the measured budget; the implementation must acknowledge that synchronous calls cannot be preempted. Use separate open/read/close and open/write/close scopes, each closed in `finally`. Hold no database connection during OSV network requests. Skip disk access entirely for empty package lists, disabled mode, or no eligible keys. Refresh mode opens only for writes when complete eligible results exist. No import-time opening, timers, or fire-and-forget writes.

Set the busy timeout before enabling WAL or creating the schema. Setup contention disables caching for the scan without failing it. Use immediate write transactions, including eviction and upsert, to avoid deferred read-to-write upgrade races. Complete network work outside transactions. Batch writes, use bounded chunks, and treat ordinary contention/budget exhaustion as debug diagnostics plus the cache summary rather than warnings on every install.

Once WAL is confirmed, use `synchronous=NORMAL` for this rebuildable cache, accepting possible loss of recent cache writes after a power failure. This choice follows [SQLite's WAL synchronization guidance](https://sqlite.org/pragma.html#pragma_synchronous); it is not permission to disable journaling. Verify the effective PRAGMA values in the adapter test. Index the query-start timestamp for pruning/eviction. Parameterized read queries use at most 128 keys, within the existing row/byte chunk limits and tested against the supported SQLite build. A bounded indexed deletion inside the write transaction is sufficient; no separate sweeping service is needed.

Commit complete results with an upsert that replaces an existing row only if the incoming query start time is newer. Concurrent installs may duplicate network work on a cold miss; that is acceptable for v1. They must not lose unrelated rows, publish partial payloads, or allow an older slow request to overwrite a newer successful lookup. Equal timestamps keep the existing row. Freshness remains subject to clock skew within the single-machine trust boundary.

Exception: an invalid or future-dated resident timestamp must not permanently defeat that upsert. Validate the resident row inside the same replacement transaction; allow a valid fresh incoming result to replace invalid resident state. Test a clock rollback followed by a successful online refresh and a subsequent cache hit.

Proposed limits: 64 MiB total accounted entry bytes and 1 MiB payload per entry. Drop the original fixed 10000-entry cap to avoid unnecessary eviction in large projects. Account actual payload, identity, and key bytes, with a minimum charge of 1 KiB per row to bound growth from tiny empty records and metadata. Oversized results remain valid live findings but are not persisted. Evict oldest query timestamps within the write transaction when needed; no write-on-hit LRU. Remove entries beyond the maximum supported TTL in bounded batches. Use SQLite's actual `length(payload)` before retrieving BLOB data, not a trusted byte-count column. Read no more than 128 rows or 4 MiB of payload per chunk, and decode/process each chunk before loading another. The accounting cap is not a hard bound on SQLite filesystem bytes: main-file high-water allocation and WAL can add overhead. Use short-lived readers and ordinary checkpointing, measure disk use, and avoid full vacuum on the install path. Test a workload larger than 10000 small entries and document that workloads exceeding total capacity cannot achieve a fully warm scan.

Unknown cache versions use a separate versioned file; do not perform in-place destructive migration. Cache read, write, permission, corruption, and disk-full failures warn once and fall back to online work; ordinary busy/budget exhaustion uses debug logging as above. Failure to persist a successfully scanned result does not fail an install, even in strict mode. If a database is corrupt, disable it for that scan rather than deleting or replacing a file another process may be using.

For confirmed corruption, include the resolved database path and a recovery instruction: stop installs/scans using that cache, then remove only that dedicated cache database and its sidecar files before retrying. Document this in the README. Do not automatically quarantine an active SQLite database: [SQLite documents corruption risks from unlinking or renaming a database in use](https://sqlite.org/howtocorrupt.html#unlinking_or_renaming_a_database_file_while_in_use). An automated maintenance command can follow later if it coordinates all readers/writers. Permission, lock, and disk-full errors must never trigger destructive recovery.

## Placement and scan flow

- `packages/source-osv/src/client.ts`: typed complete/incomplete results, pagination and detail ownership. No disk access.
- `packages/source-osv/src/cache.ts`: OSV entry schema, key/eligibility helpers, SQLite lifecycle and bounded operations. Keep it source-local until another provider actually needs it.
- `packages/source-osv/src/index.ts`: partition fresh hits and misses, query only misses, persist complete results, apply policy, and run the processor. `processMatches` remains the policy/conversion path.
- `packages/core/src/config.ts` and constants: cache config validation, defaults, mode/environment precedence and directory resolution as appropriate.
- Both scanner factory paths pass options for OSV and `both`; handwritten published declarations, JSON schema, CLI help, both READMEs, and export/type tests are updated together.

Update `createOSVSource`'s options-versus-legacy-ignore discriminator so a cache-only options object is recognized, and mixed legacy ignore fields plus cache options preserve both. Test those cases through the public factory as well as config-loaded scans.

Keep only serializable cache configuration in public source options; clock, store, and transport test dependencies stay private. This retains a usable programmatic opt-in without exposing SQLite handles or requiring a broad source-factory refactor.

Flow: resolve cache mode → read/validate fresh entries → query misses → record complete results → apply strict/lenient completeness policy → reevaluate ignores/severity → return Bun advisories. Ensure closure and write handling also occur on strict failures. Cache misses do not individually issue requests: retain batch querying across all misses.

At normal log level, show OSV cache hits, live package lookups, and incomplete package lookups when caching is enabled. Debug logs include entry age and miss reason. Avoid per-package noise by default. Never print credential-bearing endpoint values. In `source: both`, label statistics as OSV-only; npm still runs normally.

## Implementation sequence

1. **Outcome model PR.** Add deterministic tests for completeness propagation, including clean results, page failure, shared detail failure, unrelated successful packages, repeated/unique token limits, and strict/lenient policy. Prove strict scheduling stops after a failed chunk and marks unstarted packages incomplete. Migrate the private client and source while preserving public APIs. No persistence yet.
2. **Cache PR.** Add config and location resolution, storage, freshness, integration, logging, docs, and packaged-consumer type checks. Cache settings remain opt-in. Prototype SQLite opening and cleanup in Bun's actual security-scanner install host before completing the adapter.
3. **Acceptance and rollout.** Exercise built/packed artifacts in separate temporary projects sharing a user cache. Record cold/warm request counts and elapsed time. Decide any default-enable change only in a later release based on evidence and an explicit freshness policy.

## Acceptance tests

- First scan fetches, second scan makes zero OSV requests; a second repository reuses the same global entry. With `source: both`, only OSV gets this benefit.
- Fresh empty results are reused; failed or partially paginated results are retried next time. Shared detail failures prevent caching every dependent package while unrelated completed packages are retained.
- Changing ignores, ignore expiry, severity rules, or warning reporting changes output without requiring a network refresh.
- Injected clock tests cover exact TTL boundary, changed TTL, future/invalid timestamps, slow queries, no age extension on reads, and refresh/off modes.
- Endpoint, version, scoped name, ecosystem, and format isolation. Auth-bearing endpoints and unresolved versions bypass caching. All tests use temporary user cache locations, never the developer's real cache.
- Unknown/error response envelopes cannot produce cached empty results. Invalid cache settings preserve strict/source/ignore policy. CLI package.json scans bypass persistence, while resolved Bun packages requested through ranges can use it. Mixed snapshots retain the highest eligible severity regardless of input order.
- Corrupt rows/database, unknown versions, disk errors, permissions, and lock contention fall back to live queries without converting scanner failures to success.
- Assert zero disk activity for disabled/empty/ineligible scans, no open database handle during network calls, and no new network chunks after strict terminal failure. Cover config-to-runtime resolution and all path/URL eligibility edge cases above.
- Test newer-only upsert and invalid-resident replacement directly against the storage adapter. Two real Bun processes exercise simultaneous first-open/schema setup, contention fallback, and writes to unrelated keys without loss. Do not add process-kill tests merely to retest SQLite's transaction guarantees; add them only if implementation introduces application-level recovery behavior.
- Eviction and oversized records enforce logical limits without changing live advisory output. Keep actual DB/WAL growth and cold/warm latency measurement as a PR verification experiment, not timing-sensitive permanent CI assertions.
- Actual `bun install` verifies cold/warm scans, fatal cached findings, ignore reevaluation, forced refresh, strict failure after expiry, write failure after a successful query, and connection cleanup. Verify declared minimum Bun support or explicitly adjust the supported version before shipping.
- Run `bun check`, build/pack, and a consumer compile against `dist/index.d.ts`. Tests assert outcomes and request counts rather than timing-only success or merely receiving an array.

## Council review questions

Are the opt-in/one-hour defaults sensible? Is SQLite preferable to per-key files here? Does the completeness model miss a path that could cache a partial result? Are freshness and concurrency rules implementable without excessive complexity? Are cache failures correctly separated from source failures? Which parts should be reduced or deferred before implementation?

## Council review record

- Astra 6.2 requested changes. Incorporated response-envelope validation, mixed-snapshot severity handling, CLI persistence bypass for unresolved package.json inputs, independent cache configuration validation, recovery from future-dated rows, bounded actual read bytes and cache-operation budget, and cache-only/legacy factory option coverage. These amendments have not received a second review.
- Claude Opus 5.5 reported approve with changes. Incorporated independent cache validation, explicit client policy removal, effective transport trust and a project-environment experiment, SQLite setup ordering and immediate transactions, global opt-in documentation, removal of the 10000-row cap, and persisted-schema coverage. Kept bounded reads and an application-level two-process test. Chose short bounded contention waits over a one-second write wait, subject to measurement. Preserved request URL behavior without collapsing meaningfully different paths in cache identity. Kept public serializable configuration while keeping store/clock dependencies private. These amendments have not received a second review.
- Antigravity Gemini 4 Neon reported approve with changes. Incorporated runtime/config separation, strict stop-on-failure scheduling with incomplete outcomes, short read/write connection scopes, WAL NORMAL synchronization, indexed/bounded operations, explicit stored-field projection and UTF-8 byte accounting, timestamp units, exact-version grammar, and cross-platform path cases. Retained CLI range-scan bypass and request-path distinctions. Rejected automatic corruption quarantine because replacing an active SQLite database can corrupt shared state; specified explicit offline recovery instead. Kept the proposed 64 MiB budget and short busy waits pending measurement, rather than treating unverified workload/latency estimates as requirements. These amendments have not received a second review.

## Remaining implementation gates

The design is ready to implement in the two PRs above, subject to the first cache prototype validating Bun install-host SQLite support, environment/transport propagation, minimum Bun compatibility, handle cleanup, and the proposed latency/storage budgets. If SQLite fails that experiment, revise the storage section before proceeding; do not silently substitute a weaker file-cache contract. No council reviewer has approved the final consolidated text in a second pass.
