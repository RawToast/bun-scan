# bun-scan (Blood) Parity & Experiment Checklist

Living checklist for the Blood rewrite experiment in `experiments/blood/`, mapped against the TypeScript implementation and project backlog (`docs/scanner-improvements.md`, `docs/global-cache-plan.md`).

## Done (v0 Prototype)

- [x] Blood package + capability-sandboxed `http` & `verify` deps (`package.blood`)
- [x] SemVer 2.0 parser/comparator + OSV disjoint `SEMVER` range evaluator + 300-trial PBT (`semver.blood`)
- [x] CVSS v2.0 / v3.0 / v3.1 base scoring + numeric validation + `database_specific.severity` mapping (`cvss.blood`)
- [x] OSV `/querybatch` + `/query` pagination, token-cycle detection, concurrent `/vulns/{id}` via `execute_all`, batch-length & detail-ID checks, strict vs lenient mode (`osv_client.blood`)
- [x] Advisory normalization, URL prioritization, description truncation, basic ignores (`processor.blood`)
- [x] Standalone CLI (`test`, `scan`, `match`, `stdin`) + live HTTPS/TLS verification + 20 passing tests + 0 lint findings (`main.blood`)

## Phase 1 — Core OSV & Config Parity

- [x] **Config files & precedence:** Load `.bun-scan.json` / `.bun-scan.config.json` with exact TS precedence (`file > env`, except `BUN_SCAN_FAIL_ON_SCANNER_ERROR` overrides file), plus strict-mode config error handling.
- [x] **Full ignore policy:** Package-specific rules (`vulnerabilities`, ISO 8601 `until` expiry evaluated via injected `std.sys.Clock`, `reason`), plus normal-level logging of suppressed findings.
- [x] **HTTP retries & backoff:** Retry transient 5xx/408/429/transport errors and malformed responses inside the retry boundary; fail fast on non-retryable 4xx.
- [x] **Complete vs incomplete `PackageLookup` model:** Per-package `Complete | Incomplete` outcomes, finite page cap (100 pages), strict `stop_on_failure` scheduling, and strict response-envelope validation (`deny_unknown_fields` on root/page envelopes).
- [x] **CVSS v4.0 base scoring:** Full v4.0 vector validator (including optional threat/environmental metrics) + macrovector base scorer.
- [x] **Order-independent dedup:** Apply ignores _before_ deduplicating `(package, id/alias)`, keeping highest severity (`Fatal > Warn`) and merging aliases regardless of input order.

## Phase 2 — Multi-Source & npm Registry Parity

- [x] **SemVer range matcher (`satisfies`):** Support npm `vulnerable_versions` expressions (`>=`, `<`, `||`, `^`, `~`, wildcards) + PBT against edge cases.
- [x] **npm Registry source:** `POST /-/npm/v1/security/advisories/bulk` with gzipped request body, chunked batching, severity mapping, and GHSA extraction from URLs.
- [x] **Multi-source coordinator:** `source: osv | npm | both` running sources concurrently via `std.tasks.Tasks` + alias-group deduplication (`Fatal > Warn`).
- [x] **`bunReportWarnings` policy:** Option to log `warn` advisories locally and return only `fatal` advisories.

## Phase 3 — Bun Integration & Real-World UX

- [ ] **Thin Bun `scanner.ts` stdio shim:** 30-line TS wrapper calling `bun-scan-blood stdin` so we can run it inside a real `bun install` against local fixtures.
- [ ] **Direct `bun.lock` parsing:** Scan resolved versions from `bun.lock` directly instead of stripping `^`/`~` from `package.json`.
- [ ] **Differential test suite:** Run both the TS scanner and Blood binary against the same local HTTP fixture server and assert identical advisories.

## Phase 4 — Stretch / Backlog

- [ ] **Global persistent OSV cache:** Implement `docs/global-cache-plan.md` (complete-only persistence, TTL via `std.sys.Clock`, endpoint namespacing, `BUN_SCAN_CACHE=off|on|refresh`).
- [ ] **Model checking with `verify.spec`:** Formally check the completeness + cache state machine (proving no incomplete/failed lookup can ever be persisted as clean).
