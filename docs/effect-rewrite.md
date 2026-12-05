# Effect rewrite proposal

Status: proposed, 2026-12-05. The Effect migration has not started. Initial correctness fixes and their regression tests are implemented; see the [scanner improvement backlog](scanner-improvements.md).

Effect is a plausible fit for bun-scan's asynchronous operations. It can make errors, dependencies, retry policies, concurrency, and resource lifetime consistent across sources. The benefit for agent-authored code is stronger compiler feedback and fewer independent conventions. That benefit still depends on accurate domain types and tests.

## Recommended boundary

Keep the caller's contract familiar: Bun calls `scanner.scan({ packages })` and receives a promise of Bun advisories. Internally, run one Effect program for that scan and convert its result at the boundary. Keep pure scoring, ignore matching, and finding deduplication as ordinary functions.

An internal source operation describes its successful report, expected failures, and required services through `Effect<SourceReport, SourceError, SourceServices>`. These names describe the proposed contract, not existing exports.

Ownership:

- Source adapters own transport, response decoding, source pagination, and package-to-finding associations.
- The coordinator owns source concurrency, completeness aggregation, and strict or lenient failure policy.
- The persistent cache accepts only complete, validated package results. It does not store ignore decisions.
- Pure policy functions own severity, aliases, ignore decisions, and reporting rules.
- The Bun adapter owns runtime execution, final logging, and conversion to `Bun.Security.Advisory`.

Model each package result as either complete or incomplete. Both can contain findings; incomplete results also identify failures. A complete empty result means the source successfully found nothing. An incomplete empty result must never enter the persistent cache as clean.

Keep source, ecosystem, exact name and version, advisory ID, and aliases until final Bun conversion. For partial failures, preserve successful findings and report missing coverage. Expected source failures should reach the coordinator as typed values. Defects and interruption need a deliberate boundary policy; never indiscriminately recover every failure with an empty list.

## Why Effect fits these requirements

[Effect's core model](https://effect.website/docs/v4/onboarding) tracks success, expected error, and dependency types. This could replace scattered catches and the string inspection in our [retry implementation](../packages/core/src/retry.ts). HTTP failures should carry status, source, and retry information explicitly.

Use services for network and filesystem access, configuration, and persistent cache storage. Test implementations can replace these services without mutating `globalThis.fetch`, environment variables, or a module-level sleep function. [TestClock](https://effect.website/docs/v4/testing/testclock) supports deterministic retry, timeout, expiry, and rate-limit tests.

Structured concurrency can bound request work and clean up interrupted operations. Connect interruption to HTTP abort signals. In lenient mode, collect independent source outcomes so one failure does not cancel successful coverage. Persistent writes must have explicit completion and cleanup behaviour.

[Effect Cache](https://effect.website/docs/v4/caching/cache) can share concurrent in-process lookups. It is not the persistent cross-process security cache specified in the backlog. Its documented failure caching also needs an explicit policy; wrapping a source in a generic cache does not establish complete-result guarantees.

## Alternatives and costs

Keeping promises and Zod is viable. Discriminated results, injected dependencies, and a common request scheduler would address many of the same issues with less migration cost. This remains the fallback if an Effect implementation adds more concepts than it removes.

Using Effect for orchestration and I/O is the recommended candidate. It concentrates the adoption where retries, cancellation, partial failures, and dependencies already interact. Domain functions remain small and independently testable.

Converting every helper, schema, export, and test to Effect in one pass adds unnecessary uncertainty. Existing public exports include Zod schemas and source factories with promise-returning scan methods. Replacing their types is an API change even if the CLI still works. Preserve public contracts during the initial migration, or explicitly plan a major release. Avoid permanent duplicate schema definitions if Effect Schema is adopted later.

Measure installation-time import cost, cold startup, memory, and published artifact size. Also check logger output and runtime disposal under Bun's scanner host. Effect cannot repair an incorrect CVSS algorithm or a missing pagination rule by itself.

## Existing tests and their limits

After the initial correctness fixes, `bun check` passed on 2026-12-05 with 228 tests across all four packages, plus formatting, lint, and compilation. The packed scanner also passed five actual Bun install scenarios using local registry and OSV fixtures.

Useful contracts already cover strict versus lenient behaviour, environment overrides, ignore aliases and expiry, source factories, multi-source merging, and the scanner interface. Preserve those behavioural assertions.

The suite also has weaknesses:

- The old CVSS fixture appended `/9.8` to a vector, hiding broken scoring. [Severity tests](../packages/source-osv/src/__tests__/severity.test.ts) now cover standard v2–v4 vectors and malformed scores. Preserve these corrected expectations during migration.
- The [scanner tests](../packages/scanner/src/__tests__/scanner.test.ts) previously called live OSV and often asserted only that the result was an array. A CI timeout prompted replacing those calls with a local HTTP fixture and adding exact finding and query assertions. Preserve this deterministic coverage during migration.
- Failure tests mutate global fetch and sleep behaviour. Move those test arrangements to injected services as the implementation changes.
- [Export tests](../packages/scanner/src/__tests__/types-sync.test.ts) check runtime names. They do not prove the handwritten declarations match actual signatures. Add a consumer typecheck against the built package.

Old behaviour is a compatibility reference, not an oracle for known bugs. Keep valid expected outcomes; replace weak fixtures and explicitly record intentional correctness changes.

## Proposed migration

1. Add deterministic fixtures and failing regressions for standard CVSS vectors, OSV query mapping, batch pagination, malformed responses, and incomplete lookups. Keep live service smoke tests separate.
2. Establish reusable source and scanner contract tests with a controllable HTTP server or injected transport. Run both implementations against the same fixtures where behaviour should match.
3. Implement one OSV flow with Effect behind the existing public scanner contract. Include timeout, retry, partial failure, and cancellation. Compare complexity and measured overhead with the promise-based implementation before committing to the migration.
4. Migrate npm and shared orchestration in reviewable steps. Remove obsolete internal helpers once their callers are migrated. Preserve public APIs according to the release decision.
5. Add persistent caching against the complete-result model. Test expiry, failed details, ignore changes, endpoint separation, concurrent writers, and retry after incomplete work.
6. Add Snyk if API access and coverage justify it. Consider reporting changes separately from provider migration.
7. Verify the built npm artifact in a temporary Bun project using an actual install-triggered scanner invocation. Test strict and lenient results, cancellation, and runtime cleanup. Run `bun check` before commits.

## Agent implementation conventions

Pin a supported Effect version and use matching documentation. The official project describes Effect 4 as LTS, and the [4.1 release](https://effect.website/blog/releases/effect/41) is published. [Bun platform services](https://effect.website/docs/v4/api/platform-bun) are available. Older v3 and v4 beta examples should not be mixed into a pinned implementation.

Keep one representative source implementation as the pattern for agents. Use a small set of expected error variants, resolve live services at the composition boundary, and forbid unobserved background work in scan paths. Add targeted compile-time contract checks rather than relying only on prose instructions.

The adoption decision remains open until the OSV implementation proves its contract tests and acceptable startup cost. The intended result is a scanner whose partial failures and cache eligibility are explicit and testable.
