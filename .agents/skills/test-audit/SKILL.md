---
name: test-audit
description: >-
  Review new, changed or existing MDK tests for missing coverage, redundant
  tests and test-only production code. Use when writing, changing, reviewing,
  trimming or consolidating tests, or improving suite runtime. For a whole
  crate or subsystem, read CAMPAIGN.md.
---

# Test audit

Audit one production owner at a time. Keep the cheapest test that catches the
regression and add proof for contracts no test reaches. Deletion counts and
coverage percentages are measurements, not goals. For a whole crate, read
[CAMPAIGN.md](CAMPAIGN.md).

## Authoring gate

For each new or changed test, name the observable contract, the regression
it catches, and why existing tests miss it. Put the test at the cheapest
layer that runs the owning production code. Keep a higher-layer test only
for a risk that layer adds. Avoid new test-only seams; see below. For a bug
fix, show that the test fails for the intended reason before the fix and
passes after it. If you could not run the failing case, say so in the PR.

## Junk patterns

Reject these patterns in new tests. In an audit, apply the retention bar first:

- assertions that only check `is_ok()`/`is_some()`, or read back fields just
  set, or round-trip derived `Serialize`/`Clone`/`PartialEq` with no byte
  contract;
- expectations computed by the code under test, or snapshots accepted unread;
- negatives that pass on any error: match the intended guard's variant, and
  its message where several guards share one (`StorageError::Backend`);
- rejections of input production never produces, or that a sibling guard
  rejects first;
- mocks or fixtures that supply the ordering, acknowledgement or delivery the
  test then asserts;
- call counts of private helpers or internal sequencing no caller observes;
- the same scenario replayed at every layer with nothing layer-specific;
- a hand-kept list compared with another hand-kept list;
- a race staged by holding a lock for a fixed time (prove contention by
  behavior: a second connection, a raising trigger, a busy handler);
- unordered results compared by index or insertion order;
- a name promising behavior its assertions never exercise.

## Retention bar

Keep a test that is the only proof of: wire and protocol bytes; storage
migrations, persisted shapes, the SQLCipher file rail, rollback; binding
shapes, parity and defaults; convergence, delivery and branch selection; an
`AGENTS.md` invariant (root or nested); a named regression, until a keeper
provably catches it; a name other files reference (Tamarin, vectors,
`SCENARIOS.md`, `PROPERTY_TESTS.md`, `MUTATION_MATRIX.md`, CI, Justfile or
nextest filters, or the land-change smoke). Slow or static is a reason to
move or speed a test up, never to delete it. A source-reading test is valid
only as the cheapest guard of such an invariant, and must fail when its
marker moves. Never delete a test because it fails: it may be reporting a
product bug.

## Test-only seams

Acceptable: a seam that only changes a value the same production path reads
(settlement window, retry budget, clock) or skips cost without changing what
is asserted, and fault/observation/replay seams that serve a contract no
public boundary reaches (`test-crash-hooks`, `test-conformance-snapshot`,
`test-conformance-replay`). Check which features dependent crates enable
before calling a seam unused. Any other seam that skips a production step,
injects state the owner should produce, or exposes internals: move the proof
to the public boundary, then delete the seam with the tests that needed it.
Delete a seam whose last caller you removed; the compiler does not warn about
unused `pub` or feature-gated items.

## Cost

- When writing or refactoring frequently edited async tests, prefer ordinary
  synchronous helpers for cohesive fixture setup and related assertions.
  For example, build a recovery request and check the resulting jobs in
  separate helpers. Keep the awaits, timeout and ordering visible in the
  test. Preserve the existing Tokio runtime, clock and task lifetimes.
  [MDK measurements](https://github.com/marmot-protocol/mdk/issues/5157#issuecomment-8189137025)
  showed faster warm rebuilds for some helper edits. Avoid bulk conversions
  or a custom runtime just for compile speed. Before a performance-only
  refactor, compare the same representative warm edits on both layouts
  with the same test filter and features.
- Add tests to an existing binary unless features, a nextest test group or
  process isolation need a new one. For a `[[bin]]` in a package with a
  library, set `test = false` and run its unit tests from the library
  through a `#[cfg(test)] #[path = "bin/<name>.rs"]` module.
- Await produced state, or use `tokio::time::pause`/an injected clock; reuse
  the existing harnesses (`HarnessClient`, `TransportBus`, the Nostr stack
  harness, the app-runtime journeys).
- Report each new or changed test's nextest wall time. Over 5 s it must prove
  something no cheaper layer can; over 30 s it belongs in a dedicated CI job
  or test group, with the reason in the PR.
- In-memory storage unless the contract is the file, encryption, locking or
  what survives a reopen. Never drop a reopen or second-connection read from
  a test you keep or move (open-time code breaks only what survives a
  restart); cut cost with `SqlCipherKey::raw` unless the key is the contract.

## Flakes

Fix them in `just flake-report` order, at the root cause: await the needed
state, never raise a timeout, add a retry or loosen an assertion. Prove the
fix with the `just flake-stress` line the report prints for the test (0
failed iterations), giving failed/total before and after when it reproduced
locally. After removing waits, lock in the lower count with
`just test-timing-ratchet --update`.

## Audit evidence and report

Discovery is read-only, and candidates are reported before any edit. For
each: the exact test and the failure it detects today; non-test callers of
what it covers; the keeper, or why there is no contract; why it exists
(`git log -S`, its PR) and what deleting it unlocks; the risk and the focused
command that validates the change. No evidence, no deletion; keep ledgers out
of the repository.

After the change: run the owner's and its siblings' tests and the root
verification for each crate touched (all-features clippy catches orphaned
helpers). Update everything naming a removed or renamed test or binary
(nextest config, workflows, Justfile, `scripts/`, simulator registries,
crate `AGENTS.md` file maps). `just test-hygiene-gate` catches missing
function names in exact filters in CI, Justfile and nextest config. It does
not check module paths or regex filters. Run `just simulator-filter-contract`
when changing simulator filters. For each consolidated contract, break the
production owner once, confirm the keeper fails, then restore it. Report
what you removed and why, contracts and their keepers, before and after counts
of test lines, production lines and binaries, wall time, and seams removed.
Land through `.agents/skills/land-change`.
