# AGENTS.md - crates/marmot-app/src/runtime/onboarding

Account setup, generated setup procedures, and teardown fence rules. For crate-wide invariants, global safety rules,
Tier 1 approval gates, and verification reconciliation see [`../../../AGENTS.md`](../../../AGENTS.md) and
[`../AGENTS.md`](../AGENTS.md). Module paths below are relative to `crates/marmot-app/`.

## Rules

- Keep account setup's state out of `AccountManager` (mdk#2782). Setup's in-memory state is `SetupState`, whose
  fields are private to `runtime/onboarding/`; setup's code runs on `AccountSetup` (that state paired with an
  `AccountManager`, both borrowed: an owned manager clone was ~3 KB before `MarmotApp` became `Arc`-backed (now <600 B) and, nested under every reconcile, overflowed the
  debug tokio worker stack in the CLI daemon test; spawned tasks capture the owned pair and borrow it inside), and
  generated setup's procedures stay `MarmotAppRuntime` methods in that module tree. Hosts reach onboarding through
  `MarmotAppRuntime::account_setup()`; `AccountManager` exposes no onboarding methods.
  Helpers that only return another future return it directly: extra async wrappers hit the simulator's layout-depth limit.
  `AccountManager` holds one `SetupState` for five hooks only, each where it is called: reconcile (worker transaction
  held; it never takes it again), the teardown fence (removal and sign-out, before the worker transaction), removal
  (under the transaction, after the removal commit point), the direct-write check (under the transaction, before
  `write_without_worker` writes) and shutdown's two phases (before the post-mutation catch-up drain; after the first reaper
  drain). A generated setup background task continues only the account it was scheduled for
  and ends once that account is removed, signed out or set up; it never resumes or creates another identity
  (whitenoise-ios#1302). Every teardown takes the fence before it touches the account, and the runtime's `sign_out`
  and `sign_out_and_wipe` take it before their first stage. The fence cancels the attempt in flight (an attempt
  inside synchronous code stops when that code returns) and holds the task; no attempt starts while any fence is
  held. When the last one drops the task checks again, so a cancelled or failed teardown leaves the account
  publishing, and `sign_in_account` schedules a setup its sign-out ended. It checks the worker gate through
  `SetupRecords`, which reads durable records only. Runtime sign-out, wipe and removal also wait for admitted
  foreground generated setup and interactive onboarding steps sharing the per-account transaction, including their
  network work. Wipe takes this fence before its network stages and passes it into local removal,
  rather than taking the foreground transaction again. Local removal takes generated preparation admission only
  after foreground setup finishes. Preparation captures the effective context with its chosen identity.
  Resolve selection once under local admission: no eligible journal means fresh creation, not another lookup.
  An existing selection uses `Continue` even if another attempt clears its journal. A cleared journal may mean
  successful completion: coalesce from current completion data, never relabel a local snapshot as network-ready.
  New setup skips signed-out and unlinked journals instead of reviving those accounts or refusing all later creates.
  Teardown rechecks the captured public key after its fence wait and rejects a label reused for another identity.
  Setup reaches workers only through the worker-lifecycle surface
  commented on `AccountManager` in `runtime/mod.rs`, each call keeping its lock state: the worker transaction is a
  tokio `Mutex` and not reentrant. A worker setup takes out of the map is reaped through setup's cancellation
  registry, never `worker_reapers`. Teardown lock order: the background setup fence, the per-account onboarding
  transaction, generated local preparation admission (removal only), the worker transaction, then the worker map.
  Local preparation never waits for the onboarding transaction. The cancellation registry precedes the per-account
  state lock.

## Verification notes

- Focused tests live in `src/runtime/onboarding/tests.rs`; stress edits with
  `just flake-stress marmot-app 'test(=<name>)' 5`.
- Edits to `src/runtime/onboarding.rs` or `src/runtime/onboarding/` automatically un-skip
  `three_linked_devices_converge_after_competing_edits_and_a_durable_reopen` in fast-mode `just dependents-nextest`.
