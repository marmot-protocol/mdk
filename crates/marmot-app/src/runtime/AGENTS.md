# AGENTS.md - crates/marmot-app/src/runtime

Runtime orchestration, managed account workers, commands, and subscriptions. For crate-wide invariants, global safety
rules, Tier 1 approval gates, features, and full verification reconciliation see [`../../AGENTS.md`](../../AGENTS.md).
Module paths below are relative to `crates/marmot-app/`.

Related module rules (read when editing the named files under `src/runtime/`):
- Account setup / onboarding (`onboarding.rs`, `onboarding/`): [`onboarding/AGENTS.md`](onboarding/AGENTS.md)
- Account worker `select!` fairness (`submission_yield_turns`), durable send turns, and seating/stopping `SpawnedRunner` (`account_worker.rs`): [`../client/history_recovery/AGENTS.md#rules`](../client/history_recovery/AGENTS.md#rules) (never let recovery-runner or native-admission turns at the loop top clear `submission_yield_turns`)
- Off-worker Welcome waves, Welcome route lookups, fanout tails, detached pairing outbox publishes, and shared T1–T3 / L1–L3 task lifecycle rules (`account_worker/welcome_runs.rs`, `account_worker/welcome_route_lookups.rs`, `account_worker/fanout_tails.rs`, `account_worker/pairing_outbox.rs`, `account_worker/push_triggers.rs`): [`../client/AGENTS.md#welcomes-small-state-and-invitation-decisions`](../client/AGENTS.md#welcomes-small-state-and-invitation-decisions)
- Off-worker sign-in slot reads, `WorkerInbox` FIFO, `PARKED_LIMIT`, `DEFERRED_COMMAND_LIMIT`, and sign-in read T1–T3 / L1–L2 (`account_worker/sign_in_reads.rs`, `account_worker/read_queue.rs`): [`../client/device_group/AGENTS.md#sign-ins-removal-pq-pinning-and-compromise-warnings`](../client/device_group/AGENTS.md#sign-ins-removal-pq-pinning-and-compromise-warnings)
- Published read state `A` (`read_from_state`, `read_group_from_state`, `worker_fences.rs`): [`../client/AGENTS.md#published-read-state-a-and-worker-fences`](../client/AGENTS.md#published-read-state-a-and-worker-fences)
- Media & idle housekeeping (`attachment_storage.rs`, `account_worker/attachments.rs`, `draft_files.rs`): [`../media/AGENTS.md`](../media/AGENTS.md)
- Audit delivery tracker & status (`audit_tracker.rs`, `audit_delivery_status.rs`, `audit_otlp_delivery.rs`): [`../audit_log/AGENTS.md`](../audit_log/AGENTS.md)
- Account worker inbox relay checks (`account_worker/relay_checks.rs`): [`../../AGENTS.md#code-map-crate-root-and-shared-dependencies`](../../AGENTS.md#code-map-crate-root-and-shared-dependencies)

## Rules

- Keep runtime orchestration, managed account workers, and subscriptions in the `src/runtime/`
  module instead of regrowing `src/lib.rs`. The module splits along these seams: `mod.rs` (the `MarmotAppRuntime`
  orchestration core — construction/start/shutdown, shared services, lifecycle, module wiring and re-exports),
  `account_worker.rs` (the per-account worker loop, reconnect backoff, and runtime-event publishers; its boxed domain command enum lives in `account_worker/command.rs` and per-domain command dispatch in `account_worker/dispatch.rs`),
  `subscriptions.rs` (the `Runtime*Subscription` handles and the materialized-timeline window), `commands.rs`
  (`AccountManager`'s helpers that ask a worker and await its answer, and the operations that no feature file holds yet),
  `devices.rs` (linked devices, sign-ins and peer keys), `onboarding.rs` and `onboarding/` (account
  setup: durable preflight, cancellation, advisory installation detection, the usage-diagnostics pause
  observation in `onboarding/analytics.rs`, generated setup's procedures in
  `onboarding/generated_setup.rs`, and its background tasks and teardown fence in `onboarding/generated_setup_tasks.rs`), `audit_tracker.rs` (the forensic audit-log tracker's
  v5 delivery worker), `audit_otlp_delivery.rs` (the explicit one-account v5 OTLP attempt), `event_routing.rs` (pure
  `MarmotAppEvent` classification/routing helpers), `avatar.rs` (local identity-avatar demand and bounded maintenance),
  `avatar_access.rs` (bounded local native batches), `attachment_history.rs` (bounded local attachment discovery and
  shared-parser presentation), `attachment_access.rs` (read-only source-slot availability and verified local byte
  ranges), and `account_worker/attachments.rs` (durable attachment demand admission, fair background transfer capacity
  and publication into the account's media store). Other runtime modules are listed in the Module map below. Keep `mod.rs` re-exporting the
  moved public types so `crate::runtime::Item` and the `marmot_app::...` paths stay stable.
- Write each host operation that an account worker carries out in one place: as a documented `MarmotAppRuntime` method in
  the file of its feature, such as `runtime/devices.rs`. It asks the worker through the helpers in `runtime/commands.rs`
  (`send_command`, `read_command`, `read_from_state`). `AccountManager` gets no copy of it.

## Module map

- `src/runtime/`: `worker_startup.rs` (per-account startup admission and retry backoff),
  `account_worker/command.rs` (`AccountWorkerCommand` boxed domain sub-enums, mdk#3811, and `policy()`: what the worker
  asks about each command, one exhaustive table per domain),
  `account_worker/dispatch.rs` (per-domain `#[inline(never)]` worker command dispatchers, mdk#3811),
  `account_worker/recovery_credits.rs` (process-wide recovery credit pool), `account_worker/read_queue.rs` (host-read
  and mutation queue-wait telemetry: `ReadReply`, the read classes, the worker-unit gauge with its unit durations and
  over-budget counts, and the lane's A reader, mdk#3273; observes only, never reorders; and `WorkerInbox`, the
  host's channel beside the worker's own, mdk#3466;
  `account_worker/tests/writer_hold_tests.rs` pins the writer holds that step 3 of the runtime-concurrency pass
  removes; its module doc lists the holds pinned elsewhere or not at all), `account_worker/welcome_runs.rs` (the
  worker's running Welcome waves and the `Drain`s and pending-deliveries reads that wait for them, mdk#3466; `account_worker/tests/welcome_wave_tests.rs`
  owns what the worker decides of a wave), `account_worker/sign_in_reads.rs` (the worker's sign-in slot read and the
  host check that keeps its place behind it, mdk#3466; `account_worker/tests/sign_in_read_tests.rs` owns what the
  worker decides of a read), `account_worker/welcome_route_lookups.rs` (the worker's inbox lookups of route-less
  invitees, mdk#2261; `account_worker/tests/welcome_route_lookup_tests.rs`), `account_worker/push_triggers.rs`
  (bounded off-lane `kind 446` push-trigger retries and opportunistic server `kind 10050` lookups, mdk#4668),
  `account_worker/pairing_outbox.rs` (single-flight detached `kind:1059` pairing outbox publishes and bounded
  `PairingCancel` / new-device `PairingConfirm` shutdown draining, mdk#5229),
  `conversation_window.rs`, `chat_list_window.rs`,
  `presentation.rs`, `presented_chat_list.rs`, `account_attention.rs` (presentation windows and account-switcher
  attention), `chat_list_selection.rs` (select-all IDs and revalidation), `user_blocks.rs`, `moderation.rs` (reports, admin labels and operator moderation reports),
  `local_submissions.rs`,
  `attachment_controls.rs`, `attachment_permission.rs`
  (runtime-only network approval; never restore it from disk).

## Verification notes

- Host reads added or moved in `src/runtime/*.rs` must stay in sync with
  [`docs/marmot-architecture/runtime-latency-telemetry.md`](../../../../docs/marmot-architecture/runtime-latency-telemetry.md)
  (`marmot-app-read-classes-doc`); run `just agent-rules-gate`.
- Slow `marmot-app` tests automatically un-skip in fast-mode `just dependents-nextest` per `FAST_MODE_SLOW_APP_TESTS`
  in [`scripts/dependents_nextest.py`](../../../../scripts/dependents_nextest.py) (recovery/retry/delivery groups on
  `account_worker*` and `event_routing.rs`; attachment-transfer tests specifically on `account_worker/attachments*` and
  `src/media/`).
