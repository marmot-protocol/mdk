# AGENTS.md - crates/marmot-app/tests

Integration test package (`marmot-app-tests`) and crate-wide test execution rules. For crate-wide invariants, global
safety rules, Tier 1 approval gates, features, and full verification reconciliation see [`../AGENTS.md`](../AGENTS.md).
Module paths below are relative to `crates/marmot-app/`.

## Test relay and runtime rules

- Keep local test relay code in tests; production app runtime should talk to Nostr relay URLs through the adapter.
- A test relay behaves like a relay: every injected relay client a plane reads (`ScriptedPushRelayClient`, and the
  smaller fakes such as onboarding's `Network`) answers every REQ it accepts with EOSE on each relay, sent through its
  `relay_notification_source` (a `ScriptedRelayMessages`) to the plane's own dispatch. A test that needs a relay still
  replaying, never finishing, or closing a REQ asks for it (`hold_replies`, `release_held_replies`,
  `close_subscription`) with a one-line reason. Never call the plane's adapter in place of a relay message. A relay
  connects at its first REQ unless the fixture connects it first (`connect_relays`), and the plane restarts a REQ issued
  before it heard the connection, counting it only from its EOSE; a fixture whose tests read live tails, coverage or
  debt connects its relays before the account subscribes, as a running app's are.

## Feature gating, async flavor, and stack headroom

Tests that require shortened production policy intervals must use
`#[cfg(feature = "test-policy-overrides")]` in `src/` unit tests (or
`#[cfg(marmot_app_feature = "test-policy-overrides")]` in `tests/` integration
tests); normal test builds deliberately ignore those configuration overrides.

Async tests in `src/` and `tests/` default to `#[tokio::test(flavor = "multi_thread", worker_threads = 2)]`, the flavor
every production binding uses; a test that needs more workers sets its own `worker_threads`. Composed whole-app
`#[test]`s run through `run_composed_app_runtime_test`, which builds the same two-worker runtime with every thread on an
8 MiB stack; a test that builds its own runtime uses `Builder::new_multi_thread()` with `worker_threads(2)` and gives
every thread its stack (`thread_stack_size`). Only a test that needs one thread stays off it:
`#[tokio::test(start_paused = true)]` for a clock paused from the start (Tokio allows that only on the current-thread
runtime), otherwise `flavor = "current_thread"`, `run_composed_app_runtime_test_on_one_thread`, or
`Builder::new_current_thread()` with a `//` comment on the line above saying why.
A debug build gives every future an async body awaits inline its own slot in that body's poll frame, so a test or
shared fixture with many large awaits can hold megabytes of the 4 MiB test thread stack. Await those through
`crate::client::boxed`, and have a shared async fixture return a boxed future, as `src/tests/device_pairing.rs` does;
never raise `RUST_MIN_STACK` instead. `clippy.toml` enforces `enum-variant-size-threshold = 128` via crate-level
`#![deny(clippy::large_enum_variant)]`, and `src/tests/stack_headroom.rs` guards key struct and debug future sizes.
When a multi-thread test waits for an effect, wait for the state it expects rather than the next event: other
tasks run between your steps, and window subscriptions keep only the latest snapshot. `Notify::notify_waiters` reaches
only waiters already registered, so a fixture signal either uses `notify_one`'s permit or the waiter `enable()`s its
`notified()` before announcing it waits.

## `marmot-app-tests` package and planner notes

- `tests/` is a separate Cargo package (`marmot-app-tests`, `tests/Cargo.toml`) with three test binaries: `app`
  (`tests/app/main.rs`), `relay_runtime` (`tests/relay_runtime.rs`), and `relay_telemetry_otlp`
  (`tests/relay_telemetry_otlp.rs`). Gate on linked `marmot-app` features via `cfg(marmot_app_feature = "...")`, never
  `cfg(feature = "...")`.
- `scripts/verify_plan.py` scopes edits under `tests/` to `marmot-app-tests` and does not infer `marmot-app`
  test-owner filters or `--features otlp-export` automatically. Run feature-gated integration tests explicitly:
  - `cargo nextest run -p marmot-app-tests --test app -E 'test(/^partial_sync_summary::/)' --features test-policy-overrides`
  - `cargo nextest run -p marmot-app-tests --test relay_telemetry_otlp --features otlp-export` (see also
    [`../src/audit_log/AGENTS.md`](../src/audit_log/AGENTS.md) for relay-telemetry and OTLP exporter rules)
  - `just flake-stress marmot-app-tests 'test(=<name>)' 5` (for tests enabled under `Justfile` `test-features`; use a
    plain `cargo nextest run -p marmot-app-tests --features otlp-export ...` for `otlp-export` tests).
- Run `just agent-rules-gate` after adding or changing tests to verify `marmot-app-tokio-test-flavor`,
  `marmot-app-rust-min-stack`, and `marmot-app-test-features`.
