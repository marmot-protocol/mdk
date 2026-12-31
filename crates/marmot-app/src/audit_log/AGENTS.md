# AGENTS.md - crates/marmot-app/src/audit_log

Forensic audit log v5 capture/delivery/retention, relay telemetry export, and diagnostics observability tests. For
crate-wide invariants, global privacy-safe logging rules, Tier 1 approval gates, and verification reconciliation see
[`../../AGENTS.md`](../../AGENTS.md). Module paths below are relative to `crates/marmot-app/`.

## Rules

- Keep the forensic audit-log feature in `src/audit_log.rs`: the `AuditLog*` DTOs, the host-supplied
  `AuditLogSource` metadata, salted-hash identity derivation, and the `MarmotApp` methods for audit settings,
  recorder open/build, file enumeration, and path validation/resolution/removal. Audit-log unit tests live in its own
  `#[cfg(test)] mod tests`. Recorded rows leave the device only through v5 OTLP delivery; there is no file upload.
- Keep the bounded live v5 Welcome capture in `src/client/audit_v5_probe.rs`, and product decisions out of it. It
  records receipt/peel, app join/checkpoint, and bounded stored-group snapshots through the installed recorder; the
  sender's Welcome rows, founding and invite alike, are the account runtime's (`marmot-session`
  `runtime/welcome_audit.rs`), never the probe's; tests retain an in-memory probe for focused product-boundary
  assertions. Do not infer ACKs, recipient joins, or durable writes from another boundary. See
  `tests/audit-v5-welcome-probe.md` for historical subset measurements.
- Keep the v5-only recovery-owner and transport-cursor audit rows in `src/client/audit_recovery.rs`
  (`recovery_need_changed`, `transport_cursor_advanced`). Record at owner seams only: loss import through
  `synchronize_recovery_loss` (never call the storage import directly from client code), the notice publication seam
  and dismissal, and cursor commits after their save succeeds. The attempt and reassessment kinds went with the
  owner's grant; the recovery runner records its own turns.
  Never add a row per scheduler evaluation, per live ingest, or on the router path; the router only counts
  placements. Rows are best effort: an audit-only read that fails skips the row, never the recovery step. The
  account owner's native input goal uses cause `subscription_replay` in those existing rows, without loss
  charges or history certificates. The coverage ledger raises no notice (mdk#3308), so no `notice_shown` or
  `notice_dismissed` row carries `unproven_history` any more. `subscription_eose_repaired` remains historical decoding only. The publication seam drains the
  adapter's queued subscription refusals (`take_subscription_refusals`) into one `subscription_refused` row. Scenario
  tests live in
  `src/client/audit_recovery/scenario_tests.rs`.
- The configured audit OTLP/HTTP sender is `marmot-observability`'s `src/audit_otlp_sender.rs`, which hosts name as
  `marmot_app::audit_otlp_sender`. It accepts an owned local-delivery batch,
  checks the prepared destination, preserves each original v5 JSON body inside the restricted OTLP JSON envelope,
  and maps only complete, retryable (`409`/`429`/`5xx`) and rejected (`400`/`413`/`422`, finished as permanent)
  receiver outcomes to local finish actions. Blocked and unknown outcomes retain the prepared range. Runtime
  tracker/manual triggers and additive native bindings configure it; there is no default v5 destination.
- Keep per-account v5 delivery status in `runtime/audit_delivery_status.rs`, in its own
  `audit-otlp-delivery-v5/delivery-status.json` beside (never inside) the cursor. Each tracker attempt records its
  typed outcome there inside its own audit export admission, before its reservation drops, so status writes follow
  attempt order; never record from a separate reservation. Routine healthy outcomes rewrite it at most every 10 s. A receiver block pauses automatic
  passes for the sender fingerprint it was recorded under; a changed sender or a manual tracker update is the
  retry. Local failures keep the bounded retry timer. `audit_delivery_status` only reads these files.
- Keep process-local audit export admission in `src/audit_export_lifecycle.rs`: one active attempt per account, short
  local admission under `storage_lifecycle`, and cancellation on consent, deletion, account removal, destination change,
  or close. Never hold local guards across HTTP or wait for HTTP before releasing the root lease on terminal close.
- Record new opt-in sessions into distinct v5 files and deliver strictly validated v5 JSONL through OTLP. Historical
  v4 files are never sent anywhere; they stay listable and deletable until retention expires them. Never migrate or
  send v1-v3 or key-reveal files. On exclusive-root startup, `audit_log/legacy_cleanup.rs` deletes
  reserved v1-v3 filenames and their segments, and the retired v4 upload's `audit-upload-checkpoint.json` sidecar,
  from `accounts/` and failed-wipe `.wipe-tombstones/` remnants without reading payloads, even when recording is
  disabled. Match the frozen 32-lowercase-hex legacy engine ID,
  not the current audit ID width; pin the live layout through AccountHome-backed tests.
  Keep this after lease acquisition and before exposing the app; never traverse symlinks or delete v4/future
  filenames, names outside the reserved legacy forms, or the separate key-reveal log. Unexpected containers
  and other cleanup errors are reported with aggregate counts, are nonfatal, and retry on next open.
  Account/device names are forbidden in rows; hardware model is system-sourced, never a label.
- Automatic v5 delivery triggers use a fixed 30-second window and the size-1 coalescing queue in
  `runtime/audit_tracker.rs`. Later triggers cannot postpone that window or shorten a failure cooldown. The manual
  tracker pass is immediate. Automatic failures retry after 60 seconds, doubling up to five minutes. Without a
  configured OTLP sender no pass is scheduled. Shutdown cancels pending or in-flight automatic work; unacknowledged
  data remains on disk.
  Tests may shorten the window per runtime via `test-policy-overrides`; paused-clock tests pin the production default.
- `audit_log/retention.rs` owns the local forensic retention policy, independently of uploads and consent: a
  host-configured maximum age (1-30 days, default 30) and per-account size budget (default 256 MiB, at least 16 MiB),
  persisted in shared storage. The budget evicts the oldest sealed segments only when no delivery cursor still owes
  them (mdk#3300); undelivered data leaves only by age, recording an `ExpiredUndelivered` gap, or by explicit clear.
  Sweep metadata on exclusive-root startup and hourly across accounts and failed-wipe remnants, independent of
  account workers; check budgets on request (recording activity, delivery passes), spaced at least 30 seconds. Use a size-one candidate queue and per-file storage admission. Retire through local delivery before
  unlinking; drain directory-local cursor work, cancel only a prepared attempt owning that inode and block new
  reservations for that directory. Other uploads must remain valid; never globally fence orphan/tombstone cleanup;
  never rewrite rows or unlink the actual live inode. Serialize the weak registry with writer creation and let the
  recorder recheck metadata and protect its canonical/actual backing paths under its own lock.
- Keep the relay-telemetry export path in the relay plane (`transport-nostr`, rollup in its `src/telemetry.rs`) and
  `marmot-observability`'s `relay_telemetry_export.rs` (exporter, including the `RelayTelemetryExporter::new`
  constructor). It is
  opt-in and off by default: `RelayTelemetryExporter::new` is the single construction gate, relay-identity
  resolution requires it (through the plane's `RelayExportGate`, which the export config implements), and export
  points carry only a `relay` label. Keep the OTLP wire encoding and HTTP push behind
  the `otlp-export` feature; keep the privacy-critical mapping (`build_export_batch`) and the opt-in gate in the default
  build. Keep per-attempt collector DNS validation and pinning in `marmot-observability`'s `collector_host_safety.rs`: validate
  every address, pin reqwest, disable redirects/system proxies, and retain TLS verification. It builds every collector
  client through the `http_builder` that both `MarmotApp` constructors hand in (`hand_in_http_builder`); before that
  it builds none, so nothing dials, tests included: a test that dials hands in a builder itself. Endpoint parsers and the exporters' resolved config live in `marmot-observability`'s `export_config.rs`;
  `config.rs` keeps the settings that resolve against `MarmotServiceEndpoints`. Explicit SOCKS5 routing
  must send the validated IP rather than delegate HTTP DNS to a generic proxy. Only explicit Tor egress may use Tor
  RESOLVE; validate and pin its answer too. Build every relay client with
  `network_proxy::nostr_builder()` (in `transport-nostr`, its own `nostr_builder()`, which calls the same adapter
  builder; that crate's `clippy.toml` holds the same ban) and every HTTP client through `network_proxy::http_builder()`; `clippy.toml` rejects
  direct `nostr_sdk`/`reqwest` constructors. Only `network_proxy::routed_client_builder()` (the sole production `reqwest::Client::builder()`
  chokepoint, which `network_proxy::http_builder()` delegates to) and local test fixtures may expect that lint. Only exact `localhost` or a
  loopback IP literal is a local-test endpoint, and all its addresses must be loopback. The default build includes this
  helper so the audit OTLP sender shares it; do not feature-gate the module or introduce a second uploader. Relay
  NIP-11 fetches (`relay_caps.rs`) pin through its `pin_with` too, after the relay gate (`RelaySafetyPolicy`). See
  `docs/marmot-architecture/relay-observability.md`, `audit-logging.md`, and `overview/dial-safety.md`.
- The diagnostics exporters live in [`marmot-observability`](../../../marmot-observability/AGENTS.md) (mdk#2627). Its
  surface is its crate root; its other modules are private. This crate records through `Observer`'s views
  (`ProductRecorder`, `PerformanceRecorder`, `ProductOperation`), runs the collectors through
  `marmot_observability::wiring`, names everything else at the crate root, and re-exports what hosts name at their
  `marmot_app::` paths: the `product_analytics` and `audit_otlp_sender` modules, and the other types by name from the
  crate root. Hosts can name `ProductAnalytics`, `AppPerformanceTelemetry`, `ProductObservation`, `DiagnosticsPermit`
  and `AuditOtlpSender`, so do not give them new `pub` methods; add the method to a view or to `wiring`. An operation
  recorded as one product outcome runs its body through `ProductRecorder::observed` and an outcome rule
  (`success_or_failure`, `confirmed_or_failure`, `send_outcome` or its own); do not write an `_unobserved` twin beside
  it.
- Diagnostics tests that need a `MarmotApp`, its runtime or the network-proxy policy live in `src/observability_tests/`,
  one module per crate file. They reach the crate as the rest of this crate does, plus the fixtures its root
  re-exports and its `_for_test` hooks, which `marmot-observability`'s `test-support` feature (enabled here as a
  dev-dependency only) builds.

## Verification notes

- Opt-in OTLP exporter wire encoding and push tests are NOT run by default `just dependents-nextest`; run explicitly:
  `cargo test -p marmot-app -p marmot-app-tests --features otlp-export` (or
  `cargo nextest run -p marmot-app-tests --test relay_telemetry_otlp --features otlp-export`).
- Check product-analytics export compilation when touching analytics wiring:
  `cargo clippy -p marmot-app --all-targets --all-features --locked -- -D warnings`.
