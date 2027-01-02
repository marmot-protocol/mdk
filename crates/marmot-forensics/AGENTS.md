# AGENTS.md - marmot-forensics

Shared JSONL forensic audit schema for Marmot incident capture.

## Scope

- Own the append-only audit-log schema and the `ForensicRecorder` trait (with `JsonlRecorder` and `NoopRecorder`
  implementations) used by engine/runtime incident capture. Human overview: [`README.md`](README.md).
- Keep `SharedRecorder` the one recorder per account-device: every owner records through a clone, so rows share one
  writer, session and sequence. `swap` and `finish` drop the replaced recorder before returning, which closes its file;
  never hand out the inner recorder, or a caller could keep a closed log's file open.
- Keep this crate independent of engine, app, storage, transport SDK, and simulator crates.
- Keep static snapshot dump analysis out of this repo; external tools should consume JSONL audit files.
- Keep `JsonlRecorder` segment rotation transparent (mdk#1181). Sealing the active file at
  `AUDIT_LOG_SEGMENT_MAX_BYTES` is a rename into an `audit-*-seg<NNNNNN>.jsonl` sibling that deletes and truncates
  nothing; `seq`, the recorder session id, and health counters carry across the boundary and no `recorder_started` row
  is written. Each fresh segment repeats the latest explicit `source_context` with a fresh sequence number; ordinary
  events and sealed bytes remain unchanged during rotation. Also roll before the first row after a day (including
  a quiet stop); preserve the age boundary across reopen. The app supplies expiry cutoffs to `expire_file_before`;
  check under the writer lock and protect both the canonical path and the actual writer path after failed compensation.
  Maintenance may seal an expired healthy writer without writing rows, then retire its now-closed inode; defer source
  context to the next actual event. Never invoke uncertain-writer recovery or charge failed record attempts from
  maintenance. An empty live file remains open without generating further metadata-only segments.
  Retire a closed source through `local_delivery::expire_closed_source` before unlinking it: publish its immutable alias
  and final length first, record any unaccepted extent as an `ExpiredUndelivered` gap in that same publication, and
  compensate cursor and filename on errors. Size-budget eviction goes through `evict_delivered_source`, which deletes
  only what `DeliveryCursorView` would classify as delivered or untracked. Never relax
  generic missing-active detection based on the cursor's previously observed length alone.
  Destructive `rotate()` — which discards the current file — stays a
  separate, explicit operation.
- Keep the local-delivery cursor bounded by in-flight work, never by retained history (mdk#3300): idle sealed
  segments persist as compact `SealedEntry` rows and are matched from metadata without opening them; discovery opens
  other sources one at a time; gaps are capped; an over-limit cursor sheds the oldest sealed segments with a
  `CursorOverflow` gap only at the end of discovery, when no caller holds a journal index. A receiver rejection
  bisects the batch and skips only the isolated record.
- Retry failed segment rolls after bounded backoff, without requiring a recorder restart or destructive rotation.
  A failed flush must not seal buffered data. Preserve the actual writer path if rename compensation fails.
- Keep audit logging opt-in and explicit. The sole supported event model is privacy-safe: hashed/truncated identifiers,
  digests, lengths, counts, and typed outcomes only. Never add decrypted content, cleartext group values, full account
  or member identities, bearer/upload tokens, auth headers, private keys, ciphertext, or raw MLS bytes.
- Opt-in app audit sessions record v5 JSONL only. Keep `schema/audit-log-event.v5.schema.json`, the Rust
  types/semantic validator, `sample_audit_event_kinds`, and `tests/audit_v5.rs` in lockstep, including all 60 typed
  operational kinds and Welcome evidence. A new field on an operational kind needs a `sample_audit_event_kinds` entry
  that populates it (`v5_recorder_covers_every_existing_operational_kind_with_strict_typed_rows` validates every sample
  against both the v5 JSON Schema and `v5::Record::from_json`), and a new string field needs an explicit `protect`
  classification in `src/v5/operational.rs` (category, diagnostic reference, or hash), or v5 refuses to write the row.
  The v5 local-delivery path sends original validated bodies; historical v1–v4 files on disk are never delivered. Rust
  validation remains authoritative for rules JSON Schema cannot express.
- The White Noise audit receiver (in `internet-privacy/whitenoise-data`) pins this crate's v5 schema bytes and ports
  `src/v5/validation.rs`; it rejects a whole batch on any record it cannot validate, and the sender then skips those
  records. Any v5 change to a kind, field (even optional), enum value or relational rule needs a whitenoise-data
  repin and receiver deployment before clients that emit it ship. Bump `v5::SCHEMA_VERSION` and add a new versioned
  schema file when changing required fields; an additive optional field needs no bump, but note in its doc comment
  that absence is then ambiguous between "old row" and "value known absent". See
  [Downstream: whitenoise-data](../../docs/marmot-architecture/audit-logging.md#downstream-whitenoise-data).

## Layout

- `src/audit.rs` — `AuditEventKind` operational catalog, `ForensicRecorder` trait, `JsonlRecorder`/`NoopRecorder`, and
  segment rotation. `src/audit/shared.rs` — `SharedRecorder`, the cloneable swappable handle. `src/audit/attachment.rs` —
  closed vocabularies for the attachment upload and download outcome rows. `src/audit/recovery.rs` —
  closed vocabularies for the recovery-owner, transport-cursor, owned replay recovery, historical EOSE-repair and
  recovery-runner rows. `src/audit/refusal.rs` — vocabularies for the `subscription_refused` row.
  `src/audit/pending_commit.rs` — the `pending_commit_changed` row's vocabulary. `src/audit/sibling_recovery.rs` —
  the `sibling_recovery_changed` row's vocabulary. `src/audit/tests.rs` — recorder,
  rotation, and v5 operational catalog/schema lockstep tests.
- `src/v5/` — v5 record contract: `types.rs` (candidate DTOs), `validation.rs` (semantic validation behind `Record`),
  `operational.rs` (operational kinds and per-field `protect` classification), `primitives.rs`, `strict_json.rs`
  (duplicate-key rejection).
- `src/local_delivery.rs` — Unix-only local delivery batches and cursor state; no network.
- `schema/` — current v5 JSON Schema (`audit-log-event.v5.schema.json`). `tests/audit_v5.rs` and `tests/fixtures/v5/` —
  v5 contract tests and fixtures.

## Verification

```sh
cargo test -p marmot-forensics
```
