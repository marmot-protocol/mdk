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
- New opt-in app audit sessions record v5 into separate files. Keep `schema/audit-log-event.v5.schema.json`, the Rust
  types/semantic validator, and `tests/audit_v5.rs` in lockstep, including the 56 typed operational kinds and Welcome
  evidence. Twelve of those kinds are v5-only (`AuditEventKind::is_v5_only`: the recovery-owner, transport-cursor,
  historical lag-lost EOSE repair and recovery-runner pause, fetch, race and state-change rows in
  `src/audit/recovery.rs`, the subscription refusal row in `src/audit/refusal.rs`, and the pending-commit row in
  `src/audit/pending_commit.rs`); a v4 recorder drops them, and the frozen v4 schema and its catalog tests
  exclude them. A new string field on an operational kind needs an explicit `protect` classification in
  `src/v5/operational.rs` (category, diagnostic reference, or hash), or v5 refuses to write the row. The v5
  local-delivery path sends original validated bodies; v4 files are never delivered. Rust validation remains
  authoritative for rules JSON Schema cannot express.
- The White Noise audit receiver (in `internet-privacy/whitenoise-data`) pins this crate's v5 schema bytes and ports
  `src/v5/validation.rs`; it rejects a whole batch on any record it cannot validate, and the sender then skips those
  records. Any v5 change to a kind, field (even optional), enum value or relational rule needs a whitenoise-data
  repin and receiver deployment before clients that emit it ship. See
  [Downstream: whitenoise-data](../../docs/marmot-architecture/audit-logging.md#downstream-whitenoise-data).
- The v4 schema (`schema/audit-log-event.v4.schema.json`) is frozen: new fields go to v5 only, and
  `AuditEventKind::without_v5_only_fields` strips any a v4 recorder cannot express (`publish_outcome.event_age_secs`,
  `group_context`'s `ciphersuite`); the v4 write path strips a record context's group `ciphersuite` the same way.
  Keep the frozen schema and the Rust kind catalog in lockstep. Two tests enforce
  two different halves of that, and both are load-bearing: `audit_log_event_schema_tracks_kind_catalog` compares the
  set of `type` tags, so it catches an added or removed *event kind* — it does not look at properties and passes
  cleanly with a property missing. `sample_events_serialize_within_schema_property_names` walks every sample kind's
  serialized JSON against the schema's `additionalProperties: false` branches, so it is what catches an added *field*
  the schema does not list. A new field therefore needs a `sample_audit_event_kinds` entry that populates it (the v5
  catalog test checks it there), or nothing checks it. Coordinate even optional additions with strict downstream
  consumers before shipping producers: the retired v4 receiver's `additionalProperties: false` validation rejected
  whole uploads containing `local_member_ref` until its schema was synchronized, and the White Noise audit receiver's
  v5 validation is just as strict. Bump `AUDIT_LOG_SCHEMA_VERSION` and add a new versioned schema
  file when changing required fields; analyzers reject unknown versions. An additive optional field needs no bump, but note in its doc comment
  that absence is then ambiguous between "old row" and "value known absent".

## Layout

- `src/audit.rs` — v4 `AuditEvent`/`AuditEventKind` catalog, `JsonlRecorder`/`NoopRecorder`, segment rotation,
  `AUDIT_LOG_SCHEMA_VERSION`, and `is_v5_only`. `src/audit/shared.rs` — `SharedRecorder`, the cloneable swappable
  handle. `src/audit/recovery.rs` — closed vocabularies for the v5-only
  recovery-owner, transport-cursor, owned replay recovery, historical EOSE-repair and recovery-runner rows. `src/audit/refusal.rs` — vocabularies for the v5-only
  `subscription_refused` row. `src/audit/pending_commit.rs` — the v5-only `pending_commit_changed` row's
  vocabulary. `src/audit/tests.rs` — catalog/schema lockstep tests.
- `src/v5/` — v5 record contract: `types.rs` (candidate DTOs), `validation.rs` (semantic validation behind `Record`),
  `operational.rs` (operational kinds and per-field `protect` classification), `primitives.rs`, `strict_json.rs`
  (duplicate-key rejection).
- `src/local_delivery.rs` — Unix-only local delivery batches and cursor state; no network.
- `schema/` — frozen v1–v4 and current v5 JSON Schemas. `tests/audit_v5.rs` and `tests/fixtures/v5/` — v5 contract
  tests and fixtures.

## Verification

```sh
cargo test -p marmot-forensics
```
