---
title: "Forensic Audit Logging Inventory"
created: 2026-06-10
updated: 2027-01-01
tags: [marmot, architecture, audit, forensics, jsonl, privacy]
status: current
---

# Forensic Audit Logging Inventory

This is a source-grounded inventory of the append-only JSONL audit logging used for Marmot forensic incident capture.
It is intentionally separate from the privacy-safe telemetry/tracing surface described in
[`telemetry.md`](./telemetry.md).

Audit logs are opt-in forensic artifacts and should not be treated like telemetry. The historical v4 model has one
content-restricted shape: it cannot represent decrypted application content, cleartext group-state values, full account or
member public keys, account/device display names, or arbitrary convergence-rule input/result JSON. There is no sensitive/full-data mode.
The retained deterministic hashes, raw group/message/transport identifiers, timestamps and relationships remain sensitive and linkable. The fixed hash prefixes are public domain separators, not secret salts.

## v5 recording and delivery

When `AuditLogSettings.enabled` is true, new account sessions and live recorder swaps write
strict `marmot-forensics-audit/v5` rows to `<account_dir>/audit-<engine_id>-v5.jsonl` and
size-rotated segment siblings. The v5 recorder maps all historical typed event families and
records new Welcome evidence. It keeps the existing best-effort recorder semantics: a record
failure never interrupts the engine, and the file remains local until the host configures
delivery. Existing v4 files are preserved and remain enumerable.
On a hydrated account open or a live audit enable, at most 64 stored groups receive
`group_baseline` rows, each followed by a `group_added_leaves` row naming the accounts that still hold a leaf as
their Add built it, with that KeyPackage's lifetime end. The account-scoped `group_baseline_inventory` row reports how many were
eligible, selected, omitted by that cap, and unreadable; these are read counts, not durable-write
claims. A failed group enumeration leaves all four counts unknown.

Account recovery, transport-cursor, subscription-refusal, recovery-runner, pending-commit, and encrypted-media
attachment transfer rows exist only in v5
(see [Account recovery owner rows](#account-recovery-owner-rows-v5-only),
[`subscription_refused`](#subscription_refused-v5-only),
[`recovery_runner_paused`](#recovery_runner_paused-v5-only),
[Recovery runner rows](#recovery-runner-rows-v5-only),
[`pending_commit_changed`](#pending_commit_changed-v5-only), and
[Attachment transfer rows](#attachment-transfer-rows-v5-only)); the v4 recorder has been removed.

The host can configure a dedicated v5 OTLP `/v1/logs` sender in memory through
`MarmotAppRuntime::set_audit_otlp_sender(Some(sender))`, or through the additive
`set_audit_otlp_config_v5` binding method. Recording consent is separate from this destination.
The manual `post_audit_log_tracker_update_v5` binding method reports v5 accepted, pending,
blocked, and idle account counts. Tracker activity triggers use a 30-second coalescing window,
retry delay, and shutdown cancellation; they drain bounded v5 batches per account. V5 cursor state lives in
`audit-otlp-delivery-v5`, so historical v4 cursor state and files are untouched. A complete
receiver acceptance advances the v5 cursor. `409` (the receiver may have stored part of the
batch), `429` and `5xx` are retryable and resend the same range. `400`, `413` and `422` reject
the batch's content and finish it as a permanent receiver rejection. `401`, `403`, `404`, any
other status, and an invalid success response are blocked: the range is retained, and automatic
delivery for that account and destination pauses until the host changes the sender
configuration or runs a manual tracker update. Unknown outcomes retain the range. Deleting or
disabling a live audit file fences in-flight acknowledgments.

Each tracker attempt persists the account's delivery status, inside its own admission, in
`audit-otlp-delivery-v5/delivery-status.json`, separate from the cursor: the last success, the
last typed failure (state over its size limit, out of file descriptors, other local I/O, a
blocked local journal, receiver blocked, rejected or retryable with its HTTP status, no
response), consecutive failed passes, rejected batches, the pause with a one-way fingerprint of
the sender configuration it applies to, and the last measured backlog. Only an attempt that
delivers lifts a pause. Writes follow attempt order because each one happens before the attempt
releases its account reservation; routine healthy outcomes rewrite the file at most every 10 s. Hosts read it through
`audit_delivery_status_v5`. The tracker's `warn` log carries the same failure category and HTTP
status, nothing else.

v5 OTLP delivery is the only remote audit path; historical v4 files stay local until retention
expires them. The v5 sender preserves each original JSONL body inside one OTLP log record, stripping only its
terminal newline. It validates and pins collector addresses before connection and never stores
the bearer token on disk.

**Host adoption requirement:** hosts must configure a compatible v5 OTLP receiver and destination
before relying on remote audit delivery. Until then, new evidence stays local and the v5 tracker
reports it as pending or unconfigured. Deploy the compatible receiver before activating v5 delivery
in a host.

## Downstream: whitenoise-data

The receiving end of White Noise's v5 audit pipeline is
[`internet-privacy/whitenoise-data`](https://github.com/internet-privacy/whitenoise-data), a private,
team-internal repository. It builds two separate Odin programs that share only source code and Loki as their store:

| Program | Role |
| --- | --- |
| **White Noise audit receiver** (`audit-receiver`) | The write side. Accepts MDK's restricted OTLP/HTTP JSON `/v1/logs` profile (the envelope the v5 sender above produces), validates the whole batch against a pinned copy of [`audit-log-event.v5.schema.json`](../../crates/marmot-forensics/schema/audit-log-event.v5.schema.json) plus ports of the relational rules in `marmot-forensics` `src/v5/validation.rs`, and pushes the original bodies to Loki. It accepts v5 only. |
| **White Noise audit reader** (`audit-reader`) | The read side. A read-only HTTP API that answers investigation questions about one group (`history`, `convergence`, `welcome`, `recovery`, `workload`) and returns original records, citing the exact records and queries behind every finding. An absent record is never proof that something did not happen. |

These replace Goggles, the earlier Django audit service, which is retired along with MDK's v4
whole-file upload to it. Do not describe either program, or any current audit consumer, by the old name.

**Investigating a group.** Agents query the reader through
[`.agents/skills/whitenoise-reader`](../../.agents/skills/whitenoise-reader/SKILL.md), a copy of the skill
whitenoise-data ships in `docs/reader/skill/`, pinned to a reader release. Ask the repository's maintainer
for a reader token. The reader's
`GET /v1/contract` endpoint lists what each record kind can and cannot prove; the repository's `CONTRACT.md` explains how
the reader interprets each kind. Reader output is sensitive: never put group ids, refs, source refs,
record ids, record bodies or tokens into MDK issues, PRs, commits, fixtures or logs.

**Changing the v5 wire contract.** The receiver checks the vendored schema's SHA-256 at startup and
rejects a whole batch if any record has an unknown kind, field or enum value, or breaks a ported
relational rule. MDK's sender then bisects the batch and skips the rejected records, so they never reach
storage. Any v5 change that adds or alters a kind, a field (even an optional one), an enum value or a
`validation.rs` rule therefore needs a whitenoise-data repin, following its `docs/receiver/DESIGN.md`
procedure, and a receiver deployment before clients that emit it ship. The reader also needs updating
before investigations can interpret the new data. Name the MDK commit the repin should target in the
MDK PR.

## Historical v4 status

| Surface | Current state |
| --- | --- |
| Local JSONL recording | App audit sessions and runtime recorder swaps write v5 when `AuditLogSettings.enabled` is true; historical v4 files stay on disk only for listing, deletion, and retention expiry. |
| Default behavior | Off. Without an installed recorder, the engine uses `NoopRecorder` and emits no JSONL records. |
| File shape | Append-only JSONL/NDJSON, one v5 `Record` per line, schema version `marmot-forensics-audit/v5`; the line-level JSON Schema is [`audit-log-event.v5.schema.json`](../../crates/marmot-forensics/schema/audit-log-event.v5.schema.json). |
| Local file location | Historical `<account_dir>/audit-<engine_id>-v4.jsonl` files and their `-v4-seg<NNNNNN>` siblings, written by app-opened account sessions before v5 recording. New sessions write `audit-<engine_id>-v5.jsonl` instead. Exclusive-root startup deletes recognized v1/v2/v3 files and segments. |
| Listing | App and bindings list remaining local `audit-*.jsonl` files for inspection/deletion. V4 files, any legacy files left after cleanup, and the separate key-reveal log are never sent. |
| Audit OTLP delivery | The dedicated v5 sender is configured in memory by the host, with additive UniFFI and C APIs. Manual tracker requests and configured activity triggers use the existing runtime scheduler. |
| Static bundle analyzer | Not present in the current repo path. The current artifact model is raw append-only JSONL audit logs. |

## Source map

| Area | Files |
| --- | --- |
| Schema and recorder trait | [`crates/marmot-forensics/src/audit.rs`](../../crates/marmot-forensics/src/audit.rs), [`crates/marmot-forensics/src/v5/`](../../crates/marmot-forensics/src/v5), [`crates/marmot-forensics/schema/audit-log-event.v5.schema.json`](../../crates/marmot-forensics/schema/audit-log-event.v5.schema.json) |
| Shared recorder handle | [`crates/marmot-forensics/src/audit/shared.rs`](../../crates/marmot-forensics/src/audit/shared.rs) |
| Recorder installation point | [`crates/marmot-session/src/session.rs`](../../crates/marmot-session/src/session.rs) wraps the configured recorder in the account-device's `SharedRecorder` and builds the engine ([`engine.rs`](../../crates/cgka-engine/src/engine.rs)) with a clone |
| Stable audit string helpers | [`crates/cgka-engine/src/audit_helpers.rs`](../../crates/cgka-engine/src/audit_helpers.rs) |
| Engine audit call sites | [`engine.rs`](../../crates/cgka-engine/src/engine.rs), [`outbound_welcomes.rs`](../../crates/cgka-engine/src/outbound_welcomes.rs), [`message_processor/`](../../crates/cgka-engine/src/message_processor), [`publish.rs`](../../crates/cgka-engine/src/publish.rs), [`distributed_convergence.rs`](../../crates/cgka-engine/src/distributed_convergence.rs), [`update_group_data.rs`](../../crates/cgka-engine/src/update_group_data.rs), [`upgrade.rs`](../../crates/cgka-engine/src/upgrade.rs), [`group_lifecycle.rs`](../../crates/cgka-engine/src/group_lifecycle.rs) |
| Account publish audit call sites | [`crates/marmot-session/src/runtime.rs`](../../crates/marmot-session/src/runtime.rs) |
| App settings, file identities, listing | [`crates/marmot-app/src/lib.rs`](../../crates/marmot-app/src/lib.rs), [`crates/marmot-app/src/config.rs`](../../crates/marmot-app/src/config.rs), [`crates/storage-sqlite/src/shared.rs`](../../crates/storage-sqlite/src/shared.rs) |
| Runtime tracker scheduling | [`crates/marmot-app/src/runtime/`](../../crates/marmot-app/src/runtime) |
| UniFFI bridge | [`crates/marmot-uniffi/src/lib.rs`](../../crates/marmot-uniffi/src/lib.rs), [`crates/marmot-uniffi/src/conversions/`](../../crates/marmot-uniffi/src/conversions) |
| Tests | [`crates/marmot-forensics/src/audit.rs`](../../crates/marmot-forensics/src/audit.rs), [`crates/cgka-engine/tests/engine/audit_log.rs`](../../crates/cgka-engine/tests/engine/audit_log.rs), [`crates/marmot-app/tests/app/audit_logs.rs`](../../crates/marmot-app/tests/app/audit_logs.rs) |

## Enablement and lifecycle

Audit logging is controlled by `AuditLogSettings`:

| Field | Meaning |
| --- | --- |
| `enabled` | Whether new account sessions install a JSONL recorder; the runtime setter also updates running account workers. Default `false`. |

The setting is persisted in shared SQLite:

| Table | Field | Meaning |
| --- | --- | --- |
| `audit_log_settings` | `enabled` | Persisted opt-in flag. |
| `audit_log_settings` | `updated_at_ms` | Local wall-clock update time in milliseconds. |

Important lifecycle behavior:

- The setting applies when `MarmotApp::open_account()` opens an account session. The runtime setter also hot-swaps
  recorders on running account workers; the lower-level app setter alone does not change an already-open session.
- If reading the setting fails, the app logs a warning and continues without audit logging.
- If preparing the audit identity or opening the JSONL file fails, the app logs a warning and continues without audit
  logging.
- Once a recorder is open, write/serialization/flush failures are swallowed by design. The forensic recorder must never
  break the engine hot path.
- The recorder opens files with append mode and does not truncate existing logs.
- Each recorder opening emits a `recorder_started` row. Session open also emits `engine_context` and
  `recorder_health` rows once the convergence policy has been installed.
- One recorder serves the account-device. The engine, the account runtime and the app each hold a clone of one
  `SharedRecorder`, so their rows share one writer, one recording session and one sequence. App rows go straight to
  the app's clone, not through the runtime, the session or the engine.
- The audit switch swaps the recorder for every clone; the swap closes the old file before it returns. An observed
  graceful shutdown finishes the log: it writes `recording_session_stopped`, then swaps in the no-op recorder, so a
  clone that outlives shutdown writes nothing and the next open starts a new session. Any other stop writes no stop
  row, and the file closes when the account's client is dropped.

The UniFFI bridge exposes:

- `audit_log_settings()`;
- `set_audit_log_settings(...)`;
- `audit_log_files()` and `delete_audit_log_file(path)`;
- `set_audit_log_source(...)`;
- `set_audit_otlp_config_v5(...)`, `post_audit_log_tracker_update_v5()` and `audit_delivery_status_v5()`.

## Files and identities

When audit logging is enabled for an account session, `MarmotApp::open_account()` creates these values:

| Value | How it is produced | Where it appears |
| --- | --- | --- |
| `audit-device-id` | Random 16 bytes, hex encoded, generated once per account directory and stored in `<account_dir>/audit-device-id`. | Input to `engine_id`. The v5 recorder source row carries it hashed as `device_ref`; historical v4 rows carry it as `source.device_id`. |
| `account_ref` | First 16 bytes of `SHA-256("marmot-audit-account-ref/v1" + account_id)`, hex encoded. | Top-level JSONL `account_ref`. |
| `local_member_ref` | First 16 bytes of `SHA-256("marmot-audit-member-ref/v1" + account_id)`, hex encoded. Same domain and width as `group_state_changed` actor/subject member refs. | Optional `kind.source.local_member_ref` on `source_context` rows (also permitted on `context.source`). |
| `engine_id` | First 16 bytes of `SHA-256("marmot-audit-engine-id/v2" + account_id + device_id_hex)`, hex encoded. | Top-level JSONL `engine_id` and the file name. |
| File path | `<account_dir>/audit-<engine_id>-v5.jsonl` (historical v4 sessions wrote `-v4.jsonl`). | Listed and deleted by app APIs. |

The generic schema helper `default_v5_jsonl_path(dir, engine_id)` returns
`<dir>/audit-<engine_id>-v5.jsonl`.

Identity properties:

- `account_ref` is stable for the same account id.
- `local_member_ref` is stable for the same account/member identity bytes and uses a different hash domain from `account_ref`. Equality between them is not meaningful.
- `engine_id` is stable for the same account id plus the account directory's stored `audit-device-id`.
- These are 16-byte hex strings derived from hashes/randomness, not raw account ids. `local_member_ref` is a diagnostic join key, not authentication or a membership verdict. Absence means unknown or unavailable, including older rows; it is never evidence that a producer was removed.
- `group_ref` and `msg_id` fields are raw hex forms of group/message identifiers. Delivered records retain these identifiers and remain sensitive.

## JSONL envelope

Historical v4 files serialized the following per-line envelope (current recording writes v5 `Record` rows validated against [`audit-log-event.v5.schema.json`](../../crates/marmot-forensics/schema/audit-log-event.v5.schema.json); see [v5 recording and delivery](#v5-recording-and-delivery)):

| Top-level field | Type | Present when | Meaning |
| --- | --- | --- | --- |
| `schema_version` | string | Always | `marmot-forensics-audit/v4` in historical v4 files. Current recording writes `marmot-forensics-audit/v5`. |
| `seq` | u64 | Always | Recorder-local sequence number. Starts at `0` for each `JsonlRecorder` opening and uses wrapping increment. |
| `wall_time_ms` | u64 | Always | `SystemTime::now()` milliseconds since Unix epoch at record time. Falls back to `0` if system time is before epoch. |
| `recorder_session_id` | string | Optional | Locally generated id for this recorder opening. Present for `JsonlRecorder` rows. |
| `account_ref` | string | Optional | Recorder-assigned 16-byte account hash when supplied by the app. Omitted for recorders opened without it. |
| `engine_id` | string | Always | Recorder-assigned engine id. |
| `group_ref` | string | Optional | Hex group id supplied by the engine for group-attributed events. Omitted for unscoped events. |
| `context` | object | Optional | Operation, human-action, transport, engine, and/or group context attached by the caller. |
| `kind` | object | Always | Event-specific object tagged by `kind.type`. |

`kind` uses serde's internally tagged shape, so each event has a `type` field:

```json
{
  "schema_version": "marmot-forensics-audit/v4",
  "seq": 0,
  "wall_time_ms": 1700000000000,
  "recorder_session_id": "00000000000000000000018f2d0c1e2f000012340000000000000000",
  "account_ref": "0123456789abcdef0123456789abcdef",
  "engine_id": "11111111111111111111111111111111",
  "group_ref": "22222222222222222222222222222222",
  "context": {
    "operation_id": "op-7",
    "human_action": {
      "action": "update_group_profile",
      "origin": "local_user",
      "fields": ["name"],
      "component_ids": [32769]
    },
    "transport": {
      "transport_source": "nostr",
      "delivery_plane": "group",
      "relay_url": "wss://relay.example",
      "subscription_id": "group-abcd"
    }
  },
  "kind": {
    "type": "message_state_changed",
    "msg_id": "33333333333333333333333333333333",
    "previous_state": "created",
    "new_state": "processed",
    "epoch": 2,
    "reason": "publish_confirmed"
  }
}
```

Optional fields are omitted when `None`. Empty vectors such as `outbound_welcome_msg_ids`, `relay_urls`,
`accepted_relay_urls`, `failed_relays`, `fields`, `component_ids`, and `error_kinds` are omitted when empty.

Do not treat `seq` as globally unique. It is recorder-local and can reset after reopening. For ingest/storage tooling,
prefer file hash plus line number, or raw line hash plus line number, for dedupe and indexing.

The JSON Schema validates one v5 `Record` object, not a whole JSONL file. JSONL/NDJSON consumers should parse each line
independently against [`audit-log-event.v5.schema.json`](../../crates/marmot-forensics/schema/audit-log-event.v5.schema.json)
and retain the raw line for forward-compatible reprocessing.

### `context`

`context` is sparse and event-local. The recorder also writes top-level context rows (`recorder_started`,
`engine_context`, and `group_context`) when static or semi-static settings change.

| Field | Subfield | Meaning |
| --- | --- | --- |
| `operation_id` | | Local operation id linking entry/outcome/error rows. Engine operations use `op-N`; account publish rows use `publish-<msg_id>`. |
| `human_action` | `action` | App-level action label, for example `update_group_profile`, `invite_members`, or `remove_members`. |
| `human_action` | `origin` | Whether the action was initiated locally (`local_user`) or inferred from an inbound group event (`observed_group_event`). |
| `human_action` | `fields` | Stable changed-field labels such as `name`, `description`, `admins`, `avatar_url`, `image`, or `members`. Raw values are not included. |
| `human_action` | `component_ids` | App component ids touched by the action, when known. |
| `human_action` | `target_count` | Count of targets/endpoints when useful, for example member count for invite/remove or endpoint count for encrypted media settings. |
| `transport` | `transport_source` | Transport source label from the delivered `TransportMessage` or delivery source, for example `nostr`. |
| `transport` | `delivery_plane` | Delivery plane: `discovery`, `account_inbox`, `group`, or `ephemeral`. |
| `transport` | `relay_url` | Full transport endpoint string when supplied by the adapter. For Nostr this is the relay URL. |
| `transport` | `subscription_id` | Adapter subscription id when supplied by the delivery source. |
| `engine` | `ciphersuite` | The engine's primary OpenMLS ciphersuite id, the default where a caller names none. Not any group's suite: see `group.ciphersuite`. |
| `engine` | `max_past_epochs` | Engine retained-history limit. |
| `engine` | `convergence_max_rewind_commits` | Current convergence rewind policy. |
| `engine` | `supported_app_component_count` | Number of supported app components on this engine. |
| `engine` | `feature_count` | Number of registered engine features. |
| `group` | `epoch` | Current known group epoch. |
| `group` | `member_count` | Current known member count. |
| `group` | `required_app_component_count` | Number of required app components mirrored from group state. |
| `group` | `admin_count` | Current admin count when readable. |
| `group` | `convergence_max_rewind_commits` | Group-specific convergence rewind policy when set, otherwise current default context. |
| `group` | `ciphersuite` | The group's own OpenMLS ciphersuite id, read from its live state, so a reader can tell post-quantum groups apart. v5 only. Absent on rows from older producers and when the suite was unreadable. |

## Event catalogue

This catalogue is not yet complete. These event kinds have no section here yet — treat
`crates/marmot-forensics/src/audit.rs` as authoritative until they are written up:
`convergence_pass_discarded`, `epoch_stall_backfill_completed`,
`epoch_stall_backfill_deferred`, `epoch_stall_backfill_failed`, `epoch_stall_backfill_started`,
`group_hydration_quarantined`, `group_hydration_recovered`,
`pending_commit_recovered_on_open`, `recipient_expectation`, `source_context`, `subscription_rebuild`,
`sync_drain`, and `transport_received`. `epoch_stall_backfill_started`, `epoch_stall_backfill_completed` and
`epoch_stall_backfill_failed` are historical: the backfill bracket that wrote them went with the old recovery
owner (#2660 phase 4). The v5-only recovery kinds are written up under
[Account recovery owner rows](#account-recovery-owner-rows-v5-only), the v5-only refusal row under
[`subscription_refused`](#subscription_refused-v5-only), the runner's pause row under
[`recovery_runner_paused`](#recovery_runner_paused-v5-only), its fetch, race, hold and state-change rows under
[Recovery runner rows](#recovery-runner-rows-v5-only), the pending-commit row under
[`pending_commit_changed`](#pending_commit_changed-v5-only), and the Blossom attachment transfer rows under
[Attachment transfer rows](#attachment-transfer-rows-v5-only).

The authoritative catalogue is the `AuditEventKind` enum together with
[`audit-log-event.v5.schema.json`](../../crates/marmot-forensics/schema/audit-log-event.v5.schema.json);
`v5_recorder_covers_every_existing_operational_kind_with_strict_typed_rows` keeps those two in lockstep.

### `recorder_started`

Emitted by `JsonlRecorder::open_v5_with_account_ref()` immediately after `recording_session_started` for each local recorder opening.

| Field | Meaning |
| --- | --- |
| `recorder_session_id` | Same value also attached to the top-level row. |
| `recorder` | Recorder implementation string. |

### `engine_context`

Emitted when engine/session settings enter the engine, including session open and `set_convergence_policy()`.

| Field | Meaning |
| --- | --- |
| `context` | `AuditEngineContext` snapshot. |

### `group_context`

Emitted when group-scoped settings/state should be explicit in the timeline, such as at group creation.

| Field | Meaning |
| --- | --- |
| `reason` | Stable reason such as `create_group`. |
| `context` | `AuditGroupContext` snapshot. |

### `recorder_health`

Emitted by the session at open, through the shared recorder.

| Field | Meaning |
| --- | --- |
| `serialization_failures` | Number of audit rows that failed JSON serialization. |
| `write_failures` | Number of write failures swallowed by the recorder. |
| `flush_failures` | Number of flush failures swallowed by the recorder. |

### `human_action`

Emitted by the app layer as a sparse marker for a user-intent-level action. The same `context.human_action` object is
also copied onto the lower-level `send_*`, `create_group_*`, and `publish_*` rows produced by that action, so analysts can
join from "what the human did" to "what the engine and relays did."

| Field | Meaning |
| --- | --- |
| `action` | Stable app-level action label. |
| `origin` | `local_user` for actions initiated by this device, `observed_group_event` for actions inferred from inbound group state, or `system` for rows the recorder backfilled because no human action context was supplied. |
| `phase` | `succeeded` for local actions after publish success, or `observed` for inbound actions inferred from received group events. |
| `fields` | Stable field labels affected by the action. Raw names, descriptions, URLs, pubkeys, member ids, and payloads are not written here. |
| `component_ids` | App component ids touched by the action, when the action maps to app component data. |
| `target_count` | Count of targets, members, or endpoints when useful. |
| `message_ids` | Outbound or inbound message ids that carried the action. |
| `from_epoch` | Previous group epoch when the action is inferred from an epoch transition. |
| `to_epoch` | New group epoch when the action is inferred from an epoch transition. |
| `error_kind` | Reserved for future failed human-action markers. Currently omitted. |
| `detail` | Reserved for future safe action detail. Currently omitted. |

Current local-user action labels:

- `create_group`
- `invite_members`
- `remove_members`
- `leave_group`
- `send_message`
- `reply_message`
- `edit_message`
- `react`
- `unreact`
- `delete_message`
- `send_media`
- `decline_group_invite`
- `promote_admin`
- `demote_admin`
- `self_demote_admin`
- `update_admin_policy`
- `update_message_retention`
- `replace_encrypted_media_blob_endpoints`
- `update_group_avatar_url`
- `update_group_profile`

Current observed action labels:

- `create_group`
- `group_joined`
- `invite_members`
- `remove_members`
- `update_group_profile`
- `promote_admin`
- `demote_admin`
- `update_admin_policy`
- `update_message_retention`
- `update_group_avatar_url`
- `update_group_image`
- `replace_encrypted_media_blob_endpoints`
- `epoch_changed`

Group-state coverage:

- MLS-authenticated group-state deltas are recorded directly as `group_state_changed` with epoch, change kind,
  stable member refs, affected fields/components, and origin commit id when attributable;
- name changes are recorded as `update_group_profile` with field `name`;
- description changes are recorded as `update_group_profile` with field `description`;
- admin additions/removals are recorded as `promote_admin`, `demote_admin`, or `update_admin_policy` with field
  `admins`;
- URL avatar changes are recorded as `update_group_avatar_url` with field `avatar_url`;
- Blossom image component changes are recorded as `update_group_image` with field `image` when observed from group
  projection deltas;
- member joins/adds/removes are recorded as `group_joined`, `invite_members`, or `remove_members` with membership/member
  field labels;
- encrypted media endpoint policy changes are recorded as `replace_encrypted_media_blob_endpoints`;
- message retention changes are recorded as `update_message_retention`.

### `ingest_entry`

Emitted at `Engine::ingest()` entry before `do_ingest()`, after `transport_received` when the transport supplied wire
evidence. A relay replay that ingest answers from its dedup reads alone (`ignored` with `duplicate` or `own_echo`)
writes neither row: its `ingest_outcome` is its only row and carries the same transport context. If such a message
ends any other way, both rows are written before its outcome or `ingest_error`, so every message that ingest works on
keeps its evidence in order (mdk#3300).

| Field | Meaning |
| --- | --- |
| `msg_id` | Hex `MessageId` of the inbound `TransportMessage`. |
| `envelope_kind` | `welcome` or `group_message`. |
| `transport_source` | Source label from the `TransportMessage`, for example `nostr`. |
| `payload_len` | Raw transport payload length in bytes. |
| `payload_digest` | SHA-256 digest of the raw transport payload, hex encoded. |

Metadata notes:

- No `group_ref` is attached at this call site because the envelope has not yet been processed by the engine.
- The payload itself is not written, only length and digest.
- When ingest entered through `AccountDeviceSession::ingest_delivery`, the event context includes delivery plane, relay
  URL, and subscription id when supplied by the adapter.

### `ingest_outcome`

Emitted after `do_ingest()` returns `Ok(outcome)`.

| Field | Meaning |
| --- | --- |
| `msg_id` | Hex `MessageId` of the inbound message. |
| `outcome_kind` | `processed`, `account_control`, `buffered`, `ignored`, `local_state`, `transport_deferred`, `resource_refused`, `stale`, or `rejected`. |
| `stale_reason` | Legacy optional category field used by non-processed outcomes. |
| `epoch` | Present for buffered outcomes and `already_at_epoch` stale outcomes. |

`account_control` identifies an authenticated account-inbox recovery control.
The engine returns it to its caller without applying it or persisting a seen marker.

`stale_reason` values:

| Value | Meaning |
| --- | --- |
| `duplicate` | Message id or content was already ingested. |
| `already_at_epoch` | Engine is already at or beyond the message epoch; `epoch` records the current epoch. |
| `wrong_recipient` | Welcome/inbox message was not addressed to this client. |
| `unknown_group` | Message referenced a group the engine does not know. |
| `own_echo` | Message was produced by this engine and bounced back through ingest. |
| `invalid_encoding` | Transport or recovered protocol bytes failed structural validation. |
| `invalid_signature` | A required transport or protocol signature failed validation. |
| `unsupported_required_feature` | The input requires a feature the engine does not support. |
| `authorization_failed` | Authenticated input was not authorized in the applicable state. |
| `transport_deferred` | Current transport context cannot decrypt the object; a changed context may recover it. |
| `resource_refused_deferred_capacity` | The per-group retained transport-deferred row cap was full. |
| `resource_refused_retry_budget` | A retained transport object exhausted its live-context retry budget and was released. |
| `pre_membership` | The message predates this account-device's membership. |
| `beyond_anchor` | Convergence excluded input below the retained anchor. |
| `beyond_rollback_horizon` | Convergence excluded input beyond the rollback horizon. |
| `beyond_app_retention` | The application-message source epoch is outside retained decryption history. |
| `losing_branch` | The message belongs only to a losing branch. |
| `invalid_against_canonical_state` | Authenticated input is invalid against the selected candidate state. |
| `removed` | Authenticated canonical state records this local member's removal. |
| `quarantined` | Hydration validation froze the local group pending repair. |

Metadata notes:

- This event is not emitted if `do_ingest()` returns an `Err`.
- It has `group_ref` when the outcome is `buffered`, `transport_deferred`, or `resource_refused`, because those
  outcomes carry the group id.
- The JSON field remains named `stale_reason` for v1/v2 schema compatibility. Its type and required-field set did not
  change, so this additive outcome taxonomy does not require a forensic schema-version bump.

### `ingest_error`

Emitted after `do_ingest()` returns `Err(err)`.

| Field | Meaning |
| --- | --- |
| `msg_id` | Hex `MessageId` of the inbound message. |
| `error_kind` | Stable `EngineError` bucket. |
| `detail` | Optional human-readable error string. |

Metadata notes:

- The event context includes the ingest operation id and any transport delivery context. It also includes an engine
  context snapshot when the error is recorded.

### `send_entry`

Emitted at `Engine::send()` entry before `do_send()`.

| Field | Meaning |
| --- | --- |
| `intent_kind` | Stable string for the `SendIntent` variant. |

`intent_kind` values:

- `app_message`
- `invite`
- `remove_members`
- `leave`
- `update_app_components`
- `update_group_data`

Metadata notes:

- This is emitted only for the `send` trait method. The separate `create_group` trait method does not currently emit
  `send_entry`; it has dedicated create-group events.
- `group_ref` is attached for all group-scoped send intents.
- The event context includes the local engine operation id.

### `send_outcome`

Emitted after `do_send()` returns `Ok(send_result)`.

| Field | Meaning |
| --- | --- |
| `intent_kind` | Same value recorded in `send_entry`. |
| `result_kind` | Stable string for the `SendResult` variant. |
| `outbound_msg_id` | Optional hex id of the outbound application/proposal/commit message. |
| `outbound_welcome_msg_ids` | Hex ids of outbound welcome messages, omitted when empty. |

`result_kind` values:

- `application_message`
- `queued`
- `proposal`
- `group_evolution`
- `group_created`

Metadata notes:

- This event is not emitted if `do_send()` returns an `Err`.
- `queued` has no outbound ids.
- `group_evolution` can include both `outbound_msg_id` and welcome ids.
- `group_created` carries welcome ids but no commit `outbound_msg_id` in the helper.

### `send_error`

Emitted after `do_send()` returns `Err(err)`.

| Field | Meaning |
| --- | --- |
| `intent_kind` | Same value recorded in `send_entry`. |
| `error_kind` | Stable `EngineError` bucket. |
| `detail` | Optional human-readable error string. |

### `create_group_entry`

Emitted at `Engine::create_group()` entry.

| Field | Meaning |
| --- | --- |
| `member_count` | Number of invited members in the request. |
| `required_feature_count` | Number of required feature ids in the request. |
| `app_component_count` | Number of app components supplied in the request. |
| `initial_admin_count` | Number of initial admins in the request. |

Metadata notes:

- The event context includes the local engine operation id and engine context snapshot.

### `create_group_outcome`

Emitted after `do_create_group()` succeeds.

| Field | Meaning |
| --- | --- |
| `result_kind` | Stable `SendResult` kind, currently `group_created` for successful create-group. |
| `outbound_welcome_msg_ids` | Hex ids of outbound welcome messages, omitted when empty. |

Metadata notes:

- This event has `group_ref`.
- The event context includes the create-group operation id plus a group context snapshot.
- A separate `group_context` row with `reason = "create_group"` is emitted after success.

### `create_group_error`

Emitted after `do_create_group()` returns `Err(err)`.

| Field | Meaning |
| --- | --- |
| `error_kind` | Stable `EngineError` bucket. |
| `detail` | Optional human-readable error string. |

### `publish_attempt`

Emitted by the account runtime before each publish pass for one outbound transport message: the first pass and
every later retry of the same exact event, including retries to endpoints that missed a commit after its first
acknowledgement confirmed it.

| Field | Meaning |
| --- | --- |
| `msg_id` | Hex id of the outbound transport message. |
| `target_kind` | `group`, `inbox`, or `frozen_group_fanout` for durable frozen fanouts (commits, including self-updates, and application messages). |
| `relay_urls` | Endpoint strings attempted in this pass. For Nostr these are relay URLs. |
| `required_acks` | Adapter quorum target for this publish attempt. |

Metadata notes:

- Group publishes have `group_ref`; inbox publishes do not.
- `group` and `inbox` publishes carry `operation_id = "publish-<msg_id>"`. `frozen_group_fanout` publishes carry the
  caller's operation context; application messages use their application send operation.

### `publish_outcome`

Emitted after the transport adapter returns endpoint-level results for one publish pass. A legacy publish whose
adapter error carries per-endpoint failures also emits this row, with empty `accepted_relay_urls`, before its
`adapter`-stage `publish_failure`.

| Field | Meaning |
| --- | --- |
| `msg_id` | Hex id of the published transport message. |
| `target_kind` | `group`, `inbox`, or `frozen_group_fanout`. |
| `accepted_relay_urls` | Endpoints that accepted the message in this pass. |
| `failed_relays` | Endpoint failure objects with `relay_url` and `reason` for this pass. An endpoint whose result is unknown, such as one cancelled once quorum was met, reports `publish acknowledgement unknown` and stays owed for retry. |
| `required_acks` | Adapter quorum target. |
| `met_required_acks` | Whether accepted endpoint count satisfied `required_acks`. |
| `event_age_secs` | v5 only. Seconds from the published event's outer `created_at` to this outcome on the publisher's clock. Retries resend the exact signed event, so for a commit this is how long it has waited for relays since it was wrapped (mdk#2256). Absent on rows written before the field existed. |

### `publish_failure`

Emitted when publish cannot complete or does not satisfy the required acknowledgement count.

| Field | Meaning |
| --- | --- |
| `msg_id` | Hex id of the transport message. |
| `stage` | `routing`, `adapter`, or `required_acks`. |
| `target_kind` | `unknown`, `group`, or `inbox`. |
| `relay_urls` | Routed endpoint strings when known. |
| `reason` | Failure category. `adapter`-stage rows use `TransportAdapterError::privacy_safe_kind`, never its `Display`. |

Nostr per-relay `reason` phrases separate `connect relay timed out` (the 5 s connect budget elapsed) from
`connect relay failed` (an immediate dial error such as refused, DNS, TLS, or proxy).

### `epoch_confirmed`

Emitted when `EpochManager::confirm_publish` transitions a group forward.

| Field | Meaning |
| --- | --- |
| `from_epoch` | Prior epoch. |
| `to_epoch` | Confirmed new epoch. |
| `pending_kind` | Pending publish kind. |

`pending_kind` values:

- `create_group`
- `group_evolution`

Metadata notes:

- This event has `group_ref`.
- If a pending commit message is promoted to processed during confirmation, a `message_state_changed` event with
  `reason = "publish_confirmed"` is emitted as well.

### `epoch_rolled_back`

Emitted when `EpochManager::rollback_publish` rewinds a failed pending publish.

| Field | Meaning |
| --- | --- |
| `pending_epoch` | Epoch of the staged pending commit before rollback. |
| `restored_epoch` | Epoch restored by rollback. |
| `pending_kind` | `create_group` or `group_evolution`. |

Metadata notes:

- This event has `group_ref`.
- After rollback the engine clears pending recovery state and replays buffered messages.
- A commit given up as not delivered also writes a `pending_commit_changed` row with `change = "given_up"`; without
  one, the rollback is a first pass every relay failed or refused.

### `pending_commit_changed` (v5 only)

One of this account's pending group commits went stuck, confirmed without a relay's `OK`, or was given up (mdk#3460).
The commit's `publish_*` rows say which relays accepted or refused each pass; this row says what they cannot. The
account runtime writes it at three points:

- `stuck`: the first read-back of the commit, from `PENDING_COMMIT_READ_BACK_AFTER_MS` (ten minutes) after its first
  send attempt, when some relay may hold it and none has acknowledged it: the state `group_pending_commit` reports as
  `Stuck`. Recorded once per commit; the stored fanout keeps when (`stuck_at_ms`), so a restart does not record it
  again.
- `read_back_confirmed` or `echo_confirmed`: the commit confirms with no relay's `OK` among its acknowledgements. A read
  that returned it is among them for `read_back_confirmed`; only the account's own subscription receiving it from its
  relays is for `echo_confirmed`. Recorded as it confirms, so an acknowledgement a previous process stored is
  recorded when this one confirms it. A commit a relay's `OK` confirmed writes no row.
- `given_up`: the commit reached no relay and rolled back as not delivered, once the device showed it was online.

| Field | Meaning |
| --- | --- |
| `change` | `stuck`, `read_back_confirmed`, `echo_confirmed` or `given_up`. |
| `message_ref` | The commit, hashed as on its `publish_*` rows, so a reader joins them. |
| `pending_secs` | Seconds from the commit's first send attempt to this change, on the device's clock. |

Metadata notes:

- This event always has `group_ref`: the schema and the Rust validator refuse a row without one.
- A stuck commit can still confirm by a resend's `OK`: then `stuck` is its only row here.

### `epoch_state_changed`

Emitted when the engine's per-group `EpochState` changes or is re-established during session hydration.

| Field | Meaning |
| --- | --- |
| `previous_state` | Previous state when known. Omitted when the previous state is absent or intentionally not read. |
| `new_state` | New engine state. |
| `epoch` | Epoch associated with the new state. |
| `reason` | Stable call-site reason. |
| `pending_ref` | Pending publish ref when the transition concerns a pending publish. |
| `pending_kind` | `create_group` or `group_evolution` when the transition concerns a pending publish. |

Current `new_state` values:

- `seeded`
- `stable`
- `pending_publish`
- `recovering`
- `unrecoverable`

Current `reason` values found in production call sites:

- `founding_create`
- `hydrate_seed_group`
- `hydrate_stable_group`
- `hydrate_removed_group`
- `hydrate_unrecoverable_group`
- `hydrate_durable_group_evolution`
- `join_welcome`
- `join_welcome_repair`
- `recipient_confirmed_rejoin`
- `begin_pending`
- `publish_confirmed`
- `publish_failed`
- `missing_retained_anchor`
- `missing_own_commit_checkpoint`

Historical `auto_commit_stage_failed` and `update_group_data_stage_failed` reasons remain accepted by the forensic
reader for older logs. Current staging writes the group projection and sent artifacts atomically before entering
pending state, so failed staging no longer emits either rollback reason.

Metadata notes:

- `epoch_confirmed` and `epoch_rolled_back` remain the detailed publish lifecycle rows. `epoch_state_changed` is the
  state-machine breadcrumb that lets analyzers reconstruct the client's group state without replaying engine internals.
- `new_state = "unrecoverable"` is a terminal halt: convergence and ingest stay blocked for that group until a verified
  repair path clears the marker, and `reason = "hydrate_unrecoverable_group"` means the halt was durable and survived a
  process restart. Analyzers should treat these rows as one of two halt surfaces (the other being
  `convergence_run_state` with `phase = "unrecoverable"`) for the engine that wrote them — unless a later
  `new_state = "stable"` row with `reason = "join_welcome_repair"` (the one legal exit, emitted by
  `repair_to_stable`) shows the verified repair completed for that `(engine_id, group_ref)`.
  The White Noise audit reader reports each source's last engine state from these rows, and its `convergence`
  answer flags sources whose last state is `recovering`, `merging` or `unrecoverable`.
- `reason = "hydrate_removed_group"` marks the session open (`seeded` from the cheap pass, then `stable` or
  `pending_publish` from the per-group promotion, whichever that copy's recovered lifecycle calls for) of a local copy
  this device was *removed* from. A copy that is removed *and* halted takes `hydrate_unrecoverable_group` instead:
  the halt outranks the departure. Such a copy is deliberately still hydrated — an
  authenticated re-add Welcome needs it — and every other row it emits looks like a live group's, so this reason is
  the only signal that a group's repeated opens belong to a departed copy rather than an active conversation. It is
  not an error and needs no repair; a re-join clears the marker and the reason reverts to
  `hydrate_seed_group` / `hydrate_stable_group`.
- `reason = "missing_retained_anchor"` has exactly one emission site: the convergence coordinator's
  materialization-time halt, paired with a `convergence_run_state` row carrying the same `error_kind`. Direct ingest
  never emits it. Ingest reaches the same missing-anchor condition through OpenMLS's `WrongEpoch` framing check, which
  runs upstream of every signature and membership-tag check, so the rival's claimed source epoch is unauthenticated
  there and no terminal state may be derived from it. Ingest instead records a `rejection` row with
  `reason = "fork_rival_missing_retained_anchor"`, keeps the rival's retained content row, and schedules the group, so
  the coordinator issues the halt from its own verdict. The retained row stays pass-opening precisely so that verdict
  keeps being reachable; the `join_welcome_repair` exit is what clears it, retiring unresolved commits below the
  replacement Welcome's own epoch with `message_state_changed`
  `reason = "superseded_by_replacement_welcome"`. Without that retirement a repaired group re-halts on its next drain,
  so an analyzer seeing `join_welcome_repair` with no following halt should expect those retirement rows in the same
  join.

### `group_state_changed`

Emitted from the engine's `GroupEvent::GroupStateChanged` choke point for MLS-authenticated durable group-state deltas.

| Field | Meaning |
| --- | --- |
| `epoch` | Epoch reached when the change was applied. |
| `change_kind` | Normalized change kind. |
| `actor_member_ref` | Optional stable 16-byte hash of the committing/acting member identity. |
| `subject_member_ref` | Optional stable 16-byte hash of the changed member/admin identity. |
| `origin_commit_id` | Commit message id that produced this change when attributable. |
| `fields` | Stable field labels affected by the change. |
| `component_ids` | App component ids touched by the change when applicable. |
| `value_digest` | Domain-separated SHA-256 digest for value-bearing changes such as rename. |
| `value_len` | Byte length of the value digested in `value_digest`. |

`change_kind` values:

- `member_added`
- `member_removed`
- `member_left`
- `admin_added`
- `admin_removed`
- `group_renamed`
- `group_avatar_changed`
- `message_retention_changed`

Metadata notes:

- Member refs are stable hashes, not raw member ids, so a dashboard can correlate membership/admin changes across client
  audit files without storing the raw pubkey in this row.
- Rename and message-retention rows include `value_digest` and `value_len`, not the raw value. Avatar rows identify the
  affected avatar field family but do not include URL, image key, or image bytes.
- For convergence reorgs that apply several accepted commits in one pass, `origin_commit_id` remains omitted because the
  net diff cannot be safely split per commit. A single accepted commit pass carries the commit id.

### `snapshot_created`

Historical (read-compat): emitted by pre-unification engine versions after send/apply-time fork-recovery snapshot
creation. The unified engine retains source-epoch anchors (`openmls-retained-anchor-{epoch}`) without emitting this
kind; the kind stays parseable so historical JSONL exports keep loading.

| Field | Meaning |
| --- | --- |
| `snapshot_name` | Snapshot name from the (deleted) send/apply-time capture. |
| `source_epoch` | Epoch the snapshot represents. |
| `reason` | Stable reason string from the call site. |

Historical `reason` values:

- `pre_inbound_commit_apply`
- `pre_auto_commit`
- `pre_invite_commit`
- `pre_remove_members_commit`
- `pre_update_group_data_commit`
- `pre_upgrade_commit`
- `pre_disband_commit`
- `pre_self_update_commit`

Metadata notes:

- This event has `group_ref`.

### `fork_resolution`

Historical (read-compat): emitted by pre-unification engine versions when the pairwise fork-resolution route returned
a verdict for a same-epoch candidate commit. The unified engine adjudicates same-epoch rivals through distributed
convergence (`convergence_decision` is the resolution evidence) and never emits this kind; it stays parseable so
historical JSONL exports keep loading.

| Field | Meaning |
| --- | --- |
| `source_epoch` | Epoch where the competing commit originated. |
| `candidate_digest` | SHA-256 digest of the candidate MLS bytes, hex encoded. |
| `incumbent_digest` | Digest of the incumbent commit when available. |
| `winner` | `candidate`, `incumbent`, or `missing_snapshot`. |
| `invalidated_msg_id` | Message id invalidated when the candidate won. |

Metadata notes:

- This event has `group_ref`.

### `convergence_decision`

Emitted when `select_canonical_branch` / canonicalization evaluates stored candidate state during convergence advance.

| Field | Meaning |
| --- | --- |
| `current_tip_epoch` | Stable tip before canonicalization. |
| `candidate_count` | Number of candidate branches considered by canonicalization. |
| `eligible_count` | Number of candidates eligible under retained-history and policy bounds. |
| `max_rewind_commits` | Policy horizon used for retained-history/fork eligibility. |
| `selected_branch_id` | Optional id of the selected branch. |
| `selected_fork_epoch` | Optional fork epoch of the selected branch. |
| `selected_tip_epoch` | Optional tip epoch of the selected branch. |
| `decisive_rule` | Optional name of the rule that decided the last comparison, the one at the oldest split. |
| `error_kinds` | Stable selector error tags reported by canonicalization, omitted when empty. |

The selector settles the latest split first. A candidate's `score` counts from the last split it was compared at, which is
the one that dropped it unless it was selected. That split is at `tip_epoch - valid_commit_depth`. The candidate's
`fork_epoch` is the epoch the whole pass replayed from, and its `app_witnesses` include those before the split, which the
score leaves out. Records from before mdk#5127 count every score from `fork_epoch`.

`error_kinds` values:

- `missing_retained_anchor`
- `missing_own_commit_checkpoint`
- `candidate_state_unavailable`

Metadata notes:

- This event has `group_ref`.
- `candidate_count` and `eligible_count` are copied from the canonicalization result that drove the decision.
- If `error_kinds` contains `missing_retained_anchor`, the engine also emits `epoch_state_changed` with
  `new_state = "unrecoverable"` and `reason = "missing_retained_anchor"`.

### `convergence_run_state`

Emitted when a distributed-convergence run changes lifecycle phase. Correlated with its `convergence_decision` through
the `convergence.run_id` context, so a run's phases and its selection are one story.

| Field | Meaning |
| --- | --- |
| `phase` | Lifecycle phase the run moved into. |
| `current_tip_epoch` | Canonical tip the run is working from. An epoch the engine has locally materialized. |
| `retained_anchor_horizon` | Retained-history horizon available to the run, when known. |
| `reason` | Stable call-site reason for the phase change, when one applies. |
| `error_kind` | Stable error tag underlying a failed or unrecoverable phase. |

`phase` values:

- `started`
- `waiting`
- `evaluating`
- `selected`
- `blocked`
- `applied`
- `failed`
- `stable`
- `unrecoverable`

`reason` values found in production call sites:

- `no_eligible_input`
- `resolving`
- `syncing`
- `blocked`
- `group_quarantined`
- `already_unrecoverable`
- `frozen_pass_integrity_failure`
- `pass_failed_select`, `pass_failed_halt`, `pass_failed_complete_blocked`, `pass_failed_prepare_apply`,
  `pass_failed_apply` — an attempt at a frozen batch failed at that step. `phase` is `failed` while another attempt
  follows, and `blocked` once the batch is parked.
- `pass_reopened_new_input`
- `pass_retry_requested`

`error_kind` values found in production call sites:

- `frozen_member_integrity`
- `missing_retained_anchor`
- `missing_own_commit_checkpoint`
- with a `pass_failed_*` reason, the names of `projection_error_kind` in
  `crates/cgka-engine/src/distributed_convergence.rs`

Metadata notes:

- This event has `group_ref`.
- `phase = "unrecoverable"` is terminal: the convergence pass halted and the group stays blocked until a verified repair
  path clears the marker. Analyzers should treat it as one of two halt surfaces (the other being
  `epoch_state_changed` with `new_state = "unrecoverable"`) for the engine that wrote it.
- `current_tip_epoch` is the engine's own materialized tip, so analyzers may fold it into a per-engine epoch high-water
  mark the same way they fold `convergence_decision.current_tip_epoch`. Real exports carry roughly twice as many
  run-state rows as decisions, making this the denser of the two signals.
- A pass whose base epoch disagrees with the tip is no longer a halt. Older exports carry that disagreement as
  `phase = "unrecoverable"` with `reason = "convergence_pass_base_changed"` and `error_kind = "base_epoch_mismatch"`;
  since mdk#1182 the engine discards the stale pass and reopens at the tip, emitting the non-terminal
  `convergence_pass_discarded` instead. Analyzers reading historical exports should still recognize the retired pair as
  a halt; nothing emits it today.
- The `missing_retained_anchor` halt is the one `unrecoverable` phase that carries no `reason`, only that `error_kind`,
  so a consumer reporting a halt reason must fall back to `error_kind`.

### `peeler_outcome`

Emitted around transport peeler results at the engine boundary.

| Field | Meaning |
| --- | --- |
| `msg_id` | Hex message id. |
| `outcome` | `success`, `decrypt_failed`, `stale_epoch`, `malformed`, or `other`. |
| `fallback_snapshot_used` | Whether the successful peel came from a retained fallback snapshot. |
| `fallback_snapshot_name` | Snapshot name that recovered the peel, present only for successful fallback peels. |
| `fallback_snapshot_source_epoch` | Epoch represented by the fallback snapshot. |
| `fallback_attempt_count` | Number of historical snapshots attempted before success. |
| `error_kind` | Stable peeler error bucket: a raw peeler error, or the first failure of a recovered peel. |
| `detail` | Optional detail string. |

Current `detail` behavior:

- Successful raw peels have no detail.
- Raw `stale_epoch`, `malformed`, and `other` peeler errors record `detail = format!("{err}")`.
- Raw `decrypt_failed` peeler errors are not emitted as standalone `peeler_outcome` rows. They are expected for
  future-epoch messages, pre-join messages, and retained-snapshot fallback; the eventual fallback success or deferred
  message-state transition records the useful forensic breadcrumb.
- A recovered peel has no detail. It has `outcome = "success"` and `fallback_snapshot_used = true`, and its `error_kind`,
  `decrypt_failed` or `stale_epoch`, says what the first attempt failed with.

Metadata notes:

- This event has `group_ref`.
- Error details live in the sensitive audit log, not normal telemetry.
- `error_kind` values are `malformed`, `decrypt_failed`, `stale_epoch`, `missing_context`, `wrap_failed`, and
  `backend`.

### `epoch_stall_backfill_armed`

Emitted when the app runtime's epoch-stall detector reads a group as stuck — traffic it cannot decrypt keeps arriving
while the device's own epoch does not move — and arms one account-wide full-history transport replay to recover the
commit it missed. Four things reach it: the group accumulated `threshold` distinct undecryptable messages while its own
epoch did not move; fewer stayed undecryptable for 15 minutes with nothing newer read at that epoch, as in a quiet group
(recorded as `undecryptable_threshold` too); the same threshold was crossed on a group whose stored commit graph is
contested; or an inbound object was refused outright (direct proof that the fetched history was not fully retained).

| Field | Meaning |
| --- | --- |
| `stalled_epoch` | The device's own group epoch when the replay was armed. |
| `threshold` | Distinct-undecryptable count in force in this build, so the row is self-describing when the constant is retuned. |
| `trigger` | Which trigger armed this replay: `undecryptable_threshold`, `contested_fork_deferral`, or `resource_refusal`. Absent on rows written before the field existed. |

Metadata notes:

- This event has `group_ref`.
- At most one row per (group, epoch): a second burst at the same stalled epoch is debounced, and one replay covers every
  group stuck at once, so N stuck groups cost one replay rather than N.
- Read `stalled_epoch` against the group's live epoch — visible on `group_context` and the `epoch_*` rows — to size the
  gap that triggered recovery. The detector cannot read that live epoch itself; it never decrypts the traffic it counts.
- Undecryptable traffic is attacker-mintable, so an armed row is evidence of a *decision*, not of a genuine gap. The
  bounded cost of a wrong one is a single debounced replay.

### `epoch_stall_backfill_escalated`

Emitted when `arms` backfills have been armed for one group in a single unrecovered run — a run being arms with nothing
in between to show the device caught up — reporting that nothing this device can see shows full-history replay
repairing this group. Recorded once
per run, at the arm that reached `arm_threshold`, alongside that arm's `epoch_stall_backfill_armed` row.

| Field | Meaning |
| --- | --- |
| `stalled_epoch` | The device's own group epoch when the escalating arm fired. |
| `arms` | Backfills armed in this unrecovered run, including the escalating one. |
| `arm_threshold` | Run length that escalates in this build, carried for the same reason as `threshold` above. |

Metadata notes:

- This event has `group_ref`.
- Escalation only *reports*. It does not change recovery behavior: the replay is armed either way, and the stronger
  repair — rotating this device's key package and re-activating transport over full history — publishes new key
  material, so it stays the host app's decision.
- The run counter behind `arms` is in-memory, which cuts both ways. Two rows for one group need not be two independent
  failures: a restart clears the counter, so the second can be the same unresolved condition re-earning a whole run.
  And one row is not a bound on the damage: re-escalating needs the device's own epoch to keep moving, so a group whose
  local epoch stops moving escalates at most once however long it sits there.
- A device that keeps up with the group but cannot read one peer's traffic — a forked peer, or minted envelopes — can
  complete a run too. The row stays true as stated (this device could not read this group's traffic); whether a re-sync
  is the right answer is a separate judgement.

### Account recovery owner rows (v5 only)

The account recovery owner records its decisions in
kinds that exist only in audit v5, alongside the transport-cursor row and historical EOSE repair decoding.
They follow the recovery evidence model agreed for v5: need and eligibility changes, attempt start, acquisition and
processing outcomes, and the owner's reassessment. Rows are transitions at the seam that made them durable, never
scheduler polls, and recording never blocks or fails a recovery step: an audit-only storage read that fails skips the
row.

`recovery_attempt_started`, `recovery_attempt_finished` and `recovery_obligation_reassessed` are historical. The old
owner's grant wrote them; it was deleted in #2660 phase 4, and with the recovery runner on by default since PR 5g no
production build had written them since. Readers keep decoding them for older logs. The recovery runner writes its own
rows: [`recovery_runner_paused`](#recovery_runner_paused-v5-only) and the
[Recovery runner rows](#recovery-runner-rows-v5-only).

Producers live in [`client/audit_recovery.rs`](../../crates/marmot-app/src/client/audit_recovery.rs), alongside
account-recovery storage in [`app/account_recovery.rs`](../../crates/storage-sqlite/src/app/account_recovery.rs).

Shared conventions:

- `obligation_ref` / `obligation_refs` are one-way v5 hashes (domain `obligation`) of the owner's durable 16-byte
  obligation id. The same obligation hashes to the same reference in every row, across restarts, so rows about one
  obligation join. The source rows carry `obligation_id(s)`; v5 never writes them.
- `obligation_revision` is the owner's revision for that obligation: a new revision means new evidence changed its goal.
- `record_context.operation_ref` is the hash of `recovery-<attempt_serial>`, shared by an attempt's start, finish and
  reassessment rows and by the epoch-gap backfill rows of the same attempt. `attempt_serial` is also carried as a plain
  number, the owner's durable reservation ordinal.
- `endpoint_refs` are v5 endpoint hashes of relay URLs. No relay URL, account, group or message id reaches a row;
  group-scoped rows carry the ordinary hashed `group_ref`.
- Reference lists are bounded to 16 entries. The exact count sits beside each list, and a `*_truncated` flag says
  when the list omits some; the strict decoder rejects a list that disagrees with its count or flag.
- Units follow the rest of the schema: Nostr `_secs` for event and cursor times, true wall-clock `_ms` for durations.

#### `recovery_need_changed`

Recovery need changed for one obligation. Earlier releases also recorded one coverage-ledger route's notice
(`unproven_history`); since mdk#3308 the ledger raises no notice, so this row no longer carries that cause.

| Field | Meaning |
| --- | --- |
| `cause` | `queue_loss`, `notification_loss`, `epoch_gap`, `maintenance`, `explicit_history`, `known_event`, `incremental_history`, or `subscription_replay` (the code's `RecoveryCause`), or `unproven_history`: a route the recovery runner parked or could not prove, which has no obligation (mdk#2660). No longer produced for notices since mdk#3308; kept for older logs. |
| `change` | `recorded` (new debt), `joined` (charged to pending work), `resumed` (new evidence reopened a parked or retired obligation), `notice_shown` (it parked; its "history may be incomplete" notice is now shown), `notice_dismissed` (the user retired it), `closed` (a parked obligation completed with qualified coverage), or `closed_below_window` (an explicit full-history request closed because its whole retained window was certified and what remains lies below it; neither coverage nor a dismissal). |
| `obligation_ref` | Hashed obligation id; for `unproven_history`, the hashed route tag, never the route. |
| `obligation_revision` | Revision the change left; for `unproven_history`, the route's park revision. |
| `bound` | For `recorded` / `joined` / `resumed`: `floor`, `unbounded`, or `retained_window`, the goal's lower bound as the comparison will use it. |
| `floor_secs` | Present exactly when `bound` is `floor`: the goal's floor after the change, the lowest bound charged by any unresolved generation of the cause. That is the earliest dropped wire `created_at` (queue loss) or the lowest REQ `since` read at a lag (notification loss). |
| `charged` | Loss causes only: deliveries (queue loss) or lagged notifications (notification loss) newly charged by this change. A notification count is an observation count, not a count of missed events. |

Where it is recorded:

- Loss import, wherever the owner imports delivery loss: authorization, admission checks, settlement, dismissal, and the
  worker's overflow observation (`synchronize_recovery_loss`, `observe_delivery_overflow`). An account open imports
  earlier loss and records it once the client exists. One import coalesces every generation of a cause into one row.
  Each notification lag mints its own generation with the floor read at the lag, so a lag that lowers the floor
  shows as a lower `floor_secs`; a lag with an unknown floor makes the goal `unbounded`.
- Startup incremental history (`retained_window`) and explicit full-history repair (`unbounded`, by design) requests.
- Native source observation (`subscription_replay`) records original-window input need without a loss charge.
  Limited native admission never reports certified history, `window_certified`, or loss acknowledgment.
- The notice publication seam (`take_history_notice_changes`): `notice_shown` for each newly parked occurrence, a
  ledger route's included, and `closed` for a withdrawn occurrence whose obligation is now satisfied. A ledger notice
  records only `notice_shown` and `notice_dismissed`, with no `bound` or `charged`. Parked obligations get no automatic retries,
  so `closed` means an explicit deep repair completed it. The first call after open only takes the baseline.
- Dismissal (`dismiss_history_notice`): `notice_dismissed`.
- Explicit full-history repair's own close after a `BelowRetentionWindow` pass: `closed_below_window`, only when
  that seam closed the request. Settlement usually closes it first, and then the reassessment verdict
  `closed_below_window` records it instead, so each close has one row.

Notes:

- Unchanged writes record nothing: a duplicate request, or late loss the dismissal already retired.
- Epoch-gap arms keep their [`epoch_stall_backfill_armed`](#epoch_stall_backfill_armed) row; an epoch gap's goal is
  unbounded because the missing commit's time is unknown. Maintenance boundaries and known events have no request
  row; in older logs their obligations appear on attempt and reassessment rows.
- In older logs, waiting for capacity or capability and parking are owner verdicts on an attempt, recorded by
  [`recovery_obligation_reassessed`](#recovery_obligation_reassessed); pacing cooldown is not a transition and writes no
  row.

#### `recovery_attempt_started`

Historical: no current build writes this row (see above). The owner started one reserved attempt with a frozen plan.
Account-scoped.

| Field | Meaning |
| --- | --- |
| `attempt_serial` | The owner's reservation ordinal; its hash is the attempt's `operation_ref`. |
| `retry_ordinal` | Automatic attempts since the last progress (0 for the first). |
| `seam` | Worker seam that ran it: `startup`, `receive`, `explicit_catch_up`, or `maintenance`. |
| `scope` | `history`, `exact_event`, `maintenance_boundary`, or `mixed`. |
| `causes` | Distinct causes among the selected obligations, in catalogue order. |
| `obligation_count` / `obligation_refs` / `obligations_truncated` | The selected obligations. Several obligations share one attempt; a comparison-only attempt may select none. |
| `route_count` | Routes whose inventory the attempt froze. |
| `endpoint_count` / `endpoint_refs` / `endpoints_truncated` | Distinct relays the frozen plan admits. |
| `window_since_secs` / `window_until_secs` | Frozen comparison window over every route. |
| `route_cap`, `admission_per_turn`, `quantum_ms`, `park_after_quiet_passes` | Budgets in force in this build: routes per pass, events admitted per worker turn, the automatic pass's network quantum, and quiet passes before an obligation parks. |

Was recorded at `begin_recovery_execution`, the bracket every comparison-job pass opened, whatever its cause or
caller.

#### `recovery_attempt_finished`

Historical: no current build writes this row (see above). One finished pass of a started attempt. Account-scoped;
was recorded on every exit of the bracket (`finish_recovery_execution`), before loss and cursor settlement, which have
their own rows.

| Field | Meaning |
| --- | --- |
| `attempt_serial` | As on the start row. |
| `duration_ms` | Monotonic time from start to finish. |
| `outcome` | `progressed`, `quiet`, `unserved`, `deadline`, `cancelled`, `superseded`, or `failed`. |
| `error_kind` | Present exactly when `outcome` is `failed`: the error's privacy-safe class. |
| `obligation_count` | Selected obligations. |
| `routes_compared` / `routes_certified` / `routes_uncertified` | Routes compared, and how many carry a comparison certificate for the frozen window (every required relay finished an untruncated comparison and every difference was admitted). Certified and uncertified partition compared. |
| `events_retrieved` | Events the comparison's relays handed over. |
| `events_duplicate` | Deliveries already held. |
| `events_rejected` | Handed-over events that could not be read as a transport message or no longer routed to this account. |
| `events_retained` | Deliveries durably retained. |
| `events_refused` | Deliveries refused under a local resource bound (counted among ingested deliveries, not among retained). |
| `relays_required` / `relays_admitted` | Distinct required and admitted relays over the frozen plan. |
| `relays_failed` / `relays_incomplete` | Distinct relays that failed any compared route, and those among them that answered but left some IDs they claimed unreturned on some route: the relay withheld them, or the pass's own item, byte, request or ordering limits left them for a later pass. `relay_outcomes.failure` tells the two apart (`withheld` or `pass_limit`). A failure the comparison backend did not attribute to a relay counts once per route. Rows before mdk#2265 summed both per compared route, so they could exceed `relays_required`. |
| `relay_outcomes` | Why each failed relay failed, at most 16, each once: its `endpoint_ref`, the `failure` class of the first route it failed, the `refusal_category` of a NEG-ERR reason, and the `routes` it failed. Omitted when no relay failed; absent from rows before mdk#2265. |

Relay failure classes (`failure`), each naming the stage that failed the relay:

| Class | Meaning |
| --- | --- |
| `neg_err` | The relay answered NEG-OPEN with NEG-ERR. `refusal_category` is the reason's NIP-01 prefix (`unclassified` when it has none). The reason text is never recorded. |
| `neg_cap_notice` | The relay sent its concurrent-negentropy cap NOTICE (strfry: `too many concurrent NEG requests`) while the NEG-OPEN waited for its first reply, which never came. The NOTICE names no session, so it is attributed to the comparison it left unanswered. |
| `negentropy_unsupported` | The relay does not support negentropy, or broke its protocol. |
| `first_reply_timeout` | No first negentropy reply in time. |
| `route_timeout` | The pass deadline ended the comparison, a window probe, or its exact-ID fetches. |
| `not_in_pool` | The account's relay pool does not hold the relay. |
| `not_operational` | The relay was not connected or not usable. |
| `limit_reached` | The relay's matching set filled the comparison limit, so it cannot vouch for the whole window. |
| `id_fetch_refused` | The relay rejected or closed an exact-ID fetch for events it claimed. |
| `unrequested_event` | The relay returned an event the pass did not ask for. |
| `withheld` | The relay reached end-of-stored-events on an exact-ID fetch without an event it claimed. |
| `pass_limit` | The pass's own item, byte, request or ordering limits left some of the relay's claimed events for a later pass, unasked or cut short. Ordinary bounded catch-up; not the relay's fault. |
| `local_error` | A local fault, not attributable to the relay. |

Outcomes:

| Outcome | Meaning |
| --- | --- |
| `progressed` | Some compared scope certified or durably admitted history (the code's `RecoveryPassProgress::Progressed`), certified the retained window of an explicit goal that reaches below it (`WindowCertified`: searched, never quiet), or the pass retained deliveries. |
| `quiet` | Every compared route's required relays answered, and nothing certified or admitted (`Quiet`). Counts toward parking. A pass that compared nothing, such as a maintenance boundary alone, is also `quiet`. |
| `unserved` | Nothing progressed, and some compared scope or route was not served: a required relay failed, timed out or was skipped, admission was refused (`Unserved`), or no comparison backend could compare the route. Says nothing about history and never counts toward parking. |
| `deadline` | An explicit repair spent its whole budget and stopped admission at a turn boundary. A network cutoff that skipped routes still settles, and shows as those routes being unserved. |
| `cancelled` | Explicit repair was cancelled, or the comparison's network task ended without a result. |
| `superseded` | The grant changed before or during admission, for example new loss imported by the job's stability check. Before admission nothing was admitted; during it the admitted prefix stays durable. Nothing was certified and newer demand owns the debt. |
| `failed` | The pass failed; see `error_kind`. |

A pass that stops before settlement (`deadline`, `cancelled` at a turn boundary, `superseded` before or during
admission, or `failed`) still reports what its relays returned and what it retained. Route and relay counts come from
the routes its network pass returned, none of them certified; a result discarded before admission contributes counts
only, never event bytes. It writes no reassessment rows.

A pass that selected no obligation (a comparison-only pass) has no scope progress; its routes decide. Any route whose
required relays did not answer, or that no comparison backend could compare, makes an unprogressed pass `unserved`.

Notes:

- A route that finished comparing is not proof of complete history, and a certified route is not a satisfied
  obligation: an unbounded goal can never be certified, however many routes certify. The obligation's verdict is on
  its reassessment row.
- Engine application is not counted here. The engine's own `ingest_outcome` rows record what each retained input did.
- An attempt with a start row and no finish row was interrupted (a stop mid-pass). Its outcome is unknown, not failure.

#### `recovery_obligation_reassessed`

Historical: no current build writes this row (see above). The owner's verdict on one obligation after a pass it
settled, read back from storage after the checkpoint committed. Group-scoped demand carries `group_ref`. At most 16
rows per pass; the finished row's `obligation_count` is exact. A pass that stopped before settlement wrote none.

| Field | Meaning |
| --- | --- |
| `attempt_serial` | The pass. |
| `cause` / `obligation_ref` | The obligation. |
| `obligation_revision` | The revision the pass selected. |
| `verdict` | `satisfied`, `deferred`, `waiting_capacity`, `waiting_capability`, `parked`, `retired`, `superseded`, or `closed_below_window`. |
| `next_attempt` | `not_needed`, `paced_retry`, `after_capacity`, `after_capability_change`, `explicit_repair_only`, or `newer_revision`: why another automatic attempt is, or is not, permitted. |
| `progress` | This obligation's compared scopes, aggregated: `progressed`, `window_certified`, `unserved`, or `quiet`, in that precedence, so `quiet` means every compared scope was served. A scope whose route no comparison backend could compare is `unserved`: no relay answered, so it spends no parking budget. Absent when the pass compared none of them. |
| `scopes_total` / `scopes_certified` | The obligation's scopes, and how many hold a certificate valid for this goal after the pass. |
| `quiet_passes` | Comparison-owned causes only: the shortest quiet streak among the scopes that still decide parking (neither qualified nor window certified), after the pass. The obligation parks when this reaches `park_after_quiet_passes`. Absent when no scope still counts. |
| `park_after_quiet_passes` | The parking budget in this build. |

Verdicts:

| Verdict | `next_attempt` | Meaning |
| --- | --- | --- |
| `satisfied` | `not_needed` | Qualified completion. |
| `deferred` | `paced_retry` | Still pending; the shared retry schedule runs it again. |
| `waiting_capacity` | `after_capacity` | Admission was refused under a local bound. |
| `waiting_capability` | `after_capability_change` | No eligible route, or no comparison backend. |
| `parked` | `explicit_repair_only` | Parked after its quiet budget; its notice follows as `notice_shown`. |
| `retired` | `not_needed` | Parked again on routes and relays the user already dismissed, so it retired without a new notice. |
| `superseded` | `newer_revision` | New evidence moved it to a newer revision, or it was reclaimed, during the pass. |
| `closed_below_window` | `not_needed` | An explicit request whose every scope's retained window is certified closed: what remains lies below the window, where no pass can search. Not coverage; the repair reports `BelowRetentionWindow`. |

#### `transport_cursor_advanced`

The persisted transport cursor advanced (design section 6 of the recovery note). Account-scoped.

| Field | Meaning |
| --- | --- |
| `trigger` | `drain_checkpoint`, `loss_settled`, `notice_retired`, or `live_promotion`. |
| `cursor_before_secs` / `cursor_after_secs` | The persisted cursor before and after. |
| `lookback_secs` | The rebuild lookback (120 s in production); absent for a full-history plane. |
| `spilled_below_floor` | Deliveries sent to the durable spill because a cursor commit had raised the restart floor past them, since this client's previous cursor row or its open. |
| `spilled_queue_full` | Deliveries sent to the spill because the account queue was full. |
| `spill_already_seen` | Spilled deliveries discarded as already held before using capacity. |
| `queue_dropped` | Deliveries omitted into queue loss. |

Notes:

- Settled commits (`drain_checkpoint`, `loss_settled`, `notice_retired`) record every advance. A live ingest's own save
  records only a promotion that moves the cursor by more than the lookback, so ordinary live traffic writes no rows.
  A save that failed restores the old cursor and writes nothing.
- The placement counters are differences of the queue's cumulative counters, read at the row. The router never
  records a row; it only counts.
- `sync_drain` keeps its own before/after cursor per drain; this row names what committed each advance.

#### `subscription_eose_repaired` (historical)

Historical evidence from the relay plane's same-REQ end-of-stored-events repair (#2076), retained for decoding old
sessions. That implementation re-issued unanswered REQs after notification lag settled. New sessions record
native input through the account recovery owner's existing rows, not this historical row.

| Field | Meaning |
| --- | --- |
| `receiver` | `account` (this account's own notification receiver lagged) or `shared` (a receiver shared across accounts; the pass covered all of them, and the first account to record it carries the row). |
| `trigger` | `notification_lag` (lags, once the receiver settled) or `follow_up` (an earlier pass left relays unrepaired and nothing lagged since). A lag that postpones a pending follow-up widens it to its own REQs and owns the pass. |
| `lags` | Lags folded into this pass while the receiver settled: at least 1 for `notification_lag`, exactly 0 for `follow_up`. |
| `awaiting_relays` | Relays, across the REQs issued by the lag, that had not reported EOSE. |
| `complete_relays` | Of those, relays the relay client had already seen answer with EOSE; completed with no traffic. |
| `reissued_relays` | Of those, relays that had the REQ queued again. |
| `reissued_earlier_relays` | Of those, relays an earlier pass re-issued to that still await EOSE. Each relay is re-issued once, so they get nothing more. |
| `failed_relays` | Of those, relays that got nothing queued (not connected, no room, or refused); the old REQ is still live there. |
| `follow_up_scheduled` | A later pass will try the failed relays again. |
| `dropped_before` | Earlier passes of this receiver whose reports were dropped at the in-memory bound (64) before a worker recorded them, carried onto its next surviving report. A dropped report with no later report of its receiver is counted only in a bounded plane-local total, not on any row. |

Notes:

- The four outcome counts never exceed `awaiting_relays`; the rest of the awaiting relays no longer hold the REQ. A
  follow-up is scheduled only when some relay failed.
- The repair runs off the worker and only queues its report. The account worker records it at its publication seam
  (`publish_history_notice_changes`), so recording never delays the repair, and a pass whose account never reaches that
  seam before a restart is not recorded.
- An account with no v5 recorder discards its own receiver's reports at that seam but leaves a shared receiver's
  reports for an account that records them.
- Counts only: no subscription ids, relay URLs, filters or lag marks.

### `subscription_refused` (v5 only)

Relays ended live subscriptions of this account with `CLOSED` (#2247). The Nostr adapter classifies each refusal as it
arrives and queues it per account; the account worker records what it holds as one row at its publication seam
(`publish_history_notice_changes`). Account-scoped, so `group_ref` is `None`.

| Field | Meaning |
| --- | --- |
| `refusals` | One entry per distinct refusal since the previous row, in arrival order (at most 32). |
| `refusals[].route_kind` | `inbox` (gift-wrapped Welcomes), `group` (a current or retained group route) or `maintenance` (post-join or recovery maintenance). |
| `refusals[].endpoint_ref` | The refusing relay, as a hashed endpoint reference. |
| `refusals[].refusal_category` | The reason's machine-readable prefix (`auth_required`, `restricted`, `blocked`, `rate_limited`, ...), or `unclassified` when it had none or an unknown one. The reason text is never recorded. |
| `refusals[].disposition` | `pending`: the relay client kept the REQ to send again after AUTH or a reconnect. `dropped`: it gave the REQ up, and the relay serves nothing for that route until the subscription is rebuilt. |
| `refusals[].count` | How many times the relay sent this refusal since the previous row. |
| `dropped` | Refusals shed because 32 distinct entries were already queued. Non-zero only on a full row. |

Notes:

- `subscription_rebuild`'s `relay_results[].accepted` only says the relay client registered the REQ. A relay that
  refused it right away still shows `accepted: true` there; this row is where the refusal appears.
- A `dropped` refusal before EOSE settles that relay's share of the activation's replay coverage: the drain stops
  waiting for it. It never completes the replay, so the live transport cursor is not promoted past the refused relay
  and an incremental activation is not reused. A `pending` refusal still awaits EOSE.
- Only live inbox, group and maintenance REQs are reported. A `CLOSED` for a superseded attempt's REQ or a one-shot
  fetch is ignored here; one-shot fetches report their closes through acquisition.
- An account without a v5 recorder still drains its reports at the seam and discards them.

### `recovery_runner_paused` (v5 only)

The phase 4 recovery runner's account breaker paused this account's history fetches at a rolling-hour cap (mdk#2660).
The runner records it in a worker turn once per pause. Account-scoped, so `group_ref` is `None`.

| Field | Meaning |
| --- | --- |
| `cap` | The cap reached: `attempts`, `event_bytes` or `both`. |
| `attempts` | Attempts the rolling hour holds as it pauses. |
| `event_bytes` | Event bytes the rolling hour holds as it pauses. |
| `paused_for_secs` | Seconds until enough of the hour rolls off for the runner to go on. |
| `pauses` | Pauses since the process started, across its accounts, this one included. |
| `late_findings` | Events re-checks found inside history already covered, since the process started, across its accounts. |

A pause is a bug signal: the per-unit backoff and per-relay cooldowns should stop a misbehaving relay or route long
before the account's caps. The pause changes no unit; units stay due and run once the hour rolls.

### Recovery runner rows (v5 only)

What the recovery runner (`client/history_recovery/recovery_runner/`, mdk#2660 phase 4) did for each group over time: every fetch it
settled, the begins it abandoned, the live frames it held back, and each unit or route state change. The runner writes them through its turns' audit
hook (`WorkerTurn::audit`, `DebtTurn::audit`); the account host writes the route-change and retention-prune rows from
its debt-turn preparation. Producers: [`recovery_runner/audit.rs`](../../crates/marmot-app/src/client/history_recovery/recovery_runner/audit.rs).

A group route's rows carry the group's `group_ref`; the inbox's and the aggregate rows are account-scoped. Where a row
names its route, `obligation_ref` is the hash of the route's one-way ledger tag, so every row about one route joins
on it, and so does any `recovery_need_changed` `unproven_history` notice row an older producer wrote for that route.
`endpoint_ref` is the unit's relay. No group, route or relay id, event id or payload is recorded.

Volume follows real work, not the scheduler: one `recovery_runner_fetched` row per quantum that began, one
`recovery_runner_changed` row per transition, `recovery_runner_held` rows as a hold starts, changes and ends, and
abandoned begins coalesced into at most one `recovery_runner_raced` row per route per 60 seconds. Surveys (about once a
second while busy), idle steps and catching-up flips write none.
A group whose live edge keeps reopening debt shows as a run of `recovery_runner_fetched` rows, which is the point.

#### `recovery_runner_fetched`

One debt or re-check quantum on one (route, relay) unit, written in its settle turn.

| Field | Meaning |
| --- | --- |
| `route_kind` | `inbox` or `group`. |
| `obligation_ref` | The route's ledger tag, hashed (see above). |
| `retained_route` | The route is a group's retained prior route, owed only through its switch. |
| `endpoint_ref` | The unit's relay, hashed. |
| `best_effort` | The relay is best effort for the route: one uncharged attempt per new debt. |
| `fetch` | `sweep` (sliced `REQ`s) or `compare` (NIP-77, fetching the difference by id). |
| `purpose` | Most specific first: `recheck` (late input on covered history), `repair` (explicit full-history repair), `post_join_collection` (a joined copy's history), `epoch_gap_visit` (a return visit an unresolved epoch gap authorized), `fenced` (debt of a group whose live frames a capture fence holds), `debt` (anything else: loss, cold start, a widened goal). |
| `probe` | The quantum is a broken unit's probe: timed, or earned by new loss over its park. |
| `ranges` | Owed ranges the begin turn planned. |
| `owed_secs` | Seconds those ranges hold: what the unit owed after its live tail as the quantum began (for a re-check, what it still checks). |
| `owed_since_secs` / `owed_until_secs` | The first and last planned second: the debt window. |
| `outcome` | The runner's settlement: `advanced`, `nothing_owed`, `no_progress` (nothing newly covered; no strike when the next request asks for less, which the row does not say), `unreachable`, `rate_limited`, `refused`, `unanswered` (preempted), `local_failure`. |
| `end` | How the last relay call ended: `finished` (the last completed request finished — every planned range on a single-route quantum, or the last completed window before a batched quantum stopped between windows while later debt remains), `deadline`, `cancelled`, `budget_spent`, `withheld`, `saturated_second`, `saturated_window` (a comparison whose relay set hit the limit on a second, or a later multi-second batched sweep reply whose count proof failed — including below the advertised cap when `more` is set or when no applicable cap is available), `inconclusive_second`, `rate_limited`, `refused`, `unsupported`, `timed_out`, `disconnected`, `sink_failed`, `store_failed`. |
| `duration_ms` | From the end of the begin turn to the end of the fetch, before settlement. |
| `requests` / `answers` | Requests sent and answers the relay gave. |
| `newly_covered_secs` | Seconds this quantum newly covered on the unit's own relay: the runner's measure of progress. |
| `proved_secs` | Seconds in the slices or windows it proved, newly or not. |
| `events_fetched` | Events in the relay answers the runner read (answered slices, proved seconds, fetches by id), whether or not they were then staged; events returned in capped single-route slice answers (including those the sweep asks again in halves or withholds from staging) and matched events returned in a capped later batched sweep window (including a capped single second) still count in `events_fetched` even when withheld from staging. On a single-route sweep, a follow-up `fetch_second` proof attempt that returns unproven or inconclusive hands over no events, so what it read there shows only in the account's charged bytes. |
| `events_staged` | Of those, events newly staged for admission (not already held or staged). Admission into the engine is the ingest rows'. |
| `late_findings` | Events a re-check found inside history already covered. Zero for debt. |
| `raced` | Begins on this route abandoned as raced since its previous runner row (see `recovery_runner_raced`). |

#### `recovery_runner_raced`

Begins abandoned because the unit the runner picked owed nothing, or was no longer eligible, once it began (nothing
was charged or fetched). Counted per route; the race that finds the route's open window at least 60 seconds old writes
one row for the window. Whatever a window holds when the route's next fetch row is written goes on that row's `raced`
instead, so each race is counted once. A window no later race or fetch closes is lost at shutdown.

| Field | Meaning |
| --- | --- |
| `route_kind` / `obligation_ref` | The route, as above. |
| `raced` | Begins abandoned in the window, at least one. |
| `window_secs` | Seconds from the window's first race to the race that wrote it. |

#### `recovery_runner_held`

A fence holds back a group's live frames while the group still owes older history, so that they go out in order
(mdk#4908). One row per relay the held route owes history from, when a survey newly finds it owing and whenever its
cooldown changes, and one when a survey finds the hold ended. More frames joining a hold write none.

Read absent rows with care. A hold that starts and ends between two surveys, or while the route owes nothing, has no
row. A hold has no ending row if the app restarts, auditing goes off or the account leaves the route first. A relay that
answers while the hold goes on for another one gets no row here either; its `recovery_runner_fetched` rows show it.
A row names a relay the route owes any history from, which is not always the history the fence waits for.

| Field | Meaning |
| --- | --- |
| `obligation_ref` | The held route, as above. |
| `endpoint_ref` | The relay it owes history from. Absent on the row that ends the hold. |
| `held_frames` | The group's frames held as the row was written, at least one and often just the first. The row that ends the hold has the most any survey found held at once since the hold's first row. Stored events a live request replayed count too. |
| `oldest_age_secs` | Age of the oldest held frame by its event time, which its sender's clock set. It is not how long the frame was held: compare the rows' times for that. |
| `cooldown_until_secs` | Unix second until which the runner leaves the relay alone, unless a reconnect or a live event from it earns an earlier attempt. Absent when it is not cooling: the route's `recovery_runner_fetched` and `recovery_runner_changed` rows may then say what it waits on. |

#### `recovery_runner_changed`

A unit or route changed state. Transition-driven: each appears once per change.

| `change` | When | Carries |
| --- | --- | --- |
| `broken` | An active or retired unit broke: its remaining debt is parked, and it is retried only by a timed probe (an hour after it breaks, doubling to a day) or when new evidence re-arms it. | route, `endpoint_ref`, `break_reason` (`no_progress`, `refused`), `park_revision` |
| `probe_failed` | A broken unit's probe made no progress or was refused; it stays parked under the same park and waits longer for its next timed probe. | as `broken` |
| `rearmed` | A broken unit is active again after a quantum (often its probe) advanced or found nothing owed. | route, `endpoint_ref` |
| `caps_rearmed` | A relay's recorded NIP-11 caps changed and re-armed its broken units planned with other caps. | `endpoint_ref`, `units` |
| `repair_rearmed` | An explicit repair re-armed every broken and retired unit. | `units` |
| `retired_gone` | A route no longer carries some relays, or ended: their units' debt and parks retired as route gone. | route, `units` |
| `reopened` | Relays the routes carry again owe their whole goal again. | `units` |
| `suspended` | The route's group copy is Unrecoverable: its units are no longer scheduled, charged or broken while its debt accrues. Each process records every suspended route it finds once. | route |
| `resumed` | A suspended route is scheduled again. | route |
| `remainder_parked` | The retention floor overtook debt nothing had proved yet: the route gained a parked remainder, which only a rejoin or the route ending clears. | route, `park_revision`, `remainder_since_secs`, `remainder_until_secs` |
| `remainder_widened` | A later prune widened the route's remainder. | as `remainder_parked` |

"Route" is `route_kind` with `obligation_ref`; `units` counts the units changed and is at least one. The account-wide
pause stays [`recovery_runner_paused`](#recovery_runner_paused-v5-only); notice rows stay `recovery_need_changed`, and
the coverage ledger no longer raises any.

### Attachment transfer rows (v5 only)

Privacy-safe forensic outcomes for encrypted-media uploads and downloads against Blossom servers (`marmot-protocol/mdk#4093`).
All fields are closed enums, coarse byte-size buckets, counts, millisecond durations, or one-way `endpoint_ref` digests
derived from the normalized Blossom server origin (`scheme://host[:port]`). No raw URLs, blob digests, path shards,
query tokens, filenames, MIME types, keys, or plaintext cross the v5 seam.

Reconnect and shutdown behavior:

- Up to 1,024 attachment audit rows finishing during an account-worker reconnect are buffered in memory, then written
  once by the replacement recorder unless audit logging was turned off meanwhile (any opt-out invalidates the reconnect
  buffer even if logging is later re-enabled).
- Graceful `shutdown` also flushes any buffered rows while storage and root ownership remain open.
- Terminal `shutdown_and_close` never waits for them (close-first), so rows still buffered when storage closes are
  dropped.

#### `attachment_upload_outcome` (v5 only)

Emitted **one row per Blossom server attempt** (so server failover, bounded retry passes, and best-effort foreground or
detached deployment mirror PUTs each record their own per-server outcome), plus one row for any pre-upload
staging/encryption/auth/cancellation failure or post-upload verification/binding failure. Pre-start cancellations carry
no `endpoint_ref` and `duration_ms = 0`.

| Field | Meaning |
| --- | --- |
| `endpoint_ref` | Optional one-way `EndpointRef` of the selected Blossom server origin (`scheme://host[:port]`, no path). Always absent at `stage = "encrypt"` and for pre-start cancellations. |
| `stage` | `encrypt`, `auth`, `http`, or `verify`. |
| `outcome` | `succeeded` or `failed`. |
| `failure_category` | Present if and only if `outcome = "failed"`. Closed vocabulary (`validation`, `crypto`, `staging`, `storage_full`, `local_io`, `policy_blocked`, `auth_signing`, `dns`, `connect`, `timeout`, `rate_limited`, `client_rejected`, `server_error`, `redirect`, `invalid_response`, `integrity_mismatch`, `stale_epoch`, `cancelled`, `other`). `storage_full` indicates measured disk/capacity exhaustion, `local_io` indicates a failed capacity probe or local file read/seek I/O error, and `integrity_mismatch` indicates a verified digest/AEAD mismatch. |
| `http_status_class` | Optional coarse HTTP status class (`1xx`..=`5xx`). Only permitted at `http` or `verify`; `succeeded` permits only `2xx` when present. |
| `byte_size_bucket` | Coarse payload size bucket (`unknown`, `under_64_kib`, `from_64_to_256_kib`, `from_256_kib_to_1_mib`, `from_1_to_4_mib`, `from_4_to_16_mib`, `from_16_to_64_mib`, `over_64_mib`). |
| `duration_ms` | Milliseconds elapsed for the attempt or failed stage. |

#### `attachment_download_outcome` (v5 only)

Emitted **one row per settled download or background acquisition attempt** (not per candidate locator hop or redirect),
once the worker commits the attempt's durable disposition (or returns an interactive download result). Lost-lease or
superseded background attempts emit no row.

| Field | Meaning |
| --- | --- |
| `endpoint_ref` | Optional one-way `EndpointRef` of the selected Blossom server origin (`scheme://host[:port]`, no path). Redirects do not overwrite the selected server origin, so uploads and downloads against the same Blossom server hash to the identical `endpoint_ref` without leaking blob digests or CDN path shards. Omitted when an aggregate failure spans multiple distinct endpoints without a single deciding server. |
| `outcome` | `completed`, `retryable_failure` (scheduled/requeued for automatic retry, waiting on a trusted-copy check, or a retry-eligible interactive failure), `terminal_failure`, or `blocked` (parked by capacity, size policy, trusted-host policy, or permission pause, or refused by policy interactively). |
| `failure_category` | Absent when `outcome = "completed"`; required for all other outcomes (same closed vocabulary as `attachment_upload_outcome`). |
| `http_status_class` | Optional coarse HTTP status class (`1xx`..=`5xx`) paired with the selected attempt's deciding cause (cleared before in-place retries and redirect hops, and omitted when an aggregate failure spans incompatible status classes). `completed` permits only `2xx` when present. |
| `retry_count` | Prior persisted `attempts` before this claim (`claimed_attempt - 1`, captured before settlement can refund the current attempt; `storage_blocked` parks and delayed trusted-copy `untrusted_host_blocked` waits refund `attempts`, whereas ordinary in-flight `permission_paused` interruptions intentionally retain `attempts` for retry backoff while refunding `acquisition_attempts`; `0` for interactive downloads and pre-claim admission/validation/permission-park rows). |
| `duration_ms` | Milliseconds elapsed for the settled attempt. |

### `auto_commit_decision`

Emitted after `LowestIndexAutoCommitter::decide` returns a decision for a queued proposal.

| Field | Meaning |
| --- | --- |
| `proposal_kind` | Stable string for the OpenMLS proposal kind. |
| `decision` | `commit` or `observe`. |
| `reason` | Stable reason for the decision. |

`proposal_kind` values:

- `add`
- `update`
- `remove`
- `pre_shared_key`
- `re_init`
- `external_init`
- `group_context_extensions`
- `self_remove`
- `app_ephemeral`
- `app_data_update`
- `custom`

Metadata notes:

- This event has `group_ref`.
- The current policy commits only when the proposal is `self_remove`, this client is the lowest-index eligible
  non-target member, and admin constraints are safe. The audit event still records every queued proposal decision.

### `message_state_changed`

Emitted after the storage unit that inserted a stored message or changed its `MessageState` commits. A successful
inner write or nested transaction is not a commit: the owning outer transaction or savepoint may still undo it.
Rolled-back state transitions are omitted; operation entry and error observations remain available. Several
transitions within one committed unit can be appended together, so each row describes a transition in that unit,
not a snapshot of the latest stored state.

The engine uses `StorageProvider::after_commit`; SQLite releases these observations after the outermost commit and
discards them on rollback, failed commit, or an abandoned savepoint. The optional hook defaults to dropping its
callback: a backend or wrapper without the complete boundary contract omits these positive state rows rather than
claiming tentative writes committed. Recording remains best effort, and a crash or recorder failure after a database
commit can leave no row. Absence is never proof that no storage transition happened. Context is captured at the
transition; sequence and recording timestamps are assigned when the recorder actually appends it.

Historical rows from producers predating mdk#2877 can include writes that later rolled back. The wire shape is
unchanged; without reliable producer provenance, an older row alone does not establish commit-aware emission.

| Field | Meaning |
| --- | --- |
| `msg_id` | Hex message id. |
| `previous_state` | Previous stored state when the transition path can read the existing record. |
| `new_state` | Stable string for the new `MessageState`. |
| `epoch` | Message epoch when known. |
| `reason` | Stable call-site reason. |

`new_state` values — the `MessageState` strings, plus one non-state release marker:

- `sent`
- `created`
- `processed`
- `failed`
- `retryable`
- `convergence_deferred` — a completed convergence pass gave the input no terminal disposition. It stays graph input
  for a later pass without reopening convergence itself; evidence that later selects it moves it to `processed`.
- `peel_deferred`
- `epoch_invalidated`
- `released` — not a stored state: the deferred-peel row was deleted on its retry or residence budget, and same-id
  redelivery stays eligible. The reason is `resource_refused_retry_budget` or `resource_refused_residence_budget`, and
  the release raises `TransportObjectResourceRefused`; a row whose envelope predates this local copy is released as
  `predates_local_copy` instead and raises no resource refusal.

Current `reason` values found in production call sites:

| Reason | When emitted |
| --- | --- |
| `persist` | `persist_transport_message` inserts a stored message with the supplied state. |
| `state_update` | Generic `update_stored_message_state` path updates a stored message. |
| `publish_confirmed` | A pending commit message is promoted to processed after publish confirmation. |
| `fork_loser` | A same-epoch incumbent branch loses fork resolution and its message is invalidated. |
| `peel_failed_no_snapshot` | Historical stable tag: group-message peel failed and no fallback snapshot could recover it; the outcome is `transport_deferred` and state becomes `peel_deferred`. |
| `resource_refused_deferred_capacity` | The retained transport-deferred row cap refused an additional object without persisting it. |
| `resource_refused_retry_budget` | A retained transport-deferred row exhausted its live-context retry budget; the row is deleted and the audit transition's `new_state` is `released`. `retry_count` on this row counts live contexts, the unit the budget is spent in; on every other release reason it counts re-peels performed. |
| `resource_refused_residence_budget` | A retained transport-deferred row exhausted its durable local residence budget; the row is deleted and `new_state` is `released`. Same-id redelivery stays eligible. |
| `quarantined_group_input_deferred` | The group is under hydration quarantine; the input is retained as `peel_deferred` for post-repair replay. |
| `pre_membership_event` | An application message's epoch precedes this device's join epoch; state becomes `failed` without retry. |
| `predates_local_copy` | The message belongs to group history from before this local copy was installed: either an application message below the install epoch (state becomes `failed`) or a deferred row predating the Welcome released on its budget (`new_state` is `released`, with no resource refusal). |
| `stale_epoch_no_snapshot` | Stale-epoch peel failed and no fallback snapshot could recover it; state becomes `failed`. |
| `app_payload_retention_expired` | A message peeled to MLS bytes, but OpenMLS proved the application ciphertext is outside the retained app-payload window; state becomes `failed`. |
| `superseded_by_replacement_welcome` | A verified replacement Welcome discarded this device's live MLS copy, so an unresolved commit retained below the new copy's epoch can never be applied; state becomes `epoch_invalidated`. |
| `canonicalization_accepted` | A convergence pass took the message into the branch it selected; state becomes `processed`. |
| `canonicalization_deferred` | The pass gave the message no terminal disposition; state becomes `convergence_deferred`. |
| `canonicalization_dropped_*` | The pass dropped the message as `malformed`, `unsupported_policy`, `beyond_rollback_horizon`, `beyond_anchor`, `beyond_app_retention` or `invalid_candidate_state`. |
| `canonicalization_invalidated_*` | The pass left an application message without a place on the selected branch: `losing_branch`, `undecryptable`, `beyond_anchor` or `beyond_app_retention`. |
| `content_record_already_durable`, `buffered_into_convergence`, `recovered_under_candidate_branch`, `app_evidence_for_contested_pass`, `parent_dependent_proposal_converged` | A content record now stands for the transport wrapper that carried it, so the wrapper's own row becomes `processed`. |
| `malformed_payload`, `malformed_payload_snapshot_fallback`, `invalid_signature`, `wrong_recipient`, `wrong_recipient_snapshot_fallback`, `peeled_welcome_in_group_message`, `malformed_mls_message`, `non_mls_message_body`, `unattributable_sender`, `invalid_app_payload` | The transport wrapper carries nothing this device can ever ingest, so its row becomes `failed`. |

Metadata notes:

- Some events have `group_ref` (`persist`, fork/publish/peeler paths). The generic `state_update` helper emits without
  group attribution only when the existing message record cannot be read; otherwise it uses that record's `group_id`.
- Re-persisting a message in the `MessageState` it already has does not emit another `message_state_changed` row, even
  when the row is rewritten under a new `epoch` or payload. A deferred-peel retry that still cannot peel restamps its
  row at the current epoch on every epoch advance; without this rule each retained row would log a
  `peel_deferred -> peel_deferred` row per advance.
- The reasons above are the `MessageDisposition` tags in `crates/cgka-engine/src/message_disposition.rs` plus the
  literal call-site reasons. v5 keeps each one verbatim on `reason` (here and on `rejection`); the engine test
  `every_disposition_tag_survives_v5_recording` fails if a new tag is missing from the v5 allowlist, and the repository
  rule `audit-failure-names` does if any function that names a failure returns a name missing there. v5 rows written
  before mdk#2120 recorded `pre_membership_event`, `app_payload_retention_expired`, `peel_failed_no_snapshot`, and
  `quarantined_group_input_deferred` as `unclassified`. Rows written before mdk#4936 did the same to every
  `canonicalization_*` reason, to most reasons for a retired wrapper, to the reason of a failed convergence pass, to
  every `error_kind` of such a pass except `storage` and `serialize`, and to 13 engine error kinds. An older
  `unclassified` is therefore ambiguous and must not be attributed to any one of them.

### `rejection`

Defined in the schema for structured message/intent rejection:

| Field | Meaning |
| --- | --- |
| `msg_id` | Hex message id. |
| `reason` | Structured rejection reason. |

Current production status:

- Emitted from the inbound seams (`message_processor/ingest.rs`, `message_processor/mod.rs`) and from
  `distributed_convergence.rs`. `reason` is a low-cardinality stable string; the set is open, so downstream tooling
  must tolerate unknown values.
- `reason = "fork_rival_missing_retained_anchor"` records that direct ingest could not adjudicate an in-horizon rival
  commit because the fork-source anchor snapshot is gone. It is an observation, not a verdict: the rival's content row
  stays retained and the group is scheduled for convergence, which owns the `missing_retained_anchor` halt. Ingest
  reaches this point through OpenMLS's `WrongEpoch` framing check, upstream of signature and membership-tag
  verification, so the claimed source epoch on the row is unauthenticated and must not be read as an epoch assertion.

## Stable string catalog

These strings are produced by `crates/cgka-engine/src/audit_helpers.rs` and should be treated as low-cardinality
metadata keys for indexing.

| Category | Values |
| --- | --- |
| `envelope_kind` | `welcome`, `group_message` |
| `outcome_kind` | `processed`, `account_control`, `buffered`, `ignored`, `local_state`, `transport_deferred`, `resource_refused`, `stale`, `rejected` |
| `stale_reason` | `duplicate`, `already_at_epoch`, `wrong_recipient`, `unknown_group`, `own_echo`, `invalid_encoding`, `invalid_signature`, `unsupported_required_feature`, `authorization_failed`, `transport_deferred`, `resource_refused_deferred_capacity`, `resource_refused_retry_budget`, `pre_membership`, `beyond_anchor`, `beyond_rollback_horizon`, `beyond_app_retention`, `losing_branch`, `invalid_against_canonical_state`, `removed`, `quarantined` |
| `engine error_kind` | every name in `EngineError::privacy_safe_kind` (`crates/traits/src/error.rs`) |
| `peeler error_kind` | every name in `peeler_error_kind` |
| `intent_kind` | `app_message`, `invite`, `remove_members`, `leave`, `update_app_components`, `update_group_data` |
| `result_kind` | `application_message`, `queued`, `proposal`, `group_evolution`, `group_created` |
| `target_kind` | `group`, `inbox`, `unknown` |
| `publish stage` | `routing`, `adapter`, `required_acks` |
| `delivery_plane` | `discovery`, `account_inbox`, `group`, `ephemeral` |
| `human_action.origin` | `local_user`, `observed_group_event`, `system` |
| `human_action.phase` | `succeeded`, `observed` |
| `human_action.action` | local/observed action labels such as `create_group`, `invite_members`, `remove_members`, `leave_group`, `send_message`, `reply_message`, `edit_message`, `react`, `unreact`, `delete_message`, `send_media`, `decline_group_invite`, `promote_admin`, `demote_admin`, `self_demote_admin`, `update_admin_policy`, `update_message_retention`, `replace_encrypted_media_blob_endpoints`, `update_group_avatar_url`, `update_group_profile`, `group_joined`, `update_group_image`, `epoch_changed`; `system` rows use the audit event kind tag as the action. |
| `human_action.fields` | `name`, `description`, `admins`, `members`, `membership`, `avatar_url`, `avatar`, `image`, `message_retention`, `encrypted_media` |
| `pending_kind` | `create_group`, `group_evolution` |
| `epoch_state.new_state` | `seeded`, `stable`, `pending_publish`, `recovering`, `unrecoverable` |
| `epoch_state.reason` | `begin_pending`, `founding_create`, `hydrate_durable_group_evolution`, `hydrate_removed_group`, `hydrate_seed_group`, `hydrate_stable_group`, `hydrate_unrecoverable_group`, `join_welcome`, `join_welcome_repair`, `missing_own_commit_checkpoint`, `missing_retained_anchor`, `publish_confirmed`, `publish_failed`, `recipient_confirmed_rejoin` |
| `epoch_state.reason` (historical) | `auto_commit_stage_failed`, `update_group_data_stage_failed` |
| `group_state.change_kind` | `member_added`, `member_removed`, `member_left`, `admin_added`, `admin_removed`, `group_renamed`, `group_avatar_changed`, `message_retention_changed` |
| `group_state.fields` | `members`, `membership`, `admins`, `name`, `avatar`, `message_retention` |
| `convergence error_kinds` | `missing_retained_anchor`, `missing_own_commit_checkpoint`, `candidate_state_unavailable` |
| `proposal_kind` | `add`, `update`, `remove`, `pre_shared_key`, `re_init`, `external_init`, `group_context_extensions`, `self_remove`, `app_ephemeral`, `app_data_update`, `custom` |
| `new_state` | `sent`, `created`, `processed`, `failed`, `retryable`, `peel_deferred`, `epoch_invalidated` |
| `ForkWinner` | `candidate`, `incumbent`, `missing_snapshot` |
| `PeelerOutcomeKind` | `success`, `decrypt_failed`, `stale_epoch`, `malformed`, `other` |
| `RecoveryObligationCause` | `queue_loss`, `notification_loss`, `epoch_gap`, `maintenance`, `explicit_history`, `known_event`, `incremental_history`, `subscription_replay`, `unproven_history` |
| `RecoveryNeedChange` | `recorded`, `joined`, `resumed`, `notice_shown`, `notice_dismissed`, `closed`, `closed_below_window` |
| `RecoveryGoalBound` | `floor`, `unbounded`, `retained_window` |
| `RecoveryAttemptScope` | `history`, `exact_event`, `maintenance_boundary`, `mixed` |
| `RecoveryPassOutcome` | `progressed`, `quiet`, `unserved`, `deadline`, `cancelled`, `superseded`, `failed` |
| `RecoveryScopeProgress` | `progressed`, `quiet`, `unserved`, `window_certified` |
| `RecoveryObligationVerdict` | `satisfied`, `deferred`, `waiting_capacity`, `waiting_capability`, `parked`, `retired`, `superseded`, `closed_below_window` |
| `RecoveryNextAttempt` | `not_needed`, `paced_retry`, `after_capacity`, `after_capability_change`, `explicit_repair_only`, `newer_revision` |
| `TransportCursorTrigger` | `drain_checkpoint`, `live_promotion`, `loss_settled`, `notice_retired` |
| `EoseRepairReceiver` | `account`, `shared` |
| `EoseRepairTrigger` | `notification_lag`, `follow_up` |
| `SubscriptionRefusalRoute` | `inbox`, `group`, `maintenance` |
| `SubscriptionRefusalCategory` | `duplicate`, `pow`, `blocked`, `rate_limited`, `invalid`, `error`, `unsupported`, `auth_required`, `restricted`, `unclassified` |
| `SubscriptionRefusalOutcome` | `pending`, `dropped` |
| `PendingCommitChange` | `stuck`, `read_back_confirmed`, `echo_confirmed`, `given_up` |
| `AttachmentUploadStage` | `encrypt`, `auth`, `http`, `verify` |
| `AttachmentUploadStatus` | `succeeded`, `failed` |
| `AttachmentDownloadStatus` | `completed`, `retryable_failure`, `terminal_failure`, `blocked` |
| `AttachmentFailureCategory` | `validation`, `crypto`, `staging`, `storage_full`, `local_io`, `policy_blocked`, `auth_signing`, `dns`, `connect`, `timeout`, `rate_limited`, `client_rejected`, `server_error`, `redirect`, `invalid_response`, `integrity_mismatch`, `stale_epoch`, `cancelled`, `other` |
| `HttpStatusClass` | `1xx`, `2xx`, `3xx`, `4xx`, `5xx` |
| `AttachmentByteSizeBucket` | `unknown`, `under_64_kib`, `from_64_to_256_kib`, `from_256_kib_to_1_mib`, `from_1_to_4_mib`, `from_4_to_16_mib`, `from_16_to_64_mib`, `over_64_mib` |

## Delivery and tracker path

The app can list, delete and deliver audit logs; delivery is separate from local recording.

### Inactive audit OTLP runtime seam

`MarmotAppRuntime::send_audit_otlp_once` is internal and requires a caller-supplied dedicated sender and one account. It prepares at most one bounded range of original, validated v5 JSONL bodies under the existing exclusive root lease. Local admission covers preparation and, after a response, any durable finish; the HTTP request holds no local file, database, or lifecycle guard. One process-local reservation rejects overlapping attempts for the account. The root lease itself remains held until terminal storage close.

Preparation verifies and owns the source bytes and local generation. Before sending and before finish, the attempt rechecks runtime state, account identity, recording consent, and the sender's stable destination profile without re-reading the source. `LocalAuditDelivery::finish` deliberately acknowledges the owned prepared bytes without reopening their source; external in-place file rewrites are outside this local lifecycle guarantee. Disable/re-enable, file deletion, account removal, destination change, and terminal close reject a pending result. A late response can still represent remote receipt, but cannot advance the old local cursor. Complete `200 {}` finishes locally; `400`, `413` and `422` finish as a permanent rejection; `409`, retryable and unknown outcomes retain the range. A blocked receiver verdict has no local finish action. Cancellation retains the prepared range for identical replay, so duplicates remain possible. This seam does not start automatic OTLP delivery, configure a production endpoint, set retention, or claim downstream Loki durability.

### Listing

`MarmotApp::audit_log_files()` scans every local account directory and returns files whose names match
`audit-*.jsonl`.

`AuditLogFile` fields:

| Field | Meaning |
| --- | --- |
| `account_ref` | App account label for the account directory containing the file. This is not the hashed JSONL `account_ref`. |
| `path` | Full local path as a string. |
| `file_name` | Basename matching `audit-*.jsonl`. |
| `size_bytes` | File size. |
| `modified_at_ms` | Optional filesystem modified time in milliseconds since Unix epoch. |

Files are sorted by app account label, then file name.

### Segment rotation

The recorder seals the active file into an immutable segment once new event bytes, excluding the repeated source
prefix, reach `AUDIT_LOG_SEGMENT_MAX_BYTES` (1 MiB), or a day elapses before the next row, and
continues into a fresh file at the same path. Segments are named `audit-<engine_id>-v5-seg<NNNNNN>.jsonl` (historical
v4 sessions wrote `-v4-seg<NNNNNN>`), so they are still enumerated by `audit_log_files()` and sort ahead of the active file.

- Rotation is a rename: existing event bytes and identities are preserved without deletion or truncation.
  Each fresh segment starts with the latest known `source_context`, assigned a fresh sequence number. Ordinary
  events are never replayed. Without an explicitly recorded source context, no metadata is invented.
  Prefix writes use the same best-effort path and health counters as ordinary rows; a failed metadata write does
  not suppress later events. Writing the prefix cannot recursively trigger rollover. Repeated prefix bytes are
  excluded from the next segment's 1 MiB event budget, avoiding a roll per event when metadata itself is oversized.
- `seq`, the recorder session id, and the health counters carry across a segment boundary, and no `recorder_started`
  row is written: a roll is not a new recorder session, and a line is never re-minted just because it moved to a new
  file name.
- A file already over the threshold at open — the upgrade path from builds without rotation, including one already past
  the old 64 MiB upload ceiling — is rolled aside on the first open, so a session always starts on a bounded file.
- A failed roll is compensated and retried later, not absorbed: the rename is the only step that moves data, so a failed
  reopen renames the segment back to the active path and recording continues into the same file. The recorder then stops
  attempting rolls for a 30-second backoff before retrying, so transient `ENOSPC`/`EMFILE` errors cost a delayed roll,
  not a session with rotation disabled.
- Segment rotation itself retains all bytes; the local retention sweep below expires old records.

### Local retention

MDK expires closed forensic files a host-configured number of days after their last filesystem write: 30 by
default, clamped to 1-30 because the v5 receiver accepts records up to 30 days old. Recorders seal
at 1 MiB or before the first row after a day, whichever comes first, preserving original bytes, inode identity,
session, sequence and the repeated source header. Daily files therefore keep roughly the configured age of history,
with up to one extra day plus the hourly sweep delay. Reopening uses the bounded first row to preserve the age
boundary across short sessions. Header-only prefixes do not roll on their own; their age clock starts with the next
actual row. A quiet shutdown rolls before its stop row rather than refreshing an old file's retention clock.
Legacy files are not split or rewritten; they age out the configured age after their last write.

Each account's audit files also have a size budget: 256 MiB by default, at least 16 MiB (mdk#3300). Above it,
retention deletes that account's oldest sealed segments first, but only those no delivery will ever send again: the
account's v5 cursor shows them fully accepted, or they are untracked (the account has no v5 cursor, they are v4 or an
older device identity's files, or a cursor overflow already recorded their loss). A segment with undelivered data is
never deleted by the budget; only the maximum age or an explicit user clear deletes it. The budget reads metadata and
one cursor per account (`DeliveryCursorView`), never payloads, and rechecks each file against the cursor under the
same exclusion as expiry (`evict_delivered_source`). The live active file is never a budget candidate. Hosts set both
limits with `set_audit_log_retention`, persisted in shared storage.

Exclusive-root startup sweeps account directories and failed-wipe remnants, then each account's budget. Scanning uses
filenames and metadata; expiry consults bounded delivery state (at most 1 MiB) and a bounded source fingerprint when
a cursor exists. Startup reads the stored policy only once some file is older than a day or an account exceeds the
smallest budget; if the policy cannot be read, expiry uses 30 days and the budget waits for a later pass.
An installation-wide hourly worker also covers signed-out/dormant accounts and remnants created after launch,
independently of recording consent, delivery configuration and delivery success. The same worker checks budgets, at
most every 30 seconds, when recording activity schedules an audit tracker pass and after each automatic delivery pass
(when delivered segments become evictable): a replay storm can seal several segments a minute. A policy change
requests a full sweep. Its metadata scanner has a size-one
path queue and owns no recorder or storage guard. Each unlink is admitted separately; shutdown cancels the walk
without waiting for payload copying or holding account commands behind a full sweep.

Only the reserved `audit-<32 lowercase hex>-v4/v5[-seg<index>].jsonl` families are swept. Symlinks are not followed;
custom names, databases and the always-on key-reveal security log are excluded. Empty or malformed reserved files
expire by the same metadata policy. Failures are isolated per file/account, nonfatal and retried on the next sweep
or open. Already-known sealed files unlink without staging space. An old active filename needs a durable cursor
retirement first; a metadata-write failure leaves its bytes intact while other sealed files continue expiring.

A weak recorder registry serializes writer creation and expiry. The live recorder rechecks each candidate under
its writer lock. Expired idle data is sealed into a closed inode after a fresh empty writer is ready; this emits no
rows or record failures, and source context is deferred to the next actual event. Uncertain writers stay protected,
including the actual segment path after failed roll compensation.
Expiry serializes local cursor work for the source directory and cancels only an attempt owning the expiring inode.
Other delivery attempts remain valid, including another file in the same account; their local completion waits for retirement.
No account-file lookup or installation-wide cancellation is needed for orphan directories or failed wipes.

Before deleting a tracked source still known as active, retirement seals its filename and durably publishes its closed
alias and exact final byte length. It preserves ACKs and prepared ranges. A crash leaves a discoverable sealed inode
or a durably retired alias; publication/unlink errors compensate both cursor and filename, retaining source bytes if
compensation cannot complete. Acknowledged sources disappear without false gaps. When age expiry deletes a source
with undelivered bytes (an unobserved or prepared unsent tail, or a segment the cursor never adopted), the same
publication records an `ExpiredUndelivered` gap over the unaccepted extent and advances past it, before the unlink, so
delivery continues with later data and discovery records no second gap. After the unlink, retention retires that
journal as discovery would, so a cursor that delivery no longer reads stays bounded. Generic missing-active detection
stays conservative. Delivery drops retired,
gap-free acknowledged journals while retaining real gaps and unaccepted extents. Retention never claims expired data
reached a receiver.

### Legacy local cleanup

Legacy forensic logs are permanently retired on upgrade. This replaces the interim v4-cutover policy of retaining
v1-v3 files for manual inspection. Those files have no delivery path, and older FullData-mode
logs can contain decrypted content in plaintext outside SQLCipher. Orphaned/unreadable account directories are
not exposed by `audit_log_files()`, so leaving cleanup to the host's list/delete UI would miss them.
The policy is automatic with no host opt-out or per-file callback. It removes these diagnostic artifacts, not
account identities: account directory names and ordinary account data remain. Hosts should refresh any cached
file listing after opening a new runtime; historical file paths are not durable handles.

`MarmotApp::try_with_relays_and_account_home_and_config` removes the app's legacy forensic files after acquiring
the exclusive root lease and before exposing the app or opening recorders. Swift/Kotlin constructors already use
this path; no new host call is required. Cleanup runs regardless of the recording toggle or delivery configuration.
Constructors for tests/embeddings with externally coordinated ownership do not run this cleanup.

The scan is limited to regular files directly inside `<root>/accounts/<account-directory>/` and
`<root>/.wipe-tombstones/<account-remnant>/`, including failed wipes and directories whose account records are
missing, unreadable, or signed out. These are fixed historical namespaces inside the leased root. It recognizes
the reserved app filenames `audit-<32-lowercase-hex-engine-id>.jsonl` and the `-v1.jsonl` / `-v2.jsonl` / `-v3.jsonl`
variants, plus their `-seg<index>.jsonl` siblings (u32 decimal index, padded to at least six digits). Classification is by that historical
filename convention, so empty, corrupt, or partially written files are removed too; payloads are not read or copied.
It also deletes `audit-upload-checkpoint.json` and its `.tmp` staging sibling: bookkeeping the removed v4 whole-file
upload kept per account, naming files already sent and holding no evidence.

V4/future filenames, names outside those reserved forms, other temporary files, databases, the device ID, and
`audit-key-reveal.jsonl` are preserved. A custom file that uses a reserved legacy name is also deleted. Symlinks
are skipped at every scan level; a symlinked or non-directory container is reported as a cleanup failure.
Nested directories are not traversed, and files outside the leased root are not scanned. Cleanup is idempotent;
a scan/deletion failure does not prevent startup or processing
other accounts/files, and a later exclusive-root open retries. Logs contain only deleted/failed counts. Ongoing v4/v5 expiry is owned by the separate local retention sweep.
There is no date-based sunset: direct upgrades from old builds, restored backups, and previous deletion failures
can reintroduce legacy files later. Removing the scan requires an explicit change to those upgrade/restore guarantees.

### Audit source metadata

`AuditLogSource` is runtime-only and set with `MarmotAppRuntime::set_audit_log_source` (UniFFI
`set_audit_log_source`, C `marmot_set_audit_log_source`):

| Field | Meaning |
| --- | --- |
| `hardware_model` | Optional OS-provided model identifier. |
| `platform` | Optional platform name. |
| `app_version` | Optional host app version. |

Fields are trimmed and a blank field becomes absent. At recorder open the app writes a `source_context` JSONL row
with the stable hashed `device_ref`, the host-supplied platform, app version and optional hardware model, and an optional
`local_member_ref` derived from the already-available account `MemberId`. Set the source before opening accounts;
already-open recorders keep the source they started with. Hardware model must be an OS-provided model identifier,
not a hostname, serial number, or user-assigned name; omit it when unavailable.
The producer member reference is derived internally; hosts do not supply it. Destructive live rotation
(`JsonlRecorder::rotate`, including app delete of the active file) emits `recorder_started` and then the most
recently recorded `source_context` into the fresh file. Size-based segment rolls stay one continuous session and
repeat the latest source row before ordinary events, without replaying lifecycle rows. Historical v2/v3 source rows
remain valid under their original schemas and do not carry this field.
Older segments, or recorders that never received source context, may still lack source metadata; analyzers may associate it with validated source rows
for the same producer/session or leave identity unknown. Joining `local_member_ref` to a later
`group_state_changed.subject_member_ref` is a diagnostic correlation, not a membership interval or
removed-versus-stale classification. External consumers must adopt the optional field before using that join.

The White Noise audit receiver validates v5 rows strictly (`additionalProperties: false`), as the retired v4
receiver did: adding even an optional field to an existing v5 kind is a consumer compatibility change. Under v4, the
`local_member_ref` addition caused whole-upload rejection until the receiver synchronized its schema. Repin
whitenoise-data for future v5 field/kind changes (see [Downstream: whitenoise-data](#downstream-whitenoise-data)) and
validate representative producer JSONL against the receiver's pinned v5 schema before distributing clients.
The v4 recorder and schema have been removed; this segmentation fix adds
no fields or schema version; source metadata stays in the validated JSONL body, never upload headers or user-assigned
account/device names. A consumer can correlate retained metadata by engine/account/recorder-session identity, but cannot
recover startup evidence that was never uploaded or has expired.

### Tracker scheduling

`MarmotAppRuntime::post_audit_log_tracker_update()` runs one manual v5 delivery pass. Its
`AuditLogTrackerUpdateResult` reports:

| Field | Meaning |
| --- | --- |
| `enabled` | Whether local audit logging was enabled at update time. |
| `v5` | The v5 OTLP pass result, or absent when no destination is configured. |

Automatic passes run only while a v5 OTLP sender is configured. The runtime has a coalescing queue of size `1`:
triggers arriving while a pass is scheduled or running collapse into exactly one follow-up run, and two passes never
run concurrently. Triggers join a fixed 30-second window; a failed pass retries after 60 seconds, doubling up to five
minutes. It schedules passes after these triggers:

- `create_group`
- `invite_members`
- `remove_members`
- `leave_group`
- `decline_group_invite`
- `update_message_retention`
- `replace_encrypted_media_blob_endpoints`
- `update_group_avatar_url`
- `promote_admin`
- `demote_admin`
- `self_demote_admin`
- `update_group_profile`
- `send_message`
- `share_push_registration`
- `remove_push_registration`
- `send_app_event`
- `upload_media_send`
- `retry_group_convergence`
- `startup_sync`
- `catch_up`
- `receive`

Tracker scheduling logs only the trigger, skip reason and aggregate delivery counts. It does not log audit file
names, paths, or contents.

## Coverage audit

The current JSONL surface is intended to reconstruct a group timeline from the perspective of one account-device, then
let server-side tooling collate multiple devices into group-level analytics.

| Question | Current audit coverage |
| --- | --- |
| Which recorder/session/account/device produced the row? | Top-level `recorder_session_id`, `account_ref`, `engine_id`, `seq`, and `wall_time_ms`. Optional `source_context.local_member_ref` joins that producer to member-ref subjects when present. |
| What operation was running? | `context.operation_id`, `context.human_action`, `send_*`, `create_group_*`, and app-level `human_action` rows. |
| What inbound/outbound message entered the engine? | `ingest_entry`, `ingest_outcome`, `ingest_error`, `send_entry`, `send_outcome`, `send_error`, and `message_state_changed`. |
| How did publish-before-apply resolve? | `publish_attempt`, `publish_outcome`, `publish_failure`, `epoch_confirmed`, `epoch_rolled_back`, `epoch_state_changed`, and `pending_commit_changed`. |
| Did a pending commit go stuck, confirm without a relay's `OK`, or get given up? | `pending_commit_changed`, by `group_ref` and the commit's `message_ref`: `stuck` once, then `read_back_confirmed`, `echo_confirmed` or `given_up` when it resolved that way, each with seconds since the first send attempt. |
| Did an invite leave the sender, and if not, why? | By `group_ref` and the Welcome's `outer_event_ref` (the event the invitee observes): `welcome_prepared` (the Add commit and the exact KeyPackage), `welcome_event_size`, one `welcome_publish_started` / `welcome_publish_finished` pair per pass over its relays, and `welcome_withdrawn` when it will never be sent (withdrawn, commit superseded, expired, or too large). See [`audit-v5-welcome-probe.md`](../../crates/marmot-app/tests/audit-v5-welcome-probe.md). A Welcome whose commit is displaced but may still return is held, not withdrawn: it shows prepared rows without a later start. |
| What state did the engine believe the group was in? | `group_context` snapshots and `epoch_state_changed` rows for hydrate, join, pending publish, publish resolution, fork recovery, and unrecoverable transitions. |
| How did MLS-authenticated group state change? | `group_state_changed` rows for membership, self-leave, admin, rename, avatar, and message-retention deltas, including epoch and origin commit id when attributable. |
| Why did a fork/convergence decision happen? | `snapshot_created`, `fork_resolution`, `convergence_decision`, `peeler_outcome`, `auto_commit_decision`, and message-state invalidation rows. |
| Which app-level state changed outside core membership/profile/admin deltas? | Observed/local `human_action` rows cover message retention, encrypted-media endpoints, avatar URL/image updates, and profile/admin projection deltas. |
| What recovery debt did this device take on, and how bounded was it? | `recovery_need_changed` rows: cause, `recorded` / `joined` / `resumed`, goal `bound` and `floor_secs`, and the count charged. Epoch gaps keep `epoch_stall_backfill_armed`. |
| Which obligations did one recovery attempt serve, over which relays, within which budgets? | Not represented for the recovery runner. Older logs: `recovery_attempt_started`, joined to its other rows by `record_context.operation_ref`. |
| What did the relays return, and what did processing keep? | Not represented for the recovery runner. Older logs: `recovery_attempt_finished`: routes compared and certified, events retrieved / duplicate / rejected / retained / refused, relay counts, and the pass `outcome`. Engine application stays on `ingest_outcome`. |
| Why did history recovery fail on a relay? | Not represented for the recovery runner. Older logs: `recovery_attempt_finished.relay_outcomes`: per failed relay, the failure class (NEG-ERR and its category, the negentropy-cap NOTICE, a timeout, a relay outside the pool or not usable, a refused fetch) and how many routes it failed. |
| Is a group continually trying to catch up, and what does it think it owes? | `recovery_runner_fetched` per quantum, by `group_ref`: its `purpose` and `fetch`, the owed window and seconds, and what it covered, fetched and staged; `recovery_runner_raced` for begins that found nothing owed. |
| Why did recovery stop, retry, wait or park, and is another attempt permitted? | For the recovery runner, `recovery_runner_fetched` `outcome` and `end`, `recovery_runner_changed` (break, failed probe, re-arm, suspension, retirement, retention remainder), `recovery_runner_paused`, and the "history may be incomplete" rows below. Older logs: `recovery_obligation_reassessed` per settled obligation: `verdict`, `next_attempt`, progress, certified scopes and the quiet streak against the parking budget. |
| When was "history may be incomplete" shown, dismissed or resolved? | `recovery_need_changed` with `notice_shown`, `notice_dismissed`, `resumed`, or `closed`, joined by `obligation_ref`. |
| Why did the transport cursor move, and did live promotion push arrivals into the spill? | `transport_cursor_advanced`: trigger, before/after cursor, lookback, and spill and queue-loss placement counts. `sync_drain` keeps per-drain cursors. |
| Did a notification gap or incomplete native replay require recovery? | Current sessions use owner rows with `notification_loss` or `subscription_replay`; limited native admission is not a history certificate or loss acknowledgment. `subscription_eose_repaired` describes historical repair passes only. |
| Did a relay refuse this account's inbox or group subscriptions, and why? | `subscription_refused`: per relay and route kind, the refusal category, whether the relay client kept or dropped the REQ, and how often. |
| Why did messages arrive late although the device was online? | `recovery_runner_held`: when a group's live frames were held back, how many, how old, and which relays still owed the group history and how long each was cooling. |
| Did the recovery runner hit the account's hourly cap? | `recovery_runner_paused`: the cap, the hour's usage, how long the pause lasts, and process totals of pauses and late findings. |
| Why did encrypted-media attachment uploads or downloads fail, retry, or park against Blossom servers? | `attachment_upload_outcome` (one row per server attempt plus pre/post-upload stage failures: hashed Blossom origin `endpoint_ref`, `stage`, `outcome`, `failure_category`, coarse `http_status_class`, `byte_size_bucket`, `duration_ms`) and `attachment_download_outcome` (one row per settled acquisition or interactive download: `endpoint_ref`, `outcome`, `failure_category`, `http_status_class`, `retry_count`, `duration_ms`). |
| Can a dashboard correlate the same member across client files? | `group_state_changed.actor_member_ref` and `subject_member_ref` are stable 16-byte hashes of member identity bytes. A producing engine's optional `source_context.local_member_ref` uses that same member-ref domain so a removal/leave subject can be joined to the producer. Absence is not a removal. This is not a membership interval or a receiver-side classification. |

Intentional non-goals / limits:

- Founding group state is represented by `create_group_*`, `group_context`, and `epoch_state_changed`, not as a bundle of
  synthetic `group_state_changed` rows for every initial member/admin.
- A convergence pass that applies several commits emits the net `group_state_changed` diff without `origin_commit_id`;
  only a single accepted commit pass can safely attribute the whole diff to one commit.
- The schema does not include plaintext message payloads, ciphertext, raw MLS bytes, group names, descriptions, avatar
  URLs, image keys, or raw member ids in the new group-state rows.
- The repo still does not contain a static bundle analyzer; external tooling should consume JSONL files using the
  committed schema.

## Data sensitivity

Audit JSONL can include:

- raw hex group ids (`group_ref`);
- raw hex message ids (`msg_id`, `outbound_msg_id`, `outbound_welcome_msg_ids`, `invalidated_msg_id`);
- stable account/device-derived audit identities (`account_ref`, `engine_id`) and optional producer `local_member_ref`;
- payload length and SHA-256 digest for inbound transport payloads;
- transport source, delivery plane, subscription id, and full relay URL for inbound delivery context when supplied;
- full relay URLs selected for publish attempts, successful publish acknowledgements, and endpoint failures;
- commit digests and snapshot names;
- epoch numbers, branch ids, fork epochs, and convergence policy values;
- engine and group context snapshots such as ciphersuite, retained-history limit, component counts, member count, admin
  count, and convergence rewind policy;
- group-state change kinds, stable actor/subject member refs, origin commit ids, affected fields/components, and
  value digests/lengths for value-bearing changes;
- epoch-state transition rows, including pending refs and stable transition reasons;
- v5 recovery rows: hashed obligation and endpoint references, obligation revisions, attempt ordinals, recovery causes
  and verdicts, goal floors as Nostr timestamps, and aggregate event, route, relay and spill counts;
- human-action labels, changed-field labels, touched app component ids, target counts, and linked message ids;
- peeler error strings in `peeler_outcome.detail`;
- local wall-clock timestamps.

Audit JSONL does not currently include:

- plaintext message content;
- ciphertext or raw MLS bytes;
- raw account ids or Nostr pubkeys as top-level fields;
- raw member ids in `group_state_changed` rows;
- raw changed group-profile values such as group name, description, avatar URL, image keys, admin pubkeys, or member ids
  in `human_action`;
- delivery endpoint or bearer token;
- normal telemetry export resource attributes.

Even without plaintext/ciphertext, these logs are sensitive because they reveal group/message identifiers, timing, and
engine and relay behavior. Treat them as local forensic artifacts and deliver them only to trusted internal tooling.

## Tooling guidance

Recommended indexes for downstream ingestion:

- file hash;
- line number;
- raw line hash;
- `schema_version`;
- `seq`;
- `wall_time_ms`;
- `account_ref`;
- `engine_id`;
- `group_ref`;
- `kind.type`;
- event-specific fields such as `msg_id`, `outcome_kind`, `stale_reason`, `new_state`, `reason`, `selected_branch_id`,
  `selected_fork_epoch`, `error_kinds`, `winner`, `change_kind`, `actor_member_ref`, `subject_member_ref`, and
  `origin_commit_id`.

Recommended parser behavior:

- Delivered rows use `marmot-forensics-audit/v5`; v4 and retained v1-v3 files remain local only.
- Validate before any raw persistence. Preserve only accepted lines when normalizing into columns;
  schema rejection must not quarantine legacy or prohibited raw content.
- Do not assume the following:
  - `seq` is globally unique.
  - every line has `account_ref` or `group_ref`.
  - every schema variant is currently emitted in production; `rejection` is defined but inactive today.
- Treat unknown future `kind.type` values as parser-version mismatches unless the analyzer is explicitly designed for
  forward-compatible raw retention.

## Verification commands

Focused checks for this surface:

```sh
cargo test -p marmot-forensics
cargo test -p cgka-engine --test engine audit_log::
cargo test -p marmot-app-tests --test app audit_logs::
```

The wider repo checks are still:

```sh
just fmt-check
just check
just test
```
