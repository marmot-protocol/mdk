---
title: "Conversation readiness and runtime latency telemetry"
created: 2026-09-18
updated: 2026-12-27
status: implementation
tags: [marmot, runtime, telemetry, performance]
---

# Conversation readiness and runtime latency telemetry

These measurements distinguish local conversation content, engine authority, worker contention
and message publication. They observe existing behavior; they do not prioritize conversations,
change catch-up/reconnect policy, retry sends, or alter readiness deadlines.

## Accounting and export

With `app-performance-telemetry` enabled, `AppPerformanceSnapshot.runtime_operations` and its UniFFI and C mirrors
contain one entry for every closed `RuntimePerformanceOperation`, including zeroes before first use. Without the feature,
the list is empty. No operation accepts arbitrary names or identifiers. With both `app-performance-telemetry` and
`otlp-export`, the exporter sends `app_runtime_<operation>_<suffix>` without per-operation attributes, account, group,
or message identifiers, relay labels, payloads, or SQL. The existing resource metadata and revocable diagnostics
consent still apply.

Each operation has these suffixes:

| Suffix | Meaning |
| --- | --- |
| `started`, `completed` | Cumulative starts and terminal outcomes |
| `successes`, `failures`, `cancelled`, `timeouts`, `not_ready` | Mutually exclusive terminal counts; their sum is `completed` |
| `duration_ms` | Fixed-bucket elapsed duration for all terminal outcomes, including cancellation; not a success-only percentile |
| `in_flight` | Current active observations, including queued work |
| `oldest_tracked_in_flight_ms` | Age of the oldest retained active start |
| `untracked_in_flight` | Active observations beyond the bounded age slots |

RAII observations record cancellation when a future or queued command is dropped. Started minus
completed equals in-flight within the process; an exporter consent baseline can exclude older
starts, so do not derive live gauges by subtracting exported cumulative counters. Process death
cannot emit cancellation. Age tracking retains at most 64 starts per operation, with exact counts
beyond that bound. The oldest tracked age is a lower bound during overflow. No per-open history
is persisted. Export snapshots require a functioning runtime/exporter; a process-wide stall may
also delay exporting these observations.

Storage, lower-level ingest phases, trigger counters and host-reported timings are completed-only:
start and completion are recorded together, so their live gauges remain zero. Their containing
runtime observations show unfinished work. Export uses the existing consent-period baseline;
fixed runtime series exist from its first snapshot so the first later observation is retained.

Completed-only recording uses per-operation atomic counters and histogram buckets, without the
live-observation mutex. Snapshot fields are sampled independently: a concurrent completion can
straddle the outcome and histogram reads, so those totals can differ temporarily. No samples are
lost; quiescent snapshots agree. Live observations use a separate mutex per closed operation.
Storage without an installed observer skips timing clock reads and the observer mutex entirely.

## Boundaries

Names below omit `app_runtime_` and the suffix. Durations nest and overlap: **do not sum them**.

| Operation | Boundary |
| --- | --- |
| `conversation_open` | MDK window-open entry to initial local snapshot/handle return, or error/cancellation |
| `conversation_local_read` | Blocking local account snapshot read, including scheduling and subsequent presentation |
| `conversation_worker_acquire` | Each worker-acquisition attempt; excludes the one-second gap between retries |
| `conversation_authority_attempt` | Each cold authority capture attempt, including worker availability/channel wait; distinguishes not-ready and the existing 50 ms timeout |
| `conversation_capture_queue` | Capture channel admission through worker dispatch/rejection/drop; a timed-out caller can leave a cancelled request queued until dispatch |
| `conversation_capture` | Worker-side authority/account capture; excludes response transport and presentation |
| `conversation_presentation` | Preparation of header, messages, identities and draft for a snapshot, including blocking-task scheduling |
| `conversation_presentation_identity_hydration` | Completed-only phase inside `conversation_presentation`: batched local directory profile hydration and identity map construction for the window's canonical references (records a successful phase with no directory reads when the window references no identities; skipped if `present` exits before hydration, and omitted if the presentation future is dropped before the blocking task reports timing). Uses the same outcome classification as `conversation_presentation` when hydration fails |
| `conversation_presentation_remaining` | Completed-only phase inside `conversation_presentation`: everything in `conversation_presentation` outside `conversation_presentation_identity_hydration` (blocking-task scheduling, account lookup, header state construction, input validation, reference extraction, header/capability/block selection and avatar target lookups), recorded with the same outcome classification as `conversation_presentation` whenever the blocking task returns timing (including pre-hydration cancellations and hydration errors). When the presentation future is dropped before the blocking task reports timing, `conversation_presentation` still records `cancelled` and both phase samples are omitted so in-flight hydration time is not misattributed to `remaining` |
| `conversation_authority_ready` | After open admission checks to the first prepared snapshot carrying live authority; stays active across retries; rejected opens do not start this wait |
| `conversation_send_ready` | Same start, successful when the first authoritative snapshot permits sending; finishes not-ready if that authority disables sending (membership/lifecycle), rather than reporting an indefinitely stuck open |
| `draft_send_caller`, `direct_send_caller` | Account-manager send entry through worker response, including acquisition and queueing |
| `send_worker_acquire` | Send's worker lookup/reconciliation |
| `send_admission` | Send channel admission wait |
| `send_queue` | Channel admission start to worker execution; includes admission wait, excludes worker acquisition |
| `send_execution` | Worker-side direct/draft send through completion of publication and projection work |
| `worker_acquire` | General worker lookup/reconciliation, across callers |
| `read_queue_r1` … `read_queue_r9` | One per [host read class](#host-read-classes): a host read's wait on its account worker, from just before channel admission until the worker takes it up, acknowledges a hydration request from the version published before its unit, or answers `not_ready` because the current phase cannot serve it. Includes waiting for a channel slot; excludes worker acquisition and the read's own work. A read dropped unanswered, or whose caller has gone when the worker takes it up, ends as cancelled |
| `read_queue_behind_startup_sync`, `read_queue_behind_catch_up`, `read_queue_behind_convergence`, `read_queue_behind_welcome_fanout`, `read_queue_behind_repair`, `read_queue_behind_send`, `read_queue_behind_invite_or_create`, `read_queue_behind_maintenance` | The same wait recorded again for a read that arrived while its worker was inside that unit: startup sync, an explicit catch-up, a convergence pass (scheduled or retried), a Welcome fanout, a full-history repair, a send awaiting its relays, a create or invite including KeyPackage resolution, a periodic maintenance tick. The unit is sampled once, when the read is created, and is the innermost one: a fanout inside a create counts as the fanout |
| `mutation_queue_behind_startup_sync`, `mutation_queue_behind_catch_up`, `mutation_queue_behind_convergence`, `mutation_queue_behind_welcome_fanout`, `mutation_queue_behind_repair`, `mutation_queue_behind_send`, `mutation_queue_behind_invite_or_create`, `mutation_queue_behind_maintenance` | The twin of `read_queue_behind_<unit>` for host mutations: a command's wait from just before channel admission until the worker takes it up, for one enqueued while its worker was inside that unit. A unit that defers commands keeps the wait running until it serves or refuses the command, a busy refusal included. Host reads and catch-up requests record none here: reads have their own series, and `catch_up_requested` and `catch_up_coalesced` time catch-ups. A command dropped before take-up ends as cancelled. See [Writer units and lane steps](#writer-units-and-lane-steps) |
| `worker_unit_startup_sync`, `worker_unit_catch_up`, `worker_unit_convergence`, `worker_unit_welcome_fanout`, `worker_unit_repair`, `worker_unit_send`, `worker_unit_invite_or_create`, `worker_unit_maintenance`, `worker_unit_delivery`, `worker_unit_runner_turn` | How long the account worker stays in one unit of each kind. The first eight are the units the `read_queue_behind_*` series name. `delivery` is one received delivery or overflow from its receive to the end of its handling (ingest, projection, and the follow-ups after them: post-join history, the recovery refresh, push work), or one native admission turn at the top of the worker's loop from its first ready frame to the turn's end (a turn with nothing ready records none). A drain's native turns, in a catch-up or a repair, are part of the unit that runs the drain and record no delivery unit. A failed receive records none, and a failed ingest's unit ends before the reconnect that follows. `runner_turn` is one recovery runner turn served on the worker. A create's unit ends where its Welcome fanout's begins, so the two don't overlap |
| `worker_unit_<kind>_over_budget` | Completed-only count of the units of that kind that outlasted the engine's budget, with their durations: 250 ms for `send` and `invite_or_create`, which a host call waits on, and 500 ms for every other kind (`FOREGROUND_DEFERRED_PEEL_BUDGET_MS` and `BACKGROUND_CONVERGENCE_BUDGET_MS`) |
| `send_publication` | Completed-only: a send's relay wait, as the session timed its publish. Success when the message reached its relays, failure otherwise. `send_execution` contains it |
| `key_package_resolution` | A create's, invite's or invite recovery's lookup of its members' KeyPackages from the directory relays, on the account worker |
| `member_key_package_read`, `member_key_package_relay_read` | Zero-duration counts, recorded when a create's, invite's or invite recovery's `key_package_resolution` returns, before the create or invite outcome is known. Each member selection it returns adds one `member_key_package_read`: a success when that member's deciding read of its own KeyPackage relays (its NIP-65 list, or the configured directory relays when it lists none, plus the outboxes of a relay list tied with it when one read admits them, not the discovery relays recovery may add) heard every relay it asked to the end of its stored events, a failure otherwise. The same read adds one `member_key_package_relay_read` per distinct relay it asked: a success when that relay finished its read, a failure otherwise. A share is of member selections, or of relays asked, never of invitations. Neither count says whether a device was left out: selection uses what an incomplete read returned (mdk#2628, D12), so an incomplete read may have missed a device or nothing, and a complete read still misses a device whose package is on no relay it asked |
| `sign_in_slot_read` | The sign-in check's read of the account's KeyPackage slots from its relays |
| `relay_limit_lookup` | A size check on the account worker's task waiting for a relay's advertised message limit. Only events over 64 KiB look it up; the relay limit cache can answer without a fetch |
| `route_refresh` | Applying the account's group subscription routes to the relay plane: each runtime group sync, and a create's founding Welcome registering the new group's routes |
| `relay_reconnect` | A manual relay reconnect until the next connection attempt starts, or its 5 s wait ends |
| `group_image_upload` | A group image upload to the media server, on create or on an image update |
| `worker_remote_signer_call` | Each remote-signer call (NIP-46 or a host signer) made on the account worker's task, which waits for it. Failure when the signer returned an error |
| `read_state_publish` | One per new version of an account's published read state (mdk#3273): the account worker rebuilding the answers whose inputs moved and swapping the version in, at the end of a worker unit or on a catch-up drain turn. A check that finds nothing changed records nothing |
| `lifecycle_lock_wait` | Wait for the account manager's lifecycle transaction lock |
| `account_startup`, `worker_reopen` | Initial/reconnect runtime client open; existing account stage metrics provide additional subdivision |
| `account_startup_retry_suppressed` | Zero-duration completed-only `not_ready` count for each eligible account whose trigger was deferred by the worker-start cooldown |
| `account_startup_spawned`, `account_startup_open_queued`, `account_startup_account_state`, `account_startup_session_open`, `account_startup_client_restore`, `account_startup_ready_handoff` | One span per pre-ready step a managed account worker enters (mdk#1911): entering the next step ends it as a success, readiness ends `ready_handoff`, a failed open ends the current step as a failure, and an abandoned startup ends it as cancelled. A span current when the worker's ready-wait expired ends as a timeout whenever it ends. Reopens and non-worker opens record none. See [Reading account startup stages](#reading-account-startup-stages) |
| `worker_hydration` | Nonempty startup hydration pipeline, including command service between slices |
| `worker_catch_up` | Worker catch-up including the read-state publish before it and coalescing |
| `worker_convergence`, `worker_maintenance` | Selected convergence/periodic maintenance work after no-work/shutdown skip checks; success means branch completed, not that every internally handled sub-operation succeeded |
| `worker_maintenance_content_backfill`, `worker_maintenance_legacy_promotion`, `worker_maintenance_compaction`, `worker_maintenance_key_package_catch_up`, `worker_maintenance_push`, `worker_maintenance_recovery`, `worker_maintenance_post_join`, `worker_maintenance_due`, `worker_maintenance_history_dispatch` | One span per maintenance job (mdk#2923). Each runs on the account worker's own schedule, when an event wakes it or its deadline comes, and its span appears outside `worker_maintenance` (mdk#2923 step B). `due` (`run_due_maintenance`, including its effects) runs at the earliest time its data gives, or 15 s after its last run while a retry with no stored time is owed (mdk#3265). `key_package_catch_up` runs only when a catch-up is due and ends as a timeout at its 15 s cap. `recovery` ends when a maintenance recovery job starts or settles. `compaction` covers the compaction the housekeeping job may run; the housekeeping batch has its own span below |
| `watchdog_missed_wake_recovery`, `watchdog_missed_wake_post_join`, `watchdog_missed_wake_attachment_pass`, `watchdog_missed_wake_avatar_pass`, `watchdog_missed_wake_presentation_pass`, `watchdog_missed_wake_local_submission`, `watchdog_missed_wake_content_backfill`, `watchdog_missed_wake_legacy_promotion`, `watchdog_missed_wake_device_pairing`, `watchdog_missed_wake_housekeeping`, `watchdog_missed_wake_key_package_catch_up`, `watchdog_missed_wake_push`, `watchdog_missed_wake_history_dispatch`, `watchdog_missed_wake_session_maintenance`, `watchdog_missed_wake_relay_config` | Zero-duration counts of a scheduled job the maintenance tick found with work due but no wake pending and no deadline within 15 s: an event that created work did not wake it. For session maintenance, work due before its planned run: a change moved its due time without a re-read (mdk#3265). The watchdog wakes the job for the worker's next turn, so the miss costs at most one tick. Zero is expected; the tick can be removed (PR C) only once these stay at zero (mdk#2923 step B) |
| `worker_maintenance_next_due` | The read of when session maintenance next has work: every live group's maintenance state, every open obligation and the KeyPackage lifecycle (mdk#3265). It runs at most once a second, after a command, a receive, a convergence pass, a recovery turn, a pairing drive or a maintenance run |
| `watchdog_maintenance_next_due` | The same read made by the maintenance tick's watchdog, once per tick while no re-read is pending (mdk#3265), counted apart from `worker_maintenance_next_due` |
| `worker_maintenance_app_passes`, `worker_maintenance_session`, `worker_maintenance_effects` | The three parts of `worker_maintenance_due`: the app-level passes before session maintenance, session maintenance (`run_due_maintenance_holding`), and the effects tail: its projection checkpoint, the maintenance summary and invite recovery. An early return in the app passes ends that span as cancelled. A host's `RunDueMaintenance` command runs `run_due_maintenance` too, so these three also appear without a `worker_maintenance_due` span around them; compare them with `worker_maintenance_due` only for periodic maintenance |
| `worker_maintenance_housekeeping_batch`, `worker_media_sweep`, `worker_upload_promotion` | Blocking-pool batches: the housekeeping batch, which the account worker's housekeeping job starts at its own deadlines and after attachment passes (keep-media sweep, legacy body and avatar migration, reclaim, compaction check; mdk#2923 step B), one media-store sweep batch, and one upload promotion page. Each ends as a success when the batch completes and as a failure when it is deferred by an error; a batch that never runs or panics ends as cancelled. A spawn skipped because the previous batch still runs records nothing |
| `worker_presentation_pass`, `worker_avatar_pass`, `worker_attachment_pass` | One run of each due-flag pass, whatever set the flag: a presentation wake for the account, a media completion, an admission permit, an upload promotion batch's completion, the pass's own deadline, or the maintenance tick's watchdog after a missed wake (mdk#2923 step B). An idle account runs none; a rise in `started` with no matching activity points at a pass polling owed work |
| `replay_sync_sources_changed`, `replay_sync_sources_changed_pending`, `replay_sync_retry`, `replay_sync_retry_pending` | One full native replay synchronization that the cached authorization did not cover, by trigger: a new adapter generation (its replay sources changed) or a retry of one that did not authorize, each with admission still pending or spilled or not (mdk#2923). Success means the generation the adapter holds after the pass is authorized; not ready means it is not, the pass having requested subscription-replay recovery or failed to install its plan; failure means an error |
| `worker_receive` | Received delivery/overflow handling through ingest result; excludes waiting for network input and subsequent worker postprocessing |
| `worker_reconnect_wait` | Reconnect backoff, including commands served/rejected during that wait |
| `ingest` | Account ingest and resulting effect publication; excludes subsequent app projection work |
| `ingest_engine`, `ingest_effect_publish` | Completed session ingest and completed publication of its returned effects, separately; publication can have no effects |
| `projection_checkpoint` | App state checkpoint and associated chat-list projection persistence. A checkpoint skipped because nothing is pending records no span here; it counts as one of the two below (mdk#2923) |
| `projection_checkpoint_skipped`, `projection_checkpoint_skipped_invalidated` | Zero-duration counts of skipped checkpoints: one that wrote nothing and left the chat list alone, and one that marked the chat list stale and woke presentation. A skip invalidates when another connection committed since the last checkpoint, or when no previous version is known: the first skip after open, or one after a failed version read. This process's engine connection also counts as another connection. Beyond about one invalidated skip per open, a high invalidated share on an idle account suggests something commits on idle ticks (mdk#2923) |
| `storage_connection_wait` | Shared read-write account connection acquisition, including transaction-owner wait (and read-only fallbacks when no WAL read-only companion is used) |
| `storage_read_only_connection_wait` | Dedicated WAL read-only companion connection acquisition for pure UI, conversation-open, and group-state reads, tracked separately from read-write `storage_connection_wait` |
| `storage_transaction` | Entire account transaction including ownership wait, begin, closure, commit/rollback; nested transactions also report |
| `storage_write_begin` | SQLite `BEGIN IMMEDIATE`, including existing busy retries |
| `storage_session_write_begin` | The same, on the engine's own connection to the session database. Only its writer begins are recorded; an idle maintenance tick should take none (mdk#2923) |
| `catch_up_requested` | Explicit account-manager catch-up call |
| `catch_up_after_mutation` | Command helper's post-mutation catch-up (does not cover every creation/invite background task). It runs after the caller has its answer (mdk#4826), except for a convergence retry and due maintenance, which wait for it |
| `catch_up_coalesced` | Zero-duration count of requests folded into an existing worker catch-up |
| `reconnect_command_rejected` | Zero-duration count of ordinary commands dropped while no engine exists during reconnect; preserves existing caller behavior |
| `host_linux_startup_before_vault` | Host startup entry to entering the vault gate; excludes unlock input and vault work |
| `host_linux_startup_after_vault` | Post-unlock runtime setup, after tray/window policy, to the first main-loop presentation return; includes runtime boot and initial host state loading, excludes the vault gate |
| `host_window_init` | Initialize the host window or root UI surface |
| `host_fonts_init` | Load and prepare font resources needed by the host |
| `host_runtime_init` | Construct and start the MDK runtime from the host |
| `host_account_load` | Load account state into the host model |
| `host_account_switch` | Switch the active account and initialize its host state |
| `host_frame_update` | Process input and update host state for one frame |
| `host_frame_layout` | Compute layout for one frame |
| `host_frame_draw` | Generate or submit draw work for one frame |
| `host_frame_present` | Execute the host presentation call, including any wait it performs |
| `host_linux_frame_post_present` | Process post-presentation frame work through the final cursor update; excludes the presentation call and idle wait |
| `host_linux_frame_until_present` | Main-loop frame start through presentation return; includes update, layout, draw and present, excludes post-presentation work and idle wait |
| `host_linux_frame_idle_wait` | Wait for an event or idle-refresh deadline after frame work; excludes waits inside presentation |
| `host_chat_list_load` | Read and prepare the active chat list in the host |
| `host_contacts_load` | Read and prepare the contact list in the host |
| `host_archived_chat_list_load` | Read and prepare the archived chat list in the host |
| `host_profile_load` | Assemble the profile screen model, including auxiliary profile data |
| `host_profile_read` | Read one locally cached profile and convert it to host data |
| `host_timeline_open` | Open a timeline subscription and obtain its initial snapshot |
| `host_timeline_page` | Request and obtain one additional timeline page |
| `host_timeline_handoff` | Wait from a prepared timeline update until the UI begins consuming it |
| `host_timeline_apply` | Apply a timeline snapshot or update to the host UI model |
| `host_message_send` | Execute a host send task, including attachments; excludes queue wait |
| `host_message_search` | Execute a search returning matching messages across conversations |
| `host_conversation_search` | Execute a search returning conversations containing matching messages |
| `host_media_queue_wait` | Wait from media task enqueue until processing begins |
| `host_media_prepare` | Load and decode media for display; excludes queue wait and UI application |
| `host_media_load` | Obtain plaintext media bytes from cache or download and decryption |
| `host_media_cache_read` | Read usable plaintext media bytes from a successful cache lookup |
| `host_media_decode` | Decode plaintext media bytes into display-ready host resources |
| `host_media_apply` | Install prepared media in the UI, including GPU resource creation |
| `host_linux_vault_derive_key` | Derive the vault encryption key with Argon2id; excludes vault file I/O |
| `host_linux_vault_open` | Open an existing vault through decrypted state installation; includes file I/O and any key derivation, excludes user input |
| `host_linux_vault_create` | Create an unlocked vault through initial persistence; includes lock wait, key derivation and writing, excludes user input |
| `host_linux_vault_persist` | Serialize and encrypt vault state through atomic file replacement and any dev-cache update; excludes key derivation |
| `host_settings_save` | Serialize and persist host preferences |

Storage observers attach to the cached account connection after worker client open and again
on reconnect. They cover subsequent engine and projection access through that connection, not
initial database opening, shared/directory databases, or independent notification processes.
Callbacks aggregate only and must never access storage or perform I/O. Connection-wait and
transaction durations reveal contention but do not identify a particular query or conversation.

Existing `app_account_open_failures` now receives bounded failure-stage/error-class
classification from actual account-worker readiness attempts. The separate
`app_runtime_account_startup_retry_suppressed_not_ready` counter records deferred trigger
decisions, not unique accounts or elapsed cooldown time. It carries no account label or
failure text. An expired ready-wait names its startup stage in the reconcile error text, a
`reconcile` warning and the `account_startup_<stage>` spans, and nothing else. Existing outbound queue, execution, local acceptance,
local projection, publication and caller-response metrics now also cover draft sends. Compare
build cohorts separately: increased outbound sample coverage is not itself a performance regression.
Publication success retains the existing required-ack semantics, not recipient delivery semantics.

### Host read classes

The `read_queue_r<n>` series follow the read classes of the read-path plan (mdk#3273), sorted
by what a read needs from the account worker. Reads are named by their method on `MarmotAppRuntime` or
`AccountManager`.
Reads marked *A* answer from the worker's published read state on the caller's task, so they
wait for no unit and record in their class's series only when the worker answers them instead:
before the worker's first publish, or for a published failure that has no exact copy. A group
read from A also records there the wait of its hydration request: one worker command, sent only
while startup's hydration pipeline has not reached a group the read names. `group_recovery_status`
answers from A only for a group in the version's mirror: the worker answers any other id, such
as a locally deleted group, and the read records that wait in R9. `prepared_group_image_status`
answers from the version's list of prepared uploads: while that list failed, or for an upload
whose record the worker's read cannot read, the worker reads the one upload instead, and the read
records that wait in R1.

| Class | Reads |
| --- | --- |
| R1, prepared group images | from A: `prepared_group_image_status`, `prepared_group_images` |
| R2, device-group history | `history_import_provenance`; from A: `chat_history_imports`, `started_fresh` |
| R3, durable engine facts | `pending_welcome_deliveries`, `invite_deliveries`, `invite_plan`, `invite_plans`, `group_changes_not_delivered`, `group_pending_commit`, `expired_invitations`, `next_retention_sweep_due`; from A: `group_members`, `group_member_ids_page`, `group_conversation_snapshot` (and `group_roster`, built from it), `group_co_members`, `quarantined_groups`, `group_commit_delivery`, `key_package_maintenance_status` and its diagnostic form, `durably_owned_key_packages`, `maintenance_status`, `periodic_maintenance_policy` |
| R4, facts that need a hydrated group | `account_devices_activation`, `group_push_debug_info`, the conversation window's authority capture; from A: `group_mls_state` and its diagnostic form, `group_app_component` |
| R5, exporter secrets | `exporter_secret`, `safe_export_secret` |
| R6, device roster | `linked_devices`, `key_package_refresh_overdue`, `unrecognized_sign_ins`, `compromise_warning`, `removed_device_leftover_chats`, `chats_closed_to_linked_devices`, `device_security_status`, `backup_history_availability`, `backup_settings`; from A: `peer_pq_key_alerts` |
| R7, backup restore | from A: `backup_restore_status`, `watch_backup_restore` |
| R8, media imeta tag | `build_media_imeta_tag` |
| R9, recovery state | from A: `group_recovery_status`, `history_notices`, `account_recovery_status` |

Startup sync, an explicit catch-up, a scheduled convergence pass, a full-history repair and a
Welcome fanout publish the read state before they start. While they run they answer the
authority capture `not_ready` and acknowledge a hydration request from that version when it
shows every named group hydrated; every other read the worker answers waits until the unit ends.
The other units take no command at all: a send awaiting its relays, a host-requested convergence
retry, a create or invite until its Welcome fanout, and a maintenance tick. While one runs, the
account's eight-slot lane fills and later reads wait for a slot. The reads from A answer through
every unit, a full lane included. `src/runtime/account_worker/tests/read_queue_tests.rs` in
`marmot-app` pins this for startup sync, a catch-up, a scheduled pass and a send.

### Writer units and lane steps

The `worker_unit_*`, `mutation_queue_behind_*` and lane step series measure the account worker as
a writer. The worker runs one unit at a time: during a unit no other unit or delivery runs on that
account, and commands wait. A unit that holds the client (startup sync, catch-up, a convergence
pass, a Welcome fanout, a repair) still ends some waits at once, as the read queue section above
describes: it answers a capture as not ready and a hydration request from the published read
state. Startup sync and a caller-requested catch-up also refuse a group rejoin or an invite
acceptance as busy, and every one but startup sync answers the subscription retry. During a background
catch-up after a group change, a rejoin or an invite acceptance waits its turn. A unit that awaits a
relay holds the account for that wait. A waiting durable send runs after the commands queued by the time the worker sees
it at the front of the outbox, and takes turns with convergence passes, live input, and recovery, avatar
and presentation passes, so a backlog of those does not hold it. Every worker pass also serves one ready
recovery turn and one short replay turn first, so a few of those can go ahead of it. A due scheduled block
can too, and one long unit holds it for that unit.
The over-budget counts name the units that held it longest; read their `duration_ms` beside the
unit's own.

The lane step spans (`send_publication` to `group_image_upload`, except the zero-duration counts
`member_key_package_read` and `member_key_package_relay_read`) time the network waits the
worker awaits today. Most sit inside the unit that awaits them: a send's `send_publication` inside
`worker_unit_send`, a create's `key_package_resolution` and `group_image_upload` inside
`worker_unit_invite_or_create`, the maintenance tick's `sign_in_slot_read` inside
`worker_unit_maintenance`. Three run in a command that enters no unit, so they hold the worker with
a lane span and no unit span: an image update's `group_image_upload`, a manual reconnect's
`relay_reconnect`, and a host-requested sign-in check's `sign_in_slot_read`. When a wait moves off
the worker, its span keeps the wait visible, and the duration of the unit that held it, if any,
falls by it. Spans record only on an account worker's client; a client opened directly records
none.

`relay_limit_lookup` times every size check's limit lookup, a commit fanout's included. Only an
event over 64 KiB starts one, and a cache hit or a lookup that finds no document counts too.

Some network waits have no span of their own yet: a commit fanout's per-relay read-backs and
sends; Welcome and legacy-row batches outside a create's stage timings; and KeyPackage and
account-event publishes and slot deletions. They count in the duration of the unit that awaits
them.

A unit's span always finishes as a success. It measures how long the worker stayed in the unit;
the work's own series (`worker_receive`, `send_execution`, the create and invite stages) carry its
result.

`src/runtime/account_worker/tests/writer_hold_tests.rs` in `marmot-app` pins the holds these
series measure: a send waiting on its relays holds another group's send, a change to that group,
a KeyPackage publish and a delivery; a create's KeyPackage lookup, and an invite's relay limit
lookup, hold every command; a held Welcome fanout holds a send to another group; a held
subscription refresh holds the media imeta tag read; and a sign-in check's slot read holds every
command and a delivery. `full_media_capacity_queues` pins a media command parked behind a full
set of transfer permits.

### Reading account startup stages

The `ensure_account_state` and `open_account` steps run on a blocking-pool thread that
cannot be cancelled. The ready-wait expires after 45 s without startup progress, not 45 s in
total: entering a step, or each migration an open of the account's database applies, starts
the 45 s again (mdk#3145). That open may be another caller's, such as a relay-list publish
or the directory's block-list reconcile, with the worker waiting on the database's open
lock. A slow device's first open applies every migration, so `account_state` can take
longer than 45 s and still become ready. When a ready-wait expires, reconcile shuts the
worker down and aborts it after the shutdown wait, but a step running on that thread stays
in flight until the thread leaves it: the span outlives its worker. `ensure_account_state`
holds a process-wide lock, so a later open of any account waits in `account_state` behind a
stuck one. A later open of the same account that finds the session claimed fails fast with
`AccountSessionBusy` instead.

- Where a ready-wait expired: `timeouts` on the step, once its span has ended; while it is
  still stuck, an `in_flight` span older than the 45 s ready-wait. An `account_state` span
  can be older while an open of its database is still applying migrations.
- Whether an aborted worker's open is still running: a worker still opening is aborted 5 s after its
  expiry, so a span other than `account_state` older than about 50 s belongs to a worker that no longer
  exists. `in_flight` above 1 on one step means a replacement is in that step beside it;
  one per restart suggests each replacement is stuck behind the first.
- Slow or stuck: a step whose spans end has a duration histogram and success or timeout
  counts; a stuck step keeps `in_flight` with a growing `oldest_tracked_in_flight_ms` and
  never records its duration.

`started` equals `completed` plus `in_flight` on every step. A successful startup ends
every span, leaving nothing in flight.

## Native app integration

MDK cannot observe a rendered frame. Swift/Kotlin/C hosts should record each new milestone once
per open attempt using `record_host_performance` and a monotonic clock started at the navigation
intent:

- `ConversationLocalVisible`: first rendered local conversation content.
- `ConversationComposerReady`: first rendered enabled composer backed by authoritative `can_send`.

These map to `host_conversation_local_visible` and `host_conversation_composer_ready`. On a
failed/abandoned attempt, submit `Failure`, `Cancelled`, `Timeout`, or `Unavailable` as appropriate,
with elapsed time from the same start. `Unavailable` maps to `not_ready`. Do not manufacture
success on receiving a DTO or merely finishing relay sync. After an authoritative disabled
composer, close that open attempt as unavailable; a later user action can start a new attempt.
Other legacy host operations still aggregate all non-success outcomes as failures.

The 28 shared host stages and nine `host_linux_*` stages in the Boundaries table use the same
reporting API and are readable through the Rust, UniFFI and C `runtime_operations` arrays.
Hosts should report only applicable, observable stages. Every platform exports the fixed
registry, so unreported stages, including Linux stages on other platforms, remain zero.

The binding surface is provided here; native call-site adoption and device validation are separate
work. Host milestones have no live start API, so unfinished native rendering itself is not visible
until a terminal host report. SDK authority and send gauges remain available while MDK waits.

## Reading the evidence

Compare platform and exact build cohorts. First inspect open/authority/send caller counts,
cancellation, timeout/not-ready rates and live ages, then the contained queue, execution, ingest,
checkpoint and storage timings. A long queue with a short execution suggests serialized work
rather than slow send processing; long effect publication can hold the worker after engine ingest
has finished. These are population correlations, not per-conversation causal traces.

Use targeted tests to prove a proposed behavior change separately. In particular, instrumentation
of reconnect rejection or repeated cold-authority timeouts is not a claim that either accounts for
every pending message or unavailable conversation.
