---
title: "Long-lived runtime state — bounds and reclamation"
created: 2026-07-02
updated: 2026-12-27
tags: [marmot, architecture, runtime, daemon, memory]
---

# Long-lived runtime state — bounds and reclamation

The `wnd` daemon and the app runtime are long-lived processes. Every long-lived
collection, handle set, counter, and temp artifact they hold must have a defined lifecycle: creation, accounting,
eviction/expiry, and reclamation, with an enforced bound. Unbounded growth is a contract violation, not a latent leak.
Tracking issue: marmot-protocol/mdk#381.

## The discipline

- **Every insert has a defined remove**, tied to the originating lifecycle event (unsubscribe, deactivate, rotation,
  disconnect), not just one terminal transition (a clean "finish" that may never arrive).
- **Counters cannot drift.** Running totals are adjusted symmetrically with the state they measure on every mutation
  path, including reset/teardown, or are recomputed wholesale from the tracked set.
- **Temp artifacts are reclaimed on actual liveness** (per-artifact last-use), never on a heuristic that races with
  active use.
- **Each structure documents its bound** (max size, TTL, or eviction policy) below and enforces it in code.

## Inventory

### Own-checkpoint sender rotation (`cgka-engine/src/maintenance.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| Epoch-bound Manual maintenance markers | One per restored own-checkpoint epoch/authenticator; retained across the same horizon as exact checkpoints | Prune only after checkpoint pruning, strictly below its retained epoch floor. Completed or failed phases never release the restored epoch's send gate. A different authenticated epoch releases that gate; ordinary Manual maintenance may still perform one rotation. Group deletion and terminal teardown remove its records. |

### Automatic Unrecoverable rejoin (`marmot-session/src/runtime/group_recovery.rs`)

These bounds belong to convergence ledger policy A21, separate from A18's history-recovery parking budgets.

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `cgka_group_rejoin` journal | Runtime admits 64 recipient jobs/account, one/group; storage admits 256 coordinator jobs/account and 16/group. Each job retains at most one bounded control and its exact authored carrier. | Lost eligibility removes the recipient job. Each budget permits 32 reservations and remote evidence may refill once: at most 64 before native/admin evidence or explicit retry. Expiry and reopen preserve cost and the spent remote permission; exhaustion parks after the current request expires. Retry clears remote epoch claims but preserves a live grant's authorization. Coordinator rows survive both request expiry and their 600-second per-member Commit cooldown; owned publications survive until resolved. Group deletion cascades rows. Capacity refusal never evicts active authorization. |
| Reserved runtime turn | One control or at most 16 compatible grants; an engine recovery Commit admits at most 32 grants | Advancement takes the turn; preparation clears it. Cancellation loses the memory permit but retains durable backoff and episode cost. Runtime drop releases the vector. |
| Control admission | 128 KiB JSON body, 1 KiB MLS group id, 32 KiB KeyPackage and 512 KiB authenticated recovery carrier | Recovery classification and carrier checks follow one authenticated unwrap; ordinary Welcome size acceptance is unchanged. Oversized controls are refused before durable admission. These are not total wire/RSS limits and grant no replacement authority. |
### `marmot-app` audit export admission (`src/audit_export_lifecycle.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| Process-local account attempt map | At most one active export attempt per account plus entries for account mutations in progress. Each entry holds an account key, attempt id, immutable destination profile, cancellation bit, and one local-work gate; no payload or file handle. | Attempt and mutation RAII drops remove entries as soon as neither is active. Runtime stopping and storage close reject late local admissions without waiting for network futures. The global id counter is process-lifetime and checked for overflow. |


### `marmot-app` account-worker startup (`src/runtime/worker_startup.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| In-memory startup failures | At most one entry per eligible account, with a saturating failure count and monotonic deadline; no history or error text | Successful readiness, explicit lifecycle reset, ineligibility, account removal/deactivation, or shutdown clears entries. Reconcile prunes absent and ineligible accounts. |
| Pending worker reapers | At most one cleanup task per removed managed worker | Global reconcile joins already-finished workers immediately and checks still-running cleanup without waiting. Targeted worker acquisition and explicit lifecycle operations wait at most twice the worker shutdown grace period for their own account. A timeout during targeted worker acquisition enters per-account retry backoff. An unfinished handle retains only its account's replacement fence. Cancelled callers leave handles tracked for the next transaction or terminal shutdown. |

The retry delay starts at one second, doubles after each actual failure, and caps at 60 seconds.
Suppressed calls do not advance the count or deadline. Expiry permits an attempt on the next
existing trigger; no timer retains an account or holds the transaction through a cooldown.

### `marmot-observability` runtime performance observations (`src/app_telemetry/runtime.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| Runtime operation aggregates | One fixed array entry per closed `RuntimePerformanceOperation`, with atomic completed-only counters/buckets and a separate mutex for live observations; no account/group/message keys | Runtime telemetry drop reclaims aggregates; snapshots include untouched operations as zeroes |
| Active-operation age slots | At most `TRACKED_STARTS` (64) monotonic starts per operation | RAII completion or cancellation releases a slot; excess starts still increment exact active/outcome counts and appear in `untracked_in_flight` |

Age tracking never drops or delays application work. When slots overflow, the oldest tracked
age is a lower bound; `untracked_in_flight` exposes that limitation. Each observation owns
only telemetry, a closed operation and timing metadata, never a client or storage handle.

### `cgka-engine` candidate reconstruction (`src/openmls_projection/resumable.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `Engine::canonical_replays`, `Engine::peel_replays` | At most one continuation of each kind per pending group. Each owns one input graph; frontier and completed paths are bounded by the existing cumulative replay-probe budget, with path depth limited by the retained graph. Peel output remains capped at eight contexts. This is an input-relative bound, not a fixed account-wide byte cap. | Removed on completion/error, relevant state or policy invalidation, hydration/repair/removal, or engine drop. Exact source identity and an unchanged write generation are checked before reuse; when the generation moved, equal replay-state content fingerprints decide (backends without one restart); a new canonical pass discards the old cursor. No transaction, snapshot guard, or durable scratch row survives a slice. |

### `cgka-engine` moderation authority recovery (`src/app_payload.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `Engine::authority_recovery_attempts`, `Engine::authority_recovery_seen` | At most one entry per durable unresolved moderation control encountered in the current or previous cursor pass; input-relative to retained source records, never ordinary chat history. Each maintenance call visits at most 32 requests. Fingerprints identify one named snapshot rather than the whole live group. | Resolved entries are removed immediately; each completed cursor pass removes entries whose requests disappeared. Source-byte pruning and group deletion remove durable requests atomically. Engine drop clears both caches; restart may retry once against unchanged evidence. No secret-derived fingerprint is logged or persisted. |

### `cgka-engine` device-group Welcome expectations (`src/group_lifecycle.rs`, `marmot-app` `src/client/device_group.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `cgka_device_group_welcome_expectations` | One row per device group a confirmed link waits to join: a group id, the expected sender's signature key and a deadline. The app records one only alongside its `awaiting_welcome` row, and an account holds at most one such row, so at most one in practice. | The join it admits deletes it in the same transaction. The app deletes it before the row when the link is withdrawn or its 10-minute wait ends (`end_welcome_waits`, on every new link and every reconcile), which also drops a waiting row left without its expectation. |

### `cgka-engine` roster tag keys (`src/roster_tag_keys.rs`, `storage-sqlite` `src/protocol/storage/roster_tag_keys.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `cgka_roster_tag_keys` | One row per (group, slot, tag signature key) a device-group roster this device applied listed, in a device entry or a `removed` record (`held_as_removed`, kept once set; a `removed` record with no key sets it on its slot's rows unless one already has it). A slot gets one key per link of it, so it grows only with links; at most 4 per group slot (`ROSTER_TAG_KEYS_PER_SLOT`), plus the slot's newest row held as removed, so at most 5. | A repeat sighting renews a row, and so does each app cleanup pass for a removed slot whose leaf a chat still holds (mdk#3679), which moves only the sighting time of the slot's unexpired rows, in one statement, keeping their order. Every recording prunes rows last seen more than 30 days ago (`ROSTER_TAG_KEY_RETENTION_SECS`) and each slot's rows past its 4 most recently seen, except its newest row held as removed, in the order this device applied the states that listed them (`seen_seq`), not by the clock. Deleting the group cascades. A branch-selection rewind keeps them: they sit outside snapshots on purpose. |

### `cgka-engine` committed rosters (`src/group_lifecycle.rs`, `storage-sqlite` `src/protocol/storage/committed_rosters.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `cgka_committed_rosters` | One row per stored group whose committed roster is known. | Deleting the group cascades. |
| `cgka_committed_roster_members` | One row per distinct member account of each group's committed roster: the group's account count, not its leaf count. | A roster write deletes the rows of accounts that left; deleting the group cascades. |
| `cgka_committed_roster_revision` | One row: the account-wide revision counter. | Never deleted; keeping it is what stops a revision from being handed out twice. |

### `storage-sqlite` compromise warning (`src/app/compromise_warning.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `account_compromise_warning_items` | One row per rejected sign-in this device gathered and per KeyPackage it found in its own slot that it did not make, at most 4,096 (`COMPROMISE_WARNING_ITEM_CAP`). Sign-ins each take a user's answer, so only someone publishing into this device's slot many times over nears the cap. | An unseen rejected sign-in goes once neither this device nor the roster holds it. A seen found KeyPackage goes 7,261,200 seconds after it was found, by when it has expired; an unseen one stays until dismissed. Past the cap the oldest rows go, seen ones first, so the warning stays open while any row is unseen; a dropped seen row that comes back warns again, telling the user no more than a new KeyPackage in the slot would. |
| `account_compromise_warning_baseline` | One row: the device group whose first roster this device gathered. | Replaced when the device trusts another device group. |

### `storage-sqlite` peer key pins (`src/app/peer_pq_keys.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `peer_pq_key_pins` | One row per peer account and pinned post-quantum key: the keys the account's first observation showed (one per device not yet holding the account's key) plus each the user confirmed, so bounded by the accounts this device shares groups or invites with times their keys. | A key is added when the user confirms it; a superseded key (a leaf moved off it to another pinned key) is deleted once no held scanned leaf carries it, keeping at least one key; all go when the user confirms an account having none. Kept across group wipes, as a pin's purpose is to outlast them. |
| `group_leaf_pq_keys` | One row per leaf slot another account's leaf filled in each live group this device scanned: the slot's baseline leaf, kept while the slot is empty or holds a new leaf that raised an alert. | Updated at each scan of the group, at most one row per slot; deleted with a group wipe or when the group's copy here ends. |
| `group_pq_key_scans` | One row per group this device scanned. | Deleted with a group wipe or when the group's copy here ends. |
| `peer_pq_key_alerts` | At most 1,024 rows (`PEER_PQ_KEY_ALERT_CAP`): one per peer account, key seen and group (or KeyPackage). | A group's alerts go when a scan finds the leaf gone or agreeing, when the group's copy here ends, and with a group wipe; an account's KeyPackage alerts go when a later selection of its KeyPackages conflicts no more; an account's alerts for a key go when the user confirms it. Past the cap the oldest go, dismissed ones first. |

### `storage-sqlite` durable moderation (`src/app/timeline/reports.rs`, `src/app/timeline.rs`)

These are input-relative durable bounds, not fixed account-wide row or byte caps. Moderation evidence must remain
stable under delayed delivery and convergence; ordinary chat expiry must not create a moderation history ledger.

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `content_reports` | One metadata row per retained valid report event; no target summaries or logical-report grouping. | Recomputed for affected targets; event expiry/invalidation and group deletion remove rows. Target expiry does not erase reports. |
| `content_pruned_controls` and retained control `app_events` | One marker and minimal structural record per retained kind-5 or kind-4891 deletion. | Expiry removes unrelated tags while preserving references, verdicts and source provenance. Group deletion reclaims evidence. Reports and labels use ordinary retention. |
| `content_removal_validation` | At most one original-shape verdict per stored kind-4891 `app_events` row (live or retained): valid with one exact target, invalid, or unresolved UNKNOWN. Replay never upgrades UNKNOWN. | Cascades with its owning `app_events` row, including group cleanup. A retained pruned control keeps its minimal verdict; target expiry does not reclaim source evidence. |
| `content_removal_legacy_holds` | A one-time upgrade snapshot of currently credited, authorized, already-hidden target/source pairs for UNKNOWN controls. No live growth or holds for targets visible or absent at upgrade, or arriving later. | Cascades with the owning validation row and raw control, including group cleanup. Target expiry does not release a hold. |
| `content_expired_targets` | At most one marker per erased target with retained deletion evidence. Ordinary expired chats and reports create no marker. | Retained until group deletion so late target/edit delivery cannot restore deleted content. Repeated delivery reuses the marker. |
| `content_report_backfill` | One cursor row per account database. | Advances through the captured pre-migration prefix in batches of at most 100 events; completion retains only that progress row. |

Explicit secure erasure intentionally retains these minimal moderation identifiers and branch-provenance records;
it does not promise to erase every trace of a moderation decision. Message bodies, report/review explanations and media remain subject to
secure erasure. The moderation replay fence applies only to targets with this retained evidence. Ordinary message
re-delivery and expiry continue through the existing ingress deduplication and retention lifecycle.

### Presented chat-list subscriptions (`marmot-app/src/runtime/presented_chat_list.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| Initial and current complete snapshots | Existing account-list cardinality; no history retained | Current snapshot is replaced, never appended. UniFFI transfers the initial snapshot once. Dropping the handle releases both and closes the underlying list consumer; shutdown terminates reads. C4 owns future bounded paging. |
| Invalidation receivers | Existing bounded chat-list queue plus the shared 64-entry presentation broadcast | Lag rebuilds current local state. No per-subscriber presentation timer or durable event log. |

### Combined conversation windows (`marmot-app/src/runtime/conversation_window.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| Per-subscription actor and snapshots | One account/group; initial, current and latest replacement each contain at most 200 rows plus M3's bounded identity sidecar and one descriptor-only draft. Text byte sizes retain their existing source limits. | Replaced atomically; no accumulated transcript. Subscription drop, account reset/eviction, closed storage or shutdown terminates the actor. A surviving command clone cannot keep it alive. |
| Commands and invalidations | Eight queued commands; existing bounded broadcasts, with at most 1024 queued entries drained per source per capture. | Commands serialize with refresh. Slow receivers coalesce to the latest complete replacement; lag rereads local state. Failed refresh retains one timed retry obligation, not a queue of failed work. |
| Worker/source identity | One pinned worker sender and account-store epoch per open handle. | Never rebound after teardown. Initial opening can be cancelled while live capture is temporarily unavailable. |

### `marmot-app` (`src/sqlcipher.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| SQLCipher database-open lock registry (`src/sqlcipher/open_lock.rs`) | One weak entry per concurrently requested database, bounded by peak simultaneous opens. | Each lookup sweeps expired weak entries. Only openers and waiters retain strong references; cached handles do not retain locks. Parent-canonical paths remain stable before/after file creation. |
| `SQLCIPHER_V2_VERDICTS` probe-verdict cache | 256 entries (`SQLCIPHER_V2_VERDICT_CACHE_CAPACITY`) | Entries are keyed by canonical database path + salt and record only an observed "opens under the v2 key" verdict (mdk#1439). Replaced in place when the salt rotates; oldest-first eviction at the cap. Deleting an account deletes its salts with its databases, so an entry left behind matches no later database. Eviction or loss of an entry only ever causes one extra recovery probe, never a wrong-key assumption. The companion `SQLCIPHER_MIGRATION_PROBE_RUNS`/`SKIPS` counters are monotonic process-lifetime aggregates by design (telemetry gauges, not tracked state). |

### `marmot-app` client (`src/client/`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `AppClient.device_link_changed` | One flag | Set at open and when a pairing drive changes linking as hosts read it; cleared at the same seams, which announce `DeviceLinkChanged`; dropped with the client, whose replacement opens with it set. |
| `AppClient.device_link_activity_changed` | One flag | Set at open and when a pairing drive changes the incoming activity hosts read; cleared before the drive waits on its outbox or at the device-group seams, which announce `DeviceLinkActivityChanged`; dropped with the client, whose replacement opens with it set. |
| `AppClient.linked_devices_changed` | One flag | Set at open and by a hidden device-group event or a change of device-group trust; cleared at the next account-level or applied-summary publication seam, which announces `LinkedDevicesChanged`; dropped with the client, whose replacement opens with it set. |
| `Backups.words` | One entry: 32 bytes of zeroized entropy and two word positions | Set by `begin_recovery_words`, replacing any earlier one; cleared once the words are confirmed or cancelled; dropped (and zeroized) with the client, whose replacement opens without it. |
| `AppClient.key_package_refresh_overdue` and `key_package_refresh_overdue_changed` | One `Option<bool>` and one flag | The answer is replaced after each maintenance pass; a change sets the flag, which the next account-level or applied-summary publication seam clears by announcing `KeyPackageRefreshOverdueChanged`. Both are dropped with the client, whose replacement opens with the flag set. |
| `AppClient.unrecognized_sign_ins_changed` | One flag | Set at open, by a sign-in check or answer that changed what hosts see, and with every roster change that sets `linked_devices_changed`; cleared at the same seams, which announce `UnrecognizedSignInsChanged`; dropped with the client, whose replacement opens with it set. |
| `AppClient.compromise_warning_changed` and `compromise_warning_gather_due` | Two flags | Both set at open; the gather flag also by every roster change and This wasn't me answer, and cleared by the gather the next host read or publication seam runs (a failed gather keeps it); the changed flag is set by a gather or dismissal that changed what hosts see and cleared at the same seams as `unrecognized_sign_ins_changed`, which announce `CompromiseWarningChanged`. Both are dropped with the client, whose replacement opens with them set. |
| `AppClient.ended_pq_key_groups_swept` | One flag | Set by the client's first maintenance pass that forgets the scanned groups whose copy here ended (cleared again if that sweep fails, so the next pass retries); dropped with the client. |
| `AppClient.peer_pq_key_alerts_changed` | One flag | Set by a scan, KeyPackage check, confirmation or dismissal that changed what hosts see; cleared at the same seams as `compromise_warning_changed`, which announce `PeerPqKeyAlertsChanged`; dropped with the client, whose replacement opens with it clear. |
| `HistoryRecoveryState.history_notice_baseline` | One entry (16-byte obligation id, revision, optional group id) per parked recovery obligation; input-relative to the parked demand keys, not to history | Replaced wholesale from one indexed read at each publication seam; dropped with the client. Losing it costs at most one extra `HistoryNoticesChanged`. |
| `HistoryRecoveryState.settled_recovery_copies` | One entry (install epoch and the relays its routes carried) per group with a current coverage route (mdk#2660 row 11) | Replaced when a recovery runner debt turn settles the group's copy; each settle drops the entries of groups with no current route, and forgetting a group drops its entry; dropped with the client. The durable copy is authoritative, so a missing entry costs one read of it, never a second notice or retirement. |
| `HistoryRecoveryState.post_join_skipped_groups` | At most one `ChangeStamp` per projected group currently in `owed_post_join_group_ids()` (mdk#5329) | Pruned via `retain` to the live projected candidate set and cleared when empty in `advance_runner_post_join`; cleared in `clear_post_join_collections`, removed on `forget_epoch_gap`, refreshed/removed in place on `ChangeStamp` miss in `post_join_group_is_skipped`, and dropped with the client. |
| `AppClient.encrypted_media_not_required_epochs` | One `u64` per live projected group (mdk#1380) | Pruned to the live group set at the start of every warm pass; stale entries are evicted when the group epoch advances and an authoritative re-check finds the component required; the whole map is dropped with the client. Entries are only ever inserted after a successful authoritative negative, so map loss or eviction costs at most one `MlsGroup::load` re-check, never a wrong skip. |
| `AppClient.handled_parked_device_group_withdrawals` | `max(512, active parked own device-group sends)` `(GroupId, MessageId)` entries (`MAX_HANDLED_PARKED_WITHDRAWALS`) | Records own device-group sends already withdrawn on `SupersededByBranchSelection` so a subsequent `AppMessageInvalidated` for the same send is deduplicated. Evicts oldest non-parked entries once the cap of 512 is reached while retaining entries still parked in `ConvergenceDeferred`, prunes resolved entries on scan, and drops with the client; loss or eviction only causes an idempotent withdrawal check. |
| `AccountPqSeedState.sent_seeds` | At most 256 `app_event_id -> SentSeed` entries (`MAX_TRACKED_SEED_SENDS`, paired with `sent_seed_order: VecDeque<String>`) | Maps own `kind:478` sends to their group and target sibling slot so branch withdrawal clears only that send's repeat state. Evicts oldest-first at the cap and drops with the client. |
| Avatar acquisition | At most 2,048 jobs, each descriptor at most 16 KiB; at most five HTTP/results per account across foreground media, attachment and avatar work, with one permit kept free by background admission | Job rows cascade with asset eviction/removal. Selected source changes replace demand atomically. Interrupted work resumes after worker reconstruction; retry deadlines persist and 16 consecutive transient failures slow to one daily probe. Worker exit cancels active I/O. |
| Native avatar batches | 16 targets/references; at most 16 MiB returned encoded bytes per call | Per-call ownership; budget-deferred images are not copied. Screen updates carry only metadata. |
| Avatar identity demand | 2,048 explicit registrations; 64 inspected per batch after directory version changes | Eviction removes registration; group deletion/account cache clear removes demand. Placeholder registrations remain eligible for later profile updates. No historical-roster crawl. |
| Avatar upgrade ledger | At most one key per chat present at migration 0078 | Consumed in transactions of at most 64 rows; never recreated on restart. |
| `app_prepared_group_image_upload` SQLCipher rows | 16 active staged/uploaded/failed artifacts and 128 consumed idempotency markers per account | Active artifacts expire after 7 days and consumed markers after 30 days; staging prunes expired rows, consumption evicts the oldest marker at the cap, and consumed rows erase their retained ciphertext/upload-secret copies. The founding MLS component remains authoritative after consumption. |

### `marmot-session` own-slot check (`src/runtime/own_slot.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `AccountDeviceRuntime.slot_superseded_through` | One `Option<Timestamp>` | Raised by the own-slot check to the newest foreign publication found in this device's slot and its current publication's time. Cleared when a publication of its own newer than it becomes current, or when the clock went back so far that no publication could outrank it. Dropped with the runtime; the host reads the slot again at open. |

### `marmot-app` device pairing (`src/client/device_pairing/live.rs`)

Empty while device groups are off. Pairing keeps its secrets only in memory, so every structure here is dropped with
the client, ending any link in progress.

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `PairingInbox` | 64 pairing messages (`INBOX_CAPACITY`) | Drained at each drive; the oldest is dropped at the cap. |
| `ExistingDevicePairing` sessions (`marmot-pairing`) | 32 tracked requests (`MAX_TRACKED_REQUESTS`); owed cancels capped at the same | A session is kept until its request's 10-minute TTL ends, and expired at each drive. A request past the cap is not tracked, but still counts as competing. |
| `DevicePairing.prompts` | One per tracked request: at most 32 live, plus ended ones | An ended prompt goes 10 minutes after its last change; one never ended ends 20 minutes after its request. Not now removes it at once. An approval retries while the device group is unsettled, until `LINK_RETRY_SECS` after the new device sent its confirmation, then ends as `LinkFailed`. A committed link's prompt stays until `decide_device_links` decides the link: linked once the new device's first commit arrives, or `LinkFailed` `LINK_DEADLINE_SECS` (an hour) after it was linked. A restart drops it; the link is decided without it. |
| `DevicePairing.new_device` | One link | Replaced by the next start. A wait that ended keeps its link until the engine's expectation is withdrawn, retried each drive. |
| `DevicePairing.outbox` | The messages owed to live sessions | Each goes once a relay accepts it, or 10 minutes after it was stamped. |
| `DevicePairing.quiet_since` | One `Instant` per pending link in `device_links` | Removed when its link is decided, when its device group stops being quiet or its roster lists the link, and when the link is no longer pending. |
| `DevicePairing.removed_after_join` | One flag | Set when this device is removed from a device group it joined before its first commit there landed; cleared by the next start, and dropped with the client. |
| `DevicePairing.last_view` | One `DeviceLinkSnapshot` of the link and prompts above | Replaced at the end of a drive whose view differs, which raises `DeviceLinkChanged`. |
| `DevicePairing.activity` | One `DeviceLinkAttempt` per prompt above | Replaced before a drive's outbox flush and at its end when it differs, which raises `DeviceLinkActivityChanged`. |

### `storage-sqlite` attachment acquisition (`src/app/attachment_acquisition.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| Durable jobs | One per requested retained message slot; source descriptor at most 16 KiB; due/expiry scans at most 64 rows | Raw-source deletion cascades. Canonical source replacement/invalidation reconciles transactionally; matching timeline repair preserves work. Expired leases are reclaimable with a new attempt token; stale completion cannot publish. Eligible demand resumes policy-parked work; explicit-retry failures remain blocked. Worker policy changes must re-admit affected sources. No in-memory history-sized queue. |
| Retained attachment bytes | At most 512 MiB per object; caller-supplied account payload-byte budget checked atomically at publication; local reads at most 1 MiB; received-body publication copies the caller's plaintext buffer into 64 KiB chunk rows (a body of at most one chunk stays one row), so no SQLite value holds more than one chunk; promoting an in-memory staged send still pre-sizes one array row | No LRU eviction. Budget refusal commits no bytes. Source deletion/expiry, explicit removal and store-generation reset release objects. Separate copies per message slot give independent erasure. Worker admission reserves filesystem/WAL overhead and prunes up to 64 expired jobs per turn. |
| Removal suppression | One tombstone per removed source slot, owned by the raw app event rather than a rebuildable timeline row, with its reason: removed by you, or cleaned by the opt-in "Keep media" setting | Survives reopen, repair and source revalidation; cleared only by explicit download-again, raw-source deletion or store-generation reset. The setting's sweep removes at most 64 slots per transaction, runs at most 250 ms per worker maintenance pass, and never relabels a slot the user removed. |

These are attachment-storage bounds, not convergence-input or engine-recovery policy.
C8-C2 schedules complete-body transfers only with explicit Rust opt-in; acquisition
defaults off until native local access/removal and policy controls land. C8-C3 adds protected partial downloads below.

| Worker structure | Bound | Reclamation |
| --- | --- | --- |
| Durable parser demand | One metadata row per eligible retained slot; 32 descriptors per turn, each at most 16 KiB | Generation-fenced acknowledgement after parse/admission; source deletion cascades; rebuild/acceptance regenerates affected demand. No repeated startup history scan. |
| Global attachment transfer permits | Four per runtime across all accounts, including completed plaintext awaiting publication; one transfer holds all four while free space cannot cover four at the largest account limit | Released on completion or worker exit. FIFO waiter future per active account prevents an account with a large backlog monopolizing capacity. |
| Background transfer body | Default 64 MiB ciphertext, configurable up to the existing 512 MiB ceiling, for automatic and in-memory explicit work; the buffer is reserved once from the declared length (an undeclared length grows to half the limit, then once to the limit, so a growth copy holds at most 1.5 times it) and decrypted in place, and explicit bodies above the limit stream through the private file sink in 64 KiB buffers | Cancellation discards the uncommitted tail; C8-C3 retains compatible ciphertext checkpoints. Disk pressure once the size is known, as the body grows, after it arrived or while the database publishes it parks the job as storage-blocked with its checkpoint and a recorded free-space target that includes the staging a retry occupies (each park records the need its own check proved; after a full database, at least the free space seen at the refusal plus the body; a park the database cannot record returns its error and the attempt's lease recovers the job); readmission once free space exceeds that target by 4 MiB and admission would pass is local work for a complete in-memory checkpoint and at most a sub-MiB tail request for a validated file checkpoint, and a repeated park waits out the park streak (15 s doubling to an hour, reset by retry, checkpoint progress, completion and cancellation). Explicit file-sink bodies need five bodies free beyond the reserve, six with a strong validator. The next exclusive worker reclaims abandoned attempts in batches of 64 before scheduling, fencing old completions. |
| Resource admission | Default 2 GiB retained payload per account; 256 MiB disk reserve plus four maximum-size objects for SQLite/WAL | Pause on insufficient/unknown space without eviction or incrementing attempts. Existing 15-second maintenance tick revisits admission and, after a read-only probe of the storage-parked partial index, readmits up to 64 parked jobs whose target now fits (automatic rows only while automatic acquisition is enabled); network errors use durable 15-second to one-hour backoff; unavailable secrets defer one candidate for 15 seconds without consuming attempts. |
| Protected partial ciphertext (C8-C3) | One prefix per job, at most the configured transfer ceiling; writes at most 1 MiB; full declared partial size is reserved alongside retained payload in the account budget | Source/attempt/expiry fences on every write; terminal/parked state, success, source removal and explicit removal cascade cleanup, except a storage-parked job, which keeps its prefix (and its quota reservation) until retry, cancellation, source removal or completion, for at most seven days after its latest park. A 24-hour last-progress expiry is reclaimed in batches of 64 by non-frozen maintenance even when acquisition is disabled; parking, readmission and explicit retry refresh that expiry for storage-parked prefixes, and cancellation lets it run out. Strong ETag, exact locator and ciphertext identity gate Range reuse. |

### `wn-cli` daemon / `wnd` (`src/daemon/`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| Daemon connections | `MAX_DAEMON_CONNECTIONS` semaphore (256) | Over-cap connections are closed at accept time; permits release on disconnect. Finished per-connection task handles are reaped every accept iteration. |

### `transport-nostr-adapter` (`src/lib.rs`, `src/telemetry.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `AdapterState.accounts` + `by_transport_group` index | Live accounts × their group subscriptions | Removed on deactivate; index rebuilt wholesale from `accounts` on every mutation so it cannot drift. |
| `RelaySyncTelemetry.subscriptions` | Live subscription count | Evicted on the `sync_account_groups` remove diff, on deactivate, and on reactivate before the replacement routes are recorded (mdk#342). Subscription ids hash account/group/endpoint-set, so rotations mint new ids and the old ones are forgotten. |
| `RelaySyncTelemetry.first_event` / `eose`, `RelayIndexRegistry` | Distinct relay endpoints ever configured | Aggregate per-relay histograms; intentionally retained (bounded by configuration, not by traffic). |
| `RelayDeliveryTelemetry.pending` | 60 s tracking window (`DEFAULT_TRACKING_WINDOW_MS`) | Entries older than the window are pruned inline on every sighting. |

## Adding a new long-lived structure

When adding a map, task set, counter, or temp artifact to a long-lived process:

1. Name the lifecycle event that removes each entry, and wire the removal to every path that retires the entry — not
   only the clean-completion path.
2. Prefer deriving counters from the tracked set; if a running total is unavoidable, adjust it in the same critical
   section as every mutation, including resets.
3. Give the structure an explicit bound (cap, TTL, or budget) and a test that drives churn and asserts the bound holds.
4. Add a row to the inventory above.

### Local attachment access (`marmot-app/src/runtime/attachment_access.rs`)

| State/resource | Bound | Lifetime / invalidation |
| --- | --- | --- |
| Metadata lookup input/output | At most 64 original source slots per call, each with two fixed-size message IDs and a slot index; output is opaque reference plus byte count | Call-local only; does not enqueue acquisition or retain payloads. Indexed SQL with length-only BLOB metadata. |
| Native local plaintext chunk | Caller-selected 1..=1 MiB per read through incremental SQLite BLOB access | Source visibility/expiry and account/store generation checked for every call. No background worker or network fallback; hosts discard assembled output if a later chunk is unavailable. |

No new long-lived runtime collection or database schema is introduced. These are
local-access bounds, not convergence or recovery policy.

### Account delivery spill (`transport-nostr/src/delivery_spill.rs`, `storage-sqlite/src/app/transport/delivery_spill.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| Router-to-writer hand-off | At most 4,096 deliveries and 4 MiB per account (`SPILL_HANDOFF_MAX_DELIVERIES`, `SPILL_HANDOFF_MAX_BYTES`), each delivery charged its payload plus 512 bytes (`SPILL_DELIVERY_OVERHEAD_BYTES`) so empty payloads stay bounded; a delivery that does not fit is omitted into the existing loss generation | The one writer task per account drains it in batches of 128 and exits when it is empty |
| `account_delivery_spill` rows | At most 8,192 rows and 16 MiB per account database (`ACCOUNT_DELIVERY_SPILL_LIMITS`); already-seen deliveries are not stored; a delivery over either limit is omitted into the existing loss generation | Each row is removed after live ingest has seen its delivery, or after dedup skips it. A row whose ingest left no trace is retried with backoff and, after 8 attempts, removed and recorded as queue loss in one transaction; undecodable rows are removed on read the same way |
| Worker read buffer | At most 32 spilled deliveries (`SPILL_READ_BATCH`) | Refilled only after the previous batch is consumed |
| Per-account overflow coordination | One small entry per account registered in the process (`account_overflow_states`), shared by a spill writer that outlives its route and every later adapter for the account | Kept for the process lifetime, so a replacement always inherits the fence, wakeup and pending loss |

### Account recovery durable loss evidence (`storage-sqlite/src/app/account_recovery/`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| Loss acknowledgment snapshots | At most two 40-byte token/count commitments per active grant, plus at most two pending cross-grant commitments; no per-generation vector in the owner | Streamed from durable evidence; discarded on acknowledgment, error, cancellation recovery or reopen. The compatibility vector inspection API remains available to explicit lower-level callers. |
| Evidence import temporary state | One row plus a keyset cursor, independent of unresolved generation count; transaction duration remains input-relative | Each row is imported atomically with demand, then the scan advances without retaining it. |
| `account_delivery_loss_evidence` generation watermarks | One row per unresolved loss generation; **no fixed disk-row cap**. This is the explicitly approved #1946 retention exception, not a bounded-size claim. Duplicate observations reuse a watermark; increased counts rearm that generation. Rows the user retired keep a `retired_count` watermark and carry no debt. | Only qualified completion followed by exact live acknowledgment may reclaim captured evidence, including retired watermarks of that cause. Legacy retirement preserves watermarks and cannot erase another generation. Unresolved debt survives automatic investigation exhaustion and reopen. |

Recovery debt has exactly two endings, and no cap is one of them:

1. **Qualified completion**, then exact live acknowledgment, reclaims the evidence.
2. **Explicit, user-authorized retirement**: the user dismisses a parked occurrence's
   "history may be incomplete" notice. In one transaction, and only for that exact
   parked revision, the obligation becomes `state = 2` with its reason recorded, never
   coverage, and every loss generation of that cause gets a `retired_count` watermark
   at its imported count. Unimported evidence is newer loss, so the retirement is
   refused instead. Retired watermarks no longer bound any goal; they only stop a
   delayed duplicate observation from rearming the row. A count above the watermark or
   a new generation is new loss and reopens the row as fresh pending debt. The row and
   its watermarks stay until that happens or a later qualified acknowledgment of the
   cause reclaims them, so retirement adds no row the demand key and generation bounds
   above do not already cover.

The current transport backend cannot prove exhaustive history, so repeated loss
can accumulate durable evidence indefinitely. An eventual disk cap needs a
separate reviewed evidence/retirement contract; silently dropping debt is forbidden.
Retirement is per occurrence and only on the user's decision; it is not such a cap.

### Recovery owner and completed metadata (`marmot-app/src/client/recovery.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| Completed rows and caller metadata an older owner left | Nothing writes them since the old owner's execution storage went (mdk#2660 rows 9–10): no completed-event log, no explicit-history caller row | Dropped with the old owner's tables (#2660 row 12). Pending exact-event debt is untouched. |
| Maintenance boundary metadata and the runner's post-join collections | Input-relative to active post-join domain jobs | Removed with the job and collection lifecycle; grace and quiet timers remain domain-owned. |
| Epoch evidence | One current record per tracked group/epoch, no per-evaluation log; nothing writes a qualified certificate since the old owner's stall samples went (mdk#2660 rows 9–10) | Authenticated recovery or terminal retirement clears it; replacement updates the same row. |
| Unresolved obligations/scopes | Input-relative to unresolved events and frozen historical route/endpoint goals; not a fixed account-wide byte cap | Independent qualified completion, explicit terminal domain retirement, or the user's explicit retirement of a parked occurrence (`state = 2`, "history may be incomplete"). A retired row keeps its unique demand key and its latest scope checkpoints, so it is bounded by the key space; genuinely new demand for that key reopens it. Obsolete routes cannot be silently removed from an outstanding goal. Each scope retains one latest checkpoint rather than an attempt history. |

The owner holds no grant, frozen inventory or in-memory acknowledgment: the
recovery runner fetches all history against the coverage ledger, and
conversion turns retained obligations into ledger debt before it starts.
Each parked obligation is one "history may be incomplete" notice, identified by its
obligation id and revision and recorded with a `parked_at_ms` time. Dismissing it is
the user-authorized retirement above. Loss is ledger debt, so a dismissal never releases
the cursor fence: the loss import does.

### Recovery comparison slot (#1992 amendment)

Migration 0095 adds exactly one coalescing operational comparison row per account,
sharing the existing recovery retry state. Its frozen descriptor and failed-route
subset contain at most the existing four-route pass budget; no per-startup or
per-attempt history accumulates. Receipts remain in the existing 16,384-item,
30-day per-route inventory. No pass serves the row since the comparison job's
deletion, and its writers went with the old owner's execution storage (mdk#2660 rows
9–10): conversion settles what it held, and the row stays until the table is dropped.
Transiently failed selected routes stay pending; serviced or unattempted routes
never erase unresolved coverage. Retained inventory may be narrower than older
coverage debt. This adds no disk-cap claim for the previously approved unresolved
loss-generation watermark exception.

### Recovery runner retry state and staging (`storage-sqlite/src/app/recovery_units.rs`, `recovery_staging.rs`)

| Structure | Bound | Reclamation |
| --- | --- | --- |
| `account_recovery_units` | One row per (route, relay) the runner has served, like the coverage ledger's rows | Re-armed in place; never grows per attempt |
| `account_recovery_unit_spans` | Parked spans are the unit's debt at its last park, so no more ranges than its coverage gaps; retired spans add only dismissed debt. Both kinds stay inside the route's goal window, so retention bounds them as it bounds goals | Coverage trims what it proves; a re-arm drops parked spans and explicit repair drops both kinds; dismissal turns parked into retired; the retention prune drops both kinds below its floor |
| `account_recovery_relays` | One row per relay the runner has served | Updated in place |
| `account_recovery_budget` | At most 61 per-minute rows | Rows older than the rolling hour are deleted on every charge and read |
| `account_recovery_unit_fences` | Only the runner writes it. At most 8 ranges per unit, past which it joins the newest into one; each is capture debt the unit still owes | Admission drops a range once nothing in it is owed, and every range of a relay its route no longer requires; the retention prune drops ranges below its floor |
| `account_recovery_staged` | Only the runner writes it, and no production path runs the runner before the switch-over. A relay that has staged 2,048 events or 8 MiB for a group, or any relay once the account holds 64 MiB, waits while another relay holds that group's admission frontier; a debt unit at the frontier is never held back, and a re-check, which never moves the frontier, waits at the bound like any other. Nothing is fetched for a group admission cannot drain: one held behind an event the engine kept no trace of, or every group while admission waits after local failures. So while admission can drain the group, each relay can pass a bound by at most one quantum; a stalled group is not swept | Admission removes a row once its event is seen, or once the engine refused it for its group's resources (its second stays covered); a row that no longer decodes, or whose route the runner no longer lists, is discarded and its second owed again |

