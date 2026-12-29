# MDK 0.25.0 → 0.26.0-rc.1 Integration Guide

## Scope and provenance

- **Baseline:** `v0.25.0` (`cf2cf675c4a39ceabaa182be62ccf134a731a0dd`)
- **Target:** `0.26.0-rc.1` (`70ccdbd304c0880f04a88f08982974a2f4b3c8dd`)
- **Classified SemVer impact:** `minor`

## Impact triggers

- UniFFI breaking ABI changes (1): changed UniFFI type `MarmotKitError`
- SQLite storage migrations (1): migrations.rs
- Pending changelog.d fragment contains `### Breaking changes`
- Commit trailer `Release-Impact: minor` (1): 3f8a074ab (feat(marmot-app,bindings,cli): add bounded single-group catch-up before GroupCatchingUp (#2283) (#5100))

## Storage migrations (required upgrade coordination)

This release advances the SQLite account schema. Downgrade across these migrations is unsupported; update all processes opening the account database together:

- `crates/storage-sqlite/src/base/migrations.rs`

## Summary of changes

### Breaking changes

- `cgka-traits` and `marmot-session`: `SendResult::ApplicationMessage`, `OutboundApplicationMessage` and
  `PublishWork::ApplicationMessage` gain `gives_way: bool`. The engine sets it for push-token gossip, which goes out after
  the other messages its group owes. Rust code that builds one of them must set the field (`false` keeps the order as it
  was), and a pattern that names every field must name or ignore it. A stored message without it reads as `false`
  (`#5091`).
- `storage-sqlite`: `mark_push_registration_share_attempted` and `mark_push_registration_removal_attempted` return
  whether the attempt is the first since the share or removal was last queued, in place of `()` (`#5101`).
- `cgka-traits`: `CreateGroupOptions` says how to create a group: its ciphersuite, app components that it does not
  require of members, the account's other devices, and an id chosen beforehand (`ChosenGroup`), which can carry what a
  device link asks for (`FoundingLink`). The trait method `CgkaEngine::create_group_with_optional_app_components` is gone
  (mdk#4936).
- `cgka-engine`: `create_group_with_options` takes these options in place of a method for each combination, such as
  `create_group_with_ciphersuite`, `create_group_with_siblings_and_audit_context` or
  `create_group_with_chosen_id_and_audit_context`. The methods that measure, validate or prepare a new group with an
  external ratchet tree take the options too (mdk#4936).
- `marmot-session`: `AccountDeviceRuntime` creates every group, with `prepare_create_group` for these options and
  `create_group` without them. `AccountDeviceSession` creates none by itself, except in tests (mdk#4936).
- `marmot-session`: `AccountDeviceRuntime` checks the size of a new group's Welcomes before it creates the group, and
  gives them the proof of work that their relays ask for before it sends them. `create_group` and the group of a device
  link did neither; `create_group_with_audit_context`, which did both, is gone (mdk#4936).
- `cgka-engine` and `marmot-session`: the methods for outbound ratchet trees and the invitations that wait for them moved
  from `Engine`, `AccountDeviceSession` and `AccountDeviceRuntime` to `RatchetTreeCustody`, which each of the three lends
  with `ratchet_tree_custody()`. They have shorter names there, such as `attach_locators` for
  `attach_staged_ratchet_tree_locators`, and they fail with `EngineError`. `condemn_ratchet_tree_blob_by_commit`, which
  nothing called, is gone. On the session and the runtime, `set_ratchet_tree_custody_policy` needs the `test-support`
  feature (mdk#4936).
- Removed the 19 methods of `AccountManager` for linked devices, sign-ins and peer keys, such as `linked_devices` and
  `answer_sign_in`. Call the method of the same name on `MarmotAppRuntime`, which takes the same arguments and gives the
  same answer. The bindings do not change (mdk#4936).
- Removed `AccountManager::repair_full_history`. Call the method of the same name on `MarmotAppRuntime`, which takes the
  same argument and gives the same answer. The bindings do not change (mdk#4936).

### Added

- Added bounded single-group history catch-up (`MarmotAppRuntime::catch_up_group`, `GroupCatchUpOutcome`, `Marmot::catch_up_group`, `GroupCatchUpOutcomeFfi`, `marmot_catch_up_group`, and `MarmotGroupCatchUpOutcome`) that runs a targeted, backoff-bypassing single-route fetch, oldest-first drain, and convergence settlement inside the account's existing `RecoveryRunner` for one group's current and retained routes (default 5 s budget, clamped to 30 s) without widening or touching unrelated groups' recovery state (`#2283`).
- `marmot-session`: `AccountDeviceRuntime::outbox_will_send_push_gossip` says whether push gossip to a group goes out by
  itself as soon as a relay the group uses answers, so that nobody needs to send it again (`#5101`).
- `cgka-engine`: `has_queued_intent_awaiting_preparation` says whether a new send to a group would join the queue behind
  another one (`#5101`).
- Added `MarmotAppRuntime::catch_up_group`, `GroupCatchUpOutcome` (`NotBehind`, `CaughtUp`, `StillBehind`, `TimedOut`, `Cancelled`), `DEFAULT_GROUP_CATCH_UP_BUDGET` (5 s), `MAX_GROUP_CATCH_UP_BUDGET` (30 s), and `RecoveryRunner` single-group `CatchUpGroup` preemption so callers can run a bounded, backoff-bypassing targeted catch-up for one group's current and retained routes before refusing or prompting on `AppError::GroupCatchingUp` (`#2283`).
- `MarmotAppRuntime::repair_full_history_reporting` is `repair_full_history` that also returns what the repair applied, as
  a `SyncSummary` or, when it failed or stayed incomplete, inside the `SyncFailure` (mdk#4936).
- `MarmotAppRuntime::thread_reply_context` returns the root and parent that a thread reply to a message would name, from
  local storage only. It returns `None` when the parent or root is unavailable.
- Exported `marmot_catch_up_group` and `MarmotGroupCatchUpOutcome` (`NotBehind`, `CaughtUp`, `StillBehind`, `TimedOut`, `Cancelled`) in the C ABI for bounded single-group history catch-up (`#2283`). Rebuild against the regenerated `marmot.h` and matching library to call it.
- `marmot_thread_reply_context` writes the root and parent of a possible thread reply as `MarmotThreadReplyContext`, or
  NULL with `MARMOT_STATUS_OK` when the parent or root is unavailable. Free it with `marmot_thread_reply_context_free`.
- Exported `Marmot::catch_up_group(account_ref, group_id_hex, max_wait_ms)` and `GroupCatchUpOutcomeFfi` (`NotBehind`, `CaughtUp`, `StillBehind`, `TimedOut`, `Cancelled`) so hosts can run a bounded single-group catch-up before prompting to call `acknowledge_group_catching_up` (`#2283`).
- `thread_reply_context` checks from local storage whether a thread reply to a message can be placed, before any upload.
  It returns the root's id and the kinds and authors of the root and parent as `ThreadReplyContextFfi`, or nothing when
  the parent or root is unavailable.
- Added `SqliteAccountStorage::set_storage_work_observer` (`StorageWorkSignal`, `StorageWorkObserver`) to emit coalesced post-commit wakeups outside SQLite locks whenever `attachment_worker_demand` rows are inserted/updated or `media_files` / `attachment_partial` rows are deleted, with zero notifications on rolled-back transactions or savepoints (`#2923`, `#3265`).

### Changed

- `wn groups` / `wn group` now run one bounded `catch_up_group` and retry the group change once on `GroupCatchingUp` when the group catches up before failing or applying `--accept-stale` (`#2283`).
- `wn groups` and `wn group` now run one bounded `catch_up_group` and retry the group change once when a command hits `group_catching_up` and the group catches up, before failing or applying `--accept-stale` (`#2283`).
- Commands that `wnd` runs on its own app runtime read through the databases that the daemon already has open. Until now each of them opened the databases again first, which took most of the time of a quick one such as `wn groups list`. Commands that do not use that runtime, such as `wn whoami`, still open them (mdk#4936).
- While `wnd` runs, `wn sync` compares the last 30 days with the account's relays, for up to a minute, instead of
  reading everything they keep. If a minute is not enough, it fails with the code `full_history_repair_deadline` and
  what it found so far: run it again. Only relays that support NIP-77 can compare. From the others it reads what the
  daemon has not read yet of the account's groups, but no invitation that it missed. To read everything again, stop the
  daemon first. Without a daemon nothing changes (mdk#4936).

### Fixed

- When catching up on missed history, comparing what the app holds with a relay no longer waits five seconds if the relay is offline or drops the connection: the attempt ends at once and is retried later. A relay that is still connecting gets up to five seconds to finish. A slow comparison that keeps making progress may now run for up to seven and a half seconds instead of being cut at five (`#4966`).
- Fixed bounded single-group `catch_up_group` edge cases: sub-bound remaining untried siblings against waiting cut relays so a hung cooling relay cannot starve a slow healthy relay's retry, propagate caller cancellation and deadlines into optional convergence settlement and relay size-limit warmup (`warm_size_check_limits`), keep route refresh scoped to the target group so unrelated groups' retained routes are untouched, use the bounded repair ceiling when deciding continued-visit refreshes with an older standing live tail, avoid double-counting per-group admission holds on retained ingest failures, and propagate `Ok(GroupCatchUpOutcome::Cancelled)` as shutdown in `wn groups` instead of acknowledging stale state (`#5128`).
- `wn groups` and `wn group` now propagate `GroupCatchUpOutcome::Cancelled` during runtime shutdown as `runtime_stopping` instead of acknowledging stale state or retrying under `--accept-stale` (`#5128`).
- While `wnd` runs, `wn login --relay` and `wn create-identity --relay` set the account up on the relay they name, as they do without a daemon. The daemon used its own relays instead and did not say so. Without `--relay` nothing changes (mdk#4936).
- A remote-signer login through `wnd` without relay options publishes the daemon's account relays in the account's relay lists. It published the daemon's first discovery relay (mdk#4936).
- `wn accounts create <npub> --default-relays` fails with `public_account_cannot_sign` while `wnd` runs too. The daemon added the account and ignored the relays, which nobody can publish for an account that cannot sign (mdk#4936).
- `wnd` refuses to start when another daemon already serves its home, also on a socket of its own. Until now both ran the same accounts on the same files, and the second one replaced the first one's recorded socket, so `wn` without `--socket` no longer found the first.
- `wn media download` no longer fetches an attachment from a group whose invitation you have not answered; it fails without contacting the media server. Run `wn groups accept` first.
- While `wnd` runs, whoever subscribes to the daemon hears of the messages and invitations that `wn sync` finds. It used
  a second session beside the daemon's own, told nobody, and restarted the account in the daemon afterwards (mdk#4936).
- Wired post-commit storage-work notifications from account SQLite storage into each account worker's wake loop so automatic attachment downloads in existing chats and imported history wake `AttachmentPass` immediately, and off-pass `media_files` / `attachment_partial` deletions (`clear_avatar_cache`, clearing file-backed drafts, partial-only deletes) wake `Housekeeping` and `AttachmentPass` without relying on the 15 s watchdog (`#2923`, `#3265`).
- Catching up no longer waits longer than it needs to. After a relay's history reply was cut short, each check for new messages waited a full 250 ms, or 750 ms at first, until that relay reconnected, instead of about 100 ms; and new messages that had to wait, for older history or for a relay that was still answering, kept a check running for as long as they arrived. Missed history is still fetched as before (`#4967`).
- A durably submitted message no longer waits while the account shares push tokens, its own or those of other members, with chats whose relays do not answer: the push pass gives way to it and carries on later. Push gossip that is still unsent also goes out after the other unsent messages of its chat, and no longer holds them back (`#5091`).
- While a push-token share or removal waits for a chat's relays, a retry adds no further copy of it; each retry used to
  add one. Once the outbox has delivered what waited, the device sends the share or removal once more, for the chat as it
  is by then. If a relay stops answering while the device stays connected, a changed token can reach the chat up to an
  hour after the relay answers again, because the outbox waits up to that long between its attempts (`#5101`).
- Linking a device checks, as other new groups do, whether the new device's relays take an event as large as its
  invitation, and does the proof of work they ask for before it sends one. An invitation that is too large ends the link
  at once and no longer leaves a device group that the new device cannot join (mdk#4936).
- `download_media` no longer fetches an attachment while the chat is a pending invitation; it fails with `MediaUnfetchable` and contacts no server. Accept the invitation, then retry. This covers direct downloads only; the automatic and explicit download queue is unchanged.
- A full-history repair that compared its whole window with every required relay no longer counts as a failure: it
  publishes no `AccountError` event, and the performance and usage measurements record a success. It still returns
  `BelowRetentionWindow`, because older history stays unsearched (mdk#4936).
- `marmot_download_media` no longer fetches an attachment while the chat is a pending invitation; it returns `MARMOT_STATUS_MEDIA_UNFETCHABLE` and contacts no server. Offer the download once the user accepts.
- `download_media` no longer fetches an attachment while the chat is a pending invitation; it fails with `MediaUnfetchable` and contacts no server. Offer the download once the user accepts. This covers direct downloads only; the transfer controls are unchanged.
- The display text of `MediaUnfetchable` no longer blames the locator policy for every refusal. It is now `media cannot be fetched: {details}`, and `details` names the reason.

## Binding surface delta

- **Baseline:** `v0.25.0` (`cf2cf675c4a39ceabaa182be62ccf134a731a0dd`)
- **Target:** `70ccdbd304c0880f04a88f08982974a2f4b3c8dd` (classified `minor`, target `0.26.0`)

## UniFFI (`marmot-uniffi`)

### Removed or changed exported types (breaking)

- Changed `MarmotKitError`

### Added functions

- `Marmot::catch_up_group`: `pub async fn catch_up_group( &self, account_ref: String, group_id_hex: String, max_wait_ms: Option<u32>, ) -> Result<GroupCatchUpOutcomeFfi, MarmotKitError>`
- `Marmot::thread_reply_context`: `pub fn thread_reply_context( &self, account_ref: String, group_id_hex: String, parent_message_id: String, ) -> Result<Option<ThreadReplyContextFfi>, MarmotKitError>`

### Added exported types

- `GroupCatchUpOutcomeFfi`
- `ThreadReplyContextFfi`

## C ABI (`marmot-c`)

### Added functions

- `marmot_catch_up_group`: `MarmotStatus marmot_catch_up_group(const struct MarmotClient *client, const char *account_ref, const char *group_id_hex, uint8_t has_max_wait_ms, uint32_t max_wait_ms, enum MarmotGroupCatchUpOutcome *out);`
- `marmot_thread_reply_context`: `MarmotStatus marmot_thread_reply_context(const struct MarmotClient *client, const char *account_ref, const char *group_id_hex, const char *parent_message_id, struct MarmotThreadReplyContext **out);`
- `marmot_thread_reply_context_free`: `void marmot_thread_reply_context_free(struct MarmotThreadReplyContext *ptr);`

### Added exported types

- `MarmotGroupCatchUpOutcome`
- `MarmotThreadReplyContext`

## SQLite Storage Migrations

Downgrade across these migrations is unsupported. Upgrade all processes sharing an account database together and keep a pre-upgrade backup/export.

- `crates/storage-sqlite/src/base/migrations.rs`
