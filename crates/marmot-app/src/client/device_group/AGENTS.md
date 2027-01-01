# AGENTS.md - crates/marmot-app/src/client/device_group

Device-group hiding, device roster, sign-ins, removal cleanup, PQ pinning, compromise warnings, sibling Welcomes,
linked-device chats, sibling healing, heartbeats, and inactivity. For crate-wide invariants, global rules, approval
gates, and verification see [`../../../AGENTS.md`](../../../AGENTS.md) and [`../AGENTS.md`](../AGENTS.md). See also
[`../device_pairing/AGENTS.md`](../device_pairing/AGENTS.md),
[`../../backup_archive/AGENTS.md`](../../backup_archive/AGENTS.md), and
[`../../history_bundle/AGENTS.md`](../../history_bundle/AGENTS.md). Paths below are relative to `crates/marmot-app/`.

## Device group hiding, roster, and settings

- Never project the account's device group (mdk#2628 item 3.1, `src/client/device_group.rs`). A group is one when
  `device_groups` records it or the engine says it requires the device roster (`is_device_group`). Every seam that
  could re-project a group absent from the projection checks that first and keeps only its route:
  `suppress_local_deleted_group_event` (both event loops), `refresh_group`, `reconcile_live_engine_groups` and
  `refresh_routing`. Every host surface built from engine or recovery state rather than the projection filters with
  `host_may_see_group`, which fails closed: quarantine, history notices and their changes, epoch-stall escalations,
  deferred events, recovery-status and superseded-change updates, convergence park notices, and Welcome redelivery. A
  new such surface filters too. Trust is separate from hiding. Act on a device group's roster only once `device_groups`
  says `created` or `linked`. Never judge a joined Welcome: the engine decides which Welcome joins, before the join
  (mdk#2628 D28, D30). `record_confirmed_device_link` refuses a group this device already holds, writes the
  `awaiting_welcome` row, then records the engine's `DeviceGroupWelcomeExpectation` (group, the existing device's leaf
  signature key, the confirmed `KeyPackageRef`, `WELCOME_WAIT_SECS`), deleting the row if that fails. Withdrawing a
  link and ending a wait (`withdraw_confirmed_device_link`, `end_welcome_waits` on every record and reconcile) delete
  the expectation before the row, so once either returns no Welcome under the link joins. A row a crash or failure
  leaves without its expectation admits nothing, and `end_welcome_waits` drops it at once rather than at the wait's
  end. Decide from the engine's durable group record (`stored_group`), never the live group a deferred open has not
  hydrated, and settle trust in one place (`settle_held_device_group`: the live join and the restart reconcile). A held
  device group with an `awaiting_welcome` row joined in time, whatever the row's age. A held device group with no row
  stays `untrusted`, and a group under a row that does not require the roster drops the row; neither arises through the
  engine. A routing rebuild skips a device group it has not hydrated. Managed startup prepares the route before ready.
  The founding roster lists only this device and its sign-in rejections, never the linked slot's; the
  founding Add takes the account's own device only through the confirmed `KeyPackageRef` and sets its entry, as a later
  link does (D41). Confirmed links come from device pairing; the `test-policy-overrides` hooks
  (`dev_create_device_group`, `dev_record_confirmed_device_link`, `dev_withdraw_confirmed_device_link`) stay for tests.
- Never open the session of an account that holds or is joining a device group while device groups are off
  (mdk#3012): `open_account` refuses it first (`refuse_device_group_without_support`,
  `AppError::ExperimentalDeviceGroupsRequired`), before anything hydrates, drains, subscribes or sends. Such a process
  could only refuse the group's messages, which spends them for every opener, and its drain would settle the group's
  staged commits and queued intents with no route. The check reads live engine state: a group a `device_groups` row
  names, or a link's Welcome wait the engine can still accept. A row left by a creation that never reached the engine
  or by an expired wait refuses nothing; the open's reconciliation drops it.
- Read the device roster only through `trusted_device_roster` (the trusted group's decoded roster, or none). Hosts see
  it only as `linked_devices`, this account's own devices; its errors never name the group. The device group's events
  stay hidden, so every hidden device-group event and every change of trust sets `linked_devices_changed`, which the
  worker's account-level and applied-summary seams drain into one payload-free `LinkedDevicesChanged`. Every client
  opens with it set: a client dropped before a drain (a reconnect attempt whose transport fails) takes its change with
  it, and its replacement cannot see that change. Startup and reconnect settle trust with no command after them, so a
  new seam that settles trust must reach one of those two.
- Name the device group to tag from (mdk#2628 3.1d) with `sync_device_tag_group`, which picks the same group the
  announcement does. A managed `Advance` worker calls `prepare_managed_start_authority` before it reports ready:
  settle device-group trust, establish the tag and route for the trusted group, and follow any recorded removal.
  An unreadable roster tags nothing and cannot authorize KeyPackage publication. Ordinary chats can still send.
  Settling a join, creating a group, maintenance and KeyPackage publication also refresh the tag. Under
  `CursorPersistence::Frozen` (iOS NSE / notification actions), user chats stay lazily hydrated on open and reconnect
  (0 user chats hydrated until targeted by an inbound push, send, or query), while `prepare_frozen_device_group` runs
  during open to reconcile durable device-group state, settle any held `AwaitingWelcome` join, call
  `sync_device_tag_group`, and install the hidden device-group route so sibling `SelfRemove` holds remain intact. Name it before reading
  whether the current KeyPackage still serves (`key_package_republish_falls_back`), since an untagged one is stale once
  this device tags. The founder's founding entry carries its own tag signature key; the Add that links every other
  device sets its key (marmot#521), and that device makes its first commit there in maintenance or, before a host
  KeyPackage publication, through `set_device_tag_key`, once per call, since the runtime stages no KeyPackage while
  that commit is due. Read a link as made from `runtime.made_device_links` (the leaf signing with the slot's key has
  committed since its Add, or founded the group), never from a key in its entry alone.
- The overdue-refresh warning (`key_package_refresh_overdue`) asks the runtime's announcement gate, never a copy of
  the roster. The client recomputes it after each maintenance pass; a change sets
  `key_package_refresh_overdue_changed`, which the same two seams drain into one payload-free
  `KeyPackageRefreshOverdueChanged`. It opens set, for the same reason as `linked_devices_changed`.
- Write a device entry of the roster only through the runtime's `edit_device_roster_entry` (renaming, settings, announcements).
  The sole move exception is the post-Made old-group `MarkDeviceGroupMoved`: this device's own complete-entry CAS,
  changing only status and retaining label/settings/rename id with the original group's tag. It never retargets an
  ordinary edit. The Made trust cut stays in the outer pairing drive, never nested projection/sync/recovery callbacks.
  The ordinary edit path refuses while the device group has anything of this device's in flight; surface that as `device_group_busy`.
  The engine stages a `ReplaceDeviceEntry` only while the entry is still the one the edit read, so a whole-entry
  replacement never undoes a change that lands in between. A user edit (`client/device_renames.rs`, D37/D86) writes
  a fresh rename id next to its label/settings snapshot and is kept on disk before its commit is sent. Legacy NULL settings remain
  label-only. A later human command first invokes the same recovery helper and re-reads the roster; return Busy if
  the earlier intention remains unsettled. No-op cancellation must cover every pending difference, so a label-only
  no-op cannot discard lost settings. Non-user updates preserve label, settings and the id. Maintenance reads only
  the rename id the winning roster holds (D37): one the rename wrote means applied, one its renames replaced means lost with nothing renamed
  since (made again with a fresh id), any other means another user edit stands. Never infer a rename's fate from labels
  or commit ids. Every entry is created with a fresh rename id (`fresh_rename_id`: the creator's founding entry, the
  founding Add's and every later link's), so a kept id shows up again only when a fork brings back an earlier state.
  Rejected slots (3.2's sign-in rejections, below) are written by the runtime's `reject_device_slots` instead, never as
  device entries.
- Before new automatic Adds or history transfers, `device_setting_ready` defers a target only when the relevant
  local journal flag differs and its intention has not settled or lost to another user edit. Run D37 upkeep before
  history maintenance. Apply D76's terminal destination checks only after readiness: pending edits keep existing debt,
  never extend its expiry or recreate forgotten debt. Check inline send, Blossom preparation and completion, direct
  Adds and gap Adds; founding inclusion ignores the old-chat setting. Incoming history and already handed-off carrier
  outcomes settle independently. Legacy label-only rows, equal flags and applied retained edits do not hold work.

## Sign-ins, removal, PQ pinning, and compromise warnings

- New sign-ins (`src/client/sign_ins.rs`, mdk#2628 3.2) count only what `read_account_key_package_slots` keeps under the
  inviter's rules; a live KeyPackage from the directory subscription, or a Welcome delivery the engine finds
  `NotAddressedToThisDevice` (`ingest_delivery` in `src/client/sync.rs`; also a sibling's delivery of a Welcome this
  device already joined), only brings a check forward (`SignInNudges`):
  a KeyPackage is addressable, so the one a Welcome names is served only as its slot's newest publication. The
  first check's baseline, every slot id its read returned whether or not it counted, never a publication time, separates
  devices that were here first from new sign-ins. Only a complete read changes whether a listed sign-in is still signed
  in, and a slot holding a valid publication that is merely stale (`current_slots`) stays signed in. A read of the
  configured directory relays, when the account lists none, is never complete. Rejections are recorded locally first,
  then committed to the trusted roster through the runtime's rejected-slot write (`reject_device_slots`), behind the
  gate the runtime's own roster updates wait behind; a device with no device group keeps them until
  `create_device_group` founds the roster with them or it trusts a group it joined. A rejection is committed only while
  the roster has no entry for the slot, and never replaces one; a slot the roster holds as a device ends it, since the
  user confirmed that link. A rejection stays pending until the roster shows it. A sign-in this device dismissed is
  listed again once the roster has no entry for its slot. Every device-group event and every superseded roster update
  rechecks every rejection (`recheck_sign_in_rejections`): it ends at once a rejection of a slot the roster now holds as
  a device, so a link that branch selection drops before the next pass asks again rather than restoring `not_me`, and
  re-arms the rest. A rejection settled from another device's commit is lost when that commit loses convergence, and
  only a device that made the rejection restores it. A slot is its `d` as published, compared as bytes; one the roster
  cannot name is rejected on this device only. A rejection names the slot alone (`rejected_slot`), never its KeyPackage:
  the account key can copy any KeyPackage, a real device's included, into a slot the user rejects. A slot the trusted
  roster lists as a device is known, regardless of its published KeyPackage (D81). Hosts read the list as
  `unrecognized_sign_ins`. A slot the trusted roster records as `removed` is recorded locally at every recheck, before
  every slot read and when a read is judged (`record_sign_in_removals`), through the record's `rejected_at` plus the
  directory's future skew: its unrejected sign-in goes, and no publication through then lists it again once the record
  expires; a later one is a new sign-in. A check or answer that changes it, and every roster change
  (`note_device_roster_changed`), sets `unrecognized_sign_ins_changed`, drained at the device-group seams into one
  payload-free `UnrecognizedSignInsChanged`; every client opens with it set.
  Start fresh (D54, `start_fresh`) answers every before-this-device sign-in Not now, including baseline slots listed
  later (storage writes them as `not_now` while `started_fresh_at` is set); it never rejects and never warns.
  A check records each unrecognized slot's newest `0x8011` key hash; the list sets `other_pq_key` (mdk#4241) when it
  differs from the account's key, or is absent, only while `account_pq_key_to_hand_over` returns that key: this device
  holds it in a tagged post-quantum device group, the same test the seed upkeep sends under. Linking is the only answer;
  never add a confirm or dismiss for it.
- The own-slot check (mdk#2628 3.4, `src/client/sign_ins.rs`) rides 3.2's read: `read_account_key_package_slots` also
  reads this device's slot by `d` from every relay (`OwnSlotRead`), keeping each relay's current publication there by
  NIP-01's rule, valid or not. One whose event id is none of this device's current, pending or retained events is
  foreign (`OwnSlotForeign`); an older event of its own is a lagging relay, which fanout retry owns. `check_sign_ins`
  hands foreign ones to `replace_foreign_slot_publications`, which publishes a newer KeyPackage or, for one dated past
  the skew window, asks the relays to delete it by id (D63). It also hands over each relay whose own read finished and
  returned nothing in the slot (`OwnSlotRead::empty`), named as the lifecycle's publication targets name it, to
  `refill_emptied_slot`, which publishes a new KeyPackage when one accepted the current publication, while this
  device's trusted roster, if it has one, lists it as a device (`listed_as_device`). A failed or unfinished read never
  shows a relay empty. An incomplete own-slot read is retried within the hour. Before handing foreign ones over, it
  records in the compromise warning each valid current-profile KeyPackage of the account among them whose LeafNode
  signature key is not this device's (`ForeignOwnSlotKeyPackage`, 3.7b): this device made a KeyPackage exactly when it
  carries its signature key, which never rotates, so a backup restore, a pre-group KeyPackage or a republished copy
  never warns. Only the device that found it warns.
- Read a sign-in check's slots beside the account worker (mdk#3466, `client/sign_ins.rs`,
  `runtime/account_worker/sign_in_reads.rs`). The worker detaches its client's reads before its first pass; a directly
  owned `AppClient` reads in place (`check_sign_ins`). The look (`start_sign_in_slot_read`) borrows the client
  immutably and writes nothing; every read starts through `begin_sign_in_slot_read`, which first records the removed
  slots (above) as its own small write, and a detached due check records them in `drive_sign_ins` too, before the
  pass's session maintenance, so neither a failed read nor that pass can drop a record not saved here. The read runs in a task, and its continuation (`finish_sign_in_slot_read`) runs on the
  writer as one `Maintenance` unit against current state. It judges the read only while this device's own KeyPackages
  are as the look found them; after one change it reads once more, and after a second it records nothing and leaves
  the schedule. The scheduled check's tail, the schedule and the rejection commit, runs only while device groups are
  on and maintenance is not paused. The worker holds at most one read per client, which the scheduled check and a host
  check share. A sign-in nudge that arrives during a read waits for its continuation and then brings the next check
  forward, since the read may have started before what nudged it. A waiting host check keeps its place: each later
  command that names no existing group (`waits_behind_sign_in_check`) parks in order, up to `PARKED_LIMIT`, after
  which the worker pauses only account-wide host admissions (`WorkerInbox` sequences and routes group-scoped and
  account-wide host commands atomically under one mutex so cross-lane FIFO cannot reverse); group-scoped commands, the
  worker's own work, and its timers' retries still go ahead. Long-running units that defer commands (startup hydration,
  startup sync, catch-up, and `defer_commands_until`) likewise pause host intake at `DEFERRED_COMMAND_LIMIT` (while
  `defer_commands_until` continues honoring `PARKED_LIMIT` for account-wide commands whenever a host sign-in check holds
  its place) while worker-owned retries continue (mdk#3801). The read task keeps these:
  - T1: it holds the directory's handle, the relay plane for its endpoint filter, the account id, this device's slot
    and its telemetry step, and nothing of the client.
  - T2: it reaches the directory only through its public API: the cached relay-list read, the discovery fetch, which
    writes only through the directory's own store, and the slot fetch.
  - T3: it writes no input of the owned KeyPackage list's or the recovery answer's write count.
  - L1: before the worker replaces its client it cancels the read; a waiting host check keeps its place, and the next
    client reads again.
  - L2: shutdown, sign-out and unlink cancel the read and wait for its task (`SignInReads::end`). At runtime shutdown
    that comes after the Welcome waves' bounded wait (L3); the read gets no wait of its own. Cancellation stops it
    between stages; a relay-list read or discovery fetch already started finishes, and at the slot fetch it stops
    waiting, while the relay plane finishes the fetch it shares with any identical request. A waiting host check, and
    each parked command, gets the error a queued command gets. A worker aborted at shutdown's timeout drops its reads
    unended, and a dropped read cancels itself and aborts its task (`RunningSlotRead`).
- Cleanup after removed devices (`src/client/device_removal.rs`, mdk#2628 3.6b, mdk#2761) runs for every gone slot: one
  the trusted roster records as `removed`, read by its record's key, and, only while the device group is settled
  (stable, no convergence input left), one the roster lists no device in that has a tag signature key the engine
  remembers (`roster_tag_keys`), read by every such key. A slot with a `Moved` departure and no `removed` record is
  never gone, whichever keys it had: its device's leaves elsewhere still carry this group's tags. Never this device's
  own slot, and never discard private KeyPackages for a slot the roster lists. Leaves are found with
  `own_account_leaves_tagged_by`, never by an absent claim, under the slot's keys: an untagged leaf stays (D55).
  Removal finds the device-group leaf by its entry's key, which the Add that linked the device bound and no Commit
  changes (marmot#521, "Key binding"), removes it with the entry, and the record keeps that key. A listed device whose
  entry has no key, or whose leaf is still its Add's KeyPackage leaf, is refused as `device_link_pending`. Each cleanup pass renews,
  through `renew_roster_tag_keys`, every kept key of a slot with a `held_as_removed` key whose leaf a scanned chat
  still holds, in one step that moves only their sighting time and keeps their order, so a leftover outlives the
  30-day retention and no prune drops the key that reads it. The deciding device commits a lone `removed` record after a
  failed link's undo, with no tag signature key (marmot#520), only through the runtime's `record_removed_slot`, which
  the engine never queues or re-issues, and only while the decision is under 30 days old, the group is settled and
  quiet, this device remembers a key for the slot, and no roster state this device applied has held a `removed` record
  for the slot, as the engine's remembered keys record (`held_as_removed`, set on a slot's kept keys when its record
  keeps none): a send that went nowhere or failed is made again, a record a sibling's expiry pass or branch selection
  dropped is not, even within one pass or after a restart. A `removed` record carried into a move's destination keeps
  no tag signature key either: the destination cannot check a key from another group.
- Peer post-quantum key pinning (`src/client/peer_pq_keys.rs`, mdk#4157) runs outside MLS validation, after the
  engine applied a change: `note_peer_pq_keys` in `retain_effect_projection` scans every group a batch joined
  (`Join`) or changed (`Commit`; a group's first `Commit` scan is a silent baseline), and the four KeyPackage
  selection sites (create, invite, invite-plan batches, invite recovery) pass their picks through
  `check_selected_pq_keys`. Keep both seams on every new selection or apply path. `accept_group_invite` refuses with
  `PeerPqKeyUnconfirmed` while a leaf carries a key outside its account's pinned set. A pin is a set of keys
  (marmot#562): a peer's devices each show their own key until they share the account's seed, and nothing a peer
  sees tells a sibling's key from a substituted one, so first contact pins every key that one observation shows,
  confirming adds a key, and a key a leaf moves off to another pinned key leaves once no scanned leaf carries it. Never
  accept a new key without the user's confirmation. A group whose copy here ended (`Group::is_terminal`) is forgotten
  on the batch that ended it and, for copies that ended earlier, at each client's first maintenance pass
  (`forget_ended_pq_key_groups`). This account's own leaves and KeyPackages are never pinned: its devices share one
  key only once the seed reaches them (mdk#4174).
- The compromise warning (`src/client/compromise_warning.rs`, mdk#2628 3.7a and 3.7b, D53) is storage's
  (`account_compromise_warning_items`): every `not_me` slot in the trusted roster, plus this device's own rejected
  sign-ins, gathered with insert-or-ignore so a seen mark survives branch selection dropping and restoring an item,
  and the KeyPackages its own-slot check found (a seen one goes a KeyPackage's lifetime after it was found, when it can
  no longer be valid). Never gather `removed` slots. Gathering is lazy: a roster change (`note_device_roster_changed`)
  or a Reject answer sets `compromise_warning_gather_due`, and the next host read or publication seam gathers once.
  The first roster this device trusts from a device group goes in seen (D68: the user saw those on the devices that
  were there); its own rejections still warn. Storage takes that roster in the same transaction that makes the group
  trusted, so every trust site goes through `AppClient::trust_device_group` (storage refuses any other move into a
  trusted state): Creating to Created passes no roster rejections (a founding roster holds only the founder's), and
  AwaitingWelcome to Linked passes the roster the engine holds. Only a group trusted before migration 0148 takes its
  first gather instead. Dismiss is per
  device. An unseen rejected sign-in that neither this device nor the roster holds leaves the warning (a link ended
  it, or a branch dropped it); a seen one stays seen. Keep `CompromiseWarningReason` exhaustive so each binding maps a new reason
  explicitly; the stored reason is text with no CHECK, and an unknown one is skipped on read.

## Messaging, PQ seed, private KeyPackages, sibling Welcomes, and healing

- Send and read messages between this account's devices through `src/client/device_group/messages.rs`: one
  `send_device_group_message` (`false` means it reached no relay; a feature that records the event's id first builds
  it with `device_group_event` and sends it with `send_device_group_event`), one dispatch by kind in `observe_device_group_event`
  (add a feature's kinds there), and one sender read, `sending_device`, from the sending leaf's device tag (mdk#2628
  D33), which `ensure_sent_by` checks against a payload's named sender. A message from an earlier epoch is read from that epoch's retained anchor, so one older than the retained
  anchors has no readable sender. List every kind sent only in a device group in `is_device_group_kind` (457, 458, 459, 460,
  461, 473, 475, 476, 477, 478, 479), the one list: `observe_event` drops one received in any other group before the host summary and the
  stored projection, the notification preview refuses it, and the custom path rejects it as reserved. The engine
  withdraws a message by message id alone (an own send's transport id, a received message's content id), so a kind
  whose withdrawal a feature acts on is listed in `send_withdrawal_handled` (and `receive_withdrawal_handled` when
  inbound withdrawals matter; 478, 459, and 460 are recorded on send only so inbound or unrecorded withdrawals never
  clear local outbound lockouts, and their withdrawal dispatch also verifies the stored `cgka_messages` own-send stamp).
  Kind 477 additionally records an incoming carrier atomically with its page. Invalidate a matching page before
  acknowledging withdrawal, including when the bounded kind index has expired. Other withdrawals, including outgoing
  kind 477, are dispatched in `device_group_message_withdrawn`; `GroupStateInvalidated` (`SupersededByBranchSelection`)
  also inspects `ConvergenceDeferred` own sends in `cgka_messages` and dispatches each recorded send of a
  consumed-ownership kind (`473`/`478`/`459`/`460`) once (inserting into the bounded in-memory
  `handled_parked_device_group_withdrawals` dedup only on `Ok(true)`; `475`/`476`/`477` return `Ok(false)` while parked
  so their `AppMessageInvalidated` withdrawal path stays intact). Storage errors reading
  `device_group_messages` / `cgka_messages` or settling `478`/`459`/`460`, history-delivery, or small-state withdrawals
  propagate out of `observe_device_group_event` so projection retries instead of advancing with a stale lockout or
  recording an unhandled parked withdrawal. Confirmed send failures (`NotSent` / `failed_app_messages` in `sync.rs`)
  settle recorded `478`/`459`/`460` rows through `device_group_message_send_failed` (verifying `message_id` when
  recorded) and delete the refused row from `device_group_messages` so repeated refusals do not accumulate toward the
  4,096-row cap: `478` keeps its exponential `Repeat` backoff (60 s -> 4× -> 24 h), `459` restores its pre-send need
  row on immediate `NotSent` (deleting a newly created ordinary stock row so `device_group_work_owed` stays false) and
  keeps base `requested_at` pacing on delayed failure, and `460` unqueues every still-owned reference (including
  uncounted burst references) without arming a 15 s retry loop. Withdrawn rows stay until normal retention. Each
  lockout names the send that owns it, so handling a withdrawal or failure twice changes nothing. A `459` is owned
  across restart via `private_key_package_requests.last_request_event_id` (migration 0281), matching exact
  `app_event_id` instead of correlating by wall-clock timestamp. A `460` is owned across restart via
  `private_key_package_hand_off_events` (migration 0281), so withdrawing one after reopen clears only its exact
  still-counted references, while failing one unqueues every still-owned reference in that batch.
  `prepare_device_group_event_at` records the event before the durable lockout is written, so a failure there leaves
  none. `send_prepared_device_group_event_at` distinguishes `NotSent` and `RefusedBeforePublish`
  (`AppMessageEpochMismatch`, `AppMessageEpochUnsettled`, `QueuedOutboundAtCapacity` — safe to roll back and remove any
  unidentified `device_group_messages` row) from `AmbiguousOrPostPublishError` (publication succeeded or remains
  unresolved, e.g. post-publish projection error: keep the lockout/repeat state armed and return the error). Each such message is recorded with its
  kind in `device_group_messages` when sent (before the send; its message id is filled in from whichever drain's effects
  publish it, in `retain_effect_projection`) and, for `receive_withdrawal_handled`, when read. Records go after a week
  or past 4,096, so small state also acts on a withdrawn message with no record.
- Share the account's `ML-DSA-44` seed with linked devices as kind 478 only through `src/client/account_pq_seed.rs`
  (mdk#4174, marmot#556), only in a post-quantum device group (`marmot_session::is_post_quantum_ciphersuite_id`); a classical one never carries it.
  A device sends it, pinned to the epoch whose tags it read, only to the active devices it linked whose leaf carries
  another `0x8011` key, only while its own leaf carries the key the seed derives and it holds the account's key itself,
  and repeats it starting after 60 seconds, backing off 4× to a day (mdk#5230); withdrawing an own 478 clears
  that recipient's repeat backoff immediately, while relay refusals (`NotSent` / `failed_app_messages`) and
  post-publish projection errors keep the exponential repeat deadline armed (deleting confirmed refused rows from
  `device_group_messages`).
  Accept one only from the slot the own entry names in `linked_by`,
  only when the seed derives that sender's current leaf key; the founder accepts none, and a refused or failed one is
  dropped, since the sender repeats it. Adopting writes the seed through `AccountHome::replace_pq_identity_seed` before
  the engine re-signs its `0x8011` proofs, which stales the old key's KeyPackages and leaves for the existing
  replacement and leaf-refresh upkeep. While the linker's leaf carries another key, for up to an hour after
  `linked_at`, issue and hand over no private KeyPackages; inbound kind 459 requests received while untagged or held
  are persisted in `private_key_package_deferred_requests` (migration 0281, scoped by device group, sender, and
  ciphersuite) and fulfilled once tagged and past the hold, including across reopen. The seed never reaches a log,
  error, audit record or backup.
- Hand private KeyPackages only inside the trusted device group (mdk#2628 item 3.4b, `src/client/private_key_packages.rs`).
  Read a request (459) or hand-off (460) only from that group, addressed to this device's slot, from another slot its
  roster lists, sent by a leaf whose device tag reads as that slot's, and keep a hand-off only if every KeyPackage is
  this account's, single-use, unexpired and tagged as that slot's (mdk#2628 D33, through 3.1d's tag reader; never a
  second one). Never publish one, and never fall back to a public KeyPackage when none is held. A KeyPackage this
  device has used is never kept again if a sibling hands it over again (mdk#2628 D42).
  Stash a sibling Welcome (461, mdk#2628 3.5b) only after a hand-off's checks, a relay list of one to 16 relay URLs
  distinct once parsed (`valid_sibling_welcome_relays`, which the sender's Add checks too), and a KeyPackage this
  device issued to its sender; join from the stash (migration 0160) in
  the maintenance pass, never in the synchronous dispatch, only while its carrier is still `Processed`, and drain the
  joins' events as a confirmed rejoin does. A refused or withdrawn 461 is dropped; one whose checks could not be read,
  or admitted but not stashed, fails the event's projection, which is retried. One into a chat still held active is
  held, never a rejoin offer (D72): its row keeps the chat's id, and a pass joins it, with no consent asked, only once
  that copy reads removed or unrecoverable. A held row goes only when its carrier is withdrawn, its KeyPackage is used
  or expired, the chat is forgotten or disbanded, or a full stash makes room for a new Welcome. A forget refuses only
  the carriers dated before it, so the same Welcome sent again afterwards joins, whether or not a pass held it first.
  Every call that can store or retire a rejoin offer (ingest, the retry, a confirmation, a decline, a join from the
  stash) tells the host which chats' offers changed, even when it fails after a join.
  Upkeep runs in the maintenance pass and serves siblings before asking for this device's own. Issue, hand over and
  ask for nothing until this device's own leaf reads as its slot: siblings would refuse it, and what it issued would
  be untagged.
- Send a sibling Welcome (mdk#2628 3.5b-2, `src/client/private_key_packages.rs`) only once the engine owes it, after its
  Add's Commit confirmed, as a 461 in the trusted device group while this device's leaf there is tagged: right after the
  Add and in each maintenance pass. The shared sender checks the exact device group's epoch-gap hold directly
  without scanning unrelated chats; a device-group read error defers it, and missing transport readiness leaves it owed.
  Pin each 461 to the device group's epoch and branch (`EpochPin`) whose tag was read
  (`send_device_group_event_at`), so the engine sends it there or refuses it (`AppMessageEpochUnsettled`,
  `AppMessageEpochMismatch`) before anything is encrypted, and never queues it; a refused one clears its carrier at once,
  marks `device_group_work_changed` (and arms a prompt retry on `AppMessageEpochMismatch`), stays owed, and the pass
  stops there. `device_group_due` includes sendable outbound sibling Welcomes via a strictly read-only peek
  (`peek_owed_sibling_welcomes`, respecting epoch-gap holds and in-flight carriers). Record the 461's app event id on
  the Welcome before the send. A drain that reports that 461 published marks it delivered
  (`settle_sibling_welcome_carriers`, from `retain_effect_projection`); settlement locates carried rows independently of
  new-send eligibility, so a source chat held by convergence, hydration, or a pending Commit still records its exact
  carrier's outcome without starting a new delivery; one that reports it failed, or a send that errs, leaves it owed
  for the next pass, while an all-relays-refused `Ok(false)` send backs off exponentially (`60 s -> 4 m -> 16 m -> 1 h`)
  rather than retrying every 15 s. Each carrier stays in the in-flight set until its carrier lookup and settlement
  succeed (`settle_sibling_welcome_carriers` adds every batch carrier before the fallible lookup so post-restart resumed
  fanouts stay protected across lookup failures, and removes unmatched and settled carriers once lookup and settlement
  succeed) or until the direct send caller handles `Ok(false)` (retaining the marker if clearing the stored carrier
  fails so retained refusal bookkeeping replays) or `Err` (always removing the marker so a pre-publication error cannot
  strand the Welcome), and refusal backoff is recorded once by whichever path clears the stored carrier. A carrier
  absent from that set still keeps its Welcome association while its durable
  fanout has outstanding targets; only one with no outstanding fanout is cleared for another send. Never send a
  delivered one again before D100's heartbeat boundary. `sibling_welcome_resends` owns one timing row per original
  Welcome: the latest carrier's immutable first actual accepted-publication time and prepared-carrier high-water.
  Reuse the existing 32-row retirement keyset walk to check repair. Only D35 counted heartbeat `last_active_at` for
  the current roster entry's slot and `linked_at`, at least 600 seconds after that publication time, qualifies.
  First sighting, arbitrary DG traffic and old-incarnation activity never qualify. A carrier with unknown acceptance
  time is not repaired. There is no D90/D91 per-message source-proof journal, alias recovery, local ordering clock or
  upgrade epoch cutoff. Each newly accepted carrier requires a sufficiently later heartbeat; cadence/skew remain
  best-effort limits.
  Due work reuses the engine-owned Welcome/ref/expiry/origin, consumes no KeyPackage and makes no Add or history offer.
  A current matching Update/Commit target leaf suppresses repair; the Add's tagged KeyPackage leaf alone does not.
  Reserve the actual generated carrier timestamp and engine carrier association together before handoff, using the
  row's prepared-carrier high-water; a backward clock holds new preparation, while an unexposed exact retry remains
  safe. Settlement runs before accepted-fanout projection ACK, so storage failure stays replayable. The Add spends
  its handed KeyPackage whatever happens to it: a refused or failed Add, or a queued one the drain refuses, never hands
  it back. The one exception is `SiblingAddUnsettled`, an Add that forwards its copy's invitation refused instead of
  queued (mdk#3546): the engine answers it before staging or queueing anything, so the exact claimed KeyPackage goes
  back (`return_received_private_key_package`).
- Add a newly linked device to chats (mdk#2628 3.5c, D70, `src/client/linked_device_chats.rs`) only from the device that
  approved its link, once that link is decided made, for `LINK_CHAT_ADD_SECS`, and only while the roster lists the
  device as active, linked by this device, with "add to all my chats" on, and this device has recorded no removal of its
  slot (`device_removals`) nor applied a roster state that held the slot as `removed` (`held_as_removed`, while it keeps
  that record's key). Other devices add it only through gap filling (3.5e), which holds off while this device is active
  (mdk#3537, next bullet). This pass sends no gap-fill claim (kind 458); it passes over a chat while another linked
  device holds a live claim for the new device there, whatever its slot (`approver_claim_wait`, ignoring this device's
  own claims); this device's own gap filling defers to it the same way, through that one helper, as when siblings took
  over while this device was away. Read the chats anew on each maintenance pass, in chat-list order; a chat holds the
  device when a leaf of this account carries its tag or its tag signature key. Pass over a chat while this device's commit there is queued, in flight or settling (`group_quiet`), so no Add is
  doubled. Check the Add with the engine's read-only `sibling_add_refusal` against the KeyPackage
  `next_private_key_package_for_chat` selects from compatible private stock before taking that exact record,
  so a chat that would refuse never spends one and a changed stock preference never spends another allocation.
  Each pass shares one issuer-filtered received-stock batch and authenticates its metadata once. Cache only
  time-independent capability matches by the engine's complete `KeyPackageRequirements` and signed advertisement
  class; use the current clock for ordering/expiry and full engine admission before exact claim. Refresh a batch
  when its trusted device-group pin changes or a hand-off commits genuinely new stock, including through a pending
  native projection retry. Failed/duplicate inserts do not advance the memory-only received-stock generation.
  Never retain a selection context across maintenance passes.
  A failed Add makes the chat wait before its next one (`client/sibling_add_retries.rs`): 60 s, doubling to at most a
  day, until an Add succeeds. This pass and gap filling share the waits, so neither takes over retries the other holds
  back. The sibling keeps at most 300 private KeyPackages for this device and ciphersuite, each for 30 days, and never
  learns that one was spent, so a chat whose relays refuse every Commit must not use them up. Memory-only; a restart forgets the waits.
  `chats_closed_to_linked_devices` lists the chats that take no same-account Add at all, each with its reason, and
  the kind 477 inventory carries their count as `closed`. Add at most
  `LINK_CHAT_ADDS_PER_PASS` chats a pass.
- Report post-link chat progress from the direct Add scan through `client/link_chat_progress.rs`. Send kind 477 only
  after a complete scan. Bind its inventory to the original confirmed KeyPackageRef. On the receiver, match complete
  inventories against joined local chats and announce changes through `DeviceLinkChanged`. A published Add, Welcome,
  or history delivery cannot establish the new device's local membership.
- Fill missing sibling chat memberships in `client/sibling_chat_gaps.rs` (mdk#2628 3.5e, D82–D84), through
  kind-458 advisory claims and the existing private Add path. Claim content must match its canonical bytes; a leaving
  device neither claims nor suppresses another claimant. Claims are transient, expire from their original event time
  after ten minutes, and never authorize an Add; replay cannot extend one. A live own claim delays another local
  attempt after a terminal Add failure until that same expiry, and the shared wait above may hold it longer; restart
  can forget both. Only changed/due chats load their
  MLS trees: compare effective target keys/exclusions, each target's `linked_by` and `linked_at`, pending-setting
  readiness and claimant eligibility with the last actually scheduled inputs. A blocked sender does not consume changes; routine busy/ready cycles and device-group commits do not
  invalidate all chats. Preserve live claims and stock waiters for roster-eligible targets during a local settings
  hold. Receive and keep a sibling's authenticated claim for any linked, tagged roster target (`claim_target_is_valid`)
  even while a local admission hold, such as this device's own link still pending, excludes the target here; use only ready targets for scheduling fingerprints, new Adds and stock requests. Isolate settings-readiness
  and stock read errors per target, report the error and retry the chat while healthy siblings progress.
  Check chat quiet again before each target claim; keep original-expiry claims when readiness
  changes during publication. With no eligible target, clear pending work without enumerating chats. Hydration
  recovery wakes the recovered chat, and a hand-off wakes the chats waiting on that sibling's stock. Use the shared current-link/removal
  exclusion helper. Active and inactive siblings remain eligible with the old-chat setting on. Select compatible
  private stock before the claim and again afterward, reusing the direct burst's pass-local selection context;
  record the second selection as attempted immediately before atomically taking that exact record for the Add.
  Missing compatible stock waits without public fallback. Held stock meets the refill need only while it can serve
  the chats waiting on that sibling: a waiting chat with no compatible held stock keeps the request due, at the
  existing hourly pace, when the sibling is a ready target and its device-group leaf advertises the chat's
  requirements (engine `sibling_leaf_supports`, mdk#2883). Never ask a sibling whose leaf lacks them on that chat's
  behalf.
  Share `LINK_CHAT_ADDS_PER_PASS` with the direct post-link burst. The engine rechecks sibling presence at actual
  direct/queued preparation.
  Leave a newly linked target to its approver while that approver is active (mdk#3537, `approver_hold_until`): the
  approver's direct pass claims nothing, so a sibling's Add could fork the chat. This narrows, not closes, the race:
  claim delivery timing at the hand-off edges and devices from before this rule can still race. On a device other than the target's
  roster `linked_by`, skip the target in a chat holding a leaf of that approver (`approver_in_chat`, the tag-or-tag-key
  check), with no claim or stock spend, while that approver is Active or Inactive in the roster, the target's roster
  `linked_at` is less than `LINK_CHAT_ADD_SECS` old, and the approver's last activity, the newer of its counted
  heartbeat (`sibling_last_active`) and that `linked_at`, is less than `APPROVER_ACTIVE_SECS` (two maximum jittered
  heartbeat intervals, 150 minutes)
  old. Keep one deadline per held target (`approver_holds`) instead of scheduling its chats; when it passes, recompute
  the hold once: a newer heartbeat pushes it back, otherwise rescan every chat, as a roster change does. Devices from
  before this rule gap-fill at once. Stated limit: an approver that keeps sending heartbeats while its pass makes no
  progress holds its siblings back for up to `LINK_CHAT_ADD_SECS`.
  A chat holding a sibling only by unused Add leaves whose KeyPackages expired (engine `own_device_leaves`) is a
  copy the sibling cannot open (mdk#3042). Retire those leaves only after a heartbeat from the sibling dated past
  that expiry and another dated at least `UNUSED_ADD_ACTIVITY_SECS` later have counted, from the claimant under its
  live claim, with one same-account Remove that spends no stock and counts against the pass budget; gap filling
  then adds the sibling under a fresh claim. Any leaf of the sibling that updated or committed keeps the chat
  present. While the wait runs, keep the gap's live claims and stock waiters: another device may have finished its
  wait first. A chat refusing sibling Adds only for `AccountLeaves` still retires, since the Remove frees the place;
  the Add after it runs its own refusal check. Keep the wait memory-only; a restart or a changed expiry starts it
  again.
- Coordinate trusted device-group sibling chat healing (`kind 479`, `mdk#5252`, `marmot#574` v1) in
  `client/sibling_recovery.rs`. Manual resync (`request_sibling_chat_resync`), pre-grant confirm/cancel
  (`confirm_sibling_chat_resync` / `cancel_sibling_chat_resync`), the `Unrecoverable` fast-path, and Phase 2 automatic
  pull-on-`NeedsDeepRepair` (armed only after `account_recovery_epoch_gaps` parks as `NeedsDeepRepair` plus a durable
  randomized 30–180 s jitter surfaced via `worker_due.rs`, bounded to `MAX_AUTOMATIC_EPISODES = 2` per
  `(group_id, stalled_epoch, local_state_token)` with zero restart rearm and disabled under `CursorPersistence::Frozen`
  / `MaintenancePasses::Frozen`) broadcast a read-only `Probe` binding a durable probe-time baseline (never reset on
  grant signing or restart; invalidated on any intervening same-epoch local chat send or local group mutation), settle
  responses (4 s after the first corroborated reply, up to 20 s max, ranking
  `(corroborated > uncorroborated, highest epoch, lowest DeviceSlotId)`, with `already_converged` winning unless a
  corroborated sibling is strictly ahead of the probed epoch and stopping Phase 2 automatic probing cleanly), enforce
  **pre-grant consent** (`AwaitingGrantConfirmation`) before signing or sending `grant` on usable copies whenever
  uncorroborated, `offer.epoch <= probe.epoch`, baseline changed, probe-time/post-probe local sends or authored group
  mutations exist, or superseding an expired retained-signer grant, durably persist one self-signed `Grant` before
  sending (crash-resumable across engine/app write boundary; `cancel_sibling_chat_resync` records cancellation while
  retaining private KeyPackages/signers until `Lifetime.not_after`), enforce BOTH a durable 600 s per-`(group, target)`
  coordinator Commit cooldown (waived on `TerminallyInvalidated` branch loss independently of `delta_history_queued`)
  AND a durable rolling-window per-group Commit rate cap (`sibling_recovery_group_commits`) plus durable coordinator
  `(probe, offer)` context and silent durable refusal across restart/replay, deliver `kind 479` `RecoveryWelcome` with
  Policy A Blossom ratchet-tree upload/fetch and heartbeat-driven resends (`>= 600 s`), verify durable device-group
  carrier state on reopen/confirmation (retiring withdrawn carriers delivery-only while keeping keys for valid resends),
  reconcile `matching_welcome_observed` on terminal external-tree failure when zero viable deliveries survive, queue
  scoped delta `KIND_HISTORY_DELIVERY` starting just before the stuck device's probed epoch (or from epoch 0 when an
  `Unrecoverable` probe sends `epoch: null`) once `RecoverMembers` confirms (when `group_id.len() <= 256`,
  `bring_history`, and `history_key` hold), preserve pre-existing `SIBLING_RECOVERY_FORK_UNDELIVERED_REASON` markers on
  disk with zero automatic per-message missing verdicts, and fall back to `#2672` NIP-59 (`kind 1159`) for
  `Unrecoverable` copies when no healthy sibling heals the group. Ordinary `kind 461` sibling Welcomes stay 100%
  D72-locked.

## Heartbeats and inactivity

- Heartbeats (mdk#2628 item 3.6, D35) live in `src/client/device_heartbeats.rs`. Send one only from the trusted
  device group, once this device's own leaf reads as its slot, at most once an hour. Record the sent time only once the
  send returns that it went out (published, unresolved or queued), and leave the record alone when it reached no one
  or failed, so a crash mid-send costs at most one extra heartbeat, never an hour's silence. Count one only when the sending leaf's tag reads as a
  sibling in the tree this device holds when it reads it (one from an earlier epoch counts for no device), never read
  its content, and date it `min(created_at, now)`. Judge `inactive` locally for the Devices screen; never write the
  roster's `inactive` status from it.
- Marking and removing inactive siblings (mdk#2628 item 3.6b-2) live in `src/client/device_inactivity.rs`, on their own
  clock. Act only on a pass that finds this device caught up: `group_quiet`, recoverable, no epoch gap open at the
  current epoch, and `group_history_proved` (ledger debt per required relay up to its live tail, parked spans included;
  never `recovery_unit_debt` or the runner's in-memory catching-up flag). Mark and clear with status-only
  `edit_device_roster_entry` edits (`rename_id` unchanged). Remove with `commit_device_removal` and never write a
  `device_removals` row: that row is permanent and re-committed after a lost fork, while D94 re-decides. At most one
  Commit per pass. The stall flag on `DeviceLinkSnapshot` changes hosts hear about only through the pairing drive's view
  comparison.
