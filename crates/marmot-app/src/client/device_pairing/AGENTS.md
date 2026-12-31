# AGENTS.md - crates/marmot-app/src/client/device_pairing

Device pairing protocol integration, host DTOs, live session handling, and sign-out interaction. For crate-wide
invariants, global safety rules, Tier 1 approval gates, and verification reconciliation see
[`../../../AGENTS.md`](../../../AGENTS.md), [`../AGENTS.md`](../AGENTS.md), and
[`../device_group/AGENTS.md`](../device_group/AGENTS.md). Module paths below are relative to `crates/marmot-app/`.

## Rules

- Keep device pairing (mdk#2628 item 3.3b) in `src/client/device_pairing.rs` (host DTOs) and
  `src/client/device_pairing/live.rs` (inert when the host turns `MarmotAppConfig::device_groups` off; on by default). The Welcome peeler opens each gift wrap to the account once and hands
  pairing rumors to the `PairingInbox`; the engine still sees them refused. Pairing secrets (the code, keys and session
  ids) live only in the in-memory `marmot-pairing` sessions: never persist them, and never log them, a slot or a label.
  An existing device answers no request whose slot the roster rejects or this device rejected itself, with or without a
  device group and whether or not the roster has the rejection yet (`rejected_sign_in_here`): the prompt is `Rejected`
  and offers no Link. Link refuses one rejected since the answer (`sign_in_rejected`), so a rejected slot never reaches
  a link or the founding roster's exclusion of the linked slot.
  A device adds a sibling only after both users confirmed the code and the new device's confirmation verified, through
  exactly the confirmed `KeyPackageRef`: a first link creates the device group, a later one sends one
  `SendIntent::LinkDevice` commit, sent through `runtime.send_with_audit_context` so the runtime releases its Welcome
  only once the commit is confirmed (never split the Welcome off for app delivery). On both paths the prompt stays
  `Linking` after the commit: `decide_device_links` is the one gate for every link in `device_links`, prompt or not
  (D40). The link's Add sets the new device's `tag_signature_key` to the leaf key it adds (`leaf_signature_key_hex`,
  marmot#521). A link is `Linked` once the new device's first commit from that leaf is on the selected branch
  (`made_device_links` lists its slot): the device group is `Stable` with
  no pending convergence input. It fails when its group was never made, when the quiet roster has not listed it as
  this device's link for a whole settlement window (`MarmotApp::settlement_quiescence_ms`, in milliseconds, whose
  override only test-policy builds read), or when that commit is still absent `LINK_DEADLINE_SECS` after the entry's
  `linked_at`. A decided link never changes, and a link whose approval still waits to be retried is not decided. A
  failed link ends its prompt as `LinkFailed` with a `CannotLink` cancel. Its Welcome, found by the `KeyPackageRef`
  recorded before the commit (`welcomes_for_key_package`), is withdrawn before the failure is recorded. While the
  Welcome's deadline may be ahead (before `linked_at` plus `WELCOME_WAIT_SECS`), a failure is recorded only once that
  withdrawal succeeds: until then the link stays pending and the next drive decides it again. From then on the runtime
  refuses the Welcome, so the failure is recorded and the removal does not wait for the withdrawal. Never rely on a Welcome id written after the commit, which a crash can lose. Welcome publishers (startup
  recovery, a maintenance pass, a fanout retry) run before the gate and whether or not device groups are on, so the
  gate never guards delivery: both link paths pass the new device's wait end (`Approval::wait_ends`) to the engine as
  the Welcome's `deliver_until`, and the runtime's publish check refuses it from then on. While the roster
  lists the device as this device's link, it also removes its entry, and its leaf if the engine's tree still has one, in
  one `SendIntent::UnlinkDevice` commit; never decide the leaf from the stored member list, which a staged removal has
  already changed. A withdrawal that fails never holds the removal back. A link refused as
  `LinkDeviceUnsettled` made no commit, even while another commit resolves. Publish an undelivered Welcome again every
  few seconds until the new device's Welcome wait ends; neither its publication nor its delivery decides a link.
  `drive_unpublished_welcome_delivery`, which pairing awaits for a first link's founding Welcome, returns a
  `#[must_use]` `WelcomeDelivery`; a later link's commit Welcome is released by the confirming pass and runs as a
  detached wave, which a redelivery leaves alone while it holds that Welcome. Chat creation
  goes on either way, as the Welcome stays owed. Prompt ids are random, so an id a host kept from before a reopen names no prompt. The engine
  refuses a link or an unlink with `LinkDeviceUnsettled` rather than queue it; retry a link on each drive until a
  minute before the new device's Welcome wait ends, counted from when the new device sent its confirmation, never
  attempt it after that, and cancel it as `LinkFailed`. The existing device's confirmation names
  `own_signature_key_for_ciphersuite` for the device group's ciphersuite (matching the confirmed KeyPackage's
  ciphersuite when founding a new device group, or the existing trusted device group's ciphersuite),
  its leaf key in the device group, and the new device records it with the link (`record_confirmed_device_link`).
  Ending the new device's wait (cancel, a withdrawn link, timeout) withdraws the engine's expectation first and keeps
  the wait until that succeeds, retrying on each drive. Cancelling a Welcome wait (live or surviving post-restart)
  persists `<account_dir>/.device-link-cancel.json` (`0o600`, atomic rename) before withdrawal and reconciles it on
  every open (eager, deferred, and `Frozen`), `end_welcome_waits`, and Welcome `ingest_delivery` without rolling back
  an already-admitted join. Record each link in `device_links` before its commit, so a
  crash cannot lose it. The new device records a `device_group_joins` row before it trusts the group it joined, nudges
  its first commit there (`set_device_tag_key`) on each drive rather than waiting for maintenance, and drops the row
  once that commit landed. Removed from the device group, it forgets its copy (`forget_group_local`). The roster the
  removal left decides how: a failed link's undo leaves the slot no entry and no rejected slot, so it shows
  `Ended { LinkFailed }`; any other removal, from a group it founded or from a roster it can't read (a failed read
  included), unlinks it (D67). Whether it joined rather than founded the group comes from its trusted record's
  `Linked` trust; a group it trusts because a move into it was made (the record carries the move's KeyPackage) is left
  by ordinary unlinking (3.7d). Never decide either from the `device_group_joins` row: one catch-up can apply the
  first commit and the removal, and the row is gone once that commit lands, before a late undo can arrive (mdk#3011).
  Every ingest notes the removal as it applies it (`note_device_group_removal` in `retain_effect_projection`): it sets
  the stop flag and the account's publish stop, then `mark_account_unlinked` writes `unlinked` and `signed_out`, and
  the copy is forgotten only once that mark lands, so a failed mark is made again at the next open.
  Every publisher `relay_client_for_account_id` hands out refuses to publish once the publish stop is set
  or the record says unlinked, so nothing goes out whichever path a publish comes from; build account publishers only
  through it (`clippy.toml` bans the other ways). They also send no event over a relay's known limit
  (`transport_nostr::KnownLimitPublishClient`, mdk#2334). The engine stores a removal before the app marks it, so before it
  hands out the first publisher for an account in a process, it looks once for a stored removal no record shows (a crash
  between the two) and stops the account; only a client can tell an unlink from a failed link, so its open decides and
  lifts the stop for a failed link (`lift_failed_link_publish_stop`). The stop is in memory and otherwise cleared only
  when the account is removed. Admission stops taking input once the flag is set; the pairing drive notes a removal
  before it sends anything; the worker stops right after an ingest that unlinked it (startup and maintenance catch-ups,
  admission turns, deliveries), and the runtime then deactivates the account, making the mark again in the write that
  signs it out, and only then sends `DeviceUnlinked`, so a host that wipes and signs in again on hearing it never meets
  that deactivation. `MarmotApp::client`, `sign_in_account`, `run_due_maintenance`, both logins, a
  key import and both onboarding starts refuse an unlinked account, before anything is written or sent;
  `sign_out_and_wipe` of one skips leaving chats and deleting the slot. Signing out through siblings
  (`client/sign_out.rs`, D67(2)) is only `sign_out_and_wipe`'s: it holds a `SigningOut` mark on the app from before
  any step until the wipe returns or is dropped. While it is set the removal note does nothing (a device removed while
  signing out is not unlinked and is told nothing), the pairing drive does not run and push token gossip stops. Once
  the removal is stored (`removed_while_signing_out`), `hold_removed_sign_out_publishing` sets the account's publish
  stop, so every publish path is refused at one point. The stop stays set: a leave's send and the slot's deletion pass
  it only inside `SignOutStepPermit::run`, a task-local scoped to that step's own future, so a spawned task or a future
  polled beside it is still refused. Never lift the stop for a step. No maintenance pass runs then, and leaves drain no
  push token removal. Keep the removed device-group copy until the wipe: a sign-out that is cancelled or fails then
  leaves the removal, still held back, for the next pairing drive to note as an unlink. Each
  step runs as a worker command so deliveries settle between steps: commit the own entry as `leaving` through
  `edit_device_roster_entry`, then, once it reads `leaving` on a stable device group with no convergence input left,
  name the chats a sibling takes this device out of (they require 0x800d, the own leaf's tag reads as its slot and
  another leaf's as a listed device that is not `leaving`). One deadline, polled first, bounds all of these steps,
  the worker's start included: wait on nothing outside it and take no answer after it. Reconcile and stage 0 share
  `account_worker_eligible` for admission. Admission is not ordinary command permission: unfinished onboarding may
  run setup traffic but return typed `OnboardingRequired` to the sibling request. That refusal and excluded accounts
  sign out on their own immediately; other eligible acquisition errors and unreadable eligibility retry within the
  deadline. Runtime shutdown interrupts the wait and reports siblings
  not reached, without waiting for the deadline (mdk#2839). Never leave the device group
  itself: the account is its only admin. A sibling decides a `leaving` device's removal (`decide_leaving_siblings`)
  only on a stable device group with no pending convergence input, after its own random delay of up to 30 seconds,
  and records it as a user's removal would be, so the removal path carries it out. A later link's Welcome into that
  group is a
  first join, held by the engine to the link rather than to the forget's date. A new device never starts a link by a
  KeyPackage it already joined by (`last_consumed_key_package_ref`): the link binds its Welcome by KeyPackage alone, so
  a used one would also admit the Welcome that installed the forgotten copy. The start waits for the replacement's
  publication (`key_package_not_published`). Each drive ends by comparing linking as hosts read it with
  `DevicePairing::last_view` and sets `device_link_changed` when it differs; the client opens with that flag set, and
  the same two seams as `linked_devices_changed` drain it into `DeviceLinkChanged`.

## Verification notes

- Device pairing tests live in `src/tests/device_pairing.rs` and `src/tests/device_pairing/` (box deep shared futures via
  `crate::client::boxed` per [`../../../tests/AGENTS.md`](../../../tests/AGENTS.md)).
- Pairing changes affecting formal pairing claims also require checking `formal/pairing/` per
  [`.agents/land-change.md`](../../../../../.agents/land-change.md).
