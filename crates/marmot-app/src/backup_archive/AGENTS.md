# AGENTS.md - crates/marmot-app/src/backup_archive

Recovery words, backup writer pass, manual backup restore, and backup test ownership (`src/backup_archive.rs`,
`src/client/backups.rs`, `src/client/backup_writer.rs`, `src/client/backup_restore.rs`). For crate-wide invariants,
global safety rules, Tier 1 approval gates, and verification reconciliation see [`../../AGENTS.md`](../../AGENTS.md).
See also [`../client/device_group/AGENTS.md`](../client/device_group/AGENTS.md) and
[`../history_bundle/AGENTS.md`](../history_bundle/AGENTS.md). Module paths below are relative to `crates/marmot-app/`.

## Rules

- Recovery words for backups (`src/client/backups.rs`, mdk#2628 4.4a) live only in `Backups::words`
  as zeroized entropy, until confirmed or cancelled: never write or log the words, their entropy or the private half.
  A device that trusts no device group keeps only the key's public half (`backup_recovery_key`), and
  `create_device_group` founds the roster with it and this device writing; trusting any device group, founded or
  joined, forgets it in the trust write (`trust_device_group`), so a device that joins one leaves the group's backups
  as they are. Confirm and turn-off settle an unsettled creation first (`reconcile_device_groups`), so a creation whose
  trust write failed takes the change in its roster rather than in the kept key. In a device group, write the roster's account entry only through the runtime's
  `edit_roster_account_entry` (`ReplaceAccountEntry`, a compare-and-set over the entry this device read), and only
  while the device group takes a commit from this device. That gate stays closed while a re-issue is owed, so neither
  action answers "nothing to send" while a change of this device's may still land. Never send a backup change again
  from here, and never store what became of one (D75): the engine's re-issue and the runtime's retry are the only
  paths that commit one again, and a change whose re-issue is refused stays lost. `backup_settings` reads the roster's
  account entry as it is now, so the user sees a lost change and can make it again. The backup spec leaves the rest
  of a device's own handling local; MDK's is this. A confirm refused as `device_group_busy` (the group can't take
  the commit, its entry changed, or the engine would only queue the send: `AccountEntryUnsettled`), or failing with
  any other error, keeps the words in memory for another try with the same words from a fresh read, which finds their
  key in place if the commit went out after all; a cancel or a restart drops them, and the user starts again with new
  words. A turn-off refused as `device_group_busy` changes nothing. An
  update this device committed ends when its publication fails and the engine discards it, when branch selection
  drops it onto another account entry (its re-issue is a conflict, so it is refused at the drop), or once branch
  selection can no longer drop it. Until its publication has an outcome, and from a drop until its re-issue is
  committed or refused, the gate answers another change with `device_group_busy`.
- Write backups only through the backup pass (`src/client/backup_writer.rs`, mdk#2628 4.4b, D71, D79): prepared and
  finished on the worker, run off it on the media lane. A backup counts only once a relay accepts a pointer listing it;
  never treat an upload or a sent pointer as done. Record each blob in the ledger (`backup_run_blobs`) before its
  upload, and condemn a dropped backup's blobs before the pointer that drops it goes out. Delete a condemned blob only
  while the pointer fetched in that same pass, with every requested relay answering in full, lists no backup it belongs to,
  and only blobs condemned under the pass's own key; forget other keys' rows on a due pass. Re-check the writer and key on the worker before signing
  the pointer, and bound replacement pointer timestamps (including the persisted replaceable-record floor) against excessive future skew. Take over only through `edit_roster_account_entry` over the entry read, never resent from here (D75).
  The archive key lives only in the pass: never store or log it, the words or a blob's contents.
  Worker background admission is memory-only and defaults closed: Wi-Fi AND charging must be reported before
  `prepare_backup_pass`, including cleanup/retry passes. An admitted whole pass still runs and settles after false;
  do not interrupt its blobs or bypass the gate through generic maintenance/shared media completion. Replacement
  workers read the runtime-wide latest facts; only a new runtime defaults closed. Report through the retained shared
  watch before workers exist. Only enabled workers subscribe to changes. The finite due-pass wait joins one admitted
  flight or tries existing admission once, waits outside the serialized command lane, and signals after finish, permit
  return and flight clear. Its admission reply waits behind queued worker work, including startup catch-up, without
  the local-command response timeout; the host owns its wait budget. The completion sender stays worker-owned, never in detached HTTP work; stop closes
  pending waits. Caller cancellation detaches without cancelling a pass. FinishedAttempt is not publication success.
  This gate does not apply to manual restore or redefine lower-level AppClient APIs.
- Manual backup restore (`src/client/backup_restore.rs`, mdk#2628 4.4c, D93) owns one ephemeral account-worker job.
  Never drive `BackupPass` from its manual dispatcher: that pass deletes and publishes. Use the shared read-only
  pointer discovery and bounded media credits; retain the credit through serialized completion. Check the actual
  selected own signature-key member at content preparation and application, fail closed on unreadable/removed/DG
  state, and create no group/route/membership from catalog metadata. Hydrate only existing indexed candidates, never
  an account-wide barrier. Preserve global archive ordinals before membership/expiry filtering. Incomplete pointer
  discovery never prunes the private catalog; a positive partial view stays Partial and absence stays Unavailable.
  Dispatch waiting restore work after the shared media completion returns its permit.
  Import through the shared plaintext-history validator and its atomic content/key/provenance/projection boundary;
  `HistoryImportProvenance::Backup` never invents a roster slot. Keep the optional small-state archive unused. Words,
  entropy and archive keys stay zeroizing and job-local, drop on cancel/close/terminal completion, and never persist
  for automatic retry. The restore watch carries only aggregate status and availability wakeups after retained
  projection; a real later join can expose a cached hint, never an automatic join. Core timeline provenance is batched;
  legacy `imported_from` stays sibling-only in core and foreign DTOs. Host wrappers expose the existing job/watch;
  closing a watch never cancels a job. Keep operation token parsing in the core codec and queued confirmation answers
  in their zeroizing guard; zeroizing ownership does not imply Debug redaction or managed-host-copy erasure.

## Test ownership

Background condition ownership extends `the_runtime_writes_a_due_backup`: durable pre-prepare ledger state proves
closed/default admission, held real PUT proves current-pass settlement after false, and same-runtime worker replacement retains
facts. A new runtime remains closed. The same held-PUT owner covers joining completion, detached caller cancellation,
serialized settlement after false, and worker-stop completion closure. The bounded host token codec owner lives in `client/backup_restore.rs`; wrappers own stale-token, watch-close,
DTO cache and C deep-free tests rather than duplicating history/crypto owners.
`a_due_backup_request_waits_through_startup` holds the real worker's startup FIFO and advances Tokio time past the local
admission bound only while startup is held; real held HTTP and settlement prove the caller remains attached afterward.

Manual restore owners are in `src/tests/device_group/backup_restore.rs` (the backup-writer test module's child):
current own-leaf admission before GET and serialized apply, cold indexed-chat hydration without loading unrelated chats,
incomplete pointer/catalog preservation, catalog reopen/later real join, partial prefix/manual retry,
and public worker media-capacity resumption/cancel/shutdown with real held HTTP responses. The ordinal/filter and redacted parser owners live in
`client/backup_restore.rs`; SQLite owns atomic import/key/provenance rollback and batched timeline/conversation source
hydration. Reuse existing archive-crypto, deletion/retention, unread, attachment and shared media-credit owners rather
than replaying those matrices here.
