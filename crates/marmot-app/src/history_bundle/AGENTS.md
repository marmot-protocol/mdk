# AGENTS.md - crates/marmot-app/src/history_bundle

Sealed chat history bundles, sibling history deliveries, `ReInit` continuity across history and backups, and imported
history presentation (`src/history_bundle.rs`, `src/history_delivery.rs`, `src/client/chat_history.rs`,
`src/client/history_delivery.rs`, `src/client/history_imports.rs`). For crate-wide invariants, global safety rules,
Tier 1 approval gates, and verification reconciliation see [`../../AGENTS.md`](../../AGENTS.md). See also
[`../client/device_group/AGENTS.md`](../client/device_group/AGENTS.md) and
[`../backup_archive/AGENTS.md`](../backup_archive/AGENTS.md). Module paths below are relative to `crates/marmot-app/`.

## Rules

- Send a chat's history to a sibling only as sealed history deliveries (mdk#2628 4.2b and 4.2c, D76, D77,
  `src/history_delivery.rs` for the format, `src/client/history_delivery.rs` for both sides). Only the adder sends: the engine records each
  sibling an own confirmed Commit adds (`SiblingAddStorage`), and maintenance owes each its chat's history
  (`owe_added_siblings_history`) before sending anything, never from another trigger. Whether the sibling asks for
  history and carries a history key is read at send time; a history that cannot be sent is forgotten. Record each
  delivery's chat and receiver by app event id before its send, so a withdrawal or a later terminal publish failure
  (`history_delivery_failed`, from the retained failed-message bookkeeping) owes the history again via
  `storage_sqlite::SqliteAppStorage::owe_history_delivery_again_if_unexpired` unless its retention window has already
  passed (in which case withdrawal or terminal failure forgets the expired owed row instead of restoring it, and
  consumes the send mapping atomically, with Blossom retry backoff updated inside the same transaction); keep it owed until every delivery reached a relay. All history-delivery
  expiry decisions (counting, send/upload pre-publish checks, per-carrier checks before each multi-bundle handoff in
  `send_history_delivery`, withdrawal/failure re-owing, and maintenance cleanup) share `storage-sqlite`'s retention
  helpers (`HISTORY_DELIVERY_RETENTION_SECS`, `history_delivery_is_expired`, `history_delivery_expires_at`).
  Maintenance retention cleanup (`expire_history_deliveries_keeping_sends`) preserves `history_delivery_sends`
  mappings for still-retrying, queued, or unacknowledged terminal-failure carriers until they settle. Terminal 0-ack
  `kind:473` publish failures keep their durable `OutboundFanout` (`OutboundApplicationMessage::await_failure_projection`
  / `FanoutRetirement::AwaitFailureProjection`) until `project_retained_bookkeeping` handles `history_delivery_failed`
  and retires it via `acknowledge_failed_app_messages`, so a crash or storage error cannot drop a failed-send retry
  across restart; pre-change persisted history fanouts missing `await_failure_projection` are upgraded in place via
  `history_delivery_sends` during account open (scoped to device groups when `history_delivery_sends` is non-empty so
  unreadable ordinary-chat fanouts preserve per-group quarantine, while propagating storage/write errors). Detached
  `HistoryUpload` jobs check expiry/cancellation before each bundle upload (cancelling in-flight requests once expiry
  is observed) and stay counted in `pending_post_link_sender_work` until cancelled or finished. Seal only the bundle's key and hash, to the receiver's history key, with
  `delivery_context` binding the purpose, both slots and the chat. Read a delivery only in the trusted device group,
  addressed to this device, from a sibling through `ensure_sent_by`, and refuse one that does not open rather than
  park it. Import through 4.2a's `import_history_bundle`, never another path; park a delivery whose chat this device
  does not hold yet. Keep the inline budget (`INLINE_BUNDLE_MAX_PLAINTEXT`) inside the 32,768-byte content limit for
  a 256-byte chat id. A history that needs more than `MAX_INLINE_BUNDLES`, or holds an event too large for one, goes
  through Blossom as a whole, never mixed: upload its newest `MAX_BLOSSOM_BUNDLES` bundles off the worker
  (`HistoryUpload`, dispatched by `dispatch_history_blobs` on the media executor), each to the first of the chat's
  Blossom endpoints that takes it, keeping bundle keys only in memory; send its deliveries, each naming its server,
  only once every blob is uploaded. A receiver parks a Blossom delivery (refusing one whose chat could carry no
  history, as `history_chat` does) and fetches the blob off the worker once it holds the chat (`HistoryFetch`), through the dial-safe Blossom transport, bounded by the largest bundle
  ciphertext; a failed upload, send or fetch waits and tries again, and a row that fails to prepare waits alone
  rather than block the rest. A chat with no Blossom endpoint forgets such a history. Only a refusal drops a
  received delivery: any other error fails the projection so it is read again.
- Carry `ReInit` continuity through history and backups (mdk#3976): a predecessor's history travels as its own
  version-2 bundles carrying the `ReInit` links to the delivered chat, and a backup index lists the links between its
  chats only as version 2; both stay version 1, byte for byte, without links. An import checks the last link against
  the held chat's MLS `reinit_origin`, imports rows into a held predecessor only through a link this device already
  holds, and creates the others' hidden predecessors in the transaction that imports their rows
  (`import_account_app_events`), never the protocol lineage table. Restore follows this device's links before the
  index's. Never flatten a predecessor's rows into the successor's bundles: epochs restart across a `ReInit`.
- Show imported history only as facts (mdk#2628 4.2d, D78, `src/client/history_imports.rs`). A row's source device
  comes from storage (`imported_from`), its name resolved at read time from the TEMP `device_labels` table: give
  storage the roster's names (`refresh_device_labels`) wherever `LinkedDevicesChanged` is drained, and before an
  import while `linked_devices_changed` or a label refresh is pending (a new connection starts with none), never store them; never at
  client open, which must not hydrate the device group; `linked_devices` gives them too, for hosts with no worker.
  Failed roster reads or label writes retain only client-local refresh work, retried at each device-group seam and
  before an import until storage accepts the labels. Failed retries are quiet. A successful deferred refresh
  restores the existing `LinkedDevicesChanged` row-refresh cue, even if the latest import answer did not change;
  refresh before draining that cue, so the same seam announces it. Already-fresh passes do nothing.
  `chat_history_imports` lists held chats only, from parked deliveries and the latest import.
  `ChatHistoryImportsChanged` follows the answer, never a list of sources: storage's TEMP triggers count every change
  to what it reads (`app_event_imports`, cascades included; `history_deliveries_parked`; `device_labels`), and
  `take_chat_history_imports_changed` reads the answer again only when that count or the held chats moved, announcing
  only when it differs from the one last announced. Never add a flag for a new source; add its input to the count.
  Write labels only when they differ, so a refresh that changes nothing counts nothing. Drain it at the device-group
  seams, including after a history fetch completes.
