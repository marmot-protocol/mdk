# Local attachment bytes (C8-D1)

Use `attachment_local_assets` / `attachmentLocalAssets` for up to 64 original source
slots **in one group**, then `read_attachment_asset` / `readAttachmentAsset` for
bounded local bytes. These methods are additive; existing `download_media` retains
its behavior. Regenerate Swift/Kotlin sources and use the matching native libraries.

## Lookup

Build `AttachmentLocalTargetFfi` from the original timeline/history entry's
`message_id_hex`, `source_message_id_hex` and original `attachment_index` (including
rejected positions in albums). Do not use a reply row's identity for its target media.
Use attachment-history discovery when the original source identity is unavailable.

The result preserves target order, including duplicates. Each `AttachmentLocalAssetFfi`
has an optional opaque `reference` and `byte_count` of verified plaintext. A missing
reference means no readable retained bytes, including missing/in-flight/removed/expired
or obsolete sources; it is **not** a download failure, progress event or request to fetch.
An available empty file has a non-null reference and a zero byte count.

## Verified type

A sender controls an attachment's bytes, declared media type and file name, and every
group member passes the hash and decryption checks. So each available asset also carries
`verification` (`AttachmentVerificationFfi`), which MDK reads from the verified bytes'
own header when you look it up:

- **`kind`** (`AttachmentKindFfi`): what the bytes are by their signature (JPEG, PNG, GIF,
  WebP, HEIC, AVIF, MP4, M4A, MP3, Ogg, WAVE, PDF, plain text, ZIP, APK, executable, or
  unknown). Decode and present by `kind`, never by the declared type or the name.
- **`declaredMatch`**: `matches` (the declared type names the same family, or only
  `application/octet-stream`), `differs` (the bytes are another recognized kind: show
  `declaredMediaType` as what the sender said and `kind` as what it is), or `unrecognized`
  (the bytes match no known kind, or the sender's declaration could not be read back, when
  `declaredMediaType` is empty).
- **`openClass`**: `media` (an image, audio or video format the app shows itself),
  `document` (another app's viewer opens it: PDF, text, ZIP-based documents such as
  `.docx` or `.epub`), `archive` (an unarchiver opens it, `.zip`, `.7z`, `.tar.gz` and the
  like, and what it unpacks is not vouched for), or `runsCode` (it can run code, install
  software or change settings: programs, scripts, installers, Android packages, archives
  MDK saw holding an app bundle, and names such as `.command`, `.terminal`, `.webloc`,
  `.mobileconfig`, `.html` or a macro-capable Office name such as `.docm` or legacy
  `.doc`). MDK only ever raises an archive to `runsCode`, from what it saw in the
  archive's directory; it never claims an archive holds no app, because unarchivers do
  not all read an archive the same way. The class names the file, not a policy. Hosts
  follow [Hostile Content R6](../../docs/marmot-architecture/overview/hostile-content.md#r6-opening-an-attachment-elsewhere-is-explicit):
  `runsCode`, or a `differs` match, warns and then opens; no class is limited to Save.
- **`fileName`**: the name to give any file written from these bytes (a save or export),
  with the extension of `kind`. Handoff copies already use it.

Show a sender's name through the reference's `displayName` (path, control, bidirectional
and invisible characters removed, at most 128 bytes), never its raw `fileName`.
`download_media` results carry the same `verification` for the bytes they return.

Newly downloaded bodies are stored as encrypted files in the account directory's `media/`
folder, with their keys in the account database (mdk#2314); older bodies stay in the
database until a later migration. Reads behave the same for both. Exclude the account
directory, including `media/`, from iCloud and Android auto-backup: its keys are
device-bound, so a restored copy could not be read anyway.

The call reads only a bounded header of each available body (4 KiB, plus a ZIP's tail and
up to 256 KiB of its directory) and starts no download or engine worker. Automatic
acquisition defaults on in `NativeAutomatic` mode when the account runtime is running.
`HostManaged` starts denied until the host reports its network or, with the deprecated
calls, grants permission. Use the C8-D2 controls below
to observe transfers, remove local files, or change the durable per-account policy.
Local access is useful only when MDK has acquired/published the bytes. Coordinate client
adoption of those controls with the binding release (C9); publishing an MDK release alone
does not add that UI to a client. For host network/type policy, use the [host-managed contract](#host-managed-automatic-acquisition-0104) below.
The durable `automatic` flag remains an additional override; toggling it cancels active
automatic leases while preserving partials, explicit requests and retained files.

## Read and lifetime

Read by opaque reference and offset, with `limit` from 1 through 1,048,576 bytes. Each
`AttachmentLocalBytesFfi` contains `available` plus `bytes`. `available=true` with empty
bytes is EOF (offset at/beyond the end), including a zero-byte attachment. When available,
advance the offset by bytes actually returned. `available=false` means discard any
partially assembled result and refresh metadata. Never join chunks from different references.

References contain no URLs or decryption keys. Do not inspect or persist them. Reacquire
metadata after runtime reconstruction. Each read validates account/store identity and
current source visibility/expiry. Deletion, explicit removal and source replacement can
invalidate a reference between chunks. Leaving a group preserves retained history access.
Calls after shutdown fail rather than reopening databases. Hosts own decoding, layout,
plaintext buffer/export lifetime and removal of any downstream copies. Only the transient
Rust storage-read buffer is zeroized; MDK does not wipe plaintext copies delivered through
native bindings, including buffers released by the C free function.

```swift
let targets = [AttachmentLocalTargetFfi(
    messageIdHex: messageId, sourceMessageIdHex: sourceId, attachmentIndex: index)]
let assets = try await marmot.attachmentLocalAssets(
    accountRef: account, groupIdHex: group, targets: targets)
if let reference = assets[0].reference {
    let chunk = try await marmot.readAttachmentAsset(
        accountRef: account, reference: reference, offset: 0, limit: 65536)
    // Consume only when chunk.available. Read further chunks as needed.
}
```

```kotlin
val targets = listOf(AttachmentLocalTargetFfi(messageId, sourceId, index))
val assets = marmot.attachmentLocalAssets(account, group, targets)
assets[0].reference?.let { reference ->
    val chunk = marmot.readAttachmentAsset(account, reference, 0uL, 65536u)
    // Consume only when chunk.available. Read further chunks as needed.
}
```

C consumers use `marmot_attachment_local_assets` and `marmot_read_attachment_asset` off
the UI thread. Targets and strings are borrowed for the call. Returned list references
are owned by the list; copy a reference before freeing that list if it is needed later.
Deep-free results with `marmot_attachment_local_asset_list_free` and
`marmot_attachment_local_bytes_free`; both accept NULL. No pointers to database buffers
or filesystem paths cross the ABI.

Progress and controls are described below. C9 owns released-artifact integration and real-device measurements.

## Handoff leases

Some OS surfaces need a real plaintext file rather than offset reads: the Android package
installer, the share sheet, "open with", and iOS Quick Look. For those, call
`openAttachmentHandoff` with the same source slot as `attachmentLocalAssets`. MDK writes a
private copy and lends it under a lease; `null` means the attachment is not held locally,
and no download is started. Keep in-app display and playback on `readAttachmentAsset`.

- **The file.** `path` is `<account>/handoff/<lease>/<fileName>`, created owner-only.
  `fileName` is the attachment's own name made safe, with the extension of the kind its
  bytes are, never the sender's extension alone: a photo named `x.apk` is copied as
  `x.jpg`, a package named `cat.jpg` as `cat.apk`. Installers and share targets go by the
  extension. The record's `verification` says what the copy is; check its `openClass`
  before handing a copy to another app.
- **Releasing.** Call `releaseAttachmentHandoff(lease)` when the surface is done: when the
  installer or share activity returns on Android, or the controller is dismissed on iOS.
  Release is idempotent for unknown or already released leases. A malformed lease
  returns `InvalidMediaReference`, which no retry fixes. A copy that cannot be deleted
  returns `Io` and stays leased: retry the release. Do not use the path afterwards.
- **What else deletes it.** Account removal, and the account worker's next start in a new
  process, which removes copies no live lease holds. Suspending through
  `shutdown_and_close` refuses new handoffs but keeps existing copies, so a share in
  progress survives a suspend and resume. Removing the attachment does not revoke a lease.
- **Copying.** `control` reports copied bytes and cancels; a cancelled or failed copy
  leaves nothing. A copy the disk cannot hold beyond the policy's disk reserve fails with
  `StorageFull`. Each call makes a separate copy.
- **Cancelling.** Cancel a handoff only with `control.cancel()`. Do not cancel the
  coroutine or task awaiting `openAttachmentHandoff` (Kotlin `Job.cancel`, Swift
  `Task.cancel`): a call cancelled just as it completes can lose its result before your
  code sees the lease, and that copy then stays on disk until the account worker's next
  start in a new process deletes it. Call it from a scope you do not cancel, such as
  Kotlin's `withContext(NonCancellable)`, and cancel through `control` instead.
- **Exposing it.** On Android, serve the file through a `FileProvider` path for
  `accounts/*/handoff/` and grant read access with a content URI, never the raw path. On
  iOS, pass the file URL to `UIActivityViewController` or Quick Look. Exclude the account
  directory from iCloud and Android auto-backup, as for `media/`.

These copies are the only plaintext attachment files MDK writes. A release the host stops
waiting for still completes. C hosts use
`marmot_open_attachment_handoff`, `marmot_release_attachment_handoff`, and
`marmot_attachment_handoff_free` (which frees the record only, not the lease).

## Manage storage

A Manage storage screen reads what retained attachments hold on the device and removes them
in bulk. It works across both body layouts: media-store files, and older bodies still in the
account database.

- **Usage.** `attachmentStorageUsage` returns media-store bytes (a file shared by several
  attachments counted once), legacy database bytes, the retained attachment count, and the
  database's size and free pages. It reads no bodies.
- **Cache.** `cacheBytes` is the avatar and group-image cache, each stored image once. Show it
  apart from attachments next to a "Clear cache" action (`clearAvatarCache`): unlike attachments
  it is fetched again on demand. Avatars still in the account database move into cache files in
  the background with the attachment move below, and wait in the database while the disk has
  no room for them.
- **Moving legacy bodies.** The account worker moves bodies still in the account database into
  the media store in the background, a small batch every 15 seconds. `migration` says where
  that stands: `Running` (`migrationBytes` still to move), `Paused` (the smallest remaining
  body does not fit; `migrationBytes` more must be free), `NotNeeded` or `Complete`.
  Attachment observers wake when it pauses, resumes or finishes. While paused, offer the
  removals below: removing file-backed attachments frees space at once, and removing legacy
  ones shrinks what is left to move. Nothing is deleted automatically. A legacy body that is
  damaged is dropped, and its attachment shows as previously acquired and unavailable, with
  download-again allowed.
- **Compaction.** Moving or removing database bodies frees pages inside the database, not on
  the disk. Accounts created from this release on return freed pages as they go. An older
  account's database is compacted once: when a quarter of it is free, the disk has room and
  its live data (not counting attachment bodies already moved out) is at most 64 MiB.
  `migration` reads `Compacting` meanwhile, with the other figures from just before, and
  observers wake when it starts and ends. Other account reads and writes wait for it,
  typically about a second; a close for suspension may wait for its last part. After that,
  freed pages return to the disk as each batch or bulk removal runs.
- **Largest first.** `attachmentStorageByChat` lists chats and `largestRetainedAttachments`
  lists attachments (account-wide or within one chat), each with `limit` 1..=256 per page.
  Continue with the page's `nextCursor` until it is absent; the last page may be empty.
  Cursors are opaque: never persist them, and start over after removing anything. A stored
  file counts once per chat, while content shared between chats counts in each, so chat
  totals can add up to more than the account total.
- **Removing.** `removeChatAttachments` and `removeAttachmentsOlderThan` (by the message's
  received time, account-wide or within one chat) remove in bulk; a single attachment goes
  through `controlAttachment` Remove, with the reference from `attachmentLocalAssets` for a
  listing entry's `target`. Every removal is that same Remove: the attachment shows as
  removed and download-again stays allowed.
- **Keep media.** `attachmentKeepMedia` and `setAttachmentKeepMedia` read and set how long
  this device keeps retained attachments for the account: `Forever` (the default, which never
  removes anything), `OneYear`, `SixMonths` or `ThirtyDays`. Setting a window removes everything
  already past it before the call returns and returns the count; after that the account worker
  applies it when it starts and hourly. Age is the message's received time, or the user's last
  explicit download of that attachment when later, so something the user downloads again is
  kept for the whole window from then. Automatic downloads skip attachments already past the
  window, and unfinished automatic downloads that fall past it are dropped. Removed attachments show as `CleanedBySetting`, not `Removed`: say the setting cleaned
  them, and offer download-again as for a removal. Confirm before shortening the window, since
  servers may no longer hold old media. The setting is per device and is not synced.
- **When space returns.** Media-store files a removal releases are deleted before the call
  returns. Legacy database bodies free pages inside the database, which return to the
  filesystem once the database has been compacted, so refresh usage after removing rather than
  subtracting.

C hosts use `marmot_attachment_storage_usage`, `marmot_attachment_storage_by_chat`,
`marmot_largest_retained_attachments`, `marmot_remove_chat_attachments`,
`marmot_remove_attachments_older_than`, `marmot_attachment_keep_media` and
`marmot_set_attachment_keep_media`, freeing results with the matching `*_free` functions.

## Derivative-cache removal journal

`attachment_removals` / `attachmentRemovals(accountRef, cursor, limit)`
reads a durable, account-scoped journal without downloading or reading bodies.
The limit is 1..=256. `AttachmentBodyRemovalPageFfi` contains `removals`, an opaque
string `next_cursor`, `reset_required`, and `has_more`. Unlike attachment-history
or storage-list handles, this cursor can be persisted across runtime restarts.
Keep it with the derivative cache for that account and never log it or identities.

Each `AttachmentBodyRemovalFfi` identifies the original source slot with
`group_id_hex`, `message_id_hex`, `source_message_id_hex`, and `attachment_index`.
Its `AttachmentBodyRemovalStateFfi` is `CleanedBySetting`, `Removed`,
`CompletedUnretained`, or `Unavailable`. These are historical loss records,
including setting cleanup, explicit or bulk removal, message deletion/expiry,
and completed downloads that could not be retained. They are not a current
availability snapshot: the same attachment may have been downloaded again.
Evict host-owned thumbnails and other derivatives idempotently by source slot.
Continue using local-asset lookup and validated reads as the authority for bytes.

1. On first use, call with no cursor to capture the current high water. The
   response has no removals and `reset_required=true`.
2. Reconcile the entire derivative cache against current local availability,
   then persist the cursor captured **before** reconciliation. Never capture a
   replacement cursor after reconciliation: that can skip concurrent removals.
3. Pass the saved cursor on later calls. Evict every returned identity before
   persisting `next_cursor`. Continue while `has_more`; retain the returned
   cursor even when the page is empty. Replayed eviction after a crash is safe.
4. If `reset_required` is true again, repeat full reconciliation using that
   response's captured cursor, then resume incremental reads.

The journal retains at most 4,096 records. A cursor whose history was trimmed,
belongs to another store/incarnation, or is otherwise unrecognized returns a
fresh captured high water with no removals and `reset_required=true`. Malformed
cursors can fail the call. A reset must not be treated as an empty incremental
page. The journal does not retain attachment bodies or extend their lifetime.

C hosts call `marmot_attachment_removals` off the UI thread. The nullable
cursor input is borrowed for the call; copy a page's `next_cursor` before freeing
or persisting it. `marmot_body_removal_page_free` releases the page,
its nested removal array, all identity strings, and the cursor. Do not free
embedded records or strings separately.

## Transfer progress and controls (C8-D2)

`attachmentTransferSnapshot` and `subscribeAttachmentTransfers` accept the same bounded
original-slot targets as local access. `next()` returns an initial snapshot then complete
replacements in target order. A replacement that changes a row's transfer state, or adds or
removes a row, arrives as soon as the engine reports it; progress-only replacements are coalesced
to at most four per second. `cancel()` stops observation only;
call it to wake pending receivers, then drop/destroy the subscription when its screen leaves. Recreate it when the visible target set
changes. C provides blocking `next` with a timeout; call off the UI thread. A timeout does not
consume an update. Close/error/runtime shutdown ends observation. No transfer is requested by lookup.

Use state to distinguish unavailable source, not requested, queued, paused, downloading,
verification, retry scheduled, failed, policy blocked, cancelled, removed and ready. `received`
and optional `total` count ciphertext bytes, including a compatible resumed prefix. Never merge
counters across `attempt` generations: claim resets counters before HTTP starts, and later body restarts or locator fallback reset them again.
Ready alone means complete cryptographic verification and local publication. Continue using
local-asset lookup/ranged reads to obtain plaintext; always revalidate availability.

The opaque reference in a transfer entry supports `controlAttachment` with Cancel, Retry or
Remove. Cancel survives restart, retains valid partial ciphertext for its existing 24-hour expiry,
and does nothing to already-ready bytes. Retry is explicit and can run with automatic work disabled.
Remove discards local bytes and suppresses reacquisition. `downloadAttachmentAgain` accepts an
exact current source slot, clears suppression/cancellation and queues explicit work atomically.
Obsolete references return false; obsolete/unavailable slots return no reference. Pending invites
cannot download attachments before acceptance. These commands persist intent without waiting for
network readiness; acquisition needs an active, non-frozen account runtime.

HTTP 404 or 410 means that locator cannot serve the blob: when every candidate locator is
missing or otherwise permanently unusable, the job reports `Failed` at once. Other 4xx, 5xx,
timeouts and connection failures stay retryable. When the group's decryption key for the
attachment's source epoch is not available locally, the job waits as `RetryScheduled` without
spending an attempt (15 seconds, doubling) and reports `Failed` on the sixth consecutive miss,
about eight minutes after the first. Disk-reserve pressure does not count toward that
limit; it parks the job as `StorageBlocked` (below). `Failed`
survives restart and repeated demand; render a download action. Explicit
work (Retry, download-again) starts a fresh window and derives a missing key from the group's
retained MLS state for that epoch (the newest five epochs), so Retry recovers attachments whose
key was never cached.

### Ordinary interactive demand

Prefer local assets first. On a missing retained source, `requestExplicitAttachment`
(`marmot_request_explicit_attachment` in C) atomically creates demand or upgrades a
live automatic job. Repeated taps preserve retry budgets, scheduled backoff, partial
progress and the current HTTP owner. The returned reference is intent, not readiness;
observe transfer state. A queued tap receives native explicit priority at the next
allowed admission opportunity. Migration 100 preserves that priority through source
reprojection. Promotion does not preempt another transfer, extend an active automatic
attempt's two-minute deadline, or increase its original size ceiling. Subsequent
explicit admission uses the existing explicit limits. Permission-paused readmission
respects `max(now, retry_not_before)`. Cancelled/removed/failed/exhausted work requires
its deliberate Retry or Download again action. Observation alone conveys no intent.

Blocking an account hides its attachments, and a hidden source is `Unavailable` (mdk#4230). Every network attempt
rechecks that: queued and automatic work is not claimed, a running transfer stops at its next check (within about a
second) and dials nothing more, and an explicit request returns `Unavailable` without queuing. A tap does not override
the block; unblocking makes the source visible again and its work resumes. Legacy `downloadMedia` takes the id of the
message that carries the reference and fails with `HeldForBlockedAccount` while its sender is blocked.

`attachmentDownloadPolicy` / `setAttachmentDownloadPolicy` read/write a durable per-account
policy. In `NativeAutomatic` mode automatic acquisition defaults on: 2 GiB retained quota, 256 MiB free-disk reserve plus
SQLite/WAL headroom, 64 MiB automatic ciphertext ceiling, one runtime-wide acquisition at a time.
Explicit queued downloads keep the existing 900 MiB hard limit and 15-minute transfer deadline;
bodies above the automatic cap stream through a private file sink instead of a whole-file
array, so receiving never buffers more than the automatic cap in memory. Initial admission
needs the disk reserve plus twice the automatic cap (64 MiB by default) free, less any saved
checkpoint. As soon as a response declares the body size, as the body grows, and again before
publication, the job needs the disk reserve plus twice the body free: its ciphertext
checkpoint and its stored file, with bytes already checkpointed counted once and never less
than the body. Automatic transfers have a two-minute deadline. The policy still requires the
retained quota to be at least the automatic cap, but the quota no longer limits downloads:
free disk is the only gate. A body the device cannot publish parks as `StorageBlocked` (see
the state table); an intentionally high disk reserve can pause work.
Disable stops active automatic work and pauses automatic queues; explicit work and cached files
remain. Re-enable preserves individual cancellations/removals. No automatic retained-byte eviction.
Raising the cap readmits automatic size-policy failures with remaining retry budget (exhausted automatic-history rows stay `RetryExhausted` until explicit Retry, and hard-ceiling or cryptographic failures stay `Failed`). The legacy
`downloadMedia` API remains compatible and returns transient complete bytes.

Regenerate Swift/Kotlin bindings and C headers with the matching library. Release/client adoption,
large-file chunk overhead and device measurements remain C9 work; retain host caches until validated.

Idle transfer subscriptions use a 30-second fallback, shortened to the next known retention
expiry. Controls and presentation notifications wake them promptly; active rows retain a
one-second fallback. Cross-writer changes without notifications can take up to 30 seconds
while idle. Local-byte reads always revalidate visibility and expiry immediately.

## Host-managed automatic acquisition (0.10.4)

Android hosts with a network/type preference matrix should construct MDK with
`MarmotOptions.attachment_acquisition_mode = HostManaged` **before startup**.
The default remains `NativeAutomatic` for existing consumers. Host-managed mode
never turns projection discovery into automatic demand. Both modes use the same
SQLite jobs, source history, quotas, local reads and explicit controls. The new
retry budgets and terminal retention-failure behavior apply only to jobs opted in
through `requestAutomaticAttachment` or claimed as automatic work by a HostManaged worker (including
restored persisted jobs). Pure explicit requests are not opted in. Existing native jobs keep
their retry behavior; opting a job in is durable even if runtime mode later changes.

Host-managed automatic permission starts denied for every account on each runtime
construction, including newly created/imported accounts. Sign-out/removal also
invalidates approval and pending callbacks; signing back into retained storage needs
a fresh network report or, with the deprecated calls, a fresh grant. Updates while
signed out are rejected. It is an additional gate;
`AttachmentDownloadPolicy.automatic=false` still denies automatic work. Explicit
user downloads remain eligible, and frozen runtimes still perform no acquisition.
Do not use `automatic=false` as a substitute for selecting host-managed mode.

Store the user's media preferences with `setAutomaticFetchPolicy(account, policy)`: for
images, videos, audio and files (Documents, including APKs) it says on which networks
MDK may download them automatically. The policy is durable and takes effect at once.

For every network change, including Lockdown Mode:

1. Call `beginNetworkClassUpdate(account)` before evaluating the network
   asynchronously. It revokes existing approval and pauses automatic network work,
   returning a fresh runtime/account/store-scoped generation.
2. Evaluate the host's current network. Call
   `setRuntimeNetworkClass(account, generation, networkClass)` once.
   `false` means the generation is stale, already consumed, or belongs to another
   runtime/account. Never obtain a fresh generation from an old callback to bypass
   that result. To revoke without enabling anything, step 1 alone is sufficient.
3. Call `requestAutomaticAttachment(account, group, target)` for eligible demand.
   Both foreground callers and restored workers may safely repeat this call. Each
   call for queued work moves it ahead of other automatic work, most recent call
   first, so call it for what is on screen; taps (explicit requests) still go first.

Use an ordered host policy coordinator: process the revocation step in event order,
then perform asynchronous evaluation with that event's captured generation. Do not
persist generations or Wi-Fi approval. Re-evaluate after runtime reconstruction.
The network calls work in both modes. `requestAutomaticAttachment` requires HostManaged
mode and returns `AttachmentModeRequired` in NativeAutomatic. Beginning an update for a
signed-out account returns `AttachmentAccountSignedOut`. Neither is a media-corruption error.
MDK checks the shared parser's MIME category, source and policy during admission and
before HTTP attempts, including transport retry, redirects and locator fallback.
Revocation cancels active work; bytes already in flight cannot be retracted.
Reapproval cannot revive a network transfer from the old generation. A verified
body may still finish its receipt and local publication after network permission is
revoked. Explicit cancellation/removal, expiry and source replacement still fence
publication. Paused jobs have no retry timer; approval readmits existing demand
without resetting its retry deadline or discarding its resumable ciphertext.

Before 0.24.0 the host applied the media preferences itself:
`beginAttachmentPermissionUpdate(account)` was step 1, and step 2 was
`setAttachmentAutomaticPermission(account, generation, permission)` with one boolean per
category. Both are deprecated, still work, and require HostManaged mode. Such a
permission replaces the category rules of `setAutomaticFetchPolicy` until the next
`beginNetworkClassUpdate`.

`AutomaticAttachmentRequestFfi` returns `newly_queued` and an authoritative transfer
`status`. `newly_queued=false` is normal for repeated requests. Existing jobs retain
cancellation, retry deadlines, progress, budgets and their opaque reference.

| State | Automatic request behavior |
| --- | --- |
| Not previously requested and allowed | Queues one job; `newly_queued=true`. |
| PolicyBlocked / Paused | Blocked by automatic fetch policy (`policy_block_reason`: `NetworkOrCategory`, `UntrustedSender`, `UntrustedHost`, `SizeLimit`, or `Disabled`). Explicit tap (`requestExplicitAttachment`) overrides automatic category, network, sender-audience, host-policy, and automatic size-cap (`SizeLimit`) blocks below the 900 MiB hard ceiling without resetting retry budgets. An automatic-history size-cap (`SizeLimit`) or untrusted-host (`UntrustedHost`) block whose acquisition (4) or network (64) attempts are exhausted projects `RetryExhausted` (not `PolicyBlocked`) and is not promoted; use explicit Retry for it. With permission restored, a repeat `requestAutomaticAttachment` call requeues a parked, eligible job, preserves its retry deadline, returns `newly_queued=true`, and wakes the worker once. When an existing attempt holds a live lease, a repeated request leaves the lease in place and returns `newly_queued=false`. The returned status reflects current permission and transfer progress. Once the lease expires, the permission-resume pass can requeue eligible unfinished work. |
| Queued / downloading / RetryScheduled | Returns existing work without restarting it. |
| Ready | Uses retained verified local bytes. |
| PreviouslyAcquiredUnavailable | Previously published bytes are gone; no automatic reacquisition. |
| CompletedUnretained | A verified body could not be published, or the process stopped after recording its receipt; no automatic reacquisition. |
| RetryExhausted | The durable acquisition or network budget is spent; no automatic retry. |
| StorageBlocked | Free disk cannot cover the publication reserve for this body, the worker found no room to start the download, or the database reported it was full while publishing. Checkpointed ciphertext is kept; the worker readmits the job once free space covers its recorded target (the reserve, the body and the staging a retry needs) by a 4 MiB margin, and Retry readmits it at once. A readmitted job that had parked more than once shows `Queued` with a future due time (15 s doubling to an hour). Render a storage prompt, not a retry timer. |
| Failed / Cancelled / Removed | Preserves terminal state or suppression. |
| CleanedBySetting | The "Keep media" setting removed the body, or the message was past its window before an automatic download fetched it. No automatic reacquisition; download-again is allowed, as for `Removed`. |
| Unavailable | Source is obsolete, hidden, expired, rejected or otherwise unusable. |

For host-managed demand, the lifetime budget is **four acquisition attempts and
at most 64 network attempts per source/request cycle**. The network ceiling is a
separate bound: transport retries, redirects, range restarts, failed DNS/host setup
and fallback each spend one. A transient 503 retry therefore does not by itself
consume a whole acquisition attempt. A claim that fails before networking still
spends an acquisition attempt. For a qualifying permission or policy interruption
before body completion, the worker refunds the acquisition attempt once when it
records a retry or when the next worker reclaims the abandoned attempt at startup.
Qualifying interruptions preserve backoff and retained ciphertext. Expiry of an
unsettled paused lease in the permission-resume pass keeps the charge. Network
attempts remain charged.

Checkpoint progress, recomposition, repeated demand and process restart never
replenish these budgets. A deliberate explicit Retry/download-again starts a new
bounded cycle when not already fetching. Explicit retries of an opted-in job bypass
automatic permission, not its budget. A completed verified body has one receipt owner
before publication; insufficient retention capacity or another publication failure is terminal
for opted-in jobs, while a full database withdraws the receipt and parks the job instead. The
free-disk check runs as soon as the size is known, as the body grows and again before the
receipt; a shortage, or a full database during publication, parks the job as `StorageBlocked`
without recording successful acquisition and keeps its checkpoint, which also keeps its quota
reservation, for at most seven days after the latest park. Readmission and both explicit Retry
paths refresh the checkpoint's 24-hour idle expiry, so a park longer than a day still resumes
from it; cancellation lets it expire, and past seven days it is pruned while the job stays
parked, and its next attempt starts the body over, parking again at its first capacity check if
the recorded target no longer covers it. If the database cannot record even the park, the error is
returned and the attempt's lease recovers the job: an explicit row's next attempt parks again at
its first capacity check, while an automatic-history row whose verified body was already
receipted ends as `CompletedUnretained`, as any receipted body that was never published does. When the whole body had already arrived, the in-memory sink
checkpoints the complete ciphertext when the server gave a strong validator, so its readmitted
attempt publishes without another request; a receipt-time park re-requests only the unsaved
tail, and a body without a validator is fetched again. The file sink keeps every saved
1 MiB checkpoint when the server gave a strong validator and re-requests at most the unsaved
tail; without one it starts over. A body with neither length nor validator starts over on each
attempt and records the need that attempt proved; its refetches are bounded in time by the park
streak below, and automatic history still stops at its network-attempt budget. No timer refetches while parked: the job records the free space it needs
beyond the reserve (the body plus the staging and checkpoint bytes a retry occupies; after a
full database, at least the free space seen at the refusal plus the body, so readmission waits
until the volume actually gains room), the worker
readmits it once free space exceeds that by a 4 MiB margin and admission would pass, a job that
parks again waits out its park streak (15 s, doubling to an hour, reset by explicit Retry,
checkpoint progress, completion and cancellation) before it is due, and explicit Retry readmits it
immediately without inherited delay. Only storage-owned parks advance the streak. Storage parks
refund the automatic-history claim and the network-backoff claim streak they consumed. Resource pressure before fetching can defer admission without spending an attempt. If receipt storage fails, the persisted budgets still bound
subsequent fetches. An automatic size-policy failure records the enforced automatic limit and projects `PolicyBlocked` (`SizeLimit`) while retry budget remains (even if the remote body also exceeds 900 MiB); once the automatic-history acquisition (4) or network (64) budget is exhausted, both size-cap (`SizeLimit`) and untrusted-host (`UntrustedHost`) blocks project `RetryExhausted` (`policy_block_reason: None`) instead and neither raising the size cap, switching host policy to `AllowSenderLocators`, nor calling `requestExplicitAttachment` replenishes that budget, so explicit retry is required. An explicit download that exceeds the 900 MiB hard ceiling (or any persisted row whose recorded limit is at or above the 900 MiB hard ceiling) ends as `Failed` (`policy_block_reason: None`) and is neither promoted by `requestExplicitAttachment` nor readmitted by raising the automatic size cap.

Source identity is the account store incarnation, group, original message and imeta
index, authoritative source-event ID, epoch, exact slot descriptor and parsed
plaintext digest. Rebuilding a projection with the same source preserves history.
A changed authoritative event/epoch/descriptor (including a locator change) is a
replacement source with a new job identity. Explicit removal suppresses the original
message slot across replacement until a deliberate download-again. Ordinary loss
of retained bytes preserves acquisition history and does not create removal intent.
Source expiry/deletion or store reset ends that history. Migration preserves existing
jobs and their backoff deadlines without deriving budgets from the old claim/backoff
counter. New budgets start at zero and native jobs are not opted in by migration.
Acquisitions made outside MDK's durable store cannot be reconstructed.

### Android migration

Route both foreground automatic callers and restored WorkManager jobs to this API.
WorkManager may wake/start MDK and observe durable acquisition, but must not download
independently or run a second network retry loop. Migrate/cancel legacy queued jobs
that invoke `downloadMedia` or `downloadAttachmentAgain` automatically.

Read through `attachmentLocalAssets` / `readAttachmentAsset`. A local read miss,
presentation-cache eviction, or conversation reload must never silently fall back
to legacy `downloadMedia`. Render an explicit download action for terminal unavailable
states; only a deliberate user action may invoke Retry/download-again.

Regenerate Kotlin/Swift bindings and pair them with the matching native library.
C adds three corresponding `marmot_*` functions and the acquisition-mode field on
`MarmotClientOptions` (0 NativeAutomatic, 1 HostManaged). Recompile with the matching
header/library; returned automatic-request records use
`marmot_automatic_attachment_request_free`, and generation strings use
`marmot_string_free`. C permission inputs are borrowed boolean integers.

## Genuine outgoing retention

Every send keeps its bodies in the account's encrypted media store (mdk#2314), so the
sender reads its own attachments locally without downloading them. Before the first
upload, each body is copied into a store file owned by an outgoing upload row. The
ciphertext is never written to disk: one pass over the stored copy computes its digest
for the upload's authorization, and each server attempt streams it again. After a
successful upload the row is bound to the exact imeta descriptor.

Free disk is the only limit: no retained-byte budget applies. A body the volume cannot
hold beyond the attachment policy's disk reserve fails with `StorageFull` (C:
`MARMOT_STATUS_STORAGE_FULL`) before anything is uploaded or published. The account holds
at most 256 outstanding uploads; beyond that a send fails until earlier ones publish or
expire. A failed binding or other local fault after the upload also fails the send, which
publishes nothing. Failed and cancelled sends release their uploads and stored copies.

Pending sends protect their uploads without creating a readable source. Once the message
is confirmed, the account worker promotes each stored copy into the message's slots,
reusing an identical retained file when one exists; visibility, cancellation and removal
fences apply first. An upload whose stored copy is missing or corrupt is dropped, and its
message downloads its own media like a received one. Uploads never sent expire after
seven days, and the worker's media sweep removes stored copies no upload owns after a
crash. Account or group deletion releases account-scoped uploads.

Uploads staged in the database by earlier releases keep their previous promotion path,
budget and corruption handling until they expire.
