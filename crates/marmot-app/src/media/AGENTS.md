# AGENTS.md - crates/marmot-app/src/media

Encrypted media transfers, Blossom uploads/downloads, media store retention, handoff leases, attachment sniffing,
legacy migration, storage compaction, idle housekeeping, and draft files. For crate-wide invariants, global safety
rules (including `fs-private` restrictive creation and outbound dial safety), Tier 1 approval gates, and verification
reconciliation see [`../../AGENTS.md`](../../AGENTS.md). Module paths below are relative to `crates/marmot-app/`.

## Rules

- Keep encrypted-media DTOs, exporter labels, and Blossom upload/download helpers in the `src/media/` module
  (`blossom.rs`, `crypto.rs`, `group_image.rs`, `host_safety.rs`, `avatar.rs` for downloaded avatar admission,
  `image_sanitize.rs` for lossless outbound EXIF/XMP/IPTC/comment/trailing container metadata stripping across JPEG,
  PNG/APNG, WebP, and GIF uploads and composer drafts, preserving only canonical non-default `Orientation` `2..=8` and
  failing closed on malformed supported image containers).
  Blossom HTTP clients are shared per transport and timeout profile (`SharedMediaClients`) and dial only through
  `VettedMediaResolver`, which serves the transport's vetted, port-free address sets (its own resolver answers a
  miss) and vets every address it returns; IP-literal hosts are vetted before a client is handed out. An account's
  avatar and profile pictures load through its own transport; the account-less `download_profile_image` uses clients
  that pool no connection and resume no TLS session. Never build a reqwest client per request or redirect, and never
  share one account transport's clients with another (mdk#3805).
  `media/attachment_resume.rs` adapts attempt-fenced checkpoints (metadata rows in storage, ciphertext in the media
  store's `.wire` files) to the shared safe HTTP path, and admits disk use through `media_store::DiskPolicy` built
  from the configured reserve. Checkpoint reads, writes and clears go through the media store's checkpoint API with
  the job's `AttachmentCheckpoint` target; never open or truncate a wire file here. Every download disk check uses
  `DiskPolicy::download_need` (worker admission, readmission and the attempt's checks share `capacity`);
  keep Range validation, protected partials and complete-body authentication separate from native progress/access.
  `media/file_transfer.rs` owns the download side's `DownloadedFileBody` (ciphertext in the job's `.wire` checkpoint,
  held open by the store's `CheckpointReader`, or one `media-staging/` file without a validator; authenticated into a
  discard sink before the receipt and decrypted by `DecryptingReader` straight into the store publish; never write a
  plaintext file for a download) and the `MediaFileTransferControl` cancellation/progress handle.
- `runtime/attachment_storage.rs` is Manage storage (mdk#2314 step 5): usage and largest-first listings across both
  body layouts, and bulk removal that is exactly explicit `Remove`. Every removal path (bulk or `control_attachment`)
  unlinks the media files its transaction released through `unlink_released` before returning; never leave that to the
  sweep. The opt-in "Keep media" setting (mdk#2314 step 10) reuses that removal, recorded as cleaned by the setting:
  its setter sweeps to completion before returning, and the worker's maintenance batch sweeps at start and hourly for
  at most `KEEP_MEDIA_SWEEP_BUDGET`, before the legacy move. Automatic demand goes through
  `request_automatic_acquisition` (which skips slots past the window); explicit requests never do.
- `media/legacy_migration.rs` moves legacy database bodies into the media store (mdk#2314 step 6): one bounded batch per
  scheduled housekeeping run, started by the account worker on the blocking pool after readiness. Each body is admitted with
  `DiskPolicy::migration_need`, published, then its rows dropped; the smallest body that does not fit pauses the move
  (reported as `Paused { needed_bytes }`, never by deleting anything), and a body that fails its digest or is malformed
  as stored is dropped so its slot shows as unavailable with download-again allowed. The per-account
  `LegacyMigrationProgress` lives in `MarmotApp` and is dropped with the account's media store.
- `media/avatar_files.rs` keeps avatar and group-image bodies in the media store's cache category (mdk#2314 step 9),
  always on the blocking pool: a fetched image is admitted with `DiskPolicy::cache_need` and published with its
  attempt settled in the same commit (no room retries the fetch later); reads take file-backed images from the store
  and report a missing or corrupt file so every owner sharing it refetches; and each scheduled housekeeping run moves images
  still held in the database into files after the attachment batch, smallest first. An identical ready file is
  attached at no space cost (the move verifies it first, since its commit drops the database copy). When the next
  image needs a new file the disk cannot take, or free space cannot be measured, the batch stops and the next housekeeping
  retry tries again; never delete an owner to make room.
- `media/storage_compaction.rs` returns the account database's freed pages to the filesystem (mdk#2314 step 6) on the
  blocking pool: the one-time compaction runs only through `compaction_gate` (a quarter of the file free, the reserve
  plus two live copies free on the volume, and a live database of at most 64 MiB: the `VACUUM` copy is built in
  memory, and its final write-back cannot be interrupted, so the cap bounds how long a close can wait for it; an
  account over the cap with no legacy bodies left is logged once per process, as a power-of-two MiB bucket), at most once per worker ownership (a rolled-back one is retried, at most three times), never while a
  migration batch runs. The maintenance task (never awaited) checks the gates and only flags a due compaction: on
  the first batch of each opened database, then hourly, never again once the database is incremental (mdk#2923
  §4); the account worker awaits it from its scheduled housekeeping job only when flagged, so an idle housekeeping check with nothing due
  costs the worker nothing and none of its synchronous storage calls park an async thread on the held connection, and
  `Compacting` is served from a usage snapshot so hosts never wait on it. Afterwards `reclaim` runs with every
  housekeeping batch, settling any WAL truncate the storage records as owed; the first pass of each
  worker ownership truncates once on an incremental database, since a truncate owed when a process ended is recorded
  nowhere. `close_storage` calls `begin_close` on every database before closing media stores:
  a sweep blocked behind a compacting connection holds its store's sweep lock until the VACUUM, which polls the close latch, stops.
- Idle housekeeping (mdk#2923 §4, `runtime/account_worker/attachments.rs` `HousekeepingLatches`): the housekeeping
  batch spawns only while a part is owed, and finished one-time work latches from the opened database's data (no
  legacy bodies or legacy uploads, no database-held avatars, the startup truncate, an incremental database), keyed to
  `connection_serial` so another opened database derives it again. Deferred outcomes never latch: keep-media `more`
  reruns the batch on its 15 s retry, an owed WAL truncate is retried hourly or after a media-row deletion
  (`media_cleanup_epoch` or the per-account post-commit `storage_work` counter across any account connection), and the
  compaction check runs on every batch while a migration is owed, otherwise hourly or after a deletion. The startup
  truncate runs on the first batch. Both `account_storage` and `engine_storage` install the post-commit storage-work
  observer (`SqliteAccountStorage::set_storage_work_observer`) into `AccountContext::storage_work` so committed
  `attachment_worker_demand` inserts/updates wake `AttachmentPass` and committed `media_files` / `attachment_partial`
  deletions wake `AttachmentPass` and (when maintenance is not paused) `Housekeeping`. The media sweep runs to
  completion at ownership, then only after a deletion on this connection, a per-account post-commit media deletion,
  another connection's commit (`foreign_commit_version`), a failed best-effort unlink (`MediaStore::take_sweep_owed`,
  which restarts the pass from the start, since its file may lie behind the cursor) or an unfinished batch; a new
  deletion or foreign commit arriving while a bounded pass is unfinished lets the current pass finish first and queues
  one follow-up pass from the start once it completes (preserving forward progress on busy accounts and the hourly
  limit on failed rescans; after a failed batch, the owed hourly rescan covers files in already-visited shards). A
  failed batch owes a full rescan from
  the start (`MediaStore::restart_sweep`) on the next hourly recheck, never a retry every tick. Keep new idle paths
  read-only until they find work.
- `media/handoff.rs` owns handoff leases (mdk#2314 step 4): the only plaintext attachment files MDK writes, decrypted from a
  retained body (either layout) into `<account>/handoff/<lease>/<name>` for an OS surface that needs a real file.
  Register a lease before its directory exists, delete only on explicit release or by `wipe_stale` (worker start,
  sparing this process's live leases and never following a symlink), and never sync, rename or lock these files.
  Name a copy only from `AttachmentVerification::file_name`, never from the sender's name or declared type.
- `media/attachment_type.rs` (with `attachment_type/sniff.rs`) owns what a received attachment really is (mdk#4223):
  its `AttachmentKind` from a hand-written magic table, its match against the declared type, its `AttachmentOpenClass`,
  and the display-safe and written names. Sniffing is computed when read, never persisted: it reads a 4 KiB head, for
  a ZIP its tail and a central directory of at most 256 KiB, and otherwise the last 512 bytes, so it stays a header
  read on every body. The open class follows the opener the written extension selects; the ZIP scan only ever raises
  it (an APK manifest, an app bundle). Never make a class depend on the scan finding nothing: unarchivers disagree
  about which directory a ZIP has. Keep it pure (callers supply the
  reads), add kinds without renumbering, and keep `RUNS_CODE_EXTENSIONS` the union of what the apps treat as risky.
- `runtime/draft_files.rs` owns file-backed composer-draft attachments (mdk#3431): staging a host file into the draft
  (limits, `DiskPolicy::send_need` admission and the count/size checks before any copy; cancellation and a changed
  source are checked inside the commit), ranged reads, handoffs (`HandoffBody::Staged`) and uploads, which copy the
  draft's file into an upload-owned staged file (`stage_draft_sources`) and check its digest. Every draft write that
  can drop a file-backed row (`drafts.rs` `releasing_draft_files`) unlinks the released files before returning;
  sends leave that to the sweep.
- `media/outgoing.rs` owns the send path on the media store (mdk#2314 step 3): `SendStaging` admits each body with
  `DiskPolicy::send_need` (a shortfall is `StorageError::Capacity`, which bindings surface as `StorageFull`), reserves
  an `outgoing_attachment_uploads` row and stages the body as that row's file before the first PUT; `upload_staged`
  hashes the wire ciphertext in one pass over the staged file and streams it again per server attempt with
  `EncryptingReader` (never write ciphertext or a plaintext snapshot to disk); `OutgoingUploads` releases every upload
  of a failed or dropped send (rows, then files). The worker's `promote_uploads` pass promotes owned uploads of
  confirmed messages and drops uploads whose file was lost. Keep chunks at 64 KiB and never build a whole-file `Vec`.
  An upload a commit overtook (mdk#2158) is encrypted again from its staged files at the current epoch off the worker
  (`StagedReupload`, at most `MAX_EPOCH_REUPLOADS` times, from the worker's upload completion) and rebound with
  `rebind_attachment_uploads`, which moves `group_id_hex`, `slot_json` and `source_epoch` together: the promotion and
  staged-upload joins match on all three, and checks that match on the slot alone follow it, since the slot moves too.
  The epoch is the lineage head's (`resolve_group_id`), so an upload a ReInit overtook moves to the successor
  (mdk#4194). This device must not overtake its own uploads: `client/upload_holds.rs` holds a chat's session maintenance
  commits while one runs, and 60 s longer when the host sends the references itself, for at most an hour per chat
  however many uploads follow each other (mdk#4161). The run and the due read must take their held groups from the same
  `upload_held_groups`. Never hold a user's own request or a device removal there.
- Downloaded attachment bodies are retained in the account's encrypted media store (`media-store` crate,
  `MarmotApp::account_media_store`, one per account; mdk#2314). Callers pass the database handle they already hold, so
  creating a store never opens a database; creation is admitted under the storage lifecycle guard like an open. Every media store call (publish, reuse check, reads,
  sweep) runs on the blocking pool, never inline on an account worker or other async task: file I/O, hashing and AEAD
  would stall every account under UniFFI's single runtime thread. The database authorizes and locates each read
  (`retained_attachment_read`) before the store reads the file. Media stores close through `close_registry.rs`, the
  closure registry `close_storage` runs; register any other runtime-owned closeable handle there too.
- Never discard the shared `imeta` parser's verdict in a projection (mdk#1787). `parse_media_attachment` returns a
  typed `MediaAttachmentRejection` whose `kind` is judged version-first so it does not depend on field order, and
  `media_attachment_outcomes_from_tags` / `media_attachment_outcomes_from_media_json` yield ordered per-attachment
  outcomes indexed by position among the message's `imeta` tags. Bindings surface `Rejected` entries in place; tracing
  logs only aggregate counts and kinds. Keep the three download error classes distinct: `MediaAttachmentRejected`
  (structural), `MediaUnfetchable` (valid reference refused, nothing dialed: a pending invitation,
  no stored carrier, or no locator fetchable under group/client policy),
  and `MediaDownloadFailed` (transport, integrity, or decryption after a locator was selected).

## Verification notes

- Edits under `src/media/` or `src/runtime/account_worker/attachments*` automatically un-skip slow attachment-transfer
  tests in fast-mode `just dependents-nextest`.
- Media transport benchmarks live in `benches/` and require `--features media-benchmarks`.
