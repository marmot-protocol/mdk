---
title: "Local Artifact Safety"
created: 2026-07-02
updated: 2026-12-29
tags: [marmot, overview, security, filesystem, permissions]
status: overview
---

# Local Artifact Safety

Every local file, directory, socket, or database Marmot creates must be restrictive **by construction**: the artifact
is created already at its target owner-only mode, never chmod-ed after it is reachable or holds data. This is the
local-resource twin of the network endpoint-safety policy (mdk#378; the pattern behind mdk#345, mdk#346, mdk#347,
mdk#357, mdk#367, mdk#396).

## The rules

- **No post-hoc chmod window.** Files are opened with `O_CREAT` + mode 0600 (directories: atomic 0700 `DirBuilder`).
  A `set_permissions` call after creation is only allowed belt-and-braces on top of a mode-at-create open, or to
  tighten artifacts left behind by older builds.
- **Sockets bind in staging.** Unix listeners are bound inside a fresh 0700 staging directory, chmod-ed there, and
  hard-linked onto the final path, so the socket never exists at umask-default permissions — even under a
  caller-supplied `--socket` in a directory the daemon does not own.
- **One mode parser.** `fs_private::parse_octal_mode` is the workspace's only octal permission-mode parser. Policy on
  acceptable modes (e.g. rejecting world bits on control sockets) stays with callers.
- **Databases are pre-created 0600.** The DB file is created 0600 *before* the path is handed to
  rusqlite/SQLCipher; SQLite then copies that mode onto the `-wal`/`-shm`/journal sidecars it creates. Sidecars from
  older builds are tightened on open. This applies to encrypted databases too: sidecars and the unencrypted shared
  cache have no cipher protecting them. Use `fs_private::ensure_private_db_files`, never the general file helpers.
- **Never open a database file outside SQLite** (mdk#2351). On POSIX, closing *any* descriptor on a file releases
  every `fcntl` lock the process holds on it, and SQLite never notices (SQLite "How To Corrupt", section 2.2). An `open`/`close` of
  the database or a `-wal`/`-shm`/`-journal` sidecar while this process holds a connection to it silently drops that
  connection's SHARED lock and `-shm` read locks. Another process, such as the iOS Notification Service Extension
  sharing the App Group root, can then take the database exclusively, checkpoint or truncate the WAL, or reinitialise
  `-shm` under the live connection. So `ensure_private_db_files` creates only a *missing* main file through a
  descriptor (`O_CREAT | O_EXCL`, serialized in-process so a concurrent preparer cannot let SQLite lock the new file
  before that descriptor closes) and tightens existing files by path (`lstat` + no-follow `chmod`), never by opening
  them. Reading, copying or hashing a database file through `std::fs` while this process may hold a connection to it
  is forbidden for the same reason; go through SQLite (`VACUUM INTO`, the backup API) instead. Cross-process lock
  probes are only trustworthy because of this rule.
- **Must-precede-data PRAGMAs are applied before data.** Durability/privacy PRAGMAs that only affect subsequent
  writes (`secure_delete`, cipher settings) are applied at connection open — or, when toggled around an operation,
  set on the connection *before* `BEGIN` and restored after commit/rollback. SQLite does not guarantee zero-on-free
  for pages freed in the same transaction that toggles `secure_delete`.

## The helpers

`crates/fs-private` owns the shared implementations: `write_private`, `open_private_truncate`, `open_private_append`,
`create_new_private`, `create_new_private_read_write`, `ensure_private_file`, `tighten_existing_private_file`,
`ensure_private_db_files` (SQLite databases only), `create_dir_all_private`, `create_missing_dirs_private`,
`create_missing_dirs_private_following_symlinks`, `create_dir_private`, `ensure_private_dir`,
`set_private_file_mode`, `parse_octal_mode`, `bind_unix_listener_private`, and `rename_noreplace_with_lock`.
`create_dir_all_private` tightens an existing leaf to 0700; `create_missing_dirs_private` creates only the missing
directories and leaves existing ones as found; `create_missing_dirs_private_following_symlinks` does the same for
caller-chosen paths that may legitimately traverse user symlinks; `create_dir_private` and `ensure_private_dir` create
one directory level without creating parents or following a final symlink.

**Coverage rule:** new code that creates a local file, socket, or database calls these helpers (or proves equivalent
restrictive-by-construction posture with an on-disk mode test) instead of re-deriving umask/chmod/PRAGMA ordering.
`crates/marmot-account/src/io.rs` (`write_file_atomically` with `FileMode::Private` or `FileMode::Secret`) is a
compliant-equivalent implementation that predates the shared crate. Both modes rename a synced 0600 temp file over
the target, so a reader sees the whole previous file or the whole new one. Only `FileMode::Secret` (signing keys)
zeroes the replaced inode. It does so after the rename unlinks it, and `read_secret_json` re-reads when it finds its
inode unlinked. Private account state such as the setup journal is never zeroed, because readiness polls read it
while background setup rewrites it. Builds before mdk#2569 wrote `account.json` and `key-security.json` at the
process umask, so `read_private_json` opens each one without following symlinks, tightens that handle to 0600, and
reads the same handle; a record it cannot tighten fails the read.

## Initializing encrypted account databases

Concurrent first opens of one database serialize salt selection, legacy rekey,
schema migration and cache publication. Waiters recheck the cache after taking
that database's lock; unrelated databases can still open in parallel. Production
root leases exclude other processes. Lock order is account preparation, storage lifecycle admission,
the per-database initialization locks (account storage before directory cache),
then account contexts and cache/closer locks (runtime-enforced via
`crates/marmot-app/src/lock_order.rs`); terminal close
waits for admitted opens before draining caches.

Salts and external-signing storage secrets are published from unique 0600 staging
files only after their contents are synced. On Android, where app SELinux domains
forbid hard links, all publishers take an exclusive `flock` on a stable 0600
`<destination>.publish.lock` sibling, check for an existing entry without following
symlinks, and rename only when absent. Competing publishers wait and adopt the
complete winner. The lock covers each destination, including storage secrets
shared by different databases, and releases on descriptor close or process exit.
Lock files remain in place; never unlink or replace them while publishers can run.
This uses Android API 26-compatible operations and adds no minimum-API requirement.
Other platforms, including iOS and macOS, retain atomic hard-link publication and
require storage roots to support same-directory hard links. Both paths refuse to
replace existing key material and expose no partially written destination. There
is no in-place-write fallback because readers could consume incomplete key material.
Generated accounts remain unavailable to attention readers and managed workers
until the setup journal reaches `LocalReady`. A failed pre-readiness resume keeps
its account files and keys while healthy accounts start. Neither journal state
nor file size proves an unreadable encrypted database empty; no automatic deletion
or salt replacement is a recovery operation.
If setup context was never persisted, startup reports an account error and
leaves the identity preparing. Retrying generated-account creation with the
host's setup request resumes that same identity and supplies the missing context;
startup cannot guess the user's relay configuration. Interrupted staging files
remain private and are never adopted or swept during another writer's publication.

## Encrypted media files

Retained attachment bodies are moving out of the account database into one encrypted file each (mdk#2314), under
`<account>/media/<shard>/<id>` next to the database. The `media-store` crate owns the files and their lifecycle. The
account database stays the authority: each file's random key and state live in its `media_files` row, which
`storage-sqlite` serves to the crate through its catalog trait.

- **Media files take no locks.** Never use `flock`/`fcntl` on them, and never use the lock-based
  `rename_noreplace_with_lock` publish meant for key material. Each file has a unique random name and one writer, so
  creating, writing and syncing it need no lock. Writers serialize on the database row instead. This keeps media out of
  the suspension rules below: a suspended process can hold no lock on a media file.
- **Row first, then file, then commit.** A `pending` row commits before the file is exclusively created at 0600 and
  written. The file is synced once and closed, minting a `media_store::SyncedMediaFile` proof that the ready or staged
  commit transaction consumes (`commit_ready` / `commit_staged`). There is no temporary name, rename or directory sync,
  because the `pending` row already marks the file unfinished. A power loss that drops a new file's directory entry
  after the `ready` commit surfaces as a *lost* row, never as wrong bytes.
- **Plain `fsync`.** On Apple platforms media files sync with plain `fsync`, which is SQLite's own durability there,
  not Rust's `sync_all` (`F_FULLFSYNC`). Other platforms use `fsync`.
- **Delete the key, then the file.** Deleting the row under `secure_delete` is the real erase. The unlink that follows
  is best effort, and the sweep removes any file whose row is gone.
- **Staged files are owned by their upload row.** An outgoing body can be sealed into an encrypted store file that
  stays `staged` under its `outgoing_attachment_uploads` row, and promotion marks it `ready` and attaches it in one
  transaction. A file lives while a slot references it or an upload owns it. Deleting the upload row deletes a
  still-staged file's key, and the sweep unlinks the file. Sends stage every body this way before uploading and
  stream the wire ciphertext from the staged file, so no plaintext snapshot or ciphertext temp file is written.
- **Download checkpoints are `.wire` files.** A resumable download appends the received Blossom ciphertext (already
  encrypted to the group, never plaintext) to `<shard>/<id>.wire`, created at 0600. The media store owns the
  sequence: the `attachment_partial` row commits before the file exists and is deleted before the file is unlinked,
  each append is synced before the row records it, and an append that fails or is refused is cut off at once. A crash
  can leave at most one append unrecorded; reopening and the sweep cut it off. The sweep unlinks wire files whose row
  is gone. A finished download is authenticated in place and decrypted straight into the store's encrypted pending
  file, so a downloaded body never exists as a plaintext file. A body served without a strong validator cannot
  checkpoint and stages its ciphertext in one private `media-staging/` file instead.
- **Handoff copies are the only plaintext attachment files.** A handoff lease (`marmot-app` `media/handoff.rs`) decrypts one
  retained attachment into `<account>/handoff/<lease>/<name>` (directory 0700, file 0600, created through
  `fs-private`) for an OS surface that needs a real file. It is written without sync or rename and never needs to
  survive a crash. It is deleted on explicit release, with the account directory, and by the wipe when an account
  worker starts, which spares this process's live leases so a runtime rebuilt after `shutdown_and_close` keeps a copy
  a share sheet is still reading. Closing refuses new handoffs but does not delete existing copies. Handoff files
  take no locks.
- **Terminal close covers media.** Once the account database closes, or the store's own close latch is tripped, media
  reads (including open readers), writes and sweeps fail with `Closed`. The store joins the runtime's close path; it
  never adds a second one.
- **Never on async threads.** The store's API is blocking (file I/O, hashing, AEAD). Runtime callers run it on the
  blocking pool, never inline on an account worker.
- **Hosts exclude the account directory from backups** (iCloud and Android auto-backup). Its keys are device-bound,
  so a restored database, salt or media directory would be unreadable anyway.

## Releasing artifacts before host suspension

Creation posture is not the only thing a shared container polices. On iOS the Marmot root lives in an App Group
container shared with the Notification Service Extension, and a process suspended while holding **any** file lock
there is killed with `RUNNINGBOARD 0xdead10cc`. Two artifacts hold such a lock by design:

- every SQLite connection in WAL mode, which holds a shared lock on its `-shm` sidecar for its entire lifetime, and
- the root runtime lease (`.marmot-runtime.lock`), an advisory lock held for as long as any app/runtime handle lives.

So a host needs an operation that ends those at a known instant and can be awaited. Dropping handles is not that
operation: a connection lives behind `Arc`s shared with the OpenMLS adapter and app projections, so no host can
observe or await the last clone going away, and `shutdown()` takes `&self` and therefore cannot drop anything. Nor
does any one cache hold every connection: each account has two connections to `session.sqlite`, the app's cached one
and the one its engine opens for itself.

**The rules:**

- **Close, don't drop.** Every long-lived SQLite handle is built on `storage_sqlite::CloseableConnection`, which takes
  the connection out of its slot, checkpoints (`PRAGMA wal_checkpoint(TRUNCATE)`), and closes it. Surviving clones then
  fail with `StorageError::Closed` rather than panicking or keeping the file locked.
- **Register, don't cache.** Every resource that can hold a lock in the root registers a closer with the app when it
  opens, under the same storage-open admission the close takes exclusively, so an open either registers before the
  close drains the list or refuses. `MarmotApp::close_storage` closes that list, not the handle caches. A closer
  (`storage_sqlite::DatabaseCloser`) holds only a weak reference, so an owner that drops its last handle still releases
  the lock then. This is how the close reaches each account engine's own connection while its worker is still running
  or its open is still in flight.
- **Closing is terminal, and nothing reopens.** `MarmotApp::close_storage` latches, and every database accessor
  refuses afterwards. A late background read that transparently reopened would re-lock the container the host was just
  told is clear — the exact failure the close exists to prevent. Hosts construct a fresh runtime on resume.
- **Terminal close precedes best-effort drain.** `MarmotAppRuntime::shutdown_and_close` closes runtime admission, every
  database, and the root lease before it gives graceful directory, account, relay, audit, and account-open cleanup a
  bounded budget. Those subsystems can await network or task progress and therefore cannot sit ahead of the lock-release
  boundary on a host suspension deadline. The terminal operation is runtime-owned and continues if its caller is
  cancelled.
- **The cut is transaction-safe, but not operation-transparent.** A statement that already owns a connection guard is
  allowed to finish; closing rolls an uncommitted SQLite transaction back, and later work receives
  `StorageError::Closed`. A higher-level operation composed of multiple transactions or an external side effect can be
  cut between its steps and must rely on durable intent/reconciliation. This is the deliberate suspension tradeoff: a
  forced process kill is at least as abrupt and also leaves the container lock held until RunningBoard terminates it.
- **Completion means completion.** The early close latch rejects new work, but `storage_is_closed` becomes true only
  after all database closes have been attempted and the root lease has been released. Repeated and concurrent terminal
  closes are safe.
- **Bail out at engine-step boundaries, not inside them.** Shutdown checks belong between whole engine operations
  (`RuntimeLifecycle::is_stopping()` in the account worker's per-group loops). A step can consist of several storage
  units, and interrupting *inside* one can leave the later ones undone.

`StorageError::Closed` is deliberately its own variant, and non-transient: work racing a close must be reportable as
"we shut down" rather than as a storage fault the user is shown.

## Deliberate exception

The application root directory's mode is left as-is when it already exists: retroactively chmod-ing the root of
existing installs is a behavior change outside this policy's scope. File-level 0600 inside it is the guarantee.

## Scope

This policy covers *creation-time* posture (permissions, creation ordering, mode parsing, PRAGMA-at-open) and the
*release* posture above (closing connections and locks before host suspension). Handling
of secret contents in memory, logs, and FFI is tracked separately under the sensitive-material discipline; tracing
rules live in [`observability.md`](./observability.md).

## Current enforcement

The root `clippy.toml` bans the std and tokio calls that create or rename files, directories and Unix sockets
(`File::create`, `OpenOptions::create`/`create_new`, `fs::write`, `fs::copy`, `fs::rename`, `create_dir`/`create_dir_all`,
`DirBuilder::create`, `UnixListener::bind`) in every crate except `fs-private`. Atomic replacements go through
`fs_private::replace::StagedFile::sync` → `SyncedFile::rename` → `Renamed::sync_dir`, while non-staged renames use
`rename_existing` or `rename_unsynced` and explicitly choose `sync_dir` or `dir_unsynced`. A crate with its own
`clippy.toml` repeats those entries, which `just lint-escape-gate` checks. A call that must stay, such as an async open with `OpenOptionsExt::mode`, carries
`#[expect(clippy::disallowed_methods, reason = "...")]` naming its mode at creation, and the gate keeps the number of
such escapes in production code from growing. Test modules escape the ban as a whole for their fixtures.

On-disk mode tests accompany each artifact path: `fs-private` unit tests, the daemon socket tests, the
`storage-sqlite` DB/sidecar and media-store mode tests, the `marmot-forensics` audit-file tests, and the `marmot-app`
device-id/key-reveal/salt/cache tests. All assert `mode & 0o777` on the real files.

Lock retention has cross-process tests: `fs-private` holds `fcntl` read locks on a database and its sidecars, runs
`ensure_private_db_files`, and has a child process confirm every lock still blocks a writer; `storage-sqlite`
(`reopening_a_live_database_keeps_its_posix_locks`) holds a WAL account connection, opens the same database again,
and has a child process confirm it still cannot take the database exclusively.
