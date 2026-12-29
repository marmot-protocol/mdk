# fs-private

Restrictive-by-construction helpers for local files, directories, advisory lock files, and Unix domain sockets. Use it
from any workspace crate that writes something sensitive to disk.

This crate owns the shared "secure local artifact" creation path: files and directories are created already at their
target owner-only mode, and Unix sockets are bound inside a fresh private staging directory and hard-linked into place.
Callers supply policy (which paths, which modes); this crate supplies the mechanics. The workspace policy that mandates
these helpers is
[`docs/marmot-architecture/overview/local-artifact-safety.md`](../../docs/marmot-architecture/overview/local-artifact-safety.md).

## What this crate does

- Creates files with `O_CREAT` at the target mode (no post-create chmod on reachable paths): `write_private`,
  `create_new_private`, `create_new_private_read_write`, `open_private_truncate`, `open_private_append`,
  `ensure_private_file`, `ensure_private_db_files`, and opens existing regular files without following symlinks or
  blocking on FIFOs (`open_existing_regular_nofollow`).
- Prepares SQLite databases without disturbing live connections (`ensure_private_db_files`): it never opens an
  existing database or sidecar, because closing that descriptor would drop the connection's POSIX locks.
- Creates directories atomically at mode `0700`: `create_dir_all_private` tightens an existing leaf,
  `create_missing_dirs_private` leaves existing directories as found,
  `create_missing_dirs_private_following_symlinks` does the same for caller-chosen paths that may traverse symlinks,
  and `create_dir_private` / `ensure_private_dir` create a single directory level without creating parents or following
  a final symlink. It also prepares directory paths descriptor-relatively without following symlinks
  (`prepare_directory_path`). `inspect_directory_path` runs the same checks without creating or changing anything, for
  read-only diagnostics.
- Acquires nonblocking, kernel-released leases on private lock files, including shared leases relative to a prepared
  Unix directory. Keep the lock file in place so every holder uses the same inode.
- Binds Unix sockets through a private staging directory and hard-links them into the final path
  (`bind_unix_listener_private`, `bind_unix_listener_private_tracked`, `verify_unix_socket_inode`).
- Replaces and renames files through a typestate durability sequence (`replace::StagedFile` → `SyncedFile` →
  `Renamed::sync_dir` / `dir_unsynced`), plus explicit-opt-out helpers (`replace::rename_existing`,
  `replace::rename_unsynced`, `replace::sync_parent_dir`).
- Publishes a complete staging file without replacing a concurrent publisher's destination, on platforms that forbid
  hard links such as Android (`rename_noreplace_with_lock`).
- Reports available bytes and total capacity for an existing path (`disk_space`). On Windows, both values in
  `DiskSpace` reflect the caller’s quota.
- Exposes the workspace's single octal permission-mode parser (`parse_octal_mode`).

Mode application is Unix-only; on other platforms the helpers still create the artifacts. The crate holds no
application policy (which artifacts to create, acceptable mode ranges) and depends only on `std` and `libc`.

## Run the tests

```sh
cargo test -p fs-private
```

Agent-facing scope and invariants: [`AGENTS.md`](AGENTS.md).
