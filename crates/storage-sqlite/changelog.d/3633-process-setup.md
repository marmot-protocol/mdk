### Fixed

- Threads opening the first encrypted databases at the same time no longer fail with "PRAGMA key requires a key of one or more characters" when the key is valid: MDK now completes `sqlite3_initialize` once before its first connection while other openers wait, closing the gap where SQLite reported setup complete before SQLCipher was ready (`#3633`).

### Changed

- Set `SQLITE_DEFAULT_MEMSTATUS=0` for bundled SQLCipher in the vendored `libsqlite3-sys` build script (`#5140`).
  That default applies to the workspace, `cargo install --git`, and downstream builds using the vendored patch.
  Parallel account opens avoid the process-wide allocation mutex. Both `sqlite3_memory_used` and SQLite heap limits require memory statistics.
