### Breaking changes

- Upgraded `storage-sqlite`'s public `rusqlite` dependency from `0.40` to `0.41` (`CloseableConnection::new`, `open_hardened_sqlcipher`, and `ConnectionGuard`). Downstream Rust callers must upgrade to `rusqlite 0.41` and pass `&mut rusqlite::Connection` when registering SQLite hooks or `trace_v2`.

### Changed

- Updated `rusqlite` to `0.41.1` (`libsqlite3-sys` `0.39.1`), adapting `rusqlite::Connection` hook and `trace_v2` call sites to the updated `&mut self` signatures, clearing registered hooks before connection close/drop, and enabling `SQLITE_DBCONFIG_ENABLE_QPSG` so cached statements keep their query plans on SQLite `3.54.1`.

### Security

- Bumped bundled `sqlcipher-src` to `420.0.0` (SQLCipher `4.20.0` on SQLite `3.54.1`), resolving `RUSTSEC-2026-0502` (SQLite CVE-2026-119375) and retiring the earlier `libsqlite3-sys` `0.38.1` git patch.
