//! Migration 0242: the installed version of each cache (mdk#3505).
//!
//! - `cache_schema_versions`: one row per cache in `app::caches::CACHES` plus
//!   targeted one-shot cache repair markers installed by `install_caches` (such
//!   as `reinit_timeline_continuity`). For registered caches in `CACHES`,
//!   `install_caches` drops, recreates, and rebuilds any cache whose stored
//!   version differs from its registered version.
//!
//! The row for `timeline` adopts the `message_timeline` table this database
//! already has, so the first open after this migration rebuilds nothing.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE cache_schema_versions (
            cache TEXT PRIMARY KEY NOT NULL,
            version INTEGER NOT NULL CHECK(version >= 1)
        ) WITHOUT ROWID;
        INSERT INTO cache_schema_versions (cache, version) VALUES ('timeline', 1);",
    )
    .storage()
}
