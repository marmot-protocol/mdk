//! Caches: the `TableClass::Cache` tables of `base::table_owners`, each
//! rebuilt in full by a function from tables that are not caches.
//!
//! A cache changes shape by a version bump in [`CACHES`], never by a numbered
//! migration. At account open, [`SqliteAppStorage::install_caches`] compares
//! each cache's version in `cache_schema_versions` with its registered one.
//! Where they differ it empties the cache's tables through their own triggers,
//! drops them, runs the cache's DDL, rebuilds the rows and records the
//! version, all in one transaction: a failed rebuild leaves the old tables and
//! version in place and fails the open, as a failed migration does.
//!
//! The DDL carries every index and trigger on the cache's tables, since
//! SQLite drops those with the table. Views that name a cache table survive
//! the drop and read the recreated table.

use crate::SqliteResultExt;
use crate::app::handle::SqliteAppStorage;
use crate::app::timeline::rebuild_message_timeline_for_group_tx;
use cgka_traits::storage::StorageResult;
use rusqlite::{Connection, OptionalExtension};

/// One cache: its tables, the DDL that creates them and the function that
/// fills them.
pub(crate) struct CacheSchema {
    pub(crate) name: &'static str,
    pub(crate) version: i64,
    pub(crate) tables: &'static [&'static str],
    pub(crate) ddl: &'static str,
    pub(crate) rebuild: fn(&Connection) -> StorageResult<()>,
}

/// The chat timeline, rebuilt from `app_events` one group at a time.
///
/// Version 1 is the shape migrations left `message_timeline` in, adopted
/// without a rebuild by migration 0242. Settle these before the first bump,
/// since a bump rebuilds every group:
///
/// - Damaged tags: the rebuild reads an event's tags as empty once they no
///   longer decode, losing the media only `message_timeline` holds and the
///   targets only `message_modifier_edges` holds. Recover them before the
///   tables are emptied.
/// - Open time: every group is rebuilt inside the account open, and nobody has
///   timed it on a large account.
/// - Old deletions: rows that migration 0082 left with `deletion_source =
///   'unknown'` get their source back.
pub(crate) const TIMELINE: CacheSchema = CacheSchema {
    name: "timeline",
    version: 1,
    tables: &["message_timeline"],
    ddl: include_str!("caches/timeline_v1.sql"),
    rebuild: rebuild_timeline,
};

pub(crate) const CACHES: &[CacheSchema] = &[TIMELINE];

impl SqliteAppStorage {
    /// Bring every cache to its registered version. Call once per account
    /// open, before any reader holds the storage.
    pub fn install_caches(&self) -> StorageResult<()> {
        install(self, CACHES)
    }
}

pub(crate) fn install(storage: &SqliteAppStorage, caches: &[CacheSchema]) -> StorageResult<()> {
    for cache in caches {
        storage.with_transaction(|| {
            let conn = storage.lock()?;
            let installed: Option<i64> = conn
                .query_row(
                    "SELECT version FROM cache_schema_versions WHERE cache = ?1",
                    [cache.name],
                    |row| row.get(0),
                )
                .optional()
                .storage()?;
            if installed == Some(cache.version) {
                return Ok(());
            }
            for table in cache.tables {
                // Emptied first so the delete triggers clear what the rows
                // fed (attachment history, unread state); a drop fires none.
                conn.execute_batch(&format!("DELETE FROM {table}; DROP TABLE {table};"))
                    .storage()?;
            }
            conn.execute_batch(cache.ddl).storage()?;
            (cache.rebuild)(&conn)?;
            conn.execute(
                "INSERT INTO cache_schema_versions (cache, version) VALUES (?1, ?2)
                 ON CONFLICT(cache) DO UPDATE SET version = excluded.version",
                rusqlite::params![cache.name, cache.version],
            )
            .storage()?;
            Ok(())
        })?;
    }
    Ok(())
}

fn rebuild_timeline(conn: &Connection) -> StorageResult<()> {
    let groups = conn
        .prepare("SELECT DISTINCT group_id_hex FROM app_events")
        .storage()?
        .query_map([], |row| row.get::<_, String>(0))
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    for group_id_hex in groups {
        rebuild_message_timeline_for_group_tx(conn, &group_id_hex)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "caches/tests.rs"]
mod tests;
