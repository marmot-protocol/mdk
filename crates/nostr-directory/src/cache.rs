mod migrations;

use super::unix_now_seconds;
use crate::error::DirectoryError;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::{AtomicUsize, Ordering};

use rusqlite::functions::FunctionFlags;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use storage_sqlite::{
    CloseableConnection, ConnectionGuard, SqlCipherHardening, SqlCipherKey,
    configure_statement_cache, open_hardened_sqlcipher, open_sqlite,
};

#[cfg(any(test, feature = "test-support"))]
use crate::AccountRelayListStatus;
use crate::{DirectoryProfileSummary, UserDirectoryRecord, UserProfileMetadata};

/// How long a `kind:0` profile resolved by web-of-trust search stays usable
/// before search re-fetches it.
///
/// Only profiles that were actually *found* are cached. A fetch that comes back
/// empty is deliberately not recorded as "this account publishes no profile":
/// the directory fetch cannot currently distinguish every relay cleanly
/// answering "nothing here" from relays that failed to answer at all, so
/// caching that ambiguity would make someone unfindable for a day after a
/// transient outage. The price is re-querying accounts that genuinely have no
/// profile; the alternative risks hiding accounts that do.
pub const SEARCH_GRAPH_PROFILE_TTL_SECONDS: i64 = 24 * 60 * 60;

/// Message carried by every storage error this cache raises after a close.
const CLOSED_DETAIL: &str = "directory cache is closed";
// Stay below SQLite's historical 999-variable limit.
pub(crate) const PROFILE_QUERY_BATCH_SIZE: usize = 900;
/// Per-account directory-cache WAL autocheckpoint threshold (`32 + 250 * 4120 =
/// ~0.98 MiB` at 4 KiB pages), matching `SqliteSharedStorage` (`shared.sqlite3`).
/// `app-cache.sqlite3` holds rebuildable directory, preview, availability, and
/// relay-health cache rows under `synchronous = NORMAL`, so WAL avoids per-write
/// rollback-journal fsyncs while bounding lingering `-wal` files around 1 MiB.
const CACHE_WAL_AUTOCHECKPOINT_PAGES: i64 = 250;
/// Upper bound on `app-cache.sqlite3-wal` after a checkpoint reset, matching
/// `SqliteSharedStorage`.
const CACHE_WAL_JOURNAL_SIZE_LIMIT_BYTES: i64 = 1024 * 1024;

type SearchProfile = (
    storage_sqlite::PublicDirectoryProfileRecord,
    Option<u64>,
    u8,
);

#[derive(Clone, Debug)]
pub struct DirectoryCache {
    conn: Arc<CloseableConnection>,
    #[cfg(any(test, feature = "test-support"))]
    put_count: Arc<AtomicUsize>,
}

const PUBLIC_SEARCH_ALL_SQL: &str = "WITH candidates AS (
         SELECT account_id_hex, npub, profile_json
         FROM directory_users AS promoted
         WHERE NOT EXISTS (
             SELECT 1 FROM directory_search_graph_users AS graph
             WHERE graph.account_id_hex = promoted.account_id_hex
               AND graph.profile_json IS NOT NULL
               AND (graph.metadata_expires_at IS NULL OR graph.metadata_expires_at > ?1)
               AND COALESCE(json_extract(graph.profile_json, '$.created_at'), 0)
                 > CASE WHEN promoted.profile_json IS NULL THEN -1
                   ELSE COALESCE(json_extract(promoted.profile_json, '$.created_at'), 0) END
         )
         UNION ALL
         SELECT account_id_hex, npub, profile_json
         FROM directory_search_graph_users AS graph
         WHERE profile_json IS NOT NULL
           AND (metadata_expires_at IS NULL OR metadata_expires_at > ?1)
           AND NOT EXISTS (
               SELECT 1 FROM directory_users AS promoted
               WHERE promoted.account_id_hex = graph.account_id_hex
                 AND CASE WHEN promoted.profile_json IS NULL THEN -1
                     ELSE COALESCE(json_extract(promoted.profile_json, '$.created_at'), 0) END
                   >= COALESCE(json_extract(graph.profile_json, '$.created_at'), 0)
           )
     ), ranked AS (
         SELECT account_id_hex, npub, profile_json,
             CASE WHEN profile_json IS NULL THEN NULL
                 ELSE COALESCE(profile_json -> '$.created_at', '0') END AS created_at,
             min(
                 marmot_search_rank(json_extract(profile_json, '$.name'), ?2) * 6,
                 marmot_search_rank(json_extract(profile_json, '$.nip05'), ?2) * 6 + 1,
                 marmot_search_rank(json_extract(profile_json, '$.display_name'), ?2) * 6 + 2,
                 marmot_search_rank(json_extract(profile_json, '$.about'), ?2) * 6 + 3,
                 marmot_search_rank(npub, ?2) * 6 + 4,
                 marmot_search_rank(account_id_hex, ?2) * 6 + 5
             ) AS search_rank
         FROM candidates
     )
     SELECT account_id_hex, npub, profile_json, created_at, search_rank
     FROM ranked WHERE search_rank < 18 ORDER BY account_id_hex LIMIT 10000";

const PUBLIC_SEARCH_BY_IDS_SQL: &str = "WITH candidates AS (
         SELECT account_id_hex, npub, profile_json
         FROM directory_users AS promoted
         WHERE NOT EXISTS (
             SELECT 1 FROM directory_search_graph_users AS graph
             WHERE graph.account_id_hex = promoted.account_id_hex
               AND graph.profile_json IS NOT NULL
               AND (graph.metadata_expires_at IS NULL OR graph.metadata_expires_at > ?1)
               AND COALESCE(json_extract(graph.profile_json, '$.created_at'), 0)
                 > CASE WHEN promoted.profile_json IS NULL THEN -1
                   ELSE COALESCE(json_extract(promoted.profile_json, '$.created_at'), 0) END
         ) AND account_id_hex IN (SELECT value FROM json_each(?3))
         UNION ALL
         SELECT account_id_hex, npub, profile_json
         FROM directory_search_graph_users AS graph
         WHERE profile_json IS NOT NULL
           AND (metadata_expires_at IS NULL OR metadata_expires_at > ?1)
           AND NOT EXISTS (
               SELECT 1 FROM directory_users AS promoted
               WHERE promoted.account_id_hex = graph.account_id_hex
                 AND CASE WHEN promoted.profile_json IS NULL THEN -1
                     ELSE COALESCE(json_extract(promoted.profile_json, '$.created_at'), 0) END
                   >= COALESCE(json_extract(graph.profile_json, '$.created_at'), 0)
           ) AND account_id_hex IN (SELECT value FROM json_each(?3))
     ), ranked AS (
         SELECT account_id_hex, npub, profile_json,
             CASE WHEN profile_json IS NULL THEN NULL
                 ELSE COALESCE(profile_json -> '$.created_at', '0') END AS created_at,
             min(
                 marmot_search_rank(json_extract(profile_json, '$.name'), ?2) * 6,
                 marmot_search_rank(json_extract(profile_json, '$.nip05'), ?2) * 6 + 1,
                 marmot_search_rank(json_extract(profile_json, '$.display_name'), ?2) * 6 + 2,
                 marmot_search_rank(json_extract(profile_json, '$.about'), ?2) * 6 + 3,
                 marmot_search_rank(npub, ?2) * 6 + 4,
                 marmot_search_rank(account_id_hex, ?2) * 6 + 5
             ) AS search_rank
         FROM candidates
     )
     SELECT account_id_hex, npub, profile_json, created_at, search_rank
     FROM ranked ORDER BY account_id_hex";

impl DirectoryCache {
    pub fn open(path: PathBuf, key: &SqlCipherKey) -> Result<Self, DirectoryError> {
        record_directory_cache_open();
        if let Some(parent) = path.parent() {
            fs_private::create_missing_dirs_private(parent)?;
        }
        // Pre-create 0600 so SQLite's -wal/-shm sidecars (which copy the main
        // file's mode) never appear at umask-default permissions, and tighten
        // sidecars left behind by earlier permissive builds.
        fs_private::ensure_private_db_files(&path)?;
        let conn = open_sqlite(path)?;
        // Mirror storage-sqlite's hardened open: enable cipher_memory_security
        // before keying, pin cipher_compatibility after keying, and scrub
        // deleted rows / keep temp state in memory for this long-lived
        // encrypted cache.
        open_hardened_sqlcipher(&conn, key, SqlCipherHardening::live_cache())?;
        Self::from_connection(conn)
    }

    fn from_connection(mut conn: Connection) -> Result<Self, DirectoryError> {
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        let actual_mode: String =
            conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        if actual_mode.eq_ignore_ascii_case("wal") {
            conn.pragma_update(None, "wal_autocheckpoint", CACHE_WAL_AUTOCHECKPOINT_PAGES)?;
            conn.pragma_update(
                None,
                "journal_size_limit",
                CACHE_WAL_JOURNAL_SIZE_LIMIT_BYTES,
            )?;
        }
        configure_statement_cache(&conn, 128)?;
        migrations::run_all(&mut conn)?;
        conn.create_scalar_function(
            "marmot_search_rank",
            2,
            FunctionFlags::SQLITE_UTF8
                | FunctionFlags::SQLITE_DETERMINISTIC
                | FunctionFlags::SQLITE_INNOCUOUS,
            |ctx| {
                let (ValueRef::Text(haystack), ValueRef::Text(query)) =
                    (ctx.get_raw(0), ctx.get_raw(1))
                else {
                    return Ok(3_u8);
                };
                let (Ok(haystack), Ok(query)) =
                    (std::str::from_utf8(haystack), std::str::from_utf8(query))
                else {
                    return Ok(3_u8);
                };
                Ok(search_match_quality(haystack, query))
            },
        )?;
        let cache = Self {
            conn: Arc::new(CloseableConnection::new(conn, CLOSED_DETAIL)),
            #[cfg(any(test, feature = "test-support"))]
            put_count: Arc::new(AtomicUsize::new(0)),
        };
        Ok(cache)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn put_count_for_test(&self) -> usize {
        self.put_count.load(Ordering::SeqCst)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn reset_put_count_for_test(&self) {
        self.put_count.store(0, Ordering::SeqCst);
    }

    /// Close this cache's database, releasing its file handle and any locks.
    /// Terminal and idempotent: later reads and writes fail with a closed
    /// storage error and nothing reopens. `MarmotApp::close_storage` closes
    /// caches through [`Self::closer`].
    #[cfg(test)]
    pub(crate) fn close(&self) -> Result<(), DirectoryError> {
        Ok(self.conn.close()?)
    }

    /// A closer for this cache's database that does not keep it open.
    pub fn closer(&self) -> storage_sqlite::DatabaseCloser {
        self.conn.closer()
    }

    pub(crate) fn lock(&self) -> Result<ConnectionGuard<'_>, DirectoryError> {
        Ok(self.conn.lock()?)
    }

    pub(crate) fn entry(
        &self,
        account_id_hex: &str,
    ) -> Result<Option<UserDirectoryRecord>, DirectoryError> {
        let conn = self.lock()?;
        let Some(row) = Self::directory_user_row(&conn, account_id_hex)? else {
            return Ok(None);
        };
        Self::record_from_directory_user_row(&conn, row).map(Some)
    }

    pub fn known_user_ids(&self) -> Result<Vec<String>, DirectoryError> {
        let conn = self.lock()?;
        let mut statement = conn.prepare_cached(
            "SELECT account_id_hex
             FROM directory_users
             ORDER BY account_id_hex",
        )?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    pub(crate) fn entries(&self) -> Result<Vec<UserDirectoryRecord>, DirectoryError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let mut follows_by_account: HashMap<String, Vec<String>> = HashMap::new();
        {
            let mut statement = tx.prepare_cached(
                "SELECT account_id_hex, follow_account_id_hex
                 FROM directory_user_follows
                 ORDER BY account_id_hex, position, follow_account_id_hex",
            )?;
            let rows =
                statement.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get(1)?)))?;
            for row in rows {
                let (account_id_hex, follow) = row?;
                follows_by_account
                    .entry(account_id_hex)
                    .or_default()
                    .push(follow);
            }
        }
        let mut follow_sources_by_account: HashMap<String, Vec<String>> = HashMap::new();
        {
            let mut statement = tx.prepare_cached(
                "SELECT account_id_hex, relay_url
                 FROM directory_follow_source_relays
                 ORDER BY account_id_hex, position, relay_url",
            )?;
            let rows =
                statement.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get(1)?)))?;
            for row in rows {
                let (account_id_hex, relay_url) = row?;
                follow_sources_by_account
                    .entry(account_id_hex)
                    .or_default()
                    .push(relay_url);
            }
        }
        let user_rows = {
            let mut statement = tx.prepare_cached(
                "SELECT account_id_hex, npub, local_account_json, profile_json,
                        relay_lists_json, key_package_json, follows_created_at
                 FROM directory_users
                 ORDER BY account_id_hex",
            )?;
            statement
                .query_map([], directory_user_row_from_row)?
                .collect::<Result<Vec<_>, _>>()?
        };
        tx.commit()?;

        user_rows
            .into_iter()
            .map(|row| {
                let follows = follows_by_account
                    .remove(&row.account_id_hex)
                    .unwrap_or_default();
                let follow_source_relays = follow_sources_by_account
                    .remove(&row.account_id_hex)
                    .unwrap_or_default();
                decode_directory_user_row(row, follows, follow_source_relays)
            })
            .collect()
    }

    fn directory_user_profiles_for_ids<T: DeserializeOwned>(
        &self,
        account_ids: &[String],
    ) -> Result<Vec<(String, Option<T>)>, DirectoryError> {
        if account_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut profiles = Vec::new();
        for ids in account_ids.chunks(PROFILE_QUERY_BATCH_SIZE) {
            let ids_json = serde_json::to_string(ids)?;
            let chunk_rows = {
                let conn = self.lock()?;
                let mut statement = conn.prepare_cached(
                    "SELECT account_id_hex, profile_json FROM directory_users
                     WHERE account_id_hex IN (SELECT value FROM json_each(?1))",
                )?;
                let rows = statement.query_map([&ids_json], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
                })?;
                let mut chunk_rows = Vec::new();
                for row in rows {
                    chunk_rows.push(row?);
                }
                chunk_rows
            };
            // Connection lock released before decoding this chunk; raw JSON strings
            // drop per chunk.
            for (id, json) in chunk_rows {
                profiles.push((id, optional_value(json)?));
            }
        }
        Ok(profiles)
    }

    pub(crate) fn profiles_for_ids(
        &self,
        account_ids: &[String],
    ) -> Result<Vec<(String, Option<DirectoryProfileSummary>)>, DirectoryError> {
        self.directory_user_profiles_for_ids(account_ids)
    }

    pub(crate) fn full_profiles_for_ids(
        &self,
        account_ids: &[String],
    ) -> Result<Vec<(String, Option<UserProfileMetadata>)>, DirectoryError> {
        self.directory_user_profiles_for_ids(account_ids)
    }

    /// Public identity/profile fields only: no follow, key-package, or local-label reads.
    /// Profile-less promoted identities remain searchable by npub or pubkey.
    /// Search includes un-promoted profiles without making them sync candidates.
    /// Empty IDs return up to 10,000 matching identities; requested IDs also return nonmatches.
    /// Rank is quality * 6 + field (name, nip05, display_name, about, npub, pubkey);
    /// exact, prefix, and contains qualities are 0, 1, and 2. Ranks >= 18 do not match.
    /// The caller normalizes `query`; haystacks are Unicode-lowercased without trimming.
    pub(crate) fn public_search_records(
        &self,
        now: i64,
        query: &str,
        account_ids: &[String],
    ) -> Result<Vec<SearchProfile>, DirectoryError> {
        let decode_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<SearchProfile> {
            Ok((
                storage_sqlite::PublicDirectoryProfileRecord {
                    account_id_hex: row.get(0)?,
                    npub: row.get(1)?,
                    profile_json: row.get(2)?,
                },
                row.get::<_, Option<String>>(3)?
                    .map(|value| {
                        value.parse::<u64>().map_err(|error| {
                            rusqlite::Error::FromSqlConversionFailure(
                                3,
                                rusqlite::types::Type::Text,
                                Box::new(error),
                            )
                        })
                    })
                    .transpose()?,
                row.get(4)?,
            ))
        };
        let conn = self.lock()?;
        let mut records = Vec::new();
        if account_ids.is_empty() {
            // Select the current winner before testing its text. A newer,
            // nonmatching profile must suppress an older matching tier.
            let mut statement = conn.prepare_cached(PUBLIC_SEARCH_ALL_SQL)?;
            let rows = statement.query_map(params![now, query], decode_row)?;
            for row in rows {
                records.push(row?);
            }
        } else {
            let mut statement = conn.prepare_cached(PUBLIC_SEARCH_BY_IDS_SQL)?;
            for ids in account_ids.chunks(PROFILE_QUERY_BATCH_SIZE) {
                let ids_json = serde_json::to_string(ids)?;
                let rows = statement.query_map(params![now, query, &ids_json], decode_row)?;
                for row in rows {
                    records.push(row?);
                }
            }
        }
        Ok(records)
    }

    /// Look an account up for search: the promoted directory tier first, then
    /// the un-promoted search graph.
    ///
    /// `now` is Unix seconds and decides whether a cached search-graph profile
    /// has expired. It is a parameter rather than read from the clock here so
    /// one traversal resolves a whole layer against a single instant, and so
    /// expiry is directly testable.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn search_record(
        &self,
        account_id_hex: &str,
        now: i64,
    ) -> Result<Option<UserDirectoryRecord>, DirectoryError> {
        if let Some(record) = self.entry(account_id_hex)? {
            return Ok(Some(record));
        }
        self.search_graph_record(account_id_hex, now)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn put(&self, entry: &UserDirectoryRecord) -> Result<(), DirectoryError> {
        self.put_with_reason(entry, "directory")
    }

    pub(crate) fn put_with_reason(
        &self,
        entry: &UserDirectoryRecord,
        reason: &str,
    ) -> Result<(), DirectoryError> {
        #[cfg(any(test, feature = "test-support"))]
        self.put_count.fetch_add(1, Ordering::SeqCst);
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        Self::put_with_reason_locked(&tx, entry, reason)?;
        tx.commit()?;
        Ok(())
    }

    fn put_with_reason_locked(
        conn: &Connection,
        entry: &UserDirectoryRecord,
        reason: &str,
    ) -> Result<(), DirectoryError> {
        let now = unix_now_seconds() as i64;
        let follows_created_at = i64::try_from(entry.follows_created_at).unwrap_or(i64::MAX);
        conn.prepare_cached(
            "INSERT INTO directory_users (
                account_id_hex,
                npub,
                local_account_json,
                profile_json,
                relay_lists_json,
                key_package_json,
                follows_created_at,
                updated_at
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(account_id_hex) DO UPDATE SET
                npub = excluded.npub,
                local_account_json = excluded.local_account_json,
                profile_json = excluded.profile_json,
                relay_lists_json = excluded.relay_lists_json,
                key_package_json = excluded.key_package_json,
                follows_created_at = excluded.follows_created_at,
                updated_at = excluded.updated_at",
        )?
        .execute(params![
            &entry.account_id_hex,
            &entry.npub,
            optional_json(&entry.local_account)?,
            optional_json(&entry.profile)?,
            serde_json::to_string(&entry.relay_lists)?,
            optional_json(&entry.key_package)?,
            follows_created_at,
            now,
        ])?;
        Self::put_user_follows(conn, entry, reason, now)?;
        Self::put_search_graph_snapshot(conn, entry, now)
    }

    fn put_user_follows(
        conn: &Connection,
        entry: &UserDirectoryRecord,
        reason: &str,
        now: i64,
    ) -> Result<(), DirectoryError> {
        for (table, values) in [
            (FollowTable::User, &entry.follows),
            (FollowTable::SourceRelays, &entry.follow_source_relays),
        ] {
            Self::replace_follow_rows(conn, table, &entry.account_id_hex, values, now)?;
        }
        Self::remember_known_reason(conn, &entry.account_id_hex, reason, now)
    }

    fn directory_user_row(
        conn: &Connection,
        account_id_hex: &str,
    ) -> Result<Option<DirectoryUserRow>, DirectoryError> {
        conn.prepare_cached(
            "SELECT account_id_hex, npub, local_account_json, profile_json,
                    relay_lists_json, key_package_json, follows_created_at
             FROM directory_users
             WHERE account_id_hex = ?1",
        )?
        .query_row([account_id_hex], directory_user_row_from_row)
        .optional()
        .map_err(DirectoryError::from)
    }

    fn record_from_directory_user_row(
        conn: &Connection,
        row: DirectoryUserRow,
    ) -> Result<UserDirectoryRecord, DirectoryError> {
        let follows = Self::follow_rows(conn, FollowTable::User, &row.account_id_hex)?;
        let follow_source_relays =
            Self::follow_rows(conn, FollowTable::SourceRelays, &row.account_id_hex)?;
        decode_directory_user_row(row, follows, follow_source_relays)
    }

    /// Unexpired profiles recorded in the un-promoted search graph for
    /// `account_ids`. Rows without a profile or expired at `now` are omitted
    /// so callers can fall through to later caches.
    pub(crate) fn search_graph_profiles_for_ids(
        &self,
        account_ids: &[String],
        now: i64,
    ) -> Result<Vec<(String, String, UserProfileMetadata)>, DirectoryError> {
        if account_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut profiles = Vec::new();
        for ids in account_ids.chunks(PROFILE_QUERY_BATCH_SIZE) {
            let ids_json = serde_json::to_string(ids)?;
            let chunk_rows = {
                let conn = self.lock()?;
                let mut statement = conn.prepare_cached(
                    "SELECT account_id_hex, npub, profile_json
                     FROM directory_search_graph_users
                     WHERE account_id_hex IN (SELECT value FROM json_each(?1))
                       AND profile_json IS NOT NULL
                       AND (metadata_expires_at IS NULL OR metadata_expires_at > ?2)",
                )?;
                let rows = statement.query_map(params![&ids_json, now], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })?;
                let mut chunk_rows = Vec::new();
                for row in rows {
                    chunk_rows.push(row?);
                }
                chunk_rows
            };
            for (id, npub, json) in chunk_rows {
                profiles.push((id, npub, serde_json::from_str(&json)?));
            }
        }
        Ok(profiles)
    }

    /// The un-promoted search-graph record for an account, ignoring the
    /// promoted directory entirely.
    ///
    /// Callers that have already consulted the promoted tier want this rather
    /// than [`Self::search_record`]: a promoted row exists for reasons that
    /// carry no profile, and letting it answer would hide the profile cached
    /// here.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn search_graph_record(
        &self,
        account_id_hex: &str,
        now: i64,
    ) -> Result<Option<UserDirectoryRecord>, DirectoryError> {
        let conn = self.lock()?;
        let Some(row) = conn
            .prepare_cached(
                "SELECT account_id_hex, npub, profile_json, follows_known,
                        follows_created_at, metadata_expires_at
                 FROM directory_search_graph_users
                 WHERE account_id_hex = ?1",
            )?
            .query_row([account_id_hex], |row| {
                Ok(SearchGraphUserRow {
                    account_id_hex: row.get(0)?,
                    npub: row.get(1)?,
                    profile_json: row.get(2)?,
                    follows_known: row.get::<_, i64>(3)? != 0,
                    follows_created_at: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    metadata_expires_at: row.get(5)?,
                })
            })
            .optional()?
        else {
            return Ok(None);
        };
        let follows = if row.follows_known {
            Self::follow_rows(&conn, FollowTable::SearchGraph, &row.account_id_hex)?
        } else {
            Vec::new()
        };
        // Only the profile expires. Follow edges keep their own freshness, so a
        // stale profile must not take the account's graph edges down with it.
        let profile = match row.metadata_expires_at {
            Some(expires_at) if expires_at <= now => None,
            _ => optional_value(row.profile_json)?,
        };
        Ok(Some(UserDirectoryRecord {
            account_id_hex: row.account_id_hex,
            npub: row.npub,
            local_account: None,
            profile,
            follows,
            follow_source_relays: Vec::new(),
            follows_created_at: row.follows_created_at,
            relay_lists: AccountRelayListStatus::empty(),
            key_package: None,
        }))
    }

    fn put_search_graph_snapshot(
        conn: &Connection,
        entry: &UserDirectoryRecord,
        now: i64,
    ) -> Result<(), DirectoryError> {
        Self::put_search_graph_record_locked(
            conn,
            &DirectorySearchGraphRecord {
                account_id_hex: entry.account_id_hex.clone(),
                npub: entry.npub.clone(),
                profile: entry.profile.clone(),
                // An empty `directory_users` follow list with `follows_created_at == 0`
                // often means this promotion path has not observed a contact list. Do not
                // let that absence erase independently discovered search-graph edges; an
                // explicit timestamped empty list still records a known-empty contact list.
                follows: (!entry.follows.is_empty() || entry.follows_created_at > 0)
                    .then(|| entry.follows.clone()),
                metadata_updated_at: entry.profile.as_ref().map(|profile| profile.created_at),
                metadata_expires_at: None,
            },
            entry.follows_created_at,
            now,
        )
    }

    /// Follow edges recorded for `account_id_hex` in the un-promoted search
    /// graph.
    ///
    /// `None` means no contact list has been observed for them yet, which is
    /// different from `Some(vec![])` -- an observed list that follows nobody.
    /// Traversal needs the distinction: the first is a candidate to fetch, the
    /// second is a settled dead end.
    pub(crate) fn search_graph_follows(
        &self,
        account_id_hex: &str,
    ) -> Result<Option<Vec<String>>, DirectoryError> {
        let conn = self.lock()?;
        let known = conn
            .prepare_cached(
                "SELECT follows_known FROM directory_search_graph_users WHERE account_id_hex = ?1",
            )?
            .query_row([account_id_hex], |row| row.get::<_, i64>(0))
            .optional()?
            .is_some_and(|known| known != 0);
        if !known {
            return Ok(None);
        }
        Self::follow_rows(&conn, FollowTable::SearchGraph, account_id_hex).map(Some)
    }

    /// Follow edges recorded for `account_ids` in the un-promoted search graph.
    ///
    /// Accounts whose contact list has been observed (`follows_known != 0`) are
    /// present in the returned map (with an empty `Vec` when they follow
    /// nobody); unobserved accounts are omitted.
    pub(crate) fn search_graph_follows_for_ids(
        &self,
        account_ids: &[String],
    ) -> Result<HashMap<String, Vec<String>>, DirectoryError> {
        if account_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let mut follows_by_account = HashMap::<String, Vec<String>>::new();
        for ids in account_ids.chunks(PROFILE_QUERY_BATCH_SIZE) {
            let ids_json = serde_json::to_string(ids)?;
            let conn = self.lock()?;
            let mut statement = conn.prepare_cached(
                "SELECT u.account_id_hex, f.follow_account_id_hex
                 FROM directory_search_graph_users AS u
                 LEFT JOIN directory_search_graph_follows AS f
                   ON f.account_id_hex = u.account_id_hex
                 WHERE u.follows_known != 0
                   AND u.account_id_hex IN (SELECT value FROM json_each(?1))
                 ORDER BY u.account_id_hex, f.position, f.follow_account_id_hex",
            )?;
            let rows = statement.query_map([&ids_json], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
            })?;
            let mut chunk_follows = HashMap::<String, Vec<String>>::new();
            for row in rows {
                let (account_id_hex, follow_account_id_hex) = row?;
                let follows = chunk_follows.entry(account_id_hex).or_default();
                if let Some(follow) = follow_account_id_hex {
                    follows.push(follow);
                }
            }
            for (account_id_hex, follows) in chunk_follows {
                follows_by_account.entry(account_id_hex).or_insert(follows);
            }
        }
        Ok(follows_by_account)
    }

    /// Record a batch of accounts in the un-promoted search graph in one
    /// transaction.
    ///
    /// The counterpart to [`Self::remember_search_graph_follows`] for profile
    /// metadata: it never touches `directory_users`, so accounts cached here
    /// stay invisible to `directory_sync_plan` and can never become live
    /// per-author subscriptions (mdk#687).
    pub(crate) fn put_search_graph_records(
        &self,
        records: &[DirectorySearchGraphRecord],
        now: i64,
    ) -> Result<(), DirectoryError> {
        if records.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        for record in records {
            Self::put_search_graph_record_locked(&tx, record, 0, now)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Record one account in the un-promoted search graph.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn put_search_graph_record(
        &self,
        record: &DirectorySearchGraphRecord,
        now: i64,
    ) -> Result<(), DirectoryError> {
        self.put_search_graph_records(std::slice::from_ref(record), now)
    }

    /// Record a remote contact list's follow edges in the search graph without
    /// promoting the author or its follows into known directory entries
    /// (`directory_users`). This keeps follow edges available for bounded
    /// directory search while avoiding the unbounded social-graph crawl that
    /// promoting every follow would trigger (mdk#687). The author's
    /// cached profile metadata in the search graph is preserved; only the
    /// follow edges are replaced, and only when the incoming event is not older
    /// than the cached `follows_created_at` (strictly newer when
    /// `require_strictly_newer` is set for live relay ingest).
    pub(crate) fn remember_search_graph_follows(
        &self,
        account_id_hex: &str,
        npub: &str,
        follows: &[String],
        created_at: u64,
        require_strictly_newer: bool,
    ) -> Result<(), DirectoryError> {
        let now = unix_now_seconds() as i64;
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let existing_created_at = Self::search_graph_follows_created_at(&tx, account_id_hex)?;
        if !follow_recency_accepts(existing_created_at, created_at, require_strictly_newer) {
            return Ok(());
        }
        let next_created_at = created_at.max(existing_created_at);
        let next_created_at_i64 = i64::try_from(next_created_at).unwrap_or(i64::MAX);
        tx.prepare_cached(
            "INSERT INTO directory_search_graph_users (
                account_id_hex,
                npub,
                follows_known,
                follows_updated_at,
                follows_created_at,
                created_at,
                updated_at
             )
             VALUES (?1, ?2, 1, ?3, ?4, ?3, ?3)
             ON CONFLICT(account_id_hex) DO UPDATE SET
                npub = excluded.npub,
                follows_known = 1,
                follows_updated_at = excluded.follows_updated_at,
                follows_created_at = excluded.follows_created_at,
                updated_at = excluded.updated_at",
        )?
        .execute(params![account_id_hex, npub, now, next_created_at_i64])?;
        Self::replace_follow_rows(&tx, FollowTable::SearchGraph, account_id_hex, follows, now)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn search_graph_follows_with_created_at(
        &self,
        account_id_hex: &str,
    ) -> Result<Option<(Vec<String>, u64)>, DirectoryError> {
        let conn = self.lock()?;
        let row = conn
            .prepare_cached(
                "SELECT follows_known, follows_created_at
                 FROM directory_search_graph_users
                 WHERE account_id_hex = ?1",
            )?
            .query_row([account_id_hex], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
            })
            .optional()?;
        let Some((known, created_at)) = row else {
            return Ok(None);
        };
        if known == 0 {
            return Ok(None);
        }
        let follows = Self::follow_rows(&conn, FollowTable::SearchGraph, account_id_hex)?;
        Ok(Some((follows, u64::try_from(created_at).unwrap_or(0))))
    }

    /// `created_at` of the contact lists held for one account, in its row of
    /// `directory_users` and in the search graph, without reading any follows.
    pub(crate) fn follow_list_dates(
        &self,
        account_id_hex: &str,
    ) -> Result<Vec<u64>, DirectoryError> {
        let conn = self.lock()?;
        let mut statement = conn.prepare_cached(
            "SELECT follows_created_at FROM directory_users WHERE account_id_hex = ?1
             UNION ALL
             SELECT follows_created_at FROM directory_search_graph_users WHERE account_id_hex = ?1",
        )?;
        let dates = statement.query_map([account_id_hex], |row| row.get::<_, i64>(0))?;
        dates
            .map(|date| Ok(u64::try_from(date?).unwrap_or(0)))
            .collect()
    }

    fn search_graph_follows_created_at(
        conn: &Connection,
        account_id_hex: &str,
    ) -> Result<u64, DirectoryError> {
        let existing = conn
            .prepare_cached(
                "SELECT follows_created_at FROM directory_search_graph_users WHERE account_id_hex = ?1",
            )?
            .query_row([account_id_hex], |row| row.get::<_, i64>(0))
            .optional()?
            .and_then(|value| u64::try_from(value).ok())
            .unwrap_or(0);
        Ok(existing)
    }

    fn put_search_graph_record_locked(
        conn: &Connection,
        record: &DirectorySearchGraphRecord,
        follows_created_at: u64,
        now: i64,
    ) -> Result<(), DirectoryError> {
        let metadata_updated_at = record
            .metadata_updated_at
            .and_then(|value| i64::try_from(value).ok());
        let metadata_expires_at = record
            .metadata_expires_at
            .and_then(|value| i64::try_from(value).ok());
        let (update_follows, next_follows_created_at) = if record.follows.is_some() {
            let existing_follows_created_at =
                Self::search_graph_follows_created_at(conn, &record.account_id_hex)?;
            let update_follows =
                follow_recency_accepts(existing_follows_created_at, follows_created_at, false);
            let next_follows_created_at = if update_follows && follows_created_at > 0 {
                follows_created_at
            } else {
                existing_follows_created_at
            };
            (update_follows, next_follows_created_at)
        } else {
            (false, 0)
        };
        let follows_updated_at = update_follows.then_some(now);
        let next_follows_created_at_i64 =
            i64::try_from(next_follows_created_at).unwrap_or(i64::MAX);
        conn.prepare_cached(
            "INSERT INTO directory_search_graph_users (
                account_id_hex,
                npub,
                profile_json,
                metadata_updated_at,
                metadata_expires_at,
                follows_known,
                follows_updated_at,
                follows_created_at,
                created_at,
                updated_at
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)
             ON CONFLICT(account_id_hex) DO UPDATE SET
                npub = excluded.npub,
                profile_json = excluded.profile_json,
                metadata_updated_at = excluded.metadata_updated_at,
                metadata_expires_at = excluded.metadata_expires_at,
                follows_known = CASE
                    WHEN ?10 THEN excluded.follows_known
                    ELSE directory_search_graph_users.follows_known
                END,
                follows_updated_at = CASE
                    WHEN ?10 THEN excluded.follows_updated_at
                    ELSE directory_search_graph_users.follows_updated_at
                END,
                follows_created_at = CASE
                    WHEN ?10 THEN excluded.follows_created_at
                    ELSE directory_search_graph_users.follows_created_at
                END,
                updated_at = excluded.updated_at",
        )?
        .execute(params![
            &record.account_id_hex,
            &record.npub,
            optional_json(&record.profile)?,
            metadata_updated_at,
            metadata_expires_at,
            i64::from(update_follows),
            follows_updated_at,
            next_follows_created_at_i64,
            now,
            update_follows,
        ])?;
        if update_follows && let Some(follows) = &record.follows {
            Self::replace_follow_rows(
                conn,
                FollowTable::SearchGraph,
                &record.account_id_hex,
                follows,
                now,
            )?;
        }
        Ok(())
    }

    fn replace_follow_rows(
        conn: &Connection,
        table: FollowTable,
        account_id_hex: &str,
        follows: &[String],
        now: i64,
    ) -> Result<(), DirectoryError> {
        conn.prepare_cached(table.delete_sql())?
            .execute([account_id_hex])?;
        if follows.is_empty() {
            return Ok(());
        }
        let mut insert = conn.prepare_cached(table.insert_sql())?;
        for (position, follow) in follows.iter().enumerate() {
            insert.execute(params![
                account_id_hex,
                follow,
                i64::try_from(position).unwrap_or(i64::MAX),
                now,
            ])?;
        }
        Ok(())
    }

    fn remember_known_reason(
        conn: &Connection,
        account_id_hex: &str,
        reason: &str,
        now: i64,
    ) -> Result<(), DirectoryError> {
        conn.prepare_cached(
            "INSERT INTO directory_known_user_reasons (
                account_id_hex,
                reason,
                first_seen_at,
                last_seen_at
             )
             VALUES (?1, ?2, ?3, ?3)
             ON CONFLICT(account_id_hex, reason) DO UPDATE SET
                last_seen_at = excluded.last_seen_at",
        )?
        .execute(params![account_id_hex, reason, now])?;
        Ok(())
    }

    fn follow_rows(
        conn: &Connection,
        table: FollowTable,
        account_id_hex: &str,
    ) -> Result<Vec<String>, DirectoryError> {
        let mut statement = conn.prepare_cached(table.select_sql())?;
        Ok(statement
            .query_map([account_id_hex], |row| row.get(0))?
            .collect::<Result<_, _>>()?)
    }

    fn table_exists_locked(conn: &Connection, table: &str) -> Result<bool, DirectoryError> {
        conn.query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table],
            |_| Ok(()),
        )
        .optional()
        .map(|value| value.is_some())
        .map_err(DirectoryError::from)
    }

    fn query_relay_health_observations(
        conn: &Connection,
    ) -> Result<Vec<RelayHealthObservationRecord>, DirectoryError> {
        let mut statement = conn.prepare_cached(
            "SELECT relay_url, probe_kind, last_healthy_unix, first_unhealthy_unix,
                    consecutive_failures, last_state, last_fault, checked_at_unix
             FROM relay_health_observations
             ORDER BY relay_url, probe_kind",
        )?;
        let rows = statement.query_map([], |row| {
            let last_healthy_unix = row
                .get::<_, Option<i64>>(2)?
                .and_then(|v| u64::try_from(v).ok());
            let first_unhealthy_unix = row
                .get::<_, Option<i64>>(3)?
                .and_then(|v| u64::try_from(v).ok());
            let consecutive_failures =
                u32::try_from(row.get::<_, i64>(4)?.max(0)).unwrap_or(u32::MAX);
            let checked_at_unix = u64::try_from(row.get::<_, i64>(7)?.max(0)).unwrap_or(0);
            Ok(RelayHealthObservationRecord {
                relay_url: row.get(0)?,
                probe_kind: row.get(1)?,
                last_healthy_unix,
                first_unhealthy_unix,
                consecutive_failures,
                last_state: row.get(5)?,
                last_fault: row.get(6)?,
                checked_at_unix,
            })
        })?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }

    fn query_relay_warning_dismissals(
        conn: &Connection,
    ) -> Result<Vec<RelayWarningDismissalRecord>, DirectoryError> {
        let mut statement = conn.prepare_cached(
            "SELECT warning_kind, affected_relays_fingerprint, severity,
                    dismissed_at_unix, expires_at_unix
             FROM relay_warning_dismissals
             ORDER BY warning_kind, affected_relays_fingerprint",
        )?;
        let rows = statement.query_map([], |row| {
            let dismissed_at_unix = u64::try_from(row.get::<_, i64>(3)?.max(0)).unwrap_or(0);
            let expires_at_unix = u64::try_from(row.get::<_, i64>(4)?.max(0)).unwrap_or(0);
            Ok(RelayWarningDismissalRecord {
                warning_kind: row.get(0)?,
                affected_relays_fingerprint: row.get(1)?,
                severity: row.get(2)?,
                dismissed_at_unix,
                expires_at_unix,
            })
        })?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }

    /// Load all persisted per-relay health observations and warning dismissals
    /// from one consistent SQLite snapshot.
    pub fn relay_health_snapshot(
        &self,
    ) -> Result<
        (
            Vec<RelayHealthObservationRecord>,
            Vec<RelayWarningDismissalRecord>,
        ),
        DirectoryError,
    > {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let observations = Self::query_relay_health_observations(&tx)?;
        let dismissals = Self::query_relay_warning_dismissals(&tx)?;
        Ok((observations, dismissals))
    }

    /// Load all persisted per-relay health observations for this account.
    pub fn relay_health_observations(
        &self,
    ) -> Result<Vec<RelayHealthObservationRecord>, DirectoryError> {
        let conn = self.lock()?;
        Self::query_relay_health_observations(&conn)
    }

    /// Upsert persisted per-relay health observations in one transaction.
    pub fn upsert_relay_health_observations(
        &self,
        observations: &[RelayHealthObservationRecord],
    ) -> Result<(), DirectoryError> {
        if observations.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        {
            let mut statement = tx.prepare_cached(
                "INSERT INTO relay_health_observations (
                    relay_url,
                    probe_kind,
                    last_healthy_unix,
                    first_unhealthy_unix,
                    consecutive_failures,
                    last_state,
                    last_fault,
                    checked_at_unix
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(relay_url, probe_kind) DO UPDATE SET
                    last_healthy_unix = excluded.last_healthy_unix,
                    first_unhealthy_unix = excluded.first_unhealthy_unix,
                    consecutive_failures = excluded.consecutive_failures,
                    last_state = excluded.last_state,
                    last_fault = excluded.last_fault,
                    checked_at_unix = excluded.checked_at_unix",
            )?;
            for record in observations {
                let last_healthy = record
                    .last_healthy_unix
                    .map(|v| i64::try_from(v).unwrap_or(i64::MAX));
                let first_unhealthy = record
                    .first_unhealthy_unix
                    .map(|v| i64::try_from(v).unwrap_or(i64::MAX));
                let checked_at = i64::try_from(record.checked_at_unix).unwrap_or(i64::MAX);
                statement.execute(params![
                    &record.relay_url,
                    &record.probe_kind,
                    last_healthy,
                    first_unhealthy,
                    i64::from(record.consecutive_failures),
                    &record.last_state,
                    &record.last_fault,
                    checked_at,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Delete obsolete persisted relay health observations whose
    /// `(relay_url, probe_kind, checked_at_unix)` still match `obsolete`
    /// exactly so a concurrently persisted newer check is never clobbered.
    pub fn delete_obsolete_relay_health_observations(
        &self,
        obsolete: &[(String, String, u64)],
    ) -> Result<(), DirectoryError> {
        if obsolete.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        {
            let mut statement = tx.prepare_cached(
                "DELETE FROM relay_health_observations
                 WHERE relay_url = ?1
                   AND probe_kind = ?2
                   AND checked_at_unix = ?3",
            )?;
            for (relay_url, probe_kind, checked_at_unix) in obsolete {
                let checked_at = i64::try_from(*checked_at_unix).unwrap_or(i64::MAX);
                statement.execute(params![relay_url, probe_kind, checked_at])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Load all persisted relay warning dismissals for this account.
    pub fn relay_warning_dismissals(
        &self,
    ) -> Result<Vec<RelayWarningDismissalRecord>, DirectoryError> {
        let conn = self.lock()?;
        Self::query_relay_warning_dismissals(&conn)
    }

    /// Persist a relay warning dismissal on `(warning_kind, affected_relays_fingerprint)`
    /// while opportunistically pruning expired rows. Unexpired sibling rows for
    /// the same warning kind (including a downgraded warning whose stored
    /// severity still matches the new dismissal's severity) are preserved; stale
    /// unmatched dismissals are pruned via [`Self::delete_stale_relay_warning_dismissals`].
    pub fn put_relay_warning_dismissal(
        &self,
        dismissal: &RelayWarningDismissalRecord,
    ) -> Result<(), DirectoryError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let dismissed_at = i64::try_from(dismissal.dismissed_at_unix).unwrap_or(i64::MAX);
        let expires_at = i64::try_from(dismissal.expires_at_unix).unwrap_or(i64::MAX);
        tx.prepare_cached(
            "DELETE FROM relay_warning_dismissals
             WHERE expires_at_unix <= ?1",
        )?
        .execute(params![dismissed_at])?;
        tx.prepare_cached(
            "INSERT OR REPLACE INTO relay_warning_dismissals (
                warning_kind,
                affected_relays_fingerprint,
                severity,
                dismissed_at_unix,
                expires_at_unix
             )
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?
        .execute(params![
            &dismissal.warning_kind,
            &dismissal.affected_relays_fingerprint,
            &dismissal.severity,
            dismissed_at,
            expires_at,
        ])?;
        tx.commit()?;
        Ok(())
    }

    /// Delete exact stale persisted dismissals (matched on all columns so a
    /// concurrently replaced dismissal for the same warning kind is never lost).
    pub fn delete_stale_relay_warning_dismissals(
        &self,
        stale: &[RelayWarningDismissalRecord],
    ) -> Result<(), DirectoryError> {
        if stale.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        {
            let mut statement = tx.prepare_cached(
                "DELETE FROM relay_warning_dismissals
                 WHERE warning_kind = ?1
                   AND affected_relays_fingerprint = ?2
                   AND severity = ?3
                   AND dismissed_at_unix = ?4
                   AND expires_at_unix = ?5",
            )?;
            for record in stale {
                let dismissed_at = i64::try_from(record.dismissed_at_unix).unwrap_or(i64::MAX);
                let expires_at = i64::try_from(record.expires_at_unix).unwrap_or(i64::MAX);
                statement.execute(params![
                    &record.warning_kind,
                    &record.affected_relays_fingerprint,
                    &record.severity,
                    dismissed_at,
                    expires_at,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Clear all persisted relay warning dismissals for this account.
    pub fn clear_relay_warning_dismissals(&self) -> Result<(), DirectoryError> {
        let conn = self.lock()?;
        conn.prepare_cached("DELETE FROM relay_warning_dismissals")?
            .execute([])?;
        Ok(())
    }
}

/// Persisted per-relay, per-probe-kind reachability/check observation stored in
/// `app-cache.sqlite3`.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayHealthObservationRecord {
    pub relay_url: String,
    pub probe_kind: String,
    pub last_healthy_unix: Option<u64>,
    pub first_unhealthy_unix: Option<u64>,
    pub consecutive_failures: u32,
    pub last_state: String,
    pub last_fault: Option<String>,
    pub checked_at_unix: u64,
}

impl std::fmt::Debug for RelayHealthObservationRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayHealthObservationRecord")
            .field("relay_url", &"<redacted>")
            .field("probe_kind", &self.probe_kind)
            .field("last_healthy_unix", &self.last_healthy_unix)
            .field("first_unhealthy_unix", &self.first_unhealthy_unix)
            .field("consecutive_failures", &self.consecutive_failures)
            .field("last_state", &self.last_state)
            .field("last_fault", &self.last_fault)
            .field("checked_at_unix", &self.checked_at_unix)
            .finish()
    }
}

/// Persisted per-account relay warning dismissal / snooze record stored in `app-cache.sqlite3`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayWarningDismissalRecord {
    pub warning_kind: String,
    pub affected_relays_fingerprint: String,
    pub severity: String,
    pub dismissed_at_unix: u64,
    pub expires_at_unix: u64,
}

fn search_match_quality(haystack: &str, query: &str) -> u8 {
    if query.is_empty() {
        return 3;
    }
    if haystack.is_ascii() {
        if !query.is_ascii() {
            return 3;
        }
        let haystack = haystack.as_bytes();
        let query = query.as_bytes();
        if haystack.eq_ignore_ascii_case(query) {
            0
        } else if haystack
            .get(..query.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(query))
        {
            1
        } else if haystack
            .windows(query.len())
            .any(|part| part.eq_ignore_ascii_case(query))
        {
            2
        } else {
            3
        }
    } else {
        let haystack = haystack.to_lowercase();
        if haystack == query {
            0
        } else if haystack.starts_with(query) {
            1
        } else if haystack.contains(query) {
            2
        } else {
            3
        }
    }
}

fn record_directory_cache_open() {
    tracing::debug!(
        target: "nostr_directory::cache",
        method = "directory_cache_open",
        "opening directory cache"
    );
}

pub(crate) fn follow_recency_accepts(
    cached_created_at: u64,
    incoming_created_at: u64,
    require_strictly_newer: bool,
) -> bool {
    if cached_created_at == 0 {
        return true;
    }
    if incoming_created_at == 0 {
        return false;
    }
    if require_strictly_newer {
        incoming_created_at > cached_created_at
    } else {
        incoming_created_at >= cached_created_at
    }
}

struct DirectoryUserRow {
    account_id_hex: String,
    npub: String,
    local_account_json: Option<String>,
    profile_json: Option<String>,
    relay_lists_json: String,
    key_package_json: Option<String>,
    follows_created_at: u64,
}

#[derive(Clone, Copy)]
enum FollowTable {
    User,
    SearchGraph,
    SourceRelays,
}

impl FollowTable {
    fn select_sql(self) -> &'static str {
        match self {
            Self::User => {
                "SELECT follow_account_id_hex FROM directory_user_follows
                 WHERE account_id_hex = ?1
                 ORDER BY position, follow_account_id_hex"
            }
            Self::SearchGraph => {
                "SELECT follow_account_id_hex FROM directory_search_graph_follows
                 WHERE account_id_hex = ?1
                 ORDER BY position, follow_account_id_hex"
            }
            Self::SourceRelays => {
                "SELECT relay_url FROM directory_follow_source_relays
             WHERE account_id_hex = ?1
             ORDER BY position, relay_url"
            }
        }
    }

    fn delete_sql(self) -> &'static str {
        match self {
            Self::User => "DELETE FROM directory_user_follows WHERE account_id_hex = ?1",
            Self::SearchGraph => {
                "DELETE FROM directory_search_graph_follows WHERE account_id_hex = ?1"
            }
            Self::SourceRelays => {
                "DELETE FROM directory_follow_source_relays WHERE account_id_hex = ?1"
            }
        }
    }

    fn insert_sql(self) -> &'static str {
        match self {
            Self::User => {
                "INSERT INTO directory_user_follows (
                     account_id_hex,
                     follow_account_id_hex,
                     position,
                     updated_at
                  )
                  VALUES (?1, ?2, ?3, ?4)"
            }
            Self::SearchGraph => {
                "INSERT INTO directory_search_graph_follows (
                     account_id_hex,
                     follow_account_id_hex,
                     position,
                     updated_at
                  )
                  VALUES (?1, ?2, ?3, ?4)"
            }
            Self::SourceRelays => {
                "INSERT INTO directory_follow_source_relays (
                account_id_hex,
                relay_url,
                position,
                updated_at
             )
             VALUES (?1, ?2, ?3, ?4)"
            }
        }
    }
}

fn decode_directory_user_row(
    row: DirectoryUserRow,
    follows: Vec<String>,
    follow_source_relays: Vec<String>,
) -> Result<UserDirectoryRecord, DirectoryError> {
    Ok(UserDirectoryRecord {
        account_id_hex: row.account_id_hex,
        npub: row.npub,
        local_account: optional_value(row.local_account_json)?,
        profile: optional_value(row.profile_json)?,
        follows,
        follow_source_relays,
        follows_created_at: row.follows_created_at,
        relay_lists: serde_json::from_str(&row.relay_lists_json)?,
        key_package: optional_value(row.key_package_json)?,
    })
}

#[cfg(any(test, feature = "test-support"))]
struct SearchGraphUserRow {
    account_id_hex: String,
    npub: String,
    profile_json: Option<String>,
    follows_known: bool,
    follows_created_at: u64,
    metadata_expires_at: Option<i64>,
}

pub struct DirectorySearchGraphRecord {
    pub account_id_hex: String,
    pub npub: String,
    pub profile: Option<UserProfileMetadata>,
    pub follows: Option<Vec<String>>,
    pub metadata_updated_at: Option<u64>,
    pub metadata_expires_at: Option<u64>,
}

fn directory_user_row_from_row(
    row: &rusqlite::Row<'_>,
) -> Result<DirectoryUserRow, rusqlite::Error> {
    Ok(DirectoryUserRow {
        account_id_hex: row.get(0)?,
        npub: row.get(1)?,
        local_account_json: row.get(2)?,
        profile_json: row.get(3)?,
        relay_lists_json: row.get(4)?,
        key_package_json: row.get(5)?,
        follows_created_at: u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0),
    })
}

fn optional_json<T>(value: &Option<T>) -> Result<Option<String>, DirectoryError>
where
    T: Serialize,
{
    value
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(DirectoryError::from)
}

fn optional_value<T>(json: Option<String>) -> Result<Option<T>, DirectoryError>
where
    T: DeserializeOwned,
{
    json.map(|json| serde_json::from_str(&json))
        .transpose()
        .map_err(DirectoryError::from)
}

#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use crate::{Directory, DirectoryAccount, DirectoryResources};
    use nostr::prelude::Keys;
    use std::time::Duration;

    type Sample = (String, String, u64);
    #[derive(Clone, Default)]
    pub(crate) struct Samples(pub(crate) Arc<std::sync::Mutex<Vec<Sample>>>);

    #[derive(Clone)]
    pub(crate) struct CacheResources {
        pub(crate) samples: Samples,
        pub(crate) account: DirectoryAccount,
        pub(crate) cache: DirectoryCache,
        shared: storage_sqlite::SqliteSharedStorage,
    }

    impl DirectoryResources for CacheResources {
        fn local_accounts(&self) -> Result<Vec<DirectoryAccount>, DirectoryError> {
            Ok(vec![self.account.clone()])
        }

        fn account_id_for_label(&self, _: &str) -> Result<String, DirectoryError> {
            Ok(self.account.account_id_hex.clone())
        }

        fn current_caches(&self) -> Result<Vec<crate::DirectoryCache>, DirectoryError> {
            Ok(vec![self.cache.clone()])
        }

        fn cache_for_account(
            &self,
            _: &DirectoryAccount,
        ) -> Result<crate::DirectoryCache, DirectoryError> {
            Ok(self.cache.clone())
        }

        fn shared_storage(&self) -> Result<storage_sqlite::SqliteSharedStorage, DirectoryError> {
            Ok(self.shared.clone())
        }

        fn directory_entry_changed(&self, _: &str) {}

        fn account_key_package_published(&self, _: &str) {}
    }

    pub(crate) fn in_memory() -> Directory<CacheResources> {
        directory(DirectoryCache::from_connection(Connection::open_in_memory().unwrap()).unwrap())
    }

    pub(crate) fn directory(cache: DirectoryCache) -> Directory<CacheResources> {
        let resources = CacheResources {
            samples: Samples::default(),
            account: DirectoryAccount {
                account_id_hex: Keys::generate().public_key().to_hex(),
                label: "fixture".into(),
                local_signing: true,
                active_signing: true,
            },
            cache,
            shared: storage_sqlite::SqliteSharedStorage::in_memory().unwrap(),
        };
        let config = crate::DirectoryConfig {
            directory_relays: vec![],
            default_relays: vec![],
            discovery_indexers: vec![],
            max_future_skew: Duration::from_secs(60),
            open_ranking: None,
            fallback_seeds: vec![],
            http_builder: || Err("test HTTP builder unused"),
            test_clock: None,
        };
        Directory::new(
            resources,
            config,
            transport_nostr::MarmotRelayPlane::full_history(),
            crate::DirectoryState::default(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::npub_for_account_id_lossy;
    use crate::{AccountRelayListStatus, UserProfileMetadata};

    #[test]
    fn profile_batch_skips_metadata() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        thread_local! {
            static SELECTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        }
        let (_root, cache) = test_cache();
        cache.lock().unwrap().execute(
            "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<1000)
             INSERT INTO directory_users(account_id_hex,npub,profile_json,relay_lists_json,updated_at)
             SELECT printf('%064x',x),'npub',NULL,?1,0 FROM n;",
            [serde_json::to_string(&AccountRelayListStatus::empty()).unwrap()],
        ).unwrap();
        let ids = (1..=1000)
            .map(|id| format!("{id:064x}"))
            .collect::<Vec<_>>();
        cache
            .lock()
            .unwrap()
            .trace_v2(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(|event: TraceEvent<'_>| {
                    if let TraceEvent::Stmt(_, sql) = event
                        && sql.starts_with("SELECT")
                    {
                        SELECTS.set(SELECTS.get() + 1);
                    }
                }),
            )
            .unwrap();
        for id in &ids {
            assert!(cache.entry(id).unwrap().is_some());
        }
        assert_eq!(SELECTS.replace(0), 3000);
        assert_eq!(cache.profiles_for_ids(&ids).unwrap().len(), ids.len());
        assert_eq!(SELECTS.replace(0), 2);
        cache
            .lock()
            .unwrap()
            .trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
            .unwrap();
        cache
            .lock()
            .unwrap()
            .execute("UPDATE directory_users SET relay_lists_json = 'broken'", [])
            .unwrap();
        assert!(cache.entry(&ids[0]).is_err());
        assert!(cache.profiles_for_ids(&[]).unwrap().is_empty());
        assert_eq!(cache.profiles_for_ids(&ids).unwrap().len(), ids.len());
        let selected = cache.profiles_for_ids(&ids[10..12]).unwrap();
        assert_eq!(selected.len(), 2);
        assert!(selected.iter().all(|(id, _)| ids[10..12].contains(id)));
    }

    #[test]
    fn search_graph_batch_reads_and_writes_stay_bounded_and_preserve_semantics() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        thread_local! {
            static SELECTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
            static BEGINS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        }
        let (_root, cache) = test_cache();
        let now = 1_700_000_000_i64;
        let ids: Vec<String> = (1..=1000).map(|id| format!("{id:064x}")).collect();
        let follow_a = format!("{:064x}", 10_001);
        let follow_b = format!("{:064x}", 10_002);

        // Pre-seed follows for id 0 (populated, reverse lex order) and id 1 (known empty)
        // so batch profile writes with `follows: None` must preserve them untouched.
        cache
            .remember_search_graph_follows(
                &ids[0],
                &npub_for_account_id_lossy(&ids[0]),
                &[follow_b.clone(), follow_a.clone()],
                500,
                false,
            )
            .unwrap();
        cache
            .remember_search_graph_follows(
                &ids[1],
                &npub_for_account_id_lossy(&ids[1]),
                &[],
                600,
                false,
            )
            .unwrap();

        let records: Vec<DirectorySearchGraphRecord> = ids
            .iter()
            .enumerate()
            .filter_map(|(index, id)| {
                // Leave id 2 profile-less, id 3 expired at `now`, id 4 expiring at `now + 1`.
                if index == 2 {
                    return None;
                }
                let expiry = match index {
                    3 => Some(now as u64),
                    4 => Some((now + 1) as u64),
                    _ => Some((now + SEARCH_GRAPH_PROFILE_TTL_SECONDS) as u64),
                };
                Some(DirectorySearchGraphRecord {
                    account_id_hex: id.clone(),
                    npub: npub_for_account_id_lossy(id),
                    profile: Some(UserProfileMetadata {
                        name: Some(format!("user-{index}")),
                        created_at: 100 + index as u64,
                        ..Default::default()
                    }),
                    follows: None,
                    metadata_updated_at: Some(100 + index as u64),
                    metadata_expires_at: expiry,
                })
            })
            .collect();

        cache
            .lock()
            .unwrap()
            .trace_v2(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(|event: TraceEvent<'_>| {
                    if let TraceEvent::Stmt(_, sql) = event {
                        if sql.starts_with("SELECT") {
                            SELECTS.set(SELECTS.get() + 1);
                        } else if sql.starts_with("BEGIN") {
                            BEGINS.set(BEGINS.get() + 1);
                        }
                    }
                }),
            )
            .unwrap();

        cache.put_search_graph_records(&records, now).unwrap();
        assert_eq!(BEGINS.replace(0), 1, "batch write must use one transaction");
        assert_eq!(
            SELECTS.replace(0),
            0,
            "profile-only search-graph writes must skip follows_created_at probes"
        );

        let profiles = cache.search_graph_profiles_for_ids(&ids, now).unwrap();
        assert_eq!(SELECTS.replace(0), 2, "1000 IDs must read in 2 chunks");
        assert_eq!(profiles.len(), 998, "profile-less and expired rows omitted");
        assert!(
            !profiles
                .iter()
                .any(|(id, _, _)| id == &ids[2] || id == &ids[3])
        );
        assert!(
            profiles
                .iter()
                .any(|(id, _, p)| { id == &ids[4] && p.name.as_deref() == Some("user-4") })
        );

        // Pass duplicate ids[0] spanning chunk boundary to verify no duplicate follow edges.
        let mut follow_query_ids = ids.clone();
        follow_query_ids.push(ids[0].clone());
        let follows = cache
            .search_graph_follows_for_ids(&follow_query_ids)
            .unwrap();
        assert_eq!(SELECTS.replace(0), 2, "1001 IDs must read in 2 chunks");
        assert_eq!(follows.len(), 2);
        assert_eq!(
            follows.get(&ids[0]),
            Some(&vec![follow_b.clone(), follow_a.clone()]),
            "position order preserved and cross-chunk duplicates do not duplicate edges"
        );
        assert_eq!(
            follows.get(&ids[1]),
            Some(&Vec::new()),
            "known-empty contact list distinguished from unknown"
        );
        assert!(!follows.contains_key(&ids[2]));

        cache
            .lock()
            .unwrap()
            .trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
            .unwrap();

        // Pre-existing follows_created_at must remain intact after profile-only write.
        assert_eq!(
            cache.search_graph_follows_with_created_at(&ids[0]).unwrap(),
            Some((vec![follow_b, follow_a], 500))
        );
        assert_eq!(
            cache.search_graph_follows_with_created_at(&ids[1]).unwrap(),
            Some((Vec::new(), 600))
        );
    }

    fn test_cache() -> (tempfile::TempDir, DirectoryCache) {
        let dir = tempfile::tempdir().unwrap();
        let key = SqlCipherKey::raw([0x42; 32]);
        let cache = DirectoryCache::open(dir.path().join("directory.sqlite3"), &key).unwrap();
        (dir, cache)
    }

    fn account_id(value: u8) -> String {
        format!("{value:064x}")
    }

    fn directory_record(account_id_hex: String, follows: Vec<String>) -> UserDirectoryRecord {
        UserDirectoryRecord {
            npub: npub_for_account_id_lossy(&account_id_hex),
            account_id_hex,
            local_account: None,
            profile: Some(UserProfileMetadata {
                name: Some("alice".to_owned()),
                created_at: 1_700_000_001,
                source_relays: vec!["wss://profiles.example".to_owned()],
                ..Default::default()
            }),
            follows,
            follow_source_relays: vec!["wss://follows.example".to_owned()],
            follows_created_at: 0,
            relay_lists: AccountRelayListStatus::empty(),
            key_package: None,
        }
    }

    fn migration_rows(conn: &Connection) -> Vec<(i64, String)> {
        conn.prepare("SELECT version, name FROM app_cache_schema_migrations ORDER BY version")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn public_search_materialization_stops_at_its_cap() {
        let (_dir, cache) = test_cache();
        {
            let conn = cache.lock().unwrap();
            // Deliberately not deserializable as UserProfileMetadata: the raw
            // projection must not decode even a matching profile.
            conn.execute(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<10002)
                 INSERT INTO directory_users(account_id_hex,npub,profile_json,relay_lists_json,updated_at)
                 SELECT printf('%064x',x),'npub',
                     json_object('created_at',1,'name',CASE WHEN x=1 THEN 'other' ELSE 'alice' END,
                                 'source_relays',42), '{}', 0 FROM n",
                [],
            ).unwrap();
            conn.execute(
                "INSERT INTO directory_search_graph_users
                     (account_id_hex,npub,profile_json,created_at,updated_at)
                 SELECT account_id_hex,npub,profile_json,0,0 FROM directory_users",
                [],
            )
            .unwrap();
        }
        // Mirrored rows consume one identity slot, not two.
        let rows = cache.public_search_records(i64::MAX, "alice", &[]).unwrap();
        assert_eq!(rows.len(), 10000);
        assert_eq!(rows[0].0.account_id_hex, format!("{:064x}", 2));
        assert_eq!(rows[9999].0.account_id_hex, format!("{:064x}", 10001));
        assert!(
            rows.iter()
                .all(|(_, timestamp, rank)| *timestamp == Some(1) && *rank == 0)
        );

        // Requested IDs bypass the candidate cap and matching predicate, and
        // cross SQLite's historical variable bound without losing winners.
        let ids = (1..=10002)
            .map(|id| format!("{id:064x}"))
            .collect::<Vec<_>>();
        let rows = cache.public_search_records(0, "alice", &ids).unwrap();
        assert_eq!(rows.len(), ids.len());
        assert_eq!(rows[0].0.account_id_hex, ids[0]);
        assert_eq!(rows[0].2, 18);
        assert_eq!(rows.last().unwrap().0.account_id_hex, ids[10001]);
    }

    #[test]
    fn public_search_uses_current_profile_across_tiers() {
        let (_dir, cache) = test_cache();
        let mut promoted = directory_record(account_id(1), vec![]);
        cache.put(&promoted).unwrap();
        let mut newer = promoted.profile.clone().unwrap();
        newer.created_at += 1;
        newer.name = Some("new name".into());
        let mut graph = DirectorySearchGraphRecord {
            account_id_hex: account_id(1),
            npub: "npub-new".into(),
            profile: Some(newer.clone()),
            follows: None,
            metadata_updated_at: Some(newer.created_at),
            metadata_expires_at: Some(10),
        };
        let check_nonmatch = |graph: &DirectorySearchGraphRecord| {
            cache.put_search_graph_record(graph, 0).unwrap();
            assert!(
                cache
                    .public_search_records(0, "alice", &[])
                    .unwrap()
                    .is_empty()
            );
        };
        check_nonmatch(&graph);
        let ids = [account_id(1)];
        let rows = cache.public_search_records(0, "alice", &ids).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].0.profile_json,
            optional_json(&Some(newer.clone())).unwrap()
        );
        assert_eq!(rows[0].1, Some(newer.created_at));
        assert_eq!(rows[0].2, 18);

        // Expiry makes the promoted profile current again at the exact bound.
        let rows = cache.public_search_records(10, "alice", &[]).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].2, 0);

        // The promoted tier wins ties, and a newer nonmatch there likewise
        // suppresses an older matching graph profile.
        promoted.profile = Some(newer.clone());
        cache.put(&promoted).unwrap();
        let mut older = newer.clone();
        older.name = Some("alice".into());
        graph.profile = Some(older.clone());
        graph.metadata_expires_at = None;
        check_nonmatch(&graph);
        assert_eq!(
            cache.public_search_records(0, "new name", &[]).unwrap()[0]
                .0
                .npub,
            promoted.npub
        );
        older.created_at -= 1;
        graph.profile = Some(older);
        check_nonmatch(&graph);
        assert_eq!(
            cache.public_search_records(0, "alice", &ids).unwrap()[0]
                .0
                .profile_json,
            optional_json(&promoted.profile).unwrap()
        );
    }

    #[test]
    fn public_search_ranks_unicode_and_literal_fields_without_trimming() {
        let (_dir, cache) = test_cache();
        let mut promoted = directory_record(account_id(1), vec![]);
        promoted.profile = None;
        promoted.npub = "npub-IDENTITY".into();
        cache.put(&promoted).unwrap();
        let rows = cache
            .public_search_records(0, "npub-identity", &[])
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].1, rows[0].2), (None, 4));
        assert_eq!(
            cache.public_search_records(0, &account_id(1), &[]).unwrap()[0].2,
            5
        );

        for (field, value, query, expected) in [
            ("name", "ÉCOLE", "école", Some(0)),
            ("name", "\u{212a}elvin", "kelvin", Some(0)),
            ("name", "İ", "i\u{307}", Some(0)),
            ("name", "ÉCOLE du soir", "école", Some(6)),
            ("name", "une ÉCOLE ici", "école", Some(12)),
            ("name", " ÉCOLE ", "école", Some(12)),
            ("name", "50%_done", "50%_", Some(6)),
            ("name", "500xdone", "50%_", None),
            ("nip05", "ÉCOLE", "école", Some(1)),
            ("display_name", "ÉCOLE", "école", Some(2)),
            ("about", "ÉCOLE", "école", Some(3)),
        ] {
            let json = serde_json::json!({field: value});
            cache
                .lock()
                .unwrap()
                .execute(
                    "UPDATE directory_users SET profile_json = ?1",
                    [json.to_string()],
                )
                .unwrap();
            let rows = cache.public_search_records(0, query, &[]).unwrap();
            assert_eq!(
                rows.first().map(|row| row.2),
                expected,
                "{field}: {value:?}"
            );
            if let Some(row) = rows.first() {
                assert_eq!(row.1, Some(0));
            }
        }
    }

    #[test]
    fn migration_fresh_encrypted_cache_and_reopen_are_idempotent() {
        let (dir, cache) = test_cache();
        {
            let conn = cache.lock().unwrap();
            assert_eq!(
                migration_rows(&conn),
                vec![
                    (1, "0001_directory_cache".into()),
                    (2, "0002_public_event_previews".into()),
                    (3, "0003_follow_availability".into()),
                    (4, "0004_follows_created_at".into()),
                    (5, "0005_public_event_share_reference".into()),
                    (6, "0006_follow_availability_ciphersuite".into()),
                    (7, "0007_relay_health_persistence".into()),
                ]
            );
            let count: i64 = conn.query_row(
                "SELECT count(*) FROM sqlite_master WHERE name LIKE 'directory_%' AND type IN ('table', 'index')",
                [], |row| row.get(0)).unwrap();
            assert_eq!(count, 8);
            // A repeated migration would attempt to insert or update this ledger.
            conn.execute_batch("CREATE TRIGGER prevent_migration_insert BEFORE INSERT ON app_cache_schema_migrations BEGIN SELECT RAISE(ABORT, 'rerun'); END;
                CREATE TRIGGER prevent_migration_update BEFORE UPDATE ON app_cache_schema_migrations BEGIN SELECT RAISE(ABORT, 'rerun'); END;").unwrap();
        }
        cache.close().unwrap();
        let key = SqlCipherKey::raw([0x42; 32]);
        let cache = DirectoryCache::open(dir.path().join("directory.sqlite3"), &key).unwrap();
        assert_eq!(migration_rows(&cache.lock().unwrap()).len(), 7);
    }

    #[test]
    fn migration_adopts_unversioned_cache_preserving_both_tiers() {
        let (dir, cache) = test_cache();
        let record = directory_record(account_id(1), vec![account_id(2)]);
        cache.put(&record).unwrap();
        cache
            .remember_search_graph_follows(
                &account_id(3),
                "search-only",
                &[account_id(4)],
                0,
                false,
            )
            .unwrap();
        cache
            .lock()
            .unwrap()
            // An unversioned cache predates every later migration.
            .execute_batch(
                "DROP TABLE app_cache_schema_migrations;
                 DROP TABLE public_event_previews;
                 DROP TABLE follow_availability;
                 DROP TABLE relay_health_observations;
                 DROP TABLE relay_warning_dismissals;
                 ALTER TABLE directory_users DROP COLUMN follows_created_at;
                 ALTER TABLE directory_search_graph_users DROP COLUMN follows_created_at;",
            )
            .unwrap();
        cache.close().unwrap();
        let key = SqlCipherKey::raw([0x42; 32]);
        let cache = DirectoryCache::open(dir.path().join("directory.sqlite3"), &key).unwrap();
        assert_eq!(
            cache.entry(&record.account_id_hex).unwrap().unwrap(),
            record
        );
        assert!(cache.entry(&account_id(3)).unwrap().is_none());
        assert_eq!(
            cache.search_graph_follows(&account_id(3)).unwrap(),
            Some(vec![account_id(4)])
        );
        assert_eq!(migration_rows(&cache.lock().unwrap()).len(), 7);
    }

    #[test]
    fn migration_refuses_future_version_and_unexpected_name() {
        let (dir, cache) = test_cache();
        cache
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO app_cache_schema_migrations VALUES (8, 'private-name', 0)",
                [],
            )
            .unwrap();
        cache.close().unwrap();
        let key = SqlCipherKey::raw([0x42; 32]);
        let path = dir.path().join("directory.sqlite3");
        assert!(matches!(
            DirectoryCache::open(path.clone(), &key),
            Err(DirectoryError::Storage(
                cgka_traits::storage::StorageError::UnsupportedSchemaVersion {
                    found: 8,
                    latest_supported: 7
                }
            ))
        ));
        let conn = Connection::open(&path).unwrap();
        open_hardened_sqlcipher(&conn, &key, SqlCipherHardening::live_cache()).unwrap();
        conn.execute_batch(
            "DELETE FROM app_cache_schema_migrations WHERE version = 8;
            UPDATE app_cache_schema_migrations SET name = 'private-name'",
        )
        .unwrap();
        drop(conn);
        let error = DirectoryCache::open(path, &key).unwrap_err();
        assert!(!error.to_string().contains("private-name"));
    }

    #[test]
    fn migration_partial_schema_is_not_adopted() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE directory_users (account_id_hex TEXT PRIMARY KEY NOT NULL)",
        )
        .unwrap();
        assert!(migrations::run_all(&mut conn).is_err());
        assert!(
            !DirectoryCache::table_exists_locked(&conn, "directory_search_graph_users").unwrap()
        );
        assert!(
            !DirectoryCache::table_exists_locked(&conn, "app_cache_schema_migrations").unwrap()
        );
    }

    #[test]
    #[cfg(unix)]
    fn directory_cache_db_is_owner_only_on_disk() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let key = SqlCipherKey::raw([0x42; 32]);
        let path = dir.path().join("directory.sqlite3");
        let _cache = DirectoryCache::open(path.clone(), &key).unwrap();

        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    #[cfg(unix)]
    #[expect(
        clippy::disallowed_methods,
        reason = "the fixture writes stale sidecars before reopening the cache"
    )]
    fn stale_permissive_cache_db_and_sidecars_are_tightened_on_open() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let key = SqlCipherKey::raw([0x42; 32]);
        let path = dir.path().join("directory.sqlite3");
        drop(DirectoryCache::open(path.clone(), &key).unwrap());

        // Simulate artifacts from a permissive build: loosen the main DB and
        // plant loose-mode sidecars. SQLite does not rewrite pre-existing
        // sidecar modes just because the main file is tightened.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar = dir.path().join(format!("directory.sqlite3{suffix}"));
            std::fs::write(&sidecar, b"stale").unwrap();
            std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        let _cache = DirectoryCache::open(path.clone(), &key).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        for suffix in ["-wal", "-shm", "-journal"] {
            let file = dir.path().join(format!("directory.sqlite3{suffix}"));
            match std::fs::metadata(&file) {
                Ok(metadata) => assert_eq!(
                    metadata.permissions().mode() & 0o777,
                    0o600,
                    "suffix {suffix:?} must be owner-only after reopen"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => panic!("cannot inspect {suffix}: {error}"),
            }
        }
    }

    #[test]
    fn put_persists_directory_record_in_structured_tables() {
        let (_dir, cache) = test_cache();
        let alice = account_id(1);
        let bob = account_id(2);

        cache
            .put(&directory_record(alice.clone(), vec![bob.clone()]))
            .unwrap();

        let conn = cache.lock().unwrap();
        let user_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM directory_users WHERE account_id_hex = ?1",
                [&alice],
                |row| row.get(0),
            )
            .unwrap();
        let follows = conn
            .prepare(
                "SELECT follow_account_id_hex FROM directory_user_follows
                 WHERE account_id_hex = ?1
                 ORDER BY position",
            )
            .unwrap()
            .query_map([&alice], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        assert_eq!(user_count, 1);
        assert_eq!(follows, vec![bob]);
    }

    fn carol_profile(
        carol: &str,
        dave: &str,
        timestamp: u64,
        expiry: Option<u64>,
    ) -> DirectorySearchGraphRecord {
        DirectorySearchGraphRecord {
            npub: npub_for_account_id_lossy(carol),
            account_id_hex: carol.to_owned(),
            profile: Some(UserProfileMetadata {
                name: Some("carol".to_owned()),
                created_at: timestamp,
                ..Default::default()
            }),
            follows: Some(vec![dave.to_owned()]),
            metadata_updated_at: Some(timestamp),
            metadata_expires_at: expiry,
        }
    }

    #[test]
    fn search_graph_record_does_not_create_known_directory_entry() {
        let (_dir, cache) = test_cache();
        let carol = account_id(3);
        let dave = account_id(4);

        let record = carol_profile(&carol, &dave, 1_700_000_002, None);
        cache
            .put_search_graph_record(&record, 1_700_000_003)
            .unwrap();

        assert!(cache.entry(&carol).unwrap().is_none());
        let search_record = cache.search_record(&carol, 1_700_000_003).unwrap().unwrap();
        assert_eq!(
            search_record.profile.and_then(|profile| profile.name),
            Some("carol".to_owned())
        );
        assert_eq!(search_record.follows, vec![dave]);
    }

    /// A profile the search graph resolved is usable until it expires, and
    /// invisible afterwards, so a warm search never serves a stale profile and
    /// a cold one re-fetches instead of trusting the cache forever.
    #[test]
    fn an_expired_search_graph_profile_stops_being_served() {
        let (_dir, cache) = test_cache();
        let carol = account_id(3);
        let dave = account_id(4);
        let cached_at = 1_700_000_000;
        let expires_at = cached_at + SEARCH_GRAPH_PROFILE_TTL_SECONDS;

        let record = carol_profile(&carol, &dave, cached_at as u64, Some(expires_at as u64));
        cache.put_search_graph_record(&record, cached_at).unwrap();

        let fresh = cache
            .search_record(&carol, expires_at - 1)
            .unwrap()
            .expect("a record cached inside its TTL is still known");
        assert_eq!(
            fresh.profile.and_then(|profile| profile.name),
            Some("carol".to_owned())
        );

        let stale = cache
            .search_record(&carol, expires_at + 1)
            .unwrap()
            .expect("expiry hides the profile, it does not erase the account");
        assert!(
            stale.profile.is_none(),
            "an expired profile must fall through to a fresh fetch"
        );
        // Follow edges carry their own freshness and are not collateral of a
        // profile expiring -- dropping them would silently shrink the graph.
        assert_eq!(stale.follows, vec![dave]);
    }

    fn remember_follows(cache: &DirectoryCache, account: &str, follows: &[String]) {
        cache
            .remember_search_graph_follows(
                account,
                &npub_for_account_id_lossy(account),
                follows,
                0,
                false,
            )
            .unwrap();
    }

    /// Traversal must tell "we have never seen this account's contact list"
    /// from "we have, and they follow nobody". Collapsing the two either
    /// re-fetches a known-empty list on every search, or treats a never-fetched
    /// account as a dead end and silently truncates the graph.
    #[test]
    fn search_graph_follows_separate_unknown_from_known_empty() {
        let (_dir, cache) = test_cache();
        let never_seen = account_id(1);
        let follows_nobody = account_id(2);
        let follows_someone = account_id(3);
        let friend = account_id(4);

        remember_follows(&cache, &follows_nobody, &[]);
        remember_follows(&cache, &follows_someone, std::slice::from_ref(&friend));

        assert_eq!(cache.search_graph_follows(&never_seen).unwrap(), None);
        assert_eq!(
            cache.search_graph_follows(&follows_nobody).unwrap(),
            Some(Vec::new())
        );
        assert_eq!(
            cache.search_graph_follows(&follows_someone).unwrap(),
            Some(vec![friend])
        );
    }

    #[test]
    fn directory_user_promotion_preserves_search_graph_only_follows() {
        let (_dir, cache) = test_cache();
        let alice = account_id(1);
        let bob = account_id(2);

        remember_follows(&cache, &alice, std::slice::from_ref(&bob));
        cache
            .put(&directory_record(alice.clone(), Vec::new()))
            .unwrap();

        let graph_record = cache
            .search_graph_record(&alice, unix_now_seconds() as i64)
            .unwrap()
            .unwrap();
        assert_eq!(graph_record.follows, vec![bob]);
    }

    #[test]
    fn entries_batches_reads_in_three_queries_and_preserves_ordering() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::cell::RefCell;
        thread_local! {
            static SELECTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        }

        let (_dir, cache) = test_cache();
        assert!(
            cache
                .lock()
                .unwrap()
                .db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG)
                .unwrap(),
            "DirectoryCache must enable QPSG alongside statement caching"
        );

        let mut expected_ids = Vec::new();
        for index in 1..=20_u8 {
            let id = account_id(index);
            expected_ids.push(id.clone());
            // Insert out-of-lex-order follows and source relays to prove position order survives batching.
            let mut record = directory_record(
                id.clone(),
                vec![account_id(200 - index), account_id(100 + index)],
            );
            record.follow_source_relays = vec![
                format!("wss://z-relay-{index}.example"),
                format!("wss://a-relay-{index}.example"),
            ];
            record.follows_created_at = 1_700_000_000 + u64::from(index);
            record.profile = Some(UserProfileMetadata {
                name: Some(format!("user-{index}")),
                created_at: 1_700_000_000 + u64::from(index),
                source_relays: vec!["wss://profile.example".into()],
                ..Default::default()
            });
            cache.put(&record).unwrap();
        }
        for unpromoted in 21..=25_u8 {
            let id = account_id(unpromoted);
            cache
                .remember_search_graph_follows(
                    &id,
                    &npub_for_account_id_lossy(&id),
                    &[account_id(1)],
                    1_700_000_100,
                    false,
                )
                .unwrap();
        }

        SELECTS.with(|stmts| stmts.borrow_mut().clear());
        cache
            .lock()
            .unwrap()
            .trace_v2(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(|event: TraceEvent<'_>| {
                    if let TraceEvent::Stmt(_, sql) = event
                        && sql.trim_start().starts_with("SELECT")
                    {
                        SELECTS.with(|stmts| stmts.borrow_mut().push(sql.to_owned()));
                    }
                }),
            )
            .unwrap();
        let batched = cache.entries().unwrap();
        let entry_selects = SELECTS.with(|stmts| stmts.take());

        let ids = cache.known_user_ids().unwrap();
        let id_selects = SELECTS.with(|stmts| stmts.take());
        cache
            .lock()
            .unwrap()
            .trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
            .unwrap();

        assert_eq!(
            entry_selects.len(),
            3,
            "entries() must batch reads in 3 queries regardless of user count: {entry_selects:?}"
        );
        assert_eq!(batched.len(), 20);
        for record in &batched {
            assert_eq!(
                record,
                &cache.entry(&record.account_id_hex).unwrap().unwrap()
            );
        }

        assert_eq!(
            id_selects.len(),
            1,
            "known_user_ids() must execute 1 query: {id_selects:?}"
        );
        assert_eq!(ids, expected_ids);

        // Corrupt JSON must not affect ID-only planning reads.
        cache
            .lock()
            .unwrap()
            .execute("UPDATE directory_users SET relay_lists_json = 'broken'", [])
            .unwrap();
        assert_eq!(cache.known_user_ids().unwrap(), expected_ids);
    }

    #[test]
    fn relay_health_observations_and_dismissals_round_trip_and_redact_urls() {
        let (dir, cache) = test_cache();
        let obs_a = RelayHealthObservationRecord {
            relay_url: "wss://a.example".into(),
            probe_kind: "inbox".into(),
            last_healthy_unix: Some(1_000),
            first_unhealthy_unix: None,
            consecutive_failures: 0,
            last_state: "healthy".into(),
            last_fault: None,
            checked_at_unix: 1_000,
        };
        let obs_a_nip65 = RelayHealthObservationRecord {
            relay_url: "wss://a.example".into(),
            probe_kind: "nip65".into(),
            last_healthy_unix: None,
            first_unhealthy_unix: Some(1_050),
            consecutive_failures: 1,
            last_state: "suspected".into(),
            last_fault: Some("timed_out".into()),
            checked_at_unix: 1_050,
        };
        let obs_b = RelayHealthObservationRecord {
            relay_url: "wss://b.example".into(),
            probe_kind: "inbox".into(),
            last_healthy_unix: Some(900),
            first_unhealthy_unix: Some(1_000),
            consecutive_failures: 2,
            last_state: "suspected".into(),
            last_fault: Some("unreachable".into()),
            checked_at_unix: 45_000,
        };
        assert!(!format!("{obs_b:?}").contains("b.example"));
        cache
            .upsert_relay_health_observations(&[obs_b.clone(), obs_a_nip65.clone(), obs_a.clone()])
            .unwrap();
        assert_eq!(
            cache.relay_health_observations().unwrap(),
            vec![obs_a.clone(), obs_a_nip65.clone(), obs_b.clone()]
        );

        let updated_b = RelayHealthObservationRecord {
            last_healthy_unix: Some(50_000),
            first_unhealthy_unix: None,
            consecutive_failures: 0,
            last_state: "healthy".into(),
            last_fault: None,
            checked_at_unix: 50_000,
            ..obs_b
        };
        cache
            .upsert_relay_health_observations(std::slice::from_ref(&updated_b))
            .unwrap();

        let dismissal_a = RelayWarningDismissalRecord {
            warning_kind: "too_many_inbox_relays".into(),
            affected_relays_fingerprint: "fp1".into(),
            severity: "notice".into(),
            dismissed_at_unix: 1_000,
            expires_at_unix: 10_000,
        };
        let dismissal_b = RelayWarningDismissalRecord {
            warning_kind: "inbox_relay_unreachable".into(),
            affected_relays_fingerprint: "fp2".into(),
            severity: "warning".into(),
            dismissed_at_unix: 1_100,
            expires_at_unix: 10_100,
        };
        cache.put_relay_warning_dismissal(&dismissal_a).unwrap();
        cache.put_relay_warning_dismissal(&dismissal_b).unwrap();
        // Distinct fingerprints for the same warning_kind (even with the same
        // stored severity, e.g. after a Warning->Notice downgrade on one bucket
        // followed by dismissing a sibling Warning bucket) coexist independently.
        let dismissal_a2 = RelayWarningDismissalRecord {
            affected_relays_fingerprint: "fp1-sibling".into(),
            ..dismissal_a.clone()
        };
        cache.put_relay_warning_dismissal(&dismissal_a2).unwrap();
        assert_eq!(
            cache.relay_warning_dismissals().unwrap(),
            vec![
                dismissal_b.clone(),
                dismissal_a.clone(),
                dismissal_a2.clone(),
            ]
        );

        // Distinct severity buckets for the same warning_kind also coexist.
        let dismissal_a_warning = RelayWarningDismissalRecord {
            affected_relays_fingerprint: "fp1-warning".into(),
            severity: "warning".into(),
            ..dismissal_a.clone()
        };
        cache
            .put_relay_warning_dismissal(&dismissal_a_warning)
            .unwrap();
        assert_eq!(
            cache.relay_warning_dismissals().unwrap(),
            vec![
                dismissal_b.clone(),
                dismissal_a.clone(),
                dismissal_a2.clone(),
                dismissal_a_warning.clone(),
            ]
        );
        // Escalating the same (warning_kind, fingerprint) updates the row in place,
        // while keeping sibling rows intact and pruning expired rows on write.
        let dismissal_a2_escalated = RelayWarningDismissalRecord {
            severity: "warning".into(),
            dismissed_at_unix: 2_000,
            expires_at_unix: 20_000,
            ..dismissal_a2.clone()
        };
        cache
            .put_relay_warning_dismissal(&dismissal_a2_escalated)
            .unwrap();
        assert_eq!(
            cache.relay_warning_dismissals().unwrap(),
            vec![
                dismissal_b.clone(),
                dismissal_a.clone(),
                dismissal_a2_escalated.clone(),
                dismissal_a_warning.clone(),
            ]
        );
        // Explicit stale-dismissal pruning removes only matching obsolete rows.
        cache
            .delete_stale_relay_warning_dismissals(&[
                dismissal_a.clone(),
                dismissal_a_warning.clone(),
            ])
            .unwrap();
        assert_eq!(
            cache.relay_warning_dismissals().unwrap(),
            vec![dismissal_b.clone(), dismissal_a2_escalated.clone()]
        );

        // Opportunistic expiry pruning on write removes already-expired rows.
        let expired_row = RelayWarningDismissalRecord {
            warning_kind: "single_inbox_relay".into(),
            affected_relays_fingerprint: "fp-expired".into(),
            severity: "notice".into(),
            dismissed_at_unix: 100,
            expires_at_unix: 500,
        };
        cache.put_relay_warning_dismissal(&expired_row).unwrap();
        assert_eq!(cache.relay_warning_dismissals().unwrap().len(), 3);
        cache
            .put_relay_warning_dismissal(&dismissal_a2_escalated)
            .unwrap();
        assert_eq!(
            cache.relay_warning_dismissals().unwrap(),
            vec![dismissal_b.clone(), dismissal_a2_escalated.clone()]
        );

        // Survives close and reopen of encrypted cache.
        cache.close().unwrap();
        let key = SqlCipherKey::raw([0x42; 32]);
        let reopened = DirectoryCache::open(dir.path().join("directory.sqlite3"), &key).unwrap();
        assert_eq!(
            reopened.relay_health_observations().unwrap(),
            vec![obs_a.clone(), obs_a_nip65.clone(), updated_b.clone()]
        );
        assert_eq!(
            reopened.relay_warning_dismissals().unwrap(),
            vec![dismissal_b.clone(), dismissal_a2_escalated.clone()]
        );

        reopened
            .delete_stale_relay_warning_dismissals(&[
                dismissal_a2,
                RelayWarningDismissalRecord {
                    severity: "notice".into(),
                    ..dismissal_a2_escalated.clone()
                },
                RelayWarningDismissalRecord {
                    dismissed_at_unix: 1_000,
                    ..dismissal_a2_escalated.clone()
                },
                RelayWarningDismissalRecord {
                    expires_at_unix: 10_000,
                    ..dismissal_a2_escalated.clone()
                },
            ])
            .unwrap();
        assert_eq!(
            reopened.relay_warning_dismissals().unwrap(),
            vec![dismissal_b.clone(), dismissal_a2_escalated.clone()]
        );
        // Deleting the exact observed record removes it.
        reopened
            .delete_stale_relay_warning_dismissals(&[dismissal_a2_escalated])
            .unwrap();
        assert_eq!(
            reopened.relay_warning_dismissals().unwrap(),
            vec![dismissal_b]
        );
        reopened.clear_relay_warning_dismissals().unwrap();
        assert!(reopened.relay_warning_dismissals().unwrap().is_empty());

        // CAS deletion of obsolete observations removes exact matches and leaves
        // rows whose `checked_at_unix` advanced untouched.
        reopened
            .delete_obsolete_relay_health_observations(&[
                (
                    obs_a.relay_url.clone(),
                    obs_a.probe_kind.clone(),
                    obs_a.checked_at_unix,
                ),
                (
                    updated_b.relay_url.clone(),
                    updated_b.probe_kind.clone(),
                    updated_b.checked_at_unix - 1, // stale timestamp
                ),
            ])
            .expect("delete obsolete observations");
        let after_prune = reopened.relay_health_observations().unwrap();
        assert_eq!(after_prune, vec![obs_a_nip65, updated_b]);
    }

    #[test]
    fn encrypted_directory_cache_enables_bounded_wal_and_normal_sync() {
        let dir = tempfile::tempdir().unwrap();
        let key = SqlCipherKey::raw([0x43; 32]);
        let cache = DirectoryCache::open(dir.path().join("app-cache.sqlite3"), &key).unwrap();
        let conn = cache.lock().unwrap();
        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        let synchronous: i64 = conn
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        let autocheckpoint: i64 = conn
            .query_row("PRAGMA wal_autocheckpoint", [], |row| row.get(0))
            .unwrap();
        let journal_size_limit: i64 = conn
            .query_row("PRAGMA journal_size_limit", [], |row| row.get(0))
            .unwrap();
        assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
        assert_eq!(synchronous, 1);
        assert_eq!(autocheckpoint, CACHE_WAL_AUTOCHECKPOINT_PAGES);
        assert_eq!(journal_size_limit, CACHE_WAL_JOURNAL_SIZE_LIMIT_BYTES);
    }

    #[test]
    fn public_search_by_ids_reuses_single_cached_statement_and_seeks_primary_keys() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::cell::RefCell;
        use std::collections::HashSet;

        thread_local! {
            static SEARCH_SQLS: RefCell<HashSet<String>> = RefCell::new(HashSet::new());
        }
        fn trace(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(statement, _) = event {
                let sql = statement.sql();
                if sql.contains("FROM directory_users AS promoted") {
                    SEARCH_SQLS.with(|set| {
                        set.borrow_mut().insert(sql.into_owned());
                    });
                }
            }
        }

        let (_dir, cache) = test_cache();
        for idx in 1..=5 {
            cache
                .put(&directory_record(account_id(idx), vec![]))
                .unwrap();
        }
        let ids: Vec<String> = (1..=5).map(account_id).collect();
        SEARCH_SQLS.with(|set| set.borrow_mut().clear());
        {
            let mut conn = cache.lock().unwrap();
            conn.trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace))
                .unwrap();
        }
        for size in [1usize, 2, 5] {
            let rows = cache
                .public_search_records(0, "alice", &ids[..size])
                .unwrap();
            assert_eq!(rows.len(), size);
        }
        {
            let mut conn = cache.lock().unwrap();
            conn.trace_v2(
                TraceEventCodes::empty(),
                None::<fn(rusqlite::trace::TraceEvent<'_>)>,
            )
            .unwrap();

            let ids_json = serde_json::to_string(&ids).unwrap();
            let explain = format!("EXPLAIN QUERY PLAN {PUBLIC_SEARCH_BY_IDS_SQL}");
            let plan = conn
                .prepare(&explain)
                .unwrap()
                .query_map(params![0i64, "alice", &ids_json], |row| {
                    row.get::<_, String>(3)
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
                .join("\n")
                .to_ascii_lowercase();
            assert!(
                !plan.contains("scan promoted")
                    && !plan.contains("scan graph")
                    && !plan.contains("scan directory_users")
                    && !plan.contains("scan directory_search_graph_users"),
                "PUBLIC_SEARCH_BY_IDS_SQL must seek primary keys instead of scanning tables: {plan}"
            );
            assert!(
                plan.contains("search promoted using index sqlite_autoindex_directory_users_1")
                    && plan.contains(
                        "search graph using index sqlite_autoindex_directory_search_graph_users_1"
                    ),
                "PUBLIC_SEARCH_BY_IDS_SQL must seek both tier primary-key indexes: {plan}"
            );
        }
        assert_eq!(
            SEARCH_SQLS.with(|set| set.borrow().len()),
            1,
            "public_search_records must reuse one SQL statement text across varying batch sizes"
        );
    }
}
