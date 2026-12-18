//! Caches: the `TableClass::Cache` tables of `base::table_owners`, each
//! rebuilt in full by a function from tables that are not caches, or from
//! caches earlier in [`CACHES`], which install first.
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

use crate::app::chat_list::{
    MentionClassifier, rebuild_all_chat_list_rows_tx, rebuild_existing_chat_list_row_for_group_tx,
};
use crate::app::handle::SqliteAppStorage;
use crate::app::reinit_lineage::{has_any_continuity_tx, resolve_reinit_head_hex_tx};
use crate::app::timeline::{
    rebuild_message_timeline_for_group_tx, rebuild_message_timeline_preserving_recovered_tags_tx,
};
use crate::{SqliteResultExt, u64_to_i64};
use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM;
use cgka_traits::storage::StorageResult;
use rusqlite::{Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};

const REINIT_TIMELINE_CONTINUITY_CACHE: &str = "reinit_timeline_continuity";
const REINIT_TIMELINE_CONTINUITY_VERSION: i64 = 1;
const GROUP_SYSTEM_UNREAD_CORRELATION_CACHE: &str = "group_system_unread_correlation";
const GROUP_SYSTEM_UNREAD_CORRELATION_VERSION: i64 = 1;

#[derive(Debug, Default)]
pub(crate) struct InstalledCaches {
    pub(crate) timeline_rebuilt: bool,
    pub(crate) chat_list_rebuilt: bool,
}

/// One cache: its tables, the DDL that creates them and the function that
/// fills them.
pub(crate) struct CacheSchema {
    pub(crate) name: &'static str,
    pub(crate) version: i64,
    pub(crate) tables: &'static [&'static str],
    pub(crate) ddl: &'static str,
    pub(crate) rebuild: fn(&Connection, &CacheRebuildContext<'_>) -> StorageResult<()>,
}

/// What a rebuild needs besides the database: the account whose mentions the
/// chat list counts.
pub struct CacheRebuildContext<'a> {
    pub local_account_id_hex: &'a str,
    pub mention_classifier: &'a MentionClassifier<'a>,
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

/// The chat list's unread state, rebuilt with every chat-list row from the
/// timeline, the read state and the account's groups.
///
/// `chat_list_rows` is not part of it: its presentation columns come from the
/// runtime and the shared directory, which no rebuild here reads. A full
/// rebuild still rewrites every other column of it.
///
/// Version 5 continues the counter `chat_list_projection_meta` held: version
/// 1 counted unread mentions (#750), 2 projected kind-1210 membership rows
/// (#822), 3 stored per-message unread membership, 5 counted NIP-22 thread
/// messages as activity. Migration 0243 recorded each database's stored
/// number, so one built at 5 adopts its tables without a rebuild.
pub(crate) const CHAT_LIST: CacheSchema = CacheSchema {
    name: "chat_list",
    version: 5,
    tables: &[
        "chat_list_navigation_meta",
        "chat_list_unread_dirty_messages",
        "chat_list_unread_messages",
        "chat_list_unread_ready_groups",
    ],
    ddl: include_str!("caches/chat_list_v5.sql"),
    rebuild: rebuild_chat_list,
};

/// In install order: the chat list reads the timeline.
pub(crate) const CACHES: &[CacheSchema] = &[TIMELINE, CHAT_LIST];

impl SqliteAppStorage {
    /// Bring every cache to its registered version. Call once per account
    /// open, before any reader holds the storage.
    pub fn install_caches(&self, context: &CacheRebuildContext<'_>) -> StorageResult<()> {
        let installed = install(self, CACHES, context)?;
        ensure_stitched_reinit_timelines_reprojected(self, installed.timeline_rebuilt, context)?;
        ensure_group_system_unread_repaired(self, installed.chat_list_rebuilt, context)
    }
}

fn installed_version_tx(conn: &Connection, cache: &str) -> StorageResult<Option<i64>> {
    conn.query_row(
        "SELECT version FROM cache_schema_versions WHERE cache = ?1",
        [cache],
        |row| row.get(0),
    )
    .optional()
    .storage()
}

fn record_version_tx(conn: &Connection, cache: &str, version: i64) -> StorageResult<()> {
    conn.execute(
        "INSERT INTO cache_schema_versions (cache, version) VALUES (?1, ?2)
         ON CONFLICT(cache) DO UPDATE SET version = excluded.version",
        rusqlite::params![cache, version],
    )
    .storage()?;
    Ok(())
}

pub(crate) fn install(
    storage: &SqliteAppStorage,
    caches: &[CacheSchema],
    context: &CacheRebuildContext<'_>,
) -> StorageResult<InstalledCaches> {
    let mut installed_caches = InstalledCaches::default();
    for cache in caches {
        storage.with_transaction(|| {
            let conn = storage.lock()?;
            if installed_version_tx(&conn, cache.name)? == Some(cache.version) {
                return Ok(());
            }
            if cache.name == TIMELINE.name {
                installed_caches.timeline_rebuilt = true;
            }
            if cache.name == CHAT_LIST.name {
                installed_caches.chat_list_rebuilt = true;
            }
            for table in cache.tables {
                // Emptied first so the delete triggers clear what the rows
                // fed (attachment history, unread state); a drop fires none.
                conn.execute_batch(&format!("DELETE FROM {table}; DROP TABLE {table};"))
                    .storage()?;
            }
            conn.execute_batch(cache.ddl).storage()?;
            (cache.rebuild)(&conn, context)?;
            record_version_tx(&conn, cache.name, cache.version)
        })?;
    }
    Ok(installed_caches)
}

/// Databases stitched by PR #4170 (including Canary/RC builds from `master`)
/// can still hold per-hop `message_timeline` projections without cross-hop
/// edits, reactions, deletes, polls, or previews. This one-shot repair marker
/// (`reinit_timeline_continuity`) re-projects only stitched lineage heads once on
/// open without bumping `TIMELINE.version` across unrelated conversations.
///
/// The in-place `rebuild_message_timeline_preserving_recovered_tags_tx` pass
/// recovers intact `message_timeline.tags_json`, `media_json`,
/// `reply_to_message_id_hex`, and `message_modifier_edges` for damaged
/// `app_events.tags_json` rows before replacing `message_timeline` rows.
fn ensure_stitched_reinit_timelines_reprojected(
    storage: &SqliteAppStorage,
    timeline_rebuilt: bool,
    context: &CacheRebuildContext<'_>,
) -> StorageResult<()> {
    storage.with_transaction(|| {
        let conn = storage.lock()?;
        if installed_version_tx(&conn, REINIT_TIMELINE_CONTINUITY_CACHE)?
            == Some(REINIT_TIMELINE_CONTINUITY_VERSION)
        {
            return Ok(());
        }
        if !timeline_rebuilt && has_any_continuity_tx(&conn)? {
            let successors = conn
                .prepare("SELECT DISTINCT successor_group_id_hex FROM app_group_reinit_continuity")
                .storage()?
                .query_map([], |row| row.get::<_, String>(0))
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?;
            let mut heads = BTreeSet::new();
            for group_id_hex in successors {
                heads.insert(resolve_reinit_head_hex_tx(&conn, &group_id_hex)?);
            }
            for head_hex in heads {
                rebuild_message_timeline_preserving_recovered_tags_tx(&conn, &head_hex)?;
                rebuild_existing_chat_list_row_for_group_tx(
                    &conn,
                    context.local_account_id_hex,
                    &head_hex,
                    context.mention_classifier,
                )?;
            }
        }
        record_version_tx(
            &conn,
            REINIT_TIMELINE_CONTINUITY_CACHE,
            REINIT_TIMELINE_CONTINUITY_VERSION,
        )
    })
}

/// Databases built before the correlated `account_groups` predicate in
/// `chat_list_activity_filter_sql` (mdk#4517) could record phantom unread rows
/// for `kind = 1210` group-system events in unnamed 2-member direct chats (or
/// ineligible ReInit predecessor hops) whenever any other group in the account
/// was named or had `member_count != 2`.
///
/// This one-shot repair marker (`group_system_unread_correlation`) rebuilds
/// only lineage heads that have both a `kind = 1210` row on an ineligible hop
/// and non-empty persisted unread state, leaving unaffected conversations
/// untouched on account open.
fn ensure_group_system_unread_repaired(
    storage: &SqliteAppStorage,
    chat_list_rebuilt: bool,
    context: &CacheRebuildContext<'_>,
) -> StorageResult<()> {
    storage.with_transaction(|| {
        let conn = storage.lock()?;
        if installed_version_tx(&conn, GROUP_SYSTEM_UNREAD_CORRELATION_CACHE)?
            == Some(GROUP_SYSTEM_UNREAD_CORRELATION_VERSION)
        {
            return Ok(());
        }
        if !chat_list_rebuilt {
            let group_system_kind = u64_to_i64(MARMOT_APP_EVENT_KIND_GROUP_SYSTEM)?;
            let candidate_hops: Vec<String> = conn
                .prepare(
                    "SELECT ag.group_id_hex
                     FROM account_groups AS ag
                     WHERE COALESCE(trim(ag.profile_name), '') = ''
                       AND (ag.member_count IS NULL OR ag.member_count = 2)
                       AND EXISTS (
                           SELECT 1 FROM message_timeline AS mt
                           WHERE mt.group_id_hex = ag.group_id_hex
                             AND mt.kind = ?1
                       )
                     UNION
                     SELECT DISTINCT rc.predecessor_group_id_hex
                     FROM app_group_reinit_continuity AS rc
                     WHERE NOT EXISTS (
                         SELECT 1 FROM account_groups AS ag
                         WHERE ag.group_id_hex = rc.predecessor_group_id_hex
                     )
                       AND EXISTS (
                           SELECT 1 FROM message_timeline AS mt
                           WHERE mt.group_id_hex = rc.predecessor_group_id_hex
                             AND mt.kind = ?1
                       )",
                )
                .storage()?
                .query_map([group_system_kind], |row| row.get::<_, String>(0))
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?;
            let mut hops_by_head: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for hop_hex in candidate_hops {
                let head_hex = resolve_reinit_head_hex_tx(&conn, &hop_hex)?;
                hops_by_head.entry(head_hex).or_default().push(hop_hex);
            }
            for (head_hex, ineligible_hops) in hops_by_head {
                let mut has_phantom_unread_row = false;
                for hop_hex in &ineligible_hops {
                    let hit: bool = conn
                        .query_row(
                            "SELECT EXISTS(
                                 SELECT 1
                                 FROM message_timeline AS mt
                                 JOIN chat_list_unread_messages AS u
                                   ON u.group_id_hex = ?1
                                  AND u.message_id_hex = mt.message_id_hex
                                 WHERE mt.group_id_hex = ?2
                                   AND mt.kind = ?3
                             )",
                            rusqlite::params![&head_hex, hop_hex, group_system_kind],
                            |row| row.get(0),
                        )
                        .storage()?;
                    if hit {
                        has_phantom_unread_row = true;
                        break;
                    }
                }
                let has_summary_only_unread = !has_phantom_unread_row
                    && conn
                        .query_row(
                            "SELECT EXISTS(
                                 SELECT 1 FROM chat_list_rows
                                 WHERE group_id_hex = ?1
                                   AND (unread_count > 0
                                     OR unread_mention_count > 0
                                     OR first_unread_message_id_hex IS NOT NULL)
                             ) AND NOT EXISTS(
                                 SELECT 1 FROM chat_list_unread_messages WHERE group_id_hex = ?1
                             )",
                            [&head_hex],
                            |row| row.get(0),
                        )
                        .storage()?;
                if !has_phantom_unread_row && !has_summary_only_unread {
                    continue;
                }
                let has_row_and_group: bool = conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM chat_list_rows WHERE group_id_hex = ?1)
                            AND EXISTS(SELECT 1 FROM account_groups WHERE group_id_hex = ?1)",
                        [&head_hex],
                        |row| row.get(0),
                    )
                    .storage()?;
                if has_row_and_group {
                    rebuild_existing_chat_list_row_for_group_tx(
                        &conn,
                        context.local_account_id_hex,
                        &head_hex,
                        context.mention_classifier,
                    )?;
                } else {
                    conn.execute(
                        "DELETE FROM chat_list_unread_messages WHERE group_id_hex = ?1",
                        [&head_hex],
                    )
                    .storage()?;
                    conn.execute(
                        "DELETE FROM chat_list_unread_ready_groups WHERE group_id_hex = ?1",
                        [&head_hex],
                    )
                    .storage()?;
                }
            }
        }
        record_version_tx(
            &conn,
            GROUP_SYSTEM_UNREAD_CORRELATION_CACHE,
            GROUP_SYSTEM_UNREAD_CORRELATION_VERSION,
        )
    })
}

fn rebuild_timeline(conn: &Connection, _: &CacheRebuildContext<'_>) -> StorageResult<()> {
    let groups = conn
        .prepare("SELECT DISTINCT group_id_hex FROM app_events")
        .storage()?
        .query_map([], |row| row.get::<_, String>(0))
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    let mut rebuilt_heads = BTreeSet::new();
    for group_id_hex in groups {
        let head_hex = resolve_reinit_head_hex_tx(conn, &group_id_hex)?;
        if rebuilt_heads.insert(head_hex.clone()) {
            rebuild_message_timeline_for_group_tx(conn, &head_hex)?;
        }
    }
    Ok(())
}

fn rebuild_chat_list(conn: &Connection, context: &CacheRebuildContext<'_>) -> StorageResult<()> {
    rebuild_all_chat_list_rows_tx(
        conn,
        context.local_account_id_hex,
        context.mention_classifier,
    )
}

#[cfg(test)]
#[path = "caches/tests.rs"]
mod tests;
