//! Caches: the `TableClass::Cache` tables of `base::table_owners`, each
//! rebuilt in full by a function from tables that are not caches, or from
//! caches earlier in [`CACHES`], which install first.
//!
//! A cache changes shape by a version bump in [`CACHES`], never by a numbered
//! migration. At account open, [`SqliteAppStorage::install_caches`] compares
//! each cache's version in `cache_schema_versions` with its registered one.
//! Where they differ it either runs the cache's registered
//! [`InPlaceCacheUpgrade`] — allowed only for schema-only changes (such as
//! triggers or indexes) where persisted cache rows remain unchanged and only
//! when the stored version equals `from_version` and `cache.version` equals
//! `to_version` — or empties the cache's tables through their own triggers,
//! drops them, runs the cache's DDL, and rebuilds the rows, then records the
//! version, all in one transaction: a failed upgrade or rebuild leaves the old
//! tables, triggers and version in place and fails the open, as a failed
//! migration does.
//!
//! The DDL carries every index and trigger on the cache's tables, since
//! SQLite drops those with the table. Views that name a cache table survive
//! the drop and read the recreated table.

use crate::SqliteResultExt;
use crate::app::chat_list::{
    MentionClassifier, rebuild_all_chat_list_rows_tx, rebuild_existing_chat_list_row_for_group_tx,
    refresh_chat_list_row_for_messages_tx,
};
use crate::app::handle::SqliteAppStorage;
use crate::app::reinit_lineage::{has_any_continuity_tx, resolve_reinit_head_hex_tx};
use crate::app::timeline::{
    correct_stored_edit_tx, rebuild_message_timeline_for_group_tx,
    rebuild_message_timeline_preserving_recovered_tags_tx,
};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};

const REINIT_TIMELINE_CONTINUITY_CACHE: &str = "reinit_timeline_continuity";
const REINIT_TIMELINE_CONTINUITY_VERSION: i64 = 1;
const REINIT_UNSTITCHED_DIVIDER_CLEANUP_CACHE: &str = "reinit_unstitched_divider_cleanup";
const REINIT_UNSTITCHED_DIVIDER_CLEANUP_VERSION: i64 = 1;
const EDIT_TIES_CACHE: &str = "edit_ties";
const EDIT_TIES_VERSION: i64 = 1;

/// A schema-only cache upgrade from `from_version` to `to_version` (such as
/// replacing a trigger or index) that leaves every persisted cache row intact.
/// `install` takes this path only when `installed == Some(from_version)` and
/// `cache.version == to_version`.
#[derive(Clone, Copy)]
pub(crate) struct InPlaceCacheUpgrade {
    pub(crate) from_version: i64,
    pub(crate) to_version: i64,
    pub(crate) apply: fn(&Connection) -> StorageResult<()>,
}

/// One cache: its tables, the DDL that creates them, an optional in-place
/// schema-only upgrade from one prior version, and the function that fills
/// them.
pub(crate) struct CacheSchema {
    pub(crate) name: &'static str,
    pub(crate) version: i64,
    pub(crate) tables: &'static [&'static str],
    pub(crate) ddl: &'static str,
    pub(crate) in_place_upgrade: Option<InPlaceCacheUpgrade>,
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
/// without a rebuild by migration 0242. Version 2 replaces
/// `attachment_acquisition_source_INSERT` and
/// `attachment_acquisition_source_UPDATE` in place so each trigger splits its
/// correlated `NOT EXISTS` across `chat_attachment_history_source` and
/// `reaction_attachment_history_source` instead of scanning through the
/// `UNION ALL` view `attachment_history_source` (mdk#4623). Because version 2
/// advances the cache without adding a numbered schema migration, downgrading
/// to an older build at the same numbered schema causes that older build to
/// rebuild `message_timeline` at open (re-running the slow v1 triggers and, for
/// messages whose `app_events.tags_json` no longer decodes under
/// `DamagedTagRecovery::TreatAsEmpty`, losing materialized media, reply links,
/// and modifier-edge targets while also deleting already-downloaded attachment
/// files via `attachment_acquisition` -> `retained_attachment_bytes` /
/// `media_file_refs` `ON DELETE CASCADE` -> `media_files` last-ref trigger);
/// older stable releases at an earlier numbered schema still refuse the
/// database with `UnsupportedSchemaVersion`.
///
/// Settle these before any future bump that drops and rebuilds every group:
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
    version: 2,
    tables: &["message_timeline"],
    ddl: include_str!("caches/timeline_v2.sql"),
    in_place_upgrade: Some(InPlaceCacheUpgrade {
        from_version: 1,
        to_version: 2,
        apply: upgrade_timeline_v1_to_v2,
    }),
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
/// messages as activity. Version 6 keeps the version-5 table shape and bumps
/// the version once so upgraded databases rebuild unread state under the
/// correlated `kind = 1210` `account_groups` predicate (dropping any phantom
/// group-system unreads on unnamed 2-member direct chats and ineligible ReInit
/// hops) and re-verify legacy stitched unread membership (mdk#4517).
///
/// v6 -> v7 rebuilds existing caches once on upgrade so stale pre-fix unread
/// summaries (from pending-send read-marker reconciliation before marker-change
/// invalidation, blocked pending-invite predecessor hops, or >64-hop
/// first-unread ordering) are repaired before the read-only
/// `ensure_chat_read_state_initialized` fast path reuses them (mdk#4624).
pub(crate) const CHAT_LIST: CacheSchema = CacheSchema {
    name: "chat_list",
    version: 7,
    tables: &[
        "chat_list_navigation_meta",
        "chat_list_unread_dirty_messages",
        "chat_list_unread_messages",
        "chat_list_unread_ready_groups",
    ],
    ddl: include_str!("caches/chat_list_v5.sql"),
    in_place_upgrade: None,
    rebuild: rebuild_chat_list,
};

/// In install order: the chat list reads the timeline.
pub(crate) const CACHES: &[CacheSchema] = &[TIMELINE, CHAT_LIST];

impl SqliteAppStorage {
    /// Bring every cache to its registered version. Call once per account
    /// open, before any reader holds the storage.
    pub fn install_caches(&self, context: &CacheRebuildContext<'_>) -> StorageResult<()> {
        let timeline_rebuilt = install(self, CACHES, context)?;
        ensure_stitched_reinit_timelines_reprojected(self, timeline_rebuilt, context)?;
        ensure_unstitched_reinit_dividers_cleaned(self, timeline_rebuilt)?;
        ensure_edit_ties_corrected(self, context)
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
) -> StorageResult<bool> {
    let mut timeline_rebuilt = false;
    for cache in caches {
        storage.with_transaction(|| {
            let conn = storage.lock()?;
            let installed = installed_version_tx(&conn, cache.name)?;
            if installed == Some(cache.version) {
                return Ok(());
            }
            if let Some(upgrade) = cache.in_place_upgrade
                && installed == Some(upgrade.from_version)
                && cache.version == upgrade.to_version
            {
                (upgrade.apply)(&conn)?;
                return record_version_tx(&conn, cache.name, cache.version);
            }
            if cache.name == TIMELINE.name {
                timeline_rebuilt = true;
            }
            for table in cache.tables {
                // Emptied first so the delete triggers clear what the rows
                // fed (attachment history, unread state); a drop fires none.
                conn.execute_batch(&format!("DELETE FROM {table}; DROP TABLE {table};"))
                    .storage()?;
            }
            conn.execute_batch(cache.ddl).storage()?;
            (cache.rebuild)(&conn, context)?;
            crate::app::account_projection::bump_chat_list_write_epoch_tx(&conn)?;
            record_version_tx(&conn, cache.name, cache.version)
        })?;
    }
    Ok(timeline_rebuilt)
}

fn extract_trigger_ddl<'a>(ddl: &'a str, trigger_name: &str) -> StorageResult<&'a str> {
    let header = format!("CREATE TRIGGER {trigger_name} ");
    let start = if ddl.starts_with(&header) {
        0
    } else {
        let needle = format!("\n{header}");
        ddl.find(&needle).map(|idx| idx + 1).ok_or_else(|| {
            StorageError::Backend(format!("cache DDL missing trigger {trigger_name}"))
        })?
    };
    let rest = &ddl[start..];
    let end = rest.find("\nEND;").ok_or_else(|| {
        StorageError::Backend(format!("cache DDL trigger {trigger_name} missing END;"))
    })?;
    Ok(&rest[..end + "\nEND;".len()])
}

/// Upgrade `timeline` from version 1 to version 2 without dropping or
/// rebuilding `message_timeline` rows: only the two
/// `attachment_acquisition_source_*` triggers change, and their SQL is taken
/// verbatim from `timeline_v2.sql` so there is a single source of truth.
fn upgrade_timeline_v1_to_v2(conn: &Connection) -> StorageResult<()> {
    let insert_trigger = extract_trigger_ddl(TIMELINE.ddl, "attachment_acquisition_source_INSERT")?;
    let update_trigger = extract_trigger_ddl(TIMELINE.ddl, "attachment_acquisition_source_UPDATE")?;
    conn.execute_batch(&format!(
        "DROP TRIGGER IF EXISTS attachment_acquisition_source_INSERT;\n\
         DROP TRIGGER IF EXISTS attachment_acquisition_source_UPDATE;\n\
         {insert_trigger}\n\
         {update_trigger}"
    ))
    .storage()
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
            let rebuilt_any = !heads.is_empty();
            for head_hex in heads {
                rebuild_message_timeline_preserving_recovered_tags_tx(&conn, &head_hex)?;
                rebuild_existing_chat_list_row_for_group_tx(
                    &conn,
                    context.local_account_id_hex,
                    &head_hex,
                    context.mention_classifier,
                )?;
            }
            if rebuilt_any {
                crate::app::account_projection::bump_chat_list_write_epoch_tx(&conn)?;
            }
        }
        record_version_tx(
            &conn,
            REINIT_TIMELINE_CONTINUITY_CACHE,
            REINIT_TIMELINE_CONTINUITY_VERSION,
        )
    })
}

/// Earlier builds projected the kind-1210 `group_reinitialized` divider on
/// Phase 1 settlement before `G_old -> G_new` stitched. Migration 0265 removes
/// those premature ledger rows from `app_events`; this one-shot cache pass
/// removes the matching derived rows from `message_timeline` without touching
/// stitched predecessors or bumping `TIMELINE.version` across unrelated chats.
fn ensure_unstitched_reinit_dividers_cleaned(
    storage: &SqliteAppStorage,
    timeline_rebuilt: bool,
) -> StorageResult<()> {
    storage.with_transaction(|| {
        let conn = storage.lock()?;
        if installed_version_tx(&conn, REINIT_UNSTITCHED_DIVIDER_CLEANUP_CACHE)?
            == Some(REINIT_UNSTITCHED_DIVIDER_CLEANUP_VERSION)
        {
            return Ok(());
        }
        if !timeline_rebuilt {
            let reinit_system_tags = format!(
                r#"[["{}","{}"]]"#,
                cgka_traits::app_event::GROUP_SYSTEM_TYPE_TAG,
                cgka_traits::app_event::GROUP_SYSTEM_TYPE_GROUP_REINITIALIZED,
            );
            let system_kind =
                i64::try_from(cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM)
                    .unwrap_or(1210);
            let deleted = conn
                .execute(
                    "DELETE FROM message_timeline
                     WHERE kind = ?1
                       AND tags_json = ?2
                       AND NOT EXISTS (
                           SELECT 1 FROM app_group_reinit_continuity
                           WHERE lower(predecessor_group_id_hex) = lower(message_timeline.group_id_hex)
                       )",
                    rusqlite::params![system_kind, &reinit_system_tags],
                )
                .storage()?;
            if deleted > 0 {
                crate::app::account_projection::bump_chat_list_write_epoch_tx(&conn)?;
            }
        }
        record_version_tx(
            &conn,
            REINIT_UNSTITCHED_DIVIDER_CLEANUP_CACHE,
            REINIT_UNSTITCHED_DIVIDER_CLEANUP_VERSION,
        )
    })
}

/// Earlier builds showed the highest event id of edits tied for a message's
/// newest second; the lowest wins (marmot#461). This one-shot pass re-resolves
/// only messages with tied edits, which it finds from the modifier-edge index
/// alone, and refreshes the chat-list rows that may quote one it corrected.
/// That refresh also settles the unread work the correction queued, which would
/// otherwise make the next chat-list read rebuild every group.
/// Unrelated groups can hold the same event ids, so each group's copy counts.
fn ensure_edit_ties_corrected(
    storage: &SqliteAppStorage,
    context: &CacheRebuildContext<'_>,
) -> StorageResult<()> {
    storage.with_transaction(|| {
        let conn = storage.lock()?;
        if installed_version_tx(&conn, EDIT_TIES_CACHE)? == Some(EDIT_TIES_VERSION) {
            return Ok(());
        }
        let tied = conn
            .prepare(
                "SELECT DISTINCT group_id_hex, target_message_id_hex
                 FROM message_modifier_edges
                 WHERE kind = 1009 AND (target_message_id_hex, recorded_at) IN (
                     SELECT target_message_id_hex, recorded_at
                     FROM message_modifier_edges
                     WHERE kind = 1009
                     GROUP BY target_message_id_hex, recorded_at
                     HAVING count(DISTINCT modifier_message_id_hex) > 1)",
            )
            .storage()?
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        let mut corrected = BTreeMap::<String, Vec<String>>::new();
        for (group_id_hex, target) in tied {
            if correct_stored_edit_tx(&conn, &group_id_hex, &target)? {
                let head_hex = resolve_reinit_head_hex_tx(&conn, &group_id_hex)?;
                corrected.entry(head_hex).or_default().push(target);
            }
        }
        for (head_hex, message_ids) in &corrected {
            refresh_chat_list_row_for_messages_tx(
                &conn,
                context.local_account_id_hex,
                head_hex,
                message_ids,
                context.mention_classifier,
            )?;
        }
        if !corrected.is_empty() {
            crate::app::account_projection::bump_chat_list_write_epoch_tx(&conn)?;
        }
        record_version_tx(&conn, EDIT_TIES_CACHE, EDIT_TIES_VERSION)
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
