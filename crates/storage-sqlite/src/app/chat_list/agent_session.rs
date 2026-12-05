//! The latest agent session title on a chat-list row (mdk#3892).
//!
//! A `session` agent item carries the agent's own title for its session in its
//! body. A group's value is the title of the session item whose shown version
//! is newest, across every agent sender: an item ranks by the time of the edit
//! that gave it its current version, or by its own time while unedited, so an
//! agent renaming an older session brings it back to the top. The projection
//! stores that rank on the item's timeline row whenever it writes the row
//! (`message_timeline.agent_session_version_at`), and only on usable session
//! items: deleted or invalidated rows, and every other row, have none. Picking
//! the winner is then one read of `idx_message_timeline_agent_session`. The
//! title is display-only: nothing here reads or writes activity order, unread
//! state or the last-message preview. A blocked agent's title is masked where
//! the row is read, as its message previews are.
use super::AgentSessionTitle;
use crate::base::connection::CachedSql;
use crate::{SqliteResultExt, i64_to_u64, optional_u64_to_i64, u64_to_i64};
use cgka_traits::storage::StorageResult;
use cgka_traits::{AGENT_ITEM_TYPE_SESSION, AgentItem, MARMOT_APP_EVENT_KIND_AGENT_ITEM};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::BTreeSet;

/// The timeline rows one backfill step reads, so a step holds the writer lock
/// for a bounded time however large the account is.
pub(super) const AGENT_SESSION_BACKFILL_BATCH: i64 = 500;

/// The rank a timeline row's agent session item takes: when its shown version
/// took effect, the later of its own time and the edit that supplied that
/// version. `None` for every row that is not a usable session item. The item
/// type is read from the decoded `fields` value, so any JSON spelling of
/// `session` counts.
pub(crate) fn agent_session_rank(
    kind: u64,
    tags: &[Vec<String>],
    usable: bool,
    timeline_at: u64,
    version_at: Option<u64>,
) -> Option<u64> {
    if kind != MARMOT_APP_EVENT_KIND_AGENT_ITEM || !usable || !is_session_item(tags) {
        return None;
    }
    Some(version_at.map_or(timeline_at, |at| at.max(timeline_at)))
}

fn is_session_item(tags: &[Vec<String>]) -> bool {
    AgentItem::from_tags(tags).is_ok_and(|item| item.item_type == AGENT_ITEM_TYPE_SESSION)
}

/// The group's (`?1`) session item with the highest rank, ties going to the
/// larger message id. `INDEXED BY` keeps it a single index probe: a query the
/// partial index cannot serve fails to prepare instead of scanning the group.
pub(super) const LATEST_SESSION_SQL: &str = "SELECT message_id_hex, sender, timeline_at, tags_json
     FROM message_timeline INDEXED BY idx_message_timeline_agent_session
     WHERE group_id_hex = ?1 AND agent_session_version_at IS NOT NULL
     ORDER BY agent_session_version_at DESC, message_id_hex DESC
     LIMIT 1";

struct Source {
    message_id_hex: String,
    session: Option<AgentSessionTitle>,
}

/// The group's top-ranked session item and its title. The title is `None`
/// when that item has no usable title; an older session never fills in for it.
fn latest_session_tx(tx: &Connection, group_id_hex: &str) -> StorageResult<Option<Source>> {
    let Some((message_id_hex, sender, at, tags_json)) = tx
        .query_row_cached(LATEST_SESSION_SQL, params![group_id_hex], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .optional()
        .storage()?
    else {
        return Ok(None);
    };
    let session = serde_json::from_str::<Vec<Vec<String>>>(&tags_json)
        .ok()
        .and_then(|tags| AgentItem::from_tags(&tags).ok())
        .and_then(|item| item.session_title())
        .map(|title| AgentSessionTitle {
            title,
            started_at: i64_to_u64(at).unwrap_or_default(),
            agent_pubkey_hex: sender,
        });
    Ok(Some(Source {
        message_id_hex,
        session,
    }))
}

/// Recompute and store the group's session title. Touches only that row's
/// four session columns, and only when they change. Returns whether they did.
pub(crate) fn refresh_agent_session_tx(tx: &Connection, group_id_hex: &str) -> StorageResult<bool> {
    let source = latest_session_tx(tx, group_id_hex)?;
    let session = source.as_ref().and_then(|source| source.session.as_ref());
    let changed = tx
        .execute_cached(
            "UPDATE chat_list_rows
             SET agent_session_title = ?2, agent_session_at = ?3,
                 agent_session_agent_hex = ?4, agent_session_message_id_hex = ?5
             WHERE group_id_hex = ?1
               AND (agent_session_title IS NOT ?2 OR agent_session_at IS NOT ?3
                    OR agent_session_agent_hex IS NOT ?4
                    OR agent_session_message_id_hex IS NOT ?5)",
            params![
                group_id_hex,
                session.map(|session| session.title.as_str()),
                session
                    .map(|session| u64_to_i64(session.started_at))
                    .transpose()?,
                session.map(|session| session.agent_pubkey_hex.as_str()),
                source.as_ref().map(|source| source.message_id_hex.as_str()),
            ],
        )
        .storage()?;
    Ok(changed > 0)
}

/// A timeline row's key: its group and message ids.
pub(super) type TimelineKey = (String, String);

/// One bounded step of filling the rank on rows projected before the rank
/// existed. Reads the next [`AGENT_SESSION_BACKFILL_BATCH`] timeline rows after
/// `after` in key order, stores each agent item's rank where it differs, and
/// refreshes the title of each group whose ranks moved. Returns the last key
/// read (`None` once the table is exhausted) and the groups whose title changed.
pub(super) fn backfill_agent_session_ranks_tx(
    tx: &Connection,
    after: (&str, &str),
) -> StorageResult<(Option<TimelineKey>, Vec<String>)> {
    type Scanned = (String, String, i64, bool, i64, Option<String>, Option<i64>);
    let rows = {
        let mut statement = tx
            .prepare_cached(&format!(
                "SELECT group_id_hex, message_id_hex, kind,
                        deleted = 0 AND invalidation_status IS NULL, timeline_at,
                        CASE WHEN kind = {MARMOT_APP_EVENT_KIND_AGENT_ITEM} THEN tags_json END,
                        agent_session_version_at
                 FROM message_timeline
                 WHERE (group_id_hex, message_id_hex) > (?1, ?2)
                 ORDER BY group_id_hex, message_id_hex
                 LIMIT ?3"
            ))
            .storage()?;
        statement
            .query_map(
                params![after.0, after.1, AGENT_SESSION_BACKFILL_BATCH],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .storage()?
            .collect::<Result<Vec<Scanned>, _>>()
            .storage()?
    };
    let exhausted = i64::try_from(rows.len()).unwrap_or(i64::MAX) < AGENT_SESSION_BACKFILL_BATCH;
    let last = rows
        .last()
        .map(|(group, message, ..)| (group.clone(), message.clone()));
    let mut moved = BTreeSet::new();
    for (group_id_hex, message_id_hex, kind, usable, at, tags_json, stored) in rows {
        let Some(tags_json) = tags_json else {
            continue;
        };
        let tags = serde_json::from_str::<Vec<Vec<String>>>(&tags_json).unwrap_or_default();
        let timeline_at = i64_to_u64(at).unwrap_or_default();
        let rank = if usable && is_session_item(&tags) {
            let version_at =
                crate::app::timeline::agent_item_version_at_tx(tx, &group_id_hex, &message_id_hex)?;
            agent_session_rank(
                i64_to_u64(kind).unwrap_or_default(),
                &tags,
                usable,
                timeline_at,
                version_at,
            )
        } else {
            None
        };
        let rank = optional_u64_to_i64(rank)?;
        if rank == stored {
            continue;
        }
        set_rank_tx(tx, &group_id_hex, &message_id_hex, rank)?;
        moved.insert(group_id_hex);
    }
    let mut changed = Vec::new();
    for group_id_hex in moved {
        if refresh_agent_session_tx(tx, &group_id_hex)? {
            changed.push(group_id_hex);
        }
    }
    Ok((if exhausted { None } else { last }, changed))
}

/// Store a backfilled rank. Any update of a timeline row marks it for an
/// unread recount, which a rank never affects, so a mark this write added is
/// taken back.
fn set_rank_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
    rank: Option<i64>,
) -> StorageResult<()> {
    let dirty_before: bool = tx
        .query_row_cached(
            "SELECT EXISTS (SELECT 1 FROM chat_list_unread_dirty_messages
                            WHERE group_id_hex = ?1 AND message_id_hex = ?2)",
            params![group_id_hex, message_id_hex],
            |row| row.get(0),
        )
        .storage()?;
    tx.execute_cached(
        "UPDATE message_timeline SET agent_session_version_at = ?3
         WHERE group_id_hex = ?1 AND message_id_hex = ?2",
        params![group_id_hex, message_id_hex, rank],
    )
    .storage()?;
    if !dirty_before {
        tx.execute_cached(
            "DELETE FROM chat_list_unread_dirty_messages
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group_id_hex, message_id_hex],
        )
        .storage()?;
    }
    Ok(())
}

/// What a host reads off a row apart from its title and presentation: the last
/// message, activity order and unread state; and, apart, the stored session.
/// Each is one JSON array, so two reads compare without decoding the row.
pub(super) fn row_activity_and_session_tx(
    tx: &Connection,
    group_id_hex: &str,
) -> StorageResult<Option<(String, String)>> {
    tx.query_row_cached(
        "SELECT json_array(last_message_id_hex, last_message_kind, last_message_preview,
                    last_message_timeline_at, last_message_deleted, last_message_delivery_state,
                    activity_sort_at, unread_count, unread_mention_count, manually_marked_unread),
                json_array(agent_session_title, agent_session_at, agent_session_agent_hex,
                    agent_session_message_id_hex)
         FROM chat_list_rows WHERE group_id_hex = ?1",
        params![group_id_hex],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .storage()
}
