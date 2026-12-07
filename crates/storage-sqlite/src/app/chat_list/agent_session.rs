//! The latest agent session title on a chat-list row (mdk#3892).
//!
//! A `session` agent item carries the agent's own title for its session in its
//! body. A group's value is the title of the session item whose shown version
//! is newest, across every agent sender: an item ranks by the time of the edit
//! that gave it its current version, or by its own time while unedited, so an
//! agent renaming an older session brings it back to the top. Whenever the
//! projection writes a timeline row it stores that rank in
//! `chat_list_agent_session_ranks`, and only for usable session items: deleted
//! or invalidated rows, and every other row, have none. Picking the winner is
//! then one read of `idx_chat_list_agent_session_ranks`. A rank's foreign key
//! deletes it with its timeline row, and the read joins the timeline, so a
//! rank whose row is gone never wins. A timeline cache rebuild rewrites every
//! row and so every rank, and then marks the ranks complete
//! ([`timeline_rebuilt_tx`]). The
//! title is display-only: nothing here reads or writes activity order, unread
//! state or the last-message preview. A blocked agent's title is masked where
//! the row is read, as its message previews are.
//!
//! Rows projected before the rank existed are ranked by a bounded, resumable
//! backfill that walks the timeline in (group, message) order. A group's title
//! stays empty until the backfill has passed the whole group: a winner picked
//! from part of a group's history could be older than the real one, so a
//! partly ranked group shows no title rather than a wrong one. Every refresh
//! (projection, rebuild, prune, backfill) applies that rule, so new activity
//! during the backfill does not surface a partial winner either.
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
/// larger message id. `INDEXED BY` keeps it one ordered index walk: a query
/// the rank index cannot serve fails to prepare instead of sorting the group.
/// The join skips a rank whose timeline row is gone, should a delete have run
/// without foreign keys.
pub(super) const LATEST_SESSION_SQL: &str =
    "SELECT ranks.message_id_hex, item.sender, item.timeline_at,
            item.tags_json
     FROM chat_list_agent_session_ranks AS ranks INDEXED BY idx_chat_list_agent_session_ranks
     JOIN message_timeline AS item
       ON item.group_id_hex = ranks.group_id_hex AND item.message_id_hex = ranks.message_id_hex
     WHERE ranks.group_id_hex = ?1
     ORDER BY ranks.ranked_at DESC, ranks.message_id_hex DESC
     LIMIT 1";

/// Store a timeline row's rank, or delete it when the row has none. Called
/// after the row itself is written, which the foreign key requires.
pub(crate) fn store_agent_session_rank_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
    rank: Option<u64>,
) -> StorageResult<()> {
    match optional_u64_to_i64(rank)? {
        Some(rank) => tx.execute_cached(
            "INSERT INTO chat_list_agent_session_ranks (group_id_hex, message_id_hex, ranked_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT (group_id_hex, message_id_hex) DO UPDATE SET ranked_at = excluded.ranked_at
             WHERE ranked_at != excluded.ranked_at",
            params![group_id_hex, message_id_hex, rank],
        ),
        None => tx.execute_cached(
            "DELETE FROM chat_list_agent_session_ranks
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group_id_hex, message_id_hex],
        ),
    }
    .storage()?;
    Ok(())
}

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

/// Whether every timeline row of the group has its rank: the upgrade backfill
/// has finished, or its cursor has moved past the group. Until then some of
/// the group's session items may be unranked, so its top-ranked item is not
/// known.
fn agent_session_ranks_complete_tx(tx: &Connection, group_id_hex: &str) -> StorageResult<bool> {
    Ok(tx
        .query_row_cached(
            "SELECT agent_sessions_ready != 0
                    OR (agent_sessions_backfill_group IS NOT NULL
                        AND agent_sessions_backfill_group > ?1)
             FROM chat_list_agent_session_backfill WHERE id = 1",
            params![group_id_hex],
            |row| row.get::<_, bool>(0),
        )
        .optional()
        .storage()?
        .unwrap_or(false))
}

/// Recompute and store the group's session title. Touches only that row's
/// four session columns, and only when they change. Returns whether they did.
/// A group the upgrade backfill has not finished ranking gets no title.
pub(crate) fn refresh_agent_session_tx(tx: &Connection, group_id_hex: &str) -> StorageResult<bool> {
    let source = if agent_session_ranks_complete_tx(tx, group_id_hex)? {
        latest_session_tx(tx, group_id_hex)?
    } else {
        None
    };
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

/// After a timeline cache rebuild (`app::caches`). Emptying the timeline
/// deleted every rank through the foreign key, and the rebuild wrote every row
/// back with its rank, so all ranks are complete: any upgrade backfill still
/// running is done, and every row takes the title its ranks give. Runs inside
/// the account open, before any reader, so nothing is published.
pub(crate) fn timeline_rebuilt_tx(tx: &Connection) -> StorageResult<()> {
    tx.execute_batch(
        "UPDATE chat_list_agent_session_backfill
         SET agent_sessions_ready = 1, agent_sessions_backfill_group = NULL,
             agent_sessions_backfill_message = NULL
         WHERE id = 1",
    )
    .storage()?;
    let groups = tx
        .prepare("SELECT group_id_hex FROM chat_list_rows")
        .storage()?
        .query_map([], |row| row.get::<_, String>(0))
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    for group_id_hex in groups {
        refresh_agent_session_tx(tx, &group_id_hex)?;
    }
    Ok(())
}

/// A timeline row's key: its group and message ids.
pub(super) type TimelineKey = (String, String);

/// One bounded step of filling the rank on rows projected before the rank
/// existed. Reads the next [`AGENT_SESSION_BACKFILL_BATCH`] timeline rows after
/// `after` in key order and stores each agent item's rank where it differs.
/// Returns the last key read (`None` once the table is exhausted) and the
/// groups the step reached: the one `after` names and every group read. The
/// caller stores the new cursor and then refreshes those groups, so each one
/// the cursor has now passed gets its title and the one it stops in keeps none.
pub(super) fn backfill_agent_session_ranks_tx(
    tx: &Connection,
    after: (&str, &str),
) -> StorageResult<(Option<TimelineKey>, BTreeSet<String>)> {
    type Scanned = (String, String, i64, bool, i64, Option<String>, Option<i64>);
    let rows = {
        let mut statement = tx
            .prepare_cached(&format!(
                "SELECT item.group_id_hex, item.message_id_hex, item.kind,
                        item.deleted = 0 AND item.invalidation_status IS NULL, item.timeline_at,
                        CASE WHEN item.kind = {MARMOT_APP_EVENT_KIND_AGENT_ITEM}
                             THEN item.tags_json END,
                        ranks.ranked_at
                 FROM message_timeline AS item
                 LEFT JOIN chat_list_agent_session_ranks AS ranks
                   ON ranks.group_id_hex = item.group_id_hex
                  AND ranks.message_id_hex = item.message_id_hex
                 WHERE (item.group_id_hex, item.message_id_hex) > (?1, ?2)
                 ORDER BY item.group_id_hex, item.message_id_hex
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
    // The group the last step stopped in may have had no rows left, so this
    // step's reads never name it, but it is complete once the cursor moves on.
    let mut reached = BTreeSet::new();
    if !after.0.is_empty() {
        reached.insert(after.0.to_owned());
    }
    for (group_id_hex, message_id_hex, kind, usable, at, tags_json, stored) in rows {
        reached.insert(group_id_hex.clone());
        let tags = tags_json
            .and_then(|json| serde_json::from_str::<Vec<Vec<String>>>(&json).ok())
            .unwrap_or_default();
        let rank = if usable && is_session_item(&tags) {
            let version_at =
                crate::app::timeline::agent_item_version_at_tx(tx, &group_id_hex, &message_id_hex)?;
            agent_session_rank(
                i64_to_u64(kind).unwrap_or_default(),
                &tags,
                usable,
                i64_to_u64(at).unwrap_or_default(),
                version_at,
            )
        } else {
            None
        };
        if optional_u64_to_i64(rank)? == stored {
            continue;
        }
        store_agent_session_rank_tx(tx, &group_id_hex, &message_id_hex, rank)?;
    }
    Ok((if exhausted { None } else { last }, reached))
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
