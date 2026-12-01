//! The latest agent session title on a chat-list row (mdk#3892).
//!
//! A `session` agent item carries the agent's own title for its session in its
//! body. A group's value is the title of the session item whose shown version
//! is newest, across every agent sender: an item ranks by the time of the edit
//! that gave it its current version, or by its own time while unedited, so an
//! agent renaming an older session brings it back to the top. The timeline row
//! already holds that latest version, and deleted or invalidated rows do not
//! count. The title is display-only: nothing here reads or writes activity
//! order, unread state or the last-message preview. A blocked agent's title is
//! masked where the row is read, as its message previews are.
use super::AgentSessionTitle;
use crate::base::connection::CachedSql;
use crate::{SqliteResultExt, i64_to_u64, u64_to_i64};
use cgka_traits::storage::StorageResult;
use cgka_traits::{AGENT_ITEM_TYPE_SESSION, AgentItem, MARMOT_APP_EVENT_KIND_AGENT_ITEM};
use rusqlite::{Connection, OptionalExtension, params};

/// The cheap filter for timeline rows that may be session items, the `WHERE`
/// of migration 0235's partial index `idx_message_timeline_agent_session`; a
/// query can use that index only while it repeats this text exactly. The `fields`
/// tag holds its JSON as a string, so a `"session"` value inside it is stored
/// with escaped quotes, which the `session` tag's own name never is.
const SESSION_CANDIDATE_SQL: &str = r#"kind = 1201 AND instr(tags_json, '\"session\"') > 0"#;

/// A timeline row that is an agent item whose `fields` tag names the `session`
/// type. `json_valid` guards each parse: an unreadable `fields` value is not a
/// session and must not fail the query.
fn session_item_sql(prefix: &str) -> String {
    format!(
        "({prefix}kind = {MARMOT_APP_EVENT_KIND_AGENT_ITEM} AND json_valid({prefix}tags_json)
          AND EXISTS (
              SELECT 1 FROM json_each({prefix}tags_json) AS tag
              WHERE json_extract(tag.value, '$[0]') = 'fields'
                AND CASE WHEN json_valid(json_extract(tag.value, '$[1]'))
                         THEN json_extract(json_extract(tag.value, '$[1]'), '$.type')
                    END = '{AGENT_ITEM_TYPE_SESSION}'))"
    )
}

/// The group's (`?1`) usable session items: message id, sender, time and tags.
/// `INDEXED BY` keeps the scan to session items: without statistics the planner
/// may prefer a broader group index, and a query the partial index cannot
/// serve fails to prepare instead of scanning the group's whole timeline.
pub(super) fn latest_session_sql() -> String {
    let session_item = session_item_sql("");
    format!(
        "SELECT message_id_hex, sender, timeline_at, tags_json
         FROM message_timeline INDEXED BY idx_message_timeline_agent_session
         WHERE group_id_hex = ?1 AND {SESSION_CANDIDATE_SQL}
           AND deleted = 0 AND invalidation_status IS NULL AND {session_item}"
    )
}

struct Source {
    message_id_hex: String,
    session: Option<AgentSessionTitle>,
}

/// The group's usable session item with the newest shown version, and its
/// title. Ties go to the larger message id. The title is `None` when that item
/// has no usable title; an older session never fills in for it. Reads only the
/// group's session items, through the partial index, and each one's edits.
fn latest_session_tx(tx: &Connection, group_id_hex: &str) -> StorageResult<Option<Source>> {
    let sql = latest_session_sql();
    let candidates = {
        let mut statement = tx.prepare_cached(&sql).storage()?;
        statement
            .query_map(params![group_id_hex], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?
    };
    let mut latest: Option<((u64, String), Source)> = None;
    for (message_id_hex, sender, at, tags_json) in candidates {
        let Some(item) = serde_json::from_str::<Vec<Vec<String>>>(&tags_json)
            .ok()
            .and_then(|tags| AgentItem::from_tags(&tags).ok())
        else {
            continue;
        };
        let started_at = i64_to_u64(at).unwrap_or_default();
        let version_at =
            crate::app::timeline::agent_item_version_at_tx(tx, group_id_hex, &message_id_hex)?
                .map_or(started_at, |edited_at| edited_at.max(started_at));
        let rank = (version_at, message_id_hex);
        if latest.as_ref().is_some_and(|(best, _)| *best >= rank) {
            continue;
        }
        let session = item.session_title().map(|title| AgentSessionTitle {
            title,
            started_at,
            agent_pubkey_hex: sender,
        });
        let message_id_hex = rank.1.clone();
        latest = Some((
            rank,
            Source {
                message_id_hex,
                session,
            },
        ));
    }
    Ok(latest.map(|(_, source)| source))
}

/// Recompute and store the group's session title. Touches only that row's
/// four session columns.
pub(crate) fn refresh_agent_session_tx(tx: &Connection, group_id_hex: &str) -> StorageResult<()> {
    let source = latest_session_tx(tx, group_id_hex)?;
    let session = source.as_ref().and_then(|source| source.session.as_ref());
    tx.execute_cached(
        "UPDATE chat_list_rows
         SET agent_session_title = ?2, agent_session_at = ?3,
             agent_session_agent_hex = ?4, agent_session_message_id_hex = ?5
         WHERE group_id_hex = ?1",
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
    Ok(())
}

/// Whether a refresh for these changed messages can move the title: one is the
/// item the stored title came from (it may be pruned and gone), or one is a
/// session item. Every other agent item, such as a tool call, cannot.
fn session_may_have_changed_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_ids_hex: &[String],
) -> StorageResult<bool> {
    let source: Option<String> = tx
        .query_row_cached(
            "SELECT agent_session_message_id_hex FROM chat_list_rows WHERE group_id_hex = ?1",
            params![group_id_hex],
            |row| row.get(0),
        )
        .optional()
        .storage()?
        .flatten();
    if source
        .as_ref()
        .is_some_and(|source| message_ids_hex.contains(source))
    {
        return Ok(true);
    }
    let session_item = session_item_sql("");
    let sql = format!(
        "SELECT EXISTS (SELECT 1 FROM message_timeline
         WHERE group_id_hex = ?1 AND message_id_hex = ?2 AND {session_item})"
    );
    for message_id_hex in message_ids_hex {
        let exists: i64 = tx
            .query_row_cached(&sql, params![group_id_hex, message_id_hex], |row| {
                row.get(0)
            })
            .storage()?;
        if exists != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The incremental refresh: recompute only when a changed message could have
/// moved the title.
pub(super) fn refresh_agent_session_for_messages_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_ids_hex: &[String],
) -> StorageResult<()> {
    if session_may_have_changed_tx(tx, group_id_hex, message_ids_hex)? {
        refresh_agent_session_tx(tx, group_id_hex)?;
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
