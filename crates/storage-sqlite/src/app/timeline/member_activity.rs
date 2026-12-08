//! Each roster account's latest visible authored message in one group, for a
//! members page sorted by last message or filtered to inactive members.
//!
//! One statement serves the whole roster: per account, one descending seek
//! of the `app_events_group_sender_messages` partial index (migration 0247)
//! that stops at the first row the timeline still shows as a message.
//! Message counting and visibility reuse the timeline's own predicates:
//! - [`authored_message_kind_sql`](crate::app::chat_list::authored_message_kind_sql),
//!   the chat-list activity kinds without its group-system rows: chat
//!   messages (attachments and stickers included), polls, and kind-1111 rows
//!   the projection gave a parent (thread messages);
//! - `visible_message_timeline` (migration 0075), which hides blocked
//!   accounts' rows;
//! - the chat list's accepted-activity rule (`accepted_activity_order_sql`):
//!   `invalidation_status IS NULL` (no withdrawn, refused or failed send) and
//!   no own send still waiting for publication;
//! - `deleted = 0` and the message search's expiry rule
//!   (`retention_expires_at <= now` is gone, as the retention sweep prunes).
//!
//! Reactions, deletions, edits, poll votes and group-system rows have no
//! qualifying timeline row, so they never count. An edit keeps its target's
//! time.
use crate::app::chat_list::authored_message_kind_sql;
use crate::base::connection::canonical_group_id_hex;
use crate::{SqliteAppStorage, SqliteResultExt, i64_to_u64, u64_to_i64, unix_now_seconds};
use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT;
use cgka_traits::storage::StorageError;
use cgka_traits::{MARMOT_APP_EVENT_KIND_POLL, NIP22_COMMENT_KIND};
use rusqlite::types::Value;
use rusqlite::{Connection, params_from_iter};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Rows a page returns when the query names no limit.
pub const DEFAULT_GROUP_MEMBER_ACTIVITY_PAGE: u32 = 100;
/// Most rows one page may return.
pub const MAX_GROUP_MEMBER_ACTIVITY_PAGE: u32 = 1_000;

/// Page order. Ties on the message time break by message id, then member id,
/// in the same direction, so every order is total.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupMemberActivityOrder {
    /// Most recent message first; members with none come last.
    #[default]
    LatestFirst,
    /// Members with no message first, then the oldest latest message.
    OldestFirst,
}

impl GroupMemberActivityOrder {
    fn tag(self) -> &'static str {
        match self {
            Self::LatestFirst => "l",
            Self::OldestFirst => "o",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupMemberActivityQuery {
    pub order: GroupMemberActivityOrder,
    /// Keep only members with no visible message at or after this Unix time
    /// in seconds, including members with none at all.
    pub inactive_since: Option<u64>,
    /// `next_cursor` of the previous page read in the same order.
    pub cursor: Option<String>,
    /// Rows per page, 1 to [`MAX_GROUP_MEMBER_ACTIVITY_PAGE`]; `None` reads
    /// [`DEFAULT_GROUP_MEMBER_ACTIVITY_PAGE`].
    pub limit: Option<u32>,
}

/// One roster account and its latest visible authored message, if this
/// device holds one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberActivity {
    pub member_id_hex: String,
    /// The message's timeline time, Unix seconds.
    pub last_message_at: Option<u64>,
    pub last_message_id_hex: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupMemberActivityPage {
    pub members: Vec<GroupMemberActivity>,
    /// Present exactly when more rows follow this page.
    pub next_cursor: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum GroupMemberActivityError {
    #[error("member activity page limit must be between 1 and {MAX_GROUP_MEMBER_ACTIVITY_PAGE}")]
    InvalidLimit,
    #[error("member activity cursor is malformed or was read in another order")]
    InvalidCursor,
    #[error(transparent)]
    Storage(#[from] StorageError),
}

/// Sort position of one row: the same key the SQL orders by.
#[derive(Debug, PartialEq, Eq)]
struct Position {
    at: i64,
    message_id_hex: String,
    member_id_hex: String,
}

const CURSOR_VERSION: &str = "m1";

fn encode_cursor(query: &GroupMemberActivityQuery, position: &Position) -> String {
    let cutoff = query
        .inactive_since
        .map_or_else(|| "-".to_owned(), |cutoff| cutoff.to_string());
    let at = if position.at < 0 {
        "-".to_owned()
    } else {
        position.at.to_string()
    };
    let message = if position.message_id_hex.is_empty() {
        "-"
    } else {
        position.message_id_hex.as_str()
    };
    format!(
        "{CURSOR_VERSION}.{}.{cutoff}.{at}.{message}.{}",
        query.order.tag(),
        position.member_id_hex
    )
}

/// The position a cursor names. A cursor from a read with another order or
/// another `inactive_since`, or one that does not parse, is refused: every
/// fault is the caller's query, never storage's.
fn decode_cursor(
    query: &GroupMemberActivityQuery,
    cursor: &str,
) -> Result<Position, GroupMemberActivityError> {
    let invalid = || GroupMemberActivityError::InvalidCursor;
    let is_hex = |value: &str| {
        !value.is_empty()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let mut parts = cursor.split('.');
    let (Some(version), Some(tag), Some(cutoff), Some(at), Some(message), Some(member), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(invalid());
    };
    let cutoff = match cutoff {
        "-" => None,
        cutoff => Some(cutoff.parse::<u64>().map_err(|_| invalid())?),
    };
    if version != CURSOR_VERSION
        || tag != query.order.tag()
        || cutoff != query.inactive_since
        || !is_hex(member)
    {
        return Err(invalid());
    }
    let (at, message_id_hex) = match (at, message) {
        ("-", "-") => (-1, String::new()),
        (at, message) if is_hex(message) => {
            // Stored times fit in `i64`, so a larger one names no row.
            let at = at.parse::<i64>().map_err(|_| invalid())?;
            if at < 0 {
                return Err(invalid());
            }
            (at, message.to_owned())
        }
        _ => return Err(invalid()),
    };
    Ok(Position {
        at,
        message_id_hex,
        member_id_hex: member.to_owned(),
    })
}

/// The statement for one combination of order, filter and cursor. Bound
/// parameters: `?1` group, `?2` roster JSON array, `?3` now (seconds),
/// `?4` limit plus one, then the cutoff and the cursor key when present.
pub(crate) fn member_activity_sql(
    order: GroupMemberActivityOrder,
    cutoff: bool,
    cursor: bool,
) -> String {
    let authored = authored_message_kind_sql("message.");
    // The literal must stay the partial index's predicate for SQLite to use
    // the index; `INDEXED BY` turns a mismatch into an error.
    let index_kinds =
        format!("{MARMOT_APP_EVENT_KIND_CHAT}, {MARMOT_APP_EVENT_KIND_POLL}, {NIP22_COMMENT_KIND}");
    let (direction, comparison) = match order {
        GroupMemberActivityOrder::LatestFirst => ("DESC", "<"),
        GroupMemberActivityOrder::OldestFirst => ("ASC", ">"),
    };
    let mut next = 5;
    let mut filters = Vec::new();
    if cutoff {
        filters.push(format!(
            "(event.recorded_at IS NULL OR event.recorded_at < ?{next})"
        ));
        next += 1;
    }
    if cursor {
        filters.push(format!(
            "(COALESCE(event.recorded_at, -1), COALESCE(event.message_id_hex, ''), \
              latest.member_id_hex) {comparison} (?{}, ?{}, ?{})",
            next,
            next + 1,
            next + 2
        ));
    }
    let filters = if filters.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", filters.join(" AND "))
    };
    // The seek orders by `app_events.recorded_at`, the index's column, and
    // reports it as the message's time. That is the timeline's `timeline_at`:
    // every `message_timeline` row is written by
    // `write_message_timeline_row_tx` from a row built out of its own event
    // (`timeline_row_from_chat`, `timeline_row_from_app_event`), which copies
    // `recorded_at`. Receive, local publish, history import and rebuild all
    // record through `app_events` and project through those, and re-recording
    // an event rewrites both in one transaction. An edit is its own event and
    // leaves its target's time alone.
    //
    // The `CASE` applies `visible_message_timeline`'s two predicates before
    // the seek, so a blocked account, or every account in a group whose
    // invitation is blocked, costs no walk of its history: it reads as no
    // message, which the view inside the seek would answer only after
    // rejecting each of its rows.
    format!(
        "WITH latest(member_id_hex, insert_order) AS MATERIALIZED (
             SELECT roster.value,
                    CASE WHEN roster.value IN (SELECT public_key FROM user_blocks)
                           OR ?1 IN (SELECT group_id_hex FROM blocked_pending_invites)
                    THEN NULL ELSE
                    (SELECT source.insert_order
                     FROM app_events AS source INDEXED BY app_events_group_sender_messages
                     CROSS JOIN visible_message_timeline AS message
                     WHERE source.group_id_hex = ?1
                       AND source.sender = roster.value
                       AND source.kind IN ({index_kinds})
                       AND (source.retention_expires_at IS NULL
                            OR source.retention_expires_at > ?3)
                       AND message.group_id_hex = source.group_id_hex
                       AND message.message_id_hex = source.message_id_hex
                       AND ({authored})
                       AND message.deleted = 0
                       AND message.invalidation_status IS NULL
                       AND NOT (message.direction = 'sent'
                                AND message.source_message_id_hex IS NULL)
                     ORDER BY source.recorded_at DESC, source.message_id_hex DESC
                     LIMIT 1) END
             FROM json_each(?2) AS roster
         )
         SELECT latest.member_id_hex, event.recorded_at, event.message_id_hex
         FROM latest
         LEFT JOIN app_events AS event ON event.insert_order = latest.insert_order
         {filters}
         ORDER BY COALESCE(event.recorded_at, -1) {direction},
                  COALESCE(event.message_id_hex, '') {direction},
                  latest.member_id_hex {direction}
         LIMIT ?4"
    )
}

fn read_page(
    conn: &Connection,
    group_id_hex: &str,
    roster_json: &str,
    query: &GroupMemberActivityQuery,
    limit: u32,
    cursor: Option<&Position>,
    now_seconds: u64,
) -> Result<GroupMemberActivityPage, GroupMemberActivityError> {
    let mut params = vec![
        Value::Text(group_id_hex.to_owned()),
        Value::Text(roster_json.to_owned()),
        Value::Integer(u64_to_i64(now_seconds)?),
        Value::Integer(i64::from(limit) + 1),
    ];
    // Stored times fit in `i64`, so a later cutoff keeps every member and
    // needs no filter.
    let cutoff = query
        .inactive_since
        .and_then(|cutoff| i64::try_from(cutoff).ok());
    if let Some(cutoff) = cutoff {
        params.push(Value::Integer(cutoff));
    }
    if let Some(position) = cursor {
        params.extend([
            Value::Integer(position.at),
            Value::Text(position.message_id_hex.clone()),
            Value::Text(position.member_id_hex.clone()),
        ]);
    }
    let sql = member_activity_sql(query.order, cutoff.is_some(), cursor.is_some());
    let mut statement = conn.prepare_cached(&sql).storage()?;
    let rows = statement
        .query_map(params_from_iter(params), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    let has_more = rows.len() > limit as usize;
    let mut members = Vec::with_capacity(rows.len().min(limit as usize));
    let mut last = None;
    for (member_id_hex, at, message_id_hex) in rows.into_iter().take(limit as usize) {
        last = Some(Position {
            at: at.unwrap_or(-1),
            message_id_hex: message_id_hex.clone().unwrap_or_default(),
            member_id_hex: member_id_hex.clone(),
        });
        members.push(GroupMemberActivity {
            member_id_hex,
            last_message_at: at.map(i64_to_u64).transpose()?,
            last_message_id_hex: message_id_hex,
        });
    }
    Ok(GroupMemberActivityPage {
        members,
        next_cursor: last
            .filter(|_| has_more)
            .map(|position| encode_cursor(query, &position)),
    })
}

impl SqliteAppStorage {
    /// One page of `member_ids_hex`, each account's latest visible authored
    /// message in the group, in one read snapshot and one statement.
    ///
    /// The caller passes the authoritative current roster: an account not in
    /// it is never reported, and each account appears once however many
    /// devices it uses, since a message's sender is its account. An account
    /// with no qualifying message on this device reads `None`.
    pub fn group_member_activity(
        &self,
        group_id_hex: &str,
        member_ids_hex: &[String],
        query: &GroupMemberActivityQuery,
    ) -> Result<GroupMemberActivityPage, GroupMemberActivityError> {
        self.group_member_activity_at(group_id_hex, member_ids_hex, query, unix_now_seconds())
    }

    pub(crate) fn group_member_activity_at(
        &self,
        group_id_hex: &str,
        member_ids_hex: &[String],
        query: &GroupMemberActivityQuery,
        now_seconds: u64,
    ) -> Result<GroupMemberActivityPage, GroupMemberActivityError> {
        let limit = query.limit.unwrap_or(DEFAULT_GROUP_MEMBER_ACTIVITY_PAGE);
        if !(1..=MAX_GROUP_MEMBER_ACTIVITY_PAGE).contains(&limit) {
            return Err(GroupMemberActivityError::InvalidLimit);
        }
        let cursor = query
            .cursor
            .as_deref()
            .map(|cursor| decode_cursor(query, cursor))
            .transpose()?;
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let mut seen = HashSet::with_capacity(member_ids_hex.len());
        let roster = member_ids_hex
            .iter()
            .map(|member| member.to_ascii_lowercase())
            .filter(|member| seen.insert(member.clone()))
            .collect::<Vec<_>>();
        let roster_json = serde_json::to_string(&roster)
            .map_err(|error| StorageError::Backend(error.to_string()))?;
        self.connection.with_deferred_read_only(|conn| {
            read_page(
                conn,
                &group_id_hex,
                &roster_json,
                query,
                limit,
                cursor.as_ref(),
                now_seconds,
            )
        })
    }
}

#[cfg(test)]
#[path = "member_activity_tests.rs"]
mod tests;
