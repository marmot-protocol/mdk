//! App reads of engine tables: the SQL the app's projections, chat list and
//! timeline use to see engine state, and the engine's chat-list helpers. The
//! app runs these in its own transactions. Step 8 replaces them with published
//! read views.

pub(crate) use crate::protocol::storage::disband_requests::{
    disband_requests_by_group_hex_tx, disbanding_group_ids_hex_tx,
    disbanding_group_ids_hex_with_requests_tx,
};
pub(crate) use crate::protocol::storage::leave_requests::pending_leave_requests_by_group_hex_tx;

/// A chat-list column: whether the engine holds a disband tombstone for the
/// row's group. Usable inside `concat!`.
macro_rules! disband_tombstone_exists_sql {
    () => {
        "EXISTS (
                SELECT 1 FROM cgka_disband_tombstones AS tomb
                WHERE tomb.group_id = unhex(row.group_id_hex)
                  AND lower(hex(tomb.group_id)) = lower(row.group_id_hex)
            )"
    };
}
pub(crate) use disband_tombstone_exists_sql;

/// Chat-list page columns from the engine's leave and disband state.
pub(crate) const CHAT_LIST_PAGE_ENGINE_COLUMNS: &str = "leave_request.record AS page_leave_record,
            disband_request.record AS page_disband_record,
            EXISTS(SELECT 1 FROM cgka_disband_candidates
                WHERE group_id = unhex(row.group_id_hex)
                  AND lower(hex(group_id)) = lower(row.group_id_hex)) AS page_candidate";

/// Chat-list filter leaf: the engine holds a leave request for the row's group.
/// A predicate on the unaliased `chat_list_rows` table.
pub(crate) const CHAT_LIST_FILTER_PENDING_LEAVE_SQL: &str =
    "EXISTS(SELECT 1 FROM cgka_leave_requests
                WHERE group_id = unhex(chat_list_rows.group_id_hex)
                  AND lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))";

/// Chat-list filter leaf matching `ChatListRow::disbanding`: an inbound disband
/// candidate, or a local request whose JSON status is pending (an unreadable
/// record counts, as it does for list scope). A predicate on the unaliased
/// `chat_list_rows` table.
pub(crate) const CHAT_LIST_FILTER_DISBANDING_SQL: &str =
    "(EXISTS(SELECT 1 FROM cgka_disband_candidates
                WHERE group_id = unhex(chat_list_rows.group_id_hex)
                  AND lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
            OR EXISTS(SELECT 1 FROM cgka_disband_requests
                WHERE group_id = unhex(chat_list_rows.group_id_hex)
                  AND lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
                  AND CASE WHEN json_valid(CAST(record AS TEXT))
                      THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                      ELSE 1 END))";

/// The joins `CHAT_LIST_PAGE_ENGINE_COLUMNS` reads.
pub(crate) const CHAT_LIST_PAGE_ENGINE_JOINS: &str =
    "LEFT JOIN cgka_leave_requests AS leave_request
            ON leave_request.group_id = unhex(row.group_id_hex)
            AND lower(hex(leave_request.group_id)) = lower(row.group_id_hex)
         LEFT JOIN cgka_disband_requests AS disband_request
            ON disband_request.group_id = unhex(row.group_id_hex)
            AND lower(hex(disband_request.group_id)) = lower(row.group_id_hex)";

/// Origin commits of live timeline rows whose engine message is in state `?1`.
pub(crate) const BRANCH_WITHDRAWAL_ORIGINS_SQL: &str = "SELECT DISTINCT app_events.origin_commit_id
             FROM app_events
             CROSS JOIN cgka_messages
               ON cgka_messages.id = unhex(app_events.origin_commit_id)
              AND lower(hex(cgka_messages.id)) = app_events.origin_commit_id
             WHERE app_events.origin_commit_id IS NOT NULL
               AND cgka_messages.state = ?1
               AND app_events.invalidated = 0
             ORDER BY app_events.origin_commit_id";

/// Origin commits of rows withdrawn for reason `?2` whose engine message is in state `?1`.
pub(crate) const BRANCH_REVIVAL_ORIGINS_SQL: &str = "SELECT DISTINCT app_events.origin_commit_id
             FROM app_events
             CROSS JOIN cgka_messages
               ON cgka_messages.id = unhex(app_events.origin_commit_id)
              AND lower(hex(cgka_messages.id)) = app_events.origin_commit_id
             WHERE app_events.origin_commit_id IS NOT NULL
               AND cgka_messages.state = ?1
               AND app_events.invalidated = 1
               AND app_events.invalidation_reason = ?2
             ORDER BY app_events.origin_commit_id";

/// Locally sent rows in group `?1` withdrawn for reason `?2` whose engine
/// message has since reached canonical state `?3` (`Processed`).
pub(crate) const REVIVABLE_LOSING_BRANCH_SENT_SELECT_SQL: &str =
    "SELECT app_events.message_id_hex, app_events.kind, app_events.tags_json
             FROM app_events
             WHERE app_events.group_id_hex = ?1
               AND app_events.direction = 'sent'
               AND app_events.source_message_id_hex IS NOT NULL
               AND app_events.invalidated = 1
               AND app_events.invalidation_reason = ?2
               AND EXISTS (
                   SELECT 1 FROM cgka_messages
                   WHERE cgka_messages.id = unhex(app_events.source_message_id_hex)
                     AND lower(hex(cgka_messages.id)) = app_events.source_message_id_hex
                     AND cgka_messages.state = ?3
               )";

/// Matching update for [`REVIVABLE_LOSING_BRANCH_SENT_SELECT_SQL`].
pub(crate) const REVIVABLE_LOSING_BRANCH_SENT_UPDATE_SQL: &str = "UPDATE app_events
             SET invalidated = 0, invalidation_reason = NULL
             WHERE group_id_hex = ?1
               AND direction = 'sent'
               AND source_message_id_hex IS NOT NULL
               AND invalidated = 1
               AND invalidation_reason = ?2
               AND EXISTS (
                   SELECT 1 FROM cgka_messages
                   WHERE cgka_messages.id = unhex(app_events.source_message_id_hex)
                     AND lower(hex(cgka_messages.id)) = app_events.source_message_id_hex
                     AND cgka_messages.state = ?3
               )";

/// Locally sent live timeline rows whose engine record is parked
/// (`?1`, `ConvergenceDeferred`) or terminally invalidated (`?2`,
/// `EpochInvalidated`). Indexed through `cgka_groups` ->
/// `idx_cgka_messages_group_state_epoch` -> `idx_app_events_source_message` so
/// converged accounts read no history. Callers filter `ConvergenceDeferred`
/// rows through [`sent_app_withdrawal_sources`] so only rows carrying durable
/// `provisional_losing_branch_withdrawal = true` are withdrawn (leaving
/// `NoCanonicalBranchSelected` parks live).
const SENT_APP_WITHDRAWAL_CANDIDATES_SQL: &str =
    "SELECT lower(hex(cgka_messages.id)), cgka_messages.state, cgka_messages.payload
             FROM cgka_groups
             CROSS JOIN cgka_messages
               ON cgka_messages.group_id = cgka_groups.id
              AND cgka_messages.state IN (?1, ?2)
             CROSS JOIN app_events
               ON app_events.source_message_id_hex = lower(hex(cgka_messages.id))
             WHERE app_events.direction = 'sent'
               AND app_events.invalidated = 0
             ORDER BY lower(hex(cgka_messages.id))";

/// Locally sent `source_message_id_hex` values whose live timeline row owes a
/// `LosingBranch` withdrawal according to durable engine state: every
/// `EpochInvalidated` row, plus every `ConvergenceDeferred` row carrying
/// `provisional_losing_branch_withdrawal = true`.
pub(crate) fn sent_app_withdrawal_sources(
    conn: &rusqlite::Connection,
) -> cgka_traits::storage::StorageResult<Vec<String>> {
    use crate::SqliteResultExt as _;
    use cgka_traits::message::{MessageState, StoredMessagePayload};
    use rusqlite::params;

    let deferred = crate::base::codec::message_state_to_i64(MessageState::ConvergenceDeferred);
    let epoch_invalidated =
        crate::base::codec::message_state_to_i64(MessageState::EpochInvalidated);
    let mut stmt = conn
        .prepare_cached(SENT_APP_WITHDRAWAL_CANDIDATES_SQL)
        .storage()?;
    let rows = stmt
        .query_map(params![deferred, epoch_invalidated], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
            ))
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    let mut sources = Vec::new();
    for (source_hex, state, payload_bytes) in rows {
        if state == epoch_invalidated {
            sources.push(source_hex);
            continue;
        }
        if payload_bytes
            .as_deref()
            .and_then(|bytes| StoredMessagePayload::decode(bytes).ok())
            .is_some_and(|payload| payload.is_own_application_provisionally_withdrawn())
        {
            sources.push(source_hex);
        }
    }
    Ok(sources)
}

/// Groups with at least one locally sent row still tombstoned under reason `?1`
/// (`LosingBranch`) whose engine record is back in canonical state `?2`
/// (`Processed`), at any epoch. Driven by the partial index
/// `idx_app_events_sent_invalidated` so work scales only with retained
/// invalidated sent rows, independent of delivered chat history.
pub(crate) const SENT_APP_REVIVAL_GROUPS_SQL: &str = "SELECT DISTINCT app_events.group_id_hex
             FROM app_events
             CROSS JOIN cgka_messages
               ON cgka_messages.id = unhex(app_events.source_message_id_hex)
              AND lower(hex(cgka_messages.id)) = app_events.source_message_id_hex
             WHERE app_events.direction = 'sent'
               AND app_events.source_message_id_hex IS NOT NULL
               AND app_events.invalidated = 1
               AND app_events.invalidation_reason = ?1
               AND cgka_messages.state = ?2
             ORDER BY app_events.group_id_hex";

/// A conversation's archive and admin state, and whether the engine holds a
/// pending leave request (`?2`), a disband tombstone, or a retired `ReInit`
/// predecessor marker/lineage edge for it.
pub(crate) const CONVERSATION_GROUP_STATE_SQL: &str = "SELECT archived, admin_keys_hex,
             (SELECT record FROM cgka_leave_requests WHERE group_id = ?2),
             EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE group_id = ?2),
             (reinitialized != 0
              OR EXISTS(SELECT 1 FROM cgka_group_reinit_lineage WHERE predecessor_group_id = ?2))
         FROM account_groups WHERE group_id_hex = ?1";

/// The engine's Nostr routes for a group (`?1`).
pub(crate) const GROUP_ROUTE_IDS_SQL: &str = "SELECT transport_group_id
                         FROM cgka_transport_group_routes
                         WHERE group_id = ?1";

/// Whether the engine still holds Nostr route `?1`. Every route deletion
/// clears the route's app state with it (`delete_routes_app_state`).
pub(crate) const GROUP_ROUTE_EXISTS_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM cgka_transport_group_routes WHERE transport_group_id = ?1)";

/// Whether the engine stored message `?1` of group `?2` after insert order `?3`.
pub(crate) const MESSAGE_NEWER_THAN_FRONTIER_SQL: &str = "SELECT EXISTS(
                    SELECT 1
                    FROM cgka_messages
                    WHERE id = ?1 AND group_id = ?2 AND insert_order > ?3
                 )";

/// Whether a delivery is already in the seen ring (`?1`) and not journaled as
/// released by the engine (`?2`). Release journals the ID before the app's
/// seen ring is rewritten, so a journaled receipt still needs redelivery.
pub(crate) const DELIVERY_ALREADY_SEEN_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM seen_events WHERE event_id=?1)
            AND NOT EXISTS(SELECT 1 FROM cgka_released_transport_receipts WHERE id=?2)";

#[cfg(test)]
mod tests {
    use super::*;

    /// Chat-list engine lookups preserve case-insensitive hex matching while
    /// searching each engine table's primary key (mdk#3807).
    #[test]
    fn chat_list_engine_lookups_search_primary_keys_with_mixed_case_hex() {
        let store = crate::SqliteAccountStorage::in_memory().unwrap();
        let conn = store.lock().unwrap();
        conn.execute_batch(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES(x'abcdef', 0, x'00');
             INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES('aBcDeF', 'fixture', 0);
             INSERT INTO chat_list_rows(group_id_hex, updated_at) VALUES('aBcDeF', 0);
             INSERT INTO cgka_disband_tombstones VALUES(x'abcdef', x'01');
             INSERT INTO cgka_disband_candidates VALUES(x'abcdef', x'01', x'02');
             INSERT INTO cgka_leave_requests VALUES(x'abcdef', x'03');
             INSERT INTO cgka_disband_requests VALUES(x'abcdef', x'04');"
        ).unwrap();
        let page = format!(
            "SELECT {}, {} FROM chat_list_rows AS row {}",
            disband_tombstone_exists_sql!(),
            CHAT_LIST_PAGE_ENGINE_COLUMNS,
            CHAT_LIST_PAGE_ENGINE_JOINS
        );
        let filter = format!(
            "SELECT {}, {} FROM chat_list_rows",
            CHAT_LIST_FILTER_PENDING_LEAVE_SQL, CHAT_LIST_FILTER_DISBANDING_SQL
        );
        for (sql, tables) in [
            (
                &page,
                vec![
                    "tomb",
                    "cgka_disband_candidates",
                    "leave_request",
                    "disband_request",
                ],
            ),
            (
                &filter,
                vec![
                    "cgka_disband_candidates",
                    "cgka_leave_requests",
                    "cgka_disband_requests",
                ],
            ),
        ] {
            let plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map([], |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            for table in tables {
                assert!(
                    plan.iter()
                        .any(|line| line.starts_with(&format!("SEARCH {table} "))
                            && line.contains("group_id=?")),
                    "{table}: {plan:?}"
                );
                assert!(
                    !plan
                        .iter()
                        .any(|line| line.starts_with(&format!("SCAN {table}"))),
                    "{table}: {plan:?}"
                );
            }
        }
        assert_eq!(
            conn.query_row(&page, [], |row| Ok((
                row.get::<_, bool>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, bool>(3)?
            )))
            .unwrap(),
            (true, vec![3], vec![4], true)
        );
        assert_eq!(
            conn.query_row(&filter, [], |row| Ok((
                row.get::<_, bool>(0)?,
                row.get::<_, bool>(1)?
            )))
            .unwrap(),
            (true, true)
        );
    }
}
