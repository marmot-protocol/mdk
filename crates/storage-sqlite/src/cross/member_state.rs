//! Per-member state reads that name the engine's tables: the committed-roster
//! gate on who may show a title, and the writes the engine has invalidated.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::{Connection, params};

/// SQL that is true when the member `$member` may show a title in the chat
/// whose lineage head is `$group` (both SQL hex expressions): the head has no
/// committed roster yet, so its membership is unknown, or the roster holds
/// the member. A known empty roster admits no one.
macro_rules! on_committed_roster_sql {
    ($group:literal, $member:literal) => {
        concat!(
            "(NOT EXISTS (SELECT 1 FROM cgka_committed_rosters AS known
                           WHERE known.group_id = unhex(",
            $group,
            "))
              OR EXISTS (SELECT 1 FROM cgka_committed_roster_members AS roster
                          WHERE roster.group_id = unhex(",
            $group,
            ")
                            AND roster.member_id = unhex(",
            $member,
            ")))"
        )
    };
}
pub(crate) use on_committed_roster_sql;

/// Applied member-state writes whose delivered message is
/// `EpochInvalidated`, as `(group, source message)`.
pub(crate) fn invalidated_member_state_sources(
    conn: &Connection,
) -> StorageResult<Vec<(String, String)>> {
    let invalidated = crate::base::codec::message_state_to_i64(
        cgka_traits::message::MessageState::EpochInvalidated,
    );
    let mut stmt = conn
        .prepare(
            "SELECT writes.group_id_hex, writes.source_message_id_hex
               FROM group_member_state_writes AS writes
               JOIN cgka_messages
                 ON cgka_messages.id = unhex(writes.source_message_id_hex)
              WHERE cgka_messages.state = ?1
              ORDER BY writes.group_id_hex, writes.source_message_id_hex",
        )
        .storage()?;
    stmt.query_map(params![invalidated], |row| Ok((row.get(0)?, row.get(1)?)))
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()
}
