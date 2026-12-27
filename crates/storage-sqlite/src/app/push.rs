//! Push notifications of one account: this device's own registration
//! ([`registration`]), the tokens that each chat's members published
//! ([`tokens`]), and what this device still has to announce or answer in each
//! chat ([`gossip`]).
pub(crate) mod gossip;
pub(crate) mod registration;
pub(crate) mod tokens;

use crate::SqliteResultExt;
use crate::base::connection::CachedSql;
use cgka_traits::storage::StorageResult;
use rusqlite::{Connection, params, types::Type};

fn i64_to_u8(value: i64, column: usize) -> rusqlite::Result<u8> {
    u8::try_from(value).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(column, Type::Integer, Box::new(err))
    })
}

fn i64_to_u32(value: i64, column: usize) -> rusqlite::Result<u32> {
    u32::try_from(value).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(column, Type::Integer, Box::new(err))
    })
}

/// Delete a reinitialized group's queued push shares and removals, gossip
/// state, and cached tokens, so no push work stays owed to a group that no
/// longer carries messages.
pub(crate) fn retire_group_push_state_tx(
    conn: &Connection,
    group_id_hex: &str,
) -> StorageResult<()> {
    for table in [
        "pending_push_registration_shares",
        "pending_push_registration_removals",
        "group_push_gossip_state",
        "group_push_repair_asks",
        "group_push_repair_replies",
        "group_push_tokens",
        "group_push_token_tombstones",
        "group_push_tokens_v2",
        "group_push_token_tombstones_v2",
    ] {
        conn.execute_cached(
            &format!("DELETE FROM {table} WHERE group_id_hex = ?1"),
            params![group_id_hex],
        )
        .storage()?;
    }
    Ok(())
}
