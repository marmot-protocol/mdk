//! The app's side of message release for replay: whether an app owns the
//! released messages, the seen ring and the recovery inventory it keeps.

use crate::SqliteResultExt;
use crate::base::connection::CachedSql;
use cgka_traits::storage::StorageResult;
use cgka_traits::types::MessageId;
use rusqlite::params;

/// Whether an app owns this database's released messages. App ownership is
/// durable before engine hydration, so this does not depend on individual
/// receipts. A standalone engine has no app consumer.
pub(crate) fn app_owns_released_messages(conn: &rusqlite::Connection) -> StorageResult<bool> {
    conn.query_row_cached("SELECT EXISTS(SELECT 1 FROM account_state)", [], |row| {
        row.get::<_, bool>(0)
    })
    .storage()
}

/// Forgets a released message's transport receipts: its seen-ring entry and
/// its recovery inventory rows, whose seconds the coverage ledger stops
/// covering.
pub(crate) fn retire_transport_receipts(
    conn: &rusqlite::Connection,
    id: &MessageId,
) -> StorageResult<()> {
    conn.execute_cached(
        "DELETE FROM seen_events WHERE event_id = ?1",
        params![hex::encode(id.as_slice())],
    )
    .storage()?;
    crate::app::recovery_coverage::uncover_released_event_tx(conn, id.as_slice())?;
    crate::app::account_recovery::delete_inventory_tx(
        conn,
        "event_id = ?1",
        params![id.as_slice()],
    )?;
    Ok(())
}

/// Retire the entire engine release journal in the caller's transaction.
/// Inventory seconds shared by several released events are uncovered once.
pub(crate) fn retire_released_transport_receipts(conn: &rusqlite::Connection) -> StorageResult<()> {
    conn.execute_cached(
        "DELETE FROM seen_events WHERE event_id IN (
            SELECT lower(hex(id)) FROM cgka_released_transport_receipts)",
        [],
    )
    .storage()?;
    let placed = conn
        .prepare_cached(
            "SELECT DISTINCT items.route_kind, items.route_id, items.created_at
         FROM cgka_released_transport_receipts AS released
         JOIN transport_reconciliation_items AS items ON items.event_id = released.id",
        )
        .storage()?
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    for (kind, id, second) in placed {
        crate::app::recovery_coverage::uncover_second_tx(
            conn,
            &crate::app::recovery_coverage::route_from(kind, &id)?,
            crate::i64_to_u64(second)?,
        )?;
    }
    conn.execute_cached(
        "DELETE FROM transport_reconciliation_items WHERE event_id IN (
            SELECT id FROM cgka_released_transport_receipts)",
        [],
    )
    .storage()?;
    Ok(())
}

/// Arms the recovery ledger for a group's released epoch.
pub(crate) fn arm_released_epoch(
    conn: &rusqlite::Connection,
    group: &[u8],
    epoch: i64,
    now: i64,
) -> StorageResult<()> {
    crate::app::recovery_epoch_gap::arm_released_epoch_tx(conn, group, epoch, now)
}
