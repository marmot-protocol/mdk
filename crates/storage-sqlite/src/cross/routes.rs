//! App state keyed by a Nostr route, which the engine clears when it deletes
//! routes or a whole group.

use crate::SqliteResultExt;
use crate::base::connection::CachedSql;
use cgka_traits::storage::StorageResult;
use rusqlite::params;

/// Deletes the recovery inventory, NIP-77 reconciliation state, and all
/// route-keyed recovery ledger/unit/staging state for `route_ids`, plus any
/// relay referenced solely by those deleted routes, in the caller's transaction.
pub(crate) fn delete_routes_app_state(
    conn: &rusqlite::Connection,
    route_ids: &[&[u8]],
) -> StorageResult<()> {
    if route_ids.is_empty() {
        return Ok(());
    }
    for route_id in route_ids {
        crate::app::account_recovery::delete_inventory_tx(
            conn,
            "route_kind = 1 AND route_id = ?1",
            params![*route_id],
        )?;
        conn.execute_cached(
            "DELETE FROM transport_reconciliation_route_state
             WHERE route_kind = 1 AND route_id = ?1",
            params![*route_id],
        )
        .storage()?;
        conn.execute_cached(
            "DELETE FROM transport_reconciliation_scheduler
             WHERE singleton = 1 AND route_kind = 1 AND route_id = ?1",
            params![*route_id],
        )
        .storage()?;
    }
    crate::app::recovery_units::delete_routes_recovery_state_tx(conn, route_ids)
}

/// Deletes app route state for a group's routes older than `cutoff_epoch`, in
/// the caller's transaction, before those rows leave `cgka_transport_group_routes`.
pub(crate) fn delete_group_routes_below_epoch_app_state(
    conn: &rusqlite::Connection,
    group_id: &[u8],
    cutoff_epoch: i64,
) -> StorageResult<()> {
    let route_ids = conn
        .prepare_cached(
            "SELECT transport_group_id FROM cgka_transport_group_routes
             WHERE group_id = ?1 AND source_epoch < ?2",
        )
        .storage()?
        .query_map(params![group_id, cutoff_epoch], |row| {
            row.get::<_, Vec<u8>>(0)
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    let refs: Vec<&[u8]> = route_ids.iter().map(Vec::as_slice).collect();
    delete_routes_app_state(conn, &refs)
}

/// Deletes app route state for all currently registered transport routes of
/// `group_id`, in the caller's transaction, before those rows leave
/// `cgka_transport_group_routes`.
pub(crate) fn delete_group_routes_app_state(
    conn: &rusqlite::Connection,
    group_id: &[u8],
) -> StorageResult<()> {
    let route_ids = conn
        .prepare_cached(
            "SELECT transport_group_id FROM cgka_transport_group_routes
             WHERE group_id = ?1",
        )
        .storage()?
        .query_map(params![group_id], |row| row.get::<_, Vec<u8>>(0))
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    let refs: Vec<&[u8]> = route_ids.iter().map(Vec::as_slice).collect();
    delete_routes_app_state(conn, &refs)
}

/// Deletes all route-keyed app/recovery state (for routes in
/// `cgka_transport_group_routes` or `account_recovery_copy_routes`) and the
/// group's `account_recovery_copies*` records, in the caller's transaction,
/// before the group leaves `cgka_groups`.
pub(crate) fn delete_group_recovery_state(
    conn: &rusqlite::Connection,
    group_id: &[u8],
) -> StorageResult<()> {
    let route_ids = conn
        .prepare_cached(
            "SELECT transport_group_id FROM cgka_transport_group_routes
             WHERE group_id = ?1
             UNION
             SELECT route_id FROM account_recovery_copy_routes
             WHERE group_id = ?1 AND route_kind = 1",
        )
        .storage()?
        .query_map(params![group_id], |row| row.get::<_, Vec<u8>>(0))
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    let refs: Vec<&[u8]> = route_ids.iter().map(Vec::as_slice).collect();
    delete_routes_app_state(conn, &refs)?;
    crate::app::recovery_epoch_gap::delete_group_epoch_gaps_tx(conn, group_id)?;
    crate::app::recovery_copies::delete_recovery_copy_tx(conn, group_id)
}
