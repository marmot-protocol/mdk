//! Migration 0230: add partial hot-path indexes on `account_recovery_units`.
//!
//! All three indexes are partial over exceptional rows (broken or saturated
//! units), so they add zero write overhead to healthy active units while
//! eliminating full-table scans on every runner turn:
//! - `account_recovery_units_pending_probes`: partial index over broken units
//!   awaiting a timed probe (`state = 1 AND probe = 0`), ordered by
//!   `next_attempt_at_seconds`, for `arm_due_recovery_probes` and
//!   `pending_recovery_probes`.
//! - `account_recovery_units_broken`: partial index over broken units (`state = 1`)
//!   in `(route_kind, route_id, relay)` order for `parked_recovery_routes` and
//!   `record_recovery_relay_caps`.
//! - `account_recovery_units_saturated`: partial index over units holding a
//!   `saturated_second`, for `record_recovery_relay_caps`.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE INDEX account_recovery_units_pending_probes
             ON account_recovery_units(next_attempt_at_seconds)
             WHERE state = 1 AND probe = 0;
         CREATE INDEX account_recovery_units_broken
             ON account_recovery_units(route_kind, route_id, relay)
             WHERE state = 1;
         CREATE INDEX account_recovery_units_saturated
             ON account_recovery_units(relay)
             WHERE saturated_second IS NOT NULL;",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use rusqlite::Connection;

    #[test]
    fn schema_230_creates_recovery_unit_hot_path_indexes() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 230).unwrap();
        for name in [
            "account_recovery_units_pending_probes",
            "account_recovery_units_broken",
            "account_recovery_units_saturated",
        ] {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(
                         SELECT 1 FROM sqlite_master
                         WHERE type = 'index' AND tbl_name = 'account_recovery_units' AND name = ?1
                     )",
                    [name],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(exists, "missing index {name}");
        }
    }
}
