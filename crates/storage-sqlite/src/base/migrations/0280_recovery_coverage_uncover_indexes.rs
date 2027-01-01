//! Migration 0280: partial indexes on `account_recovery_coverage_uncovers`
//! for route-scoped staging proof reads (`mdk#5211`).
//!
//! `record_coverage_since_tx` previously scanned every post-mark row via
//! `account_recovery_coverage_uncovers_generation` and filtered by route in
//! Rust. Partitioning the table's disjoint scopes into two partial indexes
//! lets each target route resolve its post-mark invalidations in two indexed
//! seeks (`UNION ALL`) without touching unrelated routes:
//! - `account_recovery_coverage_uncovers_account_wide`: partial index over
//!   account-wide rows (`route_kind IS NULL AND route_id IS NULL`), ordered by
//!   `generation`.
//! - `account_recovery_coverage_uncovers_route_generation`: partial covering
//!   index over route-scoped rows (`route_kind IS NOT NULL AND route_id IS NOT
//!   NULL`), keeping `account_recovery_coverage_uncovers_generation` chosen for
//!   account-wide `WHERE generation > ?1` readers such as
//!   `uncovered_routes_since`.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS account_recovery_coverage_uncovers_account_wide
             ON account_recovery_coverage_uncovers(generation)
             WHERE route_kind IS NULL AND route_id IS NULL;
         CREATE INDEX IF NOT EXISTS account_recovery_coverage_uncovers_route_generation
             ON account_recovery_coverage_uncovers(
                 route_kind, route_id, generation, since_seconds, until_seconds
             )
             WHERE route_kind IS NOT NULL AND route_id IS NOT NULL;",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::fixtures::schema_at;
    use crate::base::migrations::run_through;
    use rusqlite::{Connection, params};

    fn explain_plan(conn: &Connection, sql: &str, params: impl rusqlite::Params) -> Vec<String> {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        stmt.query_map(params, |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    #[test]
    fn migration_0280_creates_partial_uncover_indexes_and_preserves_rows() {
        let mut conn = schema_at(279);
        let group_id = [0x42_u8; 32];
        conn.execute(
            "INSERT INTO account_recovery_coverage_uncovers
                 (generation, route_kind, route_id, since_seconds, until_seconds, recorded_at_seconds)
             VALUES
                 (1, NULL, NULL, 100, NULL, 1000),
                 (2, 0, x'', 200, 250, 1000),
                 (3, 1, ?1, 300, 399, 1000)",
            [&group_id[..]],
        )
        .unwrap();

        run_through(&mut conn, 280).unwrap();

        for name in [
            "account_recovery_coverage_uncovers_generation",
            "account_recovery_coverage_uncovers_account_wide",
            "account_recovery_coverage_uncovers_route_generation",
        ] {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(
                         SELECT 1 FROM sqlite_master
                         WHERE type = 'index'
                           AND tbl_name = 'account_recovery_coverage_uncovers'
                           AND name = ?1
                     )",
                    [name],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(exists, "missing index {name}");
        }

        let preserved: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM account_recovery_coverage_uncovers",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(preserved, 3);

        let union_sql = "SELECT since_seconds, until_seconds
             FROM account_recovery_coverage_uncovers
             WHERE route_kind IS NULL AND route_id IS NULL AND generation > ?1
             UNION ALL
             SELECT since_seconds, until_seconds
             FROM account_recovery_coverage_uncovers
             WHERE route_kind = ?2 AND route_id = ?3 AND generation > ?1";

        for (kind, id) in [(1_i64, &group_id[..]), (0_i64, &[][..])] {
            let plan = explain_plan(&conn, union_sql, params![0_i64, kind, id]);
            assert!(
                plan.iter().any(|detail| {
                    detail.contains("SEARCH account_recovery_coverage_uncovers USING INDEX account_recovery_coverage_uncovers_account_wide")
                        || detail.contains("SEARCH account_recovery_coverage_uncovers USING COVERING INDEX account_recovery_coverage_uncovers_account_wide")
                }),
                "account-wide branch must seek account_wide index (kind={kind}): {plan:?}"
            );
            assert!(
                plan.iter().any(|detail| {
                    detail.contains("SEARCH account_recovery_coverage_uncovers USING COVERING INDEX account_recovery_coverage_uncovers_route_generation")
                }),
                "route branch must seek route_generation covering index (kind={kind}): {plan:?}"
            );
        }

        // Account-wide generation readers (`uncovered_routes_since`) must keep
        // seeking `account_recovery_coverage_uncovers_generation`.
        let distinct_plan = explain_plan(
            &conn,
            "SELECT DISTINCT route_kind, route_id
             FROM account_recovery_coverage_uncovers
             WHERE generation > ?1",
            [1_i64],
        );
        assert!(
            distinct_plan.iter().any(|detail| {
                detail.contains("SEARCH account_recovery_coverage_uncovers USING INDEX account_recovery_coverage_uncovers_generation")
            }),
            "generation-range reader must stay on generation index: {distinct_plan:?}"
        );
    }
}
