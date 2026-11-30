//! Migration 0233: preserve unfinished pre-0.15 recovery conversion state, drop
//! dead Gen-2 recovery tables, and purge pre-PR-#3877 leaked group-route
//! recovery rows.
//!
//! - Before dropping the Gen-2 tables, checks `account_recovery_conversion.step`
//!   so databases upgrading directly from pre-0.15 builds (where conversion has
//!   not reached step 6) do not lose active recovery work:
//!   * `step < 1` (Quarantine): drops phase-2 shadow `LiveBoundary` coverage
//!     ranges (`proof = 1`) and shadow remainders.
//!   * `step < 3` (Loss): resets `account_delivery_loss_evidence.imported_count`
//!     to `NULL` on live loss generations so `import_recovery_loss_to_ledger`
//!     charges them into the Gen-3 ledger and records `account_recovery_conversion_loss`
//!     for later reclaim on first open.
//!   * `step < 5` (Pending): if a pending `ExplicitHistory` (`cause = 3`,
//!     `state = 0`, `eligibility != 4`) obligation exists, rearms all units,
//!     clears retired/parked unit spans, and widens coverage goals for the inbox
//!     and every active group route to the obligation's retention floor so the
//!     requested repair runs on first open.
//! - Drops the retired Gen-2 recovery tables (`account_recovery_scopes`,
//!   `account_recovery_obligations`, `account_recovery_state`,
//!   `account_recovery_comparison`, `account_recovery_conversion_counts`,
//!   `account_recovery_conversion`). Live Gen-3 tables (`account_recovery_epoch_gaps`,
//!   `account_recovery_coverage*`, `account_recovery_units*`,
//!   `account_recovery_copies*`, `account_recovery_staged`,
//!   `account_recovery_relays`, `account_recovery_budget`,
//!   `account_recovery_park_revision`, `account_recovery_conversion_loss`, and
//!   `account_delivery_loss_evidence*`) remain intact.
//! - Performs a one-shot cleanup of any pre-PR-#3877 leaked group-route
//!   recovery rows (`route_kind = 1` whose `route_id` is absent from
//!   `cgka_transport_group_routes`) and orphaned group rows (`group_id` absent
//!   from `cgka_groups`), advancing `account_recovery_coverage_uncover_state.pruned_through`
//!   when leaked uncover rows are removed and pruning relays referenced solely
//!   by those leaked rows.

use std::collections::BTreeSet;

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::{OptionalExtension, Transaction};

const CONVERSION_STEP_QUARANTINE_DONE: i64 = 1;
const CONVERSION_STEP_LOSS_DONE: i64 = 3;
const CONVERSION_STEP_PENDING_DONE: i64 = 5;
const CONVERSION_STEP_DONE: i64 = 6;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    let conversion_step: i64 = tx
        .query_row(
            "SELECT step FROM account_recovery_conversion WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .storage()?
        .unwrap_or(CONVERSION_STEP_DONE);

    if conversion_step < CONVERSION_STEP_QUARANTINE_DONE {
        tx.execute_batch(
            "DELETE FROM account_recovery_coverage WHERE proof = 1;
             DELETE FROM account_recovery_coverage_remainders;",
        )
        .storage()?;
    }

    if conversion_step < CONVERSION_STEP_LOSS_DONE {
        tx.execute(
            "UPDATE account_delivery_loss_evidence
             SET imported_count = NULL
             WHERE (legacy_retired_count IS NULL OR legacy_retired_count < dropped_count)
               AND (retired_count IS NULL OR retired_count < dropped_count)",
            [],
        )
        .storage()?;
    }

    if conversion_step < CONVERSION_STEP_PENDING_DONE {
        let pending_repair_ms: Option<i64> = tx
            .query_row(
                "SELECT MAX(MAX(created_at_ms, updated_at_ms))
                 FROM account_recovery_obligations
                 WHERE cause = 3 AND state = 0 AND eligibility != 4",
                [],
                |row| row.get(0),
            )
            .storage()?;
        if let Some(repair_at_ms) = pending_repair_ms {
            let repair_floor_secs = ((repair_at_ms.max(0) as u64) / 1_000)
                .saturating_sub(crate::TRANSPORT_RECONCILIATION_RETENTION_SECS);
            let repair_floor = i64::try_from(repair_floor_secs).unwrap_or(i64::MAX);
            tx.execute(
                "INSERT INTO account_recovery_coverage_goals
                    (route_kind, route_id, since_seconds, settled_below_seconds)
                 VALUES (0, x'', ?1, ?1)
                 ON CONFLICT (route_kind, route_id)
                 DO UPDATE SET since_seconds = MIN(since_seconds, excluded.since_seconds)",
                [repair_floor],
            )
            .storage()?;
            tx.execute(
                "INSERT INTO account_recovery_coverage_goals
                    (route_kind, route_id, since_seconds, settled_below_seconds)
                 SELECT 1, transport_group_id, ?1, ?1
                 FROM cgka_transport_group_routes
                 WHERE 1 = 1
                 ON CONFLICT (route_kind, route_id)
                 DO UPDATE SET since_seconds = MIN(since_seconds, excluded.since_seconds)",
                [repair_floor],
            )
            .storage()?;
            tx.execute_batch(
                "UPDATE account_recovery_units
                 SET state = 0, broken_reason = NULL, probe = 0,
                     no_progress = 0, backoff_step = 0, next_attempt_at_seconds = 0,
                     parked_at_seconds = NULL,
                     recheck_position_seconds = NULL,
                     recheck_completed_at_seconds = NULL,
                     recheck_revision = recheck_revision + 1;
                 DELETE FROM account_recovery_unit_spans;",
            )
            .storage()?;
        }
    }

    tx.execute_batch(
        "DROP TABLE IF EXISTS account_recovery_scopes;
         DROP TABLE IF EXISTS account_recovery_obligations;
         DROP TABLE IF EXISTS account_recovery_state;
         DROP TABLE IF EXISTS account_recovery_comparison;
         DROP TABLE IF EXISTS account_recovery_conversion_counts;
         DROP TABLE IF EXISTS account_recovery_conversion;",
    )
    .storage()?;

    // Collect relays referenced by leaked group-route or orphaned-group rows
    // before deleting them so we only prune relays made unreferenced by this
    // cleanup (never an active inbox relay that happens to have no rows yet).
    let leaked_relays: BTreeSet<String> = {
        let mut stmt = tx
            .prepare(
                "SELECT relay FROM account_recovery_units
                 WHERE route_kind = 1
                   AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes)
                 UNION
                 SELECT relay FROM account_recovery_coverage
                 WHERE route_kind = 1
                   AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes)
                 UNION
                 SELECT relay FROM account_recovery_unit_spans
                 WHERE route_kind = 1
                   AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes)
                 UNION
                 SELECT relay FROM account_recovery_unit_fences
                 WHERE route_kind = 1
                   AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes)
                 UNION
                 SELECT relay FROM account_recovery_staged
                 WHERE route_kind = 1
                   AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes)
                 UNION
                 SELECT relay FROM account_recovery_copy_units
                 WHERE (route_kind = 1
                        AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes))
                    OR group_id NOT IN (SELECT id FROM cgka_groups)",
            )
            .storage()?;
        stmt.query_map([], |row| row.get::<_, String>(0))
            .storage()?
            .collect::<Result<BTreeSet<_>, _>>()
            .storage()?
    };

    let max_deleted_uncover_gen: Option<i64> = tx
        .query_row(
            "SELECT MAX(generation) FROM account_recovery_coverage_uncovers
             WHERE route_kind = 1
               AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes)",
            [],
            |row| row.get(0),
        )
        .storage()?;

    tx.execute_batch(
        "DELETE FROM account_recovery_coverage
         WHERE route_kind = 1
           AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes);
         DELETE FROM account_recovery_coverage_goals
         WHERE route_kind = 1
           AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes);
         DELETE FROM account_recovery_coverage_released
         WHERE route_kind = 1
           AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes);
         DELETE FROM account_recovery_coverage_remainders
         WHERE route_kind = 1
           AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes);
         DELETE FROM account_recovery_coverage_uncovers
         WHERE route_kind = 1
           AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes);
         DELETE FROM account_recovery_units
         WHERE route_kind = 1
           AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes);
         DELETE FROM account_recovery_unit_spans
         WHERE route_kind = 1
           AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes);
         DELETE FROM account_recovery_unit_fences
         WHERE route_kind = 1
           AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes);
         DELETE FROM account_recovery_staged
         WHERE route_kind = 1
           AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes);
         DELETE FROM account_delivery_loss_evidence_routes
         WHERE route_kind = 1
           AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes);
         DELETE FROM account_recovery_copy_units
         WHERE (route_kind = 1
                AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes))
            OR group_id NOT IN (SELECT id FROM cgka_groups);
         DELETE FROM account_recovery_copy_routes
         WHERE (route_kind = 1
                AND route_id NOT IN (SELECT transport_group_id FROM cgka_transport_group_routes))
            OR group_id NOT IN (SELECT id FROM cgka_groups);
         DELETE FROM account_recovery_copies
         WHERE group_id NOT IN (SELECT id FROM cgka_groups);
         DELETE FROM account_recovery_epoch_gaps
         WHERE group_id NOT IN (SELECT id FROM cgka_groups);",
    )
    .storage()?;

    if let Some(generation) = max_deleted_uncover_gen {
        tx.execute(
            "UPDATE account_recovery_coverage_uncover_state
             SET pruned_through = MIN(generation, MAX(pruned_through, ?1))
             WHERE singleton = 1",
            [generation],
        )
        .storage()?;
    }

    for relay in leaked_relays {
        tx.execute(
            "DELETE FROM account_recovery_relays
             WHERE relay = ?1
               AND NOT EXISTS (SELECT 1 FROM account_recovery_units WHERE relay = ?1)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_coverage WHERE relay = ?1)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_unit_spans WHERE relay = ?1)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_unit_fences WHERE relay = ?1)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_staged WHERE relay = ?1)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_copy_units WHERE relay = ?1)",
            [relay.as_str()],
        )
        .storage()?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use rusqlite::Connection;

    fn table_exists(conn: &Connection, name: &str) -> bool {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
            [name],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn count(conn: &Connection, table: &str) -> i64 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
    }

    #[test]
    fn schema_233_drops_gen2_tables_and_cleans_leaked_group_route_rows() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 232).unwrap();

        let live_route = "11".repeat(32);
        let leaked_route = "22".repeat(32);
        conn.execute_batch(&format!(
            "UPDATE account_recovery_conversion SET step = 6 WHERE singleton = 1;
             INSERT INTO account_state (label, updated_at) VALUES ('alice', 100);
             INSERT INTO cgka_groups (id, epoch, record) VALUES (x'01', 5, x'00');
             INSERT INTO cgka_transport_group_routes (transport_group_id, group_id, source_epoch)
             VALUES (x'{live_route}', x'01', 1);

             -- Populate Gen-2 tables that migration 0233 drops.
             INSERT INTO account_recovery_obligations
                (id, demand_key, cause, predicate, group_id, created_at_ms, updated_at_ms)
             VALUES (x'06060606060606060606060606060606', 'known:01', 4, 1, x'01', 1000, 1000);
             INSERT INTO account_recovery_scopes (obligation_id, scope_id)
             VALUES (x'06060606060606060606060606060606', 0);
             INSERT INTO account_recovery_conversion_counts (cause, disposition, obligations)
             VALUES (0, 0, 1);

             -- Populate live loss-import handoff row (must survive).
             INSERT INTO account_delivery_loss_evidence
                (account_label, cause, marker_token, pending_since, dropped_count,
                 imported_count, bound_state, bound_seconds, route_state)
             VALUES ('alice', 0, 7, 100, 2, 2, 1, 50, 1);
             INSERT INTO account_recovery_conversion_loss
                (account_label, cause, marker_token, observed_count)
             VALUES ('alice', 0, 7, 2);

             -- Populate live + leaked relays.
             INSERT INTO account_recovery_relays (relay) VALUES
                ('wss://live.example'),
                ('wss://leaked-only.example'),
                ('wss://inbox-idle.example');

             -- Live group route, inbox route, and leaked group route across all 12 route tables.
             INSERT INTO account_recovery_coverage
                (route_kind, route_id, relay, proof, since_seconds, until_seconds, recorded_at_seconds)
             VALUES
                (0, x'', 'wss://live.example', 2, 10, 20, 100),
                (1, x'{live_route}', 'wss://live.example', 2, 10, 20, 100),
                (1, x'{leaked_route}', 'wss://leaked-only.example', 2, 10, 20, 100);
             INSERT INTO account_recovery_coverage_goals (route_kind, route_id, since_seconds)
             VALUES
                (0, x'', 10),
                (1, x'{live_route}', 10),
                (1, x'{leaked_route}', 10);
             INSERT INTO account_recovery_coverage_released (route_kind, route_id, second)
             VALUES
                (0, x'', 15),
                (1, x'{live_route}', 15),
                (1, x'{leaked_route}', 15);
             INSERT INTO account_recovery_coverage_remainders
                (route_kind, route_id, since_seconds, until_seconds, park_revision, parked_at_seconds)
             VALUES
                (0, x'', 1, 5, 1, 100),
                (1, x'{live_route}', 1, 5, 1, 100),
                (1, x'{leaked_route}', 1, 5, 1, 100);
             UPDATE account_recovery_coverage_uncover_state SET generation = 9, pruned_through = 1
             WHERE singleton = 1;
             INSERT INTO account_recovery_coverage_uncovers
                (generation, route_kind, route_id, since_seconds, until_seconds, recorded_at_seconds)
             VALUES
                (3, NULL, NULL, 10, NULL, 100),
                (4, 0, x'', 10, NULL, 100),
                (5, 1, x'{live_route}', 10, NULL, 100),
                (8, 1, x'{leaked_route}', 10, NULL, 100);
             INSERT INTO account_recovery_units (route_kind, route_id, relay)
             VALUES
                (0, x'', 'wss://live.example'),
                (1, x'{live_route}', 'wss://live.example'),
                (1, x'{leaked_route}', 'wss://leaked-only.example');
             INSERT INTO account_recovery_unit_spans
                (route_kind, route_id, relay, kind, since_seconds, until_seconds, reason)
             VALUES
                (0, x'', 'wss://live.example', 0, 10, 20, NULL),
                (1, x'{live_route}', 'wss://live.example', 0, 10, 20, NULL),
                (1, x'{leaked_route}', 'wss://leaked-only.example', 0, 10, 20, NULL);
             INSERT INTO account_recovery_unit_fences
                (route_kind, route_id, relay, since_seconds, until_seconds)
             VALUES
                (1, x'{live_route}', 'wss://live.example', 10, 20),
                (1, x'{leaked_route}', 'wss://leaked-only.example', 10, 20);
             INSERT INTO account_recovery_staged
                (event_id, route_kind, route_id, relay, created_at_seconds, payload, metadata, format, bytes, staged_at_seconds)
             VALUES
                (x'01', 1, x'{live_route}', 'wss://live.example', 15, x'aa', x'', 1, 16, 100),
                (x'02', 1, x'{leaked_route}', 'wss://leaked-only.example', 15, x'bb', x'', 1, 16, 100);
             INSERT INTO account_delivery_loss_evidence_routes
                (account_label, cause, marker_token, route_kind, route_id, bound_seconds)
             VALUES
                ('alice', 0, 7, 0, x'', 50),
                ('alice', 0, 7, 1, x'{live_route}', 50),
                ('alice', 0, 7, 1, x'{leaked_route}', 50);
             INSERT INTO account_recovery_copies (group_id, install_epoch)
             VALUES (x'01', 5), (x'99', 2);
             INSERT INTO account_recovery_copy_routes (group_id, route_kind, route_id)
             VALUES
                (x'01', 1, x'{live_route}'),
                (x'01', 1, x'{leaked_route}'),
                (x'99', 1, x'{leaked_route}');
             INSERT INTO account_recovery_copy_units (group_id, route_kind, route_id, relay)
             VALUES
                (x'01', 1, x'{live_route}', 'wss://live.example'),
                (x'01', 1, x'{leaked_route}', 'wss://leaked-only.example');
             INSERT INTO account_recovery_epoch_gaps
                (group_id, stalled_epoch, evidence_floor_epoch, opened_at_ms, updated_at_ms)
             VALUES
                (x'01', 5, 5, 1000, 1000),
                (x'99', 2, 2, 1000, 1000);"
        ))
        .unwrap();

        run_through(&mut conn, 233).unwrap();

        for dropped in [
            "account_recovery_scopes",
            "account_recovery_obligations",
            "account_recovery_state",
            "account_recovery_comparison",
            "account_recovery_conversion_counts",
            "account_recovery_conversion",
        ] {
            assert!(!table_exists(&conn, dropped), "{dropped} must be dropped");
        }

        for kept in [
            "account_recovery_epoch_gaps",
            "account_recovery_conversion_loss",
            "account_recovery_coverage",
            "account_recovery_units",
            "account_recovery_copies",
        ] {
            assert!(table_exists(&conn, kept), "{kept} must survive");
        }

        assert_eq!(count(&conn, "account_recovery_conversion_loss"), 1);
        assert_eq!(count(&conn, "account_recovery_coverage"), 2);
        assert_eq!(count(&conn, "account_recovery_coverage_goals"), 2);
        assert_eq!(count(&conn, "account_recovery_coverage_released"), 2);
        assert_eq!(count(&conn, "account_recovery_coverage_remainders"), 2);
        assert_eq!(count(&conn, "account_recovery_coverage_uncovers"), 3);
        assert_eq!(count(&conn, "account_recovery_units"), 2);
        assert_eq!(count(&conn, "account_recovery_unit_spans"), 2);
        assert_eq!(count(&conn, "account_recovery_unit_fences"), 1);
        assert_eq!(count(&conn, "account_recovery_staged"), 1);
        assert_eq!(count(&conn, "account_delivery_loss_evidence_routes"), 2);
        assert_eq!(count(&conn, "account_recovery_copies"), 1);
        assert_eq!(count(&conn, "account_recovery_copy_routes"), 1);
        assert_eq!(count(&conn, "account_recovery_copy_units"), 1);
        assert_eq!(count(&conn, "account_recovery_epoch_gaps"), 1);

        let pruned_through: i64 = conn
            .query_row(
                "SELECT pruned_through FROM account_recovery_coverage_uncover_state WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(pruned_through, 8);

        let relays: Vec<String> = conn
            .prepare("SELECT relay FROM account_recovery_relays ORDER BY relay")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            relays,
            vec![
                "wss://inbox-idle.example".to_owned(),
                "wss://live.example".to_owned(),
            ],
            "only relays referenced solely by leaked rows are removed"
        );
    }

    #[test]
    fn schema_233_preserves_unconverted_live_loss_and_pending_explicit_repair() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 232).unwrap();

        let live_route = "33".repeat(32);
        let now_secs: i64 = 1_750_000_000;
        let repair_at_ms = now_secs * 1_000;
        let expected_floor = now_secs - crate::TRANSPORT_RECONCILIATION_RETENTION_SECS as i64;
        let later_welcome_floor = now_secs - 600;

        conn.execute_batch(&format!(
            "INSERT INTO account_state (label, updated_at) VALUES ('alice', {now_secs});
             INSERT INTO cgka_groups (id, epoch, record) VALUES (x'01', 5, x'00');
             INSERT INTO cgka_transport_group_routes (transport_group_id, group_id, source_epoch)
             VALUES (x'{live_route}', x'01', 1);
             INSERT INTO account_recovery_relays (relay) VALUES ('wss://live.example');

             -- Pre-0.15 conversion state (step = 0): shadow coverage/remainders exist.
             INSERT INTO account_recovery_coverage
                (route_kind, route_id, relay, proof, since_seconds, until_seconds, recorded_at_seconds)
             VALUES
                (0, x'', 'wss://live.example', 1, {expected_floor}, {now_secs}, {now_secs}),
                (0, x'', 'wss://live.example', 2, {expected_floor}, {now_secs}, {now_secs});
             INSERT INTO account_recovery_coverage_remainders
                (route_kind, route_id, since_seconds, until_seconds, park_revision, parked_at_seconds)
             VALUES (0, x'', 1, 5, 1, {now_secs});

             -- Live delivery loss already imported by Gen-2 (imported_count = dropped_count,
             -- no conversion_loss row) plus a retired loss row that must stay retired.
             INSERT INTO account_delivery_loss_evidence
                (account_label, cause, marker_token, pending_since, dropped_count,
                 imported_count, retired_count, bound_state, bound_seconds, route_state)
             VALUES
                ('alice', 0, 1, {later_welcome_floor}, 4, 4, NULL, 1, {later_welcome_floor}, 0),
                ('alice', 1, 2, {later_welcome_floor}, 3, 3, 3, 1, {later_welcome_floor}, 0);

             -- Pending ExplicitHistory repair obligation + Broken unit + retired span + late Welcome goal.
             INSERT INTO account_recovery_obligations
                (id, demand_key, cause, predicate, group_id, state, eligibility, created_at_ms, updated_at_ms)
             VALUES (x'07070707070707070707070707070707', 'explicit:repair', 3, 1, NULL, 0, 0, {repair_at_ms}, {repair_at_ms});
             INSERT INTO account_recovery_coverage_goals
                (route_kind, route_id, since_seconds, settled_below_seconds)
             VALUES (1, x'{live_route}', {later_welcome_floor}, {later_welcome_floor});
             INSERT INTO account_recovery_units
                (route_kind, route_id, relay, state, broken_reason, backoff_step, next_attempt_at_seconds, parked_at_seconds)
             VALUES (1, x'{live_route}', 'wss://live.example', 1, 1, 3, {now_secs}, {now_secs});
             INSERT INTO account_recovery_unit_spans
                (route_kind, route_id, relay, kind, since_seconds, until_seconds, reason)
             VALUES (1, x'{live_route}', 'wss://live.example', 1, {expected_floor}, {now_secs}, 1);"
        ))
        .unwrap();

        run_through(&mut conn, 233).unwrap();

        // Shadow LiveBoundary coverage and shadow remainders were quarantined; real sweep coverage survived.
        assert_eq!(count(&conn, "account_recovery_coverage"), 1);
        assert_eq!(count(&conn, "account_recovery_coverage_remainders"), 0);

        // Live loss became importable again (imported_count IS NULL); retired loss was untouched.
        let live_imported: Option<i64> = conn
            .query_row(
                "SELECT imported_count FROM account_delivery_loss_evidence WHERE marker_token = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(live_imported, None);
        let retired_imported: Option<i64> = conn
            .query_row(
                "SELECT imported_count FROM account_delivery_loss_evidence WHERE marker_token = 2",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retired_imported, Some(3));

        // Explicit repair widened both inbox and live group route goals to the retention floor and rearmed units.
        let inbox_goal: i64 = conn
            .query_row(
                "SELECT since_seconds FROM account_recovery_coverage_goals WHERE route_kind = 0 AND route_id = x''",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(inbox_goal, expected_floor);
        let (group_goal, group_settled): (i64, i64) = conn
            .query_row(
                &format!(
                    "SELECT since_seconds, settled_below_seconds FROM account_recovery_coverage_goals
                     WHERE route_kind = 1 AND route_id = x'{live_route}'"
                ),
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(group_goal, expected_floor);
        assert_eq!(group_settled, later_welcome_floor);

        let (unit_state, broken_reason, next_attempt): (i64, Option<i64>, i64) = conn
            .query_row(
                &format!(
                    "SELECT state, broken_reason, next_attempt_at_seconds FROM account_recovery_units
                     WHERE route_kind = 1 AND route_id = x'{live_route}' AND relay = 'wss://live.example'"
                ),
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(unit_state, 0);
        assert_eq!(broken_reason, None);
        assert_eq!(next_attempt, 0);
        assert_eq!(count(&conn, "account_recovery_unit_spans"), 0);
    }
}
