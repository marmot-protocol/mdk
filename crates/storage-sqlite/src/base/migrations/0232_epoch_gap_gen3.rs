//! Migration 0232: collapse `EpochGap` natively into Gen-3
//! `account_recovery_epoch_gaps` and drop retired Gen-1/Gen-2 epoch-gap tables.
//!
//! - Creates `account_recovery_epoch_gaps` as the single durable owner for
//!   epoch-gap demand, visit budget, pacing, parking, and notice retirement.
//! - Migrates any existing `account_recovery_obligations` rows with `cause = 1`
//!   joined with their matching `account_recovery_epoch_gap_retries` state,
//!   reopening legacy pre-conversion satisfied (`state = 1`) rows directly as
//!   active Gen-3 demand (and recording their count on pending
//!   `account_recovery_conversion` rows).
//! - Deletes `cause = 1` rows from `account_recovery_obligations` (leaving the
//!   table itself intact for the remaining Gen-2 cleanup).
//! - Drops `account_recovery_epoch_gap_retries`, `app_epoch_stall_evidence`,
//!   and `app_group_recovery_failures`.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE account_recovery_epoch_gaps (
            group_id              BLOB PRIMARY KEY NOT NULL CHECK(length(group_id) > 0),
            id                    BLOB NOT NULL UNIQUE CHECK(length(id) = 16) DEFAULT (randomblob(16)),
            revision              INTEGER NOT NULL DEFAULT 1 CHECK(revision >= 1),
            stalled_epoch         INTEGER NOT NULL CHECK(stalled_epoch >= 0),
            evidence_floor_epoch  INTEGER NOT NULL CHECK(evidence_floor_epoch >= 0 AND evidence_floor_epoch <= stalled_epoch),
            opened_at_ms          INTEGER NOT NULL CHECK(opened_at_ms >= 0),
            updated_at_ms         INTEGER NOT NULL CHECK(updated_at_ms >= 0),
            visits                INTEGER NOT NULL DEFAULT 0 CHECK(visits >= 0),
            in_progress           INTEGER NOT NULL DEFAULT 0 CHECK(in_progress IN (0, 1)),
            visit_until_seconds   INTEGER NOT NULL DEFAULT 0 CHECK(visit_until_seconds >= 0),
            next_retry_at_seconds INTEGER NOT NULL DEFAULT 0 CHECK(next_retry_at_seconds >= 0),
            exhausted             INTEGER NOT NULL DEFAULT 0 CHECK(exhausted IN (0, 1)),
            parked_at_ms          INTEGER CHECK(parked_at_ms IS NULL OR parked_at_ms >= 0),
            retired               INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0, 1))
        );
        CREATE INDEX account_recovery_epoch_gaps_parked
            ON account_recovery_epoch_gaps(parked_at_ms, id)
            WHERE retired = 0 AND exhausted = 1;",
    )
    .storage()?;

    let reopened_satisfied: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM account_recovery_obligations
             WHERE cause = 1 AND state = 1
               AND group_id IS NOT NULL AND length(group_id) > 0
               AND stalled_epoch IS NOT NULL AND stalled_epoch >= 0",
            [],
            |row| row.get(0),
        )
        .storage()?;

    tx.execute(
        "INSERT INTO account_recovery_epoch_gaps (
            group_id, id, revision, stalled_epoch, evidence_floor_epoch,
            opened_at_ms, updated_at_ms, visits, in_progress,
            visit_until_seconds, next_retry_at_seconds, exhausted,
            parked_at_ms, retired
        )
        SELECT
            o.group_id,
            o.id,
            CASE WHEN o.state = 1 THEN MAX(1, o.revision) + 1 ELSE MAX(1, o.revision) END,
            o.stalled_epoch,
            MAX(0, MIN(COALESCE(o.evidence_floor_epoch, o.stalled_epoch), o.stalled_epoch)),
            MAX(0, o.created_at_ms),
            MAX(0, o.updated_at_ms),
            CASE WHEN o.state = 1 THEN 0 ELSE MAX(0, COALESCE(r.visits, 0)) END,
            CASE
                WHEN o.state != 0 OR o.eligibility = 4 OR COALESCE(r.exhausted, 0) != 0 THEN 0
                WHEN COALESCE(r.in_progress, 0) != 0 THEN 1
                ELSE 0
            END,
            CASE WHEN o.state = 1 THEN 0 ELSE MAX(0, COALESCE(r.visit_until_seconds, 0)) END,
            CASE WHEN o.state = 1 THEN 0 ELSE MAX(0, COALESCE(r.next_retry_at_seconds, 0)) END,
            CASE
                WHEN o.state = 1 THEN 0
                WHEN o.state = 2 OR o.eligibility = 4 OR COALESCE(r.exhausted, 0) != 0 THEN 1
                ELSE 0
            END,
            CASE
                WHEN o.state = 1 THEN NULL
                WHEN o.eligibility = 4 OR o.state = 2 THEN o.parked_at_ms
                WHEN COALESCE(r.exhausted, 0) != 0 THEN COALESCE(o.parked_at_ms, MAX(0, o.updated_at_ms))
                ELSE NULL
            END,
            CASE WHEN o.state = 2 THEN 1 ELSE 0 END
        FROM account_recovery_obligations o
        LEFT JOIN account_recovery_epoch_gap_retries r
            ON r.obligation_id = o.id AND r.stalled_epoch = o.stalled_epoch
        -- `account_recovery_obligations.demand_key` is UNIQUE and every cause = 1
        -- row uses `epoch:<group_hex>`, so at most one row per group exists.
        WHERE o.cause = 1
          AND o.group_id IS NOT NULL AND length(o.group_id) > 0
          AND o.stalled_epoch IS NOT NULL AND o.stalled_epoch >= 0
        ORDER BY o.stalled_epoch ASC, o.revision ASC, o.id ASC",
        [],
    )
    .storage()?;

    if reopened_satisfied > 0 {
        tx.execute(
            "UPDATE account_recovery_conversion
             SET epoch_gaps_reopened = epoch_gaps_reopened + ?1
             WHERE singleton = 1 AND step < 6",
            [reopened_satisfied],
        )
        .storage()?;
    }

    tx.execute_batch(
        "DELETE FROM account_recovery_obligations WHERE cause = 1;
         DROP TABLE IF EXISTS account_recovery_epoch_gap_retries;
         DROP TABLE IF EXISTS app_epoch_stall_evidence;
         DROP TABLE IF EXISTS app_group_recovery_failures;",
    )
    .storage()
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

    #[test]
    fn schema_231_migrates_epoch_gaps_and_drops_dead_tables() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 231).unwrap();

        conn.execute_batch(
            "INSERT INTO cgka_groups (id, epoch, record) VALUES
                (x'01', 5, x'00'),
                (x'02', 7, x'00'),
                (x'03', 9, x'00'),
                (x'04', 11, x'00'),
                (x'05', 13, x'00');
             INSERT INTO account_recovery_conversion (singleton, step, epoch_gaps_reopened)
                VALUES (1, 0, 0)
                ON CONFLICT(singleton) DO UPDATE SET step = 0, epoch_gaps_reopened = 0;

             -- 1: active gap with in-progress retry state and preserved evidence floor
             INSERT INTO account_recovery_obligations
                (id, demand_key, cause, group_id, stalled_epoch, evidence_floor_epoch,
                 revision, state, eligibility, created_at_ms, updated_at_ms)
             VALUES (x'01010101010101010101010101010101', 'epoch:01', 1, x'01', 5, 3,
                 4, 0, 0, 1000, 2000);
             INSERT INTO account_recovery_epoch_gap_retries
                (obligation_id, stalled_epoch, visits, in_progress, exhausted,
                 next_retry_at_seconds, visit_until_seconds)
             VALUES (x'01010101010101010101010101010101', 5, 2, 1, 0, 0, 1500);

             -- 2: parked gap (eligibility = 4)
             INSERT INTO account_recovery_obligations
                (id, demand_key, cause, group_id, stalled_epoch, evidence_floor_epoch,
                 revision, state, eligibility, parked_at_ms, created_at_ms, updated_at_ms)
             VALUES (x'02020202020202020202020202020202', 'epoch:02', 1, x'02', 7, 7,
                 6, 0, 4, 9000, 3000, 9000);
             INSERT INTO account_recovery_epoch_gap_retries
                (obligation_id, stalled_epoch, visits, in_progress, exhausted,
                 next_retry_at_seconds, visit_until_seconds)
             VALUES (x'02020202020202020202020202020202', 7, 6, 0, 1, 9060, 8999);

             -- 3: un-parked row whose retry row was already exhausted (released-receipt flicker case)
             INSERT INTO account_recovery_obligations
                (id, demand_key, cause, group_id, stalled_epoch, evidence_floor_epoch,
                 revision, state, eligibility, parked_at_ms, created_at_ms, updated_at_ms)
             VALUES (x'03030303030303030303030303030303', 'epoch:03', 1, x'03', 9, 9,
                 8, 0, 0, 12000, 4000, 13000);
             INSERT INTO account_recovery_epoch_gap_retries
                (obligation_id, stalled_epoch, visits, in_progress, exhausted,
                 next_retry_at_seconds, visit_until_seconds)
             VALUES (x'03030303030303030303030303030303', 9, 6, 0, 1, 12060, 11999);

             -- 4: user-retired gap (state = 2)
             INSERT INTO account_recovery_obligations
                (id, demand_key, cause, group_id, stalled_epoch, evidence_floor_epoch,
                 revision, state, eligibility, incomplete_reason, parked_at_ms,
                 created_at_ms, updated_at_ms)
             VALUES (x'04040404040404040404040404040404', 'epoch:04', 1, x'04', 11, 11,
                 9, 2, 4, 0, 14000, 5000, 15000);

             -- 5: legacy pre-conversion satisfied gap (state = 1)
             INSERT INTO account_recovery_obligations
                (id, demand_key, cause, group_id, stalled_epoch, evidence_floor_epoch,
                 revision, state, eligibility, created_at_ms, updated_at_ms)
             VALUES (x'05050505050505050505050505050505', 'epoch:05', 1, x'05', 13, 13,
                 3, 1, 0, 6000, 7000);

             -- non-epoch-gap obligation stays untouched for PR #7
             INSERT INTO account_recovery_obligations
                (id, demand_key, cause, predicate, group_id, created_at_ms, updated_at_ms)
             VALUES (x'06060606060606060606060606060606', 'known:01', 4, 1, x'01', 1000, 1000);

             -- dead Gen-1 tables populated before drop
             INSERT INTO app_epoch_stall_evidence
                (group_id, stalled_epoch, fruitless_completions, fruitless_reported,
                 last_arm_at_ms, updated_at)
             VALUES (x'01', 5, 3, 1, 1000, 100);
             INSERT INTO app_group_recovery_failures (group_id) VALUES (x'01');",
        )
        .unwrap();

        run_through(&mut conn, 232).unwrap();

        assert!(table_exists(&conn, "account_recovery_epoch_gaps"));
        assert!(!table_exists(&conn, "account_recovery_epoch_gap_retries"));
        assert!(!table_exists(&conn, "app_epoch_stall_evidence"));
        assert!(!table_exists(&conn, "app_group_recovery_failures"));

        let remaining_obligations: Vec<i64> = conn
            .prepare("SELECT cause FROM account_recovery_obligations ORDER BY id")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(remaining_obligations, vec![4]);

        let reopened: i64 = conn
            .query_row(
                "SELECT epoch_gaps_reopened FROM account_recovery_conversion WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(reopened, 1);

        #[derive(Debug, PartialEq, Eq)]
        struct Row {
            group_id: Vec<u8>,
            id: Vec<u8>,
            revision: i64,
            stalled_epoch: i64,
            evidence_floor_epoch: i64,
            opened_at_ms: i64,
            updated_at_ms: i64,
            visits: i64,
            in_progress: i64,
            visit_until_seconds: i64,
            next_retry_at_seconds: i64,
            exhausted: i64,
            parked_at_ms: Option<i64>,
            retired: i64,
        }
        let migrated: Vec<Row> = conn
            .prepare(
                "SELECT group_id, id, revision, stalled_epoch, evidence_floor_epoch,
                        opened_at_ms, updated_at_ms, visits, in_progress,
                        visit_until_seconds, next_retry_at_seconds, exhausted,
                        parked_at_ms, retired
                 FROM account_recovery_epoch_gaps ORDER BY group_id",
            )
            .unwrap()
            .query_map([], |row| {
                Ok(Row {
                    group_id: row.get(0)?,
                    id: row.get(1)?,
                    revision: row.get(2)?,
                    stalled_epoch: row.get(3)?,
                    evidence_floor_epoch: row.get(4)?,
                    opened_at_ms: row.get(5)?,
                    updated_at_ms: row.get(6)?,
                    visits: row.get(7)?,
                    in_progress: row.get(8)?,
                    visit_until_seconds: row.get(9)?,
                    next_retry_at_seconds: row.get(10)?,
                    exhausted: row.get(11)?,
                    parked_at_ms: row.get(12)?,
                    retired: row.get(13)?,
                })
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            migrated,
            vec![
                Row {
                    group_id: vec![1],
                    id: vec![1; 16],
                    revision: 4,
                    stalled_epoch: 5,
                    evidence_floor_epoch: 3,
                    opened_at_ms: 1000,
                    updated_at_ms: 2000,
                    visits: 2,
                    in_progress: 1,
                    visit_until_seconds: 1500,
                    next_retry_at_seconds: 0,
                    exhausted: 0,
                    parked_at_ms: None,
                    retired: 0
                },
                Row {
                    group_id: vec![2],
                    id: vec![2; 16],
                    revision: 6,
                    stalled_epoch: 7,
                    evidence_floor_epoch: 7,
                    opened_at_ms: 3000,
                    updated_at_ms: 9000,
                    visits: 6,
                    in_progress: 0,
                    visit_until_seconds: 8999,
                    next_retry_at_seconds: 9060,
                    exhausted: 1,
                    parked_at_ms: Some(9000),
                    retired: 0
                },
                Row {
                    group_id: vec![3],
                    id: vec![3; 16],
                    revision: 8,
                    stalled_epoch: 9,
                    evidence_floor_epoch: 9,
                    opened_at_ms: 4000,
                    updated_at_ms: 13000,
                    visits: 6,
                    in_progress: 0,
                    visit_until_seconds: 11999,
                    next_retry_at_seconds: 12060,
                    exhausted: 1,
                    parked_at_ms: Some(12000),
                    retired: 0
                },
                Row {
                    group_id: vec![4],
                    id: vec![4; 16],
                    revision: 9,
                    stalled_epoch: 11,
                    evidence_floor_epoch: 11,
                    opened_at_ms: 5000,
                    updated_at_ms: 15000,
                    visits: 0,
                    in_progress: 0,
                    visit_until_seconds: 0,
                    next_retry_at_seconds: 0,
                    exhausted: 1,
                    parked_at_ms: Some(14000),
                    retired: 1
                },
                Row {
                    group_id: vec![5],
                    id: vec![5; 16],
                    revision: 4,
                    stalled_epoch: 13,
                    evidence_floor_epoch: 13,
                    opened_at_ms: 6000,
                    updated_at_ms: 7000,
                    visits: 0,
                    in_progress: 0,
                    visit_until_seconds: 0,
                    next_retry_at_seconds: 0,
                    exhausted: 0,
                    parked_at_ms: None,
                    retired: 0
                },
            ]
        );
    }
}
