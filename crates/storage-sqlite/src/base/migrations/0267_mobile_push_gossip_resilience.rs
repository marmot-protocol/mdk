//! Migration 0267: durable mobile push announce/repair state (`marmot-protocol/mdk#4666`).
//!
//! - `group_push_gossip_state.join_window_jitter_draw` persists the random
//!   join-window jitter draw across restarts so short mobile sessions do not
//!   re-roll their join window on every runtime open.
//! - `group_push_gossip_state.announce_retry_count` and
//!   `group_push_gossip_state.announce_retry_after_ms` schedule bounded retries
//!   when a `kind 447` announce receives no repair response, with a partial
//!   index for cheap due-time lookups.
//! - `group_push_repair_asks` persists pending top-3 responder repair asks (and
//!   any accumulated cover or scheduled reply deadline) across restarts and
//!   `CursorPersistence::Frozen` (NSE) wakes.
//! - `group_push_repair_replies` persists the 24-hour per-peer repair rate
//!   limit across restarts.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE group_push_gossip_state
            ADD COLUMN join_window_jitter_draw INTEGER;
         ALTER TABLE group_push_gossip_state
            ADD COLUMN announce_retry_count INTEGER NOT NULL DEFAULT 0
            CHECK(announce_retry_count >= 0);
         ALTER TABLE group_push_gossip_state
            ADD COLUMN announce_retry_after_ms INTEGER;
         CREATE INDEX group_push_gossip_state_announce_retry
            ON group_push_gossip_state(announce_retry_after_ms, group_id_hex)
            WHERE announce_retry_after_ms IS NOT NULL;
         CREATE TABLE group_push_repair_asks (
            group_id_hex TEXT NOT NULL
                REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
            announcer_leaf_index INTEGER NOT NULL CHECK(announcer_leaf_index >= 0),
            gossip_version INTEGER NOT NULL CHECK(gossip_version IN (1, 2)),
            rank INTEGER NOT NULL CHECK(rank >= 0),
            source_epoch INTEGER NOT NULL CHECK(source_epoch >= 0),
            have_prefixes BLOB NOT NULL,
            covered_json TEXT NOT NULL DEFAULT '[]',
            decided_due_at_ms INTEGER,
            decided_lacking_json TEXT,
            created_at_ms INTEGER NOT NULL,
            claimed_at_ms INTEGER,
            PRIMARY KEY (group_id_hex, announcer_leaf_index, gossip_version),
            CHECK((decided_due_at_ms IS NULL) = (decided_lacking_json IS NULL)),
            CHECK(claimed_at_ms IS NULL OR decided_due_at_ms IS NOT NULL)
         );
         CREATE TABLE group_push_repair_replies (
            group_id_hex TEXT NOT NULL
                REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
            announcer_leaf_index INTEGER NOT NULL CHECK(announcer_leaf_index >= 0),
            gossip_version INTEGER NOT NULL CHECK(gossip_version IN (1, 2)),
            replied_at_ms INTEGER NOT NULL,
            PRIMARY KEY (group_id_hex, announcer_leaf_index, gossip_version)
         );",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::fixtures::{query_tuple, query_value, schema_at};
    use crate::base::migrations::run_through;

    /// Existing push gossip state defaults cleanly; repair ask invariants and
    /// `account_groups` cascades are enforced; retry lookups use the partial index.
    #[test]
    fn mobile_push_gossip_resilience_schema_and_invariants() {
        let mut conn = schema_at(266);
        conn.execute_batch(
            "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
             VALUES ('aa', '', 'member', 0);
             INSERT INTO group_push_gossip_state(
                group_id_hex, joined_at_ms, last_announced_at_ms, joining_since_ms,
                join_window_counted_ms, announce_owed_at_ms
             ) VALUES ('aa', 10, 20, 5, 1000, NULL);",
        )
        .unwrap();
        run_through(&mut conn, 267).unwrap();

        let row: (Option<i64>, i64, Option<i64>) = query_tuple(
            &conn,
            "SELECT join_window_jitter_draw, announce_retry_count, announce_retry_after_ms
             FROM group_push_gossip_state WHERE group_id_hex = 'aa'",
        );
        assert_eq!(row, (None, 0, None));

        // CHECK rejects half-populated decision columns and invalid versions.
        assert!(
            conn.execute(
                "INSERT INTO group_push_repair_asks(
                    group_id_hex, announcer_leaf_index, gossip_version, rank, source_epoch,
                    have_prefixes, covered_json, decided_due_at_ms, decided_lacking_json, created_at_ms
                 ) VALUES ('aa', 1, 1, 0, 2, X'', '[]', 100, NULL, 50)",
                [],
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO group_push_repair_asks(
                    group_id_hex, announcer_leaf_index, gossip_version, rank, source_epoch,
                    have_prefixes, covered_json, decided_due_at_ms, decided_lacking_json, created_at_ms
                 ) VALUES ('aa', 1, 3, 0, 2, X'', '[]', NULL, NULL, 50)",
                [],
            )
            .is_err()
        );

        assert!(
            conn.execute(
                "INSERT INTO group_push_repair_asks(
                    group_id_hex, announcer_leaf_index, gossip_version, rank, source_epoch,
                    have_prefixes, covered_json, decided_due_at_ms, decided_lacking_json,
                    created_at_ms, claimed_at_ms
                 ) VALUES ('aa', 1, 1, 0, 2, X'', '[]', NULL, NULL, 50, 75)",
                [],
            )
            .is_err()
        );

        // Partial index serves next-retry queries.
        let plan: String = conn
            .query_row(
                "EXPLAIN QUERY PLAN
                 SELECT MIN(announce_retry_after_ms)
                 FROM group_push_gossip_state
                 WHERE announce_retry_after_ms IS NOT NULL",
                [],
                |row| row.get(3),
            )
            .unwrap();
        assert!(
            plan.contains("group_push_gossip_state_announce_retry"),
            "expected partial index scan, got: {plan}"
        );

        // Both repair tables cascade on account_groups deletion.
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             INSERT INTO group_push_repair_asks(
                group_id_hex, announcer_leaf_index, gossip_version, rank, source_epoch,
                have_prefixes, covered_json, decided_due_at_ms, decided_lacking_json, created_at_ms
             ) VALUES ('aa', 1, 2, 0, 4, X'0102030405060708', '[]', 200, '[]', 100);
             INSERT INTO group_push_repair_replies(
                group_id_hex, announcer_leaf_index, gossip_version, replied_at_ms
             ) VALUES ('aa', 1, 2, 250);
             DELETE FROM account_groups WHERE group_id_hex = 'aa';",
        )
        .unwrap();
        let asks: i64 = query_value(&conn, "SELECT COUNT(*) FROM group_push_repair_asks");
        let replies: i64 = query_value(&conn, "SELECT COUNT(*) FROM group_push_repair_replies");
        assert_eq!(asks, 0);
        assert_eq!(replies, 0);
    }
}
