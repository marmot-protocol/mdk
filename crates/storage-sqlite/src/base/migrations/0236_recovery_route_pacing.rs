//! Migration 0236: durable per-route slow-group pacing and rolling-hour route
//! budget tables (mdk#3941).
//!
//! - `account_recovery_route_budget`: per-route rolling-hour attempts and
//!   fetched event bytes (`route_kind = 1` group routes; `Inbox` is exempt) so
//!   a single noisy group pauses only itself across restarts without tripping
//!   the account-wide breaker.
//! - `account_recovery_route_pacing`: durable consecutive slow/low-yield
//!   quantum streak and bounded exponential route backoff per group route.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE account_recovery_route_budget (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            minute INTEGER NOT NULL CHECK (minute >= 0),
            attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
            event_bytes INTEGER NOT NULL DEFAULT 0 CHECK (event_bytes >= 0),
            PRIMARY KEY (route_kind, route_id, minute)
        ) WITHOUT ROWID;
        CREATE TABLE account_recovery_route_pacing (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            slow_streak INTEGER NOT NULL DEFAULT 0 CHECK (slow_streak >= 0),
            backoff_step INTEGER NOT NULL DEFAULT 0 CHECK (backoff_step >= 0),
            next_attempt_at_seconds INTEGER NOT NULL DEFAULT 0
                CHECK (next_attempt_at_seconds >= 0),
            PRIMARY KEY (route_kind, route_id)
        ) WITHOUT ROWID;",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use rusqlite::{Connection, params};

    /// Migration 0236 creates both WITHOUT ROWID route pacing/budget tables
    /// and enforces their CHECK constraints.
    #[test]
    fn schema_236_creates_recovery_route_pacing_tables_and_enforces_checks() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 236).unwrap();

        for table in [
            "account_recovery_route_budget",
            "account_recovery_route_pacing",
        ] {
            let sql: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(
                sql.to_ascii_uppercase().contains("WITHOUT ROWID"),
                "{table} must be WITHOUT ROWID: {sql}"
            );
        }

        let route_id = [0x11u8; 32];
        // Valid budget insert succeeds; invalid route_kind, minute, attempts, bytes fail CHECK.
        conn.execute(
            "INSERT INTO account_recovery_route_budget
             (route_kind, route_id, minute, attempts, event_bytes)
             VALUES (1, ?1, 100, 3, 4096)",
            [route_id.as_slice()],
        )
        .unwrap();
        for (kind, minute, attempts, bytes) in [
            (2_i64, 100_i64, 0_i64, 0_i64),
            (1, -1, 0, 0),
            (1, 101, -1, 0),
            (1, 102, 0, -1),
        ] {
            assert!(
                conn.execute(
                    "INSERT INTO account_recovery_route_budget
                     (route_kind, route_id, minute, attempts, event_bytes)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![kind, route_id.as_slice(), minute, attempts, bytes],
                )
                .is_err(),
                "expected CHECK rejection for ({kind}, {minute}, {attempts}, {bytes})"
            );
        }

        // Valid pacing insert succeeds; invalid route_kind, streak, backoff, next_attempt fail CHECK.
        conn.execute(
            "INSERT INTO account_recovery_route_pacing
             (route_kind, route_id, slow_streak, backoff_step, next_attempt_at_seconds)
             VALUES (1, ?1, 4, 1, 12345)",
            [route_id.as_slice()],
        )
        .unwrap();
        let other = [0x22u8; 32];
        for (kind, streak, step, next_at) in [
            (2_i64, 0_i64, 0_i64, 0_i64),
            (1, -1, 0, 0),
            (1, 0, -1, 0),
            (1, 0, 0, -1),
        ] {
            assert!(
                conn.execute(
                    "INSERT INTO account_recovery_route_pacing
                     (route_kind, route_id, slow_streak, backoff_step, next_attempt_at_seconds)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![kind, other.as_slice(), streak, step, next_at],
                )
                .is_err(),
                "expected CHECK rejection for ({kind}, {streak}, {step}, {next_at})"
            );
        }
    }
}
