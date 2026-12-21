//! Migration 0126: the coverage ledger's un-cover log (mdk#2660 phase 4).
//!
//! Every write that takes coverage away (a loss import, a released receipt)
//! appends the ranges it un-covered to `account_recovery_coverage_uncovers`
//! under the account's next un-cover generation. A fetch remembers the
//! generation it started at; its coverage write subtracts every range
//! un-covered after it, so a loss or release that lands during the fetch
//! keeps its debt. `route_kind` and `route_id` are `NULL` for an un-cover of
//! every route, and `until_seconds` is `NULL` for one open to now.
//!
//! `account_recovery_coverage_uncover_state` holds the current generation and
//! the highest generation pruning removed rows of. A write whose fetch started
//! below that cannot see everything un-covered since, so it records nothing.
//!
//! `account_recovery_coverage_released` holds each route's seconds released
//! for replay. A live boundary leaves them out, since its REQ will not deliver
//! a released event again; only a fetch proof covers them, on its own relay.
//! A row ends at retention pruning.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE account_recovery_coverage_uncovers (
            generation INTEGER NOT NULL CHECK (generation > 0),
            route_kind INTEGER CHECK (route_kind IN (0, 1)),
            route_id BLOB,
            since_seconds INTEGER NOT NULL CHECK (since_seconds >= 0),
            until_seconds INTEGER CHECK (until_seconds >= since_seconds),
            recorded_at_seconds INTEGER NOT NULL,
            CHECK ((route_kind IS NULL) = (route_id IS NULL))
        );
        CREATE INDEX account_recovery_coverage_uncovers_generation
            ON account_recovery_coverage_uncovers(generation);
        CREATE TABLE account_recovery_coverage_uncover_state (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            generation INTEGER NOT NULL CHECK (generation >= 0),
            pruned_through INTEGER NOT NULL CHECK (pruned_through BETWEEN 0 AND generation)
        );
        INSERT INTO account_recovery_coverage_uncover_state (singleton, generation, pruned_through)
            VALUES (1, 0, 0);
        CREATE TABLE account_recovery_coverage_released (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            second INTEGER NOT NULL CHECK (second >= 0),
            PRIMARY KEY (route_kind, route_id, second)
        ) WITHOUT ROWID;",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::fixtures::{query_tuple, schema_at};

    /// The log starts empty at generation zero and keeps every-route rows'
    /// route columns together.
    #[test]
    fn log_starts_empty_and_keeps_route_columns_together() {
        let conn = schema_at(126);
        let state: (i64, i64) = query_tuple(
            &conn,
            "SELECT generation, pruned_through FROM account_recovery_coverage_uncover_state",
        );
        assert_eq!(state, (0, 0));
        let insert = "INSERT INTO account_recovery_coverage_uncovers VALUES (1, ?1, ?2, 10, ?3, 0)";
        let mut statement = conn.prepare(insert).unwrap();
        let mut append = |kind: Option<i64>, route: Option<&[u8]>, until: Option<i64>| {
            statement.execute(rusqlite::params![kind, route, until])
        };
        assert_eq!(append(None, None, None).unwrap(), 1);
        assert_eq!(append(Some(0), Some(&[]), Some(20)).unwrap(), 1);
        let paired = "CHECK constraint failed: (route_kind IS NULL) = (route_id IS NULL)";
        for (error, expected) in [
            (append(Some(1), None, Some(20)).unwrap_err(), paired),
            (append(None, Some(&[]), Some(20)).unwrap_err(), paired),
            (
                append(Some(0), Some(&[]), Some(9)).unwrap_err(),
                "CHECK constraint failed: until_seconds >= since_seconds",
            ),
        ] {
            assert!(
                matches!(&error, rusqlite::Error::SqliteFailure(code, Some(reason))
                if code.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK && reason == expected),
                "{error:?}"
            );
        }
    }
}
