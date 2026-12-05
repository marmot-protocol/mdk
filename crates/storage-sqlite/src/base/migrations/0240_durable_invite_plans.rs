use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

/// Durable batched invite plans (`app_invite_plans`, `app_invite_plan_members`,
/// mdk#3516 PR 4). Large or mixed-limit group invites persist their full plan
/// before staging batch 1 so sequential Add Commits advance one confirmed batch
/// at a time, recheck authority/roster/KeyPackages before each step, hold on
/// uncertain publishes, and resume cleanly across restarts.
pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE app_invite_plans (
            plan_id TEXT PRIMARY KEY NOT NULL CHECK(length(plan_id) > 0),
            group_id_hex TEXT NOT NULL CHECK(length(group_id_hex) > 0),
            source TEXT NOT NULL DEFAULT 'invite',
            status TEXT NOT NULL,
            held_reason TEXT,
            created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
            updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
            next_attempt_at_ms INTEGER NOT NULL DEFAULT 0 CHECK(next_attempt_at_ms >= 0),
            retry_attempts INTEGER NOT NULL DEFAULT 0 CHECK(retry_attempts >= 0),
            directory_incomplete_attempts INTEGER NOT NULL DEFAULT 0 CHECK(directory_incomplete_attempts >= 0),
            next_batch_seq INTEGER NOT NULL DEFAULT 1 CHECK(next_batch_seq >= 1),
            in_flight_batch_seq INTEGER CHECK(in_flight_batch_seq IS NULL OR in_flight_batch_seq >= 1),
            in_flight_state TEXT,
            in_flight_tree_mode TEXT,
            in_flight_commit_id_hex TEXT,
            in_flight_members_json TEXT,
            in_flight_initial_admins_json TEXT,
            pending_batches_json TEXT NOT NULL DEFAULT '[]',
            terminal_failure_kind TEXT
        );
        CREATE INDEX app_invite_plans_group_idx
            ON app_invite_plans (group_id_hex, created_at_ms, plan_id);
        CREATE INDEX app_invite_plans_active_idx
            ON app_invite_plans (status, next_attempt_at_ms, created_at_ms, plan_id)
            WHERE status = 'active';
        CREATE TABLE app_invite_plan_members (
            plan_id TEXT NOT NULL REFERENCES app_invite_plans(plan_id) ON DELETE CASCADE,
            position INTEGER NOT NULL CHECK(position >= 0),
            account_id_hex TEXT NOT NULL CHECK(length(account_id_hex) > 0),
            initial_admin INTEGER NOT NULL DEFAULT 0 CHECK(initial_admin IN (0, 1)),
            tree_mode TEXT NOT NULL DEFAULT 'inline',
            status TEXT NOT NULL,
            commit_id_hex TEXT,
            failure_kind TEXT,
            failure_artifact TEXT,
            failure_size_class TEXT,
            updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
            PRIMARY KEY (plan_id, account_id_hex)
        );
        CREATE INDEX app_invite_plan_members_order_idx
            ON app_invite_plan_members (plan_id, position);",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use rusqlite::{Connection, params};

    #[test]
    fn migration_creates_invite_plan_tables_indexes_and_cascade() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 239).unwrap();
        run_through(&mut conn, 240).unwrap();

        let tables: Vec<String> = conn
            .prepare(
                "SELECT name FROM sqlite_master
                 WHERE type = 'table' AND name LIKE 'app_invite_plan%'
                 ORDER BY name",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(tables, ["app_invite_plan_members", "app_invite_plans"]);

        let indexes: Vec<String> = conn
            .prepare(
                "SELECT name FROM sqlite_master
                 WHERE type = 'index' AND name LIKE 'app_invite_plan%'
                 ORDER BY name",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            indexes,
            [
                "app_invite_plan_members_order_idx",
                "app_invite_plans_active_idx",
                "app_invite_plans_group_idx",
            ]
        );

        conn.execute(
            "INSERT INTO app_invite_plans (
                plan_id, group_id_hex, source, status, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, 'invite', 'active', 100, 100)",
            params!["plan-1", "aabb"],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO app_invite_plan_members (
                plan_id, position, account_id_hex, initial_admin, tree_mode, status, updated_at_ms
             ) VALUES (?1, 0, ?2, 1, 'inline', 'pending', 100)",
            params!["plan-1", "ccdd"],
        )
        .unwrap();
        conn.execute("DELETE FROM app_invite_plans WHERE plan_id = 'plan-1'", [])
            .unwrap();
        let remaining_members: i64 = conn
            .query_row("SELECT COUNT(*) FROM app_invite_plan_members", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(remaining_members, 0);
    }
}
