# AGENTS.md - crates/storage-sqlite/src/base/migrations

Map for account/session (`cgka_schema_migrations`) Rust migration bodies. Runner and registry: `../migrations.rs`.
Shared-store migrations are separate (`../../shared/migrations.rs`).

## Rules

- File names use padded numeric prefixes: `0001_initial_schema.rs`, `0002_some_change.rs`, and so on.
- Each file exposes `pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()>`.
- Inside `register_migrations!` in `../migrations.rs`, add `#[path = "migrations/NNNN_name.rs"]` followed by
  `mod migration_NNNN_name;` in strict version order. The module name supplies the ledger name and version.
- Prefer Rust migrations when data needs transformation; SQL-only DDL can still live inside `execute_batch`.
- Keep migrations idempotent where SQLite supports it, but rely on `cgka_schema_migrations` for once-only execution.
- Never change a `Cache` table (`../table_owners.rs`) here: its shape, indexes, triggers and rows change by a version
  bump in `../../app/caches.rs`.
- An empty database starts from `baseline.sql` (migrations through `BASELINE_VERSION` in `baseline.rs`) and replays
  only later migrations, so a new migration needs no baseline change. A value a fresh database draws for itself
  (random or clock) needs a `RENEWED_PER_DATABASE` entry and draws it in its own body; `baseline.sql` emits that
  expression directly in its seed `INSERT` before triggers are created. When replay after the cutoff measurably slows
  fresh opens, refresh the baseline in a separate change: raise `BASELINE_VERSION` (up to `HEAD`) and regenerate the
  file with `MDK_WRITE_MIGRATION_BASELINE=1 cargo test -p storage-sqlite baseline_file_matches_a_full_replay`.
- A body must roll back completely when the runner's transaction fails: no `COMMIT`, no PRAGMA that outlives the
  transaction (for a rebuild that needs `foreign_keys = OFF`, put `#[suspend_foreign_keys]` between `#[path]`
  and `mod` and declare `SUSPEND_FOREIGN_KEYS` in the migration module;
  `PRAGMA defer_foreign_keys = ON` is allowed when a body updates parent/child keys in place without dropping tables,
  because SQLite resets it automatically on commit or rollback). `tests::every_migration_body_rolls_back_completely` in
  `../migrations.rs` walks every registered body this way, so a migration's own tests need no apply/rollback probe.
- A per-migration test stops at its own version (`run_through(N)`) unless its contract is the head path. Tests that
  ran to head and compared whole rows or trigger sets broke whenever a later migration touched the same table
  (#2691, #2725).
- Non-migration files here are `#[cfg(test)]` modules: `media_open_upgrade_tests.rs` (with its `media_upgrade_prior.rs`
  fixture bodies), `query_work_tests.rs`, `test_support.rs`, `upgrade_v0_10_4_tests.rs` (loads
  `../../../fixtures/account-v0.10.4.sql`), and `upgrade_era_fixtures_tests.rs` (loads
  `../../../fixtures/account-v0.{14.0,17.0,19.0}.sql`; see `../../../fixtures/README.md`).
