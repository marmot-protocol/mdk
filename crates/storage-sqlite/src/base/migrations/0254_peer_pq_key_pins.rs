//! Migration 0254: pre-compromise peer post-quantum key pinning (mdk#4157).
//!
//! - `peer_pq_key_pins`: one row per peer account, holding the SHA-256 of the
//!   `ML-DSA-44` key (`0x8011` `pq_pubkey`) this device first verified for it,
//!   or the one the user later confirmed.
//! - `peer_pq_key_alerts`: a peer account seen with another key, or without
//!   `0x8011`, while pinned. `observed_pq_key_hash` is empty for a missing
//!   `0x8011`; `group_id_hex` is empty for a KeyPackage. `source` is text with
//!   no CHECK, so a later source needs no migration. `dismissed_at` is set
//!   when the user hides the alert without accepting the key.
//! - `group_leaf_pq_keys`: each live group's peer leaves as last scanned, so a
//!   later scan can tell a leaf that lost `0x8011` (or an added one without
//!   it) from one that never carried it. `downgraded` keeps the first answer.
//! - `group_pq_key_scans`: each group scanned at least once, so a scan that
//!   found no peer leaves still counts as the baseline.
//!
//! No rows are seeded: an existing group's first scan takes its leaves as
//! they are.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE peer_pq_key_pins (
            account_id_hex TEXT PRIMARY KEY NOT NULL,
            pq_key_hash BLOB NOT NULL CHECK(length(pq_key_hash) = 32),
            pinned_at INTEGER NOT NULL CHECK(pinned_at >= 0)
        ) WITHOUT ROWID;
        CREATE TABLE peer_pq_key_alerts (
            account_id_hex TEXT NOT NULL,
            observed_pq_key_hash BLOB NOT NULL
                CHECK(length(observed_pq_key_hash) IN (0, 32)),
            group_id_hex TEXT NOT NULL,
            leaf_index INTEGER CHECK(leaf_index IS NULL OR leaf_index >= 0),
            source TEXT NOT NULL,
            first_seen_at INTEGER NOT NULL CHECK(first_seen_at >= 0),
            dismissed_at INTEGER CHECK(dismissed_at IS NULL OR dismissed_at >= 0),
            PRIMARY KEY (account_id_hex, observed_pq_key_hash, group_id_hex)
        ) WITHOUT ROWID;
        CREATE INDEX peer_pq_key_alerts_by_group ON peer_pq_key_alerts(group_id_hex);
        CREATE TABLE group_leaf_pq_keys (
            group_id_hex TEXT NOT NULL,
            leaf_index INTEGER NOT NULL CHECK(leaf_index >= 0),
            account_id_hex TEXT NOT NULL,
            pq_key_hash BLOB CHECK(pq_key_hash IS NULL OR length(pq_key_hash) = 32),
            downgraded INTEGER NOT NULL CHECK(downgraded IN (0, 1)),
            PRIMARY KEY (group_id_hex, leaf_index)
        ) WITHOUT ROWID;
        CREATE TABLE group_pq_key_scans (
            group_id_hex TEXT PRIMARY KEY NOT NULL
        ) WITHOUT ROWID;",
    )
    .storage()
}
