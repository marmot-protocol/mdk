//! Migration 0259: track external ratchet-tree invites that await explicit
//! user consent before contacting external Blossom hosts (`marmot-protocol/mdk#4312`).
//!
//! Adds `awaiting_consent` to `held_ratchet_tree_welcomes` so automatic
//! background fetch queries ignore consent-pending rows while preserving R10
//! per-sender and per-account held caps and restart durability.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE held_ratchet_tree_welcomes
            ADD COLUMN awaiting_consent INTEGER NOT NULL DEFAULT 0 CHECK(awaiting_consent IN (0, 1));
        CREATE INDEX idx_held_ratchet_tree_welcomes_consent
            ON held_ratchet_tree_welcomes (awaiting_consent, received_at, delivery_id_hex);",
    )
    .storage()
}
