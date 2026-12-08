//! Migration 0245: durable held deliveries, verified encrypted ratchet-tree
//! blob cache, and expired-invite notices for receiving external ratchet-tree
//! Welcomes by reference (`marmot-protocol/mdk#3516` PR 3).
//!
//! - `held_ratchet_tree_welcomes`: bounded per-sender and per-account holds
//!   for external kind `444` Welcomes, `SiblingWelcomeV4` deliveries, and
//!   deferred rejoin offers awaiting Blossom retrieval and verification.
//! - `ratchet_tree_blobs`: bounded LRU cache of SHA-256-verified encrypted
//!   ratchet-tree blobs shared across deliveries referencing the same hash.
//! - `expired_ratchet_tree_invites`: Decision 7 expired-invite notices naming
//!   the authenticated transport sender so expired deliveries are never retried
//!   and users see unjoinable invites.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE held_ratchet_tree_welcomes (
            delivery_id_hex TEXT PRIMARY KEY NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('external', 'sibling', 'rejoin')),
            transport_sender_hex TEXT NOT NULL,
            blob_sha256_hex TEXT NOT NULL,
            blob_size INTEGER NOT NULL CHECK(blob_size >= 64),
            available_until INTEGER NOT NULL CHECK(available_until >= 0),
            received_at INTEGER NOT NULL CHECK(received_at >= 0),
            next_attempt_at INTEGER NOT NULL CHECK(next_attempt_at >= 0),
            attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
            payload_json TEXT NOT NULL
        ) WITHOUT ROWID;
        CREATE INDEX idx_held_ratchet_tree_welcomes_due
            ON held_ratchet_tree_welcomes (next_attempt_at, received_at, delivery_id_hex);
        CREATE INDEX idx_held_ratchet_tree_welcomes_sender
            ON held_ratchet_tree_welcomes (transport_sender_hex, received_at, delivery_id_hex);
        CREATE INDEX idx_held_ratchet_tree_welcomes_blob
            ON held_ratchet_tree_welcomes (blob_sha256_hex);

        CREATE TABLE ratchet_tree_blobs (
            blob_sha256_hex TEXT PRIMARY KEY NOT NULL,
            blob_size INTEGER NOT NULL CHECK(blob_size >= 64),
            blob_bytes BLOB NOT NULL,
            cached_at INTEGER NOT NULL CHECK(cached_at >= 0),
            last_used_at INTEGER NOT NULL CHECK(last_used_at >= 0)
        ) WITHOUT ROWID;
        CREATE INDEX idx_ratchet_tree_blobs_lru
            ON ratchet_tree_blobs (last_used_at, cached_at, blob_sha256_hex);

        CREATE TABLE expired_ratchet_tree_invites (
            delivery_id_hex TEXT PRIMARY KEY NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('external', 'sibling', 'rejoin')),
            transport_sender_hex TEXT NOT NULL,
            available_until INTEGER NOT NULL CHECK(available_until >= 0),
            expired_at INTEGER NOT NULL CHECK(expired_at >= 0),
            dismissed INTEGER NOT NULL DEFAULT 0 CHECK(dismissed IN (0, 1))
        ) WITHOUT ROWID;
        CREATE INDEX idx_expired_ratchet_tree_invites_active
            ON expired_ratchet_tree_invites (dismissed, expired_at, delivery_id_hex);",
    )
    .storage()
}
