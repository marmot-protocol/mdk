//! Migration 0247: durable sender-side Blossom custody and per-invitee
//! tracking for outbound external ratchet-tree deliveries (`R8`, `R12`,
//! `marmot-protocol/mdk#3516` PR 5).
//!
//! - `cgka_outbound_ratchet_tree_blobs`: tracks encrypted external blobs,
//!   ephemeral upload/delete keypairs, uploaded locators, lifecycle state
//!   (`pending_upload`, `uploaded`, `released`, `condemned`), release-time
//!   `available_until`, and deletion retries. Intentionally has no
//!   `ON DELETE CASCADE` on `cgka_groups` so remote Blossom `DELETE`
//!   obligations survive local group forget/wipe.
//! - `cgka_ratchet_tree_invite_custody`: tracks each invited leaf tied to a
//!   reference delivery so expiry without MLS-authenticated completion evidence
//!   produces a durable `R12` observation offering remove and re-invite.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE cgka_outbound_ratchet_tree_blobs (
            blob_sha256 BLOB PRIMARY KEY NOT NULL CHECK(length(blob_sha256) = 32),
            blob_size INTEGER NOT NULL CHECK(blob_size >= 64),
            group_id BLOB NOT NULL,
            source_epoch INTEGER NOT NULL CHECK(source_epoch >= 0),
            target_epoch INTEGER NOT NULL CHECK(target_epoch >= 0),
            origin_commit_id BLOB,
            ciphertext BLOB NOT NULL,
            upload_secret_key BLOB NOT NULL CHECK(length(upload_secret_key) = 32),
            locators_json TEXT NOT NULL DEFAULT '[]',
            attempted_locators_json TEXT NOT NULL DEFAULT '[]',
            state TEXT NOT NULL CHECK(state IN ('pending_upload', 'uploaded', 'released', 'condemned')),
            created_at INTEGER NOT NULL CHECK(created_at >= 0),
            uploaded_at INTEGER CHECK(uploaded_at IS NULL OR uploaded_at >= 0),
            available_until INTEGER CHECK(available_until IS NULL OR available_until >= 0),
            last_verified_at INTEGER CHECK(last_verified_at IS NULL OR last_verified_at >= 0),
            repair_attempts INTEGER NOT NULL DEFAULT 0 CHECK(repair_attempts >= 0),
            delete_attempts INTEGER NOT NULL DEFAULT 0 CHECK(delete_attempts >= 0),
            next_retry_at INTEGER CHECK(next_retry_at IS NULL OR next_retry_at >= 0),
            condemn_reason TEXT
        ) WITHOUT ROWID;
        CREATE INDEX idx_cgka_outbound_ratchet_tree_blobs_state_retry
            ON cgka_outbound_ratchet_tree_blobs (state, next_retry_at, created_at);
        CREATE INDEX idx_cgka_outbound_ratchet_tree_blobs_group_commit
            ON cgka_outbound_ratchet_tree_blobs (group_id, origin_commit_id, created_at);

        CREATE TABLE cgka_ratchet_tree_invite_custody (
            custody_id TEXT PRIMARY KEY NOT NULL CHECK(length(custody_id) > 0),
            group_id BLOB NOT NULL,
            blob_sha256 BLOB NOT NULL CHECK(length(blob_sha256) = 32),
            invitee_identity BLOB NOT NULL,
            key_package_event_id BLOB NOT NULL,
            commit_id BLOB,
            target_epoch INTEGER NOT NULL CHECK(target_epoch >= 0),
            leaf_index INTEGER NOT NULL CHECK(leaf_index >= 0),
            leaf_signature_key BLOB NOT NULL,
            is_own_device INTEGER NOT NULL DEFAULT 0 CHECK(is_own_device IN (0, 1)),
            released_at INTEGER NOT NULL CHECK(released_at >= 0),
            available_until INTEGER NOT NULL CHECK(available_until >= 0),
            state TEXT NOT NULL CHECK(state IN ('unreleased', 'active', 'joined', 'removed_or_replaced', 'expired', 'dismissed')),
            observed_at INTEGER NOT NULL CHECK(observed_at >= 0)
        ) WITHOUT ROWID;
        CREATE INDEX idx_cgka_ratchet_tree_invite_custody_group_leaf
            ON cgka_ratchet_tree_invite_custody (group_id, leaf_index, state);
        CREATE INDEX idx_cgka_ratchet_tree_invite_custody_blob
            ON cgka_ratchet_tree_invite_custody (blob_sha256, state);
        CREATE INDEX idx_cgka_ratchet_tree_invite_custody_state_deadline
            ON cgka_ratchet_tree_invite_custody (state, available_until, custody_id);",
    )
    .storage()
}
