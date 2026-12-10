//! Migration 0252: `marmot-push-v2` 6-tuple token/tombstone tables with
//! rollback-horizon inactive retention (`marmot#460`) and authenticated
//! server KEM public-key configuration (`marmot-protocol/mdk#4159`).

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        r#"
CREATE TABLE push_server_kem_configs (
    server_pubkey_hex TEXT PRIMARY KEY NOT NULL
        CHECK(length(server_pubkey_hex) = 64 AND server_pubkey_hex = lower(server_pubkey_hex)),
    server_kem_pk BLOB NOT NULL
        CHECK(length(server_kem_pk) = 1216),
    server_key_id_hex TEXT NOT NULL
        CHECK(length(server_key_id_hex) = 16 AND server_key_id_hex = lower(server_key_id_hex)),
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE group_push_tokens_v2 (
    group_id_hex TEXT NOT NULL
        CHECK(length(group_id_hex) > 0 AND group_id_hex = lower(group_id_hex)),
    member_id_hex TEXT NOT NULL
        CHECK(length(member_id_hex) = 64 AND member_id_hex = lower(member_id_hex)),
    leaf_index INTEGER NOT NULL
        CHECK(leaf_index >= 0),
    leaf_instance_id_hex TEXT NOT NULL
        CHECK(length(leaf_instance_id_hex) = 64 AND leaf_instance_id_hex = lower(leaf_instance_id_hex)),
    leaf_sig_key_hash_hex TEXT NOT NULL
        CHECK(length(leaf_sig_key_hash_hex) = 64 AND leaf_sig_key_hash_hex = lower(leaf_sig_key_hash_hex)),
    platform INTEGER NOT NULL,
    server_pubkey_hex TEXT NOT NULL
        CHECK(length(server_pubkey_hex) = 64 AND server_pubkey_hex = lower(server_pubkey_hex)),
    token_fingerprint TEXT NOT NULL,
    relay_hint TEXT,
    encrypted_token BLOB NOT NULL
        CHECK(length(encrypted_token) = 2170),
    owner_ts INTEGER NOT NULL
        CHECK(owner_ts >= 0),
    owner_sig BLOB NOT NULL
        CHECK(length(owner_sig) BETWEEN 1 AND 8192),
    record_digest TEXT NOT NULL
        CHECK(length(record_digest) = 64 AND record_digest = lower(record_digest)),
    updated_at_ms INTEGER NOT NULL,
    inactive_since_epoch INTEGER
        CHECK(inactive_since_epoch IS NULL OR inactive_since_epoch >= 0),
    PRIMARY KEY (
        group_id_hex,
        member_id_hex,
        leaf_index,
        leaf_instance_id_hex,
        leaf_sig_key_hash_hex,
        platform,
        server_pubkey_hex
    )
);

CREATE INDEX idx_group_push_tokens_v2_group_active
    ON group_push_tokens_v2 (group_id_hex, inactive_since_epoch);

CREATE TABLE group_push_token_tombstones_v2 (
    group_id_hex TEXT NOT NULL
        CHECK(length(group_id_hex) > 0 AND group_id_hex = lower(group_id_hex)),
    member_id_hex TEXT NOT NULL
        CHECK(length(member_id_hex) = 64 AND member_id_hex = lower(member_id_hex)),
    leaf_index INTEGER NOT NULL
        CHECK(leaf_index >= 0),
    leaf_instance_id_hex TEXT NOT NULL
        CHECK(length(leaf_instance_id_hex) = 64 AND leaf_instance_id_hex = lower(leaf_instance_id_hex)),
    leaf_sig_key_hash_hex TEXT NOT NULL
        CHECK(length(leaf_sig_key_hash_hex) = 64 AND leaf_sig_key_hash_hex = lower(leaf_sig_key_hash_hex)),
    platform INTEGER NOT NULL,
    server_pubkey_hex TEXT NOT NULL
        CHECK(length(server_pubkey_hex) = 64 AND server_pubkey_hex = lower(server_pubkey_hex)),
    token_fingerprint TEXT NOT NULL,
    owner_ts INTEGER NOT NULL
        CHECK(owner_ts >= 0),
    owner_sig BLOB NOT NULL
        CHECK(length(owner_sig) BETWEEN 1 AND 8192),
    record_digest TEXT NOT NULL
        CHECK(length(record_digest) = 64 AND record_digest = lower(record_digest)),
    created_at_ms INTEGER NOT NULL,
    inactive_since_epoch INTEGER
        CHECK(inactive_since_epoch IS NULL OR inactive_since_epoch >= 0),
    PRIMARY KEY (
        group_id_hex,
        member_id_hex,
        leaf_index,
        leaf_instance_id_hex,
        leaf_sig_key_hash_hex,
        platform,
        server_pubkey_hex
    )
);

CREATE INDEX idx_group_push_token_tombstones_v2_group_active
    ON group_push_token_tombstones_v2 (group_id_hex, inactive_since_epoch);
"#,
    )
    .storage()
}
