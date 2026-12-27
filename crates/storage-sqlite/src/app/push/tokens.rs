//! The push tokens that each chat's members published, v1 and v2, and the
//! tombstones that keep a removed token from coming back. Callers verify the
//! owner's signature first; here the `(owner_ts, record_digest)` stamp decides
//! which record is newer.
use super::{i64_to_u8, i64_to_u32};
use crate::app::account_projection::delete_stale_text_keys;
use crate::app::query_rows;
use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::{SqliteAppStorage, SqliteResultExt, i64_to_u64, optional_u64_to_i64, u64_to_i64};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{
    Connection, OptionalExtension, params,
    types::{Type, Value},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountGroupPushToken {
    pub group_id_hex: String,
    pub member_id_hex: String,
    pub leaf_index: u32,
    pub platform: u8,
    pub token_fingerprint: String,
    pub server_pubkey_hex: String,
    pub relay_hint: Option<String>,
    pub encrypted_token: Vec<u8>,
    /// Owner-signed millisecond ordering stamp (high half of the primitive).
    pub owner_ts: i64,
    /// 128-hex BIP-340 signature by `member_id_hex` over the canonical record.
    pub owner_sig: String,
    /// `SHA-256(SignedRecord)` hex — the ordering tie-breaker. Stored so the
    /// engine-free storage layer can compare stamps without the crypto code.
    pub record_digest: String,
    pub updated_at_ms: i64,
}

/// A durable removal for one push record key. Its `(owner_ts, record_digest)`
/// stamp suppresses any record with a lower stamp for the same key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountGroupPushTokenTombstone {
    pub group_id_hex: String,
    pub member_id_hex: String,
    pub leaf_index: u32,
    pub platform: u8,
    pub server_pubkey_hex: String,
    /// Owner-signed millisecond ordering stamp of the removal.
    pub owner_ts: i64,
    /// `SHA-256(SignedRecord)` hex of the removal: the ordering tie-breaker.
    pub record_digest: String,
    /// The rest of the owner-signed removal, so any member can relay the
    /// tombstone unchanged in a kind 449. `None` for a tombstone written before
    /// migration 0118, which kept no signature and stays local-only.
    pub removal_proof: Option<AccountPushTokenRemovalProof>,
    pub created_at_ms: i64,
}

/// The removal fields a tombstone needs beyond its key and stamp to rebuild
/// the owner-signed removal entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPushTokenRemovalProof {
    pub token_fingerprint: String,
    /// 128-hex BIP-340 signature by `member_id_hex` over the removal.
    pub owner_sig: String,
}

/// Stored `marmot-push-v2` token record keyed by the canonical 6-tuple per group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountGroupPushTokenV2 {
    pub group_id_hex: String,
    pub member_id_hex: String,
    pub leaf_index: u32,
    pub leaf_instance_id_hex: String,
    pub leaf_sig_key_hash_hex: String,
    pub platform: u8,
    pub server_pubkey_hex: String,
    pub token_fingerprint: String,
    pub relay_hint: Option<String>,
    pub encrypted_token: Vec<u8>,
    pub owner_ts: u64,
    pub owner_sig: Vec<u8>,
    pub record_digest: String,
    pub updated_at_ms: i64,
    pub inactive_since_epoch: Option<u64>,
}

/// Stored `marmot-push-v2` removal tombstone keyed by the canonical 6-tuple per group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountGroupPushTokenTombstoneV2 {
    pub group_id_hex: String,
    pub member_id_hex: String,
    pub leaf_index: u32,
    pub leaf_instance_id_hex: String,
    pub leaf_sig_key_hash_hex: String,
    pub platform: u8,
    pub server_pubkey_hex: String,
    pub token_fingerprint: String,
    pub owner_ts: u64,
    pub owner_sig: Vec<u8>,
    pub record_digest: String,
    pub created_at_ms: i64,
    pub inactive_since_epoch: Option<u64>,
}

/// Canonical `(member_id, leaf_index, leaf_instance_id, leaf_sig_key_hash)`
/// binding present in a group's live ratchet tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPushLeafBindingV2 {
    pub member_id_hex: String,
    pub leaf_index: u32,
    pub leaf_instance_id_hex: String,
    pub leaf_sig_key_hash_hex: String,
}

/// Summary of rollback-horizon v2 record and tombstone reconciliation for one group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PushV2ReconcileOutcome {
    pub deactivated: usize,
    pub reactivated: usize,
    pub purged: usize,
}

impl SqliteAppStorage {
    /// Unconditional upsert keyed on `(group, member, leaf, platform, server)`.
    /// Used for the local account's own self-update (always its newest token).
    /// Inbound gossip from other members goes through
    /// [`Self::apply_group_push_token`], which enforces the ordering primitive and
    /// tombstones.
    pub fn upsert_group_push_token(&self, token: &AccountGroupPushToken) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(&token.group_id_hex);
        let conn = self.lock()?;
        write_push_token(&conn, &group_id_hex, token)
    }

    /// Apply an owner-verified inbound token record under the spec's ordering
    /// primitive: store it only when its `(owner_ts, record_digest)` stamp is
    /// strictly greater than both the existing live record and any tombstone for
    /// the same record key, and clear the tombstone when it does. Returns whether
    /// the record was applied. Callers verify `owner_sig` and group membership
    /// before calling.
    pub fn apply_group_push_token(&self, token: &AccountGroupPushToken) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&token.group_id_hex);
        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            let tx = conn.savepoint().storage()?;
            let incoming = (token.owner_ts, token.record_digest.as_str());
            let key = PushTokenKey {
                group_id_hex: group_id_hex.as_ref(),
                member_id_hex: &token.member_id_hex,
                leaf_index: token.leaf_index,
                platform: token.platform,
                server_pubkey_hex: &token.server_pubkey_hex,
            };
            let tombstone = read_push_tombstone_stamp(&tx, key)?;
            let live = read_push_token_stamp(&tx, key)?;
            if !push_stamp_strictly_newer(incoming, tombstone.as_ref(), live.as_ref()) {
                return Ok(false);
            }
            write_push_token(&tx, &group_id_hex, token)?;
            delete_push_tombstone(&tx, key)?;
            tx.commit().storage()?;
            Ok(true)
        })
    }

    /// Apply an owner-verified removal: when its `(owner_ts, record_digest)` stamp
    /// is strictly greater than both the live record and any existing tombstone
    /// for the key, delete the live record and write/refresh the durable
    /// tombstone, including its removal proof. The same removal again only
    /// fills in a missing proof. Returns whether the removal was applied.
    pub fn apply_group_push_token_tombstone(
        &self,
        tombstone: &AccountGroupPushTokenTombstone,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&tombstone.group_id_hex);
        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            let tx = conn.savepoint().storage()?;
            let incoming = (tombstone.owner_ts, tombstone.record_digest.as_str());
            let key = PushTokenKey {
                group_id_hex: group_id_hex.as_ref(),
                member_id_hex: &tombstone.member_id_hex,
                leaf_index: tombstone.leaf_index,
                platform: tombstone.platform,
                server_pubkey_hex: &tombstone.server_pubkey_hex,
            };
            let existing = read_push_tombstone_stamp(&tx, key)?;
            let live = read_push_token_stamp(&tx, key)?;
            if !push_stamp_strictly_newer(incoming, existing.as_ref(), live.as_ref()) {
                // An equal stamp is the same signed removal, so it may bring the
                // proof a tombstone written before migration 0118 lacks.
                if let Some(proof) = &tombstone.removal_proof
                    && existing
                        .as_ref()
                        .is_some_and(|(ts, digest)| (*ts, digest.as_str()) == incoming)
                {
                    tx.execute_cached(
                        "UPDATE group_push_token_tombstones
                         SET token_fingerprint = ?6, owner_sig = ?7
                         WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
                           AND platform = ?4 AND server_pubkey_hex = ?5 AND owner_sig IS NULL",
                        params![
                            key.group_id_hex,
                            key.member_id_hex,
                            i64::from(key.leaf_index),
                            i64::from(key.platform),
                            key.server_pubkey_hex,
                            &proof.token_fingerprint,
                            &proof.owner_sig,
                        ],
                    )
                    .storage()?;
                    tx.commit().storage()?;
                }
                return Ok(false);
            }
            delete_push_token(&tx, key)?;
            let proof = tombstone.removal_proof.as_ref();
            tx.execute_cached(
                "INSERT INTO group_push_token_tombstones (
                    group_id_hex, member_id_hex, leaf_index, platform, server_pubkey_hex,
                    owner_ts, record_digest, created_at_ms, token_fingerprint, owner_sig
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(group_id_hex, member_id_hex, leaf_index, platform, server_pubkey_hex)
                 DO UPDATE SET
                    owner_ts = excluded.owner_ts,
                    record_digest = excluded.record_digest,
                    created_at_ms = excluded.created_at_ms,
                    token_fingerprint = excluded.token_fingerprint,
                    owner_sig = excluded.owner_sig",
                params![
                    group_id_hex.as_ref(),
                    &tombstone.member_id_hex,
                    i64::from(tombstone.leaf_index),
                    i64::from(tombstone.platform),
                    &tombstone.server_pubkey_hex,
                    tombstone.owner_ts,
                    &tombstone.record_digest,
                    tombstone.created_at_ms,
                    proof.map(|proof| proof.token_fingerprint.as_str()),
                    proof.map(|proof| proof.owner_sig.as_str()),
                ],
            )
            .storage()?;
            tx.commit().storage()?;
            Ok(true)
        })
    }

    /// Every tombstone held for `group_id_hex`, in record-key order. A tombstone
    /// without a `removal_proof` predates migration 0118 and must not be relayed.
    pub fn group_push_token_tombstones(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Vec<AccountGroupPushTokenTombstone>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        query_rows(
            &conn,
            "SELECT group_id_hex, member_id_hex, leaf_index, platform, server_pubkey_hex,
                        owner_ts, record_digest, created_at_ms, token_fingerprint, owner_sig
                 FROM group_push_token_tombstones
                 WHERE group_id_hex = ?1
                 ORDER BY member_id_hex, leaf_index, platform, server_pubkey_hex",
            params![group_id_hex.as_ref()],
            group_push_token_tombstone_from_row,
        )
    }

    pub fn group_push_tokens(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Vec<AccountGroupPushToken>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        query_rows(
            &conn,
            "SELECT group_id_hex, member_id_hex, leaf_index, platform,
                        token_fingerprint, server_pubkey_hex, relay_hint,
                        encrypted_token, owner_ts, owner_sig, record_digest, updated_at_ms
                 FROM group_push_tokens
                 WHERE group_id_hex = ?1
                 ORDER BY member_id_hex, leaf_index, platform, server_pubkey_hex",
            params![group_id_hex.as_ref()],
            group_push_token_from_row,
        )
    }

    /// Remove destinations for departed device leaves in one transaction. A
    /// surviving sibling keeps the account's anti-resurrection tombstones.
    pub fn remove_group_push_tokens_for_leaves(
        &self,
        group_id_hex: &str,
        leaves: &[(String, u32)],
        departed_members: &[String],
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| -> StorageResult<()> {
            let conn = self.lock()?;
            for (member, index) in leaves {
                conn.execute_cached("DELETE FROM group_push_tokens WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3", params![group_id_hex.as_ref(), member, i64::from(*index)]).storage()?;
                conn.execute_cached("DELETE FROM group_push_repair_asks WHERE group_id_hex = ?1 AND announcer_leaf_index = ?2", params![group_id_hex.as_ref(), i64::from(*index)]).storage()?;
                conn.execute_cached("DELETE FROM group_push_repair_replies WHERE group_id_hex = ?1 AND announcer_leaf_index = ?2", params![group_id_hex.as_ref(), i64::from(*index)]).storage()?;
            }
            for member in departed_members {
                conn.execute_cached("DELETE FROM group_push_tokens WHERE group_id_hex = ?1 AND member_id_hex = ?2", params![group_id_hex.as_ref(), member]).storage()?;
                conn.execute_cached("DELETE FROM group_push_token_tombstones WHERE group_id_hex = ?1 AND member_id_hex = ?2", params![group_id_hex.as_ref(), member]).storage()?;
            }
            Ok(())
        })
    }

    /// Repair missed leaf-departure cleanup from a hydrated canonical roster.
    /// Retain account-scoped anti-resurrection tombstones while any sibling lives.
    pub fn reconcile_group_push_token_leaves(
        &self,
        group_id_hex: &str,
        active_leaves: &[(String, u32)],
    ) -> StorageResult<usize> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        // Materialize one scalar lookup set per statement. Correlated JSON
        // scans (and row-value NOT IN null checks) grow quadratically. Member
        // plus ':' plus a non-null u32 leaf is an unambiguous identity key.
        let roster = serde_json::to_string(active_leaves)
            .map_err(|error| StorageError::Serialization(error.to_string()))?;
        self.connection
            .with_transaction(|| -> StorageResult<usize> {
                let conn = self.lock()?;
                let removed = conn
                    .execute_cached(
                        "DELETE FROM group_push_tokens
                 WHERE group_id_hex = ?1 AND (member_id_hex || ':' || leaf_index) NOT IN (
                     SELECT json_extract(leaf.value, '$[0]') || ':' || json_extract(leaf.value, '$[1]')
                     FROM json_each(?2) AS leaf
                 )",
                        params![group_id_hex.as_ref(), roster],
                    )
                    .storage()?;
                conn.execute_cached(
                    "DELETE FROM group_push_token_tombstones
                 WHERE group_id_hex = ?1 AND member_id_hex NOT IN (
                     SELECT json_extract(leaf.value, '$[0]') FROM json_each(?2) AS leaf
                 )",
                    params![group_id_hex.as_ref(), roster],
                )
                .storage()?;
                Ok(removed)
            })
    }

    pub fn remove_stale_group_push_tokens(
        &self,
        group_id_hex: &str,
        active_members: &[String],
    ) -> StorageResult<usize> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection
            .with_transaction(|| -> StorageResult<usize> {
                let conn = self.lock()?;
                let active_members = active_members
                    .iter()
                    .map(String::as_str)
                    .collect::<std::collections::HashSet<_>>();
                let scope = [Value::Text(group_id_hex.as_ref().to_owned())];
                if active_members.is_empty() {
                    conn.execute_cached(
                        "DELETE FROM group_push_token_tombstones_v2 WHERE group_id_hex = ?1",
                        params![group_id_hex.as_ref()],
                    )
                    .storage()?;
                    conn.execute_cached(
                        "DELETE FROM group_push_tokens_v2 WHERE group_id_hex = ?1",
                        params![group_id_hex.as_ref()],
                    )
                    .storage()?;
                }
                // Clear tombstones for departed members too: once a member is gone, no
                // relayed record for them can verify against current membership, so their
                // tombstones are no longer load-bearing.
                delete_stale_text_keys(
                    &conn,
                    "SELECT DISTINCT member_id_hex
                     FROM group_push_token_tombstones
                     WHERE group_id_hex = ?",
                    &scope,
                    "DELETE FROM group_push_token_tombstones
                     WHERE group_id_hex = ? AND member_id_hex IN",
                    &scope,
                    &active_members,
                )?;
                delete_stale_text_keys(
                    &conn,
                    "SELECT DISTINCT member_id_hex
                     FROM group_push_tokens
                     WHERE group_id_hex = ?",
                    &scope,
                    "DELETE FROM group_push_tokens
                     WHERE group_id_hex = ? AND member_id_hex IN",
                    &scope,
                    &active_members,
                )
            })
    }

    /// Apply a verified inbound `marmot-push-v2` token record under strict
    /// `(owner_ts, record_digest)` ordering across both live and tombstone
    /// tables (including inactive rollback-horizon entries). Clears any matching
    /// tombstone and marks the live entry active (`inactive_since_epoch = NULL`).
    pub fn apply_group_push_token_v2(
        &self,
        token: &AccountGroupPushTokenV2,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&token.group_id_hex);
        let owner_ts_i64 = u64_to_i64(token.owner_ts)?;
        let inactive_since_epoch_i64 = optional_u64_to_i64(token.inactive_since_epoch)?;
        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            let tx = conn.savepoint().storage()?;
            let key = PushTokenV2Key {
                group_id_hex: group_id_hex.as_ref(),
                member_id_hex: &token.member_id_hex,
                leaf_index: token.leaf_index,
                leaf_instance_id_hex: &token.leaf_instance_id_hex,
                leaf_sig_key_hash_hex: &token.leaf_sig_key_hash_hex,
                platform: token.platform,
                server_pubkey_hex: &token.server_pubkey_hex,
            };
            let incoming = (owner_ts_i64, token.record_digest.as_str());
            let tombstone = read_push_v2_stamp(&tx, true, key)?;
            let live = read_push_v2_stamp(&tx, false, key)?;
            if !push_stamp_strictly_newer(incoming, tombstone.as_ref(), live.as_ref()) {
                return Ok(false);
            }
            tx.execute_cached(
                "INSERT INTO group_push_tokens_v2 (
                    group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex,
                    leaf_sig_key_hash_hex, platform, server_pubkey_hex, token_fingerprint,
                    relay_hint, encrypted_token, owner_ts, owner_sig, record_digest,
                    updated_at_ms, inactive_since_epoch
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                 ON CONFLICT(
                    group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex,
                    leaf_sig_key_hash_hex, platform, server_pubkey_hex
                 ) DO UPDATE SET
                    token_fingerprint = excluded.token_fingerprint,
                    relay_hint = excluded.relay_hint,
                    encrypted_token = excluded.encrypted_token,
                    owner_ts = excluded.owner_ts,
                    owner_sig = excluded.owner_sig,
                    record_digest = excluded.record_digest,
                    updated_at_ms = excluded.updated_at_ms,
                    inactive_since_epoch = excluded.inactive_since_epoch",
                params![
                    group_id_hex.as_ref(),
                    &token.member_id_hex,
                    i64::from(token.leaf_index),
                    &token.leaf_instance_id_hex,
                    &token.leaf_sig_key_hash_hex,
                    i64::from(token.platform),
                    &token.server_pubkey_hex,
                    &token.token_fingerprint,
                    &token.relay_hint,
                    &token.encrypted_token,
                    owner_ts_i64,
                    &token.owner_sig,
                    &token.record_digest,
                    token.updated_at_ms,
                    inactive_since_epoch_i64,
                ],
            )
            .storage()?;
            delete_push_v2_row(&tx, true, key)?;
            tx.commit().storage()?;
            Ok(true)
        })
    }

    /// Apply a verified `marmot-push-v2` removal under strict `(owner_ts,
    /// record_digest)` ordering across both live and tombstone tables.
    pub fn apply_group_push_token_v2_tombstone(
        &self,
        tombstone: &AccountGroupPushTokenTombstoneV2,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&tombstone.group_id_hex);
        let owner_ts_i64 = u64_to_i64(tombstone.owner_ts)?;
        let inactive_since_epoch_i64 = optional_u64_to_i64(tombstone.inactive_since_epoch)?;
        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            let tx = conn.savepoint().storage()?;
            let key = PushTokenV2Key {
                group_id_hex: group_id_hex.as_ref(),
                member_id_hex: &tombstone.member_id_hex,
                leaf_index: tombstone.leaf_index,
                leaf_instance_id_hex: &tombstone.leaf_instance_id_hex,
                leaf_sig_key_hash_hex: &tombstone.leaf_sig_key_hash_hex,
                platform: tombstone.platform,
                server_pubkey_hex: &tombstone.server_pubkey_hex,
            };
            let incoming = (owner_ts_i64, tombstone.record_digest.as_str());
            let existing = read_push_v2_stamp(&tx, true, key)?;
            let live = read_push_v2_stamp(&tx, false, key)?;
            if !push_stamp_strictly_newer(incoming, existing.as_ref(), live.as_ref()) {
                return Ok(false);
            }
            delete_push_v2_row(&tx, false, key)?;
            tx.execute_cached(
                "INSERT INTO group_push_token_tombstones_v2 (
                    group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex,
                    leaf_sig_key_hash_hex, platform, server_pubkey_hex, token_fingerprint,
                    owner_ts, owner_sig, record_digest, created_at_ms, inactive_since_epoch
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(
                    group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex,
                    leaf_sig_key_hash_hex, platform, server_pubkey_hex
                 ) DO UPDATE SET
                    token_fingerprint = excluded.token_fingerprint,
                    owner_ts = excluded.owner_ts,
                    owner_sig = excluded.owner_sig,
                    record_digest = excluded.record_digest,
                    created_at_ms = excluded.created_at_ms,
                    inactive_since_epoch = excluded.inactive_since_epoch",
                params![
                    group_id_hex.as_ref(),
                    &tombstone.member_id_hex,
                    i64::from(tombstone.leaf_index),
                    &tombstone.leaf_instance_id_hex,
                    &tombstone.leaf_sig_key_hash_hex,
                    i64::from(tombstone.platform),
                    &tombstone.server_pubkey_hex,
                    &tombstone.token_fingerprint,
                    owner_ts_i64,
                    &tombstone.owner_sig,
                    &tombstone.record_digest,
                    tombstone.created_at_ms,
                    inactive_since_epoch_i64,
                ],
            )
            .storage()?;
            tx.commit().storage()?;
            Ok(true)
        })
    }

    /// Every active (`inactive_since_epoch IS NULL`) v2 record in `group_id_hex`,
    /// ordered deterministically by its 6-tuple key.
    pub fn active_group_push_tokens_v2(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Vec<AccountGroupPushTokenV2>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        query_rows(
            &conn,
            "SELECT group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex,
                        leaf_sig_key_hash_hex, platform, server_pubkey_hex, token_fingerprint,
                        relay_hint, encrypted_token, owner_ts, owner_sig, record_digest,
                        updated_at_ms, inactive_since_epoch
                 FROM group_push_tokens_v2
                 WHERE group_id_hex = ?1 AND inactive_since_epoch IS NULL
                 ORDER BY member_id_hex, leaf_index, leaf_instance_id_hex,
                          leaf_sig_key_hash_hex, platform, server_pubkey_hex",
            params![group_id_hex.as_ref()],
            group_push_token_v2_from_row,
        )
    }

    /// Every active (`inactive_since_epoch IS NULL`) v2 tombstone in `group_id_hex`,
    /// ordered deterministically by its 6-tuple key.
    pub fn active_group_push_token_tombstones_v2(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Vec<AccountGroupPushTokenTombstoneV2>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        query_rows(
            &conn,
            "SELECT group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex,
                        leaf_sig_key_hash_hex, platform, server_pubkey_hex, token_fingerprint,
                        owner_ts, owner_sig, record_digest, created_at_ms, inactive_since_epoch
                 FROM group_push_token_tombstones_v2
                 WHERE group_id_hex = ?1 AND inactive_since_epoch IS NULL
                 ORDER BY member_id_hex, leaf_index, leaf_instance_id_hex,
                          leaf_sig_key_hash_hex, platform, server_pubkey_hex",
            params![group_id_hex.as_ref()],
            group_push_token_tombstone_v2_from_row,
        )
    }

    /// Highest stored `owner_ts` (across both active and inactive live/tombstone
    /// rows) for one exact v2 6-tuple key, used to keep local signing strictly
    /// monotonic within sub-millisecond updates.
    pub fn max_own_push_v2_owner_ts(
        &self,
        group_id_hex: &str,
        binding: &AccountPushLeafBindingV2,
        platform: u8,
        server_pubkey_hex: &str,
    ) -> StorageResult<Option<u64>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let max_ts: Option<i64> = self
            .lock()?
            .query_row_cached(
                "SELECT MAX(ts) FROM (
                    SELECT MAX(owner_ts) AS ts FROM group_push_tokens_v2
                    WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
                      AND leaf_instance_id_hex = ?4 AND leaf_sig_key_hash_hex = ?5
                      AND platform = ?6 AND server_pubkey_hex = ?7
                    UNION ALL
                    SELECT MAX(owner_ts) AS ts FROM group_push_token_tombstones_v2
                    WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
                      AND leaf_instance_id_hex = ?4 AND leaf_sig_key_hash_hex = ?5
                      AND platform = ?6 AND server_pubkey_hex = ?7
                )",
                params![
                    group_id_hex.as_ref(),
                    &binding.member_id_hex,
                    i64::from(binding.leaf_index),
                    &binding.leaf_instance_id_hex,
                    &binding.leaf_sig_key_hash_hex,
                    i64::from(platform),
                    server_pubkey_hex,
                ],
                |row| row.get(0),
            )
            .storage()?;
        max_ts.map(i64_to_u64).transpose()
    }

    /// Reconcile stored `marmot-push-v2` records and tombstones against the
    /// current canonical ratchet tree with rollback-horizon retention (`marmot#460`).
    pub fn reconcile_group_push_v2_leaves(
        &self,
        group_id_hex: &str,
        active_bindings: &[AccountPushLeafBindingV2],
        current_epoch: u64,
        max_rewind_commits: u64,
    ) -> StorageResult<PushV2ReconcileOutcome> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        // Most commits land in groups with no v2 state; skip the write lock.
        let has_v2_rows: bool = self
            .lock()?
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM group_push_tokens_v2 WHERE group_id_hex = ?1)
                     OR EXISTS(SELECT 1 FROM group_push_token_tombstones_v2 WHERE group_id_hex = ?1)",
                params![group_id_hex.as_ref()],
                |row| row.get(0),
            )
            .storage()?;
        if !has_v2_rows {
            return Ok(PushV2ReconcileOutcome::default());
        }
        let current_epoch_i64 = u64_to_i64(current_epoch)?;
        let purge_before_i64 = current_epoch
            .checked_sub(max_rewind_commits)
            .map(u64_to_i64)
            .transpose()?;
        let binding_keys: Vec<String> = active_bindings
            .iter()
            .map(|binding| {
                format!(
                    "{}:{}:{}:{}",
                    binding.member_id_hex,
                    binding.leaf_index,
                    binding.leaf_instance_id_hex,
                    binding.leaf_sig_key_hash_hex
                )
            })
            .collect();
        let bindings_json = serde_json::to_string(&binding_keys)
            .map_err(|error| StorageError::Serialization(error.to_string()))?;

        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            let tx = conn.savepoint().storage()?;
            let mut outcome = PushV2ReconcileOutcome::default();
            for table in ["group_push_tokens_v2", "group_push_token_tombstones_v2"] {
                let reactivated = tx
                    .execute_cached(
                        &format!(
                            "UPDATE {table}
                             SET inactive_since_epoch = NULL
                             WHERE group_id_hex = ?1
                               AND inactive_since_epoch IS NOT NULL
                               AND (member_id_hex || ':' || leaf_index || ':' ||
                                    leaf_instance_id_hex || ':' || leaf_sig_key_hash_hex) IN (
                                    SELECT value FROM json_each(?2)
                               )"
                        ),
                        params![group_id_hex.as_ref(), &bindings_json],
                    )
                    .storage()?;
                tx.execute_cached(
                    &format!(
                        "UPDATE {table}
                         SET inactive_since_epoch = ?2
                         WHERE group_id_hex = ?1
                           AND inactive_since_epoch IS NOT NULL
                           AND inactive_since_epoch > ?2"
                    ),
                    params![group_id_hex.as_ref(), current_epoch_i64],
                )
                .storage()?;
                let deactivated = tx
                    .execute_cached(
                        &format!(
                            "UPDATE {table}
                             SET inactive_since_epoch = ?2
                             WHERE group_id_hex = ?1
                               AND inactive_since_epoch IS NULL
                               AND (member_id_hex || ':' || leaf_index || ':' ||
                                    leaf_instance_id_hex || ':' || leaf_sig_key_hash_hex) NOT IN (
                                    SELECT value FROM json_each(?3)
                               )"
                        ),
                        params![group_id_hex.as_ref(), current_epoch_i64, &bindings_json],
                    )
                    .storage()?;
                let purged = if let Some(threshold) = purge_before_i64 {
                    tx.execute_cached(
                        &format!(
                            "DELETE FROM {table}
                             WHERE group_id_hex = ?1
                               AND inactive_since_epoch IS NOT NULL
                               AND inactive_since_epoch < ?2"
                        ),
                        params![group_id_hex.as_ref(), threshold],
                    )
                    .storage()?
                } else {
                    0
                };
                outcome.reactivated = outcome.reactivated.saturating_add(reactivated);
                outcome.deactivated = outcome.deactivated.saturating_add(deactivated);
                outcome.purged = outcome.purged.saturating_add(purged);
            }
            tx.commit().storage()?;
            Ok(outcome)
        })
    }
}

fn write_push_token(
    conn: &Connection,
    group_id_hex: &str,
    token: &AccountGroupPushToken,
) -> StorageResult<()> {
    conn.execute_cached(
        "INSERT INTO group_push_tokens (
                    group_id_hex, member_id_hex, leaf_index, platform, token_fingerprint,
                    server_pubkey_hex, relay_hint, encrypted_token, owner_ts, owner_sig,
                    record_digest, updated_at_ms
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(group_id_hex, member_id_hex, leaf_index, platform, server_pubkey_hex)
                 DO UPDATE SET
                    token_fingerprint = excluded.token_fingerprint,
                    relay_hint = excluded.relay_hint,
                    encrypted_token = excluded.encrypted_token,
                    owner_ts = excluded.owner_ts,
                    owner_sig = excluded.owner_sig,
                    record_digest = excluded.record_digest,
                    updated_at_ms = excluded.updated_at_ms",
        params![
            group_id_hex,
            &token.member_id_hex,
            i64::from(token.leaf_index),
            i64::from(token.platform),
            &token.token_fingerprint,
            &token.server_pubkey_hex,
            &token.relay_hint,
            &token.encrypted_token,
            token.owner_ts,
            &token.owner_sig,
            &token.record_digest,
            token.updated_at_ms,
        ],
    )
    .storage()?;
    Ok(())
}

fn group_push_token_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AccountGroupPushToken> {
    Ok(AccountGroupPushToken {
        group_id_hex: row.get(0)?,
        member_id_hex: row.get(1)?,
        leaf_index: i64_to_u32(row.get(2)?, 2)?,
        platform: i64_to_u8(row.get(3)?, 3)?,
        token_fingerprint: row.get(4)?,
        server_pubkey_hex: row.get(5)?,
        relay_hint: row.get(6)?,
        encrypted_token: row.get(7)?,
        owner_ts: row.get(8)?,
        owner_sig: row.get(9)?,
        record_digest: row.get(10)?,
        updated_at_ms: row.get(11)?,
    })
}

fn group_push_token_tombstone_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AccountGroupPushTokenTombstone> {
    let token_fingerprint: Option<String> = row.get(8)?;
    let owner_sig: Option<String> = row.get(9)?;
    Ok(AccountGroupPushTokenTombstone {
        group_id_hex: row.get(0)?,
        member_id_hex: row.get(1)?,
        leaf_index: i64_to_u32(row.get(2)?, 2)?,
        platform: i64_to_u8(row.get(3)?, 3)?,
        server_pubkey_hex: row.get(4)?,
        owner_ts: row.get(5)?,
        record_digest: row.get(6)?,
        created_at_ms: row.get(7)?,
        // The schema stores both or neither.
        removal_proof: token_fingerprint
            .zip(owner_sig)
            .map(
                |(token_fingerprint, owner_sig)| AccountPushTokenRemovalProof {
                    token_fingerprint,
                    owner_sig,
                },
            ),
    })
}

/// Identifies one push record key `(group, member, leaf, platform, server)`,
/// shared by the live `group_push_tokens` table and the tombstone table.
#[derive(Clone, Copy)]
struct PushTokenKey<'a> {
    group_id_hex: &'a str,
    member_id_hex: &'a str,
    leaf_index: u32,
    platform: u8,
    server_pubkey_hex: &'a str,
}

/// Compare the incoming (owner timestamp, record digest) against both kinds of record.
fn push_stamp_strictly_newer(
    incoming: (i64, &str),
    tombstone: Option<&(i64, String)>,
    live: Option<&(i64, String)>,
) -> bool {
    [tombstone, live]
        .into_iter()
        .flatten()
        .all(|(ts, digest)| incoming > (*ts, digest.as_str()))
}

impl PushTokenKey<'_> {
    fn params(self) -> impl rusqlite::Params {
        (
            self.group_id_hex,
            self.member_id_hex,
            self.leaf_index,
            self.platform,
            self.server_pubkey_hex,
        )
    }
}

fn read_push_token_stamp(
    tx: &rusqlite::Connection,
    key: PushTokenKey<'_>,
) -> StorageResult<Option<(i64, String)>> {
    tx.query_row_cached(
        "SELECT owner_ts, record_digest FROM group_push_tokens
         WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
           AND platform = ?4 AND server_pubkey_hex = ?5",
        key.params(),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .storage()
}

fn read_push_tombstone_stamp(
    tx: &rusqlite::Connection,
    key: PushTokenKey<'_>,
) -> StorageResult<Option<(i64, String)>> {
    tx.query_row_cached(
        "SELECT owner_ts, record_digest FROM group_push_token_tombstones
         WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
           AND platform = ?4 AND server_pubkey_hex = ?5",
        key.params(),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .storage()
}

fn delete_push_token(tx: &rusqlite::Connection, key: PushTokenKey<'_>) -> StorageResult<()> {
    tx.execute_cached(
        "DELETE FROM group_push_tokens
         WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
           AND platform = ?4 AND server_pubkey_hex = ?5",
        key.params(),
    )
    .storage()?;
    Ok(())
}

fn delete_push_tombstone(tx: &rusqlite::Connection, key: PushTokenKey<'_>) -> StorageResult<()> {
    tx.execute_cached(
        "DELETE FROM group_push_token_tombstones
         WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
           AND platform = ?4 AND server_pubkey_hex = ?5",
        key.params(),
    )
    .storage()?;
    Ok(())
}

#[derive(Clone, Copy)]
struct PushTokenV2Key<'a> {
    group_id_hex: &'a str,
    member_id_hex: &'a str,
    leaf_index: u32,
    leaf_instance_id_hex: &'a str,
    leaf_sig_key_hash_hex: &'a str,
    platform: u8,
    server_pubkey_hex: &'a str,
}

impl PushTokenV2Key<'_> {
    fn params(self) -> impl rusqlite::Params {
        (
            self.group_id_hex,
            self.member_id_hex,
            self.leaf_index,
            self.leaf_instance_id_hex,
            self.leaf_sig_key_hash_hex,
            self.platform,
            self.server_pubkey_hex,
        )
    }
}

fn push_v2_table(is_tombstone: bool) -> &'static str {
    if is_tombstone {
        "group_push_token_tombstones_v2"
    } else {
        "group_push_tokens_v2"
    }
}

fn read_push_v2_stamp(
    tx: &rusqlite::Connection,
    is_tombstone: bool,
    key: PushTokenV2Key<'_>,
) -> StorageResult<Option<(i64, String)>> {
    let table = push_v2_table(is_tombstone);
    tx.query_row_cached(
        &format!(
            "SELECT owner_ts, record_digest FROM {table}
             WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
               AND leaf_instance_id_hex = ?4 AND leaf_sig_key_hash_hex = ?5
               AND platform = ?6 AND server_pubkey_hex = ?7"
        ),
        key.params(),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .storage()
}

fn delete_push_v2_row(
    tx: &rusqlite::Connection,
    is_tombstone: bool,
    key: PushTokenV2Key<'_>,
) -> StorageResult<()> {
    let table = push_v2_table(is_tombstone);
    tx.execute_cached(
        &format!(
            "DELETE FROM {table}
             WHERE group_id_hex = ?1 AND member_id_hex = ?2 AND leaf_index = ?3
               AND leaf_instance_id_hex = ?4 AND leaf_sig_key_hash_hex = ?5
               AND platform = ?6 AND server_pubkey_hex = ?7"
        ),
        key.params(),
    )
    .storage()?;
    Ok(())
}

fn group_push_token_v2_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AccountGroupPushTokenV2> {
    let inactive: Option<i64> = row.get(14)?;
    Ok(AccountGroupPushTokenV2 {
        group_id_hex: row.get(0)?,
        member_id_hex: row.get(1)?,
        leaf_index: i64_to_u32(row.get(2)?, 2)?,
        leaf_instance_id_hex: row.get(3)?,
        leaf_sig_key_hash_hex: row.get(4)?,
        platform: i64_to_u8(row.get(5)?, 5)?,
        server_pubkey_hex: row.get(6)?,
        token_fingerprint: row.get(7)?,
        relay_hint: row.get(8)?,
        encrypted_token: row.get(9)?,
        owner_ts: i64_to_u64_col(row.get(10)?, 10)?,
        owner_sig: row.get(11)?,
        record_digest: row.get(12)?,
        updated_at_ms: row.get(13)?,
        inactive_since_epoch: optional_i64_to_u64_col(inactive, 14)?,
    })
}

fn group_push_token_tombstone_v2_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AccountGroupPushTokenTombstoneV2> {
    let inactive: Option<i64> = row.get(12)?;
    Ok(AccountGroupPushTokenTombstoneV2 {
        group_id_hex: row.get(0)?,
        member_id_hex: row.get(1)?,
        leaf_index: i64_to_u32(row.get(2)?, 2)?,
        leaf_instance_id_hex: row.get(3)?,
        leaf_sig_key_hash_hex: row.get(4)?,
        platform: i64_to_u8(row.get(5)?, 5)?,
        server_pubkey_hex: row.get(6)?,
        token_fingerprint: row.get(7)?,
        owner_ts: i64_to_u64_col(row.get(8)?, 8)?,
        owner_sig: row.get(9)?,
        record_digest: row.get(10)?,
        created_at_ms: row.get(11)?,
        inactive_since_epoch: optional_i64_to_u64_col(inactive, 12)?,
    })
}

fn i64_to_u64_col(value: i64, column: usize) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(column, Type::Integer, Box::new(err))
    })
}

fn optional_i64_to_u64_col(value: Option<i64>, column: usize) -> rusqlite::Result<Option<u64>> {
    value.map(|val| i64_to_u64_col(val, column)).transpose()
}
