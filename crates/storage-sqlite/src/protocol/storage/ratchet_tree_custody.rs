use crate::base::codec::{bool_i64, i64_to_u64, optional_u64_to_i64, u64_to_i64};
use crate::base::connection::CachedSql;
use crate::{SqliteAccountStorage, SqliteResultExt};
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeBlob, OutboundRatchetTreeBlobMetadata, OutboundRatchetTreeBlobState,
    RatchetTreeInviteCustodyRecord, RatchetTreeInviteCustodyState, RatchetTreeLocator,
};
use cgka_traits::storage::{RatchetTreeCustodyStorage, StorageError, StorageResult};
use cgka_traits::types::{EpochId, GroupId, MessageId};
use rusqlite::{OptionalExtension, Row, params};

fn locators_to_json(locators: &[RatchetTreeLocator]) -> StorageResult<String> {
    serde_json::to_string(locators)
        .map_err(|err| StorageError::Serialization(format!("invalid ratchet_tree locators: {err}")))
}

fn fixed_32(bytes: Vec<u8>, label: &str) -> StorageResult<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| StorageError::Serialization(format!("{label} must be 32 bytes")))
}

fn u32_from_i64(value: i64, label: &str) -> StorageResult<u32> {
    u32::try_from(value)
        .map_err(|_| StorageError::Serialization(format!("{label} out of u32 range: {value}")))
}

fn locators_from_json(json: String) -> StorageResult<Vec<RatchetTreeLocator>> {
    serde_json::from_str(&json)
        .map_err(|err| StorageError::Serialization(format!("invalid ratchet_tree locators: {err}")))
}

fn merge_unique_locators(
    primary: &[RatchetTreeLocator],
    secondary: &[RatchetTreeLocator],
) -> Vec<RatchetTreeLocator> {
    let mut merged = Vec::with_capacity(primary.len() + secondary.len());
    for locator in primary.iter().chain(secondary.iter()) {
        if !merged.contains(locator) {
            merged.push(locator.clone());
        }
    }
    merged
}

fn merge_locator_json(primary_json: String, secondary_json: String) -> StorageResult<String> {
    let primary = locators_from_json(primary_json)?;
    let secondary = locators_from_json(secondary_json)?;
    locators_to_json(&merge_unique_locators(&primary, &secondary))
}

fn map_blob_row(row: &Row<'_>) -> rusqlite::Result<StorageResult<OutboundRatchetTreeBlob>> {
    let sha_raw: Vec<u8> = row.get(0)?;
    let blob_size_i: i64 = row.get(1)?;
    let group_id: Vec<u8> = row.get(2)?;
    let source_epoch_i: i64 = row.get(3)?;
    let target_epoch_i: i64 = row.get(4)?;
    let origin_commit_id: Option<Vec<u8>> = row.get(5)?;
    let ciphertext: Vec<u8> = row.get(6)?;
    let secret_raw: Vec<u8> = row.get(7)?;
    let locators_json: String = row.get(8)?;
    let attempted_locators_json: String = row.get(9)?;
    let state_raw: String = row.get(10)?;
    let created_at_i: i64 = row.get(11)?;
    let uploaded_at_i: Option<i64> = row.get(12)?;
    let available_until_i: Option<i64> = row.get(13)?;
    let last_verified_at_i: Option<i64> = row.get(14)?;
    let repair_attempts_i: i64 = row.get(15)?;
    let delete_attempts_i: i64 = row.get(16)?;
    let next_retry_at_i: Option<i64> = row.get(17)?;
    let condemn_reason: Option<String> = row.get(18)?;

    Ok((|| {
        Ok(OutboundRatchetTreeBlob {
            blob_sha256: fixed_32(sha_raw, "blob_sha256")?,
            blob_size: u32_from_i64(blob_size_i, "blob_size")?,
            group_id: GroupId::new(group_id),
            source_epoch: EpochId(i64_to_u64(source_epoch_i)?),
            target_epoch: EpochId(i64_to_u64(target_epoch_i)?),
            origin_commit_id: origin_commit_id.map(MessageId::new),
            ciphertext,
            upload_secret_key: fixed_32(secret_raw, "upload_secret_key")?,
            locators: locators_from_json(locators_json)?,
            attempted_locators: locators_from_json(attempted_locators_json)?,
            state: OutboundRatchetTreeBlobState::parse(&state_raw)
                .map_err(|err| StorageError::Serialization(err.to_owned()))?,
            created_at: i64_to_u64(created_at_i)?,
            uploaded_at: uploaded_at_i.map(i64_to_u64).transpose()?,
            available_until: available_until_i.map(i64_to_u64).transpose()?,
            last_verified_at: last_verified_at_i.map(i64_to_u64).transpose()?,
            repair_attempts: u32_from_i64(repair_attempts_i, "repair_attempts")?,
            delete_attempts: u32_from_i64(delete_attempts_i, "delete_attempts")?,
            next_retry_at: next_retry_at_i.map(i64_to_u64).transpose()?,
            condemn_reason,
        })
    })())
}

fn map_blob_metadata_row(
    row: &Row<'_>,
) -> rusqlite::Result<StorageResult<OutboundRatchetTreeBlobMetadata>> {
    let sha_raw: Vec<u8> = row.get(0)?;
    let blob_size_i: i64 = row.get(1)?;
    let group_id: Vec<u8> = row.get(2)?;
    let source_epoch_i: i64 = row.get(3)?;
    let target_epoch_i: i64 = row.get(4)?;
    let origin_commit_id: Option<Vec<u8>> = row.get(5)?;
    let locators_json: String = row.get(6)?;
    let attempted_locators_json: String = row.get(7)?;
    let state_raw: String = row.get(8)?;
    let created_at_i: i64 = row.get(9)?;
    let uploaded_at_i: Option<i64> = row.get(10)?;
    let available_until_i: Option<i64> = row.get(11)?;
    let last_verified_at_i: Option<i64> = row.get(12)?;
    let repair_attempts_i: i64 = row.get(13)?;
    let delete_attempts_i: i64 = row.get(14)?;
    let next_retry_at_i: Option<i64> = row.get(15)?;
    let condemn_reason: Option<String> = row.get(16)?;

    Ok((|| {
        Ok(OutboundRatchetTreeBlobMetadata {
            blob_sha256: fixed_32(sha_raw, "blob_sha256")?,
            blob_size: u32_from_i64(blob_size_i, "blob_size")?,
            group_id: GroupId::new(group_id),
            source_epoch: EpochId(i64_to_u64(source_epoch_i)?),
            target_epoch: EpochId(i64_to_u64(target_epoch_i)?),
            origin_commit_id: origin_commit_id.map(MessageId::new),
            locators: locators_from_json(locators_json)?,
            attempted_locators: locators_from_json(attempted_locators_json)?,
            state: OutboundRatchetTreeBlobState::parse(&state_raw)
                .map_err(|err| StorageError::Serialization(err.to_owned()))?,
            created_at: i64_to_u64(created_at_i)?,
            uploaded_at: uploaded_at_i.map(i64_to_u64).transpose()?,
            available_until: available_until_i.map(i64_to_u64).transpose()?,
            last_verified_at: last_verified_at_i.map(i64_to_u64).transpose()?,
            repair_attempts: u32_from_i64(repair_attempts_i, "repair_attempts")?,
            delete_attempts: u32_from_i64(delete_attempts_i, "delete_attempts")?,
            next_retry_at: next_retry_at_i.map(i64_to_u64).transpose()?,
            condemn_reason,
        })
    })())
}

fn map_custody_row(
    row: &Row<'_>,
) -> rusqlite::Result<StorageResult<RatchetTreeInviteCustodyRecord>> {
    let custody_id: String = row.get(0)?;
    let group_id: Vec<u8> = row.get(1)?;
    let sha_raw: Vec<u8> = row.get(2)?;
    let invitee_identity: Vec<u8> = row.get(3)?;
    let kp_event_id: Vec<u8> = row.get(4)?;
    let commit_id: Option<Vec<u8>> = row.get(5)?;
    let target_epoch_i: i64 = row.get(6)?;
    let leaf_index_i: i64 = row.get(7)?;
    let leaf_signature_key: Vec<u8> = row.get(8)?;
    let is_own_device_i: i64 = row.get(9)?;
    let released_at_i: i64 = row.get(10)?;
    let available_until_i: i64 = row.get(11)?;
    let state_raw: String = row.get(12)?;
    let observed_at_i: i64 = row.get(13)?;

    Ok((|| {
        Ok(RatchetTreeInviteCustodyRecord {
            custody_id,
            group_id: GroupId::new(group_id),
            blob_sha256: fixed_32(sha_raw, "blob_sha256")?,
            invitee_identity,
            key_package_event_id: MessageId::new(kp_event_id),
            commit_id: commit_id.map(MessageId::new),
            target_epoch: EpochId(i64_to_u64(target_epoch_i)?),
            leaf_index: u32_from_i64(leaf_index_i, "leaf_index")?,
            leaf_signature_key,
            is_own_device: is_own_device_i != 0,
            released_at: i64_to_u64(released_at_i)?,
            available_until: i64_to_u64(available_until_i)?,
            state: RatchetTreeInviteCustodyState::parse(&state_raw)
                .map_err(|err| StorageError::Serialization(err.to_owned()))?,
            observed_at: i64_to_u64(observed_at_i)?,
        })
    })())
}

const BLOB_COLUMNS: &str = "blob_sha256, blob_size, group_id, source_epoch, target_epoch,
    origin_commit_id, ciphertext, upload_secret_key, locators_json, attempted_locators_json, state,
    created_at, uploaded_at, available_until, last_verified_at, repair_attempts, delete_attempts,
    next_retry_at, condemn_reason";

const BLOB_METADATA_COLUMNS: &str = "blob_sha256, blob_size, group_id, source_epoch, target_epoch,
    origin_commit_id, locators_json, attempted_locators_json, state, created_at, uploaded_at,
    available_until, last_verified_at, repair_attempts, delete_attempts, next_retry_at,
    condemn_reason";

const CUSTODY_COLUMNS: &str = "custody_id, group_id, blob_sha256, invitee_identity,
    key_package_event_id, commit_id, target_epoch, leaf_index, leaf_signature_key,
    is_own_device, released_at, available_until, state, observed_at";

fn query_filtered_rows<T>(
    conn: &rusqlite::Connection,
    table: &str,
    columns: &str,
    order_by: &str,
    group_id: Option<&GroupId>,
    state: Option<&str>,
    mapper: fn(&Row<'_>) -> rusqlite::Result<StorageResult<T>>,
) -> StorageResult<Vec<T>> {
    let sql = match (group_id, state) {
        (Some(_), Some(_)) => {
            format!(
                "SELECT {columns} FROM {table} WHERE group_id = ?1 AND state = ?2 ORDER BY {order_by}"
            )
        }
        (Some(_), None) => {
            format!("SELECT {columns} FROM {table} WHERE group_id = ?1 ORDER BY {order_by}")
        }
        (None, Some(_)) => {
            format!("SELECT {columns} FROM {table} WHERE state = ?1 ORDER BY {order_by}")
        }
        (None, None) => {
            format!("SELECT {columns} FROM {table} ORDER BY {order_by}")
        }
    };
    let mut stmt = conn.prepare_cached(&sql).storage()?;
    let rows = match (group_id, state) {
        (Some(gid), Some(st)) => stmt.query_map(params![gid.as_slice(), st], mapper),
        (Some(gid), None) => stmt.query_map(params![gid.as_slice()], mapper),
        (None, Some(st)) => stmt.query_map(params![st], mapper),
        (None, None) => stmt.query_map([], mapper),
    }
    .storage()?
    .collect::<rusqlite::Result<Vec<_>>>()
    .storage()?;
    rows.into_iter().collect()
}

/// Condemn unreleased (`pending_upload` / `uploaded`) outbound blobs for
/// `group_id` inside an existing transaction, merging any `attempted_locators`
/// into `locators_json`, clearing `ciphertext`, retaining `upload_secret_key`
/// for remote Blossom DELETE, and clearing invite custody rows. `Released`
/// blobs remain live until their `available_until` deadline (`R8`).
pub(crate) fn condemn_group_blobs_tx(
    tx: &rusqlite::Connection,
    group_id: &[u8],
    reason: &str,
    now: u64,
) -> StorageResult<()> {
    let now_i = u64_to_i64(now)?;
    let candidates = {
        let mut stmt = tx
            .prepare_cached(
                "SELECT blob_sha256, locators_json, attempted_locators_json
                 FROM cgka_outbound_ratchet_tree_blobs
                 WHERE group_id = ?1 AND state IN ('pending_upload', 'uploaded')",
            )
            .storage()?;
        stmt.query_map(params![group_id], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .storage()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .storage()?
    };
    for (blob_sha256, locators_json, attempted_json) in candidates {
        let merged_json = merge_locator_json(locators_json, attempted_json)?;
        tx.execute_cached(
            "UPDATE cgka_outbound_ratchet_tree_blobs
             SET state = 'condemned',
                 ciphertext = X'',
                 locators_json = ?2,
                 attempted_locators_json = '[]',
                 condemn_reason = COALESCE(condemn_reason, ?3),
                 next_retry_at = ?4
             WHERE blob_sha256 = ?1",
            params![blob_sha256.as_slice(), merged_json, reason, now_i],
        )
        .storage()?;
    }
    tx.execute_cached(
        "DELETE FROM cgka_ratchet_tree_invite_custody WHERE group_id = ?1",
        params![group_id],
    )
    .storage()?;
    Ok(())
}

impl RatchetTreeCustodyStorage for SqliteAccountStorage {
    fn put_outbound_ratchet_tree_blob(&self, blob: &OutboundRatchetTreeBlob) -> StorageResult<()> {
        let locators_json = locators_to_json(&blob.locators)?;
        let attempted_locators_json = locators_to_json(&blob.attempted_locators)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                "INSERT OR REPLACE INTO cgka_outbound_ratchet_tree_blobs (
                    blob_sha256, blob_size, group_id, source_epoch, target_epoch,
                    origin_commit_id, ciphertext, upload_secret_key, locators_json,
                    attempted_locators_json, state, created_at, uploaded_at, available_until,
                    last_verified_at, repair_attempts, delete_attempts, next_retry_at,
                    condemn_reason
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                params![
                    blob.blob_sha256.as_slice(),
                    i64::from(blob.blob_size),
                    blob.group_id.as_slice(),
                    u64_to_i64(blob.source_epoch.0)?,
                    u64_to_i64(blob.target_epoch.0)?,
                    blob.origin_commit_id.as_ref().map(MessageId::as_slice),
                    blob.ciphertext.as_slice(),
                    blob.upload_secret_key.as_slice(),
                    locators_json,
                    attempted_locators_json,
                    blob.state.as_str(),
                    u64_to_i64(blob.created_at)?,
                    optional_u64_to_i64(blob.uploaded_at)?,
                    optional_u64_to_i64(blob.available_until)?,
                    optional_u64_to_i64(blob.last_verified_at)?,
                    i64::from(blob.repair_attempts),
                    i64::from(blob.delete_attempts),
                    optional_u64_to_i64(blob.next_retry_at)?,
                    blob.condemn_reason.as_deref(),
                ],
            )
            .storage()?;
            Ok(())
        })
    }

    fn get_outbound_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
    ) -> StorageResult<Option<OutboundRatchetTreeBlob>> {
        let conn = self.lock()?;
        conn.query_row_cached(
            &format!(
                "SELECT {BLOB_COLUMNS} FROM cgka_outbound_ratchet_tree_blobs WHERE blob_sha256 = ?1"
            ),
            params![blob_sha256.as_slice()],
            map_blob_row,
        )
        .optional()
        .storage()?
        .transpose()
    }

    fn find_outbound_ratchet_tree_blob_by_commit(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> StorageResult<Option<OutboundRatchetTreeBlob>> {
        let conn = self.lock()?;
        conn.query_row_cached(
            &format!(
                "SELECT {BLOB_COLUMNS} FROM cgka_outbound_ratchet_tree_blobs
                 WHERE group_id = ?1 AND origin_commit_id = ?2
                 ORDER BY created_at DESC LIMIT 1"
            ),
            params![group_id.as_slice(), commit_id.as_slice()],
            map_blob_row,
        )
        .optional()
        .storage()?
        .transpose()
    }

    fn list_outbound_ratchet_tree_blobs(
        &self,
        group_id: Option<&GroupId>,
        state: Option<OutboundRatchetTreeBlobState>,
    ) -> StorageResult<Vec<OutboundRatchetTreeBlob>> {
        let conn = self.lock()?;
        query_filtered_rows(
            &conn,
            "cgka_outbound_ratchet_tree_blobs",
            BLOB_COLUMNS,
            "created_at ASC, blob_sha256 ASC",
            group_id,
            state.as_ref().map(OutboundRatchetTreeBlobState::as_str),
            map_blob_row,
        )
    }

    fn list_outbound_ratchet_tree_blob_metadata(
        &self,
        group_id: Option<&GroupId>,
        state: Option<OutboundRatchetTreeBlobState>,
    ) -> StorageResult<Vec<OutboundRatchetTreeBlobMetadata>> {
        let conn = self.lock()?;
        query_filtered_rows(
            &conn,
            "cgka_outbound_ratchet_tree_blobs",
            BLOB_METADATA_COLUMNS,
            "created_at ASC, blob_sha256 ASC",
            group_id,
            state.as_ref().map(OutboundRatchetTreeBlobState::as_str),
            map_blob_metadata_row,
        )
    }

    fn record_ratchet_tree_blob_attempted_locators(
        &self,
        blob_sha256: &[u8; 32],
        attempted_locators: &[RatchetTreeLocator],
    ) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let existing: Option<(String, String)> = conn
                .query_row_cached(
                    "SELECT state, attempted_locators_json
                     FROM cgka_outbound_ratchet_tree_blobs
                     WHERE blob_sha256 = ?1",
                    params![blob_sha256.as_slice()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .storage()?;
            let Some((state, attempted_json)) = existing else {
                return Err(StorageError::NotFound);
            };
            if state == OutboundRatchetTreeBlobState::Condemned.as_str() {
                return Err(StorageError::Backend(
                    "cannot record attempted locators on condemned ratchet_tree blob".into(),
                ));
            }
            let current = locators_from_json(attempted_json)?;
            let merged = merge_unique_locators(&current, attempted_locators);
            let merged_json = locators_to_json(&merged)?;
            conn.execute_cached(
                "UPDATE cgka_outbound_ratchet_tree_blobs
                 SET attempted_locators_json = ?2
                 WHERE blob_sha256 = ?1",
                params![blob_sha256.as_slice(), merged_json],
            )
            .storage()?;
            Ok(())
        })
    }

    fn attach_ratchet_tree_blob_locators(
        &self,
        blob_sha256: &[u8; 32],
        locators: &[RatchetTreeLocator],
        uploaded_at: u64,
    ) -> StorageResult<()> {
        if locators.is_empty() {
            return Err(StorageError::Backend(
                "cannot mark outbound ratchet_tree blob uploaded with zero locators".into(),
            ));
        }
        let locators_json = locators_to_json(locators)?;
        let uploaded_at_i = u64_to_i64(uploaded_at)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let state: Option<String> = conn
                .query_row_cached(
                    "SELECT state FROM cgka_outbound_ratchet_tree_blobs WHERE blob_sha256 = ?1",
                    params![blob_sha256.as_slice()],
                    |row| row.get(0),
                )
                .optional()
                .storage()?;
            let Some(state) = state else {
                return Err(StorageError::NotFound);
            };
            if state == OutboundRatchetTreeBlobState::Condemned.as_str() {
                return Err(StorageError::Backend(
                    "cannot attach locators to condemned ratchet_tree blob".into(),
                ));
            }
            conn.execute_cached(
                "UPDATE cgka_outbound_ratchet_tree_blobs
                 SET locators_json = ?2,
                     uploaded_at = COALESCE(uploaded_at, ?3),
                     state = CASE WHEN state = 'pending_upload' THEN 'uploaded' ELSE state END
                 WHERE blob_sha256 = ?1",
                params![blob_sha256.as_slice(), locators_json, uploaded_at_i],
            )
            .storage()?;
            Ok(())
        })
    }

    fn release_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
        released_at: u64,
        available_until: u64,
    ) -> StorageResult<()> {
        let released_at_i = u64_to_i64(released_at)?;
        let available_until_i = u64_to_i64(available_until)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let state: Option<String> = conn
                .query_row_cached(
                    "SELECT state FROM cgka_outbound_ratchet_tree_blobs WHERE blob_sha256 = ?1",
                    params![blob_sha256.as_slice()],
                    |row| row.get(0),
                )
                .optional()
                .storage()?;
            let Some(state) = state else {
                return Err(StorageError::NotFound);
            };
            if state == OutboundRatchetTreeBlobState::Condemned.as_str() {
                return Err(StorageError::Backend(
                    "cannot release condemned ratchet_tree blob".into(),
                ));
            }
            conn.execute_cached(
                "UPDATE cgka_outbound_ratchet_tree_blobs
                 SET state = 'released',
                     available_until = MAX(COALESCE(available_until, 0), ?2)
                 WHERE blob_sha256 = ?1",
                params![blob_sha256.as_slice(), available_until_i],
            )
            .storage()?;
            conn.execute_cached(
                "UPDATE cgka_ratchet_tree_invite_custody
                 SET state = 'active',
                     released_at = ?2,
                     available_until = ?3,
                     observed_at = ?2
                 WHERE blob_sha256 = ?1 AND state = 'unreleased'",
                params![blob_sha256.as_slice(), released_at_i, available_until_i],
            )
            .storage()?;
            Ok(())
        })
    }

    fn record_ratchet_tree_blob_verification(
        &self,
        blob_sha256: &[u8; 32],
        verified_at: u64,
    ) -> StorageResult<()> {
        let verified_at_i = u64_to_i64(verified_at)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let changed = conn
                .execute_cached(
                    "UPDATE cgka_outbound_ratchet_tree_blobs
                     SET last_verified_at = ?2,
                         repair_attempts = 0,
                         next_retry_at = NULL
                     WHERE blob_sha256 = ?1",
                    params![blob_sha256.as_slice(), verified_at_i],
                )
                .storage()?;
            if changed == 0 {
                return Err(StorageError::NotFound);
            }
            Ok(())
        })
    }

    fn schedule_ratchet_tree_blob_retry(
        &self,
        blob_sha256: &[u8; 32],
        repair_attempts: u32,
        next_retry_at: u64,
    ) -> StorageResult<()> {
        let next_retry_i = u64_to_i64(next_retry_at)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let changed = conn
                .execute_cached(
                    "UPDATE cgka_outbound_ratchet_tree_blobs
                     SET repair_attempts = ?2,
                         next_retry_at = ?3
                     WHERE blob_sha256 = ?1",
                    params![
                        blob_sha256.as_slice(),
                        i64::from(repair_attempts),
                        next_retry_i
                    ],
                )
                .storage()?;
            if changed == 0 {
                return Err(StorageError::NotFound);
            }
            Ok(())
        })
    }

    fn condemn_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
        reason: &str,
        cancel_active_custody: bool,
        now: u64,
    ) -> StorageResult<()> {
        let now_i = u64_to_i64(now)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let existing: Option<(String, String, String)> = conn
                .query_row_cached(
                    "SELECT state, locators_json, attempted_locators_json
                     FROM cgka_outbound_ratchet_tree_blobs
                     WHERE blob_sha256 = ?1",
                    params![blob_sha256.as_slice()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .storage()?;
            let Some((_state, locators_json, attempted_json)) = existing else {
                return Err(StorageError::NotFound);
            };
            let merged_locators_json = merge_locator_json(locators_json, attempted_json)?;
            conn.execute_cached(
                "UPDATE cgka_outbound_ratchet_tree_blobs
                 SET state = 'condemned',
                     ciphertext = X'',
                     locators_json = ?2,
                     attempted_locators_json = '[]',
                     condemn_reason = COALESCE(condemn_reason, ?3),
                     next_retry_at = CASE WHEN state = 'condemned' THEN next_retry_at ELSE NULL END
                 WHERE blob_sha256 = ?1",
                params![blob_sha256.as_slice(), merged_locators_json, reason],
            )
            .storage()?;
            let custody_sql = if cancel_active_custody {
                "UPDATE cgka_ratchet_tree_invite_custody
                 SET state = 'removed_or_replaced',
                     observed_at = ?2
                 WHERE blob_sha256 = ?1 AND state IN ('unreleased', 'active')"
            } else {
                "UPDATE cgka_ratchet_tree_invite_custody
                 SET state = 'removed_or_replaced',
                     observed_at = ?2
                 WHERE blob_sha256 = ?1 AND state = 'unreleased'"
            };
            conn.execute_cached(custody_sql, params![blob_sha256.as_slice(), now_i])
                .storage()?;
            Ok(())
        })
    }

    fn update_ratchet_tree_blob_delete_progress(
        &self,
        blob_sha256: &[u8; 32],
        remaining_locators: &[RatchetTreeLocator],
        delete_attempts: u32,
        next_retry_at: Option<u64>,
    ) -> StorageResult<()> {
        let locators_json = locators_to_json(remaining_locators)?;
        let next_retry_i = optional_u64_to_i64(next_retry_at)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let changed = conn
                .execute_cached(
                    "UPDATE cgka_outbound_ratchet_tree_blobs
                     SET locators_json = ?2,
                         delete_attempts = ?3,
                         next_retry_at = ?4
                     WHERE blob_sha256 = ?1",
                    params![
                        blob_sha256.as_slice(),
                        locators_json,
                        i64::from(delete_attempts),
                        next_retry_i,
                    ],
                )
                .storage()?;
            if changed == 0 {
                return Err(StorageError::NotFound);
            }
            Ok(())
        })
    }

    fn delete_outbound_ratchet_tree_blob(&self, blob_sha256: &[u8; 32]) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                "DELETE FROM cgka_outbound_ratchet_tree_blobs WHERE blob_sha256 = ?1",
                params![blob_sha256.as_slice()],
            )
            .storage()?;
            Ok(())
        })
    }

    fn put_ratchet_tree_invite_custody(
        &self,
        records: &[RatchetTreeInviteCustodyRecord],
    ) -> StorageResult<()> {
        if records.is_empty() {
            return Ok(());
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut stmt = conn
                .prepare_cached(
                    "INSERT OR REPLACE INTO cgka_ratchet_tree_invite_custody (
                        custody_id, group_id, blob_sha256, invitee_identity,
                        key_package_event_id, commit_id, target_epoch, leaf_index,
                        leaf_signature_key, is_own_device, released_at, available_until,
                        state, observed_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                )
                .storage()?;
            for record in records {
                stmt.execute(params![
                    record.custody_id.as_str(),
                    record.group_id.as_slice(),
                    record.blob_sha256.as_slice(),
                    record.invitee_identity.as_slice(),
                    record.key_package_event_id.as_slice(),
                    record.commit_id.as_ref().map(MessageId::as_slice),
                    u64_to_i64(record.target_epoch.0)?,
                    i64::from(record.leaf_index),
                    record.leaf_signature_key.as_slice(),
                    bool_i64(record.is_own_device),
                    u64_to_i64(record.released_at)?,
                    u64_to_i64(record.available_until)?,
                    record.state.as_str(),
                    u64_to_i64(record.observed_at)?,
                ])
                .storage()?;
            }
            Ok(())
        })
    }

    fn get_ratchet_tree_invite_custody(
        &self,
        custody_id: &str,
    ) -> StorageResult<Option<RatchetTreeInviteCustodyRecord>> {
        let conn = self.lock()?;
        conn.query_row_cached(
            &format!(
                "SELECT {CUSTODY_COLUMNS} FROM cgka_ratchet_tree_invite_custody WHERE custody_id = ?1"
            ),
            params![custody_id],
            map_custody_row,
        )
        .optional()
        .storage()?
        .transpose()
    }

    fn list_ratchet_tree_invite_custody(
        &self,
        group_id: Option<&GroupId>,
        state: Option<RatchetTreeInviteCustodyState>,
    ) -> StorageResult<Vec<RatchetTreeInviteCustodyRecord>> {
        let conn = self.lock()?;
        query_filtered_rows(
            &conn,
            "cgka_ratchet_tree_invite_custody",
            CUSTODY_COLUMNS,
            "available_until ASC, custody_id ASC",
            group_id,
            state.as_ref().map(RatchetTreeInviteCustodyState::as_str),
            map_custody_row,
        )
    }

    fn update_ratchet_tree_invite_custody_state(
        &self,
        custody_id: &str,
        state: RatchetTreeInviteCustodyState,
        observed_at: u64,
    ) -> StorageResult<()> {
        let observed_at_i = u64_to_i64(observed_at)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let changed = conn
                .execute_cached(
                    "UPDATE cgka_ratchet_tree_invite_custody
                     SET state = ?2,
                         observed_at = ?3
                     WHERE custody_id = ?1",
                    params![custody_id, state.as_str(), observed_at_i],
                )
                .storage()?;
            if changed == 0 {
                return Err(StorageError::NotFound);
            }
            Ok(())
        })
    }

    fn dismiss_expired_ratchet_tree_invite_custody(
        &self,
        custody_id: &str,
        observed_at: u64,
    ) -> StorageResult<()> {
        let observed_at_i = u64_to_i64(observed_at)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let changed = conn
                .execute_cached(
                    "UPDATE cgka_ratchet_tree_invite_custody
                     SET state = 'dismissed',
                         observed_at = ?2
                     WHERE custody_id = ?1 AND state = 'expired'",
                    params![custody_id, observed_at_i],
                )
                .storage()?;
            if changed == 0 {
                return Err(StorageError::NotFound);
            }
            Ok(())
        })
    }

    fn condemn_group_ratchet_tree_blobs(
        &self,
        group_id: &GroupId,
        reason: &str,
        now: u64,
    ) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            condemn_group_blobs_tx(&conn, group_id.as_slice(), reason, now)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;

    fn sample_blob(sha: u8) -> OutboundRatchetTreeBlob {
        OutboundRatchetTreeBlob {
            blob_sha256: [sha; 32],
            blob_size: 128,
            group_id: GroupId::new([1u8; 16]),
            source_epoch: EpochId(3),
            target_epoch: EpochId(4),
            origin_commit_id: Some(MessageId::new([0x22; 32])),
            ciphertext: vec![0xaa; 128],
            upload_secret_key: [0x55; 32],
            locators: Vec::new(),
            attempted_locators: Vec::new(),
            state: OutboundRatchetTreeBlobState::PendingUpload,
            created_at: 1_700_000_000,
            uploaded_at: None,
            available_until: None,
            last_verified_at: None,
            repair_attempts: 0,
            delete_attempts: 0,
            next_retry_at: None,
            condemn_reason: None,
        }
    }

    fn sample_custody(
        sha: u8,
        id: &str,
        state: RatchetTreeInviteCustodyState,
    ) -> RatchetTreeInviteCustodyRecord {
        RatchetTreeInviteCustodyRecord {
            custody_id: id.to_owned(),
            group_id: GroupId::new([1u8; 16]),
            blob_sha256: [sha; 32],
            invitee_identity: vec![0x77; 32],
            key_package_event_id: MessageId::new([0x88; 32]),
            commit_id: Some(MessageId::new([0x22; 32])),
            target_epoch: EpochId(4),
            leaf_index: 5,
            leaf_signature_key: vec![0x99; 32],
            is_own_device: false,
            released_at: 0,
            available_until: 0,
            state,
            observed_at: 1_700_000_000,
        }
    }

    #[test]
    fn blob_and_custody_lifecycle_roundtrips_and_enforces_latest_deadline() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let blob = sample_blob(0x31);
        store.put_outbound_ratchet_tree_blob(&blob).unwrap();
        store
            .put_ratchet_tree_invite_custody(&[sample_custody(
                0x31,
                "c1",
                RatchetTreeInviteCustodyState::Unreleased,
            )])
            .unwrap();

        let loc =
            RatchetTreeLocator::canonical_blossom_v1("https://b1.example", &[0x31; 32]).unwrap();
        let attempted_only =
            RatchetTreeLocator::canonical_blossom_v1("https://b2.example", &[0x31; 32]).unwrap();
        store
            .record_ratchet_tree_blob_attempted_locators(
                &[0x31; 32],
                &[loc.clone(), attempted_only.clone()],
            )
            .unwrap();
        let pre_attach = store
            .get_outbound_ratchet_tree_blob(&[0x31; 32])
            .unwrap()
            .unwrap();
        assert!(pre_attach.locators.is_empty());
        assert_eq!(
            pre_attach.attempted_locators,
            vec![loc.clone(), attempted_only.clone()]
        );

        store
            .attach_ratchet_tree_blob_locators(
                &[0x31; 32],
                std::slice::from_ref(&loc),
                1_700_000_010,
            )
            .unwrap();
        let uploaded = store
            .get_outbound_ratchet_tree_blob(&[0x31; 32])
            .unwrap()
            .unwrap();
        assert_eq!(uploaded.state, OutboundRatchetTreeBlobState::Uploaded);
        assert_eq!(uploaded.locators, vec![loc.clone()]);

        // First release at T+20 with deadline D1; second release keeps MAX deadline.
        store
            .release_ratchet_tree_blob(&[0x31; 32], 1_700_000_020, 1_702_592_020)
            .unwrap();
        store
            .release_ratchet_tree_blob(&[0x31; 32], 1_700_000_025, 1_702_592_000)
            .unwrap();
        let released = store
            .get_outbound_ratchet_tree_blob(&[0x31; 32])
            .unwrap()
            .unwrap();
        assert_eq!(released.state, OutboundRatchetTreeBlobState::Released);
        assert_eq!(released.available_until, Some(1_702_592_020));

        // Failed repair checks persist incremented repair_attempts; verification resets it.
        store
            .schedule_ratchet_tree_blob_retry(&[0x31; 32], 1, 1_700_000_040)
            .unwrap();
        store
            .schedule_ratchet_tree_blob_retry(&[0x31; 32], 2, 1_700_000_070)
            .unwrap();
        let metas = store
            .list_outbound_ratchet_tree_blob_metadata(
                None,
                Some(OutboundRatchetTreeBlobState::Released),
            )
            .unwrap();
        assert_eq!(metas.len(), 1);
        assert_eq!(metas[0].repair_attempts, 2);
        assert_eq!(metas[0].next_retry_at, Some(1_700_000_070));

        store
            .record_ratchet_tree_blob_verification(&[0x31; 32], 1_700_000_080)
            .unwrap();
        let verified = store
            .get_outbound_ratchet_tree_blob(&[0x31; 32])
            .unwrap()
            .unwrap();
        assert_eq!(verified.repair_attempts, 0);
        assert_eq!(verified.next_retry_at, None);

        let custody = store
            .list_ratchet_tree_invite_custody(Some(&blob.group_id), None)
            .unwrap();
        assert_eq!(custody.len(), 1);
        assert_eq!(custody[0].state, RatchetTreeInviteCustodyState::Active);
        assert_eq!(custody[0].available_until, 1_702_592_020);
        assert!(matches!(
            store.dismiss_expired_ratchet_tree_invite_custody("c1", 1_700_000_090),
            Err(StorageError::NotFound)
        ));

        // Condemn merges attempted locators into locators, clears ciphertext, keeps delete key,
        // and leaves Active custody intact so R12 can promote it to Expired.
        store
            .condemn_ratchet_tree_blob(&[0x31; 32], "expired", false, 1_702_592_030)
            .unwrap();
        let condemned = store
            .get_outbound_ratchet_tree_blob(&[0x31; 32])
            .unwrap()
            .unwrap();
        assert_eq!(condemned.state, OutboundRatchetTreeBlobState::Condemned);
        assert!(condemned.ciphertext.is_empty());
        assert_eq!(condemned.upload_secret_key, [0x55; 32]);
        assert_eq!(condemned.locators, vec![loc, attempted_only]);
        assert!(condemned.attempted_locators.is_empty());

        store
            .update_ratchet_tree_invite_custody_state(
                "c1",
                RatchetTreeInviteCustodyState::Expired,
                1_702_592_035,
            )
            .unwrap();
        store
            .dismiss_expired_ratchet_tree_invite_custody("c1", 1_702_592_040)
            .unwrap();
        let dismissed = store
            .get_ratchet_tree_invite_custody("c1")
            .unwrap()
            .unwrap();
        assert_eq!(dismissed.state, RatchetTreeInviteCustodyState::Dismissed);
    }

    #[test]
    fn group_wipe_condemns_blobs_preserving_delete_keys_and_clears_custody() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mut unreleased = sample_blob(0x43);
        let attempted =
            RatchetTreeLocator::canonical_blossom_v1("https://b1.example", &[0x43; 32]).unwrap();
        unreleased.attempted_locators = vec![attempted.clone()];
        store.put_outbound_ratchet_tree_blob(&unreleased).unwrap();

        let mut released = sample_blob(0x44);
        let loc =
            RatchetTreeLocator::canonical_blossom_v1("https://b1.example", &[0x44; 32]).unwrap();
        released.locators = vec![loc.clone()];
        released.state = OutboundRatchetTreeBlobState::Released;
        released.available_until = Some(1_702_592_000);
        store.put_outbound_ratchet_tree_blob(&released).unwrap();
        store
            .put_ratchet_tree_invite_custody(&[sample_custody(
                0x44,
                "c2",
                RatchetTreeInviteCustodyState::Expired,
            )])
            .unwrap();

        store
            .condemn_group_ratchet_tree_blobs(&released.group_id, "group_wiped", 1_700_000_500)
            .unwrap();
        let condemned = store
            .get_outbound_ratchet_tree_blob(&[0x43; 32])
            .unwrap()
            .unwrap();
        assert_eq!(condemned.state, OutboundRatchetTreeBlobState::Condemned);
        assert!(condemned.ciphertext.is_empty());
        assert_eq!(condemned.locators, vec![attempted]);
        assert!(condemned.attempted_locators.is_empty());

        // Released blobs retain their 30-day R8 custody even across group forget/wipe.
        let still_released = store
            .get_outbound_ratchet_tree_blob(&[0x44; 32])
            .unwrap()
            .unwrap();
        assert_eq!(still_released.state, OutboundRatchetTreeBlobState::Released);
        assert_eq!(still_released.locators, vec![loc]);
        assert!(
            store
                .list_ratchet_tree_invite_custody(Some(&released.group_id), None)
                .unwrap()
                .is_empty()
        );
    }
}
