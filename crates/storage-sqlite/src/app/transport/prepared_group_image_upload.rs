#[cfg(test)]
use crate::SqliteAccountStorage;
use crate::base::connection::{CachedSql, canonical_group_id_hex};
use std::fmt;

use crate::{SqliteAppStorage, SqliteResultExt, i64_to_u64, u64_to_i64};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{OptionalExtension, params};

pub const MAX_ACTIVE_PREPARED_GROUP_IMAGE_UPLOADS: usize = 16;
pub const MAX_CONSUMED_PREPARED_GROUP_IMAGE_UPLOADS: usize = 128;
pub const ACTIVE_PREPARED_GROUP_IMAGE_UPLOAD_TTL_SECONDS: u64 = 7 * 24 * 60 * 60;
pub const CONSUMED_PREPARED_GROUP_IMAGE_UPLOAD_TTL_SECONDS: u64 = 30 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreparedGroupImageUploadState {
    Staged,
    Uploaded,
    Failed,
    Consumed,
}

impl PreparedGroupImageUploadState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Uploaded => "uploaded",
            Self::Failed => "failed",
            Self::Consumed => "consumed",
        }
    }

    fn from_storage(value: &str) -> StorageResult<Self> {
        match value {
            "staged" => Ok(Self::Staged),
            "uploaded" => Ok(Self::Uploaded),
            "failed" => Ok(Self::Failed),
            "consumed" => Ok(Self::Consumed),
            _ => Err(StorageError::Serialization(format!(
                "invalid prepared group image upload state: {value}"
            ))),
        }
    }
}

/// SQLCipher-protected staged founding-image upload.
///
/// `component_data` contains the MLS-protected image component fields and
/// `upload_secret` is Blossom authorization key material. Keep both redacted
/// from diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedGroupImageUploadRecord {
    pub upload_id: String,
    pub state: PreparedGroupImageUploadState,
    pub component_data: Vec<u8>,
    pub encrypted_blob: Option<Vec<u8>>,
    pub upload_secret: Option<Vec<u8>>,
    pub group_id_hex: Option<String>,
    pub member_outcomes_json: Option<String>,
    pub attempt_count: u32,
    pub last_error_kind: Option<String>,
    pub recorded_at: u64,
    pub updated_at: u64,
}

impl fmt::Debug for PreparedGroupImageUploadRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedGroupImageUploadRecord")
            .field("upload_id", &self.upload_id)
            .field("state", &self.state)
            .field("component_data_len", &self.component_data.len())
            .field(
                "encrypted_blob_len",
                &self.encrypted_blob.as_ref().map(Vec::len),
            )
            .field("has_upload_secret", &self.upload_secret.is_some())
            .field("has_group_id", &self.group_id_hex.is_some())
            .field("attempt_count", &self.attempt_count)
            .field("last_error_kind", &self.last_error_kind)
            .field("recorded_at", &self.recorded_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl PreparedGroupImageUploadRecord {
    /// The record's status fields.
    pub fn status(&self) -> PreparedGroupImageUploadStatus {
        PreparedGroupImageUploadStatus {
            upload_id: self.upload_id.clone(),
            state: self.state,
            group_id_hex: self.group_id_hex.clone(),
            attempt_count: self.attempt_count,
            last_error_kind: self.last_error_kind.clone(),
            recorded_at: self.recorded_at,
            updated_at: self.updated_at,
        }
    }
}

/// A prepared upload's status fields: the record without its image
/// component, ciphertext and upload secret, so a status read loads none of
/// them.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedGroupImageUploadStatus {
    pub upload_id: String,
    pub state: PreparedGroupImageUploadState,
    pub group_id_hex: Option<String>,
    pub attempt_count: u32,
    pub last_error_kind: Option<String>,
    pub recorded_at: u64,
    pub updated_at: u64,
}

impl fmt::Debug for PreparedGroupImageUploadStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedGroupImageUploadStatus")
            .field("upload_id", &self.upload_id)
            .field("state", &self.state)
            .field("has_group_id", &self.group_id_hex.is_some())
            .field("attempt_count", &self.attempt_count)
            .field("last_error_kind", &self.last_error_kind)
            .field("recorded_at", &self.recorded_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl SqliteAppStorage {
    pub fn stage_prepared_group_image_upload(
        &self,
        record: &PreparedGroupImageUploadRecord,
    ) -> StorageResult<()> {
        if record.state != PreparedGroupImageUploadState::Staged
            || record.upload_id.is_empty()
            || record.component_data.is_empty()
            || record.group_id_hex.is_some()
            || record.member_outcomes_json.is_some()
            || !matches!(&record.encrypted_blob, Some(blob) if !blob.is_empty())
            || !matches!(&record.upload_secret, Some(secret) if secret.len() == 32)
            || record.attempt_count != 0
            || record.last_error_kind.is_some()
        {
            return Err(StorageError::Serialization(
                "new prepared group image upload must be an unbound staged record".into(),
            ));
        }
        self.with_write_tx(|tx| {
            let active_cutoff = record
                .updated_at
                .saturating_sub(ACTIVE_PREPARED_GROUP_IMAGE_UPLOAD_TTL_SECONDS);
            let consumed_cutoff = record
                .updated_at
                .saturating_sub(CONSUMED_PREPARED_GROUP_IMAGE_UPLOAD_TTL_SECONDS);
            tx.execute_cached(
                "DELETE FROM app_prepared_group_image_upload
                 WHERE (state != 'consumed' AND updated_at < ?1)
                    OR (state = 'consumed' AND updated_at < ?2)",
                params![u64_to_i64(active_cutoff)?, u64_to_i64(consumed_cutoff)?],
            )
            .storage()?;
            tx.execute_cached(
                "DELETE FROM app_prepared_group_image_upload
                 WHERE upload_id IN (
                     SELECT upload_id FROM app_prepared_group_image_upload
                     WHERE state = 'consumed'
                     ORDER BY updated_at DESC, upload_id DESC
                     LIMIT -1 OFFSET ?1
                 )",
                params![
                    i64::try_from(MAX_CONSUMED_PREPARED_GROUP_IMAGE_UPLOADS).map_err(|_| {
                        StorageError::Serialization("prepared image bound is invalid".into())
                    })?
                ],
            )
            .storage()?;
            let active_count: i64 = tx
                .query_row_cached(
                    "SELECT COUNT(*) FROM app_prepared_group_image_upload WHERE state != 'consumed'",
                    [],
                    |row| row.get(0),
                )
                .storage()?;
            if usize::try_from(active_count).unwrap_or(usize::MAX)
                >= MAX_ACTIVE_PREPARED_GROUP_IMAGE_UPLOADS
            {
                return Err(StorageError::Backend(format!(
                    "prepared group image upload capacity reached ({MAX_ACTIVE_PREPARED_GROUP_IMAGE_UPLOADS})"
                )));
            }
            tx.execute_cached(
                "INSERT INTO app_prepared_group_image_upload (
                        upload_id, state, component_data, encrypted_blob, upload_secret,
                        group_id_hex, attempt_count, last_error_kind, recorded_at, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, 0, NULL, ?6, ?7)",
                params![
                    record.upload_id,
                    record.state.as_str(),
                    record.component_data,
                    record.encrypted_blob,
                    record.upload_secret,
                    u64_to_i64(record.recorded_at)?,
                    u64_to_i64(record.updated_at)?,
                ],
            )
            .storage()?;
            Ok(())
        })
    }

    pub fn prepared_group_image_upload(
        &self,
        upload_id: &str,
    ) -> StorageResult<Option<PreparedGroupImageUploadRecord>> {
        let conn = self.lock()?;
        conn.query_row_cached(
            "SELECT upload_id, state, component_data, encrypted_blob, upload_secret,
                    group_id_hex, attempt_count, last_error_kind, recorded_at, updated_at, member_outcomes_json
             FROM app_prepared_group_image_upload
             WHERE upload_id = ?1",
            params![upload_id],
            prepared_group_image_upload_from_row,
        )
        .optional()
        .storage()?
        .map(try_from_raw_record)
        .transpose()
    }

    /// Every prepared upload's status, oldest first. It reads no image
    /// component, ciphertext or upload secret.
    pub fn list_prepared_group_image_upload_statuses(
        &self,
    ) -> StorageResult<Vec<PreparedGroupImageUploadStatus>> {
        Ok(self
            .list_prepared_group_image_upload_statuses_with_record_check()?
            .into_iter()
            .map(|(status, _)| status)
            .collect())
    }

    /// The status list, each status with whether
    /// [`Self::prepared_group_image_upload`] reads its record: the columns
    /// only that read decodes hold the types it decodes them as. One
    /// statement, so both come from one snapshot, and the check fails no
    /// row. It still reads no image component, ciphertext or upload secret:
    /// `typeof` reads a column's type, not its value.
    pub fn list_prepared_group_image_upload_statuses_with_record_check(
        &self,
    ) -> StorageResult<Vec<(PreparedGroupImageUploadStatus, bool)>> {
        let conn = self.lock()?;
        let mut statement = conn
            .prepare_cached(
                "SELECT upload_id, state, group_id_hex, attempt_count, last_error_kind,
                        recorded_at, updated_at,
                        typeof(component_data) = 'blob'
                            AND typeof(encrypted_blob) IN ('blob', 'null')
                            AND typeof(upload_secret) IN ('blob', 'null'),
                        member_outcomes_json
                 FROM app_prepared_group_image_upload
                 ORDER BY recorded_at, upload_id",
            )
            .storage()?;
        let rows = statement
            .query_map([], |row| {
                // As the record read decodes them (`RawPreparedGroupImageUpload`).
                let record_reads =
                    row.get::<_, bool>(7)? && row.get::<_, Option<String>>(8).is_ok();
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    record_reads,
                ))
            })
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        rows.into_iter()
            .map(
                |(
                    upload_id,
                    state,
                    group_id_hex,
                    attempts,
                    last_error_kind,
                    recorded,
                    updated,
                    record_reads,
                )| {
                    Ok((
                        PreparedGroupImageUploadStatus {
                            upload_id,
                            state: PreparedGroupImageUploadState::from_storage(&state)?,
                            group_id_hex,
                            attempt_count: attempt_count_from_storage(attempts)?,
                            last_error_kind,
                            recorded_at: i64_to_u64(recorded)?,
                            updated_at: i64_to_u64(updated)?,
                        },
                        record_reads,
                    ))
                },
            )
            .collect()
    }

    pub fn mark_prepared_group_image_upload_uploaded(
        &self,
        upload_id: &str,
        updated_at: u64,
    ) -> StorageResult<()> {
        let changed = self
            .lock()?
            .execute_cached(
                "UPDATE app_prepared_group_image_upload
                 SET state = 'uploaded', attempt_count = attempt_count + 1,
                     last_error_kind = NULL, updated_at = ?2
                 WHERE upload_id = ?1 AND state IN ('staged', 'failed')",
                params![upload_id, u64_to_i64(updated_at)?],
            )
            .storage()?;
        if changed == 0 && self.prepared_group_image_upload(upload_id)?.is_none() {
            return Err(StorageError::NotFound);
        }
        Ok(())
    }

    pub fn mark_prepared_group_image_upload_failed(
        &self,
        upload_id: &str,
        error_kind: &str,
        updated_at: u64,
    ) -> StorageResult<()> {
        let changed = self
            .lock()?
            .execute_cached(
                "UPDATE app_prepared_group_image_upload
                 SET state = 'failed', attempt_count = attempt_count + 1,
                     last_error_kind = ?2, updated_at = ?3
                 WHERE upload_id = ?1 AND state IN ('staged', 'failed')",
                params![upload_id, error_kind, u64_to_i64(updated_at)?],
            )
            .storage()?;
        if changed == 0 && self.prepared_group_image_upload(upload_id)?.is_none() {
            return Err(StorageError::NotFound);
        }
        Ok(())
    }

    /// Atomically replaces the pending component, ciphertext, and upload secret
    /// for a `staged` or `failed` prepared group image upload (used when
    /// sanitizing pre-upgrade staged records before resuming upload). Returns
    /// `Ok(true)` if updated, or `Ok(false)` if absent or already uploaded/consumed.
    pub fn replace_pending_prepared_group_image_payload(
        &self,
        upload_id: &str,
        component_data: &[u8],
        encrypted_blob: &[u8],
        upload_secret: &[u8],
        updated_at: u64,
    ) -> StorageResult<bool> {
        if upload_id.is_empty()
            || component_data.is_empty()
            || encrypted_blob.is_empty()
            || upload_secret.len() != 32
        {
            return Err(StorageError::Serialization(
                "prepared group image upload replacement payload is invalid".into(),
            ));
        }
        let changed = self
            .lock()?
            .execute_cached(
                "UPDATE app_prepared_group_image_upload
                 SET component_data = ?2, encrypted_blob = ?3,
                     upload_secret = ?4, updated_at = ?5
                 WHERE upload_id = ?1 AND state IN ('staged', 'failed')",
                params![
                    upload_id,
                    component_data,
                    encrypted_blob,
                    upload_secret,
                    u64_to_i64(updated_at)?,
                ],
            )
            .storage()?;
        Ok(changed > 0)
    }

    pub fn save_prepared_image_members(
        &self,
        upload_id: &str,
        member_outcomes_json: &str,
    ) -> StorageResult<()> {
        let changed = self
            .lock()?
            .execute_cached(
                "UPDATE app_prepared_group_image_upload SET member_outcomes_json = ?2
         WHERE upload_id = ?1 AND state = 'uploaded'",
                params![upload_id, member_outcomes_json],
            )
            .storage()?;
        if changed == 0 {
            return Err(StorageError::Backend(
                "prepared group image upload is not ready for member resolution".into(),
            ));
        }
        Ok(())
    }

    pub fn consume_prepared_group_image_upload(
        &self,
        upload_id: &str,
        group_id_hex: &str,
        updated_at: u64,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let group_id_hex = group_id_hex.as_ref();
        self.with_write_tx(|tx| {
            let changed = tx
                .execute_cached(
                    "UPDATE app_prepared_group_image_upload
                     SET state = 'consumed', group_id_hex = ?2,
                         component_data = X'', encrypted_blob = NULL,
                         upload_secret = NULL, updated_at = ?3
                     WHERE upload_id = ?1 AND state = 'uploaded'",
                    params![upload_id, group_id_hex, u64_to_i64(updated_at)?],
                )
                .storage()?;
            if changed == 0 {
                let raw = tx
                    .query_row_cached(
                        "SELECT upload_id, state, component_data, encrypted_blob, upload_secret,
                                group_id_hex, attempt_count, last_error_kind, recorded_at, updated_at, member_outcomes_json
                         FROM app_prepared_group_image_upload WHERE upload_id = ?1",
                        params![upload_id],
                        prepared_group_image_upload_from_row,
                    )
                    .optional()
                    .storage()?
                    .ok_or(StorageError::NotFound)?;
                let record = try_from_raw_record(raw)?;
                if record.state != PreparedGroupImageUploadState::Consumed
                    || record.group_id_hex.as_deref() != Some(group_id_hex)
                {
                    return Err(StorageError::Backend(
                        "prepared group image upload is not ready for consumption".into(),
                    ));
                }
            }
            tx.execute_cached(
                "DELETE FROM app_prepared_group_image_upload
                 WHERE upload_id IN (
                     SELECT upload_id FROM app_prepared_group_image_upload
                     WHERE state = 'consumed'
                     ORDER BY updated_at DESC, upload_id DESC
                     LIMIT -1 OFFSET ?1
                 )",
                params![
                    i64::try_from(MAX_CONSUMED_PREPARED_GROUP_IMAGE_UPLOADS).map_err(|_| {
                        StorageError::Serialization("prepared image bound is invalid".into())
                    })?
                ],
            )
            .storage()?;
            Ok(())
        })
    }
}

type RawPreparedGroupImageUpload = (
    String,
    String,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<String>,
    i64,
    Option<String>,
    i64,
    i64,
    Option<String>,
);

fn prepared_group_image_upload_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<RawPreparedGroupImageUpload> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
    ))
}

fn attempt_count_from_storage(value: i64) -> StorageResult<u32> {
    u32::try_from(value)
        .map_err(|_| StorageError::Serialization("invalid group image upload attempt count".into()))
}

fn try_from_raw_record(
    raw: RawPreparedGroupImageUpload,
) -> StorageResult<PreparedGroupImageUploadRecord> {
    Ok(PreparedGroupImageUploadRecord {
        upload_id: raw.0,
        state: PreparedGroupImageUploadState::from_storage(&raw.1)?,
        component_data: raw.2,
        encrypted_blob: raw.3,
        upload_secret: raw.4,
        group_id_hex: raw.5,
        member_outcomes_json: raw.10,
        attempt_count: attempt_count_from_storage(raw.6)?,
        last_error_kind: raw.7,
        recorded_at: i64_to_u64(raw.8)?,
        updated_at: i64_to_u64(raw.9)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn staged_record() -> PreparedGroupImageUploadRecord {
        PreparedGroupImageUploadRecord {
            upload_id: "upload-1".into(),
            state: PreparedGroupImageUploadState::Staged,
            component_data: vec![1, 2, 3],
            encrypted_blob: Some(vec![4, 5, 6]),
            upload_secret: Some(vec![7; 32]),
            group_id_hex: None,
            member_outcomes_json: None,
            attempt_count: 0,
            last_error_kind: None,
            recorded_at: 10,
            updated_at: 10,
        }
    }

    fn staged_record_with(upload_id: String, now: u64) -> PreparedGroupImageUploadRecord {
        PreparedGroupImageUploadRecord {
            upload_id,
            recorded_at: now,
            updated_at: now,
            ..staged_record()
        }
    }

    #[test]
    fn staged_upload_moves_through_failure_upload_and_consumption_and_drops_its_secrets() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .app_storage()
            .stage_prepared_group_image_upload(&staged_record())
            .unwrap();
        assert_eq!(
            store
                .app_storage()
                .prepared_group_image_upload("upload-1")
                .unwrap()
                .unwrap(),
            staged_record()
        );

        store
            .app_storage()
            .mark_prepared_group_image_upload_failed("upload-1", "blob_store", 11)
            .unwrap();
        let failed = store
            .app_storage()
            .prepared_group_image_upload("upload-1")
            .unwrap()
            .unwrap();
        assert_eq!(failed.state, PreparedGroupImageUploadState::Failed);
        assert_eq!(failed.attempt_count, 1);
        assert_eq!(failed.last_error_kind.as_deref(), Some("blob_store"));

        store
            .app_storage()
            .mark_prepared_group_image_upload_uploaded("upload-1", 12)
            .unwrap();
        let report =
            r#"[1,[{"account_id_hex":"account","status":"selected","selected_device_count":2}]]"#;
        store
            .app_storage()
            .save_prepared_image_members("upload-1", report)
            .unwrap();
        store
            .app_storage()
            .consume_prepared_group_image_upload("upload-1", "abcd", 13)
            .unwrap();
        let consumed = store
            .app_storage()
            .prepared_group_image_upload("upload-1")
            .unwrap()
            .unwrap();
        assert_eq!(consumed.state, PreparedGroupImageUploadState::Consumed);
        assert_eq!(consumed.group_id_hex.as_deref(), Some("abcd"));
        assert_eq!(consumed.member_outcomes_json.as_deref(), Some(report));
        assert!(
            matches!(store.app_storage().save_prepared_image_members("upload-1", "[]"), Err(StorageError::Backend(message)) if message == "prepared group image upload is not ready for member resolution")
        );
        assert_eq!(
            store
                .app_storage()
                .prepared_group_image_upload("upload-1")
                .unwrap()
                .unwrap()
                .member_outcomes_json
                .as_deref(),
            Some(report)
        );
        assert!(consumed.component_data.is_empty());
        assert!(consumed.encrypted_blob.is_none());
        assert!(consumed.upload_secret.is_none());
        assert_eq!(consumed.attempt_count, 2);
    }

    #[test]
    fn uploaded_and_consumed_transitions_are_idempotent() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .app_storage()
            .stage_prepared_group_image_upload(&staged_record())
            .unwrap();
        store
            .app_storage()
            .mark_prepared_group_image_upload_uploaded("upload-1", 11)
            .unwrap();
        store
            .app_storage()
            .mark_prepared_group_image_upload_uploaded("upload-1", 12)
            .unwrap();
        assert_eq!(
            store
                .app_storage()
                .prepared_group_image_upload("upload-1")
                .unwrap()
                .unwrap()
                .attempt_count,
            1
        );
        store
            .app_storage()
            .consume_prepared_group_image_upload("upload-1", "abcd", 13)
            .unwrap();
        store
            .app_storage()
            .consume_prepared_group_image_upload("upload-1", "abcd", 14)
            .unwrap();
    }

    #[test]
    fn debug_redacts_component_blob_and_secret() {
        let debug = format!("{:?}", staged_record());
        assert!(!debug.contains("1, 2, 3"));
        assert!(!debug.contains("4, 5, 6"));
        assert!(!debug.contains("7, 7, 7"));
    }

    #[test]
    fn staged_upload_survives_database_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("account.sqlite3");
        let key = crate::SqlCipherKey::raw([7; 32]);
        {
            let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
            store
                .app_storage()
                .stage_prepared_group_image_upload(&staged_record())
                .unwrap();
            store.close().unwrap();
        }
        let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        assert_eq!(
            reopened
                .app_storage()
                .prepared_group_image_upload("upload-1")
                .unwrap()
                .unwrap(),
            staged_record()
        );
    }

    #[test]
    fn active_uploads_are_capped_and_expired_rows_reclaim_capacity() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let now = ACTIVE_PREPARED_GROUP_IMAGE_UPLOAD_TTL_SECONDS + 100;
        for index in 0..MAX_ACTIVE_PREPARED_GROUP_IMAGE_UPLOADS {
            store
                .app_storage()
                .stage_prepared_group_image_upload(&staged_record_with(
                    format!("upload-{index}"),
                    now,
                ))
                .unwrap();
        }
        assert!(
            store
                .app_storage()
                .stage_prepared_group_image_upload(&staged_record_with("over-cap".into(), now,))
                .is_err()
        );

        let after_ttl = now + ACTIVE_PREPARED_GROUP_IMAGE_UPLOAD_TTL_SECONDS + 1;
        store
            .app_storage()
            .stage_prepared_group_image_upload(&staged_record_with(
                "after-expiry".into(),
                after_ttl,
            ))
            .unwrap();
        assert_eq!(
            store
                .app_storage()
                .list_prepared_group_image_upload_statuses()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn consumed_idempotency_markers_evict_oldest_at_bound() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let now = CONSUMED_PREPARED_GROUP_IMAGE_UPLOAD_TTL_SECONDS + 100;
        for index in 0..=MAX_CONSUMED_PREPARED_GROUP_IMAGE_UPLOADS {
            let upload_id = format!("upload-{index:04}");
            store
                .app_storage()
                .stage_prepared_group_image_upload(&staged_record_with(
                    upload_id.clone(),
                    now + index as u64,
                ))
                .unwrap();
            store
                .app_storage()
                .mark_prepared_group_image_upload_uploaded(&upload_id, now + index as u64)
                .unwrap();
            store
                .app_storage()
                .consume_prepared_group_image_upload(
                    &upload_id,
                    &format!("group-{index}"),
                    now + index as u64,
                )
                .unwrap();
        }
        let rows = store
            .app_storage()
            .list_prepared_group_image_upload_statuses()
            .unwrap();
        assert_eq!(rows.len(), MAX_CONSUMED_PREPARED_GROUP_IMAGE_UPLOADS);
        assert!(rows.iter().all(|row| row.upload_id != "upload-0000"));
    }

    /// Only an uploaded record is consumed, and only once, by one group: a
    /// group must never name an image that was never uploaded.
    #[test]
    fn only_an_uploaded_record_is_consumed_and_unknown_uploads_are_not_found() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let record = || {
            app.prepared_group_image_upload("upload-1")
                .unwrap()
                .unwrap()
        };
        let not_ready = |result: StorageResult<()>| match result {
            Err(StorageError::Backend(message)) => {
                assert_eq!(
                    message,
                    "prepared group image upload is not ready for consumption"
                );
            }
            other => panic!("expected a refusal, got {other:?}"),
        };
        app.stage_prepared_group_image_upload(&staged_record())
            .unwrap();
        not_ready(app.consume_prepared_group_image_upload("upload-1", "abcd", 11));
        assert_eq!(record(), staged_record());
        app.mark_prepared_group_image_upload_failed("upload-1", "blob_store", 12)
            .unwrap();
        let failed = record();
        not_ready(app.consume_prepared_group_image_upload("upload-1", "abcd", 13));
        assert_eq!(record(), failed);

        app.mark_prepared_group_image_upload_uploaded("upload-1", 14)
            .unwrap();
        app.consume_prepared_group_image_upload("upload-1", "abcd", 15)
            .unwrap();
        let consumed = record();
        not_ready(app.consume_prepared_group_image_upload("upload-1", "other", 16));
        // Marks on a consumed record are no-ops.
        app.mark_prepared_group_image_upload_uploaded("upload-1", 17)
            .unwrap();
        app.mark_prepared_group_image_upload_failed("upload-1", "late", 18)
            .unwrap();
        assert_eq!(record(), consumed);

        assert!(matches!(
            app.consume_prepared_group_image_upload("missing", "abcd", 19),
            Err(StorageError::NotFound)
        ));
        assert!(matches!(
            app.mark_prepared_group_image_upload_uploaded("missing", 19),
            Err(StorageError::NotFound)
        ));
        assert!(matches!(
            app.mark_prepared_group_image_upload_failed("missing", "blob_store", 19),
            Err(StorageError::NotFound)
        ));
    }

    /// Staging accepts only a fresh, unbound record; each row breaks one rule.
    #[test]
    fn staging_refuses_anything_but_an_unbound_fresh_record() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        type BreakRule = fn(&mut PreparedGroupImageUploadRecord);
        let rows: [(&str, BreakRule); 9] = [
            ("uploaded", |r| {
                r.state = PreparedGroupImageUploadState::Uploaded
            }),
            ("empty id", |r| r.upload_id.clear()),
            ("empty component", |r| r.component_data.clear()),
            ("bound", |r| r.group_id_hex = Some("abcd".into())),
            ("no blob", |r| r.encrypted_blob = None),
            ("empty blob", |r| r.encrypted_blob = Some(Vec::new())),
            ("short secret", |r| r.upload_secret = Some(vec![7; 31])),
            ("attempted", |r| r.attempt_count = 1),
            ("errored", |r| r.last_error_kind = Some("blob_store".into())),
        ];
        for (name, break_rule) in rows {
            let mut record = staged_record();
            break_rule(&mut record);
            match app.stage_prepared_group_image_upload(&record) {
                Err(StorageError::Serialization(message)) => assert_eq!(
                    message, "new prepared group image upload must be an unbound staged record",
                    "{name}"
                ),
                other => panic!("{name}: expected a refusal, got {other:?}"),
            }
        }
        assert!(
            app.list_prepared_group_image_upload_statuses()
                .unwrap()
                .is_empty()
        );
    }

    /// The status list answers each upload's status fields as its record
    /// holds them, oldest first, without the image, ciphertext or secret.
    #[test]
    fn the_status_list_answers_each_records_status_oldest_first() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        app.stage_prepared_group_image_upload(&staged_record_with("upload-b".into(), 20))
            .unwrap();
        app.stage_prepared_group_image_upload(&staged_record_with("upload-a".into(), 10))
            .unwrap();
        app.mark_prepared_group_image_upload_failed("upload-b", "blob_store", 21)
            .unwrap();
        let records = ["upload-a", "upload-b"]
            .map(|upload_id| app.prepared_group_image_upload(upload_id).unwrap().unwrap());
        assert_eq!(records[1].last_error_kind.as_deref(), Some("blob_store"));
        assert_eq!(
            app.list_prepared_group_image_upload_statuses().unwrap(),
            records.map(|record| record.status()).to_vec()
        );
    }

    /// The record check says a record reads exactly when the record read
    /// reads it: each column only that read decodes, given a type it does
    /// not decode as, fails the record and leaves the list answering.
    #[test]
    fn the_record_check_flags_exactly_the_records_the_record_read_fails_on() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let cases = [
            ("healthy", None, true),
            ("component-text", Some("component_data = 'x'"), false),
            ("ciphertext-integer", Some("encrypted_blob = 7"), false),
            (
                "secret-text",
                Some("upload_secret = '0123456789abcdef0123456789abcdef'"),
                false,
            ),
            ("outcomes-text", Some("member_outcomes_json = '[]'"), true),
            ("outcomes-blob", Some("member_outcomes_json = x'01'"), false),
            (
                "outcomes-not-utf8",
                Some("member_outcomes_json = CAST(x'ff' AS TEXT)"),
                false,
            ),
        ];
        for (at, (upload_id, corruption, _)) in (10..).zip(cases) {
            app.stage_prepared_group_image_upload(&staged_record_with(upload_id.into(), at))
                .unwrap();
            if let Some(corruption) = corruption {
                app.execute_batch_for_test(&format!(
                    "UPDATE app_prepared_group_image_upload SET {corruption} \
                     WHERE upload_id = '{upload_id}'"
                ))
                .unwrap();
            }
        }
        // A consumed record holds no ciphertext or secret.
        app.stage_prepared_group_image_upload(&staged_record_with("consumed".into(), 30))
            .unwrap();
        app.mark_prepared_group_image_upload_uploaded("consumed", 31)
            .unwrap();
        app.consume_prepared_group_image_upload("consumed", "abcd", 32)
            .unwrap();

        let checked = app
            .list_prepared_group_image_upload_statuses_with_record_check()
            .unwrap();
        let expected: Vec<_> = cases
            .iter()
            .map(|(upload_id, _, reads)| (upload_id.to_string(), *reads))
            .chain([("consumed".to_string(), true)])
            .collect();
        let flags: Vec<_> = checked
            .iter()
            .map(|(status, reads)| (status.upload_id.clone(), *reads))
            .collect();
        assert_eq!(flags, expected);
        for (status, reads) in &checked {
            assert_eq!(
                app.prepared_group_image_upload(&status.upload_id).is_ok(),
                *reads,
                "{}",
                status.upload_id
            );
        }
        assert_eq!(
            app.list_prepared_group_image_upload_statuses().unwrap(),
            checked
                .into_iter()
                .map(|(status, _)| status)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn replace_pending_payload_updates_only_staged_or_failed_rows() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        app.stage_prepared_group_image_upload(&staged_record_with("staged-id".into(), 10))
            .unwrap();
        assert!(
            app.replace_pending_prepared_group_image_payload(
                "staged-id",
                b"new-component",
                b"new-blob",
                &[9_u8; 32],
                20,
            )
            .unwrap()
        );
        let updated = app
            .prepared_group_image_upload("staged-id")
            .unwrap()
            .unwrap();
        assert_eq!(updated.state, PreparedGroupImageUploadState::Staged);
        assert_eq!(updated.component_data, b"new-component");
        assert_eq!(
            updated.encrypted_blob.as_deref(),
            Some(b"new-blob".as_slice())
        );
        assert_eq!(
            updated.upload_secret.as_deref(),
            Some([9_u8; 32].as_slice())
        );
        assert_eq!(updated.updated_at, 20);

        app.mark_prepared_group_image_upload_failed("staged-id", "network", 25)
            .unwrap();
        assert!(
            app.replace_pending_prepared_group_image_payload(
                "staged-id",
                b"failed-component",
                b"failed-blob",
                &[8_u8; 32],
                30,
            )
            .unwrap()
        );
        let updated_failed = app
            .prepared_group_image_upload("staged-id")
            .unwrap()
            .unwrap();
        assert_eq!(updated_failed.state, PreparedGroupImageUploadState::Failed);
        assert_eq!(updated_failed.attempt_count, 1);
        assert_eq!(updated_failed.component_data, b"failed-component");

        // Uploaded, consumed, and missing rows must not be modified.
        app.mark_prepared_group_image_upload_uploaded("staged-id", 35)
            .unwrap();
        assert!(
            !app.replace_pending_prepared_group_image_payload(
                "staged-id",
                b"late-component",
                b"late-blob",
                &[7_u8; 32],
                40,
            )
            .unwrap()
        );
        assert_eq!(
            app.prepared_group_image_upload("staged-id")
                .unwrap()
                .unwrap()
                .component_data,
            b"failed-component"
        );
        assert!(
            !app.replace_pending_prepared_group_image_payload(
                "missing-id",
                b"x",
                b"y",
                &[7_u8; 32],
                40,
            )
            .unwrap()
        );
        assert!(
            app.replace_pending_prepared_group_image_payload(
                "staged-id",
                b"",
                b"y",
                &[7_u8; 32],
                40
            )
            .is_err()
        );
        assert!(
            app.replace_pending_prepared_group_image_payload(
                "staged-id",
                b"x",
                b"y",
                &[7_u8; 16],
                40
            )
            .is_err()
        );
    }
}
