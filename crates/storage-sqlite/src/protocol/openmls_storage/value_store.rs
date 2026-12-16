use super::labels::{OpenMlsValueLabel, ValueSensitivity, build_key, build_key_legacy};
use super::value_codec_v3;
pub(super) use super::value_codec_v3::VALUE_ENCODING_V3_PREFIX;
use super::{SqliteOpenMlsStorage, SqliteOpenMlsStorageError};
use crate::base::codec::{SensitiveBytes, serialize_sensitive_json};
use crate::base::connection::CachedSql;
use crate::base::connection::retry_on_busy;
use openmls_traits::storage::{CURRENT_VERSION, Entity, Key};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::de::DeserializeOwned;
use serde::{Serialize, Serializer};

/// Leading bytes of a legacy v2 MessagePack-encoded value. New writes use
/// [`VALUE_ENCODING_V3_PREFIX`] (`[0x00, 0x03]`), which packs byte slices
/// natively and deduplicates repeated large blobs; v2 and pre-v2 `serde_json`
/// rows stay readable indefinitely until their next write replaces them.
pub(super) const VALUE_ENCODING_V2_PREFIX: [u8; 2] = [0x00, 0x02];

/// Labels whose raw row bytes leave this crate and are parsed by the engine
/// as serde_json (`cgka_engine::key_package` reads stored bundles through
/// `StoredKeyPackageBundle::value`). Those stay JSON until that seam carries
/// decoded values.
const fn label_stays_json(label: OpenMlsValueLabel) -> bool {
    label.is_key_package()
}

fn encode_public<T: Serialize + ?Sized>(
    label: OpenMlsValueLabel,
    value: &T,
) -> Result<Vec<u8>, SqliteOpenMlsStorageError> {
    if label_stays_json(label) {
        return Ok(serde_json::to_vec(value)?);
    }
    value_codec_v3::encode_public(value)
}

fn encode_secret<T: Serialize + ?Sized>(
    label: OpenMlsValueLabel,
    value: &T,
) -> Result<SensitiveBytes, SqliteOpenMlsStorageError> {
    if label_stays_json(label) {
        return Ok(serialize_sensitive_json(value)?);
    }
    value_codec_v3::encode_secret(value)
}

pub(in crate::protocol::openmls_storage) fn decode<T: DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, SqliteOpenMlsStorageError> {
    if let Some(body) = bytes.strip_prefix(&VALUE_ENCODING_V3_PREFIX) {
        value_codec_v3::decode(body)
    } else if let Some(body) = bytes.strip_prefix(&VALUE_ENCODING_V2_PREFIX) {
        Ok(rmp_serde::from_slice(body)?)
    } else {
        Ok(serde_json::from_slice(bytes)?)
    }
}

impl SqliteOpenMlsStorageError {
    /// Whether this is what [`decode`] returns for a stored value that does
    /// not deserialize, in any encoding (v3, v2 MessagePack, or legacy JSON).
    /// A read that recovers from corrupt rows matches on this rather than one
    /// variant, so every encoding's decode failures recover consistently while
    /// SQLite, lock and closed store errors still propagate.
    pub(super) fn is_undecodable_value(&self) -> bool {
        matches!(self, Self::Serialization(_) | Self::Decode(_))
    }

    /// The storage failure behind this error, or `None` for a stored value
    /// that did not decode ([`Self::is_undecodable_value`]); see
    /// `StorageProvider::mls_storage_failure`.
    pub(crate) fn storage_failure(&self) -> Option<cgka_traits::storage::StorageError> {
        if self.is_undecodable_value() {
            return None;
        }
        Some(match self {
            Self::Storage(error) => error.clone(),
            Self::Sqlite(error) => crate::base::codec::sqlite_storage_error(error),
            other => cgka_traits::storage::StorageError::Backend(other.to_string()),
        })
    }
}

/// The legacy v2 MessagePack form of `value`, for matching list elements
/// written before [`VALUE_ENCODING_V3_PREFIX`].
fn encode_legacy_v2<T: Serialize + ?Sized>(
    label: OpenMlsValueLabel,
    value: &T,
) -> Result<SerializedBuffer, SqliteOpenMlsStorageError> {
    match label.sensitivity() {
        ValueSensitivity::Public => {
            let mut out = VALUE_ENCODING_V2_PREFIX.to_vec();
            rmp_serde::encode::write(&mut out, value)?;
            Ok(SerializedBuffer::Public(out))
        }
        ValueSensitivity::Secret => {
            let mut out = SensitiveBytes::with_capacity(256);
            std::io::Write::write_all(&mut out, &VALUE_ENCODING_V2_PREFIX)
                .expect("in-memory sensitive buffer write cannot fail");
            rmp_serde::encode::write(&mut out, value)?;
            Ok(SerializedBuffer::Secret(out))
        }
    }
}

/// The serde_json form of `value`, for matching list elements written before
/// [`VALUE_ENCODING_V2_PREFIX`].
fn encode_legacy_json<T: Serialize + ?Sized>(
    label: OpenMlsValueLabel,
    value: &T,
) -> Result<SerializedBuffer, SqliteOpenMlsStorageError> {
    match label.sensitivity() {
        ValueSensitivity::Public => Ok(SerializedBuffer::Public(serde_json::to_vec(value)?)),
        ValueSensitivity::Secret => Ok(SerializedBuffer::Secret(serialize_sensitive_json(value)?)),
    }
}

enum SerializedBuffer {
    Public(Vec<u8>),
    Secret(SensitiveBytes),
}

impl SerializedBuffer {
    fn from_database(label: OpenMlsValueLabel, bytes: Vec<u8>) -> Self {
        match label.sensitivity() {
            ValueSensitivity::Public => Self::Public(bytes),
            ValueSensitivity::Secret => Self::Secret(SensitiveBytes::new(bytes)),
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Public(bytes) => bytes,
            Self::Secret(bytes) => bytes.as_slice(),
        }
    }
}

fn serialize_buffer<T: Serialize + ?Sized>(
    label: OpenMlsValueLabel,
    value: &T,
) -> Result<SerializedBuffer, SqliteOpenMlsStorageError> {
    match label.sensitivity() {
        ValueSensitivity::Public => Ok(SerializedBuffer::Public(encode_public(label, value)?)),
        ValueSensitivity::Secret => Ok(SerializedBuffer::Secret(encode_secret(label, value)?)),
    }
}

enum SerializedList {
    Public(Vec<Vec<u8>>),
    Secret(Vec<SensitiveBytes>),
}

impl SerializedList {
    fn deserialize(
        label: OpenMlsValueLabel,
        bytes: &[u8],
    ) -> Result<Self, SqliteOpenMlsStorageError> {
        match label.sensitivity() {
            ValueSensitivity::Public => Ok(Self::Public(decode(bytes)?)),
            ValueSensitivity::Secret => Ok(Self::Secret(decode(bytes)?)),
        }
    }

    fn push<T: Serialize + ?Sized>(
        &mut self,
        label: OpenMlsValueLabel,
        value: &T,
    ) -> Result<(), SqliteOpenMlsStorageError> {
        match self {
            Self::Public(values) => values.push(encode_public(label, value)?),
            Self::Secret(values) => values.push(encode_secret(label, value)?),
        }
        Ok(())
    }

    /// Remove the first element equal to any of `encodings`. Lists written
    /// across upgrades may hold legacy `serde_json`, v2 MessagePack, or v3
    /// elements, so callers pass all three encoded forms of the value.
    fn remove_matching(&mut self, encodings: &[SerializedBuffer]) {
        fn remove<T: AsRef<[u8]>>(values: &mut Vec<T>, encodings: &[SerializedBuffer]) {
            if let Some(pos) = values.iter().position(|stored| {
                encodings
                    .iter()
                    .any(|encoded| stored.as_ref() == encoded.as_slice())
            }) {
                values.remove(pos);
            }
        }

        match self {
            Self::Public(values) => remove(values, encodings),
            Self::Secret(values) => remove(values, encodings),
        }
    }
}

impl Serialize for SerializedList {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Public(values) => values.serialize(serializer),
            Self::Secret(values) => values.serialize(serializer),
        }
    }
}

/// Install outside any engine transaction, when the handle is constructed:
/// otherwise a rollback could discard the triggers but keep a negative cache.
/// Counting rolled-back changes is conservative: it causes a rescan, never a
/// false absence after snapshot restoration or a raw SQL import.
pub(super) fn install_legacy_tracking(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<std::sync::Arc<std::sync::atomic::AtomicU64>> {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    let changes = Arc::new(AtomicU64::new(0));
    let observed = changes.clone();
    conn.create_scalar_function(
        "mdk_openmls_legacy_changed",
        0,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8,
        move |_| {
            observed.fetch_add(1, Ordering::Relaxed);
            Ok(0)
        },
    )?;
    // Only insertion of a legacy key can invalidate a proved absence.
    // Deletion (including a REPLACE) cannot introduce one. A rollback cannot
    // restore legacy rows behind a negative result: negatives are cached only
    // outside transactions, and a rolled-back insertion still moves `changes`.
    let legacy_key = format!(
        "NEW.provider_version = {CURRENT_VERSION} AND substr(NEW.storage_key, 1, {}) <> x'{}'",
        super::labels::VALUE_STORAGE_KEY_V1.len(),
        hex::encode(super::labels::VALUE_STORAGE_KEY_V1),
    );
    conn.execute_batch(&format!(
        "CREATE TEMP TRIGGER mdk_openmls_legacy_insert AFTER INSERT ON main.openmls_values
         WHEN {legacy_key} BEGIN SELECT mdk_openmls_legacy_changed(); END;
         CREATE TEMP TRIGGER mdk_openmls_legacy_update AFTER UPDATE ON main.openmls_values
         WHEN {legacy_key} BEGIN SELECT mdk_openmls_legacy_changed(); END;"
    ))?;
    Ok(changes)
}

const LEGACY_ROWS_SQL: &str = "SELECT
    EXISTS(SELECT 1 FROM openmls_values WHERE provider_version = ?1 AND storage_key < ?2)
    OR EXISTS(SELECT 1 FROM openmls_values WHERE provider_version = ?1 AND storage_key >= ?3)";

/// Only an absence observed outside a transaction is cached. The TEMP
/// triggers catch every local legacy-key import (including rolled-back writes),
/// without invalidating on unrelated app writes. data_version catches commits
/// through other connections. Never cache absence observed after
/// deleting legacy rows inside a transaction that its caller might roll back.
#[derive(Debug)]
pub(super) struct LegacyRows {
    data_version: i64,
    changes: u64,
}

// Captured by the callback so discarded rollback/savepoint callbacks also
// release the registration slot, without running a refresh.
struct PendingLegacyRefresh(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for PendingLegacyRefresh {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

impl SqliteOpenMlsStorage {
    /// Record a write before making it. A row with a `group_key` belongs to
    /// that group's loadable state alone, so only its generation moves; a row
    /// without one (a KeyPackage, a key pair, a PSK) is never part of what
    /// `MlsGroup::load` reads, so no group's generation moves.
    fn note_write(&self, group_key: Option<&[u8]>) {
        match group_key {
            Some(group_key) => self.connection.note_openmls_group_write(group_key),
            None => self.connection.note_openmls_write_keeping_group_state(),
        }
    }

    pub(super) fn has_legacy_rows(&self, conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
        let data_version =
            conn.query_row_cached("PRAGMA data_version", [], |row| row.get::<_, i64>(0))?;
        let mut cached = self.legacy_rows.lock().unwrap_or_else(|e| e.into_inner());
        if cached.as_ref().is_some_and(|state| {
            state.data_version == data_version
                && state.changes
                    == self
                        .legacy_changes
                        .load(std::sync::atomic::Ordering::Relaxed)
        }) {
            return Ok(false);
        }
        *cached = None;
        let prefix = super::labels::VALUE_STORAGE_KEY_V1;
        let mut successor = prefix.to_vec();
        *successor.last_mut().expect("nonempty storage key prefix") += 1;
        let legacy = conn.query_row_cached(
            LEGACY_ROWS_SQL,
            params![CURRENT_VERSION, prefix, successor],
            |row| row.get::<_, bool>(0),
        )?;
        if !legacy && conn.is_autocommit() {
            *cached = Some(LegacyRows {
                data_version,
                changes: self
                    .legacy_changes
                    .load(std::sync::atomic::Ordering::Relaxed),
            });
        }
        drop(cached);
        if !legacy
            && !conn.is_autocommit()
            && self.connection.is_current_thread_transaction_owner()
            && !self
                .legacy_refresh_pending
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            let pending = PendingLegacyRefresh(self.legacy_refresh_pending.clone());
            let store = self.clone();
            self.connection.after_commit(move || {
                let _pending = pending;
                // A failed refresh stays unknown.
                let unknown = store
                    .legacy_rows
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_none();
                if unknown && let Ok(conn) = store.lock() {
                    let _ = store.has_legacy_rows(&conn);
                }
            });
        }
        Ok(legacy)
    }

    // A clean result inside an owned transaction becomes cacheable after its
    // commit. Recheck outside the transaction so no rollback can restore rows.
    fn cache_committed_absence(
        &self,
        conn: &rusqlite::Connection,
        had_legacy: bool,
    ) -> rusqlite::Result<()> {
        if !had_legacy
            && self
                .legacy_rows
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none()
        {
            self.has_legacy_rows(conn)?;
        }
        Ok(())
    }

    fn write_serialized_value(
        &self,
        label: OpenMlsValueLabel,
        key: Vec<u8>,
        group_key: Option<Vec<u8>>,
        value: &SerializedBuffer,
    ) -> Result<(), SqliteOpenMlsStorageError> {
        let storage_key = build_key(label.as_bytes(), key.clone());
        let legacy_storage_key = build_key_legacy(label.as_bytes(), key);
        if self.connection.is_current_thread_transaction_owner() {
            let conn = self.lock()?;
            let has_legacy = self.has_legacy_rows(&conn)?;
            self.note_write(group_key.as_deref());
            write_value_on_connection(
                &conn,
                label,
                storage_key.as_slice(),
                has_legacy.then_some(legacy_storage_key.as_slice()),
                group_key.as_deref(),
                value.as_slice(),
            )?;
            Ok(())
        } else {
            // Own a fresh transaction so the new row and legacy cleanup commit
            // together; retry the whole idempotent write on transient lock
            // contention (issue #484).
            retry_on_busy(|| {
                let mut conn = self.lock()?;
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let has_legacy = self.has_legacy_rows(&tx)?;
                self.note_write(group_key.as_deref());
                write_value_on_connection(
                    &tx,
                    label,
                    storage_key.as_slice(),
                    has_legacy.then_some(legacy_storage_key.as_slice()),
                    group_key.as_deref(),
                    value.as_slice(),
                )?;
                tx.commit()?;
                let _ = self.cache_committed_absence(&conn, has_legacy);
                Ok(())
            })
        }
    }

    pub(in crate::protocol::openmls_storage) fn write_json<T: Serialize + ?Sized>(
        &self,
        label: OpenMlsValueLabel,
        key: Vec<u8>,
        group_key: Option<Vec<u8>>,
        value: &T,
    ) -> Result<(), SqliteOpenMlsStorageError> {
        let encoded = serialize_buffer(label, value)?;
        self.write_serialized_value(label, key, group_key, &encoded)
    }

    #[cfg(test)]
    pub(in crate::protocol::openmls_storage) fn write_value(
        &self,
        label: OpenMlsValueLabel,
        key: Vec<u8>,
        group_key: Option<Vec<u8>>,
        value: Vec<u8>,
    ) -> Result<(), SqliteOpenMlsStorageError> {
        let encoded = SerializedBuffer::from_database(label, value);
        self.write_serialized_value(label, key, group_key, &encoded)
    }

    pub(in crate::protocol::openmls_storage) fn write_entity<T: Entity<CURRENT_VERSION>>(
        &self,
        label: OpenMlsValueLabel,
        key: Vec<u8>,
        group_key: Option<Vec<u8>>,
        value: &T,
    ) -> Result<(), SqliteOpenMlsStorageError> {
        self.write_json(label, key, group_key, value)
    }

    pub(in crate::protocol::openmls_storage) fn write_group_entity<
        GroupId: Key<CURRENT_VERSION>,
        T: Entity<CURRENT_VERSION>,
    >(
        &self,
        label: OpenMlsValueLabel,
        group_id: &GroupId,
        value: &T,
    ) -> Result<(), SqliteOpenMlsStorageError> {
        let group_key = Self::group_key(group_id)?;
        self.write_entity(label, group_key.clone(), Some(group_key), value)
    }

    pub(in crate::protocol::openmls_storage) fn append_entity<T: Entity<CURRENT_VERSION>>(
        &self,
        label: OpenMlsValueLabel,
        key: Vec<u8>,
        group_key: Option<Vec<u8>>,
        value: &T,
    ) -> Result<(), SqliteOpenMlsStorageError> {
        let storage_key = build_key(label.as_bytes(), key.clone());
        let legacy_storage_key = build_key_legacy(label.as_bytes(), key);
        if self.connection.is_current_thread_transaction_owner() {
            // Inside a broader engine-owned OpenMLS transaction: execute directly
            // and let the owning transaction handle retry/rollback. Retrying a
            // single statement inside someone else's transaction would corrupt it.
            let conn = self.lock()?;
            let has_legacy = self.has_legacy_rows(&conn)?;
            self.note_write(group_key.as_deref());
            append_entity_on_connection(
                &conn,
                label,
                storage_key,
                has_legacy.then_some(legacy_storage_key.as_slice()),
                group_key.as_deref(),
                value,
            )?;
            Ok(())
        } else {
            // Own a fresh transaction: the whole read-modify-write is idempotent,
            // so retry it on transient lock contention (issue #484).
            retry_on_busy(|| {
                let mut conn = self.lock()?;
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let has_legacy = self.has_legacy_rows(&tx)?;
                self.note_write(group_key.as_deref());
                append_entity_on_connection(
                    &tx,
                    label,
                    storage_key.clone(),
                    has_legacy.then_some(legacy_storage_key.as_slice()),
                    group_key.as_deref(),
                    value,
                )?;
                tx.commit()?;
                let _ = self.cache_committed_absence(&conn, has_legacy);
                Ok(())
            })
        }
    }

    pub(in crate::protocol::openmls_storage) fn remove_entity<T: Entity<CURRENT_VERSION>>(
        &self,
        label: OpenMlsValueLabel,
        key: Vec<u8>,
        group_key: Option<Vec<u8>>,
        value: &T,
    ) -> Result<(), SqliteOpenMlsStorageError> {
        let encoded = [
            serialize_buffer(label, value)?,
            encode_legacy_v2(label, value)?,
            encode_legacy_json(label, value)?,
        ];
        let storage_key = build_key(label.as_bytes(), key.clone());
        let legacy_storage_key = build_key_legacy(label.as_bytes(), key);
        if self.connection.is_current_thread_transaction_owner() {
            // Inside a broader engine-owned OpenMLS transaction: see append_entity.
            let conn = self.lock()?;
            let has_legacy = self.has_legacy_rows(&conn)?;
            self.note_write(group_key.as_deref());
            remove_entity_on_connection(
                &conn,
                label,
                storage_key,
                has_legacy.then_some(legacy_storage_key.as_slice()),
                group_key.as_deref(),
                &encoded,
            )?;
            Ok(())
        } else {
            retry_on_busy(|| {
                let mut conn = self.lock()?;
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let has_legacy = self.has_legacy_rows(&tx)?;
                self.note_write(group_key.as_deref());
                remove_entity_on_connection(
                    &tx,
                    label,
                    storage_key.clone(),
                    has_legacy.then_some(legacy_storage_key.as_slice()),
                    group_key.as_deref(),
                    &encoded,
                )?;
                tx.commit()?;
                let _ = self.cache_committed_absence(&conn, has_legacy);
                Ok(())
            })
        }
    }

    fn read_raw_list(
        &self,
        label: OpenMlsValueLabel,
        key: &[u8],
    ) -> Result<Option<SerializedList>, SqliteOpenMlsStorageError> {
        let storage_key = build_key(label.as_bytes(), key.to_vec());
        let legacy_storage_key = build_key_legacy(label.as_bytes(), key.to_vec());
        let conn = self.lock()?;
        let value = match read_value_on_connection(&conn, &storage_key, label)? {
            Some(value) => Some(value),
            None if self.has_legacy_rows(&conn)? => {
                read_value_on_connection(&conn, &legacy_storage_key, label)?
            }
            None => None,
        };
        value
            .map(|value| SerializedList::deserialize(label, value.as_slice()))
            .transpose()
    }

    pub(in crate::protocol::openmls_storage) fn read_entity<T: Entity<CURRENT_VERSION>>(
        &self,
        label: OpenMlsValueLabel,
        key: Vec<u8>,
    ) -> Result<Option<T>, SqliteOpenMlsStorageError> {
        self.read_json(label, key)
    }

    pub(in crate::protocol::openmls_storage) fn read_json<T: DeserializeOwned>(
        &self,
        label: OpenMlsValueLabel,
        key: Vec<u8>,
    ) -> Result<Option<T>, SqliteOpenMlsStorageError> {
        let storage_key = build_key(label.as_bytes(), key.clone());
        let legacy_storage_key = build_key_legacy(label.as_bytes(), key);
        let conn = self.lock()?;
        let value = match read_value_on_connection(&conn, &storage_key, label)? {
            Some(value) => Some(value),
            None if self.has_legacy_rows(&conn)? => {
                read_value_on_connection(&conn, &legacy_storage_key, label)?
            }
            None => None,
        };
        value.map(|value| decode(value.as_slice())).transpose()
    }

    pub(in crate::protocol::openmls_storage) fn read_group_entity<
        GroupId: Key<CURRENT_VERSION>,
        T: Entity<CURRENT_VERSION>,
    >(
        &self,
        label: OpenMlsValueLabel,
        group_id: &GroupId,
    ) -> Result<Option<T>, SqliteOpenMlsStorageError> {
        self.read_entity(label, Self::group_key(group_id)?)
    }

    pub(in crate::protocol::openmls_storage) fn read_list<T: Entity<CURRENT_VERSION>>(
        &self,
        label: OpenMlsValueLabel,
        key: Vec<u8>,
    ) -> Result<Vec<T>, SqliteOpenMlsStorageError> {
        match self.read_raw_list(label, &key)? {
            Some(SerializedList::Public(values)) => {
                values.into_iter().map(|value| decode(&value)).collect()
            }
            Some(SerializedList::Secret(values)) => values
                .into_iter()
                .map(|value| decode(value.as_slice()))
                .collect(),
            None => Ok(Vec::new()),
        }
    }

    pub(in crate::protocol::openmls_storage) fn delete_value(
        &self,
        label: OpenMlsValueLabel,
        key: Vec<u8>,
    ) -> Result<(), SqliteOpenMlsStorageError> {
        self.delete_value_in(label, key, None)
    }

    /// [`Self::delete_value`] for a row written with `group_key`, so only
    /// that group's generation moves.
    pub(in crate::protocol::openmls_storage) fn delete_value_in(
        &self,
        label: OpenMlsValueLabel,
        key: Vec<u8>,
        group_key: Option<&[u8]>,
    ) -> Result<(), SqliteOpenMlsStorageError> {
        let storage_key = build_key(label.as_bytes(), key.clone());
        let legacy_storage_key = build_key_legacy(label.as_bytes(), key);
        if self.connection.is_current_thread_transaction_owner() {
            let conn = self.lock()?;
            let has_legacy = self.has_legacy_rows(&conn)?;
            self.note_write(group_key);
            delete_value_on_connection(&conn, storage_key.as_slice())?;
            if has_legacy {
                delete_value_on_connection(&conn, legacy_storage_key.as_slice())?;
            }
            Ok(())
        } else {
            // Own a fresh transaction so the new-format row and legacy row are
            // removed atomically; retry the whole idempotent delete on transient
            // lock contention (issue #484).
            retry_on_busy(|| {
                let mut conn = self.lock()?;
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let has_legacy = self.has_legacy_rows(&tx)?;
                self.note_write(group_key);
                delete_value_on_connection(&tx, storage_key.as_slice())?;
                if has_legacy {
                    delete_value_on_connection(&tx, legacy_storage_key.as_slice())?;
                }
                tx.commit()?;
                let _ = self.cache_committed_absence(&conn, has_legacy);
                Ok(())
            })
        }
    }

    pub(in crate::protocol::openmls_storage) fn delete_group_value<
        GroupId: Key<CURRENT_VERSION>,
    >(
        &self,
        label: OpenMlsValueLabel,
        group_id: &GroupId,
    ) -> Result<(), SqliteOpenMlsStorageError> {
        let group_key = Self::group_key(group_id)?;
        self.delete_value_in(label, group_key.clone(), Some(&group_key))
    }

    pub(in crate::protocol::openmls_storage) fn delete_group_labels<
        GroupId: Key<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        labels: &[OpenMlsValueLabel],
    ) -> Result<(), SqliteOpenMlsStorageError> {
        let group_key = Self::group_key(group_id)?;
        // Wrap every label delete in a single transaction so the operation is
        // atomic. clear_proposal_queue deletes QUEUED_PROPOSAL_LABEL and
        // PROPOSAL_QUEUE_REFS_LABEL together; a crash (SIGKILL/OOM/power loss)
        // between two separate autocommit deletes could otherwise leave queue
        // refs whose entities are gone, which bricks MlsGroup::load for that
        // group with no self-healing path (issue #148). If the engine already
        // owns a broader OpenMLS transaction, execute directly inside it instead
        // of starting a nested SQLite transaction.
        if self.connection.is_current_thread_transaction_owner() {
            let conn = self.lock()?;
            self.connection.note_openmls_group_write(&group_key);
            delete_group_labels_on_connection(&conn, group_key.as_slice(), labels)?;
            Ok(())
        } else {
            // Own a fresh transaction: the whole atomic delete is idempotent, so
            // retry it on transient lock contention (issue #484).
            retry_on_busy(|| {
                let mut conn = self.lock()?;
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                self.connection.note_openmls_group_write(&group_key);
                delete_group_labels_on_connection(&tx, group_key.as_slice(), labels)?;
                tx.commit()?;
                Ok(())
            })
        }
    }
}

fn read_value_on_connection(
    conn: &rusqlite::Connection,
    storage_key: &[u8],
    label: OpenMlsValueLabel,
) -> Result<Option<SerializedBuffer>, SqliteOpenMlsStorageError> {
    Ok(conn
        .query_row_cached(
            "SELECT value FROM openmls_values
             WHERE provider_version = ?1 AND storage_key = ?2",
            params![CURRENT_VERSION, storage_key],
            |row| row.get(0),
        )
        .optional()?
        .map(|bytes| SerializedBuffer::from_database(label, bytes)))
}

fn write_value_on_connection(
    conn: &rusqlite::Connection,
    label: OpenMlsValueLabel,
    storage_key: &[u8],
    legacy_storage_key: Option<&[u8]>,
    group_key: Option<&[u8]>,
    value: &[u8],
) -> Result<(), SqliteOpenMlsStorageError> {
    conn.execute_cached(
        "INSERT OR REPLACE INTO openmls_values
            (provider_version, label, storage_key, group_key, value)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            CURRENT_VERSION,
            label.as_bytes(),
            storage_key,
            group_key,
            value
        ],
    )?;
    if let Some(key) = legacy_storage_key {
        delete_value_on_connection(conn, key)?;
    }
    Ok(())
}

fn list_values_on_connection(
    conn: &rusqlite::Connection,
    storage_key: &[u8],
    label: OpenMlsValueLabel,
) -> Result<Option<SerializedList>, SqliteOpenMlsStorageError> {
    read_value_on_connection(conn, storage_key, label)?
        .map(|value| SerializedList::deserialize(label, value.as_slice()))
        .transpose()
}

fn list_values_with_legacy_fallback_on_connection(
    conn: &rusqlite::Connection,
    storage_key: &[u8],
    legacy_storage_key: Option<&[u8]>,
    label: OpenMlsValueLabel,
) -> Result<SerializedList, SqliteOpenMlsStorageError> {
    if let Some(values) = list_values_on_connection(conn, storage_key, label)? {
        Ok(values)
    } else if let Some(values) = legacy_storage_key
        .map(|key| list_values_on_connection(conn, key, label))
        .transpose()?
        .flatten()
    {
        Ok(values)
    } else {
        Ok(match label.sensitivity() {
            ValueSensitivity::Public => SerializedList::Public(Vec::new()),
            ValueSensitivity::Secret => SerializedList::Secret(Vec::new()),
        })
    }
}

fn write_list_on_connection(
    conn: &rusqlite::Connection,
    label: OpenMlsValueLabel,
    storage_key: &[u8],
    group_key: Option<&[u8]>,
    list: &SerializedList,
) -> Result<(), SqliteOpenMlsStorageError> {
    let encoded = serialize_buffer(label, list)?;
    conn.execute_cached(
        "INSERT OR REPLACE INTO openmls_values
            (provider_version, label, storage_key, group_key, value)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            CURRENT_VERSION,
            label.as_bytes(),
            storage_key,
            group_key,
            encoded.as_slice()
        ],
    )?;
    Ok(())
}

fn append_entity_on_connection<T: Entity<CURRENT_VERSION>>(
    conn: &rusqlite::Connection,
    label: OpenMlsValueLabel,
    storage_key: Vec<u8>,
    legacy_storage_key: Option<&[u8]>,
    group_key: Option<&[u8]>,
    value: &T,
) -> Result<(), SqliteOpenMlsStorageError> {
    let mut list = list_values_with_legacy_fallback_on_connection(
        conn,
        storage_key.as_slice(),
        legacy_storage_key,
        label,
    )?;
    list.push(label, value)?;
    write_list_on_connection(conn, label, storage_key.as_slice(), group_key, &list)?;
    if let Some(key) = legacy_storage_key {
        delete_value_on_connection(conn, key)?;
    }
    Ok(())
}

fn remove_entity_on_connection(
    conn: &rusqlite::Connection,
    label: OpenMlsValueLabel,
    storage_key: Vec<u8>,
    legacy_storage_key: Option<&[u8]>,
    group_key: Option<&[u8]>,
    encoded: &[SerializedBuffer],
) -> Result<(), SqliteOpenMlsStorageError> {
    let mut list = list_values_with_legacy_fallback_on_connection(
        conn,
        storage_key.as_slice(),
        legacy_storage_key,
        label,
    )?;
    list.remove_matching(encoded);
    write_list_on_connection(conn, label, storage_key.as_slice(), group_key, &list)?;
    if let Some(key) = legacy_storage_key {
        delete_value_on_connection(conn, key)?;
    }
    Ok(())
}

fn delete_value_on_connection(
    conn: &rusqlite::Connection,
    storage_key: &[u8],
) -> Result<(), SqliteOpenMlsStorageError> {
    conn.execute_cached(
        "DELETE FROM openmls_values
         WHERE provider_version = ?1 AND storage_key = ?2",
        params![CURRENT_VERSION, storage_key],
    )?;
    Ok(())
}

fn delete_group_labels_on_connection(
    conn: &rusqlite::Connection,
    group_key: &[u8],
    labels: &[OpenMlsValueLabel],
) -> Result<(), SqliteOpenMlsStorageError> {
    for label in labels {
        conn.execute_cached(
            "DELETE FROM openmls_values
             WHERE provider_version = ?1 AND group_key = ?2 AND label = ?3",
            params![CURRENT_VERSION, group_key, label.as_bytes()],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;
    use crate::protocol::storage::write_contention::{Release, SharedDatabase};
    use openmls_traits::storage::Entity;
    use serde::{Deserialize, Serialize};

    /// Clean stores issue one current-key lookup on a miss and no legacy
    /// cleanup DELETE on a write. Raw imports invalidate the negative cache,
    /// and deleting the last legacy row in a rolled-back transaction cannot
    /// strand it (mdk#3807).
    #[test]
    fn clean_openmls_rows_skip_legacy_probes_without_stranding_imports_or_rollbacks() {
        use cgka_traits::storage::{StorageError, StorageProvider};
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::cell::Cell;
        thread_local! { static WORK: Cell<(usize, usize)> = const { Cell::new((0, 0)) }; }
        fn trace(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(stmt, _) = event {
                let sql = stmt.sql();
                if sql.contains("openmls_values") {
                    WORK.with(|work| {
                        let (selects, deletes) = work.get();
                        work.set((
                            selects + usize::from(sql.starts_with("SELECT")),
                            deletes + usize::from(sql.starts_with("DELETE")),
                        ));
                    });
                }
            }
        }
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let label = OpenMlsValueLabel::test_public(b"LegacyValue");
        assert_eq!(
            mls.read_json::<u8>(label, b"missing".to_vec()).unwrap(),
            None
        );
        WORK.set((0, 0));
        mls.lock()
            .unwrap()
            .trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace))
            .unwrap();
        store
            .lock()
            .unwrap()
            .execute("UPDATE cgka_schema_migrations SET name = name", [])
            .unwrap();
        mls.write_entity(label, b"current".to_vec(), None, &TestEntity(1))
            .unwrap();
        assert_eq!(
            mls.read_json::<u8>(label, b"missing".to_vec()).unwrap(),
            None
        );
        mls.lock()
            .unwrap()
            .trace_v2(
                TraceEventCodes::empty(),
                None::<fn(rusqlite::trace::TraceEvent<'_>)>,
            )
            .unwrap();
        assert_eq!(WORK.get(), (1, 0), "current-key SELECTs and legacy DELETEs");

        let key = b"imported".to_vec();
        let legacy = build_key_legacy(label.as_bytes(), key.clone());
        insert_raw_row(mls, label, &legacy, b"7".to_vec());
        assert_eq!(mls.read_json::<u8>(label, key.clone()).unwrap(), Some(7));
        let rolled_back = store.with_transaction(|_| {
            mls.delete_value(label, key.clone()).unwrap();
            assert_eq!(mls.read_json::<u8>(label, key.clone()).unwrap(), None);
            Err::<(), _>(StorageError::Backend("injected legacy rollback".into()))
        });
        assert!(
            matches!(rolled_back, Err(StorageError::Backend(message)) if message == "injected legacy rollback")
        );
        assert_eq!(mls.read_json::<u8>(label, key.clone()).unwrap(), Some(7));
        mls.write_entity(label, key.clone(), None, &TestEntity(8))
            .unwrap();
        assert_eq!(row_count(mls, &legacy), 0);
        assert_eq!(mls.read_json::<u8>(label, key).unwrap(), Some(8));
        let db = SharedDatabase::new();
        let reader = db.open();
        let writer = db.open();
        assert_eq!(
            reader
                .openmls
                .read_json::<u8>(label, b"external".to_vec())
                .unwrap(),
            None
        );
        let external_key = build_key_legacy(label.as_bytes(), b"external".to_vec());
        insert_raw_row(&writer.openmls, label, &external_key, b"9".to_vec());
        assert_eq!(
            reader
                .openmls
                .read_json::<u8>(label, b"external".to_vec())
                .unwrap(),
            Some(9)
        );
        // A commit on the writer invalidates the reader's data_version. The
        // owner's commit must refill its clean absence cache, so later misses
        // don't repeat the range probe.
        writer
            .openmls
            .delete_value(label, b"external".to_vec())
            .unwrap();
        reader
            .with_transaction(|_| {
                assert_eq!(
                    reader
                        .openmls
                        .read_json::<u8>(label, b"absent".to_vec())
                        .unwrap(),
                    None
                );
                Ok::<_, StorageError>(())
            })
            .unwrap();
        WORK.set((0, 0));
        reader
            .lock()
            .unwrap()
            .trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace))
            .unwrap();
        for _ in 0..2 {
            assert_eq!(
                reader
                    .openmls
                    .read_json::<u8>(label, b"absent".to_vec())
                    .unwrap(),
                None
            );
        }
        reader
            .lock()
            .unwrap()
            .trace_v2(
                TraceEventCodes::empty(),
                None::<fn(rusqlite::trace::TraceEvent<'_>)>,
            )
            .unwrap();
        assert_eq!(
            WORK.get(),
            (2, 0),
            "owner commit must prime the absence cache"
        );
    }

    #[test]
    fn committed_append_survives_failed_cache_refresh() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::cell::Cell;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        thread_local! { static PROBE: Cell<bool> = const { Cell::new(false) }; }
        fn trace(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(stmt, _) = event {
                PROBE.set(stmt.sql() == "PRAGMA data_version");
            }
        }
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        // Force a cold probe in the append's transaction, then interrupt SQL
        // only after COMMIT. The durable append must still report success.
        *mls.legacy_rows.lock().unwrap() = None;
        let commits = Arc::new(AtomicUsize::new(0));
        let failures = Arc::new(AtomicUsize::new(0));
        {
            let mut conn = mls.lock().unwrap();
            conn.trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace))
                .unwrap();
            let observed = commits.clone();
            conn.commit_hook(Some(move || {
                observed.fetch_add(1, Ordering::Relaxed);
                false
            }))
            .unwrap();
            let committed = commits.clone();
            let failed = failures.clone();
            conn.progress_handler(
                1,
                Some(move || {
                    if committed.load(Ordering::Relaxed) > 0 && PROBE.get() {
                        failed.fetch_add(1, Ordering::Relaxed);
                        true
                    } else {
                        false
                    }
                }),
            )
            .unwrap();
        }
        let label = OpenMlsValueLabel::test_public(b"RefreshList");
        let result = mls.append_entity(label, b"list".to_vec(), None, &TestEntity(7));
        {
            let mut conn = mls.lock().unwrap();
            conn.progress_handler(0, None::<fn() -> bool>).unwrap();
            conn.trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
                .unwrap();
            conn.commit_hook(None::<fn() -> bool>).unwrap();
        }
        assert!(
            failures.load(Ordering::Relaxed) > 0,
            "post-commit SQL must fail"
        );
        assert_eq!(commits.load(Ordering::Relaxed), 1);
        result.unwrap();
        assert_eq!(
            mls.read_list::<TestEntity>(label, b"list".to_vec())
                .unwrap(),
            vec![TestEntity(7)]
        );
    }

    #[test]
    fn cold_transaction_keeps_one_refresh_and_releases_it_on_rollback() {
        use cgka_traits::storage::{StorageError, StorageProvider};
        use std::sync::{Arc, atomic::Ordering};
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let label = OpenMlsValueLabel::test_public(b"ColdMiss");
        for rollback in [false, true] {
            *mls.legacy_rows.lock().unwrap() = None;
            let result = store.with_transaction(|_| {
                // A failed savepoint drops its callback and frees the slot.
                let result: Result<(), StorageError> = mls.connection.with_savepoint(|| {
                    mls.read_json::<u8>(label, b"missing".to_vec()).unwrap();
                    assert!(mls.legacy_refresh_pending.load(Ordering::Relaxed));
                    Err(StorageError::Backend("savepoint rollback".into()))
                });
                assert!(
                    matches!(result, Err(StorageError::Backend(s)) if s == "savepoint rollback")
                );
                assert!(!mls.legacy_refresh_pending.load(Ordering::Relaxed));
                for _ in 0..100 {
                    assert_eq!(
                        mls.read_json::<u8>(label, b"missing".to_vec()).unwrap(),
                        None
                    );
                    // One store clone and one drop guard, regardless of misses.
                    assert_eq!(Arc::strong_count(&mls.legacy_refresh_pending), 3);
                }
                if rollback {
                    Err(StorageError::Backend("owner rollback".into()))
                } else {
                    Ok(())
                }
            });
            if rollback {
                assert!(matches!(result, Err(StorageError::Backend(s)) if s == "owner rollback"));
            } else {
                result.unwrap();
            }
            assert!(!mls.legacy_refresh_pending.load(Ordering::Relaxed));
            assert_eq!(Arc::strong_count(&mls.legacy_refresh_pending), 1);
            assert_eq!(mls.legacy_rows.lock().unwrap().is_some(), !rollback);
        }
    }

    #[test]
    fn legacy_key_presence_uses_primary_key_range_seeks() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let conn = store.lock().unwrap();
        let prefix = super::super::labels::VALUE_STORAGE_KEY_V1;
        let mut successor = prefix.to_vec();
        *successor.last_mut().unwrap() += 1;
        let plan = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {LEGACY_ROWS_SQL}"))
            .unwrap()
            .query_map(params![CURRENT_VERSION, prefix, &successor], |row| {
                row.get::<_, String>(3)
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let lookups: Vec<_> = plan
            .iter()
            .filter(|line| line.contains("openmls_values"))
            .collect();
        assert_eq!(lookups.len(), 2, "{plan:?}");
        assert!(
            lookups
                .iter()
                .all(|line| line.starts_with("SEARCH ") && line.contains("storage_key")),
            "{plan:?}"
        );
        assert!(
            !lookups.iter().any(|line| line.starts_with("SCAN ")),
            "{plan:?}"
        );
        for (key, legacy) in [
            (&prefix[..prefix.len() - 1], true),
            (prefix, false),
            (successor.as_slice(), true),
        ] {
            conn.execute("INSERT INTO openmls_values(provider_version, label, storage_key, value) VALUES(?1, x'00', ?2, x'00')", params![CURRENT_VERSION, key]).unwrap();
            assert_eq!(
                store.openmls.has_legacy_rows(&conn).unwrap(),
                legacy,
                "{key:?}"
            );
            conn.execute("DELETE FROM openmls_values", []).unwrap();
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct TestEntity(u8);

    impl Entity<CURRENT_VERSION> for TestEntity {}

    #[test]
    fn secret_value_paths_select_zeroizing_buffers() {
        let label = OpenMlsValueLabel::test_secret(b"TestSecret");

        assert!(matches!(
            serialize_buffer(label, &TestEntity(7)).unwrap(),
            SerializedBuffer::Secret(_)
        ));
        assert!(matches!(
            SerializedBuffer::from_database(label, b"7".to_vec()),
            SerializedBuffer::Secret(_)
        ));

        // A list written by the serde_json era: elements are JSON documents.
        let mut list = SerializedList::deserialize(label, b"[[55],[56]]").unwrap();
        let encoded = [
            serialize_buffer(label, &TestEntity(7)).unwrap(),
            encode_legacy_json(label, &TestEntity(7)).unwrap(),
        ];
        list.remove_matching(&encoded);
        match list {
            SerializedList::Secret(values) => {
                assert_eq!(values.len(), 1);
                assert_eq!(values[0].as_slice(), b"8");
            }
            SerializedList::Public(_) => panic!("secret list used ordinary buffers"),
        }

        assert!(SerializedList::deserialize(label, b"[[55],").is_err());
    }

    /// Regression for #3798: `encode_legacy_json` must route secret labels
    /// through the two-pass exact-allocation `serialize_sensitive_json` path
    /// instead of an unzeroized `serde_json::to_vec` buffer.
    #[test]
    fn encode_legacy_json_routes_secret_labels_through_sensitive_serializer() {
        use std::cell::Cell;

        struct ExpandsOnSecondPass(Cell<bool>);

        impl Serialize for ExpandsOnSecondPass {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                if self.0.replace(false) {
                    serializer.serialize_str("short")
                } else {
                    serializer.serialize_str("expanded-on-second-pass-past-measured-size")
                }
            }
        }

        let secret_label = OpenMlsValueLabel::test_secret(b"SecretLegacy");
        let err = encode_legacy_json(secret_label, &ExpandsOnSecondPass(Cell::new(true)))
            .err()
            .expect("secret encode_legacy_json must use two-pass serialize_sensitive_json");
        assert!(
            err.to_string().contains("sensitive JSON changed size"),
            "{err:?}"
        );
    }

    #[test]
    fn list_push_appends_elements_in_the_current_encoding() {
        let mut public = SerializedList::Public(Vec::new());
        public
            .push(OpenMlsValueLabel::test_public(b"P"), &TestEntity(7))
            .unwrap();
        assert!(matches!(public, SerializedList::Public(values) if values == [[0, 3, 0, 7]]));

        let mut secret = SerializedList::Secret(Vec::new());
        secret
            .push(OpenMlsValueLabel::test_secret(b"S"), &TestEntity(8))
            .unwrap();
        assert!(matches!(
            secret,
            SerializedList::Secret(values) if values.len() == 1 && values[0].as_slice() == [0, 3, 0, 8]
        ));
    }

    #[test]
    fn values_decode_from_either_encoding_and_write_the_current_one() {
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct Blob {
            bytes: Vec<u8>,
            epoch: u64,
        }
        let blob = Blob {
            bytes: (0..=255).collect(),
            epoch: 7,
        };

        let json = serde_json::to_vec(&blob).unwrap();
        assert_eq!(decode::<Blob>(&json).unwrap(), blob);

        let label = OpenMlsValueLabel::test_public(b"Blob");
        let v2 = encode_legacy_v2(label, &blob).unwrap();
        assert!(v2.as_slice().starts_with(&VALUE_ENCODING_V2_PREFIX));
        assert_eq!(decode::<Blob>(v2.as_slice()).unwrap(), blob);

        let current = encode_public(label, &blob).unwrap();
        assert!(current.starts_with(&VALUE_ENCODING_V3_PREFIX));
        assert_eq!(decode::<Blob>(&current).unwrap(), blob);
        assert!(current.len() < v2.as_slice().len());
        assert!(v2.as_slice().len() < json.len());

        let secret = encode_secret(OpenMlsValueLabel::test_secret(b"Blob"), &blob).unwrap();
        assert_eq!(secret.as_slice(), current.as_slice());
        assert!(decode::<Blob>(b"\x00\x03\xff").is_err());
        assert!(decode::<Blob>(b"\x00\x02\xff").is_err());
        assert!(decode::<Blob>(b"[[55],").is_err());
    }

    #[test]
    fn stored_json_row_reads_back_and_is_rewritten_in_the_current_encoding() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let label = OpenMlsValueLabel::test_public(b"Legacy");

        mls.write_value(
            label,
            b"k".to_vec(),
            None,
            serde_json::to_vec(&TestEntity(9)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            mls.read_entity::<TestEntity>(label, b"k".to_vec()).unwrap(),
            Some(TestEntity(9))
        );

        mls.write_entity(label, b"k".to_vec(), None, &TestEntity(10))
            .unwrap();
        let raw = read_value_on_connection(
            &store.lock().unwrap(),
            &build_key(label.as_bytes(), b"k".to_vec()),
            label,
        )
        .unwrap()
        .unwrap();
        assert!(raw.as_slice().starts_with(&VALUE_ENCODING_V3_PREFIX));
        assert_eq!(
            mls.read_entity::<TestEntity>(label, b"k".to_vec()).unwrap(),
            Some(TestEntity(10))
        );
    }

    /// Legacy JSON, v2 MessagePack (`0x00 0x02`), and v3 (`0x00 0x03`) rows
    /// coexist in the same database, read identically, lazily promote to v3 on
    /// write, and mixed-encoding lists remove elements written by any era.
    #[test]
    fn json_v2_and_v3_rows_and_list_elements_coexist_and_promote_lazily() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let label = OpenMlsValueLabel::test_secret(b"Coexist");

        let json_val = serde_json::to_vec(&TestEntity(1)).unwrap();
        let v2_val = encode_legacy_v2(label, &TestEntity(2)).unwrap();
        mls.write_value(label, b"json".to_vec(), None, json_val)
            .unwrap();
        mls.write_value(label, b"v2".to_vec(), None, v2_val.as_slice().to_vec())
            .unwrap();
        mls.write_entity(label, b"v3".to_vec(), None, &TestEntity(3))
            .unwrap();

        assert_eq!(
            mls.read_entity::<TestEntity>(label, b"json".to_vec())
                .unwrap(),
            Some(TestEntity(1))
        );
        assert_eq!(
            mls.read_entity::<TestEntity>(label, b"v2".to_vec())
                .unwrap(),
            Some(TestEntity(2))
        );
        assert_eq!(
            mls.read_entity::<TestEntity>(label, b"v3".to_vec())
                .unwrap(),
            Some(TestEntity(3))
        );

        // Rewriting a v2 row promotes it to v3.
        mls.write_entity(label, b"v2".to_vec(), None, &TestEntity(20))
            .unwrap();
        let promoted = read_value_on_connection(
            &store.lock().unwrap(),
            &build_key(label.as_bytes(), b"v2".to_vec()),
            label,
        )
        .unwrap()
        .unwrap();
        assert!(promoted.as_slice().starts_with(&VALUE_ENCODING_V3_PREFIX));
        assert_eq!(
            mls.read_entity::<TestEntity>(label, b"v2".to_vec())
                .unwrap(),
            Some(TestEntity(20))
        );

        // Seed a v2-encoded list containing one JSON element and one v2 element,
        // append a v3 element, then remove each element by value.
        let list_label = OpenMlsValueLabel::test_public(b"MixedList");
        let list_key = b"refs".to_vec();
        let seed_elements: Vec<Vec<u8>> = vec![
            serde_json::to_vec(&TestEntity(11)).unwrap(),
            encode_legacy_v2(list_label, &TestEntity(12))
                .unwrap()
                .as_slice()
                .to_vec(),
        ];
        let v2_list = encode_legacy_v2(list_label, &seed_elements).unwrap();
        mls.write_value(
            list_label,
            list_key.clone(),
            None,
            v2_list.as_slice().to_vec(),
        )
        .unwrap();

        mls.append_entity(list_label, list_key.clone(), None, &TestEntity(13))
            .unwrap();
        assert_eq!(
            mls.read_list::<TestEntity>(list_label, list_key.clone())
                .unwrap(),
            vec![TestEntity(11), TestEntity(12), TestEntity(13)]
        );

        // Removing the v2-encoded element must match via `encode_legacy_v2`.
        mls.remove_entity(list_label, list_key.clone(), None, &TestEntity(12))
            .unwrap();
        assert_eq!(
            mls.read_list::<TestEntity>(list_label, list_key.clone())
                .unwrap(),
            vec![TestEntity(11), TestEntity(13)]
        );

        // Removing the legacy JSON-encoded element must match via `encode_legacy_json`.
        mls.remove_entity(list_label, list_key.clone(), None, &TestEntity(11))
            .unwrap();
        assert_eq!(
            mls.read_list::<TestEntity>(list_label, list_key.clone())
                .unwrap(),
            vec![TestEntity(13)]
        );

        // Removing the v3-encoded element leaves an empty list stored in v3.
        mls.remove_entity(list_label, list_key.clone(), None, &TestEntity(13))
            .unwrap();
        assert_eq!(
            mls.read_list::<TestEntity>(list_label, list_key.clone())
                .unwrap(),
            Vec::<TestEntity>::new()
        );
        let raw_list = read_value_on_connection(
            &store.lock().unwrap(),
            &build_key(list_label.as_bytes(), list_key),
            list_label,
        )
        .unwrap()
        .unwrap();
        assert!(raw_list.as_slice().starts_with(&VALUE_ENCODING_V3_PREFIX));
    }

    /// Every row is keyed from its own label: each write keys its row by
    /// the label it stores, which the key spells out. The owned KeyPackage
    /// list reads a stored bundle by its storage key alone (OpenMLS's
    /// `key_package`), while the KeyPackage count in `cross::group_writes`
    /// sees a write by its row's label. So that read returns only
    /// KeyPackage-labelled rows, and a REPLACE of a row with another label
    /// never deletes one (mdk#3273). Older builds' keys, still read and
    /// deleted, spell the label with no length; no other label is a prefix
    /// of `KeyPackage` or has it as one, so none of those is a bundle's key
    /// either.
    #[test]
    fn every_row_is_keyed_from_its_own_label() {
        use super::super::labels::{ALL_LABELS, KEY_PACKAGE_LABEL, label_of_key};

        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        for &label in ALL_LABELS {
            mls.write_entity(label, b"value".to_vec(), None, &TestEntity(1))
                .unwrap();
            for entity in [TestEntity(1), TestEntity(2)] {
                mls.append_entity(label, b"list".to_vec(), None, &entity)
                    .unwrap();
            }
            mls.remove_entity(label, b"list".to_vec(), None, &TestEntity(1))
                .unwrap();
        }
        let rows: Vec<(Vec<u8>, Vec<u8>)> = store
            .lock()
            .unwrap()
            .prepare("SELECT label, storage_key FROM openmls_values")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows.len(), 2 * ALL_LABELS.len());
        for (label, storage_key) in &rows {
            assert_eq!(
                label_of_key(storage_key),
                Some(label.as_slice()),
                "{:?}",
                String::from_utf8_lossy(label)
            );
        }

        let key_package = KEY_PACKAGE_LABEL.as_bytes();
        for label in ALL_LABELS.iter().map(|label| label.as_bytes()) {
            assert!(
                label == key_package
                    || !(label.starts_with(key_package) || key_package.starts_with(label)),
                "{:?}",
                String::from_utf8_lossy(label)
            );
        }
    }

    #[test]
    fn value_storage_key_length_delimits_label_and_key() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let label_a = OpenMlsValueLabel::test_public(b"A");
        let label_ab = OpenMlsValueLabel::test_public(b"AB");

        // These two rows collide under the legacy concatenation:
        // label("A") + key("BC") == label("AB") + key("C").
        mls.write_value(
            label_a,
            b"BC".to_vec(),
            None,
            serde_json::to_vec(&1u8).unwrap(),
        )
        .unwrap();
        mls.write_value(
            label_ab,
            b"C".to_vec(),
            None,
            serde_json::to_vec(&2u8).unwrap(),
        )
        .unwrap();

        assert_eq!(
            mls.read_json::<u8>(label_a, b"BC".to_vec()).unwrap(),
            Some(1)
        );
        assert_eq!(
            mls.read_json::<u8>(label_ab, b"C".to_vec()).unwrap(),
            Some(2)
        );
    }

    #[test]
    fn value_storage_reads_and_deletes_legacy_concatenated_key() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let label = OpenMlsValueLabel::test_public(b"LegacyValue");
        let key = b"row".to_vec();
        let legacy_key = build_key_legacy(label.as_bytes(), key.clone());

        insert_raw_row(mls, label, &legacy_key, serde_json::to_vec(&7u8).unwrap());

        assert_eq!(mls.read_json::<u8>(label, key.clone()).unwrap(), Some(7));

        mls.write_value(label, key.clone(), None, serde_json::to_vec(&8u8).unwrap())
            .unwrap();
        assert_eq!(
            row_count(mls, &legacy_key),
            0,
            "new write should migrate legacy row away"
        );
        assert_eq!(
            mls.read_json::<u8>(label, key.clone()).unwrap(),
            Some(8),
            "new length-delimited row must shadow the legacy row"
        );

        mls.delete_value(label, key.clone()).unwrap();
        assert_eq!(mls.read_json::<u8>(label, key).unwrap(), None);
    }

    #[test]
    fn list_storage_migrates_legacy_concatenated_key_on_mutation() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let label = OpenMlsValueLabel::test_public(b"LegacyList");
        let key = b"list".to_vec();
        let legacy_key = build_key_legacy(label.as_bytes(), key.clone());
        let legacy_list = vec![serde_json::to_vec(&TestEntity(1)).unwrap()];

        insert_raw_row(
            mls,
            label,
            &legacy_key,
            serde_json::to_vec(&legacy_list).unwrap(),
        );

        mls.append_entity(label, key.clone(), None, &TestEntity(2))
            .unwrap();
        assert_eq!(
            mls.read_list::<TestEntity>(label, key.clone()).unwrap(),
            vec![TestEntity(1), TestEntity(2)]
        );
        assert_eq!(
            row_count(mls, &legacy_key),
            0,
            "legacy row should be migrated away"
        );

        mls.remove_entity(label, key.clone(), None, &TestEntity(1))
            .unwrap();
        assert_eq!(
            mls.read_list::<TestEntity>(label, key).unwrap(),
            vec![TestEntity(2)]
        );
    }

    /// A list mutation writes the list under the current key and deletes the
    /// legacy-key row in one transaction: when the cleanup fails, the
    /// rewritten list rolls back with it instead of committing on its own.
    #[test]
    fn list_mutations_roll_back_when_the_legacy_cleanup_fails() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let label = OpenMlsValueLabel::test_public(b"LegacyList");
        let key = b"list".to_vec();
        let legacy_key = build_key_legacy(label.as_bytes(), key.clone());
        let legacy_list = vec![serde_json::to_vec(&TestEntity(1)).unwrap()];
        insert_raw_row(
            mls,
            label,
            &legacy_key,
            serde_json::to_vec(&legacy_list).unwrap(),
        );
        mls.lock()
            .unwrap()
            .execute_batch(&format!(
                "CREATE TRIGGER fail_legacy_cleanup
                 BEFORE DELETE ON openmls_values
                 WHEN hex(OLD.storage_key) = '{}'
                 BEGIN
                    SELECT RAISE(ABORT, 'injected legacy cleanup failure');
                 END;",
                hex::encode_upper(&legacy_key)
            ))
            .unwrap();

        let append = mls.append_entity(label, key.clone(), None, &TestEntity(2));
        assert_injected_cleanup_failure(append);
        let remove = mls.remove_entity(label, key.clone(), None, &TestEntity(1));
        assert_injected_cleanup_failure(remove);

        assert_eq!(
            row_count(mls, &build_key(label.as_bytes(), key.clone())),
            0,
            "the rewritten list must roll back with its failed cleanup"
        );
        assert_eq!(
            mls.read_list::<TestEntity>(label, key).unwrap(),
            vec![TestEntity(1)]
        );
    }

    /// OpenMLS writes made inside the engine's transaction take the joined
    /// branch of each mutation. That branch must clear legacy-key rows as the
    /// self-owned one does, or a later read falls back to the stale row.
    #[test]
    fn mutations_inside_a_callers_transaction_also_clear_legacy_rows() {
        use cgka_traits::storage::{StorageError, StorageProvider};

        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let value_label = OpenMlsValueLabel::test_public(b"LegacyValue");
        let list_label = OpenMlsValueLabel::test_public(b"LegacyList");
        let key = b"row".to_vec();
        let legacy_list_key = build_key_legacy(list_label.as_bytes(), key.clone());
        insert_raw_row(
            mls,
            value_label,
            &build_key_legacy(value_label.as_bytes(), key.clone()),
            serde_json::to_vec(&7u8).unwrap(),
        );
        let legacy_list = [TestEntity(1), TestEntity(2)].map(|e| serde_json::to_vec(&e).unwrap());
        insert_raw_row(
            mls,
            list_label,
            &legacy_list_key,
            serde_json::to_vec(&legacy_list).unwrap(),
        );

        store
            .with_transaction(|_| {
                mls.delete_value(value_label, key.clone()).unwrap();
                mls.remove_entity(list_label, key.clone(), None, &TestEntity(1))
                    .unwrap();
                Ok::<_, StorageError>(())
            })
            .unwrap();

        assert_eq!(mls.read_json::<u8>(value_label, key.clone()).unwrap(), None);
        assert_eq!(
            mls.read_list::<TestEntity>(list_label, key).unwrap(),
            vec![TestEntity(2)]
        );
        assert_eq!(row_count(mls, &legacy_list_key), 0);
    }

    fn assert_injected_cleanup_failure(result: Result<(), SqliteOpenMlsStorageError>) {
        let error = result.expect_err("the injected cleanup failure must surface");
        assert!(
            error
                .to_string()
                .contains("injected legacy cleanup failure"),
            "{error}"
        );
    }

    /// A list mutation reads the list inside its write transaction (#39): an
    /// element another connection appends while this one waits for the write
    /// lock survives, rather than being overwritten by a list read before it.
    #[test]
    fn list_mutations_keep_an_append_committed_while_they_wait() {
        let db = SharedDatabase::new();
        let store = db.open();
        let label = OpenMlsValueLabel::test_public(b"List");
        let key = b"list".to_vec();
        store
            .openmls
            .append_entity(label, key.clone(), None, &TestEntity(1))
            .unwrap();
        let append_elsewhere = |entity: u8| {
            let key = key.clone();
            move |other: &SqliteAccountStorage| {
                other
                    .openmls
                    .append_entity(label, key, None, &TestEntity(entity))
                    .unwrap();
            }
        };

        let blocker = db.hold_write_lock(Release::WhenTheStoreWaits, append_elsewhere(2));
        store
            .openmls
            .append_entity(label, key.clone(), None, &TestEntity(3))
            .unwrap();
        blocker.join();
        let blocker = db.hold_write_lock(Release::WhenTheStoreWaits, append_elsewhere(4));
        store
            .openmls
            .remove_entity(label, key.clone(), None, &TestEntity(1))
            .unwrap();
        blocker.join();

        assert_eq!(
            store.openmls.read_list::<TestEntity>(label, key).unwrap(),
            vec![TestEntity(2), TestEntity(3), TestEntity(4)]
        );
    }

    fn insert_raw_row(
        mls: &SqliteOpenMlsStorage,
        label: OpenMlsValueLabel,
        storage_key: &[u8],
        value: Vec<u8>,
    ) {
        mls.lock()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO openmls_values
                    (provider_version, label, storage_key, group_key, value)
                 VALUES (?1, ?2, ?3, NULL, ?4)",
                params![CURRENT_VERSION, label.as_bytes(), storage_key, value],
            )
            .unwrap();
    }

    fn row_count(mls: &SqliteOpenMlsStorage, storage_key: &[u8]) -> i64 {
        mls.lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM openmls_values
                 WHERE provider_version = ?1 AND storage_key = ?2",
                params![CURRENT_VERSION, storage_key],
                |row| row.get(0),
            )
            .unwrap()
    }
}
