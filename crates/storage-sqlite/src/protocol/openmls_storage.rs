mod labels;
mod provider;
mod value_codec_v3;
mod value_store;

use crate::base::connection::CachedSql;
use crate::base::connection::SharedConnection;
use cgka_traits::peeler::LocalWelcomeWrapKey;
use cgka_traits::storage::{StorageError, StorageResult, StoredKeyPackageBundle};
use cgka_traits::transport::Timestamp;
use cgka_traits::types::GroupId as MarmotGroupId;
use openmls::prelude::KeyPackageRef;
use openmls_traits::storage::{CURRENT_VERSION, traits as openmls_storage_traits};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{ZeroizeOnDrop, Zeroizing};

#[derive(Clone, Debug)]
pub struct SqliteOpenMlsStorage {
    pub(crate) connection: SharedConnection,
    legacy_rows: std::sync::Arc<std::sync::Mutex<Option<value_store::LegacyRows>>>,
    legacy_refresh_pending: std::sync::Arc<std::sync::atomic::AtomicBool>,
    legacy_changes: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl SqliteOpenMlsStorage {
    pub(crate) fn new(connection: SharedConnection) -> StorageResult<Self> {
        let legacy_changes = value_store::install_legacy_tracking(&*connection.lock()?)
            .map_err(crate::base::codec::map_sqlite_error)?;
        let storage = Self {
            connection,
            legacy_rows: Default::default(),
            legacy_changes,
            legacy_refresh_pending: Default::default(),
        };
        storage
            .has_legacy_rows(&*storage.connection.lock()?)
            .map_err(crate::base::codec::map_sqlite_error)?;
        Ok(storage)
    }

    pub(crate) fn group_key<GroupId: Serialize>(
        group_id: &GroupId,
    ) -> Result<Vec<u8>, SqliteOpenMlsStorageError> {
        Ok(serde_json::to_vec(group_id)?)
    }

    /// Borrow the shared connection, preserving the [`StorageError`] variant.
    ///
    /// Flattening it to a stringly-typed lock error would erase the
    /// distinction the variants exist for — most importantly
    /// [`StorageError::Closed`], which every OpenMLS value-store path can now
    /// see when a host closes the store to release its file locks before
    /// suspension. That has to stay reportable as orderly shutdown rather than
    /// as an opaque lock fault.
    fn lock(
        &self,
    ) -> Result<crate::base::connection::ConnectionGuard<'_>, SqliteOpenMlsStorageError> {
        Ok(self.connection.lock()?)
    }

    pub(crate) fn stored_key_package_bundles<
        B: openmls_storage_traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
    ) -> StorageResult<Vec<StoredKeyPackageBundle<B>>> {
        use rusqlite::params;

        let (raw_rows, lookup_refs) = {
            let connection = self.connection.lock()?;
            let raw_rows = read_raw_key_package_rows(&connection)?;
            let mut lookup_refs = Vec::with_capacity(raw_rows.len());
            for (storage_key, _) in &raw_rows {
                let lookup_ref = match classify_kp_storage_key(storage_key) {
                    KeyPackageStorageKeyKind::Current(raw_ref) => Some(raw_ref),
                    KeyPackageStorageKeyKind::Legacy {
                        raw_ref,
                        canonical_key_json,
                    } => {
                        let current_key = labels::build_key(
                            labels::KEY_PACKAGE_LABEL.as_bytes(),
                            canonical_key_json,
                        );
                        // OpenMLS point lookup selects by `(provider_version, storage_key)`
                        // regardless of `label`, so any row at the current storage key
                        // shadows the legacy key even if it carries a mismatched label.
                        let shadowed: bool = connection
                            .query_row_cached(
                                "SELECT EXISTS(
                                     SELECT 1
                                     FROM openmls_values
                                     WHERE provider_version = ?1 AND storage_key = ?2
                                 )",
                                params![CURRENT_VERSION, current_key],
                                |row| row.get(0),
                            )
                            .map_err(crate::base::codec::map_sqlite_error)?;
                        (!shadowed).then_some(raw_ref)
                    }
                    KeyPackageStorageKeyKind::Other => None,
                };
                lookup_refs.push(lookup_ref);
            }
            (raw_rows, lookup_refs)
        };

        let mut out = Vec::with_capacity(raw_rows.len());
        for ((storage_key, raw_value), lookup_key_package_ref) in
            raw_rows.into_iter().zip(lookup_refs)
        {
            let bundle = match value_store::decode::<B>(raw_value.as_slice()) {
                Ok(bundle) => Some(bundle),
                Err(err) if err.is_undecodable_value() => None,
                Err(err) => return Err(map_openmls_storage_error(err)),
            };
            out.push(StoredKeyPackageBundle {
                storage_key,
                bundle,
                lookup_key_package_ref,
            });
        }
        Ok(out)
    }

    pub(crate) fn has_stored_key_package_bundles(&self) -> StorageResult<bool> {
        use rusqlite::params;

        let connection = self.connection.lock()?;
        connection
            .query_row_cached(
                "SELECT EXISTS(
                     SELECT 1
                     FROM openmls_values
                     WHERE provider_version = ?1 AND label = ?2
                 )",
                params![CURRENT_VERSION, labels::KEY_PACKAGE_LABEL.as_bytes()],
                |row| row.get(0),
            )
            .map_err(crate::base::codec::map_sqlite_error)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn stored_key_package_input_summaries(
        &self,
    ) -> StorageResult<Vec<StoredKeyPackageInputSummary>> {
        use openmls::prelude::KeyPackageBundle;
        use openmls::treesync::LeafNodeSource;
        use sha2::{Digest as _, Sha256};

        let raw_rows = {
            let connection = self.connection.lock()?;
            read_raw_key_package_rows(&connection)?
        };

        let mut out = Vec::with_capacity(raw_rows.len());
        for (storage_key, raw_value) in raw_rows {
            let value_sha256: [u8; 32] = Sha256::digest(raw_value.as_slice()).into();
            let lifetime = match value_store::decode::<KeyPackageBundle>(raw_value.as_slice()) {
                Ok(bundle) => match bundle.key_package().leaf_node().leaf_node_source() {
                    LeafNodeSource::KeyPackage(lifetime) => {
                        Some((lifetime.not_before(), lifetime.not_after()))
                    }
                    _ => None,
                },
                Err(err) if err.is_undecodable_value() => None,
                Err(err) => return Err(map_openmls_storage_error(err)),
            };
            out.push(StoredKeyPackageInputSummary {
                storage_key,
                value_sha256,
                lifetime,
            });
        }
        Ok(out)
    }

    pub(crate) fn delete_stored_key_package_bundle(&self, storage_key: &[u8]) -> StorageResult<()> {
        use openmls_traits::storage::CURRENT_VERSION;
        use rusqlite::params;

        let raw_kp_ref = extract_raw_kp_ref_from_storage_key(storage_key);
        self.connection.with_transaction(|| {
            {
                let connection = self.connection.lock()?;
                self.connection.note_openmls_write();
                connection
                    .execute_cached(
                        "DELETE FROM openmls_values
                         WHERE provider_version = ?1 AND label = ?2 AND storage_key = ?3",
                        params![
                            CURRENT_VERSION,
                            labels::KEY_PACKAGE_LABEL.as_bytes(),
                            storage_key
                        ],
                    )
                    .map_err(crate::base::codec::map_sqlite_error)?;
            }
            if let Some(raw_ref) = raw_kp_ref {
                self.delete_value(labels::WELCOME_WRAP_KEY_LABEL, raw_ref)
                    .map_err(map_openmls_storage_error)?;
            }
            Ok(())
        })
    }

    pub(crate) fn put_welcome_wrap_key(&self, key: &LocalWelcomeWrapKey) -> StorageResult<()> {
        let stored = StoredWelcomeWrapKeyV1::from_local(key);
        self.write_json(
            labels::WELCOME_WRAP_KEY_LABEL,
            key.key_package_ref.clone(),
            None,
            &stored,
        )
        .map_err(map_openmls_storage_error)
    }

    pub(crate) fn welcome_wrap_key(
        &self,
        key_package_ref: &[u8],
    ) -> StorageResult<Option<LocalWelcomeWrapKey>> {
        self.read_json::<StoredWelcomeWrapKeyV1>(
            labels::WELCOME_WRAP_KEY_LABEL,
            key_package_ref.to_vec(),
        )
        .map_err(map_openmls_storage_error)
        .map(|opt| opt.map(StoredWelcomeWrapKeyV1::into_local))
    }

    pub(crate) fn list_welcome_wrap_keys(&self) -> StorageResult<Vec<LocalWelcomeWrapKey>> {
        use openmls_traits::storage::CURRENT_VERSION;
        use rusqlite::params;

        let connection = self.connection.lock()?;
        let mut statement = connection
            .prepare_cached(
                "SELECT value
                 FROM openmls_values
                 WHERE provider_version = ?1 AND label = ?2
                 ORDER BY storage_key",
            )
            .map_err(crate::base::codec::map_sqlite_error)?;
        let rows = statement
            .query_map(
                params![CURRENT_VERSION, labels::WELCOME_WRAP_KEY_LABEL.as_bytes()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .map_err(crate::base::codec::map_sqlite_error)?;
        let mut out = Vec::new();
        for row in rows {
            let raw = Zeroizing::new(row.map_err(crate::base::codec::map_sqlite_error)?);
            let stored: StoredWelcomeWrapKeyV1 =
                value_store::decode(&raw).map_err(map_openmls_storage_error)?;
            out.push(stored.into_local());
        }
        Ok(out)
    }

    pub(crate) fn delete_welcome_wrap_key(&self, key_package_ref: &[u8]) -> StorageResult<()> {
        self.delete_value(labels::WELCOME_WRAP_KEY_LABEL, key_package_ref.to_vec())
            .map_err(map_openmls_storage_error)
    }

    pub(crate) fn delete_key_packages_and_wrap_keys_by_raw_refs_tx(
        conn: &rusqlite::Connection,
        raw_refs: &std::collections::BTreeSet<Vec<u8>>,
    ) -> StorageResult<()> {
        use openmls_traits::storage::CURRENT_VERSION;
        use rusqlite::params;

        if raw_refs.is_empty() {
            return Ok(());
        }
        let kp_keys = {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT storage_key
                     FROM openmls_values
                     WHERE provider_version = ?1 AND label = ?2",
                )
                .map_err(crate::base::codec::map_sqlite_error)?;
            stmt.query_map(
                params![CURRENT_VERSION, labels::KEY_PACKAGE_LABEL.as_bytes()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .map_err(crate::base::codec::map_sqlite_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(crate::base::codec::map_sqlite_error)?
        };
        for storage_key in kp_keys {
            if extract_raw_kp_ref_from_storage_key(&storage_key)
                .is_some_and(|raw| raw_refs.contains(&raw))
            {
                conn.execute_cached(
                    "DELETE FROM openmls_values WHERE provider_version = ?1 AND storage_key = ?2",
                    params![CURRENT_VERSION, storage_key],
                )
                .map_err(crate::base::codec::map_sqlite_error)?;
            }
        }
        for raw_ref in raw_refs {
            for storage_key in [
                labels::build_key(labels::WELCOME_WRAP_KEY_LABEL.as_bytes(), raw_ref),
                labels::build_key_legacy(labels::WELCOME_WRAP_KEY_LABEL.as_bytes(), raw_ref),
            ] {
                conn.execute_cached(
                    "DELETE FROM openmls_values WHERE provider_version = ?1 AND storage_key = ?2",
                    params![CURRENT_VERSION, storage_key],
                )
                .map_err(crate::base::codec::map_sqlite_error)?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
struct StoredWelcomeWrapKeyV1 {
    key_package_ref: Vec<u8>,
    kem_id: u16,
    wrap_pk: Vec<u8>,
    #[serde(with = "serde_zeroizing_bytes")]
    wrap_sk: Zeroizing<Vec<u8>>,
    created_at: u64,
    #[serde(default)]
    not_after: Option<u64>,
    delivery_kind: u8,
}

impl StoredWelcomeWrapKeyV1 {
    fn from_local(key: &LocalWelcomeWrapKey) -> Self {
        Self {
            key_package_ref: key.key_package_ref.clone(),
            kem_id: key.kem_id,
            wrap_pk: key.wrap_pk.clone(),
            wrap_sk: key.wrap_sk.clone(),
            created_at: key.created_at.0,
            not_after: key.not_after.map(|ts| ts.0),
            delivery_kind: key.delivery_kind,
        }
    }

    fn into_local(mut self) -> LocalWelcomeWrapKey {
        LocalWelcomeWrapKey {
            key_package_ref: std::mem::take(&mut self.key_package_ref),
            kem_id: self.kem_id,
            wrap_pk: std::mem::take(&mut self.wrap_pk),
            wrap_sk: std::mem::replace(&mut self.wrap_sk, Zeroizing::new(Vec::new())),
            created_at: Timestamp(self.created_at),
            not_after: self.not_after.map(Timestamp),
            delivery_kind: self.delivery_kind,
        }
    }
}

mod serde_zeroizing_bytes {
    use super::*;
    use serde::de::{self, SeqAccess, Visitor};

    pub(super) fn serialize<S: Serializer>(
        value: &Zeroizing<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value.as_slice())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<Vec<u8>>, D::Error> {
        struct BytesVisitor;

        impl<'de> Visitor<'de> for BytesVisitor {
            type Value = Zeroizing<Vec<u8>>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("byte array or byte sequence")
            }

            fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<Self::Value, E> {
                Ok(Zeroizing::new(value.to_vec()))
            }

            fn visit_byte_buf<E: de::Error>(self, value: Vec<u8>) -> Result<Self::Value, E> {
                Ok(Zeroizing::new(value))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Zeroizing::new(Vec::with_capacity(seq.size_hint().unwrap_or(0)));
                while let Some(byte) = seq.next_element::<u8>()? {
                    out.push(byte);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_any(BytesVisitor)
    }
}

/// Summary of one stored OpenMLS KeyPackage row for test oracles that verify
/// read-state caching without invoking the engine's ownership rules: the
/// storage key, a SHA-256 digest of the stored value bytes, and the bundle's
/// `(not_before, not_after)` lifetime decoded through the shared OpenMLS value
/// codec (`value_store::decode::<KeyPackageBundle>`) when the row carries a
/// `LeafNodeSource::KeyPackage` lifetime.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredKeyPackageInputSummary {
    pub storage_key: Vec<u8>,
    pub value_sha256: [u8; 32],
    pub lifetime: Option<(u64, u64)>,
}

type RawKeyPackageRow = (Vec<u8>, Zeroizing<Vec<u8>>);

fn read_raw_key_package_rows(
    connection: &rusqlite::Connection,
) -> StorageResult<Vec<RawKeyPackageRow>> {
    use rusqlite::params;

    let mut statement = connection
        .prepare_cached(
            "SELECT storage_key, value
             FROM openmls_values
             WHERE provider_version = ?1 AND label = ?2
             ORDER BY storage_key",
        )
        .map_err(crate::base::codec::map_sqlite_error)?;
    let rows = statement
        .query_map(
            params![CURRENT_VERSION, labels::KEY_PACKAGE_LABEL.as_bytes()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    Zeroizing::new(row.get::<_, Vec<u8>>(1)?),
                ))
            },
        )
        .map_err(crate::base::codec::map_sqlite_error)?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(crate::base::codec::map_sqlite_error)
}

enum SplitKpStorageKey<'a> {
    Current(&'a [u8]),
    Legacy(&'a [u8]),
    Other,
}

enum KeyPackageStorageKeyKind<'a> {
    Current(Vec<u8>),
    Legacy {
        raw_ref: Vec<u8>,
        canonical_key_json: &'a [u8],
    },
    Other,
}

pub(super) fn extract_raw_hash_ref_from_json(json_bytes: &[u8]) -> Option<Vec<u8>> {
    serde_json::from_slice::<KeyPackageRef>(json_bytes)
        .ok()
        .map(|hash_ref| hash_ref.as_slice().to_vec())
}

fn canonical_raw_hash_ref_from_json(json_bytes: &[u8]) -> Option<Vec<u8>> {
    let hash_ref = serde_json::from_slice::<KeyPackageRef>(json_bytes).ok()?;
    let canonical = serde_json::to_vec(&hash_ref).ok()?;
    (canonical.as_slice() == json_bytes).then(|| hash_ref.as_slice().to_vec())
}

fn split_kp_storage_key(storage_key: &[u8]) -> SplitKpStorageKey<'_> {
    use openmls_traits::storage::CURRENT_VERSION;

    let version_suffix = CURRENT_VERSION.to_be_bytes();
    let kp_label = labels::KEY_PACKAGE_LABEL.as_bytes();
    if let Some(rest) = storage_key.strip_prefix(labels::VALUE_STORAGE_KEY_V1) {
        let Some((label_len_bytes, rest)) = rest.split_first_chunk::<8>() else {
            return SplitKpStorageKey::Other;
        };
        let Ok(label_len) = usize::try_from(u64::from_be_bytes(*label_len_bytes)) else {
            return SplitKpStorageKey::Other;
        };
        let Some((label, rest)) = rest.split_at_checked(label_len) else {
            return SplitKpStorageKey::Other;
        };
        if label != kp_label {
            return SplitKpStorageKey::Other;
        }
        let Some((key_len_bytes, rest)) = rest.split_first_chunk::<8>() else {
            return SplitKpStorageKey::Other;
        };
        let Ok(key_len) = usize::try_from(u64::from_be_bytes(*key_len_bytes)) else {
            return SplitKpStorageKey::Other;
        };
        let Some((key, rest)) = rest.split_at_checked(key_len) else {
            return SplitKpStorageKey::Other;
        };
        if rest != version_suffix {
            return SplitKpStorageKey::Other;
        }
        return SplitKpStorageKey::Current(key);
    }
    match storage_key
        .strip_prefix(kp_label)
        .and_then(|rest| rest.strip_suffix(&version_suffix))
    {
        Some(inner) => SplitKpStorageKey::Legacy(inner),
        None => SplitKpStorageKey::Other,
    }
}

fn classify_kp_storage_key(storage_key: &[u8]) -> KeyPackageStorageKeyKind<'_> {
    match split_kp_storage_key(storage_key) {
        SplitKpStorageKey::Current(key) => canonical_raw_hash_ref_from_json(key).map_or(
            KeyPackageStorageKeyKind::Other,
            KeyPackageStorageKeyKind::Current,
        ),
        SplitKpStorageKey::Legacy(key) => canonical_raw_hash_ref_from_json(key).map_or(
            KeyPackageStorageKeyKind::Other,
            |raw_ref| KeyPackageStorageKeyKind::Legacy {
                raw_ref,
                canonical_key_json: key,
            },
        ),
        SplitKpStorageKey::Other => KeyPackageStorageKeyKind::Other,
    }
}

fn extract_raw_kp_ref_from_storage_key(storage_key: &[u8]) -> Option<Vec<u8>> {
    match split_kp_storage_key(storage_key) {
        SplitKpStorageKey::Current(key) | SplitKpStorageKey::Legacy(key) => {
            extract_raw_hash_ref_from_json(key)
        }
        SplitKpStorageKey::Other => None,
    }
}

fn map_openmls_storage_error(error: SqliteOpenMlsStorageError) -> StorageError {
    match error {
        SqliteOpenMlsStorageError::Storage(storage) => storage,
        SqliteOpenMlsStorageError::Sqlite(sqlite) => crate::base::codec::map_sqlite_error(sqlite),
        other => StorageError::Serialization(other.to_string()),
    }
}

/// The label of a stored KeyPackage bundle, one of the rows the owned
/// KeyPackage list reads (mdk#3273).
pub(crate) fn key_package_label() -> &'static [u8] {
    labels::KEY_PACKAGE_LABEL.as_bytes()
}

/// Labels of the per-message ratchet: rows an application message or a
/// secret export advances without changing the group's commit-derived state
/// (mdk#3273).
pub(crate) fn ratchet_labels() -> [&'static [u8]; 2] {
    [
        labels::MESSAGE_SECRETS_LABEL.as_bytes(),
        labels::APPLICATION_EXPORT_TREE_LABEL.as_bytes(),
    ]
}

pub(crate) fn mls_group_key(group_id: &MarmotGroupId) -> StorageResult<Vec<u8>> {
    let mls_group_id = openmls::group::GroupId::from_slice(group_id.as_slice());
    SqliteOpenMlsStorage::group_key(&mls_group_id)
        .map_err(|e| StorageError::Serialization(e.to_string()))
}

#[derive(thiserror::Error, Debug)]
pub enum SqliteOpenMlsStorageError {
    #[error("storage failure: {0}")]
    Storage(#[from] StorageError),
    #[error("sqlite failure: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization failure: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("encoding failure: {0}")]
    Encode(#[from] rmp_serde::encode::Error),
    #[error("decoding failure: {0}")]
    Decode(#[from] rmp_serde::decode::Error),
    #[error("queued proposal reference was present without a queued proposal")]
    MissingQueuedProposal,
}

impl crate::base::connection::TransientError for SqliteOpenMlsStorageError {
    fn is_busy(&self) -> bool {
        match self {
            SqliteOpenMlsStorageError::Sqlite(error) => crate::base::codec::is_busy_error(error),
            _ => false,
        }
    }
}
