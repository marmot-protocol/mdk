//! Version marker for storing OpenMLS `KeyPackage` rows in the v3 compact
//! binary + blob-deduplicating encoding (`[0x00, 0x03]`).
//!
//! Migration 0263 switched all other `openmls_values` labels to v3 while
//! leaving `KeyPackage` rows on `serde_json` because the engine parsed raw
//! bytes from `StoredKeyPackageBundle::value`. Now that `KeyPackageBundleStorage`
//! decodes rows through the storage codec, newly written `KeyPackage` rows use
//! v3 too while legacy JSON and v2 MessagePack rows remain readable
//! indefinitely. This no-op version bump ensures older binaries at schema
//! version <= 268 refuse to open upgraded databases with
//! `UnsupportedSchemaVersion` instead of treating v3 `KeyPackage` rows as
//! invalid JSON and retiring them on session open.

use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(_tx: &Transaction<'_>) -> StorageResult<()> {
    Ok(())
}
