//! Engine-internal view of a group's live state plus a value-type snapshot
//! that crosses the peeler boundary.
//!
//! Peeler calls use [`GroupContextSnapshot`], a value type the engine
//! materializes before each wrap or peel operation. The snapshot can outlive
//! the group state that supplied its exporter material.
//!
//! The [`GroupContext`] trait stays as an engine-internal abstraction (so
//! `CgkaEngine::group_context` can return something richer than a snapshot
//! if the application layer asks). It must **not** cross the peeler
//! interface.

use crate::types::EpochId;
use std::collections::HashMap;
use std::fmt;
use std::ops::Deref;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Heap-owned secret bytes that are wiped when dropped and redacted from `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.0.as_slice()
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

/// Engine-internal live view of a group. Application code can query this via
/// `CgkaEngine::group_context`. Peeler code must not — the peeler uses
/// [`GroupContextSnapshot`].
pub trait GroupContext: Send + Sync {
    fn epoch(&self) -> EpochId;
    fn exporter_secret(&self, label: &str, length: usize) -> Option<SecretBytes>;
    fn transport_group_id(&self) -> Option<Vec<u8>>;
}

/// Value-type snapshot of a [`GroupContext`] carrying exactly the secrets a
/// specific peeler is authorized to see.
///
/// Constructed fresh per peeler call. The `labels` argument to
/// [`GroupContextSnapshot::from_context`] names which exporter secrets the
/// snapshot should materialize — per-peeler isolation comes for free.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct GroupContextSnapshot {
    epoch: EpochId,
    exporter_secrets: HashMap<String, SecretBytes>,
    transport_group_id: Option<Vec<u8>>,
}

impl GroupContextSnapshot {
    /// Materialize a snapshot from a live [`GroupContext`], copying only the
    /// exporter secrets named in `labels`. Default secret length is 32 bytes.
    pub fn from_context(ctx: &dyn GroupContext, labels: &[&str]) -> Self {
        let mut exporter_secrets = HashMap::new();
        for label in labels {
            if let Some(secret) = ctx.exporter_secret(label, 32) {
                exporter_secrets.insert((*label).to_string(), secret);
            }
        }
        Self {
            epoch: ctx.epoch(),
            exporter_secrets,
            transport_group_id: ctx.transport_group_id(),
        }
    }

    /// Hand-build a snapshot. Useful in tests / harness.
    pub fn new(
        epoch: EpochId,
        exporter_secrets: HashMap<String, Vec<u8>>,
        transport_group_id: Option<Vec<u8>>,
    ) -> Self {
        let exporter_secrets = exporter_secrets
            .into_iter()
            .map(|(label, secret)| (label, SecretBytes::new(secret)))
            .collect();
        Self {
            epoch,
            exporter_secrets,
            transport_group_id,
        }
    }

    pub fn epoch(&self) -> EpochId {
        self.epoch
    }

    pub fn exporter_secret(&self, label: &str) -> Option<&[u8]> {
        self.exporter_secrets
            .get(label)
            .map(|secret| secret.as_slice())
    }

    pub fn transport_group_id(&self) -> Option<&[u8]> {
        self.transport_group_id.as_deref()
    }
}

impl fmt::Debug for GroupContextSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupContextSnapshot")
            .field("epoch", &self.epoch)
            .field("exporter_secret_count", &self.exporter_secrets.len())
            .field("transport_group_id", &self.transport_group_id)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_debug_redacts_exporter_secret_bytes() {
        let mut exporter_secrets = HashMap::new();
        exporter_secrets.insert("test/exporter".to_owned(), b"super secret bytes".to_vec());
        let snapshot = GroupContextSnapshot::new(EpochId(7), exporter_secrets, None);

        let rendered = format!("{snapshot:?}");

        assert_eq!(
            rendered,
            "GroupContextSnapshot { epoch: EpochId(7), exporter_secret_count: 1, transport_group_id: None }"
        );
    }

    #[test]
    fn secret_bytes_debug_redacts_bytes_and_zeroizes_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SecretBytes>();

        let secret = SecretBytes::new(vec![0xde, 0xad, 0xbe, 0xef, 0x42, 0x99]);
        let rendered = format!("{secret:?}");
        assert!(
            rendered.contains("<redacted>"),
            "SecretBytes Debug must render redaction marker: {rendered}"
        );
        assert!(
            !rendered.contains("222, 173, 190, 239") && !rendered.contains("deadbeef"),
            "SecretBytes Debug must not expose raw bytes: {rendered}"
        );
    }
}
