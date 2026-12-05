//! Ephemeral `OpenMlsProvider` adapter composed from the engine's OpenMLS
//! crypto/rand provider and the storage's OpenMLS side.
//!
//! Per the accessor-composition pattern (see the `feedback` memory on
//! OpenMLS delegation), the engine does not implement `OpenMlsProvider`
//! itself. It materializes one per MLS call via [`EngineOpenMlsProvider`].
//! Cheap (two refs); lets us avoid hand-forwarding 50+ storage methods.
//!
//! This module is the single internal boundary naming the concrete OpenMLS
//! cryptographic backend ([`EngineCrypto`] and [`new_crypto`]). Swapping or
//! A/B-testing OpenMLS crypto providers is localized here.
//!
//! Production retains `openmls_rust_crypto::RustCrypto` (Config A):
//! `openmls_libcrux_crypto` currently delegates Ed25519 verification to
//! non-strict `hacl::ed25519::verify` without weak/small-order public-key or
//! `R` checks, which would introduce a `0x0001` verification divergence against
//! existing `RustCrypto` clients. `openmls_libcrux_crypto` and
//! `draft-ietf-mls-pq-ciphersuites` remain dev-only for PQ KATs.

use cgka_traits::storage::StorageProvider;
use openmls_rust_crypto::RustCrypto;
use openmls_traits::OpenMlsProvider;

/// Concrete OpenMLS crypto and random provider used by [`Engine`] and its
/// stateless helpers.
pub type EngineCrypto = RustCrypto;

/// Instantiate the engine's OpenMLS crypto and random provider.
pub fn new_crypto() -> EngineCrypto {
    RustCrypto::default()
}

pub struct EngineOpenMlsProvider<'a, S: StorageProvider> {
    crypto: &'a EngineCrypto,
    storage: &'a S::Mls,
}

impl<'a, S: StorageProvider> EngineOpenMlsProvider<'a, S> {
    pub fn new(crypto: &'a EngineCrypto, storage: &'a S::Mls) -> Self {
        Self { crypto, storage }
    }
}

impl<'a, S: StorageProvider> OpenMlsProvider for EngineOpenMlsProvider<'a, S> {
    type CryptoProvider = EngineCrypto;
    type RandProvider = EngineCrypto;
    type StorageProvider = S::Mls;

    fn crypto(&self) -> &Self::CryptoProvider {
        self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        self.crypto
    }

    fn storage(&self) -> &Self::StorageProvider {
        self.storage
    }
}
