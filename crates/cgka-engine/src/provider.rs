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
//! existing `RustCrypto` clients. `openmls_libcrux_crypto` remains dev-only for
//! cross-provider KATs, while provisional post-quantum ciphersuites are gated
//! behind the non-default `pq-ciphersuites-experimental` feature (marmot-protocol/mdk#3974,
//! #3973 Option A).

use cgka_traits::storage::StorageProvider;
use openmls_rust_crypto::RustCrypto;
use openmls_traits::OpenMlsProvider;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::Ciphersuite;

/// Concrete OpenMLS crypto and random provider used by [`Engine`] and its
/// stateless helpers.
pub type EngineCrypto = RustCrypto;

/// Instantiate the engine's OpenMLS crypto and random provider.
pub fn new_crypto() -> EngineCrypto {
    RustCrypto::default()
}

/// Returns whether [`Engine`] supports configuring or operating `suite` in
/// this build.
///
/// Requires `crypto.supports(suite).is_ok()`. Without the non-default
/// `pq-ciphersuites-experimental` Cargo feature, only [`crate::engine::DEFAULT_CIPHERSUITE`]
/// (`0x0001`) is accepted even when `[dev-dependencies]` or workspace-hack
/// unify `draft-ietf-mls-pq-ciphersuites` in test builds
/// (`spec/foundation/mls-protocol.md:11-15`). With `pq-ciphersuites-experimental`
/// enabled, `DEFAULT_CIPHERSUITE` plus experimental PQ suites supported by
/// `crypto` are accepted while off-spec classical suites remain rejected (#3973
/// Option A, #3974 Phase A2).
pub(crate) fn engine_supports_ciphersuite(crypto: &EngineCrypto, suite: Ciphersuite) -> bool {
    if crypto.supports(suite).is_err() {
        return false;
    }
    if suite == crate::engine::DEFAULT_CIPHERSUITE {
        return true;
    }
    #[cfg(feature = "pq-ciphersuites-experimental")]
    {
        matches!(
            suite,
            Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44
                | Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65
                | Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87
        )
    }
    #[cfg(not(feature = "pq-ciphersuites-experimental"))]
    {
        false
    }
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
