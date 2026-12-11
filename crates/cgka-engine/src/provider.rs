//! Ephemeral `OpenMlsProvider` adapter composed from the engine's OpenMLS
//! crypto provider and the storage's OpenMLS side.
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
//! cross-provider KATs, while the experimental `draft-08` post-quantum
//! ciphersuite `0x0020` is gated behind the non-default
//! `pq-ciphersuites-experimental` feature (marmot-protocol/mdk#3974, #3973
//! Option A).

use cgka_traits::storage::StorageProvider;
use openmls_rust_crypto::RustCrypto;
use openmls_traits::OpenMlsProvider;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::Ciphersuite;

/// Concrete OpenMLS crypto provider used by [`Engine`] and its stateless
/// helpers.
pub type EngineCrypto = RustCrypto;

/// Instantiate the engine's OpenMLS crypto provider.
pub fn new_crypto() -> EngineCrypto {
    RustCrypto::default()
}

/// The Marmot ciphersuites this build operates, weakest first
/// (`registries.md#ciphersuites`). A suite's position is its ReInit upgrade
/// and creator preference rank, and every suite after the classical
/// [`crate::engine::DEFAULT_CIPHERSUITE`] is post-quantum.
///
/// Named by OpenMLS variant so moving to IANA's final codepoints is a pin bump
/// (#3973 Option A). The `pq-ciphersuites-experimental` Cargo feature adds the
/// provisional post-quantum suite; without it OpenMLS may not define the
/// variant and this build operates only `0x0001`. The other draft-08 suites
/// (`MLDSA65`, `MLDSA87`) stay out until they are supported end to end (#4234).
const MARMOT_CIPHERSUITES: &[Ciphersuite] = &[
    crate::engine::DEFAULT_CIPHERSUITE,
    #[cfg(feature = "pq-ciphersuites-experimental")]
    Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
];

/// Ciphersuite ids another or an earlier build could publish a derived
/// secondary KeyPackage slot under and this build does not operate, so the
/// slot stays withdrawable: the provisional suite where this build leaves it
/// out (a sibling on a `pq-ciphersuites-experimental` build may publish it),
/// and the draft-08 suites that feature accepted before #4234. When a
/// codepoint moves, its old id joins this list.
const RETIRED_SECONDARY_CIPHERSUITE_IDS: &[u16] = &[
    #[cfg(not(feature = "pq-ciphersuites-experimental"))]
    0x0020,
    0x0021,
    0x0022,
];

/// `suite`'s rank among [`MARMOT_CIPHERSUITES`] (1 for the classical default),
/// or `None` for a suite this build does not operate. A ReInit may only move
/// a group to a higher rank, and a creator prefers the highest rank every
/// invitee supports.
pub fn ciphersuite_security_rank(suite: Ciphersuite) -> Option<u8> {
    let position = MARMOT_CIPHERSUITES.iter().position(|&s| s == suite)?;
    u8::try_from(position + 1).ok()
}

/// Whether `suite` is a post-quantum suite this build operates.
pub fn is_post_quantum_ciphersuite(suite: Ciphersuite) -> bool {
    ciphersuite_security_rank(suite).is_some_and(|rank| rank > 1)
}

/// [`is_post_quantum_ciphersuite`] for a raw ciphersuite id.
pub fn is_post_quantum_ciphersuite_id(id: u16) -> bool {
    Ciphersuite::try_from(id).is_ok_and(is_post_quantum_ciphersuite)
}

/// Every non-default ciphersuite id a derived secondary KeyPackage slot may
/// be published under: the post-quantum suites this build operates, then the
/// ids it does not operate but another build may have used, for scanning persisted slots across restarts (for example,
/// removed-device secondary slot cleanup).
pub fn known_secondary_ciphersuite_ids() -> impl Iterator<Item = u16> {
    MARMOT_CIPHERSUITES
        .iter()
        .copied()
        .filter(|&suite| is_post_quantum_ciphersuite(suite))
        .map(u16::from)
        .chain(RETIRED_SECONDARY_CIPHERSUITE_IDS.iter().copied())
}

/// Returns whether [`Engine`] supports configuring or operating `suite` in
/// this build: one of [`MARMOT_CIPHERSUITES`] that `crypto` supports. Test
/// builds may unify OpenMLS's `draft-ietf-mls-pq-ciphersuites` feature through
/// `[dev-dependencies]` or workspace-hack; that alone does not admit a
/// post-quantum suite (`spec/foundation/mls-protocol.md:11-15`).
pub(crate) fn engine_supports_ciphersuite(crypto: &EngineCrypto, suite: Ciphersuite) -> bool {
    crypto.supports(suite).is_ok() && MARMOT_CIPHERSUITES.contains(&suite)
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
    type StorageProvider = S::Mls;

    fn crypto(&self) -> &Self::CryptoProvider {
        self.crypto
    }

    fn storage(&self) -> &Self::StorageProvider {
        self.storage
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::DEFAULT_CIPHERSUITE;

    const PQ_128: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
    const PQ_192: Ciphersuite = Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65;
    const PQ_256: Ciphersuite = Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87;

    /// One table answers rank, post-quantum and the secondary-slot scan: the
    /// `MLDSA65`/`MLDSA87` suites rank nowhere and count as classical, and the
    /// provisional suite ranks above the default only where this build
    /// operates it. Every build still scans all three for a derived slot,
    /// since a sibling on another build may have published one.
    #[test]
    fn marmot_ciphersuites_rank_classify_and_scan_from_one_table() {
        assert_eq!(ciphersuite_security_rank(DEFAULT_CIPHERSUITE), Some(1));
        assert!(!is_post_quantum_ciphersuite(DEFAULT_CIPHERSUITE));
        for unsupported in [
            PQ_192,
            PQ_256,
            Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
        ] {
            assert_eq!(ciphersuite_security_rank(unsupported), None);
            assert!(!is_post_quantum_ciphersuite(unsupported));
            assert!(!engine_supports_ciphersuite(&new_crypto(), unsupported));
        }
        assert!(!is_post_quantum_ciphersuite_id(0xffff));

        assert_eq!(
            known_secondary_ciphersuite_ids().collect::<Vec<_>>(),
            [PQ_128, PQ_192, PQ_256].map(u16::from)
        );
        #[cfg(feature = "pq-ciphersuites-experimental")]
        {
            assert_eq!(ciphersuite_security_rank(PQ_128), Some(2));
            assert!(is_post_quantum_ciphersuite_id(u16::from(PQ_128)));
            assert!(engine_supports_ciphersuite(&new_crypto(), PQ_128));
        }
        #[cfg(not(feature = "pq-ciphersuites-experimental"))]
        {
            assert_eq!(ciphersuite_security_rank(PQ_128), None);
            assert!(!is_post_quantum_ciphersuite_id(u16::from(PQ_128)));
            assert!(!engine_supports_ciphersuite(&new_crypto(), PQ_128));
        }
    }
}
