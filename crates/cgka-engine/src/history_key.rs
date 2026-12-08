//! History keys (mdk#2628 4.1, D34 item 2): this device's HPKE key pair for
//! account sync, and sealing to and opening with it.
//!
//! A device's history key is an HPKE key pair under its ciphersuite (for
//! example, X25519 under `0x0001`). The private half stays in this device's
//! account-device storage next to its MLS signer
//! ([`cgka_traits::storage::AccountDeviceHistoryKeyStorage`]), keyed per
//! `(marmot_identity, ciphersuite)`; the public half goes in this device's own
//! roster entry (`history_key`), so siblings can seal chat history to it. A
//! device has one key per ciphersuite and never rotates it.
//!
//! Sealing is MLS's `EncryptWithLabel` (RFC 9420, section 5.1.3) with the label
//! "Marmot History": HPKE base mode, with the label and the caller's context
//! as `info` and an empty AAD. The context says what the sealed value is for,
//! so a value sealed for one purpose never opens for another. The sealed form
//! is MLS's `HPKECiphertext`. A value that does not decode or open, or a
//! recipient key that is not one of the ciphersuite's public keys, gives
//! `None`, never an error: the roster may hold any bytes as a history key, and
//! a bad one only means that device gets no history.

use crate::engine::Engine;
use cgka_traits::SecretBytes;
use cgka_traits::app_components::encode_component_vectors;
use cgka_traits::error::EngineError;
use cgka_traits::storage::{AccountDeviceHistoryKey, StorageProvider};
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{Ciphersuite, HpkeCiphertext, HpkeKeyPair, HpkePrivateKey};
use tls_codec::{Deserialize as _, Serialize as _};

/// `EncryptWithLabel`'s label for "Marmot History" (RFC 9420, section 5.1.3).
const ENCRYPT_LABEL: &[u8] = b"MLS 1.0 Marmot History";

/// A fresh history key pair under `ciphersuite`, derived from random input
/// keying material the way MLS derives leaf encryption keys.
pub fn generate_history_key_pair<C: OpenMlsCrypto>(
    crypto: &C,
    ciphersuite: Ciphersuite,
) -> Result<HpkeKeyPair, EngineError> {
    // Held as a private key so it is zeroized on drop.
    let ikm = HpkePrivateKey::from(
        crypto
            .random_vec(ciphersuite.hash_length())
            .map_err(|e| EngineError::Backend(format!("history key input: {e:?}")))?,
    );
    crypto
        .derive_hpke_keypair(ciphersuite.hpke_config(), &ikm)
        .map_err(|e| EngineError::Backend(format!("history key derivation: {e:?}")))
}

/// `plaintext` sealed to `recipient_public_key` for `context`, or `None`
/// when the key is not one HPKE under `ciphersuite` can seal to.
pub fn seal_history<C: OpenMlsCrypto>(
    crypto: &C,
    ciphersuite: Ciphersuite,
    recipient_public_key: &[u8],
    context: &[u8],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    seal_with_label(
        crypto,
        ciphersuite,
        ENCRYPT_LABEL,
        recipient_public_key,
        context,
        plaintext,
    )
}

/// MLS's `EncryptWithLabel` under `label` (already prefixed "MLS 1.0 "),
/// as [`seal_history`] describes, for any of Marmot's sealing labels.
pub(crate) fn seal_with_label<C: OpenMlsCrypto>(
    crypto: &C,
    ciphersuite: Ciphersuite,
    label: &[u8],
    recipient_public_key: &[u8],
    context: &[u8],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let sealed = crypto
        .hpke_seal(
            ciphersuite.hpke_config(),
            recipient_public_key,
            &encrypt_context(label, context),
            &[],
            plaintext,
        )
        .ok()?;
    sealed.tls_serialize_detached().ok()
}

/// `sealed` opened with `private_key` for `context`, or `None` when it does
/// not decode exactly or does not open: it was sealed to another key, for
/// another context, or altered.
pub fn open_history<C: OpenMlsCrypto>(
    crypto: &C,
    ciphersuite: Ciphersuite,
    private_key: &[u8],
    context: &[u8],
    sealed: &[u8],
) -> Option<SecretBytes> {
    open_with_label(
        crypto,
        ciphersuite,
        ENCRYPT_LABEL,
        private_key,
        context,
        sealed,
    )
}

/// MLS's `DecryptWithLabel` under `label`, as [`open_history`] describes.
pub(crate) fn open_with_label<C: OpenMlsCrypto>(
    crypto: &C,
    ciphersuite: Ciphersuite,
    label: &[u8],
    private_key: &[u8],
    context: &[u8],
    sealed: &[u8],
) -> Option<SecretBytes> {
    let mut cursor = sealed;
    let ciphertext = HpkeCiphertext::tls_deserialize(&mut cursor).ok()?;
    if !cursor.is_empty() {
        return None;
    }
    crypto
        .hpke_open(
            ciphersuite.hpke_config(),
            &ciphertext,
            private_key,
            &encrypt_context(label, context),
            &[],
        )
        .ok()
        .map(SecretBytes::new)
}

/// MLS's `EncryptContext`: the label, then the context, each a vector.
fn encrypt_context(label: &[u8], context: &[u8]) -> Vec<u8> {
    encode_component_vectors(&[label, context])
}

impl<S: StorageProvider> Engine<S> {
    /// The public half of this device's history key under `self.ciphersuite`.
    pub fn history_public_key(&self) -> Result<Vec<u8>, EngineError> {
        self.history_public_key_for_ciphersuite(self.ciphersuite)
    }

    /// The public half of this device's history key under `ciphersuite`. The
    /// first call generates the key pair and stores it before returning, so
    /// the key a roster entry is given is always one this device can open with.
    pub fn history_public_key_for_ciphersuite(
        &self,
        ciphersuite: Ciphersuite,
    ) -> Result<Vec<u8>, EngineError> {
        self.ensure_ciphersuite_supported(ciphersuite)?;
        if let Some(key) = self.stored_history_key(ciphersuite)? {
            return Ok(key.public_key);
        }
        let pair = generate_history_key_pair(&self.crypto, ciphersuite)?;
        let stored =
            self.storage
                .put_account_device_history_key_if_absent(&AccountDeviceHistoryKey {
                    marmot_identity: self.identity.self_id().clone(),
                    ciphersuite: u16::from(ciphersuite),
                    public_key: pair.public,
                    private_key: pair.private.to_vec().into(),
                })?;
        self.check_history_key_ciphersuite(&stored, ciphersuite)?;
        Ok(stored.public_key)
    }

    /// `plaintext` sealed to a sibling's history key under `self.ciphersuite`
    /// for `context`, or `None` when that key is not one this device can seal
    /// to.
    pub fn seal_history(
        &self,
        recipient_public_key: &[u8],
        context: &[u8],
        plaintext: &[u8],
    ) -> Option<Vec<u8>> {
        seal_history(
            &self.crypto,
            self.ciphersuite,
            recipient_public_key,
            context,
            plaintext,
        )
    }

    /// `plaintext` sealed to a sibling's history key under `ciphersuite` for
    /// `context`, or `Ok(None)` when that key is not one HPKE under
    /// `ciphersuite` can seal to.
    pub fn seal_history_for_ciphersuite(
        &self,
        recipient_public_key: &[u8],
        context: &[u8],
        plaintext: &[u8],
        ciphersuite: Ciphersuite,
    ) -> Result<Option<Vec<u8>>, EngineError> {
        self.ensure_ciphersuite_supported(ciphersuite)?;
        Ok(seal_history(
            &self.crypto,
            ciphersuite,
            recipient_public_key,
            context,
            plaintext,
        ))
    }

    /// `sealed` opened with this device's history key under `self.ciphersuite`
    /// for `context`, or `None` when it does not open or this device has no
    /// history key yet.
    pub fn open_history(
        &self,
        context: &[u8],
        sealed: &[u8],
    ) -> Result<Option<SecretBytes>, EngineError> {
        self.open_history_for_ciphersuite(context, sealed, self.ciphersuite)
    }

    /// `sealed` opened with this device's history key under `ciphersuite` for
    /// `context`, or `Ok(None)` when it does not open or this device has no
    /// history key for `ciphersuite` yet.
    pub fn open_history_for_ciphersuite(
        &self,
        context: &[u8],
        sealed: &[u8],
        ciphersuite: Ciphersuite,
    ) -> Result<Option<SecretBytes>, EngineError> {
        self.ensure_ciphersuite_supported(ciphersuite)?;
        let Some(key) = self.stored_history_key(ciphersuite)? else {
            return Ok(None);
        };
        Ok(open_history(
            &self.crypto,
            ciphersuite,
            &key.private_key,
            context,
            sealed,
        ))
    }

    fn stored_history_key(
        &self,
        ciphersuite: Ciphersuite,
    ) -> Result<Option<AccountDeviceHistoryKey>, EngineError> {
        let Some(key) = self
            .storage
            .account_device_history_key(self.identity.self_id(), u16::from(ciphersuite))?
        else {
            return Ok(None);
        };
        self.check_history_key_ciphersuite(&key, ciphersuite)?;
        Ok(Some(key))
    }

    fn check_history_key_ciphersuite(
        &self,
        key: &AccountDeviceHistoryKey,
        ciphersuite: Ciphersuite,
    ) -> Result<(), EngineError> {
        if key.ciphersuite == u16::from(ciphersuite) {
            Ok(())
        } else {
            Err(EngineError::UnsupportedCiphersuite {
                got: key.ciphersuite,
                required: u16::from(ciphersuite),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::DEFAULT_CIPHERSUITE;
    use openmls_rust_crypto::RustCrypto;

    const CONTEXT: &[u8] = b"chat, slots and offer";

    fn key_pair(crypto: &RustCrypto) -> HpkeKeyPair {
        generate_history_key_pair(crypto, DEFAULT_CIPHERSUITE).unwrap()
    }

    #[test]
    fn a_sealed_value_opens_only_with_its_key_and_context() {
        let crypto = RustCrypto::default();
        let pair = key_pair(&crypto);
        assert_eq!(pair.public.len(), 32);
        let sealed = seal_history(
            &crypto,
            DEFAULT_CIPHERSUITE,
            &pair.public,
            CONTEXT,
            b"bundle",
        )
        .unwrap();

        assert_eq!(
            open_history(
                &crypto,
                DEFAULT_CIPHERSUITE,
                &pair.private,
                CONTEXT,
                &sealed
            ),
            Some(SecretBytes::new(b"bundle".to_vec()))
        );
        assert_eq!(
            open_history(
                &crypto,
                DEFAULT_CIPHERSUITE,
                &pair.private,
                b"another",
                &sealed
            ),
            None
        );
        let other = key_pair(&crypto);
        assert_eq!(
            open_history(
                &crypto,
                DEFAULT_CIPHERSUITE,
                &other.private,
                CONTEXT,
                &sealed
            ),
            None
        );
    }

    #[test]
    fn a_sealed_value_is_mls_hpke_ciphertext_and_opens_only_exactly() {
        let crypto = RustCrypto::default();
        let pair = key_pair(&crypto);
        let sealed = seal_history(
            &crypto,
            DEFAULT_CIPHERSUITE,
            &pair.public,
            CONTEXT,
            b"bundle",
        )
        .unwrap();
        // kem_output<V> (32 bytes) then ciphertext<V> (6 + 16 bytes).
        assert_eq!(sealed.len(), 1 + 32 + 1 + 6 + 16);
        assert_eq!(sealed[0], 32);
        // A history delivery's key and hash: its ciphertext's length takes
        // two bytes.
        let delivery = seal_history(
            &crypto,
            DEFAULT_CIPHERSUITE,
            &pair.public,
            CONTEXT,
            &[0; 64],
        )
        .unwrap();
        assert_eq!(delivery.len(), 1 + 32 + 2 + 64 + 16);

        let mut trailing = sealed.clone();
        trailing.push(0);
        assert_eq!(
            open_history(
                &crypto,
                DEFAULT_CIPHERSUITE,
                &pair.private,
                CONTEXT,
                &trailing
            ),
            None
        );
        let mut altered = sealed.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert_eq!(
            open_history(
                &crypto,
                DEFAULT_CIPHERSUITE,
                &pair.private,
                CONTEXT,
                &altered
            ),
            None
        );
        assert_eq!(
            open_history(
                &crypto,
                DEFAULT_CIPHERSUITE,
                &pair.private,
                CONTEXT,
                &sealed[..10]
            ),
            None
        );
    }

    #[test]
    fn a_key_that_is_no_public_key_seals_nothing() {
        let crypto = RustCrypto::default();
        for bad in [vec![], vec![7; 31], vec![7; 33]] {
            assert_eq!(
                seal_history(&crypto, DEFAULT_CIPHERSUITE, &bad, CONTEXT, b"bundle"),
                None
            );
        }
    }

    #[test]
    fn the_label_separates_history_from_other_mls_encryption() {
        let crypto = RustCrypto::default();
        let pair = key_pair(&crypto);
        // Independently literal EncryptContext: two one-byte-length vectors.
        // Round-tripping through our two helpers cannot pin their shared label.
        let history_info = b"\x16MLS 1.0 Marmot History\x15chat, slots and offer";
        let sealed = seal_history(
            &crypto,
            DEFAULT_CIPHERSUITE,
            &pair.public,
            CONTEXT,
            b"bundle",
        )
        .unwrap();
        let ciphertext = HpkeCiphertext::tls_deserialize_exact(&sealed).unwrap();
        assert_eq!(
            crypto
                .hpke_open(
                    DEFAULT_CIPHERSUITE.hpke_config(),
                    &ciphertext,
                    &pair.private,
                    history_info,
                    &[],
                )
                .ok(),
            Some(b"bundle".to_vec()),
        );
        let independently_sealed = crypto
            .hpke_seal(
                DEFAULT_CIPHERSUITE.hpke_config(),
                &pair.public,
                history_info,
                &[],
                b"independent history",
            )
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        assert_eq!(
            open_history(
                &crypto,
                DEFAULT_CIPHERSUITE,
                &pair.private,
                CONTEXT,
                &independently_sealed,
            ),
            Some(SecretBytes::new(b"independent history".to_vec())),
        );
        // The same key and context under MLS's own Welcome label.
        let welcome_info = encode_component_vectors(&[b"MLS 1.0 Welcome", CONTEXT]);
        let sealed = crypto
            .hpke_seal(
                DEFAULT_CIPHERSUITE.hpke_config(),
                &pair.public,
                &welcome_info,
                &[],
                b"bundle",
            )
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        assert_eq!(
            open_history(
                &crypto,
                DEFAULT_CIPHERSUITE,
                &pair.private,
                CONTEXT,
                &sealed
            ),
            None
        );
    }

    #[test]
    fn open_history_result_debug_redacts_decrypted_bytes() {
        let crypto = RustCrypto::default();
        let pair = key_pair(&crypto);
        let plaintext = [0xde, 0xad, 0xbe, 0xef, 0x13, 0x37, 0xca, 0xfe];
        let sealed = seal_history(
            &crypto,
            DEFAULT_CIPHERSUITE,
            &pair.public,
            CONTEXT,
            &plaintext,
        )
        .unwrap();

        let opened = open_history(
            &crypto,
            DEFAULT_CIPHERSUITE,
            &pair.private,
            CONTEXT,
            &sealed,
        )
        .unwrap();
        assert_eq!(opened.as_slice(), &plaintext);

        let rendered = format!("{opened:?}");
        assert!(
            rendered.contains("<redacted>"),
            "open_history Debug must show redaction marker: {rendered}"
        );
        assert!(
            !rendered.contains("222, 173, 190, 239") && !rendered.contains("deadbeef"),
            "open_history Debug must not expose decrypted bytes: {rendered}"
        );
    }

    #[test]
    fn a_mismatched_ciphersuite_row_is_refused() {
        let engine = crate::distributed_convergence::tests::test_engine();
        let bad_row = AccountDeviceHistoryKey {
            marmot_identity: engine.identity.self_id().clone(),
            ciphersuite: 3,
            public_key: vec![1; 32],
            private_key: vec![2; 32].into(),
        };
        assert!(matches!(
            engine.check_history_key_ciphersuite(&bad_row, DEFAULT_CIPHERSUITE),
            Err(EngineError::UnsupportedCiphersuite {
                got: 3,
                required: 1
            })
        ));
    }

    #[cfg(feature = "pq-ciphersuites-experimental")]
    #[test]
    fn mlkem768_x25519_history_key_round_trips_and_matches_spec_sizes() {
        let crypto = RustCrypto::default();
        let pq_suite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
        let pair = generate_history_key_pair(&crypto, pq_suite).unwrap();
        assert_eq!(pair.public.len(), 1_216);

        // 64-byte delivery plaintext (`key || ciphertext_sha256`):
        // 2-byte varint + 1,120-byte kem_output + 2-byte varint + 80-byte AEAD ciphertext = 1,204 B.
        let sealed = seal_history(&crypto, pq_suite, &pair.public, CONTEXT, &[0xa5; 64]).unwrap();
        assert_eq!(sealed.len(), 1_204);
        assert_eq!(sealed.len().div_ceil(3) * 4, 1_608);

        assert_eq!(
            open_history(&crypto, pq_suite, &pair.private, CONTEXT, &sealed),
            Some(SecretBytes::new(vec![0xa5; 64]))
        );
        assert_eq!(
            open_history(&crypto, pq_suite, &pair.private, b"wrong context", &sealed),
            None
        );

        let other = generate_history_key_pair(&crypto, pq_suite).unwrap();
        assert_eq!(
            open_history(&crypto, pq_suite, &other.private, CONTEXT, &sealed),
            None
        );

        let mut trailing = sealed.clone();
        trailing.push(0);
        assert_eq!(
            open_history(&crypto, pq_suite, &pair.private, CONTEXT, &trailing),
            None
        );
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            open_history(&crypto, pq_suite, &pair.private, CONTEXT, &tampered),
            None
        );
        assert_eq!(
            open_history(&crypto, pq_suite, &pair.private, CONTEXT, &sealed[..100]),
            None
        );

        let classical = generate_history_key_pair(&crypto, DEFAULT_CIPHERSUITE).unwrap();
        assert_eq!(
            seal_history(&crypto, pq_suite, &classical.public, CONTEXT, &[0; 64]),
            None
        );
        assert_eq!(
            seal_history(
                &crypto,
                DEFAULT_CIPHERSUITE,
                &pair.public,
                CONTEXT,
                &[0; 64]
            ),
            None
        );
    }
}
