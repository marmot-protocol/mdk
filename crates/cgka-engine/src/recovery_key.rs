//! Recovery keys (mdk#2628 4.4a, marmot#545): the key pair an account's backups
//! are sealed to, independent of any MLS group because a restoring device may
//! hold none.
//!
//! Two versions exist:
//!
//! - **Recovery Key v2 (current profile):** 24 BIP-39 English words carrying
//!   256 bits (32 bytes) of entropy, deriving an HPKE key pair under an explicit
//!   `(kem_id, kdf_id, aead_id)` suite — by default `MLKEM768-X25519` (`0x647a`,
//!   `draft-ietf-hpke-pq`), `HKDF-SHA384` (`0x0002`), `ChaCha20Poly1305`
//!   (`0x0003`):
//!
//!   ```text
//!   prk      = HKDF-SHA384-Extract(salt = "marmot recovery key v2", IKM = entropy)
//!   ikm      = HKDF-SHA384-Expand(prk, info = "marmot recovery key pair" || u16_be(kem_id), kem_seed_len)
//!   seed     = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", kem_seed_len)
//!   (sk, pk) = KemKeyGen(seed)
//!   tagged_pk = 0x02 || u16_be(kem_id) || u16_be(kdf_id) || u16_be(aead_id) || pk
//!   ```
//!
//!   Decoupled from MLS group ciphersuites (`supported_ciphersuites` stays
//!   `[0x0001]` while `#3973` gates PQ MLS). Sealing uses `EncryptWithLabel`
//!   (RFC 9420 §5.1.3) with label `"Marmot Backup"` under the tagged HPKE suite.
//!
//! - **Recovery Key v1 (legacy):** 12 BIP-39 English words carrying 128 bits
//!   (16 bytes) of entropy, deriving `DHKEM(X25519, HKDF-SHA256)` (`0x0001`'s
//!   HPKE) with a raw 32-byte `recovery_public_key`, retained for legacy 12-word
//!   restore and unreplaced 32-byte v1 roster keys.
//!
//! Devices keep only `recovery_public_key` in the roster (or kept locally
//! before founding a device group); words, entropy, and private keys never
//! reach persistent storage. Any malformed, truncated, unsupported, or
//! non-decrypting input returns `None`, never an error.

use crate::engine::Engine;
use crate::history_key::{open_with_label, seal_with_label};
use cgka_traits::SecretBytes;
use cgka_traits::app_components::encode_component_vectors;
use cgka_traits::error::EngineError;
use cgka_traits::storage::StorageProvider;
use hpke_rs::{Hpke, HpkePrivateKey as HpkeRsPrivateKey, HpkePublicKey as HpkeRsPublicKey, Mode};
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_rust_crypto::HpkeRustCrypto;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{
    Ciphersuite, HashType, HpkeCiphertext, HpkeKeyPair, HpkePrivateKey as OpenMlsHpkePrivateKey,
};
use tls_codec::{Deserialize as _, SecretVLBytes, Serialize as _};

/// The entropy 12 legacy v1 recovery words carry: 128 bits.
pub const RECOVERY_V1_ENTROPY_LEN: usize = 16;
/// The entropy 24 v2 recovery words carry: 256 bits.
pub const RECOVERY_V2_ENTROPY_LEN: usize = 32;
/// Encoded length of a legacy v1 raw X25519 recovery public key.
pub const RECOVERY_KEY_V1_PUBLIC_LEN: usize = 32;
/// Leading version byte for tagged Recovery Key v2 public keys.
pub const RECOVERY_KEY_V2_TAG: u8 = 0x02;
/// Byte length of the v2 prefix (`0x02 || kem_id || kdf_id || aead_id`).
pub const RECOVERY_KEY_V2_HEADER_LEN: usize = 7;
/// Default Recovery Key v2 HPKE KEM: `MLKEM768-X25519` (`draft-ietf-hpke-pq`).
pub const RECOVERY_KEY_V2_DEFAULT_KEM_ID: u16 = 0x647a;
/// Default Recovery Key v2 HPKE KDF: `HKDF-SHA384`.
pub const RECOVERY_KEY_V2_DEFAULT_KDF_ID: u16 = 0x0002;
/// Default Recovery Key v2 HPKE AEAD: `ChaCha20Poly1305`.
pub const RECOVERY_KEY_V2_DEFAULT_AEAD_ID: u16 = 0x0003;
/// Raw `MLKEM768-X25519` encapsulation key byte length (`1184 + 32`).
pub const RECOVERY_KEY_V2_DEFAULT_PUBLIC_LEN: usize = 1216;
/// Tagged Recovery Key v2 public key byte length (`7 + 1216`).
pub const RECOVERY_KEY_V2_DEFAULT_TAGGED_LEN: usize =
    RECOVERY_KEY_V2_HEADER_LEN + RECOVERY_KEY_V2_DEFAULT_PUBLIC_LEN;

/// Legacy v1 recovery keys use ciphersuite `0x0001`'s KEM and HPKE.
const RECOVERY_CIPHERSUITE_V1: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const DERIVE_V1_SALT: &[u8] = b"marmot recovery key v1";
const DERIVE_V2_SALT: &[u8] = b"marmot recovery key v2";
const DERIVE_INFO: &[u8] = b"marmot recovery key pair";
/// `EncryptWithLabel`'s label for "Marmot Backup" (RFC 9420, section 5.1.3).
const ENCRYPT_LABEL: &[u8] = b"MLS 1.0 Marmot Backup";

/// Recovery key protocol version (v1 legacy 12-word X25519, or v2 24-word PQ-hybrid HPKE).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecoveryKeyVersion {
    V1,
    V2,
}

impl RecoveryKeyVersion {
    /// Wire integer written to backup heads and pointers (`1` or `2`).
    pub const fn wire_version(self) -> u64 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
        }
    }
}

/// Explicit IANA HPKE `(kem_id, kdf_id, aead_id)` suite carried by a Recovery Key v2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RecoveryKeyHpkeSuite {
    pub kem_id: u16,
    pub kdf_id: u16,
    pub aead_id: u16,
}

impl RecoveryKeyHpkeSuite {
    /// Default Recovery Key v2 suite (`MLKEM768-X25519`, `HKDF-SHA384`, `ChaCha20Poly1305`).
    pub const DEFAULT_V2: Self = Self {
        kem_id: RECOVERY_KEY_V2_DEFAULT_KEM_ID,
        kdf_id: RECOVERY_KEY_V2_DEFAULT_KDF_ID,
        aead_id: RECOVERY_KEY_V2_DEFAULT_AEAD_ID,
    };

    /// Resolve a supported Recovery Key v2 HPKE tuple from wire identifiers.
    pub const fn from_ids(kem_id: u16, kdf_id: u16, aead_id: u16) -> Option<Self> {
        match (kem_id, kdf_id, aead_id) {
            (
                RECOVERY_KEY_V2_DEFAULT_KEM_ID,
                RECOVERY_KEY_V2_DEFAULT_KDF_ID,
                RECOVERY_KEY_V2_DEFAULT_AEAD_ID,
            ) => Some(Self::DEFAULT_V2),
            _ => None,
        }
    }

    /// Input length `Nsk` (in bytes) required by `DeriveKeyPair` for this KEM.
    pub const fn kem_seed_len(self) -> usize {
        match self.kem_id {
            RECOVERY_KEY_V2_DEFAULT_KEM_ID => 32,
            _ => 0,
        }
    }

    /// Raw public key byte length for this KEM.
    pub const fn public_key_len(self) -> usize {
        match self.kem_id {
            RECOVERY_KEY_V2_DEFAULT_KEM_ID => RECOVERY_KEY_V2_DEFAULT_PUBLIC_LEN,
            _ => 0,
        }
    }

    const fn hpke_algorithms(self) -> Option<(KemAlgorithm, KdfAlgorithm, AeadAlgorithm)> {
        match (self.kem_id, self.kdf_id, self.aead_id) {
            (
                RECOVERY_KEY_V2_DEFAULT_KEM_ID,
                RECOVERY_KEY_V2_DEFAULT_KDF_ID,
                RECOVERY_KEY_V2_DEFAULT_AEAD_ID,
            ) => Some((
                KemAlgorithm::XWingDraft06,
                KdfAlgorithm::HkdfSha384,
                AeadAlgorithm::ChaCha20Poly1305,
            )),
            _ => None,
        }
    }
}

/// Decoded roster `recovery_public_key` form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodedRecoveryPublicKey<'a> {
    /// Legacy v1 raw 32-byte X25519 public key.
    V1(&'a [u8; RECOVERY_KEY_V1_PUBLIC_LEN]),
    /// Recovery Key v2 tagged HPKE suite and raw encapsulation key bytes.
    V2 {
        suite: RecoveryKeyHpkeSuite,
        public_key: &'a [u8],
    },
}

impl DecodedRecoveryPublicKey<'_> {
    /// Protocol version of this decoded recovery public key.
    pub const fn version(&self) -> RecoveryKeyVersion {
        match self {
            Self::V1(_) => RecoveryKeyVersion::V1,
            Self::V2 { .. } => RecoveryKeyVersion::V2,
        }
    }
}

/// Parse an encoded `recovery_public_key` into v1 or supported v2.
///
/// Exactly 32 bytes always decodes as legacy v1 (even when the first byte is
/// `0x02`). Tagged v2 keys start with `0x02`, name a supported
/// `(kem_id, kdf_id, aead_id)` suite, and carry the suite's exact raw public key
/// length. Any other byte sequence is an unsealable hint and yields `None`.
pub fn parse_recovery_public_key(bytes: &[u8]) -> Option<DecodedRecoveryPublicKey<'_>> {
    if let Ok(pk) = <&[u8; RECOVERY_KEY_V1_PUBLIC_LEN]>::try_from(bytes) {
        return Some(DecodedRecoveryPublicKey::V1(pk));
    }
    if bytes.len() <= RECOVERY_KEY_V2_HEADER_LEN || bytes[0] != RECOVERY_KEY_V2_TAG {
        return None;
    }
    let kem_id = u16::from_be_bytes([bytes[1], bytes[2]]);
    let kdf_id = u16::from_be_bytes([bytes[3], bytes[4]]);
    let aead_id = u16::from_be_bytes([bytes[5], bytes[6]]);
    let suite = RecoveryKeyHpkeSuite::from_ids(kem_id, kdf_id, aead_id)?;
    let public_key = &bytes[RECOVERY_KEY_V2_HEADER_LEN..];
    (public_key.len() == suite.public_key_len())
        .then_some(DecodedRecoveryPublicKey::V2 { suite, public_key })
}

/// Version of `recovery_public_key` if it is a supported v1 or v2 key.
pub fn recovery_key_version(bytes: &[u8]) -> Option<RecoveryKeyVersion> {
    parse_recovery_public_key(bytes).map(|decoded| decoded.version())
}

/// Encode `0x02 || u16_be(kem_id) || u16_be(kdf_id) || u16_be(aead_id) || pk_bytes`.
pub fn encode_recovery_v2_public_key(
    suite: RecoveryKeyHpkeSuite,
    pk_bytes: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let suite = RecoveryKeyHpkeSuite::from_ids(suite.kem_id, suite.kdf_id, suite.aead_id)
        .ok_or_else(|| EngineError::Backend("unsupported recovery key v2 HPKE suite".into()))?;
    if pk_bytes.len() != suite.public_key_len() {
        return Err(EngineError::Backend(
            "invalid recovery key v2 public key length".into(),
        ));
    }
    let mut out = Vec::with_capacity(RECOVERY_KEY_V2_HEADER_LEN + pk_bytes.len());
    out.push(RECOVERY_KEY_V2_TAG);
    out.extend_from_slice(&suite.kem_id.to_be_bytes());
    out.extend_from_slice(&suite.kdf_id.to_be_bytes());
    out.extend_from_slice(&suite.aead_id.to_be_bytes());
    out.extend_from_slice(pk_bytes);
    Ok(out)
}

/// The legacy v1 recovery key pair `entropy` derives.
pub fn derive_recovery_key_pair_v1<C: OpenMlsCrypto>(
    crypto: &C,
    entropy: &[u8; RECOVERY_V1_ENTROPY_LEN],
) -> Result<HpkeKeyPair, EngineError> {
    // Both HKDF outputs are `SecretVLBytes`, zeroized on drop.
    let prk = crypto
        .hkdf_extract(HashType::Sha2_256, DERIVE_V1_SALT, entropy)
        .map_err(|e| EngineError::Backend(format!("recovery key v1 extract: {e:?}")))?;
    let ikm = crypto
        .hkdf_expand(
            HashType::Sha2_256,
            prk.as_slice(),
            DERIVE_INFO,
            RECOVERY_CIPHERSUITE_V1.hash_length(),
        )
        .map_err(|e| EngineError::Backend(format!("recovery key v1 expand: {e:?}")))?;
    crypto
        .derive_hpke_keypair(RECOVERY_CIPHERSUITE_V1.hpke_config(), ikm.as_slice())
        .map_err(|e| EngineError::Backend(format!("recovery key v1 derivation: {e:?}")))
}

fn derive_v2_prk_and_ikm<C: OpenMlsCrypto>(
    crypto: &C,
    entropy: &[u8; RECOVERY_V2_ENTROPY_LEN],
    suite: RecoveryKeyHpkeSuite,
) -> Result<(SecretVLBytes, SecretVLBytes), EngineError> {
    let suite = RecoveryKeyHpkeSuite::from_ids(suite.kem_id, suite.kdf_id, suite.aead_id)
        .ok_or_else(|| EngineError::Backend("unsupported recovery key v2 HPKE suite".into()))?;
    // Both HKDF outputs are `SecretVLBytes`, zeroized on drop.
    let prk = crypto
        .hkdf_extract(HashType::Sha2_384, DERIVE_V2_SALT, entropy)
        .map_err(|e| EngineError::Backend(format!("recovery key v2 extract: {e:?}")))?;
    let mut info = Vec::with_capacity(DERIVE_INFO.len() + 2);
    info.extend_from_slice(DERIVE_INFO);
    info.extend_from_slice(&suite.kem_id.to_be_bytes());
    let ikm = crypto
        .hkdf_expand(
            HashType::Sha2_384,
            prk.as_slice(),
            &info,
            suite.kem_seed_len(),
        )
        .map_err(|e| EngineError::Backend(format!("recovery key v2 expand: {e:?}")))?;
    Ok((prk, ikm))
}

/// The Recovery Key v2 HPKE key pair `entropy` derives under `suite`.
pub fn derive_recovery_key_pair_v2<C: OpenMlsCrypto>(
    crypto: &C,
    entropy: &[u8; RECOVERY_V2_ENTROPY_LEN],
    suite: RecoveryKeyHpkeSuite,
) -> Result<HpkeKeyPair, EngineError> {
    let (kem, kdf, aead) = suite
        .hpke_algorithms()
        .ok_or_else(|| EngineError::Backend("unsupported recovery key v2 HPKE suite".into()))?;
    let (_prk, ikm) = derive_v2_prk_and_ikm(crypto, entropy, suite)?;
    let hpke = Hpke::<HpkeRustCrypto>::try_new(Mode::Base, kem, kdf, aead)
        .map_err(|e| EngineError::Backend(format!("recovery key v2 hpke init: {e:?}")))?;
    let (sk, pk) = hpke
        .derive_key_pair(ikm.as_slice())
        .map_err(|e| EngineError::Backend(format!("recovery key v2 derivation: {e:?}")))?
        .into_keys();
    Ok(HpkeKeyPair {
        private: OpenMlsHpkePrivateKey::from(sk.as_slice().to_vec()),
        public: pk.as_slice().to_vec(),
    })
}

/// The tagged Recovery Key v2 public key `entropy` derives under `suite`.
pub fn recovery_v2_tagged_public_key<C: OpenMlsCrypto>(
    crypto: &C,
    entropy: &[u8; RECOVERY_V2_ENTROPY_LEN],
    suite: RecoveryKeyHpkeSuite,
) -> Result<Vec<u8>, EngineError> {
    let pair = derive_recovery_key_pair_v2(crypto, entropy, suite)?;
    encode_recovery_v2_public_key(suite, &pair.public)
}

fn encrypt_context(label: &[u8], context: &[u8]) -> Vec<u8> {
    encode_component_vectors(&[label, context])
}

fn seal_with_hpke_suite(
    suite: RecoveryKeyHpkeSuite,
    public_key: &[u8],
    context: &[u8],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let (kem, kdf, aead) = suite.hpke_algorithms()?;
    let mut hpke = Hpke::<HpkeRustCrypto>::try_new(Mode::Base, kem, kdf, aead).ok()?;
    let pk_r = HpkeRsPublicKey::new(public_key.to_vec());
    let info = encrypt_context(ENCRYPT_LABEL, context);
    let (enc, ct) = hpke
        .seal(&pk_r, &info, &[], plaintext, None, None, None)
        .ok()?;
    HpkeCiphertext {
        kem_output: enc.into(),
        ciphertext: ct.into(),
    }
    .tls_serialize_detached()
    .ok()
}

fn open_with_hpke_suite(
    suite: RecoveryKeyHpkeSuite,
    private_key: &[u8],
    context: &[u8],
    sealed: &[u8],
) -> Option<SecretBytes> {
    let (kem, kdf, aead) = suite.hpke_algorithms()?;
    let ciphertext = HpkeCiphertext::tls_deserialize_exact(sealed).ok()?;
    let hpke = Hpke::<HpkeRustCrypto>::try_new(Mode::Base, kem, kdf, aead).ok()?;
    let sk_r = HpkeRsPrivateKey::new(private_key.to_vec());
    let info = encrypt_context(ENCRYPT_LABEL, context);
    hpke.open(
        ciphertext.kem_output.as_slice(),
        &sk_r,
        &info,
        &[],
        ciphertext.ciphertext.as_slice(),
        None,
        None,
        None,
    )
    .ok()
    .map(SecretBytes::new)
}

/// `plaintext` sealed to a v1 or v2 `recovery_public_key` for `context`, or
/// `None` when the key is malformed, unsupported, or unsealable.
pub fn seal_to_recovery_key<C: OpenMlsCrypto>(
    crypto: &C,
    recovery_public_key: &[u8],
    context: &[u8],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    match parse_recovery_public_key(recovery_public_key)? {
        DecodedRecoveryPublicKey::V1(pk) => seal_with_label(
            crypto,
            RECOVERY_CIPHERSUITE_V1,
            ENCRYPT_LABEL,
            pk,
            context,
            plaintext,
        ),
        DecodedRecoveryPublicKey::V2 { suite, public_key } => {
            seal_with_hpke_suite(suite, public_key, context, plaintext)
        }
    }
}

/// `sealed` opened with the legacy v1 recovery key `entropy` derives, for
/// `context`; `None` when it does not decode exactly or does not open.
pub fn open_with_recovery_key_v1<C: OpenMlsCrypto>(
    crypto: &C,
    entropy: &[u8; RECOVERY_V1_ENTROPY_LEN],
    context: &[u8],
    sealed: &[u8],
) -> Result<Option<SecretBytes>, EngineError> {
    let pair = derive_recovery_key_pair_v1(crypto, entropy)?;
    Ok(open_with_label(
        crypto,
        RECOVERY_CIPHERSUITE_V1,
        ENCRYPT_LABEL,
        &pair.private,
        context,
        sealed,
    ))
}

/// `sealed` opened with the Recovery Key v2 key `entropy` derives under
/// `suite`, for `context`; `None` when it does not decode exactly or does not
/// open.
pub fn open_with_recovery_key_v2<C: OpenMlsCrypto>(
    crypto: &C,
    entropy: &[u8; RECOVERY_V2_ENTROPY_LEN],
    suite: RecoveryKeyHpkeSuite,
    context: &[u8],
    sealed: &[u8],
) -> Result<Option<SecretBytes>, EngineError> {
    let pair = derive_recovery_key_pair_v2(crypto, entropy, suite)?;
    Ok(open_with_hpke_suite(suite, &pair.private, context, sealed))
}

impl<S: StorageProvider> Engine<S> {
    /// The raw 32-byte legacy v1 recovery public key `entropy` derives. Nothing
    /// is stored.
    pub fn recovery_public_key_v1(
        &self,
        entropy: &[u8; RECOVERY_V1_ENTROPY_LEN],
    ) -> Result<Vec<u8>, EngineError> {
        Ok(derive_recovery_key_pair_v1(&self.crypto, entropy)?.public)
    }

    /// The tagged Recovery Key v2 public key `entropy` derives under the default
    /// suite `(0x647a, 0x0002, 0x0003)`. Nothing is stored.
    pub fn recovery_public_key_v2(
        &self,
        entropy: &[u8; RECOVERY_V2_ENTROPY_LEN],
    ) -> Result<Vec<u8>, EngineError> {
        recovery_v2_tagged_public_key(&self.crypto, entropy, RecoveryKeyHpkeSuite::DEFAULT_V2)
    }

    /// See [`seal_to_recovery_key`].
    pub fn seal_to_recovery_key(
        &self,
        recovery_public_key: &[u8],
        context: &[u8],
        plaintext: &[u8],
    ) -> Option<Vec<u8>> {
        seal_to_recovery_key(&self.crypto, recovery_public_key, context, plaintext)
    }

    /// See [`open_with_recovery_key_v1`].
    pub fn open_with_recovery_key_v1(
        &self,
        entropy: &[u8; RECOVERY_V1_ENTROPY_LEN],
        context: &[u8],
        sealed: &[u8],
    ) -> Result<Option<SecretBytes>, EngineError> {
        open_with_recovery_key_v1(&self.crypto, entropy, context, sealed)
    }

    /// See [`open_with_recovery_key_v2`] under [`RecoveryKeyHpkeSuite::DEFAULT_V2`].
    pub fn open_with_recovery_key_v2(
        &self,
        entropy: &[u8; RECOVERY_V2_ENTROPY_LEN],
        context: &[u8],
        sealed: &[u8],
    ) -> Result<Option<SecretBytes>, EngineError> {
        open_with_recovery_key_v2(
            &self.crypto,
            entropy,
            RecoveryKeyHpkeSuite::DEFAULT_V2,
            context,
            sealed,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history_key::{generate_history_key_pair, seal_history};
    use openmls_rust_crypto::RustCrypto;
    use sha2::{Digest as _, Sha256};

    const CONTEXT: &[u8] = b"backup id and index hash";
    const HISTORY_LABEL: &[u8] = b"MLS 1.0 Marmot History";
    const V2_VECTOR_ZERO_PK_HEX: &str = concat!(
        "7788969e13549e3a4d03bcc0a3010600f6b36b7041023506dc359c95640cae33",
        "0cc3d9b94b374402fc87cc71259800c6ce3244f1d104d22cc187042755998c74",
        "a0bc66895fc6483e64934834618bb09354b85c54a9603fb49a9e8be67c30565c",
        "96983cbee870c08c27a6890d2d3a9243b59f7339a4e6c03045828045e730bd52",
        "a72558112bd8258ea772f0917f62b753c634bb5c4245cf26259cb44ef42abc66",
        "b28f52ecce249a5a95907f3696b86b38b663044492d75575a41947c5348db832",
        "86c687cf55289e8c59bc503e319b0a7ce1be7eb4bde1224a54907db090c918e9",
        "0bbcca81ed660d9a760588605bee2b631a27c5a1c8b8baf17088864d6bf4b02b",
        "3c03f99999426cb2d7a57c49c0132d16a89c0b49c9e33ec50a1d65db5a5c5c90",
        "86031be245b5e44a06dbdabb0f651a91ba57605a73ef8c4414d0048693b6cc07",
        "8e935c6e5975abf71a34c5841706cb23835821950a2d2560628e043b4c01adb5",
        "53abe6a7382428bc40a5af159a12829811df0243450980b5894e142451566c99",
        "f22b6b5b21423214597f3a8666ca367a21632a822b4bc34ad3d1acbd994d105a",
        "0b9d8ace2633cab8036f07f52062e00563e65e3d4c8daf38178947a3ddf4bc7f",
        "b8c3578c915036c4993532da49ce08c323b93184e4c8a0b6949b3d27a6274557",
        "8d87a565e6909a624c678ab413d378975b21e29411bbb7c0fe6aba7ef74a7116",
        "41012044e301851c4a5a7ecc15d1a08730a439461792708403d8b6b563f14fcc",
        "9cb937b642335029617b3236708aba3224c5496fb8dc9a214a90c267c96926c7",
        "0d6c834cd5825f078d212c16584bc16754bad6e81aae80abe5540807e1618734",
        "6e649acf349126ff4a9ae1843a973280bc1ca442a4285709bc1ae95171c50e96",
        "40388a6828963b64b1a5664d006721cc16e1d0302aa99c43e469f2158fcb90b0",
        "8d6536f9f79c84e07502d93f1d237af605a85f65c15fb464c1596561c451b438",
        "4493c156db763b372732af8042e828a735f0ae0bab53608469de9ccf95c68b22",
        "2802ed0b9e84a96816516bd05b456d7296aae630d1582ae29b1153415d9c301c",
        "f7e49c880bac97db273bca108c850e6007b31c47c029499285f80cdcc57c8deb",
        "15484411fd57a013a4742bc6446458c293a515c7034833c6b23ff0be08a72c0e",
        "e7ba71603131f0a6df6b95caf7692037bb1e62b7cbe1a902cb9860b6b4d7c406",
        "ee2a9112d4423d9aa685f411c3a9a2957a1dc1ec35344cb124c703974563f82c",
        "b2cd32a9c064aae41ba413a3c841903d0d7206d84b8dc6804084f59f96631dc7",
        "2a84d0940b105c0657c5b499e1913898941bb553c3f1b54b162c98eb5d56051b",
        "20e5810b03268dc1bb1014cf5542af4bcb394a78a9ab9969c62cc0373836e5c7",
        "84e0746782423d8268ad2ae4b51ebc982fb2959b285acd6c1af71a745ac268ac",
        "01cf502c7f837329023c233ea640b393c9dce47a50bba39c320384db3ac84b36",
        "d9e3ac968c6435bbb3f3b61a364044f8ca67d0c20dc6810881f3bed61542309a",
        "114cf26e8eec3a69e59c1eb4bfaecabfdc5780a730a8a6c63d9739480a944c3e",
        "42bb73e713a25282c4f4447b41c4dac3b139faba978395b9347c8ec01ebb51b2",
        "08c445d52d8a8ce0ebaf6a826afb19e0995c1ff46fcfdff93434ad9bcd6eb435",
        "5757ecb5c26d56d2bf1df7efdda55999541708b6b1677a9cb0028566e7ba376d",
    );

    /// Both Recovery Key v2 canonical vectors from `marmot#545`:
    /// all-zero 256-bit entropy and `0x7f` repeated.
    #[test]
    fn the_published_v2_vectors_derive() {
        let crypto = RustCrypto::default();
        let zero = [0_u8; RECOVERY_V2_ENTROPY_LEN];
        let (zero_prk, zero_ikm) =
            derive_v2_prk_and_ikm(&crypto, &zero, RecoveryKeyHpkeSuite::DEFAULT_V2).unwrap();
        assert_eq!(
            hex::encode(zero_prk.as_slice()),
            "1006a653d0c76102ba3ba0eccb6d15c9c97908769efa2348e6900dd0f4c9e8410b80f31d9d387104509d4819a8d26f4e"
        );
        assert_eq!(
            hex::encode(zero_ikm.as_slice()),
            "7f6dbd13a935c5176f705ca04997429e9a2b71aa5c369c34330e0c44f1834a65"
        );
        let zero_pair =
            derive_recovery_key_pair_v2(&crypto, &zero, RecoveryKeyHpkeSuite::DEFAULT_V2).unwrap();
        assert_eq!(
            hex::encode(&*zero_pair.private),
            "e9d414a7f8af00840fc0497146b3db82e97742c618690631d3a17c2fe003a7a0"
        );
        assert_eq!(zero_pair.public.len(), RECOVERY_KEY_V2_DEFAULT_PUBLIC_LEN);
        assert_eq!(hex::encode(&zero_pair.public), V2_VECTOR_ZERO_PK_HEX);
        assert_eq!(
            hex::encode(Sha256::digest(&zero_pair.public)),
            "ee20511931146eba686eda55417051ab6b4fc46ba9cdb64e76d85059065fcb67"
        );
        let zero_tagged =
            recovery_v2_tagged_public_key(&crypto, &zero, RecoveryKeyHpkeSuite::DEFAULT_V2)
                .unwrap();
        assert_eq!(zero_tagged.len(), RECOVERY_KEY_V2_DEFAULT_TAGGED_LEN);
        assert_eq!(
            &zero_tagged[..RECOVERY_KEY_V2_HEADER_LEN],
            &[0x02, 0x64, 0x7a, 0x00, 0x02, 0x00, 0x03]
        );
        assert_eq!(
            hex::encode(Sha256::digest(&zero_tagged)),
            "9f94c4bcdedd802be34a04fe5d2995eb6e370850b868a95a5555d7aaddcc5994"
        );

        let mid = [0x7f_u8; RECOVERY_V2_ENTROPY_LEN];
        let (mid_prk, mid_ikm) =
            derive_v2_prk_and_ikm(&crypto, &mid, RecoveryKeyHpkeSuite::DEFAULT_V2).unwrap();
        assert_eq!(
            hex::encode(mid_prk.as_slice()),
            "46d3ae222f21a4d2da85439b95eb80b35de08019f88139cc1d99cfe9e98a3664b221f988f387c25d060e502cbcfb5867"
        );
        assert_eq!(
            hex::encode(mid_ikm.as_slice()),
            "4023ef0b5eed7add1129b641325932beacc227b567da15e4d39418fd72bbb030"
        );
        let mid_pair =
            derive_recovery_key_pair_v2(&crypto, &mid, RecoveryKeyHpkeSuite::DEFAULT_V2).unwrap();
        assert_eq!(
            hex::encode(&*mid_pair.private),
            "d03859ea58af08b5dad1a0642c35c42a0825f853cd9f6f639131ad2b36bb1077"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&mid_pair.public)),
            "8eb4091060d11c7f9e794ad2e801e38ee0472a19df178a0e04003bda783ab5ce"
        );
    }

    /// Legacy v1 derivation vectors: all-zero 128-bit entropy and `0x7f`
    /// repeated.
    #[test]
    fn the_published_v1_vectors_derive() {
        let crypto = RustCrypto::default();
        for (entropy, private, public) in [
            (
                [0; RECOVERY_V1_ENTROPY_LEN],
                "f99da3bd75751479570bd7d7a807bebb49c8da68aed12e813862cccdff5a577d",
                "aed5608fc1960f7992decafb36786d19508dce48e02288785cf24e557d58a368",
            ),
            (
                [0x7f; RECOVERY_V1_ENTROPY_LEN],
                "8570ead0cc10c1ae63c6357959fdb15996475dabe3b781c4ebecdacb2015ef83",
                "9076c238afd9311184e7dda595f7d42f5c73b48bff561e88482c4435d5cb5f10",
            ),
        ] {
            let pair = derive_recovery_key_pair_v1(&crypto, &entropy).unwrap();
            assert_eq!(hex::encode(&*pair.private), private);
            assert_eq!(hex::encode(&pair.public), public);
        }
    }

    #[test]
    fn a_v2_sealed_value_opens_only_with_its_words_and_context() {
        let crypto = RustCrypto::default();
        let entropy = [3; RECOVERY_V2_ENTROPY_LEN];
        let tagged =
            recovery_v2_tagged_public_key(&crypto, &entropy, RecoveryKeyHpkeSuite::DEFAULT_V2)
                .unwrap();
        let sealed = seal_to_recovery_key(&crypto, &tagged, CONTEXT, b"archive key").unwrap();

        assert_eq!(
            open_with_recovery_key_v2(
                &crypto,
                &entropy,
                RecoveryKeyHpkeSuite::DEFAULT_V2,
                CONTEXT,
                &sealed
            )
            .unwrap(),
            Some(SecretBytes::new(b"archive key".to_vec()))
        );
        assert_eq!(
            open_with_recovery_key_v2(
                &crypto,
                &entropy,
                RecoveryKeyHpkeSuite::DEFAULT_V2,
                b"another",
                &sealed
            )
            .unwrap(),
            None
        );
        assert_eq!(
            open_with_recovery_key_v2(
                &crypto,
                &[4; RECOVERY_V2_ENTROPY_LEN],
                RecoveryKeyHpkeSuite::DEFAULT_V2,
                CONTEXT,
                &sealed
            )
            .unwrap(),
            None
        );
        let mut flipped = sealed.clone();
        *flipped.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            open_with_recovery_key_v2(
                &crypto,
                &entropy,
                RecoveryKeyHpkeSuite::DEFAULT_V2,
                CONTEXT,
                &flipped
            )
            .unwrap(),
            None
        );
        let mut trailing = sealed;
        trailing.push(0);
        assert_eq!(
            open_with_recovery_key_v2(
                &crypto,
                &entropy,
                RecoveryKeyHpkeSuite::DEFAULT_V2,
                CONTEXT,
                &trailing
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn a_v1_sealed_value_opens_only_with_its_words_and_context() {
        let crypto = RustCrypto::default();
        let entropy = [3; RECOVERY_V1_ENTROPY_LEN];
        let public = derive_recovery_key_pair_v1(&crypto, &entropy)
            .unwrap()
            .public;
        let sealed = seal_to_recovery_key(&crypto, &public, CONTEXT, b"archive key").unwrap();

        assert_eq!(
            open_with_recovery_key_v1(&crypto, &entropy, CONTEXT, &sealed).unwrap(),
            Some(SecretBytes::new(b"archive key".to_vec()))
        );
        assert_eq!(
            open_with_recovery_key_v1(&crypto, &entropy, b"another", &sealed).unwrap(),
            None
        );
        assert_eq!(
            open_with_recovery_key_v1(&crypto, &[4; RECOVERY_V1_ENTROPY_LEN], CONTEXT, &sealed)
                .unwrap(),
            None
        );
        let mut trailing = sealed;
        trailing.push(0);
        assert_eq!(
            open_with_recovery_key_v1(&crypto, &entropy, CONTEXT, &trailing).unwrap(),
            None
        );
    }

    #[test]
    fn malformed_or_unsupported_recovery_keys_decode_or_seal_nothing() {
        let crypto = RustCrypto::default();

        // A 32-byte key whose first byte happens to be `0x02` must classify as v1.
        let mut v1_with_02_prefix = [7_u8; 32];
        v1_with_02_prefix[0] = RECOVERY_KEY_V2_TAG;
        assert_eq!(
            parse_recovery_public_key(&v1_with_02_prefix),
            Some(DecodedRecoveryPublicKey::V1(&v1_with_02_prefix))
        );

        let valid_tagged = recovery_v2_tagged_public_key(
            &crypto,
            &[8; RECOVERY_V2_ENTROPY_LEN],
            RecoveryKeyHpkeSuite::DEFAULT_V2,
        )
        .unwrap();

        let mut truncated = valid_tagged.clone();
        truncated.pop();
        let mut oversized = valid_tagged.clone();
        oversized.push(0);
        let mut wrong_tag = valid_tagged.clone();
        wrong_tag[0] = 0x03;
        let mut bad_kem = valid_tagged.clone();
        bad_kem[1..3].copy_from_slice(&0x0020_u16.to_be_bytes());
        let mut bad_kdf = valid_tagged.clone();
        bad_kdf[3..5].copy_from_slice(&0x0001_u16.to_be_bytes());
        let mut bad_aead = valid_tagged.clone();
        bad_aead[5..7].copy_from_slice(&0x0001_u16.to_be_bytes());

        // Valid v2 header/length, but non-canonical ML-KEM modulus (`0xff` repeated).
        let mut invalid_mlkem_key = valid_tagged[..RECOVERY_KEY_V2_HEADER_LEN].to_vec();
        invalid_mlkem_key.extend(std::iter::repeat_n(
            0xff_u8,
            RECOVERY_KEY_V2_DEFAULT_PUBLIC_LEN,
        ));

        for bad in [
            vec![],
            vec![7; 31],
            vec![0x04; 33],
            valid_tagged[..RECOVERY_KEY_V2_HEADER_LEN].to_vec(),
            truncated,
            oversized,
            wrong_tag,
            bad_kem,
            bad_kdf,
            bad_aead,
            invalid_mlkem_key,
        ] {
            assert_eq!(
                seal_to_recovery_key(&crypto, &bad, CONTEXT, b"archive key"),
                None,
                "invalid key of {} bytes must seal nothing",
                bad.len()
            );
        }
    }

    /// A value sealed under `"MLS 1.0 Marmot Backup"` never opens as history
    /// (`"MLS 1.0 Marmot History"`), nor the other way round, in either v1 or v2.
    #[test]
    fn the_label_separates_backups_from_history() {
        let crypto = RustCrypto::default();

        // v1 label separation
        let v1_entropy = [5; RECOVERY_V1_ENTROPY_LEN];
        let v1_public = derive_recovery_key_pair_v1(&crypto, &v1_entropy)
            .unwrap()
            .public;
        let v1_pair = derive_recovery_key_pair_v1(&crypto, &v1_entropy).unwrap();
        let backup_info = b"\x15MLS 1.0 Marmot Backup\x18backup id and index hash";
        let v1_sealed = seal_to_recovery_key(&crypto, &v1_public, CONTEXT, b"archive key").unwrap();
        let v1_ciphertext = HpkeCiphertext::tls_deserialize_exact(&v1_sealed).unwrap();
        assert_eq!(
            crypto
                .hpke_open(
                    RECOVERY_CIPHERSUITE_V1.hpke_config(),
                    &v1_ciphertext,
                    &v1_pair.private,
                    backup_info,
                    &[],
                )
                .ok(),
            Some(b"archive key".to_vec()),
        );
        let independently_sealed = crypto
            .hpke_seal(
                RECOVERY_CIPHERSUITE_V1.hpke_config(),
                &v1_public,
                backup_info,
                &[],
                b"independent backup",
            )
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        assert_eq!(
            open_with_recovery_key_v1(&crypto, &v1_entropy, CONTEXT, &independently_sealed)
                .unwrap(),
            Some(SecretBytes::new(b"independent backup".to_vec())),
        );
        let as_history = seal_history(
            &crypto,
            RECOVERY_CIPHERSUITE_V1,
            &v1_public,
            CONTEXT,
            b"archive key",
        )
        .unwrap();
        assert_eq!(
            open_with_recovery_key_v1(&crypto, &v1_entropy, CONTEXT, &as_history).unwrap(),
            None
        );

        let history = generate_history_key_pair(&crypto, RECOVERY_CIPHERSUITE_V1).unwrap();
        let as_backup =
            seal_to_recovery_key(&crypto, &history.public, CONTEXT, b"bundle key").unwrap();
        assert_eq!(
            crate::history_key::open_history(
                &crypto,
                RECOVERY_CIPHERSUITE_V1,
                &history.private,
                CONTEXT,
                &as_backup
            ),
            None
        );

        // v2 label separation & independent hpke-rs interop
        let v2_entropy = [6; RECOVERY_V2_ENTROPY_LEN];
        let v2_pair =
            derive_recovery_key_pair_v2(&crypto, &v2_entropy, RecoveryKeyHpkeSuite::DEFAULT_V2)
                .unwrap();
        let v2_tagged =
            encode_recovery_v2_public_key(RecoveryKeyHpkeSuite::DEFAULT_V2, &v2_pair.public)
                .unwrap();
        let v2_sealed = seal_to_recovery_key(&crypto, &v2_tagged, CONTEXT, b"archive v2").unwrap();
        let v2_ciphertext = HpkeCiphertext::tls_deserialize_exact(&v2_sealed).unwrap();
        let mut hpke = Hpke::<HpkeRustCrypto>::try_new(
            Mode::Base,
            KemAlgorithm::XWingDraft06,
            KdfAlgorithm::HkdfSha384,
            AeadAlgorithm::ChaCha20Poly1305,
        )
        .unwrap();
        assert_eq!(
            hpke.open(
                v2_ciphertext.kem_output.as_slice(),
                &HpkeRsPrivateKey::new(v2_pair.private.to_vec()),
                backup_info,
                &[],
                v2_ciphertext.ciphertext.as_slice(),
                None,
                None,
                None,
            )
            .unwrap(),
            b"archive v2"
        );

        let history_info = encode_component_vectors(&[HISTORY_LABEL, CONTEXT]);
        let (h_enc, h_ct) = hpke
            .seal(
                &HpkeRsPublicKey::new(v2_pair.public.clone()),
                &history_info,
                &[],
                b"history v2",
                None,
                None,
                None,
            )
            .unwrap();
        let v2_as_history = HpkeCiphertext {
            kem_output: h_enc.into(),
            ciphertext: h_ct.into(),
        }
        .tls_serialize_detached()
        .unwrap();
        assert_eq!(
            open_with_recovery_key_v2(
                &crypto,
                &v2_entropy,
                RecoveryKeyHpkeSuite::DEFAULT_V2,
                CONTEXT,
                &v2_as_history
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn open_with_recovery_key_result_debug_redacts_decrypted_bytes() {
        let crypto = RustCrypto::default();
        let plaintext = [0xba, 0xad, 0xf0, 0x0d, 0x55, 0xaa, 0x11, 0xee];

        let v1_entropy = [9; RECOVERY_V1_ENTROPY_LEN];
        let v1_public = derive_recovery_key_pair_v1(&crypto, &v1_entropy)
            .unwrap()
            .public;
        let v1_sealed = seal_to_recovery_key(&crypto, &v1_public, CONTEXT, &plaintext).unwrap();
        let v1_opened = open_with_recovery_key_v1(&crypto, &v1_entropy, CONTEXT, &v1_sealed)
            .unwrap()
            .unwrap();
        assert_eq!(v1_opened.as_slice(), &plaintext);

        let v2_entropy = [9; RECOVERY_V2_ENTROPY_LEN];
        let v2_tagged =
            recovery_v2_tagged_public_key(&crypto, &v2_entropy, RecoveryKeyHpkeSuite::DEFAULT_V2)
                .unwrap();
        let v2_sealed = seal_to_recovery_key(&crypto, &v2_tagged, CONTEXT, &plaintext).unwrap();
        let v2_opened = open_with_recovery_key_v2(
            &crypto,
            &v2_entropy,
            RecoveryKeyHpkeSuite::DEFAULT_V2,
            CONTEXT,
            &v2_sealed,
        )
        .unwrap()
        .unwrap();
        assert_eq!(v2_opened.as_slice(), &plaintext);

        for opened in [v1_opened, v2_opened] {
            let rendered = format!("{opened:?}");
            assert!(
                rendered.contains("<redacted>"),
                "open_with_recovery_key Debug must show redaction marker: {rendered}"
            );
            assert!(
                !rendered.contains("186, 173, 240, 13") && !rendered.contains("baadf00d"),
                "open_with_recovery_key Debug must not expose decrypted bytes: {rendered}"
            );
        }
    }
}
