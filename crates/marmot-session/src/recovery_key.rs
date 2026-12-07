//! Sealing to a recovery key without a session (mdk#2628 4.4b, marmot#545).
//! A backup is written off the account worker, where no session is at hand. The
//! sealing is the engine's ([`cgka_engine::recovery_key`]), under the OpenMLS
//! crypto provider the engine itself uses.

pub use cgka_engine::recovery_key::{
    DecodedRecoveryPublicKey, RECOVERY_KEY_V1_PUBLIC_LEN, RECOVERY_KEY_V2_DEFAULT_TAGGED_LEN,
    RecoveryKeyHpkeSuite, RecoveryKeyVersion, parse_recovery_public_key, recovery_key_version,
};

/// `plaintext` sealed to a recovery key's public half, as the roster's
/// account entry holds it, for `context`; `None` when that key is not one a
/// value can be sealed to. See [`cgka_engine::recovery_key::seal_to_recovery_key`].
pub fn seal_to_recovery_key(
    recovery_public_key: &[u8],
    context: &[u8],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let crypto = cgka_engine::provider::new_crypto();
    cgka_engine::recovery_key::seal_to_recovery_key(
        &crypto,
        recovery_public_key,
        context,
        plaintext,
    )
}
