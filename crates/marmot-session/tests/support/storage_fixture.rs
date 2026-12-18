use sha2::{Digest, Sha256};
use storage_sqlite::SqlCipherKey;

/// Opt this test process into relaxed storage before creating its fixture directory.
pub(crate) fn relaxed_storage_dir() -> std::io::Result<tempfile::TempDir> {
    storage_sqlite::relax_storage_for_test_process();
    tempfile::tempdir()
}

/// Deterministic 32-byte raw SQLCipher key for tests that do not test passphrase derivation.
pub(crate) fn raw_test_key(label: impl AsRef<[u8]>) -> SqlCipherKey {
    SqlCipherKey::raw(Sha256::digest(label.as_ref()).into())
}

/// Duplicate a test key for another `SessionConfig` or handle on the same database.
pub(crate) fn duplicate_test_key(key: &SqlCipherKey) -> SqlCipherKey {
    let secret = key.as_secret_str();
    if let Some(hex_body) = secret.strip_prefix("x'").and_then(|s| s.strip_suffix('\'')) {
        let raw: [u8; 32] = hex::decode(hex_body)
            .expect("raw SqlCipherKey hex")
            .try_into()
            .expect("raw SqlCipherKey is 32 bytes");
        return SqlCipherKey::raw(raw);
    }
    SqlCipherKey::new(secret).expect("passphrase SqlCipherKey")
}
