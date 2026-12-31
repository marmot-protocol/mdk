//! Integration tests verifying that `storage-sqlite` links and runs the
//! `sqlcipher-crypto` RustCrypto provider and stays byte-compatible with
//! SQLCipher databases created by the prior OpenSSL provider.

use rusqlite::Connection;

use crate::{SqlCipherHardening, SqlCipherKey, open_hardened_sqlcipher};

const OPENSSL_V4_RAW_KEY_FIXTURE: &[u8] =
    include_bytes!("../../fixtures/sqlcipher-v4-raw-key-openssl.bin");
const OPENSSL_COMPAT3_FIXTURE: &[u8] =
    include_bytes!("../../fixtures/sqlcipher-compat3-openssl.bin");
const OPENSSL_SHA256_FIXTURE: &[u8] = include_bytes!("../../fixtures/sqlcipher-sha256-openssl.bin");

fn pattern_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xff) as u8)
        .collect()
}

fn assert_sqlcipher_integrity(conn: &Connection, label: &str) {
    let mut stmt = conn.prepare("PRAGMA cipher_integrity_check").unwrap();
    let failures: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert!(
        failures.is_empty(),
        "{label}: cipher_integrity_check failed: {failures:?}"
    );
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(integrity, "ok", "{label}: integrity_check failed");
}

fn verify_fixture_kv_rows(conn: &Connection, prefix: &str) {
    let count: i64 = conn
        .query_row("SELECT count(*) FROM kv", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 120, "{prefix}: expected 120 fixture rows");
    for i in 0..120i64 {
        let (label, blob): (String, Vec<u8>) = conn
            .query_row("SELECT label, blob FROM kv WHERE id = ?1", [i], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(label, format!("{prefix}-{i}"));
        assert_eq!(blob, pattern_bytes(256 + (i as usize % 37)));
    }
}

#[test]
fn runtime_sqlcipher_uses_rustcrypto_provider() {
    sqlcipher_crypto::ensure_linked();
    let conn = Connection::open_in_memory().unwrap();
    let key = SqlCipherKey::raw([0x55; 32]);
    open_hardened_sqlcipher(&conn, &key, SqlCipherHardening::cipher_only()).unwrap();
    let provider: String = conn
        .query_row("PRAGMA cipher_provider", [], |row| row.get(0))
        .unwrap();
    let provider_version: String = conn
        .query_row("PRAGMA cipher_provider_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(provider, "rustcrypto");
    assert_eq!(provider_version, "mdk-rustcrypto-1");
}

/// Opens, integrity-checks, reads, mutates, vacuums, and rekeys copies of
/// immutable SQLCipher databases written by the prior OpenSSL provider:
/// - SQLCipher 4 with raw 32-byte key (`x'...'`, HMAC-SHA512, 4096B pages)
/// - SQLCipher 3 compat (`PBKDF2-HMAC-SHA1` 64k, `HMAC-SHA1`, 1024B pages)
/// - SQLCipher `PBKDF2-HMAC-SHA256` + `HMAC-SHA256` (4096B pages)
#[test]
fn opens_verifies_mutates_and_rekeys_openssl_golden_databases() {
    let dir = tempfile::tempdir().unwrap();

    // 1. SQLCipher 4 raw 32-byte key
    let raw_path = dir.path().join("v4-raw.sqlite");
    fs_private::write_private(&raw_path, OPENSSL_V4_RAW_KEY_FIXTURE).unwrap();
    let raw_key = SqlCipherKey::raw([0x26; 32]);
    {
        let conn = Connection::open(&raw_path).unwrap();
        open_hardened_sqlcipher(&conn, &raw_key, SqlCipherHardening::cipher_only()).unwrap();
        assert_sqlcipher_integrity(&conn, "openssl-v4-raw");
        verify_fixture_kv_rows(&conn, "v4-raw");

        // Mutate + VACUUM + rekey to a new raw key
        conn.execute(
            "INSERT INTO kv (id, label, blob) VALUES (?1, ?2, ?3)",
            rusqlite::params![120i64, "rustcrypto-added", pattern_bytes(5000)],
        )
        .unwrap();
        conn.execute_batch("VACUUM;").unwrap();
        assert_sqlcipher_integrity(&conn, "openssl-v4-raw-after-vacuum");
        let new_key = SqlCipherKey::raw([0x77; 32]);
        conn.pragma_update(None, "rekey", new_key.as_secret_str())
            .unwrap();
        assert_sqlcipher_integrity(&conn, "openssl-v4-raw-after-rekey");
    }
    // Reopen with new key succeeds; old key fails.
    {
        let conn = Connection::open(&raw_path).unwrap();
        assert!(
            open_hardened_sqlcipher(&conn, &raw_key, SqlCipherHardening::cipher_only()).is_err(),
            "old key must fail after rekey"
        );
    }
    {
        let new_key = SqlCipherKey::raw([0x77; 32]);
        let conn = Connection::open(&raw_path).unwrap();
        open_hardened_sqlcipher(&conn, &new_key, SqlCipherHardening::cipher_only()).unwrap();
        assert_sqlcipher_integrity(&conn, "openssl-v4-raw-reopened");
        let added: Vec<u8> = conn
            .query_row("SELECT blob FROM kv WHERE id = 120", [], |row| row.get(0))
            .unwrap();
        assert_eq!(added, pattern_bytes(5000));
    }

    // 2. SQLCipher 3 compat (SHA-1 + 1024-byte pages)
    let compat3_path = dir.path().join("compat3.sqlite");
    fs_private::write_private(&compat3_path, OPENSSL_COMPAT3_FIXTURE).unwrap();
    {
        let conn = Connection::open(&compat3_path).unwrap();
        conn.pragma_update(None, "key", "mdk openssl sqlcipher3 compat fixture")
            .unwrap();
        conn.execute_batch("PRAGMA cipher_compatibility = 3;")
            .unwrap();
        assert_sqlcipher_integrity(&conn, "openssl-compat3");
        verify_fixture_kv_rows(&conn, "compat3");
    }

    // 3. SQLCipher HMAC-SHA256 + PBKDF2-HMAC-SHA256
    let sha256_path = dir.path().join("sha256.sqlite");
    fs_private::write_private(&sha256_path, OPENSSL_SHA256_FIXTURE).unwrap();
    {
        let conn = Connection::open(&sha256_path).unwrap();
        conn.pragma_update(None, "key", "mdk openssl sha256 fixture")
            .unwrap();
        conn.execute_batch(
            "PRAGMA cipher_hmac_algorithm = HMAC_SHA256;
             PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA256;
             PRAGMA kdf_iter = 10000;",
        )
        .unwrap();
        assert_sqlcipher_integrity(&conn, "openssl-sha256");
        verify_fixture_kv_rows(&conn, "sha256");
    }

    // 4. Tampered page must fail HMAC verification (`cipher_integrity_check` and reads)
    let tampered_path = dir.path().join("tampered.sqlite");
    let mut tampered = OPENSSL_V4_RAW_KEY_FIXTURE.to_vec();
    let target_offset = 4096 + 64;
    assert!(tampered.len() > target_offset);
    tampered[target_offset] ^= 0x01;
    fs_private::write_private(&tampered_path, &tampered).unwrap();
    {
        let conn = Connection::open(&tampered_path).unwrap();
        conn.pragma_update(None, "key", raw_key.as_secret_str())
            .unwrap();
        let mut stmt = conn.prepare("PRAGMA cipher_integrity_check").unwrap();
        let failures: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert!(
            !failures.is_empty(),
            "flipping a bit on page 2 must fail HMAC verification"
        );
    }
}
