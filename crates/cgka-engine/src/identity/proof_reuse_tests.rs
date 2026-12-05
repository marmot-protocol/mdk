use super::*;
use crate::account_identity_proof::{AccountIdentityProofRequest, AccountIdentityProofSigner};
use cgka_traits::storage::AccountDeviceSignerStorage;
use nostr::prelude::{FinalizeEvent, Keys};
use openmls_rust_crypto::RustCrypto;
use std::sync::Mutex;
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const OPENED_AT: Timestamp = Timestamp(1_700_000_000);

struct Signer {
    keys: Keys,
    requests: Mutex<Vec<AccountIdentityProofRequest>>,
    reject: bool,
}

impl Signer {
    fn new() -> Self {
        Self {
            keys: Keys::generate(),
            requests: Mutex::new(Vec::new()),
            reject: false,
        }
    }
    fn identity(&self) -> Vec<u8> {
        self.keys.public_key().to_bytes().to_vec()
    }
    fn open(&self, store: &SqliteAccountStorage) -> Result<Identity, String> {
        Identity::load_or_generate(
            SUITE,
            self.identity(),
            store,
            &RustCrypto::default(),
            ProtocolProfile::Current,
            OPENED_AT,
            self,
        )
    }
}

impl AccountIdentityProofSigner for Signer {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        self.requests.lock().unwrap().push(request.clone());
        if self.reject {
            return Err("cancelled".into());
        }
        Ok(request
            .proof_event()?
            .finalize(&self.keys)
            .map_err(|e| e.to_string())?
            .sig
            .to_bytes())
    }
}

fn component(identity: &Identity) -> &[u8] {
    match identity.account_identity_proof() {
        crate::account_identity_proof::AccountIdentityProofMaterial::CurrentComponent(raw) => raw,
        _ => panic!("expected current proof"),
    }
}

fn component_for(identity: &Identity, ciphersuite: Ciphersuite) -> &[u8] {
    match identity.account_identity_proof_for(ciphersuite).unwrap() {
        crate::account_identity_proof::AccountIdentityProofMaterial::CurrentComponent(raw) => raw,
        _ => panic!("expected current proof"),
    }
}

#[test]
fn old_proof_keeps_original_timestamp_and_new_proof_takes_the_callers() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let signer = Signer::new();
    let identity = signer.open(&store).unwrap();
    let request = signer.requests.lock().unwrap()[0].clone();
    assert_eq!(request.created_at, OPENED_AT.0);
    let old = crate::account_identity_proof::account_identity_proof_component(
        &signer.identity(),
        &identity.signer().to_public_vec(),
        SUITE,
        SUITE.signature_algorithm(),
        1,
        &signer,
    )
    .unwrap();
    let mut binding = store
        .account_device_signer(identity.self_id())
        .unwrap()
        .unwrap();
    binding.account_identity_proof = Some(old.clone());
    store.put_account_device_signer(&binding).unwrap();
    let count = signer.requests.lock().unwrap().len();
    assert_eq!(component(&signer.open(&store).unwrap()), old);
    assert_eq!(signer.requests.lock().unwrap().len(), count);
}

#[test]
fn missing_or_invalid_stored_proof_requires_one_successful_acquisition() {
    type StoredProof = fn(&Signer, &Identity) -> Option<Vec<u8>>;
    let cases: [(&str, StoredProof); 5] = [
        ("missing", |_, _| None),
        ("wrong length", |_, _| Some(vec![0; 103])),
        ("bad signature", |_, identity| {
            let mut raw = component(identity).to_vec();
            raw[40] ^= 1;
            Some(raw)
        }),
        ("other account", |_, _| {
            let other = Signer::new();
            let store = SqliteAccountStorage::in_memory().unwrap();
            Some(component(&other.open(&store).unwrap()).to_vec())
        }),
        ("other MLS key", |signer, _| {
            Some(
                crate::account_identity_proof::account_identity_proof_component(
                    &signer.identity(),
                    &[7; 32],
                    SUITE,
                    SUITE.signature_algorithm(),
                    1,
                    signer,
                )
                .unwrap(),
            )
        }),
    ];
    for (name, stored_proof) in cases {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let signer = Signer::new();
        let identity = signer.open(&store).unwrap();
        let mut binding = store
            .account_device_signer(identity.self_id())
            .unwrap()
            .unwrap();
        binding.account_identity_proof = stored_proof(&signer, &identity);
        store.put_account_device_signer(&binding).unwrap();
        let count = signer.requests.lock().unwrap().len();
        let repaired = signer.open(&store).unwrap();
        assert_eq!(
            signer.requests.lock().unwrap().len(),
            count + 1,
            "{name}: stored proof was not replaced"
        );
        assert_eq!(
            repaired.signer().to_public_vec(),
            identity.signer().to_public_vec(),
            "{name}: MLS key changed"
        );
        assert_eq!(
            component(&signer.open(&store).unwrap()),
            component(&repaired),
            "{name}: replacement proof was not reused"
        );
        assert_eq!(
            signer.requests.lock().unwrap().len(),
            count + 1,
            "{name}: replacement proof was not persisted"
        );
    }
}

#[test]
fn cancelled_acquisition_preserves_key_and_retry_persists_proof() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let mut signer = Signer {
        reject: true,
        ..Signer::new()
    };
    assert!(signer.open(&store).err().unwrap().contains("cancelled"));
    let id = MemberId::new(signer.identity());
    let original = store.account_device_signer(&id).unwrap().unwrap();
    assert_eq!(original.account_identity_proof, None);
    signer.reject = false;
    let identity = signer.open(&store).unwrap();
    assert_eq!(
        identity.signer().to_public_vec(),
        original.mls_signature_public_key
    );
    signer.reject = true;
    assert!(signer.open(&store).is_ok());
    assert_eq!(signer.requests.lock().unwrap().len(), 2);
}

#[test]
fn current_and_legacy_proof_domains_remain_separate() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let signer = Signer::new();
    let current = signer.open(&store).unwrap();
    let legacy = Identity::load_or_generate(
        SUITE,
        signer.identity(),
        &store,
        &RustCrypto::default(),
        ProtocolProfile::Legacy,
        OPENED_AT,
        &signer,
    )
    .unwrap();
    assert_eq!(legacy.protocol_profile(), ProtocolProfile::Legacy);
    assert_eq!(signer.requests.lock().unwrap()[1].created_at, 0);
    assert_eq!(
        component(&signer.open(&store).unwrap()),
        component(&current)
    );
    assert_eq!(signer.requests.lock().unwrap().len(), 2);
}

#[test]
fn invalid_new_signature_is_never_persisted_or_returned() {
    struct InvalidSigner;
    impl AccountIdentityProofSigner for InvalidSigner {
        fn sign_account_identity_proof(
            &self,
            _request: &AccountIdentityProofRequest,
        ) -> Result<[u8; 64], String> {
            Ok([0; 64])
        }
    }
    let store = SqliteAccountStorage::in_memory().unwrap();
    let identity = Signer::new().identity();
    assert!(
        Identity::load_or_generate(
            SUITE,
            identity.clone(),
            &store,
            &RustCrypto::default(),
            ProtocolProfile::Current,
            OPENED_AT,
            &InvalidSigner,
        )
        .is_err()
    );
    let binding = store
        .account_device_signer(&MemberId::new(identity))
        .unwrap()
        .unwrap();
    assert_eq!(binding.account_identity_proof, None);
}

#[test]
fn failed_proof_persistence_reopens_with_the_same_key_and_retries_acquisition() {
    struct ClosingSigner<'a> {
        inner: &'a Signer,
        store: &'a SqliteAccountStorage,
    }
    impl AccountIdentityProofSigner for ClosingSigner<'_> {
        fn sign_account_identity_proof(
            &self,
            request: &AccountIdentityProofRequest,
        ) -> Result<[u8; 64], String> {
            let signature = self.inner.sign_account_identity_proof(request)?;
            self.store.close().map_err(|e| e.to_string())?;
            Ok(signature)
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = SqlCipherKey::new("proof persistence failure test").unwrap();
    let signer = Signer::new();
    {
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        assert!(
            Identity::load_or_generate(
                SUITE,
                signer.identity(),
                &store,
                &RustCrypto::default(),
                ProtocolProfile::Current,
                OPENED_AT,
                &ClosingSigner {
                    inner: &signer,
                    store: &store
                },
            )
            .is_err()
        );
    }
    let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let id = MemberId::new(signer.identity());
    let original = reopened.account_device_signer(&id).unwrap().unwrap();
    assert_eq!(original.account_identity_proof, None);
    let identity = signer.open(&reopened).unwrap();
    assert_eq!(
        identity.signer().to_public_vec(),
        original.mls_signature_public_key
    );
    assert_eq!(signer.requests.lock().unwrap().len(), 2);
    assert!(
        reopened
            .account_device_signer(&id)
            .unwrap()
            .unwrap()
            .account_identity_proof
            .is_some()
    );
}

#[test]
fn stored_component_verification_binds_suite_scheme_key_and_account() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let signer = Signer::new();
    let identity = signer.open(&store).unwrap();
    let raw = component(&identity);
    let verify = crate::account_identity_proof::validate_current_proof_for_key;
    assert!(
        verify(
            raw,
            &signer.identity(),
            &identity.signer().to_public_vec(),
            SUITE
        )
        .is_ok()
    );
    assert!(
        verify(
            raw,
            &Signer::new().identity(),
            &identity.signer().to_public_vec(),
            SUITE
        )
        .is_err()
    );
    assert!(verify(raw, &signer.identity(), &[7; 32], SUITE).is_err());
    // Same Ed25519 scheme, distinct ciphersuite is still a different binding.
    assert!(
        verify(
            raw,
            &signer.identity(),
            &identity.signer().to_public_vec(),
            Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
        )
        .is_err()
    );
    // A different signature scheme also changes the signed request.
    assert!(
        verify(
            raw,
            &signer.identity(),
            &identity.signer().to_public_vec(),
            Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256
        )
        .is_err()
    );
}

const PQ_CIPHERSUITES: [Ciphersuite; 3] = [
    Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
    Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
    Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
];

fn open_reader(path: &std::path::Path, key: &SqlCipherKey) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &conn,
        key,
        storage_sqlite::SqlCipherHardening::live_cache(),
    )
    .unwrap();
    conn
}

fn openmls_value_row_count(conn: &rusqlite::Connection) -> i64 {
    conn.query_row("SELECT COUNT(*) FROM openmls_values", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn opening_default_ciphersuite_is_strictly_lazy_for_unused_schemes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lazy.sqlite");
    let key = SqlCipherKey::new("lazy openmls test").unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let reader = open_reader(&path, &key);
    let signer = Signer::new();
    let id = MemberId::new(signer.identity());

    let identity = signer.open(&store).unwrap();
    assert_eq!(signer.requests.lock().unwrap().len(), 1);
    assert_eq!(
        signer.requests.lock().unwrap()[0].ciphersuite,
        u16::from(SUITE)
    );
    assert_eq!(
        signer.requests.lock().unwrap()[0].signature_scheme,
        SUITE.signature_algorithm() as u16
    );
    assert_eq!(openmls_value_row_count(&reader), 1);

    let binding = store.account_device_signer(&id).unwrap().unwrap();
    assert!(binding.signature_public_keys.is_empty());
    assert!(binding.account_identity_proofs.is_empty());
    let default_components =
        cgka_traits::AppComponentSet::from(cgka_traits::default_group_components());
    for suite in PQ_CIPHERSUITES {
        assert!(identity.signer_for_ciphersuite(suite).is_none());
        assert!(
            identity
                .credential_with_key_for_ciphersuite(suite)
                .is_none()
        );
        assert!(identity.account_identity_proof_for(suite).is_none());
        assert!(
            identity
                .leaf_extensions_for(suite, &default_components, None)
                .is_err()
        );
    }

    // Reopening default 0x0001 makes zero proof_signer calls and still generates no PQ key.
    let reopened = signer.open(&store).unwrap();
    assert_eq!(
        reopened.signer().to_public_vec(),
        identity.signer().to_public_vec()
    );
    assert_eq!(signer.requests.lock().unwrap().len(), 1);
    assert_eq!(openmls_value_row_count(&reader), 1);
}

#[test]
fn pq_schemes_generate_lazily_on_demand_persist_sign_and_survive_default_open() {
    use openmls_traits::signatures::Signer as _;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pq-lazy.sqlite");
    let key = SqlCipherKey::new("pq lazy persist test").unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let reader = open_reader(&path, &key);
    let crypto = RustCrypto::default();
    let signer = Signer::new();
    let id = MemberId::new(signer.identity());
    let default_components =
        cgka_traits::AppComponentSet::from(cgka_traits::default_group_components());

    let mut identity = signer.open(&store).unwrap();
    assert_eq!(signer.requests.lock().unwrap().len(), 1);
    assert_eq!(openmls_value_row_count(&reader), 1);

    for (idx, suite) in PQ_CIPHERSUITES.into_iter().enumerate() {
        identity
            .ensure_ciphersuite(suite, &store, &crypto, OPENED_AT, &signer)
            .unwrap();
        assert_eq!(signer.requests.lock().unwrap().len(), 2 + idx);
        assert_eq!(openmls_value_row_count(&reader), 2 + idx as i64);

        let pq_signer = identity.signer_for_ciphersuite(suite).unwrap();
        let cred = identity.credential_with_key_for_ciphersuite(suite).unwrap();
        assert_eq!(cred.signature_key.as_slice(), pq_signer.public());
        let proof_raw = component_for(&identity, suite);
        crate::account_identity_proof::validate_current_proof_for_key(
            proof_raw,
            id.as_slice(),
            pq_signer.public(),
            suite,
        )
        .unwrap();
        assert!(
            identity
                .leaf_extensions_for(suite, &default_components, None)
                .is_ok()
        );

        // Idempotent second call for an already-loaded suite makes no proof request.
        identity
            .ensure_ciphersuite(suite, &store, &crypto, OPENED_AT, &signer)
            .unwrap();
        assert_eq!(signer.requests.lock().unwrap().len(), 2 + idx);
    }

    // Reopening with all suites reuses all 4 persisted keypairs & proofs with 0 signer calls.
    let reopened = Identity::load_or_generate_for_ciphersuites(
        SUITE,
        &PQ_CIPHERSUITES,
        signer.identity(),
        &store,
        &crypto,
        ProtocolProfile::Current,
        Timestamp(OPENED_AT.0 + 100),
        &signer,
    )
    .unwrap();
    assert_eq!(signer.requests.lock().unwrap().len(), 4);
    assert_eq!(
        reopened.signer().to_public_vec(),
        identity.signer().to_public_vec()
    );
    for suite in PQ_CIPHERSUITES {
        let kp_pair = reopened.signer_for_ciphersuite(suite).unwrap();
        assert_eq!(
            kp_pair.to_public_vec(),
            identity
                .signer_for_ciphersuite(suite)
                .unwrap()
                .to_public_vec()
        );
        assert_eq!(
            component_for(&reopened, suite),
            component_for(&identity, suite)
        );
        let payload = b"marmot pq signer round-trip";
        let sig = kp_pair.signer(&crypto).sign(payload).unwrap();
        crypto
            .verify_signature(suite.signature_algorithm(), payload, kp_pair.public(), &sig)
            .unwrap();
    }

    // Opening ONLY 0x0001 — even while repairing its own missing 0x0001 proof —
    // must neither load PQ signers nor clobber stored PQ keys or proofs.
    let mut binding = store.account_device_signer(&id).unwrap().unwrap();
    binding.remove_account_identity_proof(u16::from(SUITE));
    store.put_account_device_signer(&binding).unwrap();

    let default_only = signer.open(&store).unwrap();
    assert_eq!(signer.requests.lock().unwrap().len(), 5);
    assert!(
        default_only
            .signer_for_ciphersuite(PQ_CIPHERSUITES[0])
            .is_none()
    );

    let binding_after = store.account_device_signer(&id).unwrap().unwrap();
    for suite in PQ_CIPHERSUITES {
        assert_eq!(
            binding_after.signature_public_key(suite.signature_algorithm() as u16),
            Some(
                identity
                    .signer_for_ciphersuite(suite)
                    .unwrap()
                    .to_public_vec()
                    .as_slice()
            )
        );
        assert_eq!(
            binding_after.account_identity_proof(u16::from(suite)),
            Some(component_for(&identity, suite))
        );
    }
}

#[test]
fn shared_signature_scheme_reuses_keypair_with_distinct_per_suite_proofs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared-scheme.sqlite");
    let key = SqlCipherKey::new("shared scheme test").unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let reader = open_reader(&path, &key);
    let crypto = RustCrypto::default();
    let signer = Signer::new();
    let other_ed25519_suite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

    let mut identity = signer.open(&store).unwrap();
    assert_eq!(openmls_value_row_count(&reader), 1);
    identity
        .ensure_ciphersuite(other_ed25519_suite, &store, &crypto, OPENED_AT, &signer)
        .unwrap();
    assert_eq!(signer.requests.lock().unwrap().len(), 2);
    assert_eq!(openmls_value_row_count(&reader), 1);
    assert_eq!(
        identity
            .signer_for_ciphersuite(other_ed25519_suite)
            .unwrap()
            .to_public_vec(),
        identity.signer().to_public_vec()
    );
    assert_ne!(
        component_for(&identity, SUITE),
        component_for(&identity, other_ed25519_suite)
    );
}

#[test]
fn cancelled_pq_proof_preserves_generated_pq_keypair_and_retry_reuses_it() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let crypto = RustCrypto::default();
    let mut signer = Signer::new();
    let pq_suite = PQ_CIPHERSUITES[0];
    let id = MemberId::new(signer.identity());

    let mut identity = signer.open(&store).unwrap();
    let classical_proof = component(&identity).to_vec();
    signer.reject = true;
    assert!(
        identity
            .ensure_ciphersuite(pq_suite, &store, &crypto, OPENED_AT, &signer)
            .unwrap_err()
            .contains("cancelled")
    );
    let partial = store.account_device_signer(&id).unwrap().unwrap();
    let pq_pk = partial
        .signature_public_key(pq_suite.signature_algorithm() as u16)
        .unwrap()
        .to_vec();
    assert_eq!(partial.account_identity_proof(u16::from(pq_suite)), None);
    assert_eq!(
        partial.account_identity_proof(u16::from(SUITE)),
        Some(classical_proof.as_slice())
    );
    assert!(identity.signer_for_ciphersuite(pq_suite).is_none());

    signer.reject = false;
    identity
        .ensure_ciphersuite(pq_suite, &store, &crypto, OPENED_AT, &signer)
        .unwrap();
    assert_eq!(
        identity
            .signer_for_ciphersuite(pq_suite)
            .unwrap()
            .to_public_vec(),
        pq_pk
    );
    assert_eq!(signer.requests.lock().unwrap().len(), 3);
}

#[test]
fn legacy_binding_json_upgrades_to_multi_suite_without_losing_classical_key_or_proof() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy-upgrade.sqlite");
    let key = SqlCipherKey::new("legacy upgrade test").unwrap();
    let crypto = RustCrypto::default();
    let signer = Signer::new();
    let id = MemberId::new(signer.identity());

    let (ed_pk, ed_proof) = {
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let initial = signer.open(&store).unwrap();
        let res = (
            initial.signer().to_public_vec(),
            component(&initial).to_vec(),
        );
        store.close().unwrap();
        res
    };

    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &conn,
            &key,
            storage_sqlite::SqlCipherHardening::live_cache(),
        )
        .unwrap();
        let legacy_json = serde_json::json!({
            "marmot_identity": id,
            "mls_signature_public_key": ed_pk,
            "account_identity_proof": ed_proof,
        });
        conn.execute(
            "INSERT OR REPLACE INTO cgka_account_device_signers (marmot_identity, record) VALUES (?1, ?2)",
            rusqlite::params![id.as_slice(), serde_json::to_vec(&legacy_json).unwrap()],
        )
        .unwrap();
    }

    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let count_before = signer.requests.lock().unwrap().len();
    let mut loaded = signer.open(&store).unwrap();
    assert_eq!(signer.requests.lock().unwrap().len(), count_before);

    let pq_suite = PQ_CIPHERSUITES[0];
    loaded
        .ensure_ciphersuite(pq_suite, &store, &crypto, OPENED_AT, &signer)
        .unwrap();
    assert_eq!(signer.requests.lock().unwrap().len(), count_before + 1);

    let reopened = Identity::load_or_generate_for_ciphersuites(
        SUITE,
        &[pq_suite],
        signer.identity(),
        &store,
        &crypto,
        ProtocolProfile::Current,
        OPENED_AT,
        &signer,
    )
    .unwrap();
    assert_eq!(signer.requests.lock().unwrap().len(), count_before + 1);
    assert_eq!(reopened.signer().to_public_vec(), ed_pk);
    assert_eq!(component(&reopened), ed_proof.as_slice());
    assert!(reopened.signer_for_ciphersuite(pq_suite).is_some());
}

#[test]
fn missing_openmls_pq_keypair_fails_closed() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let crypto = RustCrypto::default();
    let signer = Signer::new();
    let id = MemberId::new(signer.identity());
    let pq_suite = PQ_CIPHERSUITES[0];

    let mut identity = signer.open(&store).unwrap();
    let mut binding = store.account_device_signer(&id).unwrap().unwrap();
    binding.set_signature_public_key(pq_suite.signature_algorithm() as u16, vec![0x99; 1312]);
    store.put_account_device_signer(&binding).unwrap();

    let err = identity
        .ensure_ciphersuite(pq_suite, &store, &crypto, OPENED_AT, &signer)
        .unwrap_err();
    assert!(err.contains("OpenMLS keypair is missing"), "{err}");
    assert_eq!(signer.requests.lock().unwrap().len(), 1);
}

#[test]
fn concurrent_initialization_of_distinct_ciphersuites_preserves_both_signers_and_proofs() {
    use std::sync::mpsc;

    struct BlockingProofSigner {
        keys: Keys,
        started: mpsc::Sender<()>,
        proceed: Mutex<mpsc::Receiver<()>>,
    }

    impl AccountIdentityProofSigner for BlockingProofSigner {
        fn sign_account_identity_proof(
            &self,
            request: &AccountIdentityProofRequest,
        ) -> Result<[u8; 64], String> {
            self.started.send(()).unwrap();
            self.proceed.lock().unwrap().recv().unwrap();
            Ok(request
                .proof_event()?
                .finalize(&self.keys)
                .map_err(|e| e.to_string())?
                .sig
                .to_bytes())
        }
    }

    let store = SqliteAccountStorage::in_memory().unwrap();
    let signer_b = Signer::new();
    let account_bytes = signer_b.identity();
    let id = MemberId::new(account_bytes.clone());
    let pq_suite = PQ_CIPHERSUITES[0];

    let (started_tx, started_rx) = mpsc::channel();
    let (proceed_tx, proceed_rx) = mpsc::channel();
    let blocking_a = BlockingProofSigner {
        keys: signer_b.keys.clone(),
        started: started_tx,
        proceed: Mutex::new(proceed_rx),
    };

    let store_a = store.clone();
    let account_a = account_bytes.clone();
    let handle_a = std::thread::spawn(move || {
        Identity::load_or_generate(
            SUITE,
            account_a,
            &store_a,
            &RustCrypto::default(),
            ProtocolProfile::Current,
            OPENED_AT,
            &blocking_a,
        )
    });

    // Wait until initializer A is paused in its external proof-signing callback
    // (after committing Ed25519's key binding).
    started_rx.recv().unwrap();

    // Concurrently initialize the PQ ciphersuite end to end and persist it.
    let identity_b = Identity::load_or_generate(
        pq_suite,
        account_bytes,
        &store,
        &RustCrypto::default(),
        ProtocolProfile::Current,
        OPENED_AT,
        &signer_b,
    )
    .unwrap();
    let pq_pk = identity_b
        .signer_for_ciphersuite(pq_suite)
        .unwrap()
        .to_public_vec();
    let pq_proof = component_for(&identity_b, pq_suite).to_vec();

    // Unblock initializer A so its final proof write runs after B finished.
    proceed_tx.send(()).unwrap();
    let identity_a = handle_a.join().unwrap().unwrap();
    let ed_pk = identity_a.signer().to_public_vec();
    let ed_proof = component(&identity_a).to_vec();

    // Both keys and proofs must coexist in storage without either clobbering the other.
    let stored = store.account_device_signer(&id).unwrap().unwrap();
    assert_eq!(
        stored.signature_public_key(SUITE.signature_algorithm() as u16),
        Some(ed_pk.as_slice())
    );
    assert_eq!(
        stored.signature_public_key(pq_suite.signature_algorithm() as u16),
        Some(pq_pk.as_slice())
    );
    assert_eq!(
        stored.account_identity_proof(u16::from(SUITE)),
        Some(ed_proof.as_slice())
    );
    assert_eq!(
        stored.account_identity_proof(u16::from(pq_suite)),
        Some(pq_proof.as_slice())
    );

    // Reopening both suites reuses the exact original signers & proofs with 0 signer calls.
    let count_before = signer_b.requests.lock().unwrap().len();
    let mut reject_signer = Signer {
        keys: signer_b.keys,
        requests: Mutex::new(Vec::new()),
        reject: true,
    };
    let reopened = Identity::load_or_generate_for_ciphersuites(
        SUITE,
        &[pq_suite],
        id.as_slice().to_vec(),
        &store,
        &RustCrypto::default(),
        ProtocolProfile::Current,
        OPENED_AT,
        &reject_signer,
    )
    .unwrap();
    assert_eq!(count_before, 1);
    assert!(reject_signer.requests.lock().unwrap().is_empty());
    reject_signer.reject = false;
    assert_eq!(reopened.signer().to_public_vec(), ed_pk);
    assert_eq!(
        reopened
            .signer_for_ciphersuite(pq_suite)
            .unwrap()
            .to_public_vec(),
        pq_pk
    );
    assert_eq!(component_for(&reopened, SUITE), ed_proof.as_slice());
    assert_eq!(component_for(&reopened, pq_suite), pq_proof.as_slice());
}
