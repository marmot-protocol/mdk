//! Seam 2 fuzz target: `cgka-engine` OpenMLS projection and `Engine::ingest`
//! convergence boundaries.

use std::collections::BTreeSet;
use std::io::Write as _;
#[cfg(test)]
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

#[cfg(test)]
use cgka_engine::SystemWallClock;
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner, AccountIdentityProofV3Request,
    AccountIdentityProofV3Signer, MlDsa44ProofKeyPair,
};
use cgka_engine::canonicalization::{CanonicalizationPolicy, CanonicalizationState};
use cgka_engine::openmls_projection::{
    OpenMlsCandidatePath, OpenMlsCanonicalizationBatch, canonicalize_openmls_batch,
    canonicalize_stored_openmls_messages, materialize_openmls_candidate_paths, project_mls_message,
    replay_openmls_messages,
};
#[cfg(test)]
use cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST;
use cgka_engine::{
    Ciphersuite, DEFAULT_CIPHERSUITE, Engine, EngineBuilder, ManualConvergenceClock,
};
#[cfg(test)]
use cgka_traits::MARMOT_APP_EVENT_KIND_CHAT;
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, GROUP_REINIT_COMPONENT_ID, LEAF_INSTANCE_COMPONENT_ID,
    ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN, NOSTR_ROUTING_COMPONENT_ID,
    NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID, default_group_components,
};
#[cfg(test)]
use cgka_traits::app_components::{AppComponentData, NostrRoutingV1, encode_nostr_routing_v1};
#[cfg(test)]
use cgka_traits::app_event::MarmotAppEvent;
use cgka_traits::engine::CgkaEngine;
#[cfg(test)]
use cgka_traits::engine::{
    CreateGroupOptions, CreateGroupRequest, GroupEvent, KeyPackage, OutboundWelcome, SendIntent,
    SendResult,
};
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::group::ProtocolProfile;
use cgka_traits::group_context::GroupContextSnapshot;
#[cfg(test)]
use cgka_traits::ingest::PqWelcomeProvenance;
use cgka_traits::ingest::{IngestOutcome, PeeledContent, PeeledMessage};
use cgka_traits::message::StoredMessagePayload;
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::storage::{GroupStorage, MessageStorage, StorageError, StorageProvider};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{GroupId, MemberId, MessageId};
use cgka_traits::{EntropySource, MonotonicClock, WallClock};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use fs_private::create_new_private;
use nostr::prelude::{FinalizeEvent, Keys, SecretKey};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
#[cfg(test)]
use rusqlite::types::ValueRef;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use storage_sqlite::{
    SqlCipherHardening, SqlCipherKey, SqliteAccountStorage, SqliteStorageOptions,
    open_hardened_sqlcipher,
};
use tempfile::TempDir;

use crate::cursor::BoundedCursor;
use crate::json_bounds::validate_default_json_bounds;
use crate::privacy::sha256_hex;
use crate::{MAX_INPUT_BYTES, MAX_SEQUENCE_STEPS};

const GROUP_EVENT_EXPORTER_KEY: &str = "marmot/group-event";
const SEAL_NONCE_LEN: usize = 12;
const FIXED_TIMESTAMP_SECS: u64 = 1_700_000_000;
#[cfg(test)]
const ALICE_KEY_BYTES: [u8; 32] = [0x17; 32];
const BOB_KEY_BYTES: [u8; 32] = [0x29; 32];
#[cfg(test)]
const ALICE_PQ_SEED: [u8; 32] = [0x53; 32];
const BOB_PQ_SEED: [u8; 32] = [0x67; 32];
const BOB_DB_KEY_BYTES: [u8; 32] = [0x42; 32];
#[cfg(test)]
const ALICE_DB_KEY_BYTES: [u8; 32] = [0x31; 32];
const PQ_SUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

#[derive(Clone)]
struct FixedWallClock(u64);

impl WallClock for FixedWallClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0)
    }

    fn now_ms(&self) -> u64 {
        self.0.saturating_mul(1_000)
    }
}

#[derive(Clone)]
struct FixedMonotonicClock(u64);

impl MonotonicClock for FixedMonotonicClock {
    fn elapsed(&self) -> Duration {
        Duration::from_millis(self.0)
    }
}

struct SeededEntropy {
    rng: Mutex<StdRng>,
}

impl SeededEntropy {
    fn new(seed: u64) -> Self {
        Self {
            rng: Mutex::new(StdRng::seed_from_u64(seed)),
        }
    }
}

impl EntropySource for SeededEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) {
        self.rng
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fill_bytes(dest);
    }
}

#[derive(Clone)]
struct NostrProofSigner {
    keys: Keys,
}

impl AccountIdentityProofSigner for NostrProofSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        if self.keys.public_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("request account identity does not match harness key".into());
        }
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

struct NostrV3ProofSigner {
    keys: Keys,
    pq: MlDsa44ProofKeyPair,
    entropy: SeededEntropy,
}

impl AccountIdentityProofV3Signer for NostrV3ProofSigner {
    fn pq_public_key(&self) -> [u8; ML_DSA_44_PUBLIC_KEY_LEN] {
        self.pq.public_key()
    }

    fn sign_classical_v3_proof(
        &self,
        request: &AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        if self.keys.public_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("request account identity does not match harness key".into());
        }
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }

    fn sign_pq_v3_proof(&self, tbs: &[u8]) -> Result<[u8; ML_DSA_44_SIGNATURE_LEN], String> {
        self.pq.sign_hedged(tbs, &self.entropy)
    }
}

/// Epoch-faithful ChaCha20Poly1305 peeler modeling production `marmot/group-event`
/// sealing with deterministic nonces so twin engines behave identically.
struct EpochSealedPeeler;

fn seal_nonce(plaintext: &[u8]) -> [u8; SEAL_NONCE_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot-fuzz-epoch-seal-nonce/v1");
    hasher.update(plaintext);
    let digest = hasher.finalize();
    let mut nonce = [0_u8; SEAL_NONCE_LEN];
    nonce.copy_from_slice(&digest[..SEAL_NONCE_LEN]);
    nonce
}

fn epoch_cipher(ctx: &GroupContextSnapshot) -> Result<ChaCha20Poly1305, PeelerError> {
    let key = ctx
        .exporter_secret(GROUP_EVENT_EXPORTER_KEY)
        .ok_or_else(|| PeelerError::MissingContext {
            label: GROUP_EVENT_EXPORTER_KEY.to_owned(),
        })?;
    ChaCha20Poly1305::new_from_slice(key)
        .map_err(|err| PeelerError::WrapFailed(format!("group key: {err}")))
}

fn seal_group_bytes(plaintext: &[u8], ctx: &GroupContextSnapshot) -> Result<Vec<u8>, PeelerError> {
    let nonce = seal_nonce(plaintext);
    let ciphertext = epoch_cipher(ctx)?
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: b"",
            },
        )
        .map_err(|_| PeelerError::WrapFailed("group encryption failed".to_owned()))?;
    let mut out = Vec::with_capacity(SEAL_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn unseal_group_bytes(sealed: &[u8], ctx: &GroupContextSnapshot) -> Result<Vec<u8>, PeelerError> {
    if sealed.len() <= SEAL_NONCE_LEN {
        return Err(PeelerError::DecryptFailed);
    }
    let (nonce, ciphertext) = sealed.split_at(SEAL_NONCE_LEN);
    let nonce: Nonce = nonce.try_into().map_err(|_| PeelerError::DecryptFailed)?;
    epoch_cipher(ctx)?
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: b"",
            },
        )
        .map_err(|_| PeelerError::DecryptFailed)
}

impl TransportPeeler for EpochSealedPeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        let bytes = unseal_group_bytes(&msg.message.payload, ctx)?;
        Ok(PeeledMessage {
            id: msg.message.id.clone(),
            group_id: None,
            sender: None,
            content: PeeledContent::MlsMessage { bytes },
            origin: msg.message.clone(),
        })
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        let sealed = seal_group_bytes(&payload.ciphertext, ctx)?;
        let mut hasher = Sha256::new();
        hasher.update(b"marmot-fuzz-transport-id/v1");
        hasher.update(&sealed);
        Ok(TransportMessage {
            id: MessageId::new(hasher.finalize()[..16].to_vec()),
            payload: sealed,
            timestamp: Timestamp(FIXED_TIMESTAMP_SECS),
            causal_deps: Vec::new(),
            source: TransportSource("epoch-sealed".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: ctx.transport_group_id().unwrap_or_default().to_vec(),
            },
        })
    }
}

struct MlsFixtureTemplate {
    is_pq: bool,
    wall_clock_secs: u64,
    bob_db_bytes: Vec<u8>,
    group_a: GroupId,
    route_a: Vec<u8>,
    group_a_context: GroupContextSnapshot,
    group_a_app_msg: TransportMessage,
    group_a_app_mls_wire: Vec<u8>,
    group_a_commit_msg: TransportMessage,
    group_a_commit_mls_wire: Vec<u8>,
    group_b: GroupId,
    group_b_app_msg: TransportMessage,
    welcome_raw_msg: TransportMessage,
}

const BOB_SQL: &str = include_str!("../../fixtures/mls_ingest/bob.sql");
const MANIFEST_JSON: &str = include_str!("../../fixtures/mls_ingest/manifest.json");
const BOB_PQ_SQL: &str = include_str!("../../fixtures/mls_ingest_pq/bob.sql");
const MANIFEST_PQ_JSON: &str = include_str!("../../fixtures/mls_ingest_pq/manifest.json");

fn default_wall_clock_secs() -> u64 {
    FIXED_TIMESTAMP_SECS
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ManifestEnvelope {
    GroupMessage { transport_group_id_hex: String },
    Welcome { recipient_hex: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ManifestTransportMessage {
    id_hex: String,
    payload_hex: String,
    timestamp_secs: u64,
    causal_deps_hex: Vec<String>,
    source: String,
    envelope: ManifestEnvelope,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MlsFixtureManifest {
    #[serde(default = "default_wall_clock_secs")]
    wall_clock_secs: u64,
    group_a_hex: String,
    route_a_hex: String,
    group_a_app_msg: ManifestTransportMessage,
    group_a_app_mls_wire_hex: String,
    group_a_commit_msg: ManifestTransportMessage,
    group_a_commit_mls_wire_hex: String,
    group_b_hex: String,
    group_b_app_msg: ManifestTransportMessage,
    welcome_raw_msg: ManifestTransportMessage,
}

impl ManifestTransportMessage {
    #[cfg(test)]
    fn from_transport(msg: &TransportMessage) -> Self {
        let envelope = match &msg.envelope {
            TransportEnvelope::GroupMessage { transport_group_id } => {
                ManifestEnvelope::GroupMessage {
                    transport_group_id_hex: hex::encode(transport_group_id),
                }
            }
            TransportEnvelope::Welcome { recipient } => ManifestEnvelope::Welcome {
                recipient_hex: hex::encode(recipient.as_slice()),
            },
        };
        Self {
            id_hex: hex::encode(msg.id.as_slice()),
            payload_hex: hex::encode(&msg.payload),
            timestamp_secs: msg.timestamp.0,
            causal_deps_hex: msg
                .causal_deps
                .iter()
                .map(|dep| hex::encode(dep.as_slice()))
                .collect(),
            source: msg.source.0.clone(),
            envelope,
        }
    }

    fn to_transport(&self) -> TransportMessage {
        let envelope = match &self.envelope {
            ManifestEnvelope::GroupMessage {
                transport_group_id_hex,
            } => TransportEnvelope::GroupMessage {
                transport_group_id: hex::decode(transport_group_id_hex)
                    .expect("valid manifest transport_group_id_hex"),
            },
            ManifestEnvelope::Welcome { recipient_hex } => TransportEnvelope::Welcome {
                recipient: MemberId::new(
                    hex::decode(recipient_hex).expect("valid manifest recipient_hex"),
                ),
            },
        };
        TransportMessage {
            id: MessageId::new(hex::decode(&self.id_hex).expect("valid manifest id_hex")),
            payload: hex::decode(&self.payload_hex).expect("valid manifest payload_hex"),
            timestamp: Timestamp(self.timestamp_secs),
            causal_deps: self
                .causal_deps_hex
                .iter()
                .map(|dep| MessageId::new(hex::decode(dep).expect("valid manifest causal dep")))
                .collect(),
            source: TransportSource(self.source.clone()),
            envelope,
        }
    }
}

fn fixture_template() -> &'static MlsFixtureTemplate {
    static TEMPLATE: OnceLock<MlsFixtureTemplate> = OnceLock::new();
    TEMPLATE.get_or_init(|| load_checked_in_template_from(BOB_SQL, MANIFEST_JSON, false))
}

fn pq_fixture_template() -> &'static MlsFixtureTemplate {
    static PQ_TEMPLATE: OnceLock<MlsFixtureTemplate> = OnceLock::new();
    PQ_TEMPLATE.get_or_init(|| load_checked_in_template_from(BOB_PQ_SQL, MANIFEST_PQ_JSON, true))
}

/// Inspect the checked-in offline `0x0020` + `ProtocolProfile::Current` + `ReInit`
/// (`0x8010`/`0x8011`/`0x8014`) fixture template for regression tests.
#[must_use]
pub fn pq_fixture_summary() -> (u16, u16, usize, usize) {
    let tpl = pq_fixture_template();
    let (dir, storage) = open_bob_clone(tpl);
    let mut bob = build_bob_engine_for_template(tpl, storage.clone(), 200);
    bob.hydrate_all_stored_groups()
        .expect("hydrate bob pq groups");
    let suite_a = u16::from(bob.group_ciphersuite(&tpl.group_a).expect("suite_a"));
    let suite_b = u16::from(bob.group_ciphersuite(&tpl.group_b).expect("suite_b"));
    drop(bob);
    storage.close().expect("close pq summary storage");
    drop(dir);
    (
        suite_a,
        suite_b,
        tpl.group_a_app_mls_wire.len(),
        tpl.group_a_commit_mls_wire.len(),
    )
}

fn load_checked_in_template_from(
    bob_sql: &str,
    manifest_json: &str,
    is_pq: bool,
) -> MlsFixtureTemplate {
    let manifest: MlsFixtureManifest =
        serde_json::from_str(manifest_json).expect("parse checked-in mls_ingest manifest.json");
    let group_a = GroupId::new(hex::decode(&manifest.group_a_hex).expect("valid group_a_hex"));
    let route_a = hex::decode(&manifest.route_a_hex).expect("valid route_a_hex");
    let group_b = GroupId::new(hex::decode(&manifest.group_b_hex).expect("valid group_b_hex"));

    let temp = tempfile::Builder::new()
        .prefix("marmot-fuzz-mls-load-")
        .tempdir()
        .expect("create private temp dir for mls fixture load");
    let bob_path = temp.path().join("bob.sqlite");
    drop(create_new_private(&bob_path).expect("pre-create private bob.sqlite"));

    // Create the live SQLite schema via storage-sqlite migrations so checked-in
    // bob.sql stores only deterministic data rows rather than thousands of lines
    // of duplicated DDL.
    let init_store = SqliteAccountStorage::open_encrypted_with_options(
        &bob_path,
        &SqlCipherKey::raw(BOB_DB_KEY_BYTES),
        sqlite_options(),
    )
    .expect("initialize schema for bob fixture db");
    init_store
        .close()
        .expect("close schema-initialized bob fixture db");

    let conn = rusqlite::Connection::open(&bob_path).expect("open bob sqlcipher target");
    open_hardened_sqlcipher(
        &conn,
        &SqlCipherKey::raw(BOB_DB_KEY_BYTES),
        SqlCipherHardening::cipher_only(),
    )
    .expect("apply hardened sqlcipher to bob fixture db");
    // Drop live schema triggers while replaying data-only bob.sql so row inserts
    // (for example into `openmls_values`) do not fire triggers such as
    // `trg_openmls_values_write_epoch_insert` and mutate dumped state, then
    // recreate every trigger verbatim before reopening storage.
    let triggers: Vec<(String, String)> = {
        let mut stmt = conn
            .prepare(
                "SELECT name, sql FROM sqlite_master                  WHERE type = 'trigger' AND sql IS NOT NULL ORDER BY name",
            )
            .expect("prepare trigger list query");
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("query trigger list")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect trigger list")
    };
    for (name, _) in &triggers {
        let escaped = name.replace('"', "\"\"");
        conn.execute_batch(&format!(r#"DROP TRIGGER "{escaped}";"#))
            .expect("drop trigger before bob.sql replay");
    }
    conn.execute_batch(bob_sql)
        .expect("replay deterministic bob.sql fixture");
    for (_, sql) in &triggers {
        conn.execute_batch(sql)
            .expect("recreate trigger after bob.sql replay");
    }
    drop(conn);

    let bob_store = SqliteAccountStorage::open_encrypted_with_options(
        &bob_path,
        &SqlCipherKey::raw(BOB_DB_KEY_BYTES),
        sqlite_options(),
    )
    .expect("open encrypted bob storage after bob.sql replay");
    let mut bob = build_bob_engine(is_pq, manifest.wall_clock_secs, bob_store.clone(), 200);
    bob.hydrate_all_stored_groups()
        .expect("hydrate bob groups from deterministic bob.sql");
    let bob_ctx_a = GroupContextSnapshot::from_context(
        bob.group_context(&group_a)
            .expect("bob group_a context from loaded fixture")
            .as_ref(),
        &[GROUP_EVENT_EXPORTER_KEY],
    );
    drop(bob);
    bob_store.close().expect("close bob template db");

    let bob_db_bytes = std::fs::read(&bob_path).expect("read deterministic bob.sqlite bytes");
    MlsFixtureTemplate {
        is_pq,
        wall_clock_secs: manifest.wall_clock_secs,
        bob_db_bytes,
        group_a,
        route_a,
        group_a_context: bob_ctx_a,
        group_a_app_msg: manifest.group_a_app_msg.to_transport(),
        group_a_app_mls_wire: hex::decode(&manifest.group_a_app_mls_wire_hex)
            .expect("valid group_a_app_mls_wire_hex"),
        group_a_commit_msg: manifest.group_a_commit_msg.to_transport(),
        group_a_commit_mls_wire: hex::decode(&manifest.group_a_commit_mls_wire_hex)
            .expect("valid group_a_commit_mls_wire_hex"),
        group_b,
        group_b_app_msg: manifest.group_b_app_msg.to_transport(),
        welcome_raw_msg: manifest.welcome_raw_msg.to_transport(),
    }
}

#[cfg(test)]
fn generate_pq_template_files(dir: &Path) -> (String, MlsFixtureManifest) {
    let now_secs = SystemWallClock.now().0;
    let alice_path = dir.join("alice-pq.sqlite");
    let bob_path = dir.join("bob-pq.sqlite");
    let alice_store = SqliteAccountStorage::open_encrypted_with_options(
        &alice_path,
        &SqlCipherKey::raw(ALICE_DB_KEY_BYTES),
        sqlite_options(),
    )
    .expect("open alice pq template db");
    let bob_store = SqliteAccountStorage::open_encrypted_with_options(
        &bob_path,
        &SqlCipherKey::raw(BOB_DB_KEY_BYTES),
        sqlite_options(),
    )
    .expect("open bob pq template db");

    let mut alice = build_pq_deterministic_engine(
        alice_store.clone(),
        ALICE_KEY_BYTES,
        ALICE_PQ_SEED,
        100,
        now_secs,
    );
    let mut bob =
        build_pq_deterministic_engine(bob_store.clone(), BOB_KEY_BYTES, BOB_PQ_SEED, 200, now_secs);

    // 1. Found a classical `0x0001` group with `0x8010`/`0x8011`/`0x8014` capabilities,
    // then run a real two-phase ReInit upgrade into `0x0020` (`group_a`) so Bob's
    // template holds `0x8010` origin + leaf proof, `0x8011` V3 proof, `0x8014` wrap
    // provenance, and the predecessor ReInit tombstone.
    let kp_old = with_source(bob.fresh_key_package().expect("bob kp_old"), 1);
    let (old_group, res_old) = alice
        .create_group(CreateGroupRequest {
            name: "pq-predecessor".to_owned(),
            description: "fuzz pq reinit predecessor".to_owned(),
            members: vec![kp_old],
            required_features: Vec::new(),
            app_components: vec![routing_component([0xa1_u8; 32])],
            initial_admins: Vec::new(),
        })
        .expect("create old_group");
    let welcome_old = match res_old {
        SendResult::FoundingGroupCreated { welcomes } => {
            welcomes.into_iter().next().expect("welcome_old")
        }
        other => panic!("unexpected create old_group result: {other:?}"),
    };
    let welcome_old_msg = raw_welcome_message(&welcome_old);
    let joined_old = bob
        .join_welcome(
            welcome_old_msg.clone(),
            raw_welcome_peeled_for_outbound(&welcome_old_msg, &welcome_old),
        )
        .expect("bob join old_group");
    assert_eq!(joined_old, old_group);

    let SendResult::ApplicationMessage { msg: req_msg, .. } = alice
        .send_reinit_key_package_request(&old_group, PQ_SUITE, None)
        .expect("alice send kind 462 reinit request")
    else {
        panic!("expected kind 462 ApplicationMessage");
    };
    assert!(matches!(
        bob.ingest(req_msg).expect("bob ingest kind 462"),
        IngestOutcome::Processed
    ));
    let (sender, sender_leaf, req_event) = bob
        .drain_events()
        .into_iter()
        .rev()
        .find_map(|ev| match ev {
            GroupEvent::MessageReceived {
                group_id,
                sender,
                sender_leaf_index,
                payload,
                ..
            } if group_id == old_group => {
                let app = MarmotAppEvent::decode(&payload).ok()?;
                (app.kind == KIND_REINIT_KEY_PACKAGE_REQUEST)
                    .then(|| (sender, sender_leaf_index.expect("sender leaf"), app))
            }
            _ => None,
        })
        .expect("bob received kind 462 request");
    let Some(SendResult::ApplicationMessage { msg: offer_msg, .. }) = bob
        .respond_to_reinit_request(&old_group, sender_leaf, &sender, &req_event)
        .expect("bob respond with kind 463 offer")
    else {
        panic!("expected kind 463 offer ApplicationMessage");
    };
    assert!(matches!(
        alice.ingest(offer_msg).expect("alice ingest kind 463"),
        IngestOutcome::Processed
    ));

    let SendResult::GroupEvolution {
        msg: phase1_commit_msg,
        pending: phase1_pending,
        ..
    } = alice
        .prepare_reinit_commit(&old_group, PQ_SUITE, None)
        .expect("alice prepare reinit phase 1 commit")
    else {
        panic!("expected GroupEvolution from prepare_reinit_commit");
    };
    alice
        .confirm_published(phase1_pending)
        .expect("confirm phase1 reinit commit");
    alice
        .converge_stored_openmls_messages_at(&old_group, u64::MAX)
        .expect("settle alice phase1 reinit");
    let _ = bob
        .ingest(phase1_commit_msg)
        .expect("bob ingest phase1 reinit commit");
    bob.converge_stored_openmls_messages_at(&old_group, u64::MAX)
        .expect("settle bob phase1 reinit");

    let phase2 = alice
        .complete_reinit_phase2(&old_group)
        .expect("alice complete reinit phase 2");
    let group_a = phase2.new_group_id;
    let welcome_a = phase2
        .welcomes
        .into_iter()
        .next()
        .expect("reinit phase2 welcome_a");
    assert!(
        welcome_a
            .metadata
            .as_ref()
            .and_then(|meta| meta.pq_wrap.as_ref())
            .is_some(),
        "ReInit phase2 welcome must carry 0x8014 pq_wrap"
    );
    let welcome_raw_msg = raw_welcome_message(&welcome_a);
    let welcome_a_peeled = raw_welcome_peeled_for_outbound(&welcome_raw_msg, &welcome_a);
    assert_eq!(
        bob.ingest(welcome_raw_msg.clone())
            .expect("bob stage reinit welcome"),
        IngestOutcome::InboxSealed
    );
    bob.ingest_unsealed_with_ratchet_tree(welcome_raw_msg.clone(), Ok(welcome_a_peeled), None)
        .expect("bob join reinit successor group_a");
    assert_eq!(
        bob.group_ciphersuite(&group_a).expect("group_a suite"),
        PQ_SUITE
    );
    assert!(
        bob.reinit_tombstone(&old_group)
            .expect("read reinit tombstone")
            .is_some(),
        "bob must retain old_group reinit tombstone"
    );

    // 2. Second native `0x0020` group (`group_b`) for cross-group isolation checks.
    let kp_b = with_source(
        bob.fresh_key_package_for_ciphersuite(PQ_SUITE)
            .expect("bob pq kp_b"),
        2,
    );
    let (group_b, res_b) = alice
        .create_group_with_options(
            CreateGroupRequest {
                name: "pq-group-b".to_owned(),
                description: "fuzz pq group b".to_owned(),
                members: vec![kp_b],
                required_features: Vec::new(),
                app_components: vec![routing_component([0xb2_u8; 32])],
                initial_admins: Vec::new(),
            },
            CreateGroupOptions {
                ciphersuite: Some(PQ_SUITE.into()),
                ..Default::default()
            },
            None,
            None,
        )
        .expect("create pq group_b");
    let welcome_b = match res_b {
        SendResult::FoundingGroupCreated { welcomes } => {
            welcomes.into_iter().next().expect("welcome_b")
        }
        other => panic!("unexpected create pq group_b result: {other:?}"),
    };
    let welcome_b_msg = raw_welcome_message(&welcome_b);
    let joined_b = bob
        .join_welcome(
            welcome_b_msg.clone(),
            raw_welcome_peeled_for_outbound(&welcome_b_msg, &welcome_b),
        )
        .expect("bob join pq group_b");
    assert_eq!(joined_b, group_b);
    assert_eq!(
        bob.group_ciphersuite(&group_b).expect("group_b suite"),
        PQ_SUITE
    );

    let alice_ctx_a = GroupContextSnapshot::from_context(
        alice
            .group_context(&group_a)
            .expect("alice pq group_a context")
            .as_ref(),
        &[GROUP_EVENT_EXPORTER_KEY],
    );
    let bob_ctx_a = GroupContextSnapshot::from_context(
        bob.group_context(&group_a)
            .expect("bob pq group_a context")
            .as_ref(),
        &[GROUP_EVENT_EXPORTER_KEY],
    );
    let route_a = bob_ctx_a
        .transport_group_id()
        .expect("reinit successor group_a rotated route")
        .to_vec();

    let alice_hex = hex::encode(alice.self_id().as_slice());
    let inner_a = MarmotAppEvent::new(
        alice_hex.clone(),
        now_secs,
        MARMOT_APP_EVENT_KIND_CHAT,
        Vec::new(),
        "synthetic pq group a message",
    )
    .encode()
    .expect("encode pq inner_a");
    let group_a_app_msg = match alice
        .send(SendIntent::AppMessage {
            group_id: group_a.clone(),
            payload: inner_a,
            expected_epoch: None,
            only_to_members: None,
        })
        .expect("alice send pq app_a")
    {
        SendResult::ApplicationMessage { msg, .. } => msg,
        other => panic!("unexpected pq app_a send result: {other:?}"),
    };
    let group_a_app_mls_wire =
        unseal_group_bytes(&group_a_app_msg.payload, &alice_ctx_a).expect("unseal pq app_a");

    let inner_b = MarmotAppEvent::new(
        alice_hex,
        now_secs,
        MARMOT_APP_EVENT_KIND_CHAT,
        Vec::new(),
        "synthetic pq group b message",
    )
    .encode()
    .expect("encode pq inner_b");
    let group_b_app_msg = match alice
        .send(SendIntent::AppMessage {
            group_id: group_b.clone(),
            payload: inner_b,
            expected_epoch: None,
            only_to_members: None,
        })
        .expect("alice send pq app_b")
    {
        SendResult::ApplicationMessage { msg, .. } => msg,
        other => panic!("unexpected pq app_b send result: {other:?}"),
    };

    let group_a_commit_msg = match alice
        .send(SendIntent::UpdateGroupData {
            group_id: group_a.clone(),
            name: Some("pq-group-a-renamed".to_owned()),
            description: None,
        })
        .expect("alice update pq group_a")
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice
                .confirm_published(pending)
                .expect("confirm pq group_a update");
            msg
        }
        other => panic!("unexpected pq group_a update result: {other:?}"),
    };
    let group_a_commit_mls_wire =
        unseal_group_bytes(&group_a_commit_msg.payload, &alice_ctx_a).expect("unseal pq commit_a");

    drop(alice);
    drop(bob);
    alice_store.close().expect("close alice pq db");
    bob_store.close().expect("close bob pq template db");

    let dump_conn = rusqlite::Connection::open(&bob_path).expect("open bob pq db for sql dump");
    open_hardened_sqlcipher(
        &dump_conn,
        &SqlCipherKey::raw(BOB_DB_KEY_BYTES),
        SqlCipherHardening::cipher_only(),
    )
    .expect("unlock bob pq db for sql dump");
    let sql_dump = dump_sqlite_connection_to_sql(&dump_conn);
    drop(dump_conn);

    let manifest = MlsFixtureManifest {
        wall_clock_secs: now_secs,
        group_a_hex: hex::encode(group_a.as_slice()),
        route_a_hex: hex::encode(route_a),
        group_a_app_msg: ManifestTransportMessage::from_transport(&group_a_app_msg),
        group_a_app_mls_wire_hex: hex::encode(group_a_app_mls_wire),
        group_a_commit_msg: ManifestTransportMessage::from_transport(&group_a_commit_msg),
        group_a_commit_mls_wire_hex: hex::encode(group_a_commit_mls_wire),
        group_b_hex: hex::encode(group_b.as_slice()),
        group_b_app_msg: ManifestTransportMessage::from_transport(&group_b_app_msg),
        welcome_raw_msg: ManifestTransportMessage::from_transport(&welcome_raw_msg),
    };

    (sql_dump, manifest)
}

fn read_openmls_write_epoch(db_bytes: &[u8]) -> u64 {
    let temp = tempfile::Builder::new()
        .prefix("marmot-fuzz-mls-epoch-")
        .tempdir()
        .expect("create private temp dir for write epoch read");
    let path = temp.path().join("bob.sqlite");
    {
        use std::io::Write as _;
        let mut file = create_new_private(&path).expect("create private bob template file");
        file.write_all(db_bytes)
            .expect("write bob template bytes for write epoch read");
    }
    let conn = rusqlite::Connection::open(&path).expect("open bob template for write epoch read");
    open_hardened_sqlcipher(
        &conn,
        &SqlCipherKey::raw(BOB_DB_KEY_BYTES),
        SqlCipherHardening::cipher_only(),
    )
    .expect("apply hardened sqlcipher for write epoch read");
    let generation = conn
        .query_row(
            "SELECT generation FROM cgka_openmls_write_epoch WHERE singleton = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .expect("read cgka_openmls_write_epoch.generation");
    u64::try_from(generation).expect("non-negative write epoch generation")
}

/// Produce a deterministic digest snapshot from both checked-in `mls_ingest`
/// fixtures (classical `0x0001` and PQ `0x0020` + `ReInit`) and mutated wire
/// outputs for `sample_input`, enabling cross-process determinism tests across
/// fresh processes.
#[must_use]
pub fn fixture_determinism_snapshot(sample_input: &[u8]) -> serde_json::Value {
    let classical = fixture_template();
    let pq = pq_fixture_template();
    let clamped = &sample_input[..sample_input.len().min(MAX_INPUT_BYTES)];

    let (dir, storage) = open_bob_clone(classical);
    let fp_a = storage
        .group_replay_state_fingerprint(&classical.group_a)
        .expect("fp_a");
    let fp_b = storage
        .group_replay_state_fingerprint(&classical.group_b)
        .expect("fp_b");
    let write_epoch = read_openmls_write_epoch(&classical.bob_db_bytes);
    storage.close().expect("close snapshot clone storage");
    drop(dir);

    let (pq_dir, pq_storage) = open_bob_clone(pq);
    let pq_fp_a = pq_storage
        .group_replay_state_fingerprint(&pq.group_a)
        .expect("pq_fp_a");
    let pq_fp_b = pq_storage
        .group_replay_state_fingerprint(&pq.group_b)
        .expect("pq_fp_b");
    let pq_write_epoch = read_openmls_write_epoch(&pq.bob_db_bytes);
    pq_storage.close().expect("close pq snapshot clone storage");
    drop(pq_dir);

    let mut cursor = BoundedCursor::new(clamped);
    let mutated_wire = build_mutated_mls_wire(classical, &mut cursor);
    let mut pq_cursor = BoundedCursor::new(clamped);
    let pq_mutated_wire = build_mutated_mls_wire(pq, &mut pq_cursor);

    serde_json::json!({
        "group_a": hex::encode(classical.group_a.as_slice()),
        "group_b": hex::encode(classical.group_b.as_slice()),
        "group_a_app_mls_wire_sha256": sha256_hex(&classical.group_a_app_mls_wire),
        "group_a_commit_mls_wire_sha256": sha256_hex(&classical.group_a_commit_mls_wire),
        "group_b_app_msg_payload_sha256": sha256_hex(&classical.group_b_app_msg.payload),
        "group_a_exporter_secret_sha256": sha256_hex(
            classical
                .group_a_context
                .exporter_secret(GROUP_EVENT_EXPORTER_KEY)
                .expect("group_a exporter secret"),
        ),
        "group_a_replay_fingerprint": format!("{fp_a:?}"),
        "group_b_replay_fingerprint": format!("{fp_b:?}"),
        "openmls_data_version": write_epoch,
        "mutated_wire_sha256": sha256_hex(&mutated_wire),
        "pq_group_a": hex::encode(pq.group_a.as_slice()),
        "pq_group_b": hex::encode(pq.group_b.as_slice()),
        "pq_group_a_app_mls_wire_sha256": sha256_hex(&pq.group_a_app_mls_wire),
        "pq_group_a_commit_mls_wire_sha256": sha256_hex(&pq.group_a_commit_mls_wire),
        "pq_group_b_app_msg_payload_sha256": sha256_hex(&pq.group_b_app_msg.payload),
        "pq_group_a_exporter_secret_sha256": sha256_hex(
            pq.group_a_context
                .exporter_secret(GROUP_EVENT_EXPORTER_KEY)
                .expect("pq group_a exporter secret"),
        ),
        "pq_group_a_replay_fingerprint": format!("{pq_fp_a:?}"),
        "pq_group_b_replay_fingerprint": format!("{pq_fp_b:?}"),
        "pq_openmls_data_version": pq_write_epoch,
        "pq_mutated_wire_sha256": sha256_hex(&pq_mutated_wire),
    })
}

fn sqlite_options() -> SqliteStorageOptions {
    SqliteStorageOptions {
        cipher_memory_security: false,
        ..SqliteStorageOptions::default()
    }
}

fn build_deterministic_engine(
    storage: SqliteAccountStorage,
    key_bytes: [u8; 32],
    entropy_seed: u64,
) -> Engine<SqliteAccountStorage> {
    let secret = SecretKey::from_slice(&key_bytes).expect("fixed valid secret key");
    let keys = Keys::new(secret);
    let identity = keys.public_key().to_bytes().to_vec();
    let mut supported = default_group_components();
    supported.insert(NOSTR_ROUTING_COMPONENT_ID);
    EngineBuilder::new(storage)
        .identity(identity)
        .account_identity_proof_signer(Arc::new(NostrProofSigner { keys }))
        .supported_app_components(supported)
        .protocol_profile(ProtocolProfile::Current)
        .maintenance_sources(
            Arc::new(FixedWallClock(FIXED_TIMESTAMP_SECS)),
            Arc::new(SeededEntropy::new(entropy_seed)),
        )
        .monotonic_clock(Arc::new(FixedMonotonicClock(1_000)))
        .convergence_clock(Arc::new(ManualConvergenceClock::new(
            1_000,
            FIXED_TIMESTAMP_SECS * 1_000,
        )))
        .peeler(Box::new(EpochSealedPeeler))
        .build()
        .expect("build deterministic fuzz Engine")
}

fn build_bob_engine(
    is_pq: bool,
    wall_clock_secs: u64,
    storage: SqliteAccountStorage,
    entropy_seed: u64,
) -> Engine<SqliteAccountStorage> {
    if is_pq {
        build_pq_deterministic_engine(
            storage,
            BOB_KEY_BYTES,
            BOB_PQ_SEED,
            entropy_seed,
            wall_clock_secs,
        )
    } else {
        build_deterministic_engine(storage, BOB_KEY_BYTES, entropy_seed)
    }
}

fn build_bob_engine_for_template(
    tpl: &MlsFixtureTemplate,
    storage: SqliteAccountStorage,
    entropy_seed: u64,
) -> Engine<SqliteAccountStorage> {
    build_bob_engine(tpl.is_pq, tpl.wall_clock_secs, storage, entropy_seed)
}

fn build_pq_deterministic_engine(
    storage: SqliteAccountStorage,
    key_bytes: [u8; 32],
    pq_seed: [u8; 32],
    entropy_seed: u64,
    now_secs: u64,
) -> Engine<SqliteAccountStorage> {
    let secret = SecretKey::from_slice(&key_bytes).expect("fixed valid secret key");
    let keys = Keys::new(secret);
    let identity = keys.public_key().to_bytes().to_vec();
    let mut supported = default_group_components();
    supported.insert(NOSTR_ROUTING_COMPONENT_ID);
    supported.insert(GROUP_REINIT_COMPONENT_ID);
    supported.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    supported.insert(LEAF_INSTANCE_COMPONENT_ID);
    supported.insert(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID);
    EngineBuilder::new(storage)
        .identity(identity)
        .account_identity_proof_signer(Arc::new(NostrProofSigner { keys: keys.clone() }))
        .account_identity_proof_v3_signer(Arc::new(NostrV3ProofSigner {
            keys,
            pq: MlDsa44ProofKeyPair::from_seed(pq_seed),
            entropy: SeededEntropy::new(entropy_seed ^ 0x51a7_9b23),
        }))
        .supported_app_components(supported)
        .supported_ciphersuites([DEFAULT_CIPHERSUITE, PQ_SUITE])
        .protocol_profile(ProtocolProfile::Current)
        .maintenance_sources(
            Arc::new(FixedWallClock(now_secs)),
            Arc::new(SeededEntropy::new(entropy_seed)),
        )
        .monotonic_clock(Arc::new(FixedMonotonicClock(1_000)))
        .convergence_clock(Arc::new(ManualConvergenceClock::new(
            1_000,
            now_secs.saturating_mul(1_000),
        )))
        .peeler(Box::new(EpochSealedPeeler))
        .build()
        .expect("build pq deterministic fuzz Engine")
}

#[cfg(test)]
fn routing_component(route: [u8; 32]) -> AppComponentData {
    let routing = NostrRoutingV1::new(route, vec!["wss://relay.example".to_owned()])
        .expect("valid routing component");
    AppComponentData {
        component_id: NOSTR_ROUTING_COMPONENT_ID,
        data: encode_nostr_routing_v1(&routing).expect("encode routing component"),
    }
}

#[cfg(test)]
fn raw_welcome_message(welcome: &OutboundWelcome) -> TransportMessage {
    let mut hasher = Sha256::new();
    hasher.update(welcome.local_id.as_slice());
    hasher.update(welcome.recipient.as_slice());
    hasher.update(&welcome.payload.ciphertext);
    TransportMessage {
        id: MessageId::new(hasher.finalize().to_vec()),
        payload: welcome.payload.ciphertext.clone(),
        timestamp: Timestamp(FIXED_TIMESTAMP_SECS),
        causal_deps: Vec::new(),
        source: TransportSource("raw-inbox".into()),
        envelope: TransportEnvelope::Welcome {
            recipient: welcome.recipient.clone(),
        },
    }
}

#[cfg(test)]
fn raw_welcome_peeled_for_outbound(
    msg: &TransportMessage,
    outbound: &OutboundWelcome,
) -> PeeledMessage {
    if let Some(pq_wrap) = outbound
        .metadata
        .as_ref()
        .and_then(|meta| meta.pq_wrap.as_ref())
    {
        PeeledMessage {
            id: msg.id.clone(),
            group_id: None,
            sender: None,
            content: PeeledContent::Welcome {
                created_at: None,
                bytes: msg.payload.clone(),
                key_package_event_id: None,
                ratchet_tree_reference: None,
                key_package_ref: None,
                pq_welcome: Some(PqWelcomeProvenance {
                    delivery_kind: pq_wrap.delivery_kind,
                    key_package_ref: pq_wrap.key_package_ref.clone(),
                }),
            },
            origin: msg.clone(),
        }
    } else {
        raw_welcome_peeled(msg)
    }
}

#[cfg(test)]
fn raw_welcome_peeled(msg: &TransportMessage) -> PeeledMessage {
    PeeledMessage {
        id: msg.id.clone(),
        group_id: None,
        sender: None,
        content: PeeledContent::Welcome {
            created_at: Some(msg.timestamp),
            bytes: msg.payload.clone(),
            key_package_event_id: None,
            ratchet_tree_reference: None,
            key_package_ref: None,
            pq_welcome: None,
        },
        origin: msg.clone(),
    }
}

#[cfg(test)]
fn with_source(kp: KeyPackage, tag: u8) -> KeyPackage {
    KeyPackage::with_source_event_id(kp.bytes().to_vec(), MessageId::new(vec![tag; 32]))
        .with_protocol_profile(kp.protocol_profile)
}

#[cfg(test)]
fn escape_sql_ident(name: &str) -> String {
    name.replace('"', "\"\"")
}

#[cfg(test)]
fn format_sql_value(value: ValueRef<'_>) -> String {
    match value {
        ValueRef::Null => "NULL".to_owned(),
        ValueRef::Integer(i) => i.to_string(),
        ValueRef::Real(f) => format!("{f:?}"),
        ValueRef::Text(bytes) => {
            if bytes.contains(&0)
                || bytes
                    .iter()
                    .any(|b| *b < 0x20 && *b != b'\n' && *b != b'\r' && *b != b'\t')
            {
                format!("CAST(X'{}' AS TEXT)", hex::encode_upper(bytes))
            } else {
                let text = std::str::from_utf8(bytes).expect("valid sqlite UTF-8 text");
                format!("'{}'", text.replace('\'', "''"))
            }
        }
        ValueRef::Blob(bytes) => format!("X'{}'", hex::encode_upper(bytes)),
    }
}

#[cfg(test)]
fn dump_sqlite_connection_to_sql(conn: &rusqlite::Connection) -> String {
    let mut out = String::new();
    out.push_str("-- Deterministic data-only SQLite fixture for marmot-fuzz mls_ingest\n");
    out.push_str("PRAGMA foreign_keys=OFF;\n");
    out.push_str("BEGIN TRANSACTION;\n");

    let mut tables_stmt = conn
        .prepare(
            "SELECT name FROM sqlite_schema \
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
               AND name != 'cgka_schema_migrations' AND sql IS NOT NULL \
             ORDER BY name ASC",
        )
        .expect("prepare sqlite_schema tables");
    let tables: Vec<String> = tables_stmt
        .query_map([], |row| row.get(0))
        .expect("query sqlite_schema tables")
        .collect::<Result<_, _>>()
        .expect("collect tables");

    for name in &tables {
        let quoted = escape_sql_ident(name);
        let mut row_stmt = conn
            .prepare(&format!("SELECT * FROM \"{quoted}\""))
            .expect("prepare table scan");
        let col_names: Vec<String> = row_stmt
            .column_names()
            .map(|col| format!("\"{}\"", escape_sql_ident(col)))
            .collect();
        let col_list = col_names.join(",");
        let col_count = col_names.len();
        let mut rows = row_stmt.query([]).expect("query table rows");
        let mut insert_lines = Vec::new();
        while let Some(row) = rows.next().expect("step row") {
            let mut values = Vec::with_capacity(col_count);
            for idx in 0..col_count {
                let val_ref = row.get_ref(idx).expect("get row value");
                values.push(format_sql_value(val_ref));
            }
            insert_lines.push(format!(
                "INSERT INTO \"{quoted}\"({col_list}) VALUES({});",
                values.join(",")
            ));
        }
        if !insert_lines.is_empty() {
            out.push_str(&format!("DELETE FROM \"{quoted}\";\n"));
            insert_lines.sort();
            for line in insert_lines {
                out.push_str(&line);
                out.push('\n');
            }
        }
    }

    let has_sequence: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'sqlite_sequence')",
            [],
            |row| row.get(0),
        )
        .expect("check sqlite_sequence");
    if has_sequence {
        out.push_str("DELETE FROM sqlite_sequence;\n");
        let mut seq_stmt = conn
            .prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name ASC")
            .expect("prepare sqlite_sequence scan");
        let seqs: Vec<(String, i64)> = seq_stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("query sqlite_sequence")
            .collect::<Result<_, _>>()
            .expect("collect sqlite_sequence");
        for (name, seq) in seqs {
            out.push_str(&format!(
                "INSERT INTO sqlite_sequence(name, seq) VALUES('{}',{seq});\n",
                name.replace('\'', "''")
            ));
        }
    }

    out.push_str("COMMIT;\n");
    out.push_str("PRAGMA foreign_keys=ON;\n");
    out
}

#[cfg(test)]
fn generate_template_files(dir: &Path) -> (String, MlsFixtureManifest) {
    let alice_path = dir.join("alice.sqlite");
    let bob_path = dir.join("bob.sqlite");
    let alice_store = SqliteAccountStorage::open_encrypted_with_options(
        &alice_path,
        &SqlCipherKey::raw(ALICE_DB_KEY_BYTES),
        sqlite_options(),
    )
    .expect("open alice template db");
    let bob_store = SqliteAccountStorage::open_encrypted_with_options(
        &bob_path,
        &SqlCipherKey::raw(BOB_DB_KEY_BYTES),
        sqlite_options(),
    )
    .expect("open bob template db");

    let mut alice = build_deterministic_engine(alice_store.clone(), ALICE_KEY_BYTES, 100);
    let mut bob = build_deterministic_engine(bob_store.clone(), BOB_KEY_BYTES, 200);

    let kp_a = with_source(bob.fresh_key_package().expect("bob kp_a"), 1);
    let kp_b = with_source(bob.fresh_key_package().expect("bob kp_b"), 2);

    let route_a = [0xa1_u8; 32];
    let route_b = [0xb2_u8; 32];

    let (group_a, res_a) = alice
        .create_group(CreateGroupRequest {
            name: "group-a".to_owned(),
            description: "fuzz group a".to_owned(),
            members: vec![kp_a],
            required_features: Vec::new(),
            app_components: vec![routing_component(route_a)],
            initial_admins: Vec::new(),
        })
        .expect("create group_a");
    let welcome_a = match res_a {
        SendResult::FoundingGroupCreated { welcomes } => {
            welcomes.into_iter().next().expect("welcome_a")
        }
        other => panic!("unexpected create_group_a result: {other:?}"),
    };
    let welcome_raw_msg = raw_welcome_message(&welcome_a);
    let joined_a = bob
        .join_welcome(
            welcome_raw_msg.clone(),
            raw_welcome_peeled(&welcome_raw_msg),
        )
        .expect("bob join group_a");
    assert_eq!(joined_a, group_a);

    let (group_b, res_b) = alice
        .create_group(CreateGroupRequest {
            name: "group-b".to_owned(),
            description: "fuzz group b".to_owned(),
            members: vec![kp_b],
            required_features: Vec::new(),
            app_components: vec![routing_component(route_b)],
            initial_admins: Vec::new(),
        })
        .expect("create group_b");
    let welcome_b = match res_b {
        SendResult::FoundingGroupCreated { welcomes } => {
            welcomes.into_iter().next().expect("welcome_b")
        }
        other => panic!("unexpected create_group_b result: {other:?}"),
    };
    let welcome_b_msg = raw_welcome_message(&welcome_b);
    let joined_b = bob
        .join_welcome(welcome_b_msg.clone(), raw_welcome_peeled(&welcome_b_msg))
        .expect("bob join group_b");
    assert_eq!(joined_b, group_b);

    let alice_ctx_a = GroupContextSnapshot::from_context(
        alice
            .group_context(&group_a)
            .expect("alice group_a context")
            .as_ref(),
        &[GROUP_EVENT_EXPORTER_KEY],
    );

    let alice_hex = hex::encode(alice.self_id().as_slice());
    let inner_a = MarmotAppEvent::new(
        alice_hex.clone(),
        FIXED_TIMESTAMP_SECS,
        MARMOT_APP_EVENT_KIND_CHAT,
        Vec::new(),
        "synthetic group a message",
    )
    .encode()
    .expect("encode inner_a");
    let group_a_app_msg = match alice
        .send(SendIntent::AppMessage {
            group_id: group_a.clone(),
            payload: inner_a,
            expected_epoch: None,
            only_to_members: None,
        })
        .expect("alice send app_a")
    {
        SendResult::ApplicationMessage { msg, .. } => msg,
        other => panic!("unexpected app_a send result: {other:?}"),
    };
    let group_a_app_mls_wire =
        unseal_group_bytes(&group_a_app_msg.payload, &alice_ctx_a).expect("unseal app_a");

    let inner_b = MarmotAppEvent::new(
        alice_hex,
        FIXED_TIMESTAMP_SECS,
        MARMOT_APP_EVENT_KIND_CHAT,
        Vec::new(),
        "synthetic group b message",
    )
    .encode()
    .expect("encode inner_b");
    let group_b_app_msg = match alice
        .send(SendIntent::AppMessage {
            group_id: group_b.clone(),
            payload: inner_b,
            expected_epoch: None,
            only_to_members: None,
        })
        .expect("alice send app_b")
    {
        SendResult::ApplicationMessage { msg, .. } => msg,
        other => panic!("unexpected app_b send result: {other:?}"),
    };

    // Also advance group_a with one real commit from Alice (leave Bob at epoch 1 so
    // group_a_app_msg remains decryptable under epoch 1 in Bob's DB).
    let group_a_commit_msg = match alice
        .send(SendIntent::UpdateGroupData {
            group_id: group_a.clone(),
            name: Some("group-a-renamed".to_owned()),
            description: None,
        })
        .expect("alice update group_a")
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice
                .confirm_published(pending)
                .expect("confirm group_a update");
            msg
        }
        other => panic!("unexpected group_a update result: {other:?}"),
    };
    let group_a_commit_mls_wire =
        unseal_group_bytes(&group_a_commit_msg.payload, &alice_ctx_a).expect("unseal commit_a");

    drop(alice);
    drop(bob);
    alice_store.close().expect("close alice db");
    bob_store.close().expect("close bob template db");

    let dump_conn = rusqlite::Connection::open(&bob_path).expect("open bob db for sql dump");
    open_hardened_sqlcipher(
        &dump_conn,
        &SqlCipherKey::raw(BOB_DB_KEY_BYTES),
        SqlCipherHardening::cipher_only(),
    )
    .expect("unlock bob db for sql dump");
    let sql_dump = dump_sqlite_connection_to_sql(&dump_conn);
    drop(dump_conn);

    let manifest = MlsFixtureManifest {
        wall_clock_secs: FIXED_TIMESTAMP_SECS,
        group_a_hex: hex::encode(group_a.as_slice()),
        route_a_hex: hex::encode(route_a),
        group_a_app_msg: ManifestTransportMessage::from_transport(&group_a_app_msg),
        group_a_app_mls_wire_hex: hex::encode(group_a_app_mls_wire),
        group_a_commit_msg: ManifestTransportMessage::from_transport(&group_a_commit_msg),
        group_a_commit_mls_wire_hex: hex::encode(group_a_commit_mls_wire),
        group_b_hex: hex::encode(group_b.as_slice()),
        group_b_app_msg: ManifestTransportMessage::from_transport(&group_b_app_msg),
        welcome_raw_msg: ManifestTransportMessage::from_transport(&welcome_raw_msg),
    };

    (sql_dump, manifest)
}

fn open_bob_clone(tpl: &MlsFixtureTemplate) -> (TempDir, SqliteAccountStorage) {
    let dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-bob-")
        .tempdir()
        .expect("create private temp dir for bob db");
    let db_path = dir.path().join("bob.sqlite");
    let mut file = create_new_private(&db_path).expect("create private bob clone db");
    file.write_all(&tpl.bob_db_bytes)
        .expect("write bob template bytes");
    drop(file);
    let storage = SqliteAccountStorage::open_encrypted_with_options(
        &db_path,
        &SqlCipherKey::raw(BOB_DB_KEY_BYTES),
        sqlite_options(),
    )
    .expect("open bob clone sqlite");
    (dir, storage)
}

/// Bounded entrypoint for Seam 2 (`cgka-engine`).
///
/// Bit 7 of the selector byte picks the `0x0020` / `ProtocolProfile::Current`
/// ReInit (`0x8010`/`0x8011`/`0x8014`) fixture when set, or preserves the
/// checked-in classical `0x0001` fixture when clear so existing corpora replay
/// identically.
pub fn fuzz_mls_ingest(raw: &[u8]) {
    let mut cursor = BoundedCursor::new(&raw[..raw.len().min(MAX_INPUT_BYTES)]);
    let selector = cursor.take_u8();
    let tpl = if (selector & 0x80) != 0 {
        pq_fixture_template()
    } else {
        fixture_template()
    };
    match (selector & 0x7f) % 20 {
        0..=11 => fuzz_wire_projection_and_stored_payload(tpl, &mut cursor),
        12..=14 => fuzz_openmls_replay_and_canonicalization(tpl, &mut cursor),
        15..=17 => fuzz_engine_ingest_fail_closed_and_isolation(tpl, &mut cursor),
        _ => fuzz_twin_engine_determinism(tpl, &mut cursor),
    }
}

fn wire_mutation_cap(tpl: &MlsFixtureTemplate) -> usize {
    if tpl.is_pq { 16_384 } else { 4096 }
}

fn build_mutated_mls_wire(tpl: &MlsFixtureTemplate, cursor: &mut BoundedCursor<'_>) -> Vec<u8> {
    let base = match cursor.take_u8() % 3 {
        0 => &tpl.group_a_app_mls_wire,
        1 => &tpl.group_a_commit_mls_wire,
        _ => return cursor.take_bytes(2048),
    };
    let mut out = base.clone();
    mutate_wire_bytes(&mut out, cursor, wire_mutation_cap(tpl));
    out
}

fn mutate_wire_bytes(out: &mut Vec<u8>, cursor: &mut BoundedCursor<'_>, max_len: usize) {
    let mutations = cursor.take_len(4);
    for _ in 0..mutations {
        if out.is_empty() {
            break;
        }
        let op = cursor.take_u8() % 3;
        let idx = usize::from(cursor.take_u16()) % out.len();
        match op {
            0 => out[idx] ^= cursor.take_u8().max(1),
            1 if out.len() > 2 => {
                out.truncate(idx.max(1));
            }
            _ => {
                let extra = cursor.take_bytes(32);
                let room = max_len.saturating_sub(out.len());
                out.extend_from_slice(&extra[..extra.len().min(room)]);
            }
        }
    }
}

fn build_transport_wire_msg(wire_bytes: Vec<u8>, route: &[u8], step_idx: u8) -> TransportMessage {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot-fuzz-wire-msg/v1");
    hasher.update([step_idx]);
    hasher.update(route);
    hasher.update(&wire_bytes);
    TransportMessage {
        id: MessageId::new(hasher.finalize()[..16].to_vec()),
        payload: wire_bytes,
        timestamp: Timestamp(FIXED_TIMESTAMP_SECS + u64::from(step_idx)),
        causal_deps: Vec::new(),
        source: TransportSource("fuzz-mls".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: route.to_vec(),
        },
    }
}

/// Decode `bytes` as a `StoredMessagePayload`, enforcing streaming raw-JSON
/// structural bounds before the legacy non-`MDKMP` JSON fallback. Returns
/// `false` if rejected by pre-parse JSON bounds before decoding.
pub fn fuzz_stored_message_payload_bytes(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"MDKMP") && validate_default_json_bounds(bytes).is_err() {
        return false;
    }
    let _ = StoredMessagePayload::decode(bytes).map(|decoded| {
        if let Some(msg) = decoded.as_openmls_wire() {
            let _ = project_mls_message(&msg.payload);
        }
    });
    true
}

fn fuzz_wire_projection_and_stored_payload(
    tpl: &MlsFixtureTemplate,
    cursor: &mut BoundedCursor<'_>,
) {
    let steps = cursor.take_len(MAX_SEQUENCE_STEPS).max(1);
    for step_idx in 0..steps {
        if cursor.remaining() == 0 {
            break;
        }
        let bytes = build_mutated_mls_wire(tpl, cursor);
        let one = project_mls_message(&bytes).map_err(|err| err.to_string());
        let two = project_mls_message(&bytes).map_err(|err| err.to_string());
        assert_eq!(one, two, "project_mls_message must be deterministic");

        // Exercise StoredMessagePayload::decode directly on raw bytes (legacy
        // JSON or pre-encoded MDKMP v2 payloads), and separately construct +
        // mutate a valid v2 binary StoredMessagePayload envelope so the binary
        // decoder exercises its stored fields rather than stopping at version=1.
        let _ = fuzz_stored_message_payload_bytes(&bytes);

        let msg = build_transport_wire_msg(
            bytes,
            &tpl.route_a,
            u8::try_from(step_idx).unwrap_or(u8::MAX),
        );
        let stored_payload = match cursor.take_u8() % 3 {
            0 => StoredMessagePayload::openmls_wire(msg),
            1 => StoredMessagePayload::raw_transport(msg),
            _ => StoredMessagePayload::outbound_welcome(
                msg,
                Some(MessageId::new(vec![0xab; 16])),
                Some(vec![0xcd; 32]),
                Some(Timestamp(FIXED_TIMESTAMP_SECS + 3600)),
            ),
        };
        if let Ok(mut encoded) = stored_payload.encode() {
            mutate_wire_bytes(&mut encoded, cursor, wire_mutation_cap(tpl));
            let _ = fuzz_stored_message_payload_bytes(&encoded);
        }
    }
}

fn fuzz_openmls_replay_and_canonicalization(
    tpl: &MlsFixtureTemplate,
    cursor: &mut BoundedCursor<'_>,
) {
    let (dir, storage) = open_bob_clone(tpl);
    let fp_a_before = storage
        .group_replay_state_fingerprint(&tpl.group_a)
        .expect("fp_a_before");
    let fp_b_before = storage
        .group_replay_state_fingerprint(&tpl.group_b)
        .expect("fp_b_before");
    let group_a_before = storage.get_group(&tpl.group_a).expect("group_a_before");
    let group_b_before = storage.get_group(&tpl.group_b).expect("group_b_before");

    let steps = cursor.take_len(MAX_SEQUENCE_STEPS).max(1);
    let mut messages = Vec::with_capacity(steps);
    for step in 0..steps {
        let msg = match cursor.take_u8() % 4 {
            0 => {
                let mut m = build_transport_wire_msg(
                    tpl.group_a_commit_mls_wire.clone(),
                    &tpl.route_a,
                    step as u8,
                );
                m.id = tpl.group_a_commit_msg.id.clone();
                m
            }
            1 => {
                build_transport_wire_msg(tpl.group_a_app_mls_wire.clone(), &tpl.route_a, step as u8)
            }
            _ => {
                let wire = build_mutated_mls_wire(tpl, cursor);
                build_transport_wire_msg(wire, &tpl.route_a, step as u8)
            }
        };
        messages.push(msg);
    }

    let _ = replay_openmls_messages(&storage, &tpl.group_a, &messages);
    assert_eq!(
        storage
            .group_replay_state_fingerprint(&tpl.group_a)
            .expect("fp_a"),
        fp_a_before,
        "replay_openmls_messages must leave group_a replay state unchanged"
    );
    assert_eq!(
        storage.get_group(&tpl.group_a).expect("group_a_after"),
        group_a_before
    );
    assert_eq!(
        storage
            .group_replay_state_fingerprint(&tpl.group_b)
            .expect("fp_b"),
        fp_b_before
    );
    assert_eq!(
        storage.get_group(&tpl.group_b).expect("group_b_after"),
        group_b_before
    );

    let split = (messages.len() / 2).max(1);
    let paths = vec![OpenMlsCandidatePath {
        branch_id: "branch-0".to_owned(),
        messages: messages[..split].to_vec(),
    }];
    let _ = materialize_openmls_candidate_paths(&storage, &tpl.group_a, &paths);
    assert_eq!(
        storage
            .group_replay_state_fingerprint(&tpl.group_a)
            .expect("fp_a"),
        fp_a_before,
        "materialize_openmls_candidate_paths must leave group_a replay state unchanged"
    );
    assert_eq!(
        storage.get_group(&tpl.group_a).expect("group_a_after"),
        group_a_before
    );
    assert_eq!(
        storage
            .group_replay_state_fingerprint(&tpl.group_b)
            .expect("fp_b"),
        fp_b_before
    );
    assert_eq!(
        storage.get_group(&tpl.group_b).expect("group_b_after"),
        group_b_before
    );

    let state = CanonicalizationState {
        current_tip_epoch: 1,
        pass_base_epoch: 1,
        retained_anchor_epoch: 0,
        last_convergence_relevant_input_ms: 1_000,
        seen_message_ids: BTreeSet::new(),
    };
    let batch = OpenMlsCanonicalizationBatch {
        state: state.clone(),
        candidate_paths: paths,
        pending_messages: messages[split..].to_vec(),
        already_delivered_app_ids: BTreeSet::new(),
        policy: CanonicalizationPolicy::default(),
        now_ms: 2_000,
    };
    let _ = canonicalize_openmls_batch(&storage, &tpl.group_a, batch);
    let _ = canonicalize_stored_openmls_messages(
        &storage,
        &tpl.group_a,
        state,
        CanonicalizationPolicy::default(),
        2_000,
    );

    assert_eq!(
        storage
            .group_replay_state_fingerprint(&tpl.group_b)
            .expect("fp_b"),
        fp_b_before,
        "group_a projection/canonicalization must never touch group_b"
    );

    storage.close().expect("close bob clone storage");
    drop(dir);
}

fn build_fuzzed_transport_msg(
    tpl: &MlsFixtureTemplate,
    cursor: &mut BoundedCursor<'_>,
    step: u8,
) -> TransportMessage {
    match cursor.take_u8() % 6 {
        0 => {
            // Corrupt/fuzzed inner MLS bytes sealed cleanly under group_a's epoch secret
            // so peeling succeeds and hands arbitrary bytes into OpenMLS / Engine::ingest.
            let wire = build_mutated_mls_wire(tpl, cursor);
            let sealed = seal_group_bytes(&wire, &tpl.group_a_context).unwrap_or(wire);
            TransportMessage {
                id: MessageId::new(vec![0x50_u8.wrapping_add(step); 16]),
                payload: sealed,
                timestamp: Timestamp(tpl.wall_clock_secs + u64::from(step)),
                causal_deps: Vec::new(),
                source: TransportSource("fuzz-sealed-mls".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: tpl.route_a.clone(),
                },
            }
        }
        1 => {
            // Unrecognized transport group route.
            TransportMessage {
                id: MessageId::new(vec![0x70_u8.wrapping_add(step); 16]),
                payload: cursor.take_bytes(512),
                timestamp: Timestamp(tpl.wall_clock_secs + u64::from(step)),
                causal_deps: Vec::new(),
                source: TransportSource("fuzz-unknown-route".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: vec![0xee_u8.wrapping_add(step); 32],
                },
            }
        }
        2 => {
            // Valid group_b ciphertext misrouted under group_a's route.
            let mut cross = tpl.group_b_app_msg.clone();
            cross.envelope = TransportEnvelope::GroupMessage {
                transport_group_id: tpl.route_a.clone(),
            };
            cross
        }
        3 => {
            // Malformed Welcome / inbox envelope.
            let mut welcome = tpl.welcome_raw_msg.clone();
            welcome.id = MessageId::new(vec![0x90_u8.wrapping_add(step); 16]);
            welcome.payload = cursor.take_bytes(512);
            if cursor.take_bool() {
                welcome.envelope = TransportEnvelope::Welcome {
                    recipient: MemberId::new(vec![0xff; 32]),
                };
            }
            welcome
        }
        4 => {
            if cursor.take_bool() {
                tpl.group_a_app_msg.clone()
            } else {
                tpl.group_a_commit_msg.clone()
            }
        }
        _ => {
            // Raw unsealed bytes on group_a route (exercises peeler fail / deferral).
            TransportMessage {
                id: MessageId::new(vec![0xb0_u8.wrapping_add(step); 16]),
                payload: cursor.take_bytes(1024),
                timestamp: Timestamp(tpl.wall_clock_secs + u64::from(step)),
                causal_deps: Vec::new(),
                source: TransportSource("fuzz-raw".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: tpl.route_a.clone(),
                },
            }
        }
    }
}

fn outcome_tag(outcome: &Result<IngestOutcome, EngineError>) -> &'static str {
    match outcome {
        Ok(IngestOutcome::Processed) => "Processed",
        Ok(IngestOutcome::GroupRecovery { .. }) => "GroupRecovery",
        Ok(IngestOutcome::InboxSealed) => "InboxSealed",
        Ok(IngestOutcome::Buffered { .. }) => "Buffered",
        Ok(IngestOutcome::Ignored { .. }) => "Ignored",
        Ok(IngestOutcome::LocalState { .. }) => "LocalState",
        Ok(IngestOutcome::TransportDeferred { .. }) => "TransportDeferred",
        Ok(IngestOutcome::ResourceRefused { .. }) => "ResourceRefused",
        Ok(IngestOutcome::Stale { .. }) => "Stale",
        Ok(IngestOutcome::Rejected { .. }) => "Rejected",
        Err(EngineError::UnknownGroup(_)) => "ErrUnknownGroup",
        Err(EngineError::Peeler(_)) => "ErrPeeler",
        Err(EngineError::ForkedEpoch { .. }) => "ErrForkedEpoch",
        Err(_) => "ErrOther",
    }
}

fn fuzz_engine_ingest_fail_closed_and_isolation(
    tpl: &MlsFixtureTemplate,
    cursor: &mut BoundedCursor<'_>,
) {
    let (dir, storage) = open_bob_clone(tpl);
    let mut bob = build_bob_engine_for_template(tpl, storage.clone(), 900);
    bob.hydrate_all_stored_groups().expect("hydrate bob groups");

    let fp_b_before = storage
        .group_replay_state_fingerprint(&tpl.group_b)
        .expect("fp_b_before");
    let epoch_b_before = bob.epoch(&tpl.group_b).expect("epoch_b");
    let members_b_before = bob.members(&tpl.group_b).expect("members_b");

    let steps = cursor.take_len(8).max(1);
    for step in 0..steps {
        let msg = build_fuzzed_transport_msg(tpl, cursor, step as u8);
        let fp_a_before = storage
            .group_replay_state_fingerprint(&tpl.group_a)
            .expect("fp_a_before");
        let epoch_a_before = bob.epoch(&tpl.group_a).expect("epoch_a");
        let group_a_record_before = storage.get_group(&tpl.group_a).expect("group_a_before");
        let writes_before = storage.write_count();

        let outcome = bob.ingest_with_audit_context(&msg, None);
        let rejected_without_mutation = matches!(
            outcome,
            Err(_)
                | Ok(IngestOutcome::Ignored { .. }
                    | IngestOutcome::Rejected { .. }
                    | IngestOutcome::Stale { .. }
                    | IngestOutcome::LocalState { .. }
                    | IngestOutcome::ResourceRefused { .. }
                    | IngestOutcome::InboxSealed)
        );
        if rejected_without_mutation {
            assert_eq!(
                storage
                    .group_replay_state_fingerprint(&tpl.group_a)
                    .expect("fp_a_after"),
                fp_a_before,
                "rejected/ignored ingest must preserve group_a replay state"
            );
            assert_eq!(
                bob.epoch(&tpl.group_a).expect("epoch_a_after"),
                epoch_a_before
            );
            assert_eq!(
                storage.get_group(&tpl.group_a).expect("group_a_after"),
                group_a_record_before
            );
        }
        if matches!(outcome, Err(EngineError::UnknownGroup(_))) {
            assert_eq!(
                storage.write_count(),
                writes_before,
                "UnknownGroup ingest must perform zero SQLite writes"
            );
            assert!(matches!(
                storage.get_message(&msg.id),
                Err(StorageError::NotFound)
            ));
        }

        // Cross-group routing isolation: group_b must remain untouched.
        assert_eq!(
            storage
                .group_replay_state_fingerprint(&tpl.group_b)
                .expect("fp_b_after"),
            fp_b_before
        );
        assert_eq!(
            bob.epoch(&tpl.group_b).expect("epoch_b_after"),
            epoch_b_before
        );
        assert_eq!(
            bob.members(&tpl.group_b).expect("members_b"),
            members_b_before
        );
    }

    let _ = bob.retry_deferred_peels(&tpl.group_a);
    let _ = bob.advance_convergence_inputs(&tpl.group_a);
    assert_eq!(
        storage
            .group_replay_state_fingerprint(&tpl.group_b)
            .expect("fp_b_end"),
        fp_b_before
    );

    drop(bob);
    storage.close().expect("close bob ingest db");
    drop(dir);
}

fn fuzz_twin_engine_determinism(tpl: &MlsFixtureTemplate, cursor: &mut BoundedCursor<'_>) {
    let (dir_one, store_one) = open_bob_clone(tpl);
    let (dir_two, store_two) = open_bob_clone(tpl);
    let mut bob_one = build_bob_engine_for_template(tpl, store_one.clone(), 777);
    let mut bob_two = build_bob_engine_for_template(tpl, store_two.clone(), 777);
    bob_one
        .hydrate_all_stored_groups()
        .expect("hydrate bob_one groups");
    bob_two
        .hydrate_all_stored_groups()
        .expect("hydrate bob_two groups");

    let steps = cursor.take_len(8).max(1);
    let sequence: Vec<TransportMessage> = (0..steps)
        .map(|step| build_fuzzed_transport_msg(tpl, cursor, step as u8))
        .collect();

    for msg in &sequence {
        let res_one = bob_one.ingest_with_audit_context(msg, None);
        let res_two = bob_two.ingest_with_audit_context(msg, None);
        assert_eq!(
            outcome_tag(&res_one),
            outcome_tag(&res_two),
            "twin engines must produce identical ingest outcomes"
        );
    }
    let retry_one = bob_one.retry_deferred_peels(&tpl.group_a).ok();
    let retry_two = bob_two.retry_deferred_peels(&tpl.group_a).ok();
    assert_eq!(retry_one, retry_two);

    let adv_one = bob_one.advance_convergence_inputs(&tpl.group_a).ok();
    let adv_two = bob_two.advance_convergence_inputs(&tpl.group_a).ok();
    assert_eq!(adv_one, adv_two);

    assert_eq!(
        bob_one.epoch(&tpl.group_a).ok(),
        bob_two.epoch(&tpl.group_a).ok()
    );
    assert_eq!(
        store_one
            .group_replay_state_fingerprint(&tpl.group_a)
            .expect("fp_a_one"),
        store_two
            .group_replay_state_fingerprint(&tpl.group_a)
            .expect("fp_a_two"),
        "twin engines diverged on group_a replay fingerprint"
    );
    assert_eq!(
        store_one
            .group_replay_state_fingerprint(&tpl.group_b)
            .expect("fp_b_one"),
        store_two
            .group_replay_state_fingerprint(&tpl.group_b)
            .expect("fp_b_two"),
        "twin engines diverged on group_b replay fingerprint"
    );

    drop(bob_one);
    drop(bob_two);
    store_one.close().expect("close twin one storage");
    store_two.close().expect("close twin two storage");
    drop(dir_one);
    drop(dir_two);
}

#[cfg(test)]
mod fixture_generator {
    use super::*;

    #[test]
    #[ignore = "regenerate deterministic MLS fuzz fixtures under fuzz/fixtures/mls_ingest"]
    fn generate_mls_ingest_fixtures() {
        let temp = tempfile::Builder::new()
            .prefix("marmot-fuzz-mls-gen-")
            .tempdir()
            .expect("create private temp dir for mls fixture generation");
        let (sql_dump, manifest) = generate_template_files(temp.path());

        let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/mls_ingest");
        fs_private::create_dir_all_private(&fixture_dir).expect("create fixture dir");
        fs_private::write_private(&fixture_dir.join("bob.sql"), sql_dump.as_bytes())
            .expect("write bob.sql");
        let json = serde_json::to_string_pretty(&manifest).expect("serialize manifest.json");
        fs_private::write_private(
            &fixture_dir.join("manifest.json"),
            format!("{json}\n").as_bytes(),
        )
        .expect("write manifest.json");
    }

    #[test]
    #[ignore = "regenerate deterministic PQ + ReInit MLS fuzz fixtures under fuzz/fixtures/mls_ingest_pq"]
    fn generate_mls_ingest_pq_fixtures() {
        let temp = tempfile::Builder::new()
            .prefix("marmot-fuzz-mls-pq-gen-")
            .tempdir()
            .expect("create private temp dir for pq mls fixture generation");
        let (sql_dump, manifest) = generate_pq_template_files(temp.path());

        let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/mls_ingest_pq");
        fs_private::create_dir_all_private(&fixture_dir).expect("create pq fixture dir");
        fs_private::write_private(&fixture_dir.join("bob.sql"), sql_dump.as_bytes())
            .expect("write pq bob.sql");
        let json = serde_json::to_string_pretty(&manifest).expect("serialize pq manifest.json");
        fs_private::write_private(
            &fixture_dir.join("manifest.json"),
            format!("{json}\n").as_bytes(),
        )
        .expect("write pq manifest.json");
    }
}
