//! Measured post-quantum (`0x0020`) wire sizes (mdk#4238), recorded in
//! `tests/fixtures/pq_wire_sizes.json`, and the invite planner's estimates
//! checked against them.

use std::sync::Arc;

use cgka_engine::{Ciphersuite, Engine, EngineBuilder};
use cgka_traits::engine::{
    CgkaEngine as _, CreateGroupRequest, OutboundWelcome, SealedWelcome, SendIntent, SendResult,
};
use cgka_traits::error::PeelerError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{IngestOutcome, PeeledContent, PeeledMessage};
use cgka_traits::peeler::{PreparedGroupMessage, TransportPeeler};
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeMode, RATCHET_TREE_REFERENCE_VERSION, RatchetTreeLocator,
    RatchetTreeReference,
};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{GroupId, MessageId};
use cgka_traits::{KeyPackage, OsEntropy};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use storage_sqlite::SqliteAccountStorage;
use transport_nostr::COMMIT_SIZE_FLOOR_BYTES;
use transport_nostr_peeler::{group_event_json_len_bound, pq_welcome_event_len};

use super::*;
use crate::client::invite_plans::{
    InviteSizeModel, InviteTree, InviteeSizingInput, estimate_add_commit_json_bytes,
    estimate_inline_welcome_json_bytes, estimate_reference_welcome_json_bytes,
    plan_reference_invite_batches,
};
use crate::external_signer::AccountSigner;
use crate::messages::{AppMessageIntent, build_inner_event, encode_inner_event};
use crate::notifications::push_v2::GroupPushTokenRecordV2;
use crate::notifications::{PushGossipVersion, StoredGroupPushTokenV2, push_gossip_lists_v2};

const PQ: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

/// Hands MLS bytes through unchanged, so a group message's payload is the
/// MLS message the Nostr binding seals.
struct PassThrough;

impl TransportPeeler for PassThrough {
    fn peel_group_message(
        &self,
        msg: &PreparedGroupMessage<'_>,
        _ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        Ok(PeeledMessage {
            id: msg.message.id.clone(),
            group_id: None,
            sender: None,
            content: PeeledContent::MlsMessage {
                bytes: msg.message.payload.clone(),
            },
            origin: msg.message.clone(),
        })
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        Ok(TransportMessage {
            id: MessageId::new(Sha256::digest(&payload.ciphertext).to_vec()),
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: Vec::new(),
            source: TransportSource("pass-through".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: ctx.transport_group_id().unwrap_or_default().to_vec(),
            },
        })
    }
}

/// An engine configured as `app` configures its accounts' engines: the same
/// app components, feature registry and hybrid account-proof signers.
fn pq_engine(app: &MarmotApp) -> Engine<SqliteAccountStorage> {
    let keys = nostr::prelude::Keys::generate();
    let signer = AccountSigner::Local(keys.clone());
    let mut pq_seed = [0_u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut pq_seed);
    EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .identity(keys.public_key().to_bytes().to_vec())
        .account_identity_proof_signer(signer.as_proof_signer())
        .account_identity_proof_v3_signer(signer.as_v3_proof_signer(pq_seed, Arc::new(OsEntropy)))
        .feature_registry(app_feature_registry())
        .supported_app_components(app.supported_app_component_ids())
        .protocol_profile(ProtocolProfile::Current)
        .ciphersuite(PQ)
        .peeler(Box::new(PassThrough))
        .build()
        .unwrap()
}

fn raw_seal(welcome: &OutboundWelcome) -> TransportMessage {
    let mut hasher = Sha256::new();
    hasher.update(welcome.local_id.as_slice());
    hasher.update(welcome.recipient.as_slice());
    TransportMessage {
        id: MessageId::new(hasher.finalize().to_vec()),
        payload: welcome.payload.ciphertext.clone(),
        timestamp: Timestamp(0),
        causal_deps: Vec::new(),
        source: TransportSource("raw-inbox".into()),
        envelope: TransportEnvelope::Welcome {
            recipient: welcome.recipient.clone(),
        },
    }
}

fn join(engine: &mut Engine<SqliteAccountStorage>, msg: TransportMessage) -> GroupId {
    let unsealed = PeeledMessage {
        id: msg.id.clone(),
        group_id: None,
        sender: None,
        content: PeeledContent::Welcome {
            created_at: None,
            bytes: msg.payload.clone(),
            key_package_event_id: None,
            ratchet_tree_reference: None,
            key_package_ref: None,
            pq_welcome: None,
        },
        origin: msg.clone(),
    };
    engine.join_welcome(msg, unsealed).unwrap()
}

fn bind(
    engine: &mut Engine<SqliteAccountStorage>,
    welcomes: &[OutboundWelcome],
) -> Vec<TransportMessage> {
    let sealed: Vec<SealedWelcome> = welcomes
        .iter()
        .map(|welcome| SealedWelcome {
            local_id: welcome.local_id.clone(),
            rewrap_material: None,
            message: raw_seal(welcome),
        })
        .collect();
    engine.bind_sealed_welcomes(&sealed, None).unwrap();
    sealed.into_iter().map(|sealed| sealed.message).collect()
}

fn commit(
    engine: &mut Engine<SqliteAccountStorage>,
    intent: SendIntent,
) -> (
    TransportMessage,
    Vec<OutboundWelcome>,
    cgka_traits::PendingStateRef,
) {
    match engine.send(intent).unwrap() {
        SendResult::GroupEvolution {
            msg,
            welcomes,
            pending,
            ..
        } => (msg, welcomes, pending),
        other => panic!("expected a Commit, got {other:?}"),
    }
}

/// Apply a peer's Commit and settle on it at once.
fn apply(engine: &mut Engine<SqliteAccountStorage>, group: &GroupId, msg: &TransportMessage) {
    let outcome = engine.ingest(msg.clone()).unwrap();
    assert!(
        matches!(outcome, IngestOutcome::Buffered { .. }),
        "{outcome:?}"
    );
    engine
        .converge_stored_openmls_messages_at(group, u64::MAX)
        .unwrap();
}

const FIXTURE: &str = include_str!("../../tests/fixtures/pq_wire_sizes.json");

/// `tests/fixtures/pq_wire_sizes.json`.
#[derive(Debug, Deserialize)]
pub(crate) struct PqWireSizesFixture {
    #[expect(dead_code, reason = "read by people, not tests")]
    notes: Vec<String>,
    /// A linked device's KeyPackage: [`Measured::key_package_bytes`] plus its
    /// ML-DSA-44 device tag, checked by
    /// `device_pairing::account_pq_seed::post_quantum::a_linked_pq_device_key_package_fits_a_recovery_grant`.
    pub tagged_key_package_bytes: usize,
    #[serde(flatten)]
    measured: Measured,
}

pub(crate) fn fixture() -> PqWireSizesFixture {
    serde_json::from_str(FIXTURE).expect("pq_wire_sizes.json parses")
}

/// What this module measures.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Measured {
    /// A KeyPackage without a device tag.
    key_package_bytes: usize,
    push_token_list_32_entries: PushListSizes,
    rows: Vec<Row>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Sizes {
    mls_bytes: usize,
    event_json_bytes: usize,
}

fn group_event(mls_bytes: usize) -> Sizes {
    Sizes {
        mls_bytes,
        event_json_bytes: group_event_json_len_bound(mls_bytes),
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WelcomeSizes {
    mls_welcome_bytes: usize,
    gift_wrap_json_bytes: usize,
}

fn welcome_sizes(welcome: &OutboundWelcome) -> WelcomeSizes {
    let gift_wrap_json_bytes = transport_nostr_peeler::sealed_welcome_event_len(welcome);
    assert_ne!(gift_wrap_json_bytes, 0, "a PQ Welcome seals");
    WelcomeSizes {
        mls_welcome_bytes: welcome.payload.ciphertext.len(),
        gift_wrap_json_bytes,
    }
}

/// What alice's next Commit costs on one shape of tree.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct TreeSizes {
    self_update_commit: Sizes,
    add_commit: Sizes,
    add_two_commit: Sizes,
    add_welcome: WelcomeSizes,
    /// The same one-member Add's Welcome with the ratchet tree by reference.
    reference_welcome_mls_bytes: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Row {
    members: usize,
    founding_welcome: WelcomeSizes,
    blanked: TreeSizes,
    balanced: TreeSizes,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PushListSizes {
    lists: usize,
    largest_event_json_bytes: usize,
}

fn invite(group: &GroupId, key_packages: Vec<KeyPackage>) -> SendIntent {
    SendIntent::Invite {
        group_id: group.clone(),
        key_packages,
        initial_admins: Vec::new(),
    }
}

fn reference_invite(
    alice: &mut Engine<SqliteAccountStorage>,
    group: &GroupId,
    key_packages: Vec<KeyPackage>,
) -> (
    TransportMessage,
    Vec<OutboundWelcome>,
    cgka_traits::PendingStateRef,
) {
    match alice
        .send_host_change_with_ratchet_tree_mode_and_audit_context(
            invite(group, key_packages),
            OutboundRatchetTreeMode::ExternalReference,
            None,
        )
        .unwrap()
    {
        SendResult::GroupEvolution {
            msg,
            welcomes,
            pending,
            ..
        } => (msg, welcomes, pending),
        other => panic!("expected a Commit, got {other:?}"),
    }
}

/// A ratchet-tree reference naming two Blossom copies, as White Noise
/// uploads them.
fn tree_reference() -> RatchetTreeReference {
    let locator = |host: &str| RatchetTreeLocator {
        kind: "blossom-v1".into(),
        value: format!("https://{host}/{}", "ab".repeat(32)),
    };
    RatchetTreeReference {
        version: RATCHET_TREE_REFERENCE_VERSION,
        blob_sha256: [0xab; 32],
        blob_size: 1 << 20,
        available_until: 4_102_444_800,
        locators: vec![
            locator("blossom.primal.net"),
            locator("blossom.example.com"),
        ],
    }
}

/// Measure alice's self-update, one- and two-member Adds and a
/// tree-by-reference Add, rolling each back.
fn measure_tree(
    alice: &mut Engine<SqliteAccountStorage>,
    group: &GroupId,
    invitee: &KeyPackage,
    second: &KeyPackage,
) -> TreeSizes {
    let (msg, _, pending) = commit(
        alice,
        SendIntent::SelfUpdate {
            group_id: group.clone(),
        },
    );
    alice.publish_failed(pending).unwrap();
    let self_update_commit = group_event(msg.payload.len());
    let (msg, welcomes, pending) = commit(alice, invite(group, vec![invitee.clone()]));
    alice.publish_failed(pending).unwrap();
    let add_commit = group_event(msg.payload.len());
    let add_welcome = welcome_sizes(&welcomes[0]);
    let (msg, _, pending) = commit(alice, invite(group, vec![invitee.clone(), second.clone()]));
    alice.publish_failed(pending).unwrap();
    let add_two_commit = group_event(msg.payload.len());
    let (_, welcomes, pending) = reference_invite(alice, group, vec![invitee.clone()]);
    alice.publish_failed(pending).unwrap();
    TreeSizes {
        self_update_commit,
        add_commit,
        add_two_commit,
        add_welcome,
        reference_welcome_mls_bytes: welcomes[0].payload.ciphertext.len(),
    }
}

/// Alice founds a `members`-member group; returns her engine, the group, the
/// other members' engines in leaf order, and their Welcomes.
fn found(
    app: &MarmotApp,
    members: usize,
) -> (
    Engine<SqliteAccountStorage>,
    GroupId,
    Vec<Engine<SqliteAccountStorage>>,
    Vec<OutboundWelcome>,
) {
    let mut alice = pq_engine(app);
    let mut engines: Vec<_> = (1..members).map(|_| pq_engine(app)).collect();
    let key_packages: Vec<KeyPackage> = engines
        .iter_mut()
        .map(|engine| engine.fresh_key_package_for_ciphersuite(PQ).unwrap())
        .collect();
    let (group, result) = alice
        .create_group_with_ciphersuite(
            CreateGroupRequest {
                name: "sizes".into(),
                description: String::new(),
                members: key_packages,
                required_features: Vec::new(),
                app_components: Vec::new(),
                initial_admins: Vec::new(),
            },
            PQ,
        )
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = result else {
        panic!("expected a founding create");
    };
    (alice, group, engines, welcomes)
}

fn measure_members(app: &MarmotApp, members: usize) -> Row {
    let invitee = pq_engine(app)
        .fresh_key_package_for_ciphersuite(PQ)
        .unwrap();
    let second = pq_engine(app)
        .fresh_key_package_for_ciphersuite(PQ)
        .unwrap();
    let (mut alice, group, mut engines, welcomes) = found(app, members);
    let founding_welcome = welcome_sizes(&welcomes[0]);
    // Right after founding only alice's direct path is set, so each node of
    // her copath resolves to every leaf below it: n - 1 path secrets.
    let blanked = measure_tree(&mut alice, &group, &invitee, &second);

    // Leaf 2^k, for each k below the tree's depth, sets the copath node
    // alice's next path encrypts to, so each of her copath nodes resolves to
    // one node: log2(n) path secrets.
    let sealed = bind(&mut alice, &welcomes);
    let committers: Vec<usize> = (1..)
        .map(|k| 1_usize << k)
        .take_while(|leaf| *leaf < members)
        .collect();
    for leaf in &committers {
        let engine = &mut engines[leaf - 1];
        let welcome = sealed
            .iter()
            .find(|msg| {
                matches!(&msg.envelope, TransportEnvelope::Welcome { recipient }
                    if *recipient == engine.self_id())
            })
            .unwrap()
            .clone();
        join(engine, welcome);
    }
    for leaf in &committers {
        let (msg, _, pending) = commit(
            &mut engines[leaf - 1],
            SendIntent::SelfUpdate {
                group_id: group.clone(),
            },
        );
        engines[leaf - 1].confirm_published(pending).unwrap();
        apply(&mut alice, &group, &msg);
        for other in committers.iter().filter(|other| *other != leaf) {
            apply(&mut engines[other - 1], &group, &msg);
        }
    }
    let balanced = measure_tree(&mut alice, &group, &invitee, &second);
    Row {
        members,
        founding_welcome,
        blanked,
        balanced,
    }
}

/// A push-v2 token record as a post-quantum member signs it: a 2,170-byte
/// encrypted token and a 2,420-byte ML-DSA-44 owner signature.
fn pq_push_token(group_id_hex: &str, leaf_index: u32) -> StoredGroupPushTokenV2 {
    StoredGroupPushTokenV2 {
        record: GroupPushTokenRecordV2 {
            group_id_hex: group_id_hex.to_owned(),
            member_id_hex: format!("{leaf_index:064x}"),
            leaf_index,
            leaf_instance_id_hex: format!("{leaf_index:064x}"),
            platform: crate::PushPlatform::Apns,
            token_fingerprint: crate::notifications::push_token_fingerprint(
                crate::PushPlatform::Apns,
                &leaf_index.to_be_bytes(),
            ),
            server_pubkey_hex: "cd".repeat(32),
            relay_hint: Some("wss://relay.example.com".to_owned()),
            encrypted_token: vec![
                0x11;
                cgka_traits::push_notifications::PUSH_ENCRYPTED_TOKEN_V2_LEN
            ],
            owner_ts: 1_800_000_000_000,
            owner_sig: vec![0xaa; 2_420],
        },
        leaf_sig_key_hash_hex: "ee".repeat(32),
        record_digest: "ff".repeat(32),
    }
}

/// Split a 32-member group's push-v2 token snapshot into kind 448 lists and
/// send each through a real `0x0020` group: every one must fit the 64 KiB
/// push gossip budget.
fn measure_push_token_list(app: &MarmotApp) -> PushListSizes {
    let (mut alice, group, _, _) = found(app, 2);
    let sender_hex = hex::encode(alice.self_id().as_slice());
    let tokens: Vec<_> = (0..32)
        .map(|leaf| pq_push_token(&hex::encode(group.as_slice()), leaf))
        .collect();
    let lists =
        push_gossip_lists_v2(&tokens, &[], &sender_hex, 0x0020, group.as_slice().len()).unwrap();
    assert_eq!(lists.oversized_entries, 0);
    let mut largest = 0;
    for content in &lists.token_lists {
        let intent = AppMessageIntent::PushTokenList {
            version: PushGossipVersion::V2,
            content: content.clone(),
        };
        // The widest `created_at`, as the lister sizes for.
        let event = build_inner_event(&intent, &sender_hex, u64::MAX).unwrap();
        let payload = encode_inner_event(&event).unwrap();
        let SendResult::ApplicationMessage { msg, .. } = alice
            .send(SendIntent::AppMessage {
                group_id: group.clone(),
                payload,
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap()
        else {
            panic!("expected an application message");
        };
        largest = largest.max(group_event_json_len_bound(msg.payload.len()));
    }
    assert!(
        largest <= crate::notifications::PUSH_GOSSIP_EVENT_MAX_BYTES,
        "a kind 448 list is {largest} bytes"
    );
    PushListSizes {
        lists: lists.token_lists.len(),
        largest_event_json_bytes: largest,
    }
}

fn sizes_app(dir: &tempfile::TempDir) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, 0x0020]),
    )
}

fn measure(app: &MarmotApp, rosters: &[usize]) -> Measured {
    Measured {
        key_package_bytes: pq_engine(app)
            .fresh_key_package_for_ciphersuite(PQ)
            .unwrap()
            .bytes
            .len(),
        push_token_list_32_entries: measure_push_token_list(app),
        rows: rosters
            .iter()
            .map(|members| measure_members(app, *members))
            .collect(),
    }
}

/// Compare `rosters` against the fixture; on a mismatch print what was
/// measured, for pasting into the fixture.
fn assert_matches_fixture(rosters: &[usize]) {
    let dir = tempfile::tempdir().unwrap();
    let app = sizes_app(&dir);
    let measured = tokio::task::block_in_place(|| measure(&app, rosters));
    let fixture = fixture().measured;
    let expected = Measured {
        rows: fixture
            .rows
            .into_iter()
            .filter(|row| rosters.contains(&row.members))
            .collect(),
        ..fixture
    };
    assert!(
        measured == expected,
        "PQ wire sizes moved; update tests/fixtures/pq_wire_sizes.json (run \
         pq_wire_sizes_match_the_fixture_at_every_roster for every row):\n{}",
        serde_json::to_string_pretty(&measured).unwrap()
    );
}

/// Engine, app components and peeler framing still produce the recorded
/// `0x0020` sizes for the rosters CI can afford.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_wire_sizes_match_the_fixture() {
    assert_matches_fixture(&[2, 16]);
}

/// Every recorded roster. 256 members takes minutes in a debug build.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "slow: regenerates every row of pq_wire_sizes.json"]
async fn pq_wire_sizes_match_the_fixture_at_every_roster() {
    assert_matches_fixture(&[2, 16, 64, 256]);
}

/// The invite planner's post-quantum estimates never fall below a measured
/// size, so a planned batch is not refused for size, and stay within 15% of
/// a blanked tree's Commit, so batches are not needlessly small.
#[test]
fn pq_invite_estimates_cover_every_measured_size() {
    let fixture = fixture();
    let kp = fixture.measured.key_package_bytes;
    let model = InviteSizeModel::PostQuantum;
    let reference = tree_reference();
    for row in &fixture.measured.rows {
        let n = row.members;
        let founding = estimate_inline_welcome_json_bytes(model, 1, 1, 1, &vec![kp; n - 1]);
        assert!(
            founding >= row.founding_welcome.gift_wrap_json_bytes,
            "{n}: founding Welcome"
        );
        for (tree, sizes) in [("blanked", &row.blanked), ("balanced", &row.balanced)] {
            let one = estimate_add_commit_json_bytes(model, n, n, &[kp], false);
            let two = estimate_add_commit_json_bytes(model, n, n, &[kp, kp], false);
            assert!(
                one >= sizes.add_commit.event_json_bytes,
                "{n} {tree}: one-member Add"
            );
            assert!(
                two >= sizes.add_two_commit.event_json_bytes,
                "{n} {tree}: two-member Add"
            );
            let welcome = estimate_inline_welcome_json_bytes(model, n, n, n, &[kp]);
            assert!(
                welcome >= sizes.add_welcome.gift_wrap_json_bytes,
                "{n} {tree}: Welcome"
            );
            let by_reference =
                pq_welcome_event_len(sizes.reference_welcome_mls_bytes, Some(&reference));
            assert!(
                estimate_reference_welcome_json_bytes(model, &[kp]) >= by_reference,
                "{n} {tree}: tree-free Welcome"
            );
        }
        let one = estimate_add_commit_json_bytes(model, n, n, &[kp], false);
        assert!(
            one * 100 <= row.blanked.add_commit.event_json_bytes * 115,
            "{n}: one-member Add estimate {one} is loose"
        );
    }
}

/// Planned against the 128 KiB floor a relay of unknown limit gets, every
/// batch of eight post-quantum invitees into a 16-member group's blanked tree
/// fits on the first try, and the planner still groups them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pq_invite_batch_fits_the_relay_floor_on_the_first_try() {
    let dir = tempfile::tempdir().unwrap();
    let app = sizes_app(&dir);
    tokio::task::block_in_place(|| {
        let (mut alice, group, _, _) = found(&app, 16);
        let invitees: Vec<KeyPackage> = (0..8)
            .map(|_| {
                pq_engine(&app)
                    .fresh_key_package_for_ciphersuite(PQ)
                    .unwrap()
            })
            .collect();
        let inputs: Vec<InviteeSizingInput> = invitees
            .iter()
            .enumerate()
            .map(|(index, kp)| InviteeSizingInput {
                account_id_hex: index.to_string(),
                kp_lens: vec![kp.bytes.len()],
                initial_admin: false,
                inbox_target_welcome_bytes: COMMIT_SIZE_FLOOR_BYTES,
                inbox_known_max_welcome_bytes: None,
            })
            .collect();
        let tree = InviteTree {
            model: InviteSizeModel::PostQuantum,
            leaves: 16,
            leaf_slots: 16,
            v3_leaves: 16,
        };
        let batches = plan_reference_invite_batches(tree, COMMIT_SIZE_FLOOR_BYTES, None, &inputs);
        assert!(batches.iter().any(|batch| batch.len() >= 2), "{batches:?}");
        assert_eq!(
            batches.concat(),
            (0..8).map(|index| index.to_string()).collect::<Vec<_>>()
        );
        let reference = tree_reference();
        for batch in batches {
            let key_packages: Vec<KeyPackage> = batch
                .iter()
                .map(|index| invitees[index.parse::<usize>().unwrap()].clone())
                .collect();
            let (msg, welcomes, pending) =
                reference_invite(&mut alice, &group, key_packages.clone());
            let commit_len = group_event_json_len_bound(msg.payload.len());
            assert!(
                commit_len <= COMMIT_SIZE_FLOOR_BYTES,
                "{batch:?}: Commit is {commit_len} bytes"
            );
            for welcome in &welcomes {
                let wrap = pq_welcome_event_len(welcome.payload.ciphertext.len(), Some(&reference));
                assert!(
                    wrap <= COMMIT_SIZE_FLOOR_BYTES,
                    "{batch:?}: Welcome is {wrap} bytes"
                );
            }
            // A tree-by-reference Welcome binds only once its tree is
            // uploaded; land the same Adds inline so the next batch sees the
            // tree this one leaves.
            alice.publish_failed(pending).unwrap();
            let (_, welcomes, pending) = commit(&mut alice, invite(&group, key_packages));
            bind(&mut alice, &welcomes);
            alice.confirm_published(pending).unwrap();
        }
    });
}

/// Removals leave blank leaf slots, and the members left can sit in subtrees
/// a smaller tree would not have: with leaves 0, 1, 2, 4, 8, 16 and 32 of 64
/// left, alice's UpdatePath has six nodes, where a tree of eight leaf slots
/// would have three. The estimate counts the slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pq_add_estimate_counts_blank_leaf_slots() {
    let dir = tempfile::tempdir().unwrap();
    let app = sizes_app(&dir);
    tokio::task::block_in_place(|| {
        let (mut alice, group, engines, _) = found(&app, 64);
        let kept = [1, 2, 4, 8, 16, 32];
        let removed = engines
            .iter()
            .enumerate()
            .filter(|(index, _)| !kept.contains(&(index + 1)))
            .map(|(_, engine)| engine.self_id())
            .collect();
        let (_, _, pending) = commit(
            &mut alice,
            SendIntent::RemoveMembers {
                group_id: group.clone(),
                members: removed,
            },
        );
        alice.confirm_published(pending).unwrap();
        let invitee = pq_engine(&app)
            .fresh_key_package_for_ciphersuite(PQ)
            .unwrap();
        let kp_len = invitee.bytes.len();
        let (msg, _, pending) = commit(&mut alice, invite(&group, vec![invitee]));
        alice.publish_failed(pending).unwrap();
        let measured = group_event_json_len_bound(msg.payload.len());
        let model = InviteSizeModel::PostQuantum;
        let estimate = estimate_add_commit_json_bytes(model, 7, 64, &[kp_len], false);
        assert!(
            estimate >= measured,
            "estimate {estimate}, measured {measured}"
        );
        assert!(
            estimate_add_commit_json_bytes(model, 7, 7, &[kp_len], false) < measured,
            "a tree of eight slots must not cover this Commit, or the test proves nothing"
        );
    });
}
