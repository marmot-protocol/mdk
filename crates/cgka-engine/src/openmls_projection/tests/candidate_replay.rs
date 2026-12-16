//! Forked-graph fixtures, replay restoration and resumable-search parity checks.
//! Includes the ignored paired reconstruction measurement; crash-kill coverage
//! lives in `tests/crash_recovery_sqlite.rs`.

use super::{
    CANDIDATE_REPLAY_BUDGET_FLOOR, CANDIDATE_REPLAY_BUDGET_SLACK, CandidateBranchPeel,
    ReplayProfilePolicy, candidate_branch_peel, own_commit_checkpoint_id,
};
// Stands still at zero: a zero deadline has passed, and a later one never comes.
use super::resumable::StoppedClock;
use crate::convergence::V1_MAX_REWIND_COMMITS;
use crate::engine::test_support::{
    PassthroughPeeler, SeedProofSigner, carried, join_raw, seal_and_bind, signing_key,
};
use crate::message_processor::MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS;
use crate::provider::{EngineOpenMlsProvider, new_crypto};
use crate::{DEFAULT_CIPHERSUITE, Engine, EngineBuilder};
use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, SendIntent, SendResult};
use cgka_traits::maintenance::MonotonicClock as _;
use cgka_traits::message::{MessageRecord, MessageState, StoredMessagePayload};
use cgka_traits::storage::{
    AccountDeviceSignerStorage, GroupStorage, MessageStorage, OutboundIntentStorage,
    StorageProvider,
};
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use openmls::group::MlsGroup;
use openmls::prelude::{MlsMessageIn, ProcessedMessageContent};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider as _;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use storage_sqlite::SqliteAccountStorage;
use tls_codec::{Deserialize as _, Serialize as _};

// --- Test devices --------------------------------------------------------

fn member_id(seed: &[u8]) -> MemberId {
    MemberId::new(signing_key(seed).verifying_key().to_bytes().to_vec())
}

fn transport_message(payload: &[u8], envelope: TransportEnvelope) -> TransportMessage {
    carried("candidate-branch-peel-test", payload, envelope)
}

fn build_client(seed: &[u8]) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    (build_client_with_storage(seed, storage.clone()), storage)
}

fn build_client_with_storage(
    seed: &[u8],
    storage: SqliteAccountStorage,
) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .legacy_compatibility_profile()
        .identity(member_id(seed).as_slice().to_vec())
        .account_identity_proof_signer(Arc::new(SeedProofSigner(signing_key(seed))))
        .peeler(Box::new(PassthroughPeeler))
        .build()
        .unwrap()
}

fn group_with(
    creator: &mut Engine<SqliteAccountStorage>,
    joiners: &mut [&mut Engine<SqliteAccountStorage>],
) -> GroupId {
    let mut key_packages = Vec::new();
    for joiner in joiners.iter_mut() {
        key_packages.push(joiner.fresh_key_package().unwrap());
    }
    let (group_id, created) = creator
        .create_group(CreateGroupRequest {
            name: "candidate branch peel".into(),
            description: String::new(),
            members: key_packages,
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![creator.self_id()],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("expected GroupCreated");
    };
    let welcomes = seal_and_bind(creator, &welcomes);
    creator.confirm_published(pending).unwrap();
    for (joiner, welcome) in joiners.iter_mut().zip(welcomes) {
        join_raw(joiner, welcome);
    }
    group_id
}

#[test]
fn graph_seed_keeps_stale_commits() {
    let (mut alice, storage) = build_client(b"graph-seed");
    let (mut bob, _) = build_client(b"graph-seed-peer");
    let group_id = group_with(&mut alice, &mut [&mut bob]);
    let epoch = storage.get_group(&group_id).unwrap().epoch.0;
    let commit = rival_commit(&storage, &alice.self_id(), &group_id);
    admit_rival(&storage, &group_id, &commit, epoch);

    let rewinds = crate::snapshot_guard::Rewinds::default();
    let retained =
        super::seed_stored_openmls_graph_inputs(&storage, &rewinds, &group_id, epoch, None)
            .unwrap();
    assert!(
        retained
            .commit_messages
            .iter()
            .any(|row| row.message.id == commit.id)
    );
    let stale =
        super::seed_stored_openmls_graph_inputs(&storage, &rewinds, &group_id, epoch + 1, None)
            .unwrap();
    assert!(stale.commit_messages.is_empty());
    assert!(stale.stale_commit_drops.iter().any(|row| {
        row.message_id == hex::encode(commit.id.as_slice())
            && row.reason == super::DroppedMessageReason::BeyondAnchor
    }));
    // Seeding classifies; only canonical apply may persist the verdict.
    assert_eq!(
        storage.get_message(&commit.id).unwrap().state,
        MessageState::ConvergenceDeferred
    );
}

#[test]
fn genuine_non_protocol_bodies_keep_their_projection_choices() {
    let (mut alice, storage) = build_client(b"projection-parser-alice");
    let (mut bob, _) = build_client(b"projection-parser-bob");
    let package = bob.fresh_key_package().unwrap();
    let package_bytes = package.bytes.clone();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "projection body choices".into(),
            description: String::new(),
            members: vec![package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("legacy compatibility creation returns its real Welcome");
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).unwrap();
    assert_eq!(welcomes.len(), 1);
    let welcome = welcomes.remove(0);
    let (projection, protocol) = super::project_protocol_message(&welcome.payload)
        .expect("a genuine Welcome must remain a projected non-protocol body");
    assert_eq!(projection.kind, super::OpenMlsContentKind::Welcome);
    assert_eq!(projection.source_epoch, None);
    assert!(
        protocol.is_none(),
        "a genuine Welcome is not a protocol message"
    );
    join_raw(&mut bob, welcome);

    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let group = MlsGroup::load(
        provider.storage(),
        &openmls::group::GroupId::from_slice(group_id.as_slice()),
    )
    .unwrap()
    .unwrap();
    let binding = storage
        .account_device_signer(&alice.self_id())
        .unwrap()
        .unwrap();
    let signer = SignatureKeyPair::read(
        storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    let group_info = group
        .export_group_info(provider.crypto(), &signer, false)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    for bytes in [package_bytes, group_info] {
        assert!(
            matches!(
                super::project_protocol_message(&bytes),
                Err(super::OpenMlsProjectionError::UnsupportedMessageKind(
                    super::OpenMlsContentKind::Other
                ))
            ),
            "foreign non-message MLS bodies must keep the typed Other refusal"
        );
    }
}

/// Seal a genuine self-update proposal from the observer's live group state,
/// then restore that state: the probe's inputs stay exactly as they were.
/// Marmot admits no standalone Update, so the proposal is refused wherever it
/// authenticates.
fn observer_self_update_proposal(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
) -> TransportMessage {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mut group = MlsGroup::load(
        provider.storage(),
        &openmls::group::GroupId::from_slice(group_id.as_slice()),
    )
    .unwrap()
    .unwrap();
    let credential = openmls::prelude::BasicCredential::try_from(
        group.own_leaf_node().unwrap().credential().clone(),
    )
    .unwrap();
    let sender = MemberId::new(credential.identity().to_vec());
    assert!(
        !crate::app_components::admins_of_group(&group)
            .unwrap()
            .iter()
            .any(|admin| admin.as_slice() == sender.as_slice())
    );
    let binding = storage.account_device_signer(&sender).unwrap().unwrap();
    let signer = SignatureKeyPair::read(
        storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    // Restore group-scoped proposal/own-leaf state after authoring genuine bytes.
    // The unreferenced global leaf key is not part of the probe's inputs.
    let before = storage.group_replay_state_fingerprint(group_id).unwrap();
    assert!(before.is_some());
    let proposal = {
        let authoring = crate::snapshot_guard::SnapshotRollbackGuard::create_for_test(
            storage,
            group_id.clone(),
            crate::snapshot_guard::RewindSite::Replay,
            "projection-proposal-authoring",
        )
        .unwrap();
        let (proposal, _) = group
            .propose_self_update(
                &provider,
                &signer,
                openmls::prelude::LeafNodeParameters::default(),
            )
            .unwrap();
        let bytes = proposal.tls_serialize_detached().unwrap();
        authoring.commit().unwrap();
        bytes
    };
    drop(group);
    assert_eq!(
        storage.group_replay_state_fingerprint(group_id).unwrap(),
        before
    );
    transport_message(
        &proposal,
        TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    )
}

/// Probe a path of `commits` with `pending_proposals` spliced in by epoch.
fn probe_path(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    commits: &[TransportMessage],
    pending_proposals: &[TransportMessage],
) -> super::CandidatePathProbeResult {
    let digests: Vec<_> = commits
        .iter()
        .map(|commit| {
            super::project_mls_message(&commit.payload)
                .unwrap()
                .message_digest
        })
        .collect();
    let mut budget = super::ReplayBudget::for_pass(commits.len(), V1_MAX_REWIND_COMMITS);
    super::probe_candidate_path(
        storage,
        &crate::snapshot_guard::Rewinds::default(),
        group_id,
        commits.to_vec(),
        &digests,
        &super::PendingReplayMessages::new(pending_proposals).unwrap(),
        &super::PrevalidatedOwnCommits::default(),
        &mut budget,
        ReplayProfilePolicy::default(),
        &mut Vec::new(),
    )
    .unwrap()
}

#[test]
fn candidate_probe_preserves_a_real_proposal_rejection() {
    let (_root, storage, group_id, commits) = encrypted_replay_graph_fixture(2, 1, 1);
    assert_eq!(commits.len(), 1);
    let proposal = observer_self_update_proposal(&storage, &group_id);
    match probe_path(
        &storage,
        &group_id,
        &commits,
        std::slice::from_ref(&proposal),
    ) {
        super::CandidatePathProbeResult::RejectedProposal {
            message_id,
            category,
        } => {
            assert_eq!(message_id, hex::encode(proposal.id.as_slice()));
            assert_eq!(
                category,
                cgka_traits::ingest::ProposalRejectionCategory::AuthorizationFailed
            );
        }
        other => panic!("a real proposal rejection must remain typed: {other:?}"),
    }
}

/// mdk#3226: past a fork, branches share epoch numbers but not epoch state.
/// A pending proposal sealed at one branch's tip reaches the rival path at
/// the same epoch, fails sender/membership-tag authentication there, and is
/// that branch's evidence. It must not fail the rival path: that made the
/// rival's commit terminal and stranded the device on its own branch.
#[test]
fn a_proposal_sealed_on_a_rival_branch_does_not_fail_this_path() {
    let (_root, storage, group_id, commits) = encrypted_replay_graph_fixture(2, 2, 1);
    let [rival, sealing_branch] = <[TransportMessage; 2]>::try_from(commits).unwrap();
    let fork_epoch = storage.get_group(&group_id).unwrap().epoch.0;
    // Seal the proposal at the sealing branch's tip, then return to the fork.
    let proposal = {
        let on_branch = crate::snapshot_guard::SnapshotRollbackGuard::create_for_test(
            &storage,
            group_id.clone(),
            crate::snapshot_guard::RewindSite::Replay,
            "rival-branch-proposal",
        )
        .unwrap();
        adopt_branch(&storage, &group_id, &sealing_branch);
        let proposal = observer_self_update_proposal(&storage, &group_id);
        on_branch.commit().unwrap();
        proposal
    };
    assert_eq!(storage.get_group(&group_id).unwrap().epoch.0, fork_epoch);
    let pending = std::slice::from_ref(&proposal);

    match probe_path(&storage, &group_id, std::slice::from_ref(&rival), pending) {
        super::CandidatePathProbeResult::Materialized(Some(candidate)) => {
            assert_eq!(candidate.tip_epoch, fork_epoch + 1);
            assert_eq!(
                candidate.commit_message_ids,
                vec![hex::encode(rival.id.as_slice())]
            );
            assert!(
                candidate
                    .observations
                    .contains(&super::OpenMlsReplayObservation::Ignored {
                        message_id: hex::encode(proposal.id.as_slice()),
                        kind: super::OpenMlsContentKind::Proposal,
                    })
            );
        }
        other => {
            panic!("the rival path must materialize past another branch's proposal: {other:?}")
        }
    }
    // Where the proposal authenticates it is judged as before.
    assert!(matches!(
        probe_path(&storage, &group_id, std::slice::from_ref(&sealing_branch), pending),
        super::CandidatePathProbeResult::RejectedProposal { message_id, .. }
            if message_id == hex::encode(proposal.id.as_slice())
    ));
}

#[test]
fn strict_cutover_legacy_add_proposal_rejected_in_direct_replay() {
    let (mut alice, alice_storage) = build_client(b"strict-direct-alice");
    let (mut bob, bob_storage) = build_client(b"strict-direct-bob");
    let mut carol = build_client(b"strict-direct-carol").0;
    let group_id = group_with(&mut alice, &mut [&mut bob]);

    let carol_kp = carol.fresh_key_package().unwrap();
    let crypto = new_crypto();
    let alice_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut alice_mls = MlsGroup::load(alice_provider.storage(), &mls_gid)
        .unwrap()
        .unwrap();
    let binding = alice_storage
        .account_device_signer(&alice.self_id())
        .unwrap()
        .unwrap();
    let signer = SignatureKeyPair::read(
        alice_storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    let kp_in = alice.parse_key_package(&carol_kp).unwrap();
    let (proposal, _) = alice_mls
        .propose_add_member(&alice_provider, &signer, &kp_in)
        .unwrap();
    let payload = proposal.tls_serialize_detached().unwrap();
    let msg = transport_message(
        &payload,
        TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    );
    let msg_hex = hex::encode(msg.id.as_slice());

    let result = super::replay_openmls_messages_prevalidated_output(
        &bob_storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        std::slice::from_ref(&msg),
        &super::PrevalidatedOwnCommits::default(),
        ReplayProfilePolicy {
            reject_legacy_group_additions: true,
        },
    );
    assert!(
        matches!(
            result,
            Err(super::OpenMlsProjectionError::RejectedProposal {
                ref message_id,
                category: cgka_traits::ingest::ProposalRejectionCategory::UnsupportedProposal,
            }) if message_id == &msg_hex
        ),
        "direct replay (rejected_proposals = None) must fail closed with RejectedProposal(UnsupportedProposal): {result:?}"
    );
}

// --- Graph fixtures ------------------------------------------------------

/// Grind one more valid commit out of a device's live state without
/// advancing it: the pending commit is cleared, so the next call forks from
/// the same epoch again. This is how a wide same-epoch fork is built.
fn rival_commit(
    storage: &SqliteAccountStorage,
    sender: &MemberId,
    group_id: &GroupId,
) -> TransportMessage {
    rival_commit_inner(storage, sender, group_id, false)
}

fn rival_commit_inner(
    storage: &SqliteAccountStorage,
    sender: &MemberId,
    group_id: &GroupId,
    advance: bool,
) -> TransportMessage {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mls_group_id = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls_group = MlsGroup::load(provider.storage(), &mls_group_id)
        .expect("load rival MLS group")
        .expect("rival has group state");
    let binding = storage
        .account_device_signer(sender)
        .expect("load signer binding")
        .expect("signer binding exists");
    let signer = SignatureKeyPair::read(
        storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .expect("MLS signer exists");

    let bundle = mls_group
        .commit_builder()
        .load_psks(provider.storage())
        .expect("load PSKs")
        .build(provider.crypto(), &signer, |_| true)
        .expect("build rival self-update commit")
        .stage_commit(&provider)
        .expect("stage rival self-update commit");
    let (commit, _welcome, _group_info) = bundle.into_contents();
    let bytes = commit
        .tls_serialize_detached()
        .expect("serialize rival self-update commit");
    if advance {
        mls_group.merge_pending_commit(&provider).unwrap();
        let mut group = storage.get_group(group_id).unwrap();
        group.epoch = EpochId(mls_group.epoch().as_u64());
        storage.put_group(&group).unwrap();
    } else {
        mls_group
            .clear_pending_commit(provider.storage())
            .expect("clear the rival's pending commit");
    }

    transport_message(
        &bytes,
        TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    )
}

/// Apply a commit to a device's stored state, putting it on that branch.
/// Grinding successors out of a device ([`rival_commit`]) needs it standing
/// where those successors fork from.
fn adopt_branch(storage: &SqliteAccountStorage, group_id: &GroupId, commit: &TransportMessage) {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mls_group_id = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls_group = MlsGroup::load(provider.storage(), &mls_group_id)
        .expect("load adopting MLS group")
        .expect("adopter has group state");
    let message = MlsMessageIn::tls_deserialize_exact(commit.payload.as_slice())
        .expect("adopted commit deserializes")
        .try_into_protocol_message()
        .expect("adopted commit is a protocol message");
    let processed = mls_group
        .process_message(&provider, message)
        .expect("adopted commit processes");
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        panic!("expected a staged commit");
    };
    mls_group
        .merge_staged_commit(&provider, *staged)
        .expect("merge the adopted commit");

    let mut group = storage.get_group(group_id).unwrap();
    group.epoch = EpochId(mls_group.epoch().as_u64());
    group.members = crate::group_lifecycle::marmot_members(&mls_group);
    storage.put_group(&group).unwrap();
}

/// Admit a rival commit into the observer's graph in the state ingest
/// leaves behind for a peeled commit that convergence has not adjudicated.
fn admit_rival(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    commit: &TransportMessage,
    source_epoch: u64,
) {
    storage
        .put_message(&MessageRecord {
            id: commit.id.clone(),
            group_id: group_id.clone(),
            epoch: EpochId(source_epoch),
            state: MessageState::ConvergenceDeferred,
            payload: StoredMessagePayload::openmls_wire(commit.clone())
                .encode()
                .unwrap(),
            deferred_peel: None,
        })
        .unwrap();
}

/// Survey the observer's graph exactly as the deferred-peel sweep does,
/// under the rewind allowance the caller wants to give enumeration.
fn peel(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    max_rewind_commits: u64,
) -> CandidateBranchPeel {
    let epoch = storage.get_group(group_id).unwrap().epoch.0;
    candidate_branch_peel(
        storage,
        &crate::snapshot_guard::Rewinds::default(),
        group_id,
        epoch.saturating_sub(max_rewind_commits),
        max_rewind_commits,
        ReplayProfilePolicy::default(),
        MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS,
    )
    .expect("a branch survey over healthy storage")
}

fn sliced_peel(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    max_rewind_commits: u64,
) -> CandidateBranchPeel {
    let before = replay_state(storage, group_id);
    let ledger = storage.list_messages(group_id, EpochId(0)).unwrap();
    let epoch = storage.get_group(group_id).unwrap().epoch.0;
    let mut slot = None;
    for _ in 0..512 {
        let result = super::candidate_peel_slice(
            storage,
            &crate::snapshot_guard::Rewinds::default(),
            group_id,
            epoch.saturating_sub(max_rewind_commits),
            max_rewind_commits,
            ReplayProfilePolicy::default(),
            MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS,
            &mut slot,
            &mut super::ReplaySlice::new(&StoppedClock, Duration::ZERO, 1),
        )
        .expect("a halted survey is a complete result, not a storage error");
        assert_eq!(replay_state(storage, group_id), before);
        assert_eq!(storage.list_messages(group_id, EpochId(0)).unwrap(), ledger);
        if let Some(result) = result {
            assert!(slot.is_none(), "a completed survey retains no scratch work");
            return result;
        }
        assert!(slot.is_some(), "a yielded survey retains its progress");
    }
    panic!("candidate survey did not finish across bounded slices");
}

thread_local! {
    static PANIC_AFTER_REPLAY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn panic_after_replay_if_requested() {
    assert!(
        !PANIC_AFTER_REPLAY.replace(false),
        "injected replay panic after MLS writes"
    );
}

fn replay_state(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
) -> (Vec<u8>, String, Vec<String>) {
    let mls = MlsGroup::load(
        storage.mls_storage(),
        &openmls::group::GroupId::from_slice(group_id.as_slice()),
    )
    .unwrap()
    .unwrap();
    (
        serde_json::to_vec(&storage.get_group(group_id).unwrap()).unwrap(),
        super::own_commit_post_merge_epoch_authenticator(&mls),
        storage.list_group_snapshots(group_id).unwrap(),
    )
}

fn encrypted_replay_fixture(
    size: usize,
) -> (
    tempfile::TempDir,
    SqliteAccountStorage,
    GroupId,
    Vec<TransportMessage>,
) {
    encrypted_replay_graph_fixture(size, 3, 1)
}

fn encrypted_replay_graph_fixture(
    size: usize,
    width: usize,
    depth: usize,
) -> (
    tempfile::TempDir,
    SqliteAccountStorage,
    GroupId,
    Vec<TransportMessage>,
) {
    encrypted_replay_graph_fixture_with_apps(size, width, depth, false)
}

fn encrypted_replay_graph_fixture_with_apps(
    size: usize,
    width: usize,
    depth: usize,
    with_apps: bool,
) -> (
    tempfile::TempDir,
    SqliteAccountStorage,
    GroupId,
    Vec<TransportMessage>,
) {
    let root = tempfile::tempdir().unwrap();
    let storage = SqliteAccountStorage::open_encrypted(
        root.path().join("observer.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x73; 32]),
    )
    .unwrap();
    let build = |seed: &[u8], store: SqliteAccountStorage| {
        EngineBuilder::new(store)
            .identity(member_id(seed).as_slice().to_vec())
            .account_identity_proof_signer(Arc::new(SeedProofSigner(signing_key(seed))))
            .peeler(Box::new(PassthroughPeeler))
            .build()
            .unwrap()
    };
    let alice_store = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build(b"transaction-alice", alice_store.clone());
    let mut joiners = vec![build(b"transaction-observer", storage.clone())];
    for i in 2..size {
        joiners.push(build(
            format!("transaction-member-{i}").as_bytes(),
            SqliteAccountStorage::in_memory_for_test().unwrap(),
        ));
    }
    let mut packages = Vec::new();
    for joiner in &mut joiners {
        packages.push(joiner.fresh_key_package().unwrap());
    }
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "replay transaction".into(),
            description: String::new(),
            members: packages,
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("current-profile founding group");
    };
    let welcomes = seal_and_bind(&mut alice, &welcomes);
    for (joiner, welcome) in joiners.iter_mut().zip(welcomes) {
        join_raw(joiner, welcome);
    }
    let mut messages = Vec::new();
    for _ in 0..width {
        let guard = crate::snapshot_guard::SnapshotRollbackGuard::create_for_test(
            &alice_store,
            group_id.clone(),
            crate::snapshot_guard::RewindSite::CandidateBranchSweep,
            "measurement-branch",
        )
        .unwrap();
        for _ in 0..depth {
            messages.push(rival_commit_inner(
                &alice_store,
                &alice.self_id(),
                &group_id,
                true,
            ));
        }
        if with_apps {
            let crypto = new_crypto();
            let provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
                &crypto,
                alice_store.mls_storage(),
            );
            let mut mls = MlsGroup::load(
                provider.storage(),
                &openmls::group::GroupId::from_slice(group_id.as_slice()),
            )
            .unwrap()
            .unwrap();
            let binding = alice_store
                .account_device_signer(&alice.self_id())
                .unwrap()
                .unwrap();
            let signer = SignatureKeyPair::read(
                alice_store.mls_storage(),
                &binding.mls_signature_public_key,
                DEFAULT_CIPHERSUITE.signature_algorithm(),
            )
            .unwrap();
            let payload = cgka_traits::app_event::MarmotAppEvent::new(
                hex::encode(alice.self_id().as_slice()),
                1_700_000_000,
                cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
                vec![],
                "branch witness",
            )
            .encode()
            .unwrap();
            let message = mls
                .create_message(&provider, &signer, &payload)
                .unwrap()
                .tls_serialize_detached()
                .unwrap();
            messages.push(transport_message(
                &message,
                TransportEnvelope::GroupMessage {
                    transport_group_id: group_id.as_slice().to_vec(),
                },
            ));
        }
        guard.commit().unwrap();
    }
    (root, storage, group_id, messages)
}

#[test]
fn resumable_search_matches_original_bfs_without_repeating_probes() {
    let (_root, storage, group_id, messages) = encrypted_replay_graph_fixture(10, 4, 3);
    for message in &messages {
        admit_rival(
            &storage,
            &group_id,
            message,
            super::project_mls_message(&message.payload)
                .unwrap()
                .source_epoch
                .unwrap(),
        );
    }
    let before = replay_state(&storage, &group_id);
    let inputs = super::seed_stored_openmls_graph_inputs(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        0,
        None,
    )
    .unwrap();
    let mut reference_budget = super::ReplayBudget::for_pass(messages.len(), 64);
    let reference = super::build_stored_openmls_candidate_paths_reference(
        &storage,
        &group_id,
        inputs.commit_messages.clone(),
        &inputs.pending_messages,
        inputs.replay_start_epoch,
        &inputs.own_commits,
        ReplayProfilePolicy::default(),
        &mut reference_budget,
    )
    .unwrap();
    for limit in [1, 3, 7, 32] {
        let mut search = super::resumable::CandidateSearch::new(
            inputs.commit_messages.clone(),
            &inputs.pending_messages,
            inputs.replay_start_epoch,
        )
        .unwrap();
        let mut budget = super::ReplayBudget::for_pass(messages.len(), 64);
        loop {
            let consumed = budget.consumed;
            let done = search
                .advance(
                    &storage,
                    &crate::snapshot_guard::Rewinds::default(),
                    &group_id,
                    &inputs.own_commits,
                    ReplayProfilePolicy::default(),
                    &mut budget,
                    &mut super::ReplaySlice::new(&StoppedClock, Duration::MAX, limit),
                )
                .unwrap();
            assert!(budget.consumed - consumed <= limit as u64);
            assert!(replay_state(&storage, &group_id) == before);
            if done {
                break;
            }
            assert!(
                budget.consumed > consumed,
                "a slice must retain forward progress"
            );
        }
        assert!(search.finish() == reference, "slicing changed BFS results");
        assert_eq!(
            budget.consumed, reference_budget.consumed,
            "slicing repeated replay work"
        );
    }
}

fn reconstruction_state(epoch: u64) -> super::CanonicalizationState {
    super::CanonicalizationState {
        current_tip_epoch: epoch,
        retained_anchor_epoch: 0,
        last_convergence_relevant_input_ms: 0,
        seen_message_ids: Default::default(),
    }
}

#[test]
fn resumable_selection_and_peeling_restore_historical_state_and_match_complete_results() {
    use cgka_traits::storage::OutboundIntentStorage;
    let (_root, storage, group_id, messages) =
        encrypted_replay_graph_fixture_with_apps(10, 4, 3, true);
    // Our own confirmed update forces checkpoint-based reconstruction as
    // well as a retained-anchor rewind on every slice.
    let mut observer = EngineBuilder::new(storage.clone())
        .identity(member_id(b"transaction-observer").as_slice().to_vec())
        .account_identity_proof_signer(Arc::new(SeedProofSigner(signing_key(
            b"transaction-observer",
        ))))
        .peeler(Box::new(PassthroughPeeler))
        .build()
        .unwrap();
    observer.hydrate_all_stored_groups().unwrap();
    let SendResult::GroupEvolution { pending, .. } = observer
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("own update")
    };
    observer.confirm_published(pending).unwrap();
    for message in &messages {
        admit_rival(
            &storage,
            &group_id,
            message,
            super::project_mls_message(&message.payload)
                .unwrap()
                .source_epoch
                .unwrap(),
        );
    }
    storage
        .put_queued_outbound_intent(&cgka_traits::storage::QueuedOutboundIntent {
            id: MessageId::new(b"slice-retained-intent".to_vec()),
            group_id: group_id.clone(),
            intent: SendIntent::AppMessage {
                expected_epoch: None,
                only_to_members: None,
                group_id: group_id.clone(),
                payload: b"retained".to_vec(),
            },
            created_at_ms: 1,
            reissue_attempts: 0,
        })
        .unwrap();
    let queued = storage.list_queued_outbound_intents(&group_id).unwrap();
    let before = replay_state(&storage, &group_id);
    let ledger = storage.list_messages(&group_id, EpochId(0)).unwrap();
    let expected = super::canonicalize_stored_openmls_messages_with_profile_policy(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        reconstruction_state(2),
        vec![],
        super::CanonicalizationPolicy::default(),
        100_000,
        Default::default(),
    )
    .unwrap();
    assert!(
        !expected.accepted_app_messages.is_empty(),
        "exercise application materialization and scoring"
    );
    for limit in [1, 5, 32, usize::MAX] {
        super::resumable::REPLAY_FINGERPRINT_READS.with(|reads| reads.set(0));
        let mut slot = None;
        let mut slices = 0;
        loop {
            let output = super::canonicalize_stored_slice(
                &storage,
                &crate::snapshot_guard::Rewinds::default(),
                &group_id,
                reconstruction_state(2),
                vec![],
                super::CanonicalizationPolicy::default(),
                100_000,
                Default::default(),
                1,
                &mut slot,
                &mut super::ReplaySlice::new(&StoppedClock, Duration::MAX, limit),
            )
            .unwrap();
            assert!(storage.list_queued_outbound_intents(&group_id).unwrap() == queued);
            slices += 1;
            assert!(slices < 100, "continuation restarted instead of advancing");
            assert!(
                replay_state(&storage, &group_id) == before,
                "slice exposed historical state"
            );
            assert!(storage.list_messages(&group_id, EpochId(0)).unwrap() == ledger);
            if let Some(output) = output {
                assert!(output == expected, "selection parity");
                assert!(slot.is_none());
                break;
            }
        }
        let reads = super::resumable::REPLAY_FINGERPRINT_READS.with(|reads| reads.get());
        if limit == usize::MAX {
            assert_eq!(slices, 1);
            assert_eq!(
                reads, 0,
                "completed work does not need a continuation fingerprint"
            );
        } else {
            assert!(slices > 1);
            assert!(
                reads > 0,
                "retained progress must validate its source state"
            );
        }
    }
    let expected_peel = peel(&storage, &group_id, 64);
    let mut slot = None;
    let mut slices = 0;
    let actual = loop {
        let output = super::candidate_peel_slice(
            &storage,
            &crate::snapshot_guard::Rewinds::default(),
            &group_id,
            0,
            64,
            ReplayProfilePolicy::default(),
            8,
            &mut slot,
            &mut super::ReplaySlice::new(&StoppedClock, Duration::MAX, 1),
        )
        .unwrap();
        slices += 1;
        assert!(slices < 100);
        assert!(replay_state(&storage, &group_id) == before);
        if let Some(output) = output {
            break output;
        }
    };
    assert!(actual.contested && expected_peel.contested);
    assert_eq!(actual.replay_probe_count, expected_peel.replay_probe_count);
    assert_eq!(actual.contexts.len(), expected_peel.contexts.len());
    for (a, b) in actual.contexts.iter().zip(&expected_peel.contexts) {
        assert!(a.branch_id == b.branch_id && a.tip_epoch == b.tip_epoch && a.context == b.context);
    }
}

#[cfg(feature = "test-policy-overrides")]
#[test]
fn resumable_public_background_advance_retains_progress_until_complete() {
    let (_root, storage, group_id, messages) = encrypted_replay_graph_fixture(6, 4, 3);
    let writer = SqliteAccountStorage::open_encrypted(
        _root.path().join("observer.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x73; 32]),
    )
    .unwrap();
    let clock = crate::ManualConvergenceClock::new(1_000_000, 1_800_000_000_000);
    let mut engine = EngineBuilder::new(storage.clone())
        .identity(member_id(b"transaction-observer").as_slice().to_vec())
        .account_identity_proof_signer(Arc::new(SeedProofSigner(signing_key(
            b"transaction-observer",
        ))))
        .peeler(Box::new(PassthroughPeeler))
        .convergence_clock(Arc::new(clock.clone()))
        .build()
        .unwrap();
    engine.hydrate_all_stored_groups().unwrap();
    engine.set_replay_slice_probe_limit_for_tests(1);
    for message in &messages {
        admit_rival(
            &storage,
            &group_id,
            message,
            super::project_mls_message(&message.payload)
                .unwrap()
                .source_epoch
                .unwrap(),
        );
        let mut row = storage.get_message(&message.id).unwrap();
        row.state = MessageState::Created;
        storage.put_message(&row).unwrap();
    }
    engine.advance_convergence_inputs(&group_id).unwrap();
    clock.advance_ms(100_000);
    let mut progress = Vec::new();
    let mut unrelated_group = storage.get_group(&group_id).unwrap();
    unrelated_group.id = GroupId::new(vec![0xee; 16]);
    for iteration in 0..128 {
        // A second connection commits protocol writes to an unrelated group
        // between every quantum. The database-wide `mls_write_generation`
        // moves; this group's replay state fingerprint does not.
        let generation = storage.mls_write_generation();
        unrelated_group.name = format!("foreign-group-work-{iteration}");
        writer.put_group(&unrelated_group).unwrap();
        assert_ne!(generation, storage.mls_write_generation());
        let settled = engine.advance_convergence_inputs(&group_id).unwrap();
        if let Some(work) = engine.canonical_replays.get(&group_id) {
            progress.push(work.completed_probes());
        }
        if settled {
            assert_eq!(
                storage.get_group(&group_id).unwrap().epoch,
                EpochId(4),
                "settled without applying graph; progress={progress:?}"
            );
            assert!(progress.len() > 1, "progress={progress:?}");
            assert!(
                progress.windows(2).all(|w| w[1] > w[0]),
                "background advance restarted probes: {progress:?}"
            );
            assert_eq!(storage.get_group(&group_id).unwrap().epoch, EpochId(4));
            return;
        }
    }
    panic!("background advance never completed: {progress:?}");
}

#[test]
fn resumable_frozen_membership_ignores_later_arrivals_and_new_pass_discards_progress() {
    let (_root, storage, group_id, messages) = encrypted_replay_graph_fixture(6, 3, 2);
    for message in &messages[..4] {
        admit_rival(
            &storage,
            &group_id,
            message,
            super::project_mls_message(&message.payload)
                .unwrap()
                .source_epoch
                .unwrap(),
        );
    }
    let admitted = messages[..4]
        .iter()
        .map(|m| m.id.clone())
        .collect::<Vec<_>>();
    let options = super::StoredCanonicalizationOptions {
        admitted_message_ids: Some(&admitted),
        ..Default::default()
    };
    let expected = super::canonicalize_stored_openmls_messages_with_profile_policy(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        reconstruction_state(1),
        vec![],
        super::CanonicalizationPolicy::default(),
        100_000,
        options.clone(),
    )
    .unwrap();
    let advance = |slot: &mut Option<super::CanonicalReplay>, generation| {
        super::canonicalize_stored_slice(
            &storage,
            &crate::snapshot_guard::Rewinds::default(),
            &group_id,
            reconstruction_state(1),
            vec![],
            super::CanonicalizationPolicy::default(),
            100_000,
            options.clone(),
            generation,
            slot,
            &mut super::ReplaySlice::new(&StoppedClock, Duration::ZERO, 1),
        )
    };
    let mut slot = None;
    assert!(advance(&mut slot, 1).unwrap().is_none());
    assert_eq!(slot.as_ref().unwrap().completed_probes(), 1);
    for message in &messages[4..] {
        admit_rival(
            &storage,
            &group_id,
            message,
            super::project_mls_message(&message.payload)
                .unwrap()
                .source_epoch
                .unwrap(),
        );
    }
    let ledger_before = storage.list_messages(&group_id, EpochId(0)).unwrap();
    assert!(advance(&mut slot, 1).unwrap().is_none());
    assert_eq!(
        slot.as_ref().unwrap().completed_probes(),
        2,
        "later arrivals must not restart the frozen search"
    );
    assert!(advance(&mut slot, 2).unwrap().is_none());
    assert_eq!(
        slot.as_ref().unwrap().completed_probes(),
        1,
        "new pass must not inherit the old pass's progress"
    );
    let actual = (0..32)
        .find_map(|_| advance(&mut slot, 2).unwrap())
        .expect("frozen search completes");
    assert!(
        actual == expected,
        "later arrivals altered frozen branch selection"
    );
    assert!(storage.list_messages(&group_id, EpochId(0)).unwrap() == ledger_before);
}

#[test]
fn resumable_invalidation_restart_panic_and_cumulative_budget_preserve_state() {
    let (_root, storage, group_id, messages) = encrypted_replay_graph_fixture(6, 3, 2);
    storage
        .create_group_state_snapshot(&group_id, &super::retained_anchor_snapshot_name(1))
        .unwrap();
    adopt_branch(&storage, &group_id, &messages[0]);
    for message in &messages[..4] {
        admit_rival(
            &storage,
            &group_id,
            message,
            super::project_mls_message(&message.payload)
                .unwrap()
                .source_epoch
                .unwrap(),
        );
    }
    let state = reconstruction_state(2);
    let before = replay_state(&storage, &group_id);
    let mut slot = None;
    let advance = |slot: &mut Option<super::CanonicalReplay>, options| {
        super::canonicalize_stored_slice(
            &storage,
            &crate::snapshot_guard::Rewinds::default(),
            &group_id,
            state.clone(),
            vec![],
            super::CanonicalizationPolicy::default(),
            100_000,
            options,
            1,
            slot,
            &mut super::ReplaySlice::new(&StoppedClock, Duration::ZERO, 32),
        )
    };
    assert!(advance(&mut slot, Default::default()).unwrap().is_none());
    // A new relevant branch must invalidate partial work even if the live
    // epoch and MLS mutation generation did not change.
    for message in &messages[4..] {
        admit_rival(
            &storage,
            &group_id,
            message,
            super::project_mls_message(&message.payload)
                .unwrap()
                .source_epoch
                .unwrap(),
        );
    }
    assert!(advance(&mut slot, Default::default()).unwrap().is_none());
    assert!(replay_state(&storage, &group_id) == before);
    // Restore writes change the backend generation even when the restored
    // bytes equal the live state. Reuse must be conservative here too.
    storage
        .create_group_state_snapshot(&group_id, "same-state")
        .unwrap();
    storage
        .rollback_group_state_to_snapshot(&group_id, "same-state")
        .unwrap();
    storage
        .release_group_snapshot(&group_id, "same-state")
        .unwrap();
    assert!(advance(&mut slot, Default::default()).unwrap().is_none());
    PANIC_AFTER_REPLAY.set(true);
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| advance(
            &mut slot,
            Default::default()
        )))
        .is_err()
    );
    assert!(slot.is_none(), "unwound scratch work must be discarded");
    assert!(replay_state(&storage, &group_id) == before);
    assert!(advance(&mut slot, Default::default()).unwrap().is_none());
    drop(slot.take()); // cancellation/restart loses only scratch progress
    let actual = (0..64)
        .find_map(|_| {
            let result = advance(&mut slot, Default::default()).unwrap();
            assert!(replay_state(&storage, &group_id) == before);
            result
        })
        .expect("eventually completes after restart");
    let expected = super::canonicalize_stored_openmls_messages_with_profile_policy(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        state.clone(),
        vec![],
        super::CanonicalizationPolicy::default(),
        100_000,
        Default::default(),
    )
    .unwrap();
    assert!(actual == expected);
    let options = super::StoredCanonicalizationOptions {
        replay_probe_budget_override: Some(2),
        ..Default::default()
    };
    assert!(advance(&mut slot, options.clone()).unwrap().is_none());
    assert!(advance(&mut slot, options.clone()).unwrap().is_none());
    assert!(matches!(
        advance(&mut slot, options),
        Err(super::OpenMlsProjectionError::ReplayBudgetExceeded)
    ));
    assert!(slot.is_none());
    assert!(replay_state(&storage, &group_id) == before);
    assert!(advance(&mut slot, Default::default()).unwrap().is_none());
    storage
        .release_group_snapshot(&group_id, &super::retained_anchor_snapshot_name(1))
        .unwrap();
    let unavailable = advance(&mut slot, Default::default())
        .unwrap()
        .expect("missing anchor has a complete verdict");
    assert!(
        unavailable
            .errors
            .contains(&super::CanonicalizationError::MissingRetainedAnchor)
    );
    assert!(unavailable.selected_branch_id.is_none());
}

#[test]
#[ignore = "isolated encrypted candidate reconstruction measurement; --nocapture"]
fn candidate_reconstruction_measurement() {
    for size in [10, 20, 50] {
        for (width, depth) in [(10, 1), (1, 8), (8, 4)] {
            let (_root, storage, group_id, messages) =
                encrypted_replay_graph_fixture(size, width, depth);
            for message in &messages {
                let epoch = super::project_mls_message(&message.payload)
                    .unwrap()
                    .source_epoch
                    .unwrap();
                admit_rival(&storage, &group_id, message, epoch);
            }
            let before = replay_state(&storage, &group_id);
            let inputs = super::seed_stored_openmls_graph_inputs(
                &storage,
                &crate::snapshot_guard::Rewinds::default(),
                &group_id,
                0,
                None,
            )
            .unwrap();
            let mut budget = super::ReplayBudget::for_pass(messages.len(), 64);
            let start = std::time::Instant::now();
            let result = super::build_stored_openmls_candidate_paths(
                &storage,
                &crate::snapshot_guard::Rewinds::default(),
                &group_id,
                inputs.commit_messages.clone(),
                &inputs.pending_messages,
                inputs.replay_start_epoch,
                &inputs.own_commits,
                ReplayProfilePolicy::default(),
                &mut budget,
            )
            .unwrap();
            let elapsed = start.elapsed().as_micros();
            assert_eq!(result.candidate_paths.len(), width);
            assert!(
                result
                    .materialized
                    .iter()
                    .all(|c| c.tip_epoch == 1 + depth as u64)
            );
            assert!(replay_state(&storage, &group_id) == before);
            let mut durations = budget
                .probe_measurements
                .iter()
                .map(|(_, us)| *us)
                .collect::<Vec<_>>();
            durations.sort();
            let mut search = super::resumable::CandidateSearch::new(
                inputs.commit_messages,
                &inputs.pending_messages,
                inputs.replay_start_epoch,
            )
            .unwrap();
            let mut sliced_budget = super::ReplayBudget::for_pass(messages.len(), 64);
            let clock = crate::SystemMonotonicClock::default();
            let sliced_start = std::time::Instant::now();
            let mut slice_times = Vec::new();
            loop {
                let start = std::time::Instant::now();
                let complete = search
                    .advance(
                        &storage,
                        &crate::snapshot_guard::Rewinds::default(),
                        &group_id,
                        &inputs.own_commits,
                        ReplayProfilePolicy::default(),
                        &mut sliced_budget,
                        &mut super::ReplaySlice::new(
                            &clock,
                            clock.elapsed() + Duration::from_millis(500),
                            32,
                        ),
                    )
                    .unwrap();
                slice_times.push(start.elapsed().as_micros());
                assert!(replay_state(&storage, &group_id) == before);
                if complete {
                    break;
                }
            }
            let sliced_total = sliced_start.elapsed().as_micros();
            assert!(search.finish() == result);
            assert_eq!(sliced_budget.consumed, budget.consumed);
            eprintln!(
                "sliced measurement: members={size} width={width} depth={depth} elapsed_us={sliced_total} slices={} max_slice_us={} probes={}",
                slice_times.len(),
                slice_times.iter().max().unwrap(),
                sliced_budget.consumed
            );
            eprintln!(
                "candidate measurement: members={size} width={width} depth={depth} elapsed_us={elapsed} probes={} replay_message_inputs={} median_probe_us={} max_probe_us={}",
                budget.consumed,
                budget
                    .probe_measurements
                    .iter()
                    .map(|(n, _)| n)
                    .sum::<usize>(),
                durations[durations.len() / 2],
                durations.last().unwrap()
            );
        }
    }
}

#[test]
fn replay_transaction_preserves_results_and_restores_after_error_and_panic() {
    use cgka_traits::storage::{OutboundIntentStorage, QueuedOutboundIntent};
    let (_root, storage, group_id, rivals) = encrypted_replay_fixture(4);
    admit_rival(&storage, &group_id, &rivals[0], 1);
    let queued = QueuedOutboundIntent {
        id: MessageId::new(b"retained-replay-work".to_vec()),
        group_id: group_id.clone(),
        intent: SendIntent::AppMessage {
            expected_epoch: None,
            only_to_members: None,
            group_id: group_id.clone(),
            payload: b"retained".to_vec(),
        },
        created_at_ms: 1,
        reissue_attempts: 0,
    };
    storage.put_queued_outbound_intent(&queued).unwrap();
    let before = replay_state(&storage, &group_id);
    let ledger = storage.list_messages(&group_id, EpochId(0)).unwrap();
    let own = super::PrevalidatedOwnCommits::default();
    let check = || {
        assert!(
            replay_state(&storage, &group_id) == before,
            "live MLS/group/snapshots changed"
        );
        assert!(
            storage.list_messages(&group_id, EpochId(0)).unwrap() == ledger,
            "input ledger changed"
        );
        assert!(
            storage.list_queued_outbound_intents(&group_id).unwrap() == vec![queued.clone()],
            "queued work changed"
        );
    };
    // The exported materializer also accepts direct Rust callers; engine
    // graph construction itself never emits an empty candidate path.
    assert!(matches!(
        super::materialize_openmls_candidate_paths(
            &storage,
            &group_id,
            &[super::OpenMlsCandidatePath {
                branch_id: "empty-public-candidate".into(),
                messages: vec![],
            }],
        ),
        Err(super::OpenMlsProjectionError::EmptyCandidatePath(id))
            if id == "empty-public-candidate"
    ));
    check();
    for rival in &rivals {
        let messages = std::slice::from_ref(rival);
        let previous = super::replay_openmls_messages_probe(
            &storage,
            &group_id,
            messages,
            &own,
            ReplayProfilePolicy::default(),
        )
        .unwrap();
        let changed = super::replay_openmls_messages_prevalidated_output(
            &storage,
            &crate::snapshot_guard::Rewinds::default(),
            &group_id,
            messages,
            &own,
            ReplayProfilePolicy::default(),
        )
        .unwrap();
        assert!(
            previous == changed,
            "transaction changed replay observations"
        );
        assert_eq!(changed.final_epoch, 2);
        check();
    }
    // A valid commit mutates MLS storage before the invalid suffix errors.
    let mut invalid = rivals[0].clone();
    invalid.payload = vec![0xff];
    let messages = [rivals[0].clone(), invalid];
    assert!(matches!(
        super::replay_openmls_messages_prevalidated_output(
            &storage,
            &crate::snapshot_guard::Rewinds::default(),
            &group_id,
            &messages,
            &own,
            ReplayProfilePolicy::default()
        ),
        Err(super::OpenMlsProjectionError::Decode(_))
    ));
    check();
    // A nested caller may catch a probe error and continue its own transaction.
    storage
        .with_transaction(|_| -> Result<(), super::OpenMlsProjectionError> {
            assert!(matches!(
                super::replay_openmls_messages_prevalidated_output(
                    &storage,
                    &crate::snapshot_guard::Rewinds::default(),
                    &group_id,
                    &messages,
                    &own,
                    ReplayProfilePolicy::default()
                ),
                Err(super::OpenMlsProjectionError::Decode(_))
            ));
            check();
            Ok(())
        })
        .unwrap();
    let check_caught_panic = || {
        PANIC_AFTER_REPLAY.set(true);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            super::replay_openmls_messages_prevalidated_output(
                &storage,
                &crate::snapshot_guard::Rewinds::default(),
                &group_id,
                &rivals[..1],
                &own,
                ReplayProfilePolicy::default(),
            )
        }));
        assert!(panic.is_err());
        check();
    };
    check_caught_panic();
    // Inside a caller's transaction the window's savepoint undoes a panic
    // the caller catches before it commits its outer work.
    storage
        .with_transaction(|_| -> Result<(), super::OpenMlsProjectionError> {
            check_caught_panic();
            Ok(())
        })
        .unwrap();
    check();
    // A fresh successful call proves transaction ownership was released.
    super::replay_openmls_messages_prevalidated_output(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        &rivals[..1],
        &own,
        ReplayProfilePolicy::default(),
    )
    .unwrap();
    check();
}

#[test]
#[ignore = "paired encrypted WAL/FULL replay measurement; --nocapture"]
fn replay_transaction_measurement() {
    let (_root, storage, group_id, rivals) = encrypted_replay_fixture(20);
    let before = replay_state(&storage, &group_id);
    let own = super::PrevalidatedOwnCommits::default();
    let mut elapsed = [Vec::new(), Vec::new()];
    for round in 0..8 {
        for batched in if round % 2 == 0 {
            [false, true]
        } else {
            [true, false]
        } {
            let start = std::time::Instant::now();
            for rival in &rivals {
                let output = if batched {
                    super::replay_openmls_messages_prevalidated_output(
                        &storage,
                        &crate::snapshot_guard::Rewinds::default(),
                        &group_id,
                        std::slice::from_ref(rival),
                        &own,
                        ReplayProfilePolicy::default(),
                    )
                } else {
                    super::replay_openmls_messages_probe(
                        &storage,
                        &group_id,
                        std::slice::from_ref(rival),
                        &own,
                        ReplayProfilePolicy::default(),
                    )
                }
                .unwrap();
                assert_eq!(output.final_epoch, 2);
            }
            elapsed[usize::from(batched)].push(start.elapsed().as_micros());
            assert!(replay_state(&storage, &group_id) == before);
        }
    }
    eprintln!(
        "replay measurement: members=20 probes_per_sample=3 unbatched_us={:?} batched_us={:?}",
        elapsed[0], elapsed[1]
    );
}

// --- The halts -----------------------------------------------------------

fn confirmed_update(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
) -> TransportMessage {
    let SendResult::GroupEvolution { msg, pending, .. } = engine
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("expected self-update")
    };
    engine.confirm_published(pending).unwrap();
    msg
}

#[test]
fn own_checkpoint_apply_parity() {
    let (mut alice, storage) = build_client(b"checkpoint-parity-alice");
    let (mut bob, peer) = build_client(b"checkpoint-parity-bob");
    let group_id = group_with(&mut alice, &mut [&mut bob]);
    let SendResult::GroupEvolution {
        msg: first,
        pending,
        ..
    } = alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("expected self-update")
    };
    let sent = storage.get_message(&first.id).unwrap();
    assert_eq!(sent.state, MessageState::Sent);
    let StoredMessagePayload::SignedOpenMlsWire {
        exact_message: sent_exact,
        openmls_message: sent_wire,
        stamp: None,
        own_application_stamp: None,
    } = StoredMessagePayload::decode(&sent.payload).unwrap()
    else {
        panic!("a new self-update must retain its signed carrier before confirm")
    };
    assert_eq!(sent_exact, first);
    let expected_checkpoint = format!(
        "openmls-own-commit-v1-{}",
        hex::encode(Sha256::digest(&sent_wire.payload))
    );
    alice.confirm_published(pending).unwrap();
    let (resulting_epoch, expected_authenticator) = {
        let native = MlsGroup::load(
            storage.mls_storage(),
            &openmls::group::GroupId::from_slice(group_id.as_slice()),
        )
        .unwrap()
        .unwrap();
        (
            EpochId(native.epoch().as_u64()),
            hex::encode(native.epoch_authenticator().as_slice()),
        )
    };
    let confirmed = storage.get_message(&first.id).unwrap();
    assert_eq!(confirmed.state, MessageState::Processed);
    let StoredMessagePayload::SignedOpenMlsWire {
        exact_message,
        openmls_message,
        stamp: Some(stamp),
        own_application_stamp: None,
    } = StoredMessagePayload::decode(&confirmed.payload).unwrap()
    else {
        panic!("confirm must preserve SignedOpenMlsWire and add the native checkpoint stamp")
    };
    assert_eq!(exact_message, sent_exact);
    assert_eq!(openmls_message, sent_wire);
    assert_eq!(
        stamp.checkpoint_id.as_deref(),
        Some(expected_checkpoint.as_str())
    );
    assert_eq!(
        stamp.resulting_epoch_authenticator.as_deref(),
        Some(expected_authenticator.as_str())
    );
    assert!(
        storage
            .list_group_state_checkpoints(&group_id)
            .unwrap()
            .contains(&cgka_traits::storage::GroupStateCheckpointRef {
                id: expected_checkpoint,
                resulting_epoch
            })
    );
    adopt_branch(&peer, &group_id, &first);
    let payload = cgka_traits::app_event::MarmotAppEvent::new(
        hex::encode(bob.self_id().as_slice()),
        1_700_000_000,
        cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "before remote commit",
    )
    .encode()
    .unwrap();
    let SendResult::ApplicationMessage {
        msg: application, ..
    } = bob
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            expected_epoch: None,
            only_to_members: None,
            payload,
        })
        .unwrap()
    else {
        panic!("expected application")
    };
    admit_rival(&storage, &group_id, &application, 2);
    let remote = confirmed_update(&mut bob, &group_id);
    adopt_branch(&storage, &group_id, &remote);
    admit_rival(&storage, &group_id, &remote, 2);
    let mut remote_row = storage.get_message(&remote.id).unwrap();
    remote_row.state = MessageState::Processed;
    storage.put_message(&remote_row).unwrap();
    let last = confirmed_update(&mut alice, &group_id);
    adopt_branch(&peer, &group_id, &last);
    let expected = replay_state(&peer, &group_id).1;

    // A prior selection parked an own prefix. The later remote and own
    // commits are still canonical, so selection reconstructs all three.
    let mut first_row = storage.get_message(&first.id).unwrap();
    first_row.state = MessageState::ConvergenceDeferred;
    storage.put_message(&first_row).unwrap();
    let selected = super::canonicalize_stored_openmls_messages(
        &storage,
        &group_id,
        reconstruction_state(4),
        vec![],
        super::CanonicalizationPolicy::default(),
        100_000,
    )
    .unwrap();
    assert_eq!(
        selected.accepted_commits,
        [&first, &remote, &last].map(|message| hex::encode(message.id.as_slice()))
    );
    let observations = super::apply_openmls_canonicalization_result(
        &storage,
        &group_id,
        &selected,
        V1_MAX_REWIND_COMMITS,
        Timestamp(1),
    )
    .expect("an accepted own/remote/own branch must apply");
    assert_eq!(replay_state(&storage, &group_id).1, expected);
    assert!(
        observations.iter().any(|observation| matches!(
            observation,
            super::OpenMlsReplayObservation::ApplicationProcessed {
                message_id,
                retention,
                ..
            } if *message_id == hex::encode(application.id.as_slice())
                && *retention == Some(cgka_traits::app_event::AppMessageRetentionDecision::new(
                    1_700_000_000,
                    0,
                ))
        )),
        "checkpoint restores must preserve historical application observations and source retention"
    );
    for message in [&first, &remote, &last] {
        assert_eq!(
            storage.get_message(&message.id).unwrap().state,
            MessageState::Processed
        );
    }
}

#[test]
fn own_checkpoint_checks_parent() {
    let (mut alice, storage) = build_client(b"checkpoint-parent-alice");
    let (mut bob, peer) = build_client(b"checkpoint-parent-bob");
    let group_id = group_with(&mut alice, &mut [&mut bob]);
    let source_epoch = storage.get_group(&group_id).unwrap().epoch.0;
    let sibling = rival_commit(&peer, &bob.self_id(), &group_id);
    confirmed_update(&mut alice, &group_id);
    let next = confirmed_update(&mut alice, &group_id);
    let inputs = super::seed_stored_openmls_graph_inputs(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        source_epoch,
        None,
    )
    .unwrap();
    let mut selected = super::canonicalize_stored_openmls_messages(
        &storage,
        &group_id,
        reconstruction_state(source_epoch + 2),
        vec![],
        super::CanonicalizationPolicy::default(),
        100_000,
    )
    .unwrap();
    // Exercise a selected suffix against a different parent at the SAME
    // epoch: matching source epoch alone cannot authorize a checkpoint.
    selected.accepted_commits = vec![hex::encode(next.id.as_slice())];
    storage
        .rollback_group_state_keeping_live_records(
            &group_id,
            &super::retained_anchor_snapshot_name(source_epoch),
        )
        .unwrap();
    adopt_branch(&storage, &group_id, &sibling);
    let wrong_parent = replay_state(&storage, &group_id);
    let ledger = storage.list_messages(&group_id, EpochId(0)).unwrap();
    let replay = super::replay_openmls_messages_prevalidated_output(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        &[next],
        &inputs.own_commits,
        ReplayProfilePolicy::default(),
    );
    assert!(
        matches!(&replay, Err(super::OpenMlsProjectionError::Replay(reason))
            if reason.starts_with("authenticate own commit parent:")),
        "own checkpoint must authenticate its source parent: {replay:?}"
    );
    assert_eq!(replay_state(&storage, &group_id), wrong_parent);
    let applied = super::apply_openmls_canonicalization_result(
        &storage,
        &group_id,
        &selected,
        V1_MAX_REWIND_COMMITS,
        Timestamp(1),
    );
    assert!(
        matches!(&applied, Err(super::OpenMlsProjectionError::Replay(reason))
            if reason.starts_with("authenticate own commit parent:")),
        "apply must reject the same wrong parent as selection: {applied:?}"
    );
    assert_eq!(replay_state(&storage, &group_id), wrong_parent);
    assert_eq!(
        storage.list_messages(&group_id, EpochId(0)).unwrap(),
        ledger
    );
}

enum RestorePath {
    Checkpoint,
    Sibling,
}

enum SenderLifecycle {
    Live,
    Reopen,
}

enum OutboundCapacity {
    Available,
    Full,
}

fn check_restored_tip(path: RestorePath, lifecycle: SenderLifecycle, capacity: OutboundCapacity) {
    let (mut alice, storage) = build_client(b"restored-tip-alice");
    let (mut bob, peer) = build_client(b"restored-tip-bob");
    let group_id = group_with(&mut alice, &mut [&mut bob]);
    let source_epoch = storage.get_group(&group_id).unwrap().epoch.0;
    let other = rival_commit(&peer, &bob.self_id(), &group_id);
    let commit = confirmed_update(&mut alice, &group_id);
    adopt_branch(&peer, &group_id, &commit);
    bob.hydrate_all_stored_groups().unwrap();
    let expected = replay_state(&peer, &group_id).1;
    let author = hex::encode(alice.self_id().as_slice());
    let app_payload = |content: &str| {
        cgka_traits::app_event::MarmotAppEvent::new(
            author.clone(),
            1_700_000_000,
            cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
            vec![],
            content,
        )
        .encode()
        .unwrap()
    };
    for content in ["before replay one", "before replay two"] {
        let SendResult::ApplicationMessage { msg, .. } = alice
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                expected_epoch: None,
                only_to_members: None,
                payload: app_payload(content),
            })
            .unwrap()
        else {
            panic!("expected application before replay")
        };
        assert!(matches!(
            bob.ingest(msg).unwrap(),
            cgka_traits::ingest::IngestOutcome::Processed
        ));
    }
    bob.drain_events();
    if matches!(path, RestorePath::Sibling) {
        storage
            .rollback_group_state_keeping_live_records(
                &group_id,
                &super::retained_anchor_snapshot_name(source_epoch),
            )
            .unwrap();
        adopt_branch(&storage, &group_id, &other);
        assert_ne!(replay_state(&storage, &group_id).1, expected);
    }
    storage
        .update_message_state(&commit.id, MessageState::ConvergenceDeferred)
        .unwrap();
    let selected = super::canonicalize_stored_openmls_messages(
        &storage,
        &group_id,
        reconstruction_state(source_epoch + 1),
        vec![],
        super::CanonicalizationPolicy::default(),
        100_000,
    )
    .unwrap();
    assert_eq!(
        selected.accepted_commits,
        vec![hex::encode(commit.id.as_slice())]
    );
    let applied_at = Timestamp(1_700_000_000);
    super::apply_openmls_canonicalization_result(
        &storage,
        &group_id,
        &selected,
        V1_MAX_REWIND_COMMITS,
        applied_at,
    )
    .unwrap();
    assert_eq!(replay_state(&storage, &group_id).1, expected);
    // A scheduler's ordinary completion/failure must not release the durable
    // cryptographic gate for an epoch whose ratchet was restored.
    let maintenance = storage.maintenance_storage().unwrap();
    let obligations = maintenance
        .list_maintenance_obligations_for_group(&group_id)
        .unwrap();
    assert_eq!(obligations.len(), 1);
    let mut completed = obligations.into_iter().next().unwrap();
    assert_eq!(
        completed.created_at, applied_at,
        "the rotation is dated by the apply's caller, not by the system clock"
    );
    completed.phase = cgka_traits::maintenance::MaintenancePhase::Complete;
    maintenance.put_maintenance_obligation(&completed).unwrap();
    storage
        .update_message_state(&commit.id, MessageState::ConvergenceDeferred)
        .unwrap();
    super::apply_openmls_canonicalization_result(
        &storage,
        &group_id,
        &selected,
        V1_MAX_REWIND_COMMITS,
        Timestamp(applied_at.0 + 60),
    )
    .unwrap();
    assert_eq!(
        maintenance.maintenance_obligation(&completed.id).unwrap(),
        Some(completed.clone()),
        "another restore must not replace or erase established durable ownership"
    );
    if matches!(lifecycle, SenderLifecycle::Reopen) {
        drop(alice);
        alice = build_client_with_storage(b"restored-tip-alice", storage.clone());
        alice.hydrate_all_stored_groups().unwrap();
    }
    let payload = app_payload("after replay");
    if matches!(capacity, OutboundCapacity::Available) {
        let pin = alice.epoch_pin(&group_id).unwrap();
        assert_eq!(pin.epoch, EpochId(source_epoch + 1));
        let pinned = alice.send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            expected_epoch: Some(pin),
            only_to_members: None,
            payload: payload.clone(),
        });
        assert!(matches!(
            pinned,
            Err(cgka_traits::error::EngineError::AppMessageEpochUnsettled { .. })
        ));
        assert!(
            alice.epoch_manager.state(&group_id).unwrap().is_stable(),
            "a refused pinned send must not strand a staged rotation"
        );
        assert!(alice.drain_auto_publish().is_empty());
    }
    if matches!(capacity, OutboundCapacity::Full) {
        for index in 0..crate::message_processor::MAX_QUEUED_OUTBOUND_INTENTS_PER_GROUP {
            let queued_payload = if index == 0 {
                payload.clone()
            } else {
                app_payload(&format!("queued {index}"))
            };
            alice
                .queue_app_message(group_id.clone(), queued_payload)
                .unwrap();
        }
    }
    let sent = alice.send(SendIntent::AppMessage {
        group_id: group_id.clone(),
        expected_epoch: None,
        only_to_members: None,
        payload: payload.clone(),
    });
    match capacity {
        OutboundCapacity::Available => assert!(matches!(sent.unwrap(), SendResult::Queued { .. })),
        OutboundCapacity::Full => assert!(matches!(
            sent,
            Err(cgka_traits::error::EngineError::QueuedOutboundAtCapacity { .. })
        )),
    }
    let now = alice.convergence_now_ms();
    assert!(
        alice
            .converge_and_drain_queued_outbound_intents(&group_id, now)
            .unwrap()
            .is_empty()
    );
    let mut publications = alice.drain_auto_publish();
    assert_eq!(
        publications.len(),
        1,
        "rotation owns its own slot even with a full outbound queue"
    );
    assert!(
        !storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty()
    );
    let mut rotation = publications.remove(0);
    assert_eq!(
        replay_state(&storage, &group_id).1,
        expected,
        "staging must not merge before ACK"
    );
    if matches!(lifecycle, SenderLifecycle::Reopen) {
        alice.publish_failed(rotation.pending).unwrap();
        drop(alice);
        alice = build_client_with_storage(b"restored-tip-alice", storage.clone());
        alice.hydrate_all_stored_groups().unwrap();
        drop(bob);
        bob = build_client_with_storage(b"restored-tip-bob", peer.clone());
        bob.hydrate_all_stored_groups().unwrap();
        let now = alice.convergence_now_ms();
        assert!(
            alice
                .converge_and_drain_queued_outbound_intents(&group_id, now)
                .unwrap()
                .is_empty()
        );
        let mut retried = alice.drain_auto_publish();
        assert_eq!(
            retried.len(),
            1,
            "failed publication and reopen retain the rotation obligation"
        );
        rotation = retried.remove(0);
        assert_eq!(replay_state(&storage, &group_id).1, expected);
    }
    alice.confirm_published(rotation.pending).unwrap();
    assert!(matches!(
        bob.ingest(rotation.msg).unwrap(),
        cgka_traits::ingest::IngestOutcome::Buffered { .. }
    ));
    bob.converge_stored_openmls_messages_at(&group_id, u64::MAX)
        .unwrap();
    let now = alice.convergence_now_ms();
    let drained = alice
        .converge_and_drain_queued_outbound_intents(&group_id, now)
        .unwrap();
    let expected_count = match capacity {
        OutboundCapacity::Available => 1,
        OutboundCapacity::Full => crate::message_processor::MAX_QUEUED_OUTBOUND_INTENTS_PER_GROUP,
    };
    assert_eq!(drained.len(), expected_count);
    for result in drained {
        let SendResult::ApplicationMessage {
            msg,
            source_epoch: sent_epoch,
            ..
        } = result
        else {
            panic!("queued application must drain only after rotation confirmation");
        };
        assert_eq!(sent_epoch, EpochId(source_epoch + 2));
        let (_, intent_id) = alice
            .regenerated_queued_intent_for_message(&msg.id)
            .unwrap();
        assert!(matches!(
            bob.ingest(msg).unwrap(),
            cgka_traits::ingest::IngestOutcome::Processed
        ));
        alice.confirm_regenerated_queued_intent(&intent_id).unwrap();
    }
    assert!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty()
    );
    assert!(
        bob.drain_events().iter().any(|event| matches!(
            event, cgka_traits::engine::GroupEvent::MessageReceived { payload: received, .. }
                if *received == payload
        )),
        "restoring a used own checkpoint must not reuse an application sender generation"
    );

    // Ordinary traffic at the new tip must not install another replay gate or
    // force one self-update per message. Exercise both directions while live.
    let peer_payload = cgka_traits::app_event::MarmotAppEvent::new(
        hex::encode(bob.self_id().as_slice()),
        1_700_000_000,
        cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "ordinary peer traffic",
    )
    .encode()
    .unwrap();
    let SendResult::ApplicationMessage { msg, .. } = bob
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            expected_epoch: None,
            only_to_members: None,
            payload: peer_payload,
        })
        .unwrap()
    else {
        panic!("peer traffic must not require another rotation")
    };
    assert!(matches!(
        alice.ingest(msg).unwrap(),
        cgka_traits::ingest::IngestOutcome::Processed
    ));
    let unchanged = super::canonicalize_stored_openmls_messages(
        &storage,
        &group_id,
        reconstruction_state(source_epoch + 2),
        vec![],
        super::CanonicalizationPolicy::default(),
        100_000,
    )
    .unwrap();
    super::apply_openmls_canonicalization_result(
        &storage,
        &group_id,
        &unchanged,
        V1_MAX_REWIND_COMMITS,
        Timestamp(1),
    )
    .unwrap();
    assert_eq!(
        maintenance
            .list_maintenance_obligations_for_group(&group_id)
            .unwrap()
            .len(),
        1,
        "already-applied own tip and ordinary traffic must not create another rotation marker"
    );
    let SendResult::ApplicationMessage { msg, .. } = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            expected_epoch: None,
            only_to_members: None,
            payload: app_payload("after ordinary peer traffic"),
        })
        .unwrap()
    else {
        panic!("ordinary traffic must not re-arm rotation")
    };
    assert!(matches!(
        bob.ingest(msg).unwrap(),
        cgka_traits::ingest::IngestOutcome::Processed
    ));
    assert!(alice.drain_auto_publish().is_empty());
    assert!(bob.drain_auto_publish().is_empty());
    assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(source_epoch + 2));

    if matches!(path, RestorePath::Checkpoint) && matches!(capacity, OutboundCapacity::Available) {
        let checkpoint = own_commit_checkpoint_id(&storage, &commit.id).unwrap();
        let mut unrelated = completed.clone();
        unrelated.id = MessageId::new(vec![9; 32]);
        maintenance.put_maintenance_obligation(&unrelated).unwrap();
        let mut wrong_length = completed.clone();
        let mut bytes = completed.id.as_slice().to_vec();
        bytes.push(0);
        wrong_length.id = MessageId::new(bytes);
        maintenance
            .put_maintenance_obligation(&wrong_length)
            .unwrap();
        for _ in 0..V1_MAX_REWIND_COMMITS - 1 {
            confirmed_update(&mut alice, &group_id);
        }
        assert!(
            maintenance
                .maintenance_obligation(&completed.id)
                .unwrap()
                .is_some(),
            "inclusive oldest retained epoch must keep its barrier"
        );
        assert!(
            storage
                .list_group_state_checkpoints(&group_id)
                .unwrap()
                .iter()
                .any(|entry| entry.id == checkpoint)
        );
        confirmed_update(&mut alice, &group_id);
        assert!(
            !storage
                .list_group_state_checkpoints(&group_id)
                .unwrap()
                .iter()
                .any(|entry| entry.id == checkpoint)
        );
        assert!(
            maintenance
                .maintenance_obligation(&completed.id)
                .unwrap()
                .is_none(),
            "barrier retires only after its epoch leaves the existing checkpoint horizon"
        );
        assert!(
            maintenance
                .maintenance_obligation(&unrelated.id)
                .unwrap()
                .is_some()
        );
        assert!(
            maintenance
                .maintenance_obligation(&wrong_length.id)
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn own_tip_send_after_replay() {
    check_restored_tip(
        RestorePath::Checkpoint,
        SenderLifecycle::Live,
        OutboundCapacity::Available,
    );
}

#[test]
fn own_tip_reorg_send_reopen() {
    check_restored_tip(
        RestorePath::Sibling,
        SenderLifecycle::Reopen,
        OutboundCapacity::Available,
    );
}

#[test]
fn own_tip_full_outbound_queue() {
    check_restored_tip(
        RestorePath::Checkpoint,
        SenderLifecycle::Live,
        OutboundCapacity::Full,
    );
}

#[test]
fn own_private_checkpoint_refused() {
    use openmls::group::{MlsGroupJoinConfig, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY};

    let (mut alice, storage) = build_client(b"checkpoint-private-alice");
    let (mut bob, _) = build_client(b"checkpoint-private-bob");
    let group_id = group_with(&mut alice, &mut [&mut bob]);
    let source_epoch = storage.get_group(&group_id).unwrap().epoch.0;
    let mut selected = super::canonicalize_stored_openmls_messages(
        &storage,
        &group_id,
        reconstruction_state(source_epoch),
        vec![],
        super::CanonicalizationPolicy::default(),
        100_000,
    )
    .unwrap();
    let mls_id = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls = MlsGroup::load(storage.mls_storage(), &mls_id)
        .unwrap()
        .unwrap();
    let config = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(crate::DEFAULT_MAX_PAST_EPOCHS)
        .use_ratchet_tree_extension(true)
        .sender_ratchet_configuration(
            *crate::join_config(crate::DEFAULT_MAX_PAST_EPOCHS).sender_ratchet_configuration(),
        )
        .build();
    mls.set_configuration(storage.mls_storage(), &config)
        .unwrap();
    let message = confirmed_update(&mut alice, &group_id);
    assert!(matches!(
        MlsMessageIn::tls_deserialize_exact(message.payload.as_slice())
            .unwrap()
            .extract(),
        openmls::prelude::MlsMessageBodyIn::PrivateMessage(_)
    ));
    storage
        .update_message_state(&message.id, MessageState::ConvergenceDeferred)
        .unwrap();
    let inputs = super::seed_stored_openmls_graph_inputs(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        source_epoch,
        None,
    )
    .unwrap();
    selected.accepted_commits = vec![hex::encode(message.id.as_slice())];
    selected.selected_tip = Some(source_epoch + 1);
    selected.selected_fork_epoch = Some(source_epoch);
    storage
        .rollback_group_state_keeping_live_records(
            &group_id,
            &super::retained_anchor_snapshot_name(source_epoch),
        )
        .unwrap();
    let before = replay_state(&storage, &group_id);
    let ledger = storage.list_messages(&group_id, EpochId(0)).unwrap();

    // A genuine locally confirmed ciphertext is still not authenticated by
    // OpenMLS's OwnPrivateMessage classification. Neither replay seam may
    // turn that classification into permission to restore a checkpoint.
    let replay = super::replay_openmls_messages_prevalidated_output(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        &[message],
        &inputs.own_commits,
        ReplayProfilePolicy::default(),
    );
    assert!(matches!(
        replay,
        Err(super::OpenMlsProjectionError::Replay(reason))
            if reason == "own checkpoint requires an authenticated public commit"
    ));
    assert_eq!(replay_state(&storage, &group_id), before);
    let apply = super::apply_openmls_canonicalization_result(
        &storage,
        &group_id,
        &selected,
        V1_MAX_REWIND_COMMITS,
        Timestamp(1),
    );
    assert!(matches!(
        apply,
        Err(super::OpenMlsProjectionError::Replay(reason))
            if reason == "own checkpoint requires an authenticated public commit"
    ));
    assert_eq!(replay_state(&storage, &group_id), before);
    assert_eq!(
        storage.list_messages(&group_id, EpochId(0)).unwrap(),
        ledger
    );
}

#[test]
fn own_pathless_replay() {
    let (mut alice, storage) = build_client(b"checkpoint-pathless-alice");
    let (mut bob, peer) = build_client(b"checkpoint-pathless-bob");
    let (mut carol, _) = build_client(b"checkpoint-pathless-carol");
    let group_id = group_with(&mut alice, &mut [&mut bob]);
    let source_epoch = storage.get_group(&group_id).unwrap().epoch.0;
    let key_package = carol.fresh_key_package().unwrap();
    let openmls::prelude::MlsMessageBodyIn::KeyPackage(key_package) =
        MlsMessageIn::tls_deserialize_exact(key_package.bytes())
            .unwrap()
            .extract()
    else {
        panic!("expected KeyPackage");
    };
    let crypto = new_crypto();
    let key_package = key_package
        .validate(&crypto, openmls::prelude::ProtocolVersion::Mls10)
        .unwrap();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mls_id = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls = MlsGroup::load(provider.storage(), &mls_id)
        .unwrap()
        .unwrap();
    let binding = storage
        .account_device_signer(&alice.self_id())
        .unwrap()
        .unwrap();
    let signer = SignatureKeyPair::read(
        storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    let (commit, _, _) = mls
        .add_members_without_update(&provider, &signer, &[key_package])
        .unwrap();
    let staged = mls.pending_commit().unwrap();
    assert!(
        staged.update_path_leaf_node().is_none(),
        "fixture must exercise a pathless commit"
    );
    let mut stamp = super::own_commit_stamp(&mls, staged, alice.self_id()).unwrap();
    let message = transport_message(
        &commit.tls_serialize_detached().unwrap(),
        TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    );
    assert!(matches!(
        MlsMessageIn::tls_deserialize_exact(message.payload.as_slice())
            .unwrap()
            .extract(),
        openmls::prelude::MlsMessageBodyIn::PublicMessage(_)
    ));
    admit_rival(&storage, &group_id, &message, source_epoch);
    stamp.checkpoint_id = Some(own_commit_checkpoint_id(&storage, &message.id).unwrap());
    mls.merge_pending_commit(&provider).unwrap();
    stamp.resulting_epoch_authenticator =
        Some(super::own_commit_post_merge_epoch_authenticator(&mls));
    let mut group = storage.get_group(&group_id).unwrap();
    group.epoch = EpochId(source_epoch + 1);
    group.members = crate::group_lifecycle::marmot_members(&mls);
    storage.put_group(&group).unwrap();
    storage
        .create_group_state_checkpoint(
            &group_id,
            &cgka_traits::storage::GroupStateCheckpointRef {
                id: stamp.checkpoint_id.clone().unwrap(),
                resulting_epoch: EpochId(source_epoch + 1),
            },
        )
        .unwrap();
    super::stamp_processed_own_commit_record(&storage, &message.id, Some(stamp)).unwrap();
    storage
        .update_message_state(&message.id, MessageState::ConvergenceDeferred)
        .unwrap();
    adopt_branch(&peer, &group_id, &message);
    let peer_members = peer.get_group(&group_id).unwrap().members;
    assert_eq!(peer_members.len(), 3);
    assert!(
        peer_members
            .iter()
            .any(|member| member.id == carol.self_id())
    );
    let expected = replay_state(&peer, &group_id).1;

    let selected = super::canonicalize_stored_openmls_messages(
        &storage,
        &group_id,
        reconstruction_state(source_epoch + 1),
        vec![],
        super::CanonicalizationPolicy::default(),
        100_000,
    )
    .unwrap();
    assert_eq!(
        selected.accepted_commits,
        vec![hex::encode(message.id.as_slice())]
    );
    super::apply_openmls_canonicalization_result(
        &storage,
        &group_id,
        &selected,
        V1_MAX_REWIND_COMMITS,
        Timestamp(1),
    )
    .expect("authenticated pathless own commit must apply through its checkpoint");
    assert_eq!(replay_state(&storage, &group_id).1, expected);
    assert_eq!(
        storage.get_message(&message.id).unwrap().state,
        MessageState::Processed
    );
    assert_eq!(storage.get_group(&group_id).unwrap().members, peer_members);
}

#[test]
fn a_lost_own_commit_checkpoint_halts_enumeration_and_keeps_the_fork() {
    let (mut alice, alice_storage) = build_client(b"peel-halt-alice");
    let (mut bob, bob_storage) = build_client(b"peel-halt-bob");
    let group_id = group_with(&mut alice, &mut [&mut bob]);

    // Keep an authentic unresolved epoch-1 rival below the retained anchor.
    // Losing a later own checkpoint must not discard this independent verdict.
    let stale = rival_commit(&bob_storage, &member_id(b"peel-halt-bob"), &group_id);
    let first = match alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).unwrap();
            msg
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    adopt_branch(&bob_storage, &group_id, &first);
    // Move far enough that epoch 1 is below the actual pinned horizon,
    // while both devices still share the source state of the later fork.
    let fork_epoch = V1_MAX_REWIND_COMMITS + 1;
    for _ in 2..fork_epoch {
        let SendResult::GroupEvolution { msg, pending, .. } = alice
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution")
        };
        alice.confirm_published(pending).unwrap();
        adopt_branch(&bob_storage, &group_id, &msg);
    }
    assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(fork_epoch));
    let tip_epoch = fork_epoch + 1;
    assert_eq!(tip_epoch - V1_MAX_REWIND_COMMITS, 2);

    // Alice advances from the shared source; Bob forks from that same epoch.
    let own_commit = match alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).unwrap();
            msg
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(tip_epoch));
    let rival = rival_commit(&bob_storage, &member_id(b"peel-halt-bob"), &group_id);
    admit_rival(&alice_storage, &group_id, &rival, fork_epoch);
    admit_rival(&alice_storage, &group_id, &stale, 1);

    // Control: with the checkpoint in place both branches materialize, so
    // the halt below is what empties the contexts — not a graph that never
    // had two branches to enumerate.
    let enumerated = peel(&alice_storage, &group_id, V1_MAX_REWIND_COMMITS);
    assert!(enumerated.contested);
    assert_eq!(
        enumerated.contexts.len(),
        2,
        "the in-horizon fork offers both branch contexts"
    );
    assert!(
        enumerated
            .contexts
            .iter()
            .all(|context| context.tip_epoch == tip_epoch)
    );

    let mut selected = super::canonicalize_stored_openmls_messages(
        &alice_storage,
        &group_id,
        super::CanonicalizationState {
            retained_anchor_epoch: 2,
            ..reconstruction_state(tip_epoch)
        },
        vec![],
        super::CanonicalizationPolicy::default(),
        100_000,
    )
    .unwrap();
    // Selection may prefer either sibling. Exercise applying the own branch
    // after its checkpoint disappears between selection and application.
    selected.accepted_commits = vec![hex::encode(own_commit.id.as_slice())];
    selected.selected_tip = Some(tip_epoch);
    selected.selected_fork_epoch = Some(fork_epoch);
    alice_storage
        .update_message_state(&own_commit.id, MessageState::ConvergenceDeferred)
        .unwrap();

    // MLS cannot replay this device's own path-bearing commit from the
    // public wire echo, so losing its post-merge checkpoint costs
    // enumeration the branch it is standing on.
    let checkpoint = own_commit_checkpoint_id(&alice_storage, &own_commit.id).unwrap();
    alice_storage
        .release_group_state_checkpoint(&group_id, &checkpoint)
        .unwrap();

    let halted = peel(&alice_storage, &group_id, V1_MAX_REWIND_COMMITS);
    assert!(
        halted.contexts.is_empty(),
        "a missing own-commit checkpoint must halt enumeration"
    );
    assert!(
        halted.contested,
        "the fork is in the stored graph, not in what enumeration managed to read"
    );
    let before = replay_state(&alice_storage, &group_id);
    let ledger = alice_storage.list_messages(&group_id, EpochId(0)).unwrap();
    let sliced = sliced_peel(&alice_storage, &group_id, V1_MAX_REWIND_COMMITS);
    assert!(sliced.contested && sliced.contexts.is_empty());
    assert_eq!(sliced.replay_probe_count, halted.replay_probe_count);
    for (now_ms, status) in [
        (0, super::ConvergenceStatus::Syncing),
        (100_000, super::ConvergenceStatus::Blocked),
    ] {
        let mut slot = None;
        let result = (0..64)
            .find_map(|_| {
                let result = super::canonicalize_stored_slice(
                    &alice_storage,
                    &crate::snapshot_guard::Rewinds::default(),
                    &group_id,
                    super::CanonicalizationState {
                        retained_anchor_epoch: 2,
                        ..reconstruction_state(tip_epoch)
                    },
                    vec![],
                    super::CanonicalizationPolicy::default(),
                    now_ms,
                    Default::default(),
                    1,
                    &mut slot,
                    &mut super::ReplaySlice::new(&StoppedClock, Duration::ZERO, 1),
                )
                .expect("missing checkpoint has a complete canonicalization verdict");
                assert_eq!(replay_state(&alice_storage, &group_id), before);
                assert_eq!(
                    alice_storage.list_messages(&group_id, EpochId(0)).unwrap(),
                    ledger
                );
                result
            })
            .expect("missing checkpoint must finish the sliced pass");
        assert_eq!(
            result.errors,
            vec![super::CanonicalizationError::MissingOwnCommitCheckpoint]
        );
        assert_eq!(result.convergence_status, status);
        assert_eq!(
            result
                .dropped_messages
                .iter()
                .filter(|drop| drop.message_id == hex::encode(stale.id.as_slice()))
                .cloned()
                .collect::<Vec<_>>(),
            vec![super::DroppedMessage {
                message_id: hex::encode(stale.id.as_slice()),
                kind: super::MessageKind::Commit,
                reason: super::DroppedMessageReason::BeyondAnchor,
                rejection_category: None,
            }],
            "missing-checkpoint halt lost the authenticated stale commit verdict"
        );
        assert!(result.selected_branch_id.is_none() && result.accepted_commits.is_empty());
        assert!(slot.is_none());
    }
    let applied = super::apply_openmls_canonicalization_result(
        &alice_storage,
        &group_id,
        &selected,
        V1_MAX_REWIND_COMMITS,
        Timestamp(1),
    );
    assert!(matches!(
        applied,
        Err(super::OpenMlsProjectionError::MissingOwnCommitCheckpoint)
    ));
    assert_eq!(replay_state(&alice_storage, &group_id), before);
    assert_eq!(
        alice_storage.list_messages(&group_id, EpochId(0)).unwrap(),
        ledger
    );
}

/// A same-epoch fork wide enough that probing it costs more replays than
/// the enumeration budget allows.
///
/// Every rival at the fork epoch becomes a frontier path, and every commit
/// at the next epoch is probed against every one of those paths: the budget
/// is linear in the commit count, the probes are its product.
const WIDTH: usize = 10;
const DEPTH: usize = 13;

/// `WIDTH * (1 + DEPTH)` probes against the smallest budget a legal rewind
/// allowance can produce. Held at compile time so that raising either
/// budget constant lands here, with the arithmetic in view, rather than as
/// a mystifying empty-context assertion.
const _: () = assert!(
    (WIDTH * (1 + DEPTH)) as u64
        > CANDIDATE_REPLAY_BUDGET_SLACK * (WIDTH + DEPTH) as u64 + CANDIDATE_REPLAY_BUDGET_FLOOR
);

#[test]
fn an_exhausted_replay_budget_halts_enumeration_and_keeps_the_fork() {
    let (mut alice, alice_storage) = build_client(b"peel-budget-alice");
    let (mut bob, bob_storage) = build_client(b"peel-budget-bob");
    let (mut carol, carol_storage) = build_client(b"peel-budget-carol");
    let group_id = group_with(&mut alice, &mut [&mut bob, &mut carol]);

    // Bob forks the epoch WIDTH ways. Alice never leaves epoch 1, so every
    // rival is a branch she has to enumerate.
    let bob_id = member_id(b"peel-budget-bob");
    let mut fork = Vec::new();
    for _ in 0..WIDTH {
        let commit = rival_commit(&bob_storage, &bob_id, &group_id);
        admit_rival(&alice_storage, &group_id, &commit, 1);
        fork.push(commit);
    }

    // Carol adopts one branch and commits on it DEPTH times. Those commits
    // are valid only on that branch, but enumeration cannot know that
    // without probing each of them against every branch.
    adopt_branch(&carol_storage, &group_id, &fork[0]);
    assert_eq!(
        carol_storage.get_group(&group_id).unwrap().epoch,
        EpochId(2)
    );
    let carol_id = member_id(b"peel-budget-carol");
    for _ in 0..DEPTH {
        let commit = rival_commit(&carol_storage, &carol_id, &group_id);
        admit_rival(&alice_storage, &group_id, &commit, 2);
    }

    // Control: the same graph under the production rewind allowance has
    // budget to spare, so it enumerates instead of halting.
    let enumerated = peel(&alice_storage, &group_id, V1_MAX_REWIND_COMMITS);
    assert!(enumerated.contested);
    assert!(
        enumerated.contexts.len() > 1,
        "a {WIDTH}-way fork offers a context per branch"
    );

    let halted = peel(&alice_storage, &group_id, 0);
    assert!(
        halted.contexts.is_empty(),
        "an exhausted replay budget must halt enumeration"
    );
    assert!(
        halted.contested,
        "the fork is in the stored graph, not in what enumeration managed to read"
    );
    let sliced = sliced_peel(&alice_storage, &group_id, 0);
    assert!(sliced.contested && sliced.contexts.is_empty());
    assert_eq!(
        sliced.replay_probe_count, halted.replay_probe_count,
        "yielding must not reset the cumulative replay budget"
    );
}

// --- The cap -------------------------------------------------------------

/// The epoch every device in these fixtures is standing on when the fork
/// happens, so a one-commit branch tips at `FORK_EPOCH + 1` and the
/// two-commit branch at `FORK_EPOCH + 2`.
const FORK_EPOCH: u64 = 1;

/// Wide enough that the surviving branches outnumber the cap: one rival per
/// width, minus the one Carol extends, plus her deeper branch.
const WIDE_FORK_WIDTH: usize = MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS + 2;

/// A fork wider than the cap, with one branch carried a commit deeper, as
/// stored by two devices that never left the fork epoch.
///
/// Bob forks [`WIDE_FORK_WIDTH`] ways and Carol adopts one rival and commits
/// on it, so each observer holds `WIDE_FORK_WIDTH - 1` one-commit branches
/// plus one two-commit branch. Both observers are given the same evidence,
/// which is what lets a peer comparison mean anything.
fn wide_fork_with_one_deep_branch() -> (GroupId, SqliteAccountStorage, SqliteAccountStorage) {
    let (mut alice, alice_storage) = build_client(b"peel-rank-alice");
    let (mut bob, bob_storage) = build_client(b"peel-rank-bob");
    let (mut carol, carol_storage) = build_client(b"peel-rank-carol");
    let (mut dave, dave_storage) = build_client(b"peel-rank-dave");
    let group_id = group_with(&mut alice, &mut [&mut bob, &mut carol, &mut dave]);

    let bob_id = member_id(b"peel-rank-bob");
    let mut fork = Vec::new();
    for _ in 0..WIDE_FORK_WIDTH {
        let commit = rival_commit(&bob_storage, &bob_id, &group_id);
        for observer in [&alice_storage, &dave_storage] {
            admit_rival(observer, &group_id, &commit, FORK_EPOCH);
        }
        fork.push(commit);
    }

    adopt_branch(&carol_storage, &group_id, &fork[0]);
    let deeper = rival_commit(&carol_storage, &member_id(b"peel-rank-carol"), &group_id);
    for observer in [&alice_storage, &dave_storage] {
        admit_rival(observer, &group_id, &deeper, FORK_EPOCH + 1);
    }

    (group_id, alice_storage, dave_storage)
}

fn branch_ids(survey: &CandidateBranchPeel) -> Vec<String> {
    survey
        .contexts
        .iter()
        .map(|context| context.branch_id.clone())
        .collect()
}

#[test]
fn a_fork_wider_than_the_cap_keeps_the_same_branches_on_every_peer() {
    let (group_id, alice_storage, dave_storage) = wide_fork_with_one_deep_branch();

    let alice = peel(&alice_storage, &group_id, V1_MAX_REWIND_COMMITS);
    let dave = peel(&dave_storage, &group_id, V1_MAX_REWIND_COMMITS);

    assert!(alice.contested && dave.contested);
    assert_eq!(
        alice.contexts.len(),
        MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS,
        "a graph offering more branches than the cap must fill it exactly"
    );
    assert_eq!(
        branch_ids(&alice),
        branch_ids(&dave),
        "the capped subset is content-derived, so peers holding the same \
         evidence must keep the same branches in the same order"
    );
    assert_eq!(
        alice.contexts.iter().map(|c| c.tip_epoch).max(),
        Some(FORK_EPOCH + 2),
        "a branch carried two commits deep holds traffic the one-commit \
         rivals cannot unseal, so filling the cap with rivals must not \
         evict it"
    );
}

/// mdk#2861: an evicted candidate offers no exporter context; readable
/// rivals still do, and neither complete nor sliced enumeration adopts it.
#[test]
fn an_evicted_candidate_is_silent_and_preserves_readable_rivals() {
    let (mut alice, alice_storage) = build_client(b"evicted-candidate-alice");
    let (mut bob, storage) = build_client(b"evicted-candidate-bob");
    let group_id = group_with(&mut alice, &mut [&mut bob]);
    let source_epoch = storage.get_group(&group_id).unwrap().epoch.0;
    let readable = rival_commit(&alice_storage, &alice.self_id(), &group_id);
    let SendResult::GroupEvolution {
        msg: removal,
        pending,
        ..
    } = alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob.self_id()],
        })
        .unwrap()
    else {
        panic!("expected removal commit");
    };
    alice.confirm_published(pending).unwrap();
    // Advance the observer on its own rival so enumeration must restore the
    // retained anchor as well as each candidate's temporary replay state.
    confirmed_update(&mut bob, &group_id);
    admit_rival(&storage, &group_id, &readable, source_epoch);
    admit_rival(&storage, &group_id, &removal, source_epoch);
    let before = replay_state(&storage, &group_id);
    let ledger = storage.list_messages(&group_id, EpochId(0)).unwrap();
    let expected = peel(&storage, &group_id, V1_MAX_REWIND_COMMITS);
    assert!(expected.contested, "eviction does not adjudicate the fork");
    assert_eq!(
        expected.contexts.len(),
        2,
        "both surviving rivals remain readable"
    );
    assert!(
        expected
            .contexts
            .iter()
            .all(|c| c.tip_epoch == source_epoch + 1)
    );
    assert!(replay_state(&storage, &group_id) == before);

    let mut slot = None;
    let mut slices = 0;
    let actual = loop {
        let output = super::candidate_peel_slice(
            &storage,
            &crate::snapshot_guard::Rewinds::default(),
            &group_id,
            0,
            V1_MAX_REWIND_COMMITS,
            ReplayProfilePolicy::default(),
            MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS,
            &mut slot,
            &mut super::ReplaySlice::new(&StoppedClock, Duration::MAX, 1),
        )
        .expect("an evicted candidate cannot fail a sliced survey");
        slices += 1;
        assert!(slices < 100, "candidate scan must finish across slices");
        assert!(replay_state(&storage, &group_id) == before);
        assert!(storage.list_messages(&group_id, EpochId(0)).unwrap() == ledger);
        if let Some(output) = output {
            break output;
        }
    };
    assert!(actual.contested);
    assert_eq!(branch_ids(&actual), branch_ids(&expected));
    for (actual, expected) in actual.contexts.iter().zip(&expected.contexts) {
        assert!(actual.context == expected.context);
    }
    assert!(slot.is_none());
}

#[test]
fn uncontested_peel_skips_replay_state_fingerprint() {
    let (_directory, storage, group_id, _) = encrypted_replay_graph_fixture(4, 1, 1);
    super::resumable::REPLAY_FINGERPRINT_READS.with(|reads| reads.set(0));
    let result = super::candidate_peel_slice(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        0,
        64,
        ReplayProfilePolicy::default(),
        8,
        &mut None,
        &mut super::ReplaySlice::unlimited(),
    )
    .unwrap()
    .unwrap();
    assert!(!result.contested);
    assert_eq!(
        super::resumable::REPLAY_FINGERPRINT_READS.with(|reads| reads.get()),
        0
    );
}

#[path = "candidate_replay/read_faults.rs"]
mod read_faults;

// These failure owners need the real encrypted native fork and an independent
// SQLCipher connection; their setup cost buys the actual backend boundary.
fn capture_fault_observer(root: &std::path::Path) -> rusqlite::Connection {
    let connection = rusqlite::Connection::open(root.join("observer.sqlite3")).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &storage_sqlite::SqlCipherKey::raw([0x73; 32]),
        storage_sqlite::SqlCipherHardening::live_cache(),
    )
    .unwrap();
    connection
}

fn capture_native_fingerprint(observer: &rusqlite::Connection) -> [u8; 32] {
    let mut statement = observer
        .prepare(
            "SELECT provider_version, label, storage_key, group_key, value
         FROM openmls_values ORDER BY provider_version, storage_key",
        )
        .unwrap();
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })
        .unwrap();
    let mut hash = Sha256::new();
    for row in rows {
        let bytes = serde_json::to_vec(&row.unwrap()).unwrap();
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    hash.finalize().into()
}

#[test]
fn candidate_context_capture_keeps_a_late_native_storage_error() {
    let (root, storage, group_id, messages) = encrypted_replay_graph_fixture(2, 2, 1);
    for message in &messages {
        admit_rival(&storage, &group_id, message, 1);
    }
    let inputs = super::seed_stored_openmls_graph_inputs(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        0,
        None,
    )
    .unwrap();
    let mut budget = super::ReplayBudget::for_pass(messages.len(), V1_MAX_REWIND_COMMITS);
    let paths = super::build_stored_openmls_candidate_paths(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        inputs.commit_messages,
        &inputs.pending_messages,
        inputs.replay_start_epoch,
        &inputs.own_commits,
        ReplayProfilePolicy::default(),
        &mut budget,
    )
    .unwrap();
    assert_eq!(paths.materialized.len(), 2);
    let path = &paths.candidate_paths[0];
    let pending = super::pending_proposal_messages(&inputs.pending_messages).unwrap();
    let before = replay_state(&storage, &group_id);
    let fingerprint = storage.group_replay_state_fingerprint(&group_id).unwrap();
    assert!(fingerprint.is_some());
    let ledger = storage.list_messages(&group_id, EpochId(0)).unwrap();
    let queued = storage.list_queued_outbound_intents(&group_id).unwrap();
    let observer = capture_fault_observer(root.path());
    let key =
        serde_json::to_vec(&openmls::group::GroupId::from_slice(group_id.as_slice())).unwrap();
    let (version, label, storage_key, context): (i64, Vec<u8>, Vec<u8>, Vec<u8>) = observer
        .query_row(
            "SELECT provider_version, label, storage_key, value FROM openmls_values
             WHERE CAST(label AS TEXT) = 'GroupContext' AND group_key = ?1",
            [&key],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    // The BFS above succeeded. Only its later capture replay sees this fault;
    // restoring the exact source context stays possible.
    observer
        .execute_batch(&format!(
            "CREATE TRIGGER fail_candidate_capture BEFORE INSERT ON openmls_values
         WHEN NEW.provider_version = {version}
          AND NEW.label = X'{}' AND NEW.storage_key = X'{}'
          AND NEW.value <> X'{}'
         BEGIN SELECT RAISE(ABORT, 'candidate-capture-storage-fault'); END;",
            hex::encode(label),
            hex::encode(storage_key),
            hex::encode(context),
        ))
        .unwrap();
    let consumed = budget.consumed;
    let failed = super::candidate_path_peel_context(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        path,
        &pending,
        &inputs.own_commits,
        ReplayProfilePolicy::default(),
        &mut budget,
    );
    assert!(
        matches!(&failed, Err(super::OpenMlsProjectionError::Storage(detail))
            if detail.contains("candidate-capture-storage-fault")),
        "a new capture storage failure must propagate after successful BFS"
    );
    assert_eq!(budget.consumed, consumed + 1);
    assert!(replay_state(&storage, &group_id) == before);
    assert_eq!(
        storage.group_replay_state_fingerprint(&group_id).unwrap(),
        fingerprint
    );
    assert!(storage.list_messages(&group_id, EpochId(0)).unwrap() == ledger);
    assert!(storage.list_queued_outbound_intents(&group_id).unwrap() == queued);
    observer
        .execute_batch("DROP TRIGGER fail_candidate_capture")
        .unwrap();
    let context = super::candidate_path_peel_context(
        &storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        path,
        &pending,
        &inputs.own_commits,
        ReplayProfilePolicy::default(),
        &mut budget,
    )
    .unwrap()
    .expect("the same genuine path is readable once storage recovers");
    assert_eq!(context.tip_epoch, 2);
    assert!(replay_state(&storage, &group_id) == before);
    assert_eq!(
        storage.group_replay_state_fingerprint(&group_id).unwrap(),
        fingerprint
    );
    assert!(storage.list_messages(&group_id, EpochId(0)).unwrap() == ledger);
    assert!(storage.list_queued_outbound_intents(&group_id).unwrap() == queued);
}

#[test]
fn candidate_survey_snapshot_failures_keep_state_and_consumed_work() {
    let (root, storage, group_id, messages) = encrypted_replay_graph_fixture(2, 2, 1);
    storage
        .create_group_state_snapshot(&group_id, &super::retained_anchor_snapshot_name(1))
        .unwrap();
    adopt_branch(&storage, &group_id, &messages[0]);
    for message in &messages {
        admit_rival(&storage, &group_id, message, 1);
    }
    let before = replay_state(&storage, &group_id);
    let fingerprint = storage.group_replay_state_fingerprint(&group_id).unwrap();
    assert!(fingerprint.is_some());
    let ledger = storage.list_messages(&group_id, EpochId(0)).unwrap();
    let queued = storage.list_queued_outbound_intents(&group_id).unwrap();
    let survey = || {
        super::candidate_branch_peel(
            &storage,
            &crate::snapshot_guard::Rewinds::default(),
            &group_id,
            0,
            V1_MAX_REWIND_COMMITS,
            ReplayProfilePolicy::default(),
            MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS,
        )
    };
    let healthy = survey().unwrap();
    assert!(healthy.contested && healthy.contexts.len() >= 2);
    assert!(healthy.replay_probe_count > 0);
    assert!(replay_state(&storage, &group_id) == before);
    let observer = capture_fault_observer(root.path());
    let native_before = capture_native_fingerprint(&observer);

    // On SQLite (`has_atomic_group_savepoints() == true`), candidate-branch
    // surveys roll back via SQLite savepoints and must write zero rows to
    // `cgka_group_snapshots`.
    observer
        .execute_batch(
            "CREATE TRIGGER fail_survey_snapshot_insert BEFORE INSERT ON cgka_group_snapshots
             BEGIN SELECT RAISE(ABORT, 'unexpected-survey-snapshot-insert'); END;
             CREATE TRIGGER fail_survey_snapshot_update BEFORE UPDATE ON cgka_group_snapshots
             BEGIN SELECT RAISE(ABORT, 'unexpected-survey-snapshot-update'); END;
             CREATE TRIGGER fail_survey_snapshot_delete BEFORE DELETE ON cgka_group_snapshots
             BEGIN SELECT RAISE(ABORT, 'unexpected-survey-snapshot-delete'); END;",
        )
        .unwrap();
    let zero_snapshot_survey = survey().expect("SQLite survey must not touch cgka_group_snapshots");
    assert!(zero_snapshot_survey.contested);
    assert_eq!(branch_ids(&zero_snapshot_survey), branch_ids(&healthy));
    assert_eq!(
        zero_snapshot_survey.replay_probe_count,
        healthy.replay_probe_count
    );
    assert_eq!(capture_native_fingerprint(&observer), native_before);
    assert!(replay_state(&storage, &group_id) == before);

    // An anchor-rewind failure inside the savepoint must surface as a snapshot
    // error, preserve exact live state and work rows, and leave recovery clean.
    storage.fail_snapshot_restores_for_test(Some(std::sync::Arc::new(|_, name, _| {
        if name.starts_with("openmls-retained-anchor-") {
            return Err(cgka_traits::storage::StorageError::Busy(
                "candidate-survey-anchor-fault".into(),
            ));
        }
        Ok(())
    })));
    let failed = match survey() {
        Err(failure) => failure,
        Ok(_) => panic!("anchor rewind fault must reach its caller"),
    };
    storage.fail_snapshot_restores_for_test(None);
    assert!(
        matches!(&failed.error, super::OpenMlsProjectionError::Snapshot(detail)
        if detail.contains("candidate-survey-anchor-fault"))
    );
    assert_eq!(failed.replay_probe_count, 0);
    assert_eq!(capture_native_fingerprint(&observer), native_before);
    assert!(storage.list_messages(&group_id, EpochId(0)).unwrap() == ledger);
    assert!(storage.list_queued_outbound_intents(&group_id).unwrap() == queued);
    assert!(replay_state(&storage, &group_id) == before);

    let recovered = survey().unwrap();
    assert!(recovered.contested);
    assert_eq!(branch_ids(&recovered), branch_ids(&healthy));
    assert_eq!(recovered.replay_probe_count, healthy.replay_probe_count);
    assert!(replay_state(&storage, &group_id) == before);
    assert_eq!(
        storage.group_replay_state_fingerprint(&group_id).unwrap(),
        fingerprint
    );
}

#[test]
fn candidate_probe_drops_forbidden_safe_aad_proposal_without_blocking_honest_commit() {
    use openmls::component::ComponentData;
    use openmls::framing::SafeAadItem;
    use openmls::messages::proposals::AppDataUpdateOperation;
    use openmls::prelude::LeafNodeParameters;
    use std::collections::BTreeSet;

    let (mut alice, alice_storage) = build_client(b"safe-aad-replay-alice");
    let (mut bob, bob_storage) = build_client(b"safe-aad-replay-bob");
    let group_id = group_with(&mut alice, &mut [&mut bob]);

    let alice_crypto = new_crypto();
    let alice_provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
        &alice_crypto,
        alice_storage.mls_storage(),
    );
    let alice_binding = alice_storage
        .account_device_signer(&alice.self_id())
        .unwrap()
        .unwrap();
    let alice_signer = SignatureKeyPair::read(
        alice_storage.mls_storage(),
        &alice_binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut alice_mls = MlsGroup::load(alice_provider.storage(), &mls_gid)
        .unwrap()
        .unwrap();

    // Advance both parties one epoch with SAFE_AAD_COMPONENT_ID active in GroupContext
    // so OpenMLS attaches parsed Safe AAD items to processed messages.
    let (_prop, _) = alice_mls
        .propose_app_data_update(
            &alice_provider,
            &alice_signer,
            cgka_traits::app_components::SAFE_AAD_COMPONENT_ID,
            AppDataUpdateOperation::Update(
                cgka_traits::app_components::encode_components_list(&BTreeSet::new()).into(),
            ),
        )
        .unwrap();
    let mut builder = alice_mls
        .commit_builder()
        .consume_proposal_store(true)
        .load_psks(
            <EngineOpenMlsProvider<'_, SqliteAccountStorage> as openmls_traits::OpenMlsProvider>::storage(
                &alice_provider,
            ),
        )
        .unwrap();
    let mut updater = builder.app_data_dictionary_updater();
    updater.set(ComponentData::from_parts(
        cgka_traits::app_components::SAFE_AAD_COMPONENT_ID,
        cgka_traits::app_components::encode_components_list(&BTreeSet::new()).into(),
    ));
    let app_data_changes = updater.changes();
    builder.with_app_data_dictionary_updates(app_data_changes);
    let (enable_commit, _, _) = builder
        .build(
            <EngineOpenMlsProvider<'_, SqliteAccountStorage> as openmls_traits::OpenMlsProvider>::crypto(
                &alice_provider,
            ),
            &alice_signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&alice_provider)
        .unwrap()
        .into_messages();
    alice_mls.merge_pending_commit(&alice_provider).unwrap();
    assert!(alice_mls.extensions().iter().any(|ext| matches!(
        ext,
        openmls::extensions::Extension::AppDataDictionary(dict)
            if dict.dictionary().get(&cgka_traits::app_components::SAFE_AAD_COMPONENT_ID).is_some()
    )));

    let bob_crypto = new_crypto();
    let bob_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&bob_crypto, bob_storage.mls_storage());
    let mut bob_mls = MlsGroup::load(bob_provider.storage(), &mls_gid)
        .unwrap()
        .unwrap();
    let commit_in =
        MlsMessageIn::tls_deserialize_exact(enable_commit.tls_serialize_detached().unwrap())
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
    let processed = bob_mls.process_message(&bob_provider, commit_in).unwrap();
    let resolved = match processed.content() {
        ProcessedMessageContent::UnresolvedAppDataCommit(unresolved) => {
            let updates: Vec<_> = unresolved.app_data_update_proposals().cloned().collect();
            let mut updater = bob_mls.app_data_dictionary_updater();
            for proposal in updates {
                match proposal.operation() {
                    openmls::messages::proposals::AppDataUpdateOperation::Update(data) => {
                        updater.set(openmls::component::ComponentData::from_parts(
                            proposal.component_id(),
                            data.clone(),
                        ));
                    }
                    openmls::messages::proposals::AppDataUpdateOperation::Remove => {
                        updater.remove(&proposal.component_id());
                    }
                }
            }
            bob_mls
                .resolve_app_data_commit(&bob_provider, processed, updater.changes())
                .unwrap()
        }
        _ => processed,
    };
    let ProcessedMessageContent::StagedCommitMessage(staged) = resolved.into_content() else {
        panic!("expected staged commit enabling Safe AAD");
    };
    bob_mls.merge_staged_commit(&bob_provider, *staged).unwrap();
    let base_epoch = bob_mls.epoch().as_u64();
    drop(bob_mls);

    // 1. Author a proposal carrying forbidden NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID in Safe AAD.
    alice_mls
        .set_safe_aad(vec![SafeAadItem::new(
            cgka_traits::app_components::NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
            vec![0x01],
        )])
        .unwrap();
    let (forbidden_prop, _) = alice_mls
        .propose_self_update(
            &alice_provider,
            &alice_signer,
            LeafNodeParameters::default(),
        )
        .unwrap();
    alice_mls
        .clear_pending_proposals(alice_provider.storage())
        .unwrap();
    let forbidden_bytes = forbidden_prop.tls_serialize_detached().unwrap();
    let forbidden_msg = transport_message(
        &forbidden_bytes,
        TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    );
    let forbidden_hex = hex::encode(forbidden_msg.id.as_slice());

    // 2. Author an honest same-epoch commit that does not reference the forbidden proposal.
    let honest_commit = alice_mls
        .self_update(
            &alice_provider,
            &alice_signer,
            LeafNodeParameters::default(),
        )
        .unwrap()
        .into_messages()
        .0;
    let honest_bytes = honest_commit.tls_serialize_detached().unwrap();
    let honest_msg = transport_message(
        &honest_bytes,
        TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    );
    let honest_digest = super::project_mls_message(&honest_msg.payload)
        .unwrap()
        .message_digest;

    // Candidate probe drops the forbidden-AAD proposal individually while still materializing the commit.
    let mut budget = super::ReplayBudget::for_pass(1, V1_MAX_REWIND_COMMITS);
    let mut rejected_proposals = Vec::new();
    let probe = super::probe_candidate_path(
        &bob_storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        vec![honest_msg.clone()],
        &[honest_digest],
        &super::PendingReplayMessages::new(std::slice::from_ref(&forbidden_msg)).unwrap(),
        &super::PrevalidatedOwnCommits::default(),
        &mut budget,
        ReplayProfilePolicy::default(),
        &mut rejected_proposals,
    )
    .unwrap();
    let super::CandidatePathProbeResult::Materialized(Some(candidate)) = probe else {
        panic!(
            "honest commit must still materialize alongside forbidden Safe AAD proposal: {probe:?}"
        );
    };
    assert_eq!(candidate.tip_epoch, base_epoch + 1);
    assert!(
        candidate
            .observations
            .contains(&super::OpenMlsReplayObservation::Ignored {
                message_id: forbidden_hex.clone(),
                kind: super::OpenMlsContentKind::Proposal,
            })
    );
    assert!(rejected_proposals.iter().any(|drop| {
        drop.message_id == forbidden_hex
            && drop.kind == super::MessageKind::Proposal
            && drop.rejection_category
                == Some(cgka_traits::ingest::ProposalRejectionCategory::InvalidEncoding)
    }));

    // Direct replay without a candidate drop sink still fails closed.
    let direct = super::replay_openmls_messages_prevalidated_output(
        &bob_storage,
        &crate::snapshot_guard::Rewinds::default(),
        &group_id,
        std::slice::from_ref(&forbidden_msg),
        &super::PrevalidatedOwnCommits::default(),
        ReplayProfilePolicy::default(),
    );
    assert!(matches!(
        direct,
        Err(super::OpenMlsProjectionError::RejectedProposal {
            ref message_id,
            category: cgka_traits::ingest::ProposalRejectionCategory::InvalidEncoding,
        }) if message_id == &forbidden_hex
    ));
}
