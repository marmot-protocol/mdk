//! Forked-graph fixtures, replay restoration and resumable-search parity checks.
//! Includes the ignored paired reconstruction measurement; crash-kill coverage
//! lives in `tests/crash_recovery_sqlite.rs`.

use super::{
    CANDIDATE_REPLAY_BUDGET_FLOOR, CANDIDATE_REPLAY_BUDGET_SLACK, CandidateBranchPeel,
    ReplayProfilePolicy, own_commit_checkpoint_id,
};
// Stands still at zero: a zero deadline has passed, and a later one never comes.
use super::resumable::StoppedClock;
use crate::convergence::V1_MAX_REWIND_COMMITS;
use crate::engine::test_support::{
    PassthroughPeeler, SeedProofSigner, carried, join_raw, seal_and_bind, signing_key,
};
use crate::message_processor::MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS;
use crate::overlay_storage::OverlayStorage;
use crate::provider::{EngineOpenMlsProvider, new_crypto};
use crate::{DEFAULT_CIPHERSUITE, Engine, EngineBuilder};
use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, SendIntent, SendResult};
use cgka_traits::maintenance::MonotonicClock as _;
use cgka_traits::message::{MessageRecord, MessageState, StoredMessagePayload};
use cgka_traits::storage::{
    AccountDeviceSignerStorage, GroupStorage, MessageStorage, OutboundIntentStorage,
    QueuedOutboundIntent, StorageProvider,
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

fn group_message(group_id: &GroupId, payload: &[u8]) -> TransportMessage {
    carried(
        "candidate-branch-peel-test",
        payload,
        TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    )
}

fn client_builder(
    seed: &[u8],
    storage: SqliteAccountStorage,
) -> EngineBuilder<SqliteAccountStorage> {
    let key = signing_key(seed);
    EngineBuilder::new(storage)
        .identity(key.verifying_key().to_bytes().to_vec())
        .account_identity_proof_signer(Arc::new(SeedProofSigner(key)))
        .peeler(Box::new(PassthroughPeeler))
}

fn load_group(storage: &SqliteAccountStorage, group_id: &GroupId) -> MlsGroup {
    let id = openmls::group::GroupId::from_slice(group_id.as_slice());
    MlsGroup::load(storage.mls_storage(), &id)
        .expect("load MLS group")
        .expect("stored group")
}

fn device_signer(storage: &SqliteAccountStorage, sender: &MemberId) -> SignatureKeyPair {
    let binding = storage
        .account_device_signer(sender)
        .expect("load signer binding")
        .expect("signer binding exists");
    SignatureKeyPair::read(
        storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .expect("MLS signer exists")
}

fn build_client(seed: &[u8]) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    (build_client_with_storage(seed, storage.clone()), storage)
}

fn build_client_with_storage(
    seed: &[u8],
    storage: SqliteAccountStorage,
) -> Engine<SqliteAccountStorage> {
    client_builder(seed, storage)
        .legacy_compatibility_profile()
        .build()
        .unwrap()
}

fn group_with(
    creator: &mut Engine<SqliteAccountStorage>,
    joiners: &mut [&mut Engine<SqliteAccountStorage>],
) -> GroupId {
    let key_packages = joiners
        .iter_mut()
        .map(|joiner| joiner.fresh_key_package().unwrap())
        .collect();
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

    let retained =
        super::seed_stored_openmls_graph_inputs(&storage, &group_id, epoch, None).unwrap();
    assert!(
        retained
            .commit_messages
            .iter()
            .any(|row| row.message.id == commit.id)
    );
    let stale =
        super::seed_stored_openmls_graph_inputs(&storage, &group_id, epoch + 1, None).unwrap();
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
    let group = load_group(&storage, &group_id);
    let signer = device_signer(&storage, &alice.self_id());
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

/// Run `f` on the stored group, then put the group's state back.
fn and_back<T>(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    before: &str,
    f: impl FnOnce() -> T,
) -> T {
    storage
        .create_group_state_snapshot(group_id, before)
        .unwrap();
    let result = f();
    storage
        .rollback_group_state_to_snapshot(group_id, before)
        .unwrap();
    storage.release_group_snapshot(group_id, before).unwrap();
    result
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
    let mut group = load_group(storage, group_id);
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
    let signer = device_signer(storage, &sender);
    // Restore group-scoped proposal/own-leaf state after authoring genuine bytes.
    // The unreferenced global leaf key is not part of the probe's inputs.
    let before = storage.group_replay_state_fingerprint(group_id).unwrap();
    let proposal = and_back(storage, group_id, "before-authoring", || {
        let (proposal, _) = group
            .propose_self_update(
                &provider,
                &signer,
                openmls::prelude::LeafNodeParameters::default(),
            )
            .unwrap();
        proposal.tls_serialize_detached().unwrap()
    });
    drop(group);
    assert_eq!(
        storage.group_replay_state_fingerprint(group_id).unwrap(),
        before
    );
    group_message(group_id, &proposal)
}

/// Run `f` with what one replay over the stored group reads.
fn with_replay_context<T>(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    own_commits: &super::PrevalidatedOwnCommits,
    profile_policy: ReplayProfilePolicy,
    f: impl FnOnce(super::ReplayContext<'_, SqliteAccountStorage>) -> T,
) -> T {
    OverlayStorage::run_read_only(storage, |storage| {
        Ok::<_, super::OpenMlsProjectionError>(f(super::ReplayContext {
            storage,
            group_id,
            own_commits,
            profile_policy,
        }))
    })
    .unwrap()
}

/// Probe a path of `commits` with `pending_proposals` spliced in by epoch,
/// returning both the probe outcome and any proposals rejected during replay.
fn probe_path_with_rejections(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    commits: &[TransportMessage],
    pending_proposals: &[TransportMessage],
) -> (
    super::CandidatePathProbeResult,
    Vec<crate::canonicalization::DroppedMessage>,
) {
    let digests: Vec<_> = commits
        .iter()
        .map(|commit| {
            super::project_mls_message(&commit.payload)
                .unwrap()
                .message_digest
        })
        .collect();
    let mut rejected = Vec::new();
    let result = with_replay_context(
        storage,
        group_id,
        &super::PrevalidatedOwnCommits::default(),
        ReplayProfilePolicy::default(),
        |ctx| {
            super::probe_candidate_path(
                ctx,
                commits.to_vec(),
                &digests,
                &super::PendingReplayMessages::new(pending_proposals).unwrap(),
                &mut super::ReplayBudget::for_pass(commits.len(), V1_MAX_REWIND_COMMITS),
                &mut rejected,
            )
        },
    )
    .unwrap();
    (result, rejected)
}

#[test]
fn candidate_probe_preserves_a_real_proposal_rejection() {
    let (_root, storage, group_id, commits) = encrypted_replay_graph_fixture(2, 1, 1);
    assert_eq!(commits.len(), 1);
    let proposal = observer_self_update_proposal(&storage, &group_id);
    let proposal_id = hex::encode(proposal.id.as_slice());
    let (probe, rejected) = probe_path_with_rejections(
        &storage,
        &group_id,
        &commits,
        std::slice::from_ref(&proposal),
    );
    assert!(
        matches!(
            probe,
            super::CandidatePathProbeResult::Materialized(ref candidate)
                if candidate.commit_message_ids == vec![hex::encode(commits[0].id.as_slice())]
        ),
        "an unrelated valid commit must still materialize past an unauthorized proposal: {probe:?}"
    );
    assert!(
        rejected.iter().any(|drop| {
            drop.message_id == proposal_id
                && drop.kind == crate::canonicalization::MessageKind::Proposal
                && drop.rejection_category
                    == Some(cgka_traits::ingest::ProposalRejectionCategory::AuthorizationFailed)
        }),
        "a real proposal rejection must remain typed in rejected_proposals: {rejected:?}"
    );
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
    let proposal = and_back(&storage, &group_id, "at-the-fork", || {
        adopt_branch(&storage, &group_id, &sealing_branch);
        observer_self_update_proposal(&storage, &group_id)
    });
    assert_eq!(storage.get_group(&group_id).unwrap().epoch.0, fork_epoch);
    let pending = std::slice::from_ref(&proposal);
    let proposal_id = hex::encode(proposal.id.as_slice());

    let (rival_probe, rival_rejected) =
        probe_path_with_rejections(&storage, &group_id, std::slice::from_ref(&rival), pending);
    match rival_probe {
        super::CandidatePathProbeResult::Materialized(candidate) => {
            assert_eq!(candidate.tip_epoch, fork_epoch + 1);
            assert_eq!(
                candidate.commit_message_ids,
                vec![hex::encode(rival.id.as_slice())]
            );
            assert!(
                candidate
                    .observations
                    .contains(&super::OpenMlsReplayObservation::Ignored {
                        message_id: proposal_id.clone(),
                        kind: super::OpenMlsContentKind::Proposal,
                    })
            );
            assert!(
                rival_rejected.is_empty(),
                "unauthenticated rival-branch proposal must not be recorded as a terminal rejection: {rival_rejected:?}"
            );
        }
        other => {
            panic!("the rival path must materialize past another branch's proposal: {other:?}")
        }
    }
    // Where the proposal authenticates it is judged as before without
    // poisoning an unrelated commit at the same epoch.
    let (sealing_probe, sealing_rejected) = probe_path_with_rejections(
        &storage,
        &group_id,
        std::slice::from_ref(&sealing_branch),
        pending,
    );
    assert!(
        matches!(
            sealing_probe,
            super::CandidatePathProbeResult::Materialized(_)
        ),
        "sealing branch commit must still materialize: {sealing_probe:?}"
    );
    assert!(
        sealing_rejected.iter().any(|drop| {
            drop.message_id == proposal_id
                && drop.rejection_category
                    == Some(cgka_traits::ingest::ProposalRejectionCategory::AuthorizationFailed)
        }),
        "authenticated unauthorized proposal must be recorded as AuthorizationFailed: {sealing_rejected:?}"
    );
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
    let mut alice_mls = load_group(&alice_storage, &group_id);
    let signer = device_signer(&alice_storage, &alice.self_id());
    let kp_in = alice.parse_key_package(&carol_kp).unwrap();
    let (proposal, _) = alice_mls
        .propose_add_member(&alice_provider, &signer, &kp_in)
        .unwrap();
    let payload = proposal.tls_serialize_detached().unwrap();
    let msg = group_message(&group_id, &payload);
    let msg_hex = hex::encode(msg.id.as_slice());

    let result = super::replay_openmls_messages_prevalidated_output(
        &bob_storage,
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
    let (commit, _, _) = alice_mls
        .commit_builder()
        .consume_proposal_store(true)
        .load_psks(alice_provider.storage())
        .unwrap()
        .build(alice_provider.crypto(), &signer, |_| true)
        .unwrap()
        .stage_commit(&alice_provider)
        .unwrap()
        .into_messages();
    let commit = group_message(&group_id, &commit.tls_serialize_detached().unwrap());
    let digest = super::project_mls_message(&commit.payload)
        .unwrap()
        .message_digest;
    let mut rejected = Vec::new();
    let probe = with_replay_context(
        &bob_storage,
        &group_id,
        &super::PrevalidatedOwnCommits::default(),
        ReplayProfilePolicy {
            reject_legacy_group_additions: true,
        },
        |ctx| {
            super::probe_candidate_path(
                ctx,
                vec![commit],
                &[digest],
                &super::PendingReplayMessages::new(&[msg]).unwrap(),
                &mut super::ReplayBudget::for_pass(1, V1_MAX_REWIND_COMMITS),
                &mut rejected,
            )
        },
    )
    .unwrap();
    assert!(rejected.iter().any(|drop| drop.message_id == msg_hex));
    assert!(
        matches!(probe, super::CandidatePathProbeResult::InvalidCommit { .. }),
        "{probe:?}"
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
    let mut mls_group = load_group(storage, group_id);
    let signer = device_signer(storage, sender);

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

    group_message(group_id, &bytes)
}

/// [`rival_commit`], with `proposal` in the commit by reference.
fn rival_commit_referencing(
    storage: &SqliteAccountStorage,
    sender: &MemberId,
    group_id: &GroupId,
    proposal: &TransportMessage,
) -> TransportMessage {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mut mls_group = load_group(storage, group_id);
    let message = MlsMessageIn::tls_deserialize_exact(proposal.payload.as_slice())
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let processed = mls_group.process_message(&provider, message).unwrap();
    let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content() else {
        panic!("expected a proposal");
    };
    mls_group
        .store_pending_proposal(provider.storage(), *queued)
        .unwrap();
    let commit = rival_commit(storage, sender, group_id);
    mls_group
        .clear_pending_proposals(provider.storage())
        .unwrap();
    commit
}

/// Apply a commit to a device's stored state, putting it on that branch.
/// Grinding successors out of a device ([`rival_commit`]) needs it standing
/// where those successors fork from.
fn adopt_branch(storage: &SqliteAccountStorage, group_id: &GroupId, commit: &TransportMessage) {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mut mls_group = load_group(storage, group_id);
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

fn admit_messages(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    messages: &[TransportMessage],
) {
    for message in messages {
        let epoch = super::project_mls_message(&message.payload)
            .unwrap()
            .source_epoch
            .unwrap();
        admit_rival(storage, group_id, message, epoch);
    }
}

fn graph_inputs(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    anchor: u64,
) -> super::StoredOpenMlsGraphInputs {
    super::seed_stored_openmls_graph_inputs(storage, group_id, anchor, None).unwrap()
}

/// Every candidate path of `inputs`, searched in one go.
fn search_paths(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    inputs: &super::StoredOpenMlsGraphInputs,
    budget: &mut super::ReplayBudget,
) -> super::StoredOpenMlsCandidatePathResult {
    let mut search = super::resumable::CandidateSearch::new(
        inputs.commit_messages.clone(),
        &inputs.pending_messages,
        inputs.replay_start_epoch,
    )
    .unwrap();
    let slice = &mut super::ReplaySlice::unlimited();
    let done = with_replay_context(
        storage,
        group_id,
        &inputs.own_commits,
        ReplayProfilePolicy::default(),
        |ctx| search.advance(ctx, budget, slice, &mut super::ForeignParents::default()),
    );
    assert!(done.unwrap());
    search.finish()
}

fn retained_intent(group_id: &GroupId, id: &[u8]) -> QueuedOutboundIntent {
    QueuedOutboundIntent {
        id: MessageId::new(id.to_vec()),
        group_id: group_id.clone(),
        intent: SendIntent::AppMessage {
            expected_epoch: None,
            only_to_members: None,
            group_id: group_id.clone(),
            payload: b"retained".to_vec(),
        },
        created_at_ms: 1,
        reissue_attempts: 0,
    }
}

fn replay(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    messages: &[TransportMessage],
    own: &super::PrevalidatedOwnCommits,
) -> Result<super::OpenMlsReplayOutput, super::OpenMlsProjectionError> {
    super::replay_openmls_messages_prevalidated_output(
        storage,
        group_id,
        messages,
        own,
        ReplayProfilePolicy::default(),
    )
}

/// Survey the observer's graph exactly as the deferred-peel sweep does,
/// under the rewind allowance the caller wants to give enumeration.
fn peel(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    max_rewind_commits: u64,
) -> CandidateBranchPeel {
    let epoch = storage.get_group(group_id).unwrap().epoch.0;
    survey(
        storage,
        group_id,
        epoch.saturating_sub(max_rewind_commits),
        max_rewind_commits,
        &mut super::ForeignParents::default(),
    )
    .expect("a branch survey over healthy storage")
}

/// One survey from nothing to its end.
fn survey(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    anchor: u64,
    max_rewind_commits: u64,
    foreign_parents: &mut super::ForeignParents,
) -> Result<CandidateBranchPeel, super::CandidateBranchPeelFailure> {
    super::candidate_peel_slice(
        storage,
        group_id,
        anchor,
        max_rewind_commits,
        ReplayProfilePolicy::default(),
        MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS,
        &mut None,
        &mut super::ReplaySlice::unlimited(),
        foreign_parents,
    )
    .map(|survey| survey.expect("an unlimited slice finishes"))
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
            group_id,
            epoch.saturating_sub(max_rewind_commits),
            max_rewind_commits,
            ReplayProfilePolicy::default(),
            MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS,
            &mut slot,
            &mut super::ReplaySlice::new(&StoppedClock, Duration::ZERO, 1),
            &mut super::ForeignParents::default(),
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
    let mls = load_group(storage, group_id);
    (
        serde_json::to_vec(&storage.get_group(group_id).unwrap()).unwrap(),
        super::own_commit_post_merge_epoch_authenticator(&mls),
        storage.list_group_snapshots(group_id).unwrap(),
    )
}

type ReplayFixture = (
    tempfile::TempDir,
    SqliteAccountStorage,
    GroupId,
    Vec<TransportMessage>,
);

fn encrypted_replay_fixture(size: usize) -> ReplayFixture {
    encrypted_replay_graph_fixture(size, 3, 1)
}

fn encrypted_replay_graph_fixture(size: usize, width: usize, depth: usize) -> ReplayFixture {
    encrypted_replay_graph_fixture_with_apps(size, width, depth, false)
}

fn encrypted_replay_graph_fixture_with_apps(
    size: usize,
    width: usize,
    depth: usize,
    with_apps: bool,
) -> ReplayFixture {
    let root = tempfile::tempdir().unwrap();
    let storage = SqliteAccountStorage::open_encrypted(
        root.path().join("observer.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x73; 32]),
    )
    .unwrap();
    let build = |seed: &[u8], store| client_builder(seed, store).build().unwrap();
    let alice_store = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build(b"transaction-alice", alice_store.clone());
    let mut joiners = vec![build(b"transaction-observer", storage.clone())];
    for i in 2..size {
        joiners.push(build(
            format!("transaction-member-{i}").as_bytes(),
            SqliteAccountStorage::in_memory_for_test().unwrap(),
        ));
    }
    let packages = joiners
        .iter_mut()
        .map(|joiner| joiner.fresh_key_package().unwrap())
        .collect();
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
        and_back(&alice_store, &group_id, "at-the-fork", || {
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
                let mut mls = load_group(&alice_store, &group_id);
                let signer = device_signer(&alice_store, &alice.self_id());
                let payload =
                    chat_payload(hex::encode(alice.self_id().as_slice()), "branch witness");
                let message = mls
                    .create_message(&provider, &signer, &payload)
                    .unwrap()
                    .tls_serialize_detached()
                    .unwrap();
                messages.push(group_message(&group_id, &message));
            }
        });
    }
    (root, storage, group_id, messages)
}

#[test]
fn resumable_search_matches_original_bfs_without_repeating_probes() {
    let (_root, storage, group_id, messages) = encrypted_replay_graph_fixture(10, 4, 3);
    admit_messages(&storage, &group_id, &messages);
    let before = replay_state(&storage, &group_id);
    let inputs = graph_inputs(&storage, &group_id, 0);
    let mut reference_budget = super::ReplayBudget::for_pass(messages.len(), 64);
    let reference = with_replay_context(
        &storage,
        &group_id,
        &inputs.own_commits,
        ReplayProfilePolicy::default(),
        |ctx| {
            super::build_stored_openmls_candidate_paths_reference(
                ctx,
                inputs.commit_messages.clone(),
                &inputs.pending_messages,
                inputs.replay_start_epoch,
                &mut reference_budget,
            )
        },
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
            let slice = &mut super::ReplaySlice::new(&StoppedClock, Duration::MAX, limit);
            let done = with_replay_context(
                &storage,
                &group_id,
                &inputs.own_commits,
                ReplayProfilePolicy::default(),
                |ctx| {
                    search.advance(
                        ctx,
                        &mut budget,
                        slice,
                        &mut super::ForeignParents::default(),
                    )
                },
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
        pass_base_epoch: epoch,
        retained_anchor_epoch: 0,
        last_convergence_relevant_input_ms: 0,
        seen_message_ids: Default::default(),
    }
}

fn select_at(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    epoch: u64,
) -> super::CanonicalizationResult {
    super::canonicalize_stored_openmls_messages(
        storage,
        group_id,
        reconstruction_state(epoch),
        super::CanonicalizationPolicy::default(),
        100_000,
    )
    .unwrap()
}

/// [`select_at`], going on from what earlier searches learned.
fn select_knowing(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    epoch: u64,
    foreign_parents: &mut super::ForeignParents,
) -> super::CanonicalizationResult {
    super::canonicalize_stored_slice(
        storage,
        group_id,
        reconstruction_state(epoch),
        super::CanonicalizationPolicy::default(),
        100_000,
        Default::default(),
        0,
        &mut None,
        &mut super::ReplaySlice::unlimited(),
        foreign_parents,
    )
    .unwrap()
    .expect("an unlimited slice finishes")
}

/// An orphan is tried once against each state that could be its parent, not in
/// every pass, and still finds its parent when that arrives.
#[test]
fn an_orphan_is_not_tried_again_until_a_new_state_could_be_its_parent() {
    let (mut alice, alice_storage) = build_client(b"orphan-alice");
    let (mut bob, bob_storage) = build_client(b"orphan-bob");
    let group_id = group_with(&mut alice, &mut [&mut bob]);
    let sender = alice.self_id();
    let canonical = rival_commit(&alice_storage, &sender, &group_id);
    let parent = rival_commit_inner(&alice_storage, &sender, &group_id, true);
    let orphan = rival_commit(&alice_storage, &sender, &group_id);
    adopt_branch(&bob_storage, &group_id, &canonical);
    admit_messages(&bob_storage, &group_id, std::slice::from_ref(&orphan));

    let known = &mut super::ForeignParents::default();
    let mut select = || {
        let before = super::resumable::REPLAY_PROBES.get();
        let result = select_knowing(&bob_storage, &group_id, 2, known);
        (result, super::resumable::REPLAY_PROBES.get() - before)
    };
    for expected_probes in [1, 0, 0] {
        let (result, probes) = select();
        assert_eq!(probes, expected_probes);
        assert_eq!(
            result
                .deferred_messages
                .iter()
                .map(|deferred| (deferred.message_id.clone(), deferred.reason))
                .collect::<Vec<_>>(),
            vec![(
                hex::encode(orphan.id.as_slice()),
                crate::canonicalization::DeferredMessageReason::MissingCandidateParent
            )],
            "a skipped try is no verdict"
        );
    }

    admit_messages(&bob_storage, &group_id, std::slice::from_ref(&parent));
    let (result, _) = select();
    assert_eq!(
        result.accepted_commits,
        [&parent, &orphan].map(|commit| hex::encode(commit.id.as_slice()))
    );
}

/// What earlier searches learned about orphans saves tries, not verdicts: a
/// proposal that arrives later is judged as in a search from nothing.
#[test]
fn a_known_orphan_does_not_hide_a_later_proposal_from_its_verdict() {
    let (_root, storage, group_id, messages) = encrypted_replay_graph_fixture(2, 3, 2);
    let [canonical, _, _, orphan, _, second_orphan] =
        <[TransportMessage; 6]>::try_from(messages).unwrap();
    adopt_branch(&storage, &group_id, &canonical);
    admit_messages(&storage, &group_id, &[orphan, second_orphan]);
    let known = &mut super::ForeignParents::default();
    select_knowing(&storage, &group_id, 2, known);

    let proposal = observer_self_update_proposal(&storage, &group_id);
    admit_messages(&storage, &group_id, std::slice::from_ref(&proposal));
    let before = super::resumable::REPLAY_PROBES.get();
    let result = select_knowing(&storage, &group_id, 2, known);
    let probes = super::resumable::REPLAY_PROBES.get() - before;

    assert_eq!(result.dropped_messages.len(), 1);
    assert_eq!(
        result.dropped_messages[0].message_id,
        hex::encode(proposal.id.as_slice())
    );
    assert_eq!(probes, 1, "one try judges the proposal for both orphans");
    assert_eq!(result.deferred_messages.len(), 2);
}

fn apply_selected(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    selected: &super::CanonicalizationResult,
    applied_at: Timestamp,
) -> Result<Vec<super::OpenMlsReplayObservation>, super::OpenMlsProjectionError> {
    super::apply_openmls_canonicalization_result(
        storage,
        group_id,
        selected,
        V1_MAX_REWIND_COMMITS,
        applied_at,
    )
}

#[test]
fn resumable_selection_and_peeling_restore_historical_state_and_match_complete_results() {
    let (_root, storage, group_id, messages) =
        encrypted_replay_graph_fixture_with_apps(10, 4, 3, true);
    // Our own confirmed update forces checkpoint-based reconstruction as
    // well as a retained-anchor rewind on every slice.
    let mut observer = client_builder(b"transaction-observer", storage.clone())
        .build()
        .unwrap();
    observer.hydrate_all_stored_groups().unwrap();
    confirmed_update(&mut observer, &group_id);
    admit_messages(&storage, &group_id, &messages);
    storage
        .put_queued_outbound_intent(&retained_intent(&group_id, b"slice-retained-intent"))
        .unwrap();
    let queued = storage.list_queued_outbound_intents(&group_id).unwrap();
    let before = replay_state(&storage, &group_id);
    let ledger = storage.list_messages(&group_id, EpochId(0)).unwrap();
    let expected = select_at(&storage, &group_id, 2);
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
                &group_id,
                reconstruction_state(2),
                super::CanonicalizationPolicy::default(),
                100_000,
                Default::default(),
                1,
                &mut slot,
                &mut super::ReplaySlice::new(&StoppedClock, Duration::MAX, limit),
                &mut super::ForeignParents::default(),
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
            assert_eq!(
                reads, 1,
                "one baseline read; nothing wrote between slices, so none re-reads it"
            );
        }
    }
    let expected_peel = peel(&storage, &group_id, 64);
    let mut slot = None;
    let mut slices = 0;
    let actual = loop {
        let output = super::candidate_peel_slice(
            &storage,
            &group_id,
            0,
            64,
            ReplayProfilePolicy::default(),
            8,
            &mut slot,
            &mut super::ReplaySlice::new(&StoppedClock, Duration::MAX, 1),
            &mut super::ForeignParents::default(),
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

/// An observer with a forked graph to select from, whose background turns probe
/// one branch each.
#[cfg(feature = "test-policy-overrides")]
struct OneProbeTurns {
    engine: Engine<SqliteAccountStorage>,
    storage: SqliteAccountStorage,
    group_id: GroupId,
    /// A second connection to the observer's database.
    writer: SqliteAccountStorage,
    _root: tempfile::TempDir,
}

#[cfg(feature = "test-policy-overrides")]
impl OneProbeTurns {
    fn new() -> Self {
        let (root, storage, group_id, messages) = encrypted_replay_graph_fixture(6, 4, 3);
        let writer = SqliteAccountStorage::open_encrypted(
            root.path().join("observer.sqlite3"),
            &storage_sqlite::SqlCipherKey::raw([0x73; 32]),
        )
        .unwrap();
        let clock = crate::ManualConvergenceClock::new(1_000_000, 1_800_000_000_000);
        let mut engine = client_builder(b"transaction-observer", storage.clone())
            .convergence_clock(Arc::new(clock.clone()))
            // Only the probe limit ends a turn, however slow the machine is.
            .monotonic_clock(Arc::new(StoppedClock))
            .build()
            .unwrap();
        engine.hydrate_all_stored_groups().unwrap();
        engine.set_replay_slice_probe_limit_for_tests(1);
        for message in &messages {
            admit_messages(&storage, &group_id, std::slice::from_ref(message));
            let mut row = storage.get_message(&message.id).unwrap();
            row.state = MessageState::Created;
            storage.put_message(&row).unwrap();
        }
        engine.advance_convergence_inputs(&group_id).unwrap();
        clock.advance_ms(100_000);
        Self {
            engine,
            storage,
            group_id,
            writer,
            _root: root,
        }
    }

    /// Commit a write to an unrelated group over the second connection. The
    /// database-wide `mls_write_generation` moves; this group's replay state
    /// fingerprint does not.
    fn write_to_another_group(&self) {
        let generation = self.storage.mls_write_generation();
        let mut unrelated_group = self.storage.get_group(&self.group_id).unwrap();
        unrelated_group.id = GroupId::new(vec![0xee; 16]);
        unrelated_group.name = format!("foreign-group-work-{generation:?}");
        self.writer.put_group(&unrelated_group).unwrap();
        assert_ne!(generation, self.storage.mls_write_generation());
    }

    /// One background turn; true once nothing is left to do.
    fn turn(&mut self) -> bool {
        self.engine
            .advance_convergence_inputs(&self.group_id)
            .unwrap()
    }

    fn completed_probes(&self) -> Option<u64> {
        let work = self.engine.canonical_replays.get(&self.group_id)?;
        Some(work.completed_probes())
    }

    fn stored_epoch(&self) -> EpochId {
        self.storage.get_group(&self.group_id).unwrap().epoch
    }
}

#[cfg(feature = "test-policy-overrides")]
#[test]
fn resumable_public_background_advance_retains_progress_until_complete() {
    let mut observer = OneProbeTurns::new();
    let mut progress = Vec::new();
    for _ in 0..128 {
        observer.write_to_another_group();
        let settled = observer.turn();
        progress.extend(observer.completed_probes());
        if settled {
            assert_eq!(
                observer.stored_epoch(),
                EpochId(4),
                "settled without applying graph; progress={progress:?}"
            );
            assert!(progress.len() > 1, "progress={progress:?}");
            assert!(
                progress.windows(2).all(|w| w[1] > w[0]),
                "background advance restarted probes: {progress:?}"
            );
            return;
        }
    }
    panic!("background advance never completed: {progress:?}");
}

/// How many probes `run` starts.
#[cfg(feature = "test-policy-overrides")]
fn probes_in(run: impl FnOnce()) -> u64 {
    super::resumable::REPLAY_PROBES.set(0);
    run();
    super::resumable::REPLAY_PROBES.get()
}

/// Sending waits for an open decision and goes on with the background's work.
/// Four background turns and one send start `from_nothing` probes between them.
#[cfg(feature = "test-policy-overrides")]
fn assert_sending_finishes_what_the_background_began(
    observer: &mut OneProbeTurns,
    from_nothing: u64,
) {
    let begun = probes_in(|| {
        for _ in 0..4 {
            assert!(!observer.turn(), "the background finished by itself");
        }
    });
    assert!(begun > 0, "the background began nothing");
    let author = hex::encode(observer.engine.self_id().as_slice());
    let payload = chat_payload(author, "after the decision");
    let sending = probes_in(|| {
        send_application(&mut observer.engine, &observer.group_id, payload);
    });
    assert_eq!(observer.stored_epoch(), EpochId(4));
    assert_eq!(
        begun + sending,
        from_nothing,
        "sending repeated probes of the background"
    );
}

#[cfg(feature = "test-policy-overrides")]
#[test]
fn sending_finishes_the_selection_that_the_background_began() {
    let mut observer = OneProbeTurns::new();
    let from_nothing = probes_in(|| {
        select_at(&observer.storage, &observer.group_id, 1);
    });
    assert_sending_finishes_what_the_background_began(&mut observer, from_nothing);
    assert!(observer.engine.canonical_replays.is_empty());
}

/// A row that nothing could read yet puts a survey of the rival branches ahead
/// of the selection.
#[cfg(feature = "test-policy-overrides")]
#[test]
fn sending_finishes_the_survey_that_the_background_began() {
    let mut observer = OneProbeTurns::new();
    let unread = group_message(&observer.group_id, b"sealed on another branch");
    observer
        .storage
        .put_message(&MessageRecord {
            id: unread.id.clone(),
            group_id: observer.group_id.clone(),
            epoch: EpochId(1),
            state: MessageState::PeelDeferred,
            payload: StoredMessagePayload::raw_transport(unread)
                .encode()
                .unwrap(),
            deferred_peel: None,
        })
        .unwrap();
    // The selection knows from the survey which states are no commit's parent.
    let from_nothing = probes_in(|| {
        let known = &mut super::ForeignParents::default();
        survey(
            &observer.storage,
            &observer.group_id,
            0,
            V1_MAX_REWIND_COMMITS,
            known,
        )
        .unwrap();
        select_knowing(&observer.storage, &observer.group_id, 1, known);
    });
    assert_sending_finishes_what_the_background_began(&mut observer, from_nothing);
    assert!(observer.engine.peel_replays.is_empty());
}

/// A rejection that arrives while a selection is open does not undo the probe
/// that found the commit waiting for that proposal. The commit stays deferred,
/// the next pass drops it, and the winner is the same.
#[test]
fn a_proposal_rejected_during_a_selection_leaves_its_commit_to_the_next_pass() {
    let (mut alice, alice_storage) = build_client(b"late-rejection-alice");
    let (mut bob, bob_storage) = build_client(b"late-rejection-bob");
    let group_id = group_with(&mut alice, &mut [&mut bob]);
    let proposal = observer_self_update_proposal(&bob_storage, &group_id);
    let waiting = rival_commit_referencing(&alice_storage, &alice.self_id(), &group_id, &proposal);
    let winner = rival_commit_inner(&alice_storage, &alice.self_id(), &group_id, true);
    let child = rival_commit(&alice_storage, &alice.self_id(), &group_id);
    admit_messages(&bob_storage, &group_id, &[waiting.clone(), winner, child]);
    let run = |slot: &mut Option<super::CanonicalReplay>, generation, mut slice| {
        super::canonicalize_stored_slice(
            &bob_storage,
            &group_id,
            reconstruction_state(1),
            super::CanonicalizationPolicy::default(),
            100_000,
            Default::default(),
            generation,
            slot,
            &mut slice,
            &mut super::ForeignParents::default(),
        )
        .unwrap()
    };
    let one_probe = || super::ReplaySlice::new(&StoppedClock, Duration::ZERO, 1);
    // Both commits at the fork are probed before the child's turn comes.
    let mut slot = None;
    assert!(run(&mut slot, 1, one_probe()).is_none());
    assert!(run(&mut slot, 1, one_probe()).is_none());
    bob_storage
        .put_message(&MessageRecord {
            id: proposal.id.clone(),
            group_id: group_id.clone(),
            epoch: EpochId(1),
            state: MessageState::Failed,
            payload: StoredMessagePayload::openmls_wire(proposal)
                .encode()
                .unwrap(),
            deferred_peel: None,
        })
        .unwrap();
    let finished = run(&mut slot, 1, one_probe()).expect("one probe was left");
    let next_pass = run(&mut None, 2, super::ReplaySlice::unlimited()).unwrap();

    let waiting = hex::encode(waiting.id.as_slice());
    assert!(
        finished
            .deferred_messages
            .iter()
            .any(|m| m.message_id == waiting)
    );
    assert!(
        next_pass
            .dropped_messages
            .iter()
            .any(|m| m.message_id == waiting)
    );
    assert_eq!(finished.accepted_commits.len(), 2);
    assert_eq!(finished.accepted_commits, next_pass.accepted_commits);
    assert_eq!(finished.selected_branch_id, next_pass.selected_branch_id);
}

#[test]
fn resumable_frozen_membership_ignores_later_arrivals_and_new_pass_discards_progress() {
    let (_root, storage, group_id, messages) = encrypted_replay_graph_fixture(6, 3, 2);
    admit_messages(&storage, &group_id, &messages[..4]);
    let admitted = messages[..4]
        .iter()
        .map(|m| m.id.clone())
        .collect::<Vec<_>>();
    let options = super::StoredCanonicalizationOptions {
        admitted_message_ids: Some(&admitted),
        ..Default::default()
    };
    let run = |slot: &mut Option<super::CanonicalReplay>, generation, mut slice| {
        super::canonicalize_stored_slice(
            &storage,
            &group_id,
            reconstruction_state(1),
            super::CanonicalizationPolicy::default(),
            100_000,
            options.clone(),
            generation,
            slot,
            &mut slice,
            &mut super::ForeignParents::default(),
        )
        .unwrap()
    };
    let expected = run(&mut None, 1, super::ReplaySlice::unlimited());
    let advance = |slot: &mut _, generation| {
        let one_probe = super::ReplaySlice::new(&StoppedClock, Duration::ZERO, 1);
        run(slot, generation, one_probe)
    };
    let mut slot = None;
    assert!(advance(&mut slot, 1).is_none());
    assert_eq!(slot.as_ref().unwrap().completed_probes(), 1);
    admit_messages(&storage, &group_id, &messages[4..]);
    let ledger_before = storage.list_messages(&group_id, EpochId(0)).unwrap();
    assert!(advance(&mut slot, 1).is_none());
    assert_eq!(
        slot.as_ref().unwrap().completed_probes(),
        2,
        "later arrivals must not restart the frozen search"
    );
    assert!(advance(&mut slot, 2).is_none());
    assert_eq!(
        slot.as_ref().unwrap().completed_probes(),
        1,
        "new pass must not inherit the old pass's progress"
    );
    let actual = (0..32).find_map(|_| advance(&mut slot, 2));
    assert!(actual.is_some(), "frozen search completes");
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
    admit_messages(&storage, &group_id, &messages[..4]);
    let state = reconstruction_state(2);
    let before = replay_state(&storage, &group_id);
    let mut slot = None;
    let advance = |slot: &mut Option<super::CanonicalReplay>, options| {
        super::canonicalize_stored_slice(
            &storage,
            &group_id,
            state.clone(),
            super::CanonicalizationPolicy::default(),
            100_000,
            options,
            1,
            slot,
            &mut super::ReplaySlice::new(&StoppedClock, Duration::ZERO, 32),
            &mut super::ForeignParents::default(),
        )
    };
    assert!(advance(&mut slot, Default::default()).unwrap().is_none());
    // A new relevant branch must invalidate partial work even if the live
    // epoch and MLS mutation generation did not change.
    admit_messages(&storage, &group_id, &messages[4..]);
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
    assert!(actual == select_at(&storage, &group_id, 2));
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

/// A snapshot replaced under its own name leaves the commits, the group record
/// and the snapshot list as they were: only the content check can see it.
#[test]
fn resumable_progress_is_discarded_when_a_retained_snapshot_is_replaced() {
    let (root, storage, group_id, messages) = encrypted_replay_graph_fixture(6, 3, 2);
    let sibling = SqliteAccountStorage::open_encrypted(
        root.path().join("observer.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x73; 32]),
    )
    .unwrap();
    admit_messages(&storage, &group_id, &messages);
    let group = storage.get_group(&group_id).unwrap();
    let anchor = super::retained_anchor_snapshot_name(1);
    storage
        .create_group_state_snapshot(&group_id, &anchor)
        .unwrap();
    for (writer, name) in [(&storage, "own"), (&sibling, "sibling")] {
        let mut slot = None;
        let mut advance = || {
            super::canonicalize_stored_slice(
                &storage,
                &group_id,
                reconstruction_state(1),
                super::CanonicalizationPolicy::default(),
                100_000,
                Default::default(),
                1,
                &mut slot,
                &mut super::ReplaySlice::new(&StoppedClock, Duration::ZERO, 1),
                &mut super::ForeignParents::default(),
            )
            .unwrap();
            slot.as_ref().unwrap().completed_probes()
        };
        assert_eq!([advance(), advance()], [1, 2]);
        let renamed = cgka_traits::group::Group {
            name: name.into(),
            ..group.clone()
        };
        writer.put_group(&renamed).unwrap();
        writer
            .create_group_state_snapshot(&group_id, &anchor)
            .unwrap();
        writer.put_group(&group).unwrap();
        assert_eq!(
            advance(),
            1,
            "{name}: replaced state must restart the search"
        );
        assert_eq!(
            advance(),
            2,
            "{name}: the restarted search keeps its progress"
        );
    }
}

#[test]
#[ignore = "isolated encrypted candidate reconstruction measurement; --nocapture"]
fn candidate_reconstruction_measurement() {
    for size in [10, 20, 50] {
        for (width, depth) in [(10, 1), (1, 8), (8, 4)] {
            let (_root, storage, group_id, messages) =
                encrypted_replay_graph_fixture(size, width, depth);
            admit_messages(&storage, &group_id, &messages);
            let before = replay_state(&storage, &group_id);
            let inputs = graph_inputs(&storage, &group_id, 0);
            let mut budget = super::ReplayBudget::for_pass(messages.len(), 64);
            let start = std::time::Instant::now();
            let result = search_paths(&storage, &group_id, &inputs, &mut budget);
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
                let slice = &mut super::ReplaySlice::new(
                    &clock,
                    clock.elapsed() + Duration::from_millis(500),
                    32,
                );
                let complete = with_replay_context(
                    &storage,
                    &group_id,
                    &inputs.own_commits,
                    ReplayProfilePolicy::default(),
                    |ctx| {
                        search.advance(
                            ctx,
                            &mut sliced_budget,
                            slice,
                            &mut super::ForeignParents::default(),
                        )
                    },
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
fn a_replay_leaves_stored_state_alone_even_after_an_error_or_a_panic() {
    let (_root, storage, group_id, rivals) = encrypted_replay_fixture(4);
    admit_rival(&storage, &group_id, &rivals[0], 1);
    let queued = retained_intent(&group_id, b"retained-replay-work");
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
        let output = replay(&storage, &group_id, std::slice::from_ref(rival), &own).unwrap();
        assert_eq!(output.final_epoch, 2);
        check();
    }
    // A valid commit mutates MLS storage before the invalid suffix errors.
    let mut invalid = rivals[0].clone();
    invalid.payload = vec![0xff];
    let messages = [rivals[0].clone(), invalid];
    assert!(matches!(
        replay(&storage, &group_id, &messages, &own),
        Err(super::OpenMlsProjectionError::Decode(_))
    ));
    check();
    // A caller may catch the error and continue its own transaction.
    storage
        .with_transaction(|_| -> Result<(), super::OpenMlsProjectionError> {
            assert!(matches!(
                replay(&storage, &group_id, &messages, &own),
                Err(super::OpenMlsProjectionError::Decode(_))
            ));
            check();
            Ok(())
        })
        .unwrap();
    let check_caught_panic = || {
        PANIC_AFTER_REPLAY.set(true);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            replay(&storage, &group_id, &rivals[..1], &own)
        }));
        assert!(panic.is_err());
        check();
    };
    check_caught_panic();
    // The same for a panic that the caller catches before it commits.
    storage
        .with_transaction(|_| -> Result<(), super::OpenMlsProjectionError> {
            check_caught_panic();
            Ok(())
        })
        .unwrap();
    check();
    // A fresh successful call proves transaction ownership was released.
    replay(&storage, &group_id, &rivals[..1], &own).unwrap();
    check();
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

fn chat_payload(author: String, content: &str) -> Vec<u8> {
    cgka_traits::app_event::MarmotAppEvent::new(
        author,
        1_700_000_000,
        cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        content,
    )
    .encode()
    .unwrap()
}

fn send_application(
    sender: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    payload: Vec<u8>,
) -> TransportMessage {
    let sent = sender
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            expected_epoch: None,
            only_to_members: None,
            payload,
        })
        .unwrap();
    let SendResult::ApplicationMessage { msg, .. } = sent else {
        panic!("expected application message, got {sent:?}");
    };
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
        provisional_losing_branch_withdrawal: false,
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
        let native = load_group(&storage, &group_id);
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
        provisional_losing_branch_withdrawal: false,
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
    let payload = chat_payload(
        hex::encode(bob.self_id().as_slice()),
        "before remote commit",
    );
    let application = send_application(&mut bob, &group_id, payload);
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
    let selected = select_at(&storage, &group_id, 4);
    assert_eq!(
        selected.accepted_commits,
        [&first, &remote, &last].map(|message| hex::encode(message.id.as_slice()))
    );
    let observations = apply_selected(&storage, &group_id, &selected, Timestamp(1))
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
    let inputs = graph_inputs(&storage, &group_id, source_epoch);
    let mut selected = select_at(&storage, &group_id, source_epoch + 2);
    // Exercise a selected suffix against a different parent at the SAME
    // epoch: matching source epoch alone cannot authorize a checkpoint.
    selected.accepted_commits = vec![hex::encode(next.id.as_slice())];
    storage
        .rollback_group_state_to_snapshot(
            &group_id,
            &super::retained_anchor_snapshot_name(source_epoch),
        )
        .unwrap();
    adopt_branch(&storage, &group_id, &sibling);
    let wrong_parent = replay_state(&storage, &group_id);
    let ledger = storage.list_messages(&group_id, EpochId(0)).unwrap();
    let replay = replay(&storage, &group_id, &[next], &inputs.own_commits);
    assert!(
        matches!(&replay, Err(super::OpenMlsProjectionError::Replay(reason))
            if reason.starts_with("authenticate own commit parent:")),
        "own checkpoint must authenticate its source parent: {replay:?}"
    );
    assert_eq!(replay_state(&storage, &group_id), wrong_parent);
    let applied = apply_selected(&storage, &group_id, &selected, Timestamp(1));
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
    let app_payload = |content: &str| chat_payload(author.clone(), content);
    for content in ["before replay one", "before replay two"] {
        let msg = send_application(&mut alice, &group_id, app_payload(content));
        assert!(matches!(
            bob.ingest(msg).unwrap(),
            cgka_traits::ingest::IngestOutcome::Processed
        ));
    }
    bob.drain_events();
    if matches!(path, RestorePath::Sibling) {
        storage
            .rollback_group_state_to_snapshot(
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
    let selected = select_at(&storage, &group_id, source_epoch + 1);
    assert_eq!(
        selected.accepted_commits,
        vec![hex::encode(commit.id.as_slice())]
    );
    let applied_at = Timestamp(1_700_000_000);
    apply_selected(&storage, &group_id, &selected, applied_at).unwrap();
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
    let peer_payload = chat_payload(
        hex::encode(bob.self_id().as_slice()),
        "ordinary peer traffic",
    );
    let msg = send_application(&mut bob, &group_id, peer_payload);
    assert!(matches!(
        alice.ingest(msg).unwrap(),
        cgka_traits::ingest::IngestOutcome::Processed
    ));
    let unchanged = select_at(&storage, &group_id, source_epoch + 2);
    apply_selected(&storage, &group_id, &unchanged, Timestamp(1)).unwrap();
    assert_eq!(
        maintenance
            .list_maintenance_obligations_for_group(&group_id)
            .unwrap()
            .len(),
        1,
        "already-applied own tip and ordinary traffic must not create another rotation marker"
    );
    let msg = send_application(
        &mut alice,
        &group_id,
        app_payload("after ordinary peer traffic"),
    );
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
    let mut selected = select_at(&storage, &group_id, source_epoch);
    let mut mls = load_group(&storage, &group_id);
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
    let inputs = graph_inputs(&storage, &group_id, source_epoch);
    selected.accepted_commits = vec![hex::encode(message.id.as_slice())];
    selected.selected_tip = Some(source_epoch + 1);
    selected.selected_fork_epoch = Some(source_epoch);
    storage
        .rollback_group_state_to_snapshot(
            &group_id,
            &super::retained_anchor_snapshot_name(source_epoch),
        )
        .unwrap();
    let before = replay_state(&storage, &group_id);
    let ledger = storage.list_messages(&group_id, EpochId(0)).unwrap();

    // A genuine locally confirmed ciphertext is still not authenticated by
    // OpenMLS's OwnPrivateMessage classification. Neither replay seam may
    // turn that classification into permission to restore a checkpoint.
    let replay = replay(&storage, &group_id, &[message], &inputs.own_commits);
    assert!(matches!(
        replay,
        Err(super::OpenMlsProjectionError::Replay(reason))
            if reason == "own checkpoint requires an authenticated public commit"
    ));
    assert_eq!(replay_state(&storage, &group_id), before);
    let apply = apply_selected(&storage, &group_id, &selected, Timestamp(1));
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
    let mut mls = load_group(&storage, &group_id);
    let signer = device_signer(&storage, &alice.self_id());
    let (commit, _, _) = mls
        .add_members_without_update(&provider, &signer, &[key_package])
        .unwrap();
    let staged = mls.pending_commit().unwrap();
    assert!(
        staged.update_path_leaf_node().is_none(),
        "fixture must exercise a pathless commit"
    );
    let mut stamp = super::own_commit_stamp(&mls, staged, alice.self_id()).unwrap();
    let message = group_message(&group_id, &commit.tls_serialize_detached().unwrap());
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

    let selected = select_at(&storage, &group_id, source_epoch + 1);
    assert_eq!(
        selected.accepted_commits,
        vec![hex::encode(message.id.as_slice())]
    );
    apply_selected(&storage, &group_id, &selected, Timestamp(1))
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
    let first = confirmed_update(&mut alice, &group_id);
    adopt_branch(&bob_storage, &group_id, &first);
    // Move far enough that epoch 1 is below the actual pinned horizon,
    // while both devices still share the source state of the later fork.
    let fork_epoch = V1_MAX_REWIND_COMMITS + 1;
    for _ in 2..fork_epoch {
        let msg = confirmed_update(&mut alice, &group_id);
        adopt_branch(&bob_storage, &group_id, &msg);
    }
    assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(fork_epoch));
    let tip_epoch = fork_epoch + 1;
    assert_eq!(tip_epoch - V1_MAX_REWIND_COMMITS, 2);

    // Alice advances from the shared source; Bob forks from that same epoch.
    let own_commit = confirmed_update(&mut alice, &group_id);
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
                    &group_id,
                    super::CanonicalizationState {
                        retained_anchor_epoch: 2,
                        ..reconstruction_state(tip_epoch)
                    },
                    super::CanonicalizationPolicy::default(),
                    now_ms,
                    Default::default(),
                    1,
                    &mut slot,
                    &mut super::ReplaySlice::new(&StoppedClock, Duration::ZERO, 1),
                    &mut super::ForeignParents::default(),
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
    let applied = apply_selected(&alice_storage, &group_id, &selected, Timestamp(1));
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
            &group_id,
            0,
            V1_MAX_REWIND_COMMITS,
            ReplayProfilePolicy::default(),
            MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS,
            &mut slot,
            &mut super::ReplaySlice::new(&StoppedClock, Duration::MAX, 1),
            &mut super::ForeignParents::default(),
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
        &group_id,
        0,
        64,
        ReplayProfilePolicy::default(),
        8,
        &mut None,
        &mut super::ReplaySlice::unlimited(),
        &mut super::ForeignParents::default(),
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
    let inputs = graph_inputs(&storage, &group_id, 0);
    let mut budget = super::ReplayBudget::for_pass(messages.len(), V1_MAX_REWIND_COMMITS);
    let paths = search_paths(&storage, &group_id, &inputs, &mut budget);
    assert_eq!(paths.materialized.len(), 2);
    let path = &paths.candidate_paths[0];
    let pending = super::pending_proposal_messages(&inputs.pending_messages).unwrap();
    let capture = |budget: &mut super::ReplayBudget| {
        with_replay_context(
            &storage,
            &group_id,
            &inputs.own_commits,
            ReplayProfilePolicy::default(),
            |ctx| super::candidate_path_peel_context(ctx, path, &pending, budget),
        )
    };
    let before = replay_state(&storage, &group_id);
    let fingerprint = storage.group_replay_state_fingerprint(&group_id).unwrap();
    let ledger = storage.list_messages(&group_id, EpochId(0)).unwrap();
    let queued = storage.list_queued_outbound_intents(&group_id).unwrap();
    let observer = capture_fault_observer(root.path());
    // The search above succeeded. The capture writes nothing that a trigger
    // could refuse, so fail its reads by hiding their table.
    observer
        .execute_batch("ALTER TABLE openmls_values RENAME TO openmls_values_hidden;")
        .unwrap();
    let consumed = budget.consumed;
    let failed = capture(&mut budget);
    assert!(
        matches!(&failed, Err(super::OpenMlsProjectionError::Storage(detail))
            if detail.contains("openmls_values")),
        "a new capture storage failure must propagate after successful BFS: {:?}",
        failed.err()
    );
    assert_eq!(budget.consumed, consumed + 1);
    observer
        .execute_batch("ALTER TABLE openmls_values_hidden RENAME TO openmls_values;")
        .unwrap();
    assert!(replay_state(&storage, &group_id) == before);
    assert_eq!(
        storage.group_replay_state_fingerprint(&group_id).unwrap(),
        fingerprint
    );
    assert!(storage.list_messages(&group_id, EpochId(0)).unwrap() == ledger);
    assert!(storage.list_queued_outbound_intents(&group_id).unwrap() == queued);
    let context = capture(&mut budget)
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
    let ledger = storage.list_messages(&group_id, EpochId(0)).unwrap();
    let queued = storage.list_queued_outbound_intents(&group_id).unwrap();
    let survey = || {
        survey(
            &storage,
            &group_id,
            0,
            V1_MAX_REWIND_COMMITS,
            &mut super::ForeignParents::default(),
        )
    };
    let healthy = survey().unwrap();
    assert!(healthy.contested && healthy.contexts.len() >= 2);
    assert!(healthy.replay_probe_count > 0);
    assert!(replay_state(&storage, &group_id) == before);
    let observer = capture_fault_observer(root.path());
    let native_before = capture_native_fingerprint(&observer);

    // A survey reads the anchor in memory and saves no snapshot to go back to.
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
    let zero_snapshot_survey = survey().expect("a survey must not touch cgka_group_snapshots");
    assert!(zero_snapshot_survey.contested);
    assert_eq!(branch_ids(&zero_snapshot_survey), branch_ids(&healthy));
    assert_eq!(
        zero_snapshot_survey.replay_probe_count,
        healthy.replay_probe_count
    );
    assert_eq!(capture_native_fingerprint(&observer), native_before);
    assert!(replay_state(&storage, &group_id) == before);

    // An anchor that cannot be read must surface as a storage error, count the
    // probes that earlier slices spent, preserve exact live state and work
    // rows, and leave recovery clean.
    let one_probe = |slot: &mut _| {
        super::candidate_peel_slice(
            &storage,
            &group_id,
            0,
            V1_MAX_REWIND_COMMITS,
            ReplayProfilePolicy::default(),
            MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS,
            slot,
            &mut super::ReplaySlice::new(&StoppedClock, Duration::ZERO, 1),
            &mut super::ForeignParents::default(),
        )
    };
    for spent in [0, 2] {
        let mut slot = None;
        for _ in 0..spent {
            assert!(one_probe(&mut slot).unwrap().is_none());
        }
        storage.fail_snapshot_restores_for_test(Some(std::sync::Arc::new(|_, name, _| {
            if name.starts_with("openmls-retained-anchor-") {
                return Err(cgka_traits::storage::StorageError::Busy(
                    "candidate-survey-anchor-fault".into(),
                ));
            }
            Ok(())
        })));
        let failed = match one_probe(&mut slot) {
            Err(failure) => failure,
            Ok(_) => panic!("an unreadable anchor must reach its caller"),
        };
        storage.fail_snapshot_restores_for_test(None);
        assert!(
            matches!(&failed.error, super::OpenMlsProjectionError::Storage(detail)
            if detail.contains("candidate-survey-anchor-fault"))
        );
        assert_eq!(failed.replay_probe_count, spent);
        assert!(slot.is_none(), "a failed survey keeps no progress");
    }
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
    let alice_signer = device_signer(&alice_storage, &alice.self_id());
    let mut alice_mls = load_group(&alice_storage, &group_id);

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
        .load_psks(alice_provider.storage())
        .unwrap();
    let mut updater = builder.app_data_dictionary_updater();
    updater.set(ComponentData::from_parts(
        cgka_traits::app_components::SAFE_AAD_COMPONENT_ID,
        cgka_traits::app_components::encode_components_list(&BTreeSet::new()).into(),
    ));
    let app_data_changes = updater.changes();
    builder.with_app_data_dictionary_updates(app_data_changes);
    let (enable_commit, _, _) = builder
        .build(alice_provider.crypto(), &alice_signer, |_| true)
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
    let mut bob_mls = load_group(&bob_storage, &group_id);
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
    let forbidden_msg = group_message(&group_id, &forbidden_bytes);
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
    let honest_msg = group_message(&group_id, &honest_bytes);
    let honest_digest = super::project_mls_message(&honest_msg.payload)
        .unwrap()
        .message_digest;

    // Candidate probe drops the forbidden-AAD proposal individually while still materializing the commit.
    let mut rejected_proposals = Vec::new();
    let probe = with_replay_context(
        &bob_storage,
        &group_id,
        &super::PrevalidatedOwnCommits::default(),
        ReplayProfilePolicy::default(),
        |ctx| {
            super::probe_candidate_path(
                ctx,
                vec![honest_msg.clone()],
                &[honest_digest],
                &super::PendingReplayMessages::new(std::slice::from_ref(&forbidden_msg)).unwrap(),
                &mut super::ReplayBudget::for_pass(1, V1_MAX_REWIND_COMMITS),
                &mut rejected_proposals,
            )
        },
    )
    .unwrap();
    let super::CandidatePathProbeResult::Materialized(candidate) = probe else {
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
    let direct = replay(
        &bob_storage,
        &group_id,
        std::slice::from_ref(&forbidden_msg),
        &super::PrevalidatedOwnCommits::default(),
    );
    assert!(matches!(
        direct,
        Err(super::OpenMlsProjectionError::RejectedProposal {
            ref message_id,
            category: cgka_traits::ingest::ProposalRejectionCategory::InvalidEncoding,
        }) if message_id == &forbidden_hex
    ));
}
