//! MIP-03 policy guards.
//!
//! Engine policy guards and proposal admission, including own SelfRemove echo
//! filtering. Direct target-side auto-committer decision proof remains a gap.
//!
//! Admin-related guards are enforced through Marmot group data and capability
//! tracking rather than by OpenMLS alone.

#![expect(
    clippy::disallowed_methods,
    reason = "tests load OpenMLS state directly to assert what the engine persisted"
)]

use crate::support::{
    app_payload_for, encode_admin_policy_for_test, group_request, route_group_message,
};
use crate::support::{pad32, selfremove_registry};

use cgka_engine::canonicalization::DroppedMessageReason;
use cgka_engine::commit_class::classify_staged_commit;
use cgka_engine::provider::{EngineCrypto, EngineOpenMlsProvider, new_crypto};
use cgka_engine::{DEFAULT_CIPHERSUITE, Engine};
use cgka_traits::app_components::{
    AppComponentData, GROUP_ADMIN_POLICY_COMPONENT_ID, GROUP_PROFILE_COMPONENT_ID,
    encode_component_vectors, encode_quic_varint,
};
use cgka_traits::capabilities::Feature;
use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, SendIntent, SendResult};
use cgka_traits::ingest::{IngestOutcome, ProposalRejectionCategory};
use cgka_traits::message::MessageState;
use cgka_traits::storage::{MessageStorage, StorageProvider};
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::types::{GroupId, MemberId, MessageId};
use openmls::group::MlsGroup;
use openmls::messages::external_proposals::JoinProposal;
use openmls::messages::proposals::{AppDataUpdateOperation, PreSharedKeyProposal, Proposal};
use openmls::prelude::{
    BasicCredential, Capabilities, CredentialType, CredentialWithKey, LeafNodeParameters,
    MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProcessedMessageContent,
};
use openmls::schedule::PreSharedKeyId;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider as _;
use sha2::Digest as _;
use storage_sqlite::SqliteAccountStorage;
use tls_codec::{Deserialize as _, Serialize as _};

use crate::capabilities::fixtures::{
    builder, confirm_legacy_group, create_legacy_group, current, current_builder,
    current_with_storage, found_group, legacy, legacy_builder, legacy_with_storage,
    load_group_and_signer, memory, mock_peeler, publish, publish_invite,
};
use crate::support::raw_inbox::join_raw;

fn canonicalization_message_id(msg: &TransportMessage) -> String {
    // Stored OpenMLS canonicalization keys commit candidates by MLS payload
    // digest, not by the transport envelope id used by the live ingest path.
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(&msg.payload))
}

fn raw_message(message: MlsMessageOut, group_id: &GroupId, source: &str) -> TransportMessage {
    let payload = message
        .tls_serialize_detached()
        .expect("serialize OpenMLS message");
    crate::capabilities::fixtures::raw_message(payload, group_id, source)
}

fn self_update_proposal(
    storage: &SqliteAccountStorage,
    crypto: &EngineCrypto,
    sender: &MemberId,
    group_id: &GroupId,
) -> TransportMessage {
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(crypto, storage.mls_storage());
    let (mut group, signer) = load_group_and_signer(storage, sender, group_id);
    let (message, _) = group
        .propose_self_update(&provider, &signer, LeafNodeParameters::default())
        .expect("build valid self-update proposal");
    raw_message(message, group_id, "raw-self-update")
}

fn app_data_update_proposal(
    storage: &SqliteAccountStorage,
    crypto: &EngineCrypto,
    sender: &MemberId,
    group_id: &GroupId,
    data: Vec<u8>,
) -> TransportMessage {
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(crypto, storage.mls_storage());
    let (mut group, signer) = load_group_and_signer(storage, sender, group_id);
    let (message, _) = group
        .propose_app_data_update(
            &provider,
            &signer,
            GROUP_PROFILE_COMPONENT_ID,
            AppDataUpdateOperation::Update(data.into()),
        )
        .expect("build AppDataUpdate proposal");
    raw_message(message, group_id, "raw-app-data-update")
}

fn unsupported_psk_proposal(
    storage: &SqliteAccountStorage,
    crypto: &EngineCrypto,
    sender: &MemberId,
    group_id: &GroupId,
) -> TransportMessage {
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(crypto, storage.mls_storage());
    let (mut group, signer) = load_group_and_signer(storage, sender, group_id);
    let psk_id = PreSharedKeyId::external(vec![9u8; 32], vec![0u8; 32]);
    let (message, _) = group
        .propose_pre_shared_key(&provider, &signer, psk_id)
        .expect("build unsupported PSK proposal");
    raw_message(message, group_id, "raw-psk")
}

fn raw_self_remove_proposal(
    storage: &SqliteAccountStorage,
    crypto: &EngineCrypto,
    sender: &MemberId,
    group_id: &GroupId,
) -> TransportMessage {
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(crypto, storage.mls_storage());
    let (mut group, signer) = load_group_and_signer(storage, sender, group_id);
    let message = group
        .leave_group_via_self_remove(&provider, &signer)
        .expect("build raw SelfRemove proposal");
    raw_message(message, group_id, "raw-self-remove")
}

fn establish_current_group(
    creator: &mut Engine<SqliteAccountStorage>,
    invitee: &mut Engine<SqliteAccountStorage>,
    invitee_is_admin: bool,
    name: &str,
) -> GroupId {
    let invitee_id = invitee.self_id();
    let invitee_kp = invitee.fresh_key_package().unwrap();
    let request = CreateGroupRequest {
        initial_admins: invitee_is_admin.then_some(invitee_id).into_iter().collect(),
        ..group_request(name, vec![invitee_kp])
    };
    let (group_id, mut welcomes) = found_group(creator, request);
    join_raw(invitee, welcomes.remove(0)).unwrap();
    group_id
}

fn invite_carol(
    alice: &mut Engine<SqliteAccountStorage>,
    bob: &mut Engine<SqliteAccountStorage>,
    carol: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
) {
    let (commit, mut welcomes) =
        publish_invite(alice, group_id, carol.fresh_key_package().unwrap());
    bob.ingest(commit).unwrap();
    bob.converge_stored_openmls_messages_at(group_id, 1_000_000)
        .expect("bob applies Carol's invite");
    join_raw(carol, welcomes.remove(0)).unwrap();
}

/// Stage a commit carrying exactly `proposals` (by value) against `mls_group`
/// using `signer`, then return whether the engine's allowlist would require the
/// committer to be an admin. The pending commit is cleared afterward so the
/// group can be reused.
fn requires_admin_for_proposals(
    storage: &SqliteAccountStorage,
    crypto: &EngineCrypto,
    mls_group: &mut MlsGroup,
    signer: &SignatureKeyPair,
    proposals: Vec<Proposal>,
) -> bool {
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(crypto, storage.mls_storage());
    mls_group
        .commit_builder()
        .add_proposals(proposals)
        .load_psks(provider.storage())
        .expect("load psks")
        .build(provider.crypto(), signer, |_| true)
        .expect("build commit")
        .stage_commit(&provider)
        .expect("stage commit");
    let staged = mls_group.pending_commit().expect("pending commit staged");
    let requires_admin =
        classify_staged_commit(mls_group, staged, Some(mls_group.own_leaf_index()))
            .expect("classify the staged commit")
            .requires_admin();
    mls_group
        .clear_pending_commit(provider.storage())
        .expect("clear pending commit");
    requires_admin
}

fn spoofed_leaf(signer: &SignatureKeyPair, victim: &MemberId) -> LeafNodeParameters {
    let spoofed_credential = CredentialWithKey {
        credential: BasicCredential::new(victim.as_slice().to_vec()).into(),
        signature_key: signer.public().into(),
    };
    LeafNodeParameters::builder()
        .with_credential_with_key(spoofed_credential)
        .build()
}

fn spoofed_self_update_commit(
    storage: &SqliteAccountStorage,
    crypto: &EngineCrypto,
    attacker: &MemberId,
    victim: &MemberId,
    group_id: &GroupId,
) -> TransportMessage {
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(crypto, storage.mls_storage());
    let (mut mls_group, signer) = load_group_and_signer(storage, attacker, group_id);
    let leaf_node_parameters = spoofed_leaf(&signer, victim);
    let commit_bundle = mls_group
        .self_update(&provider, &signer, leaf_node_parameters)
        .expect("attacker can build spoofed self-update at OpenMLS layer");
    let (commit_out, _welcome_opt, _group_info) = commit_bundle.into_contents();
    raw_message(commit_out, group_id, "malicious-openmls")
}

fn spoofed_update_proposal(
    storage: &SqliteAccountStorage,
    crypto: &EngineCrypto,
    attacker: &MemberId,
    victim: &MemberId,
    group_id: &GroupId,
) -> TransportMessage {
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(crypto, storage.mls_storage());
    let (mut mls_group, signer) = load_group_and_signer(storage, attacker, group_id);
    let leaf_node_parameters = spoofed_leaf(&signer, victim);
    let (proposal_out, _proposal_ref) = mls_group
        .propose_self_update(&provider, &signer, leaf_node_parameters)
        .expect("attacker can build spoofed update proposal at OpenMLS layer");
    raw_message(proposal_out, group_id, "malicious-openmls-proposal")
}

fn commit_pending_proposals(
    storage: &SqliteAccountStorage,
    crypto: &EngineCrypto,
    committer: &MemberId,
    group_id: &GroupId,
    proposal: &TransportMessage,
) -> TransportMessage {
    store_pending_proposal(storage, crypto, committer, group_id, proposal);
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(crypto, storage.mls_storage());
    let (mut mls_group, signer) = load_group_and_signer(storage, committer, group_id);
    let (commit_out, _welcome_opt, _group_info) = mls_group
        .commit_to_pending_proposals(&provider, &signer)
        .expect("committer can build by-reference update commit");
    raw_message(commit_out, group_id, "raw-openmls-commit")
}

fn store_pending_proposal(
    storage: &SqliteAccountStorage,
    crypto: &EngineCrypto,
    member: &MemberId,
    group_id: &GroupId,
    proposal: &TransportMessage,
) {
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(crypto, storage.mls_storage());
    let (mut mls_group, _) = load_group_and_signer(storage, member, group_id);
    // Re-process and store the by-reference proposal into the committer's live
    // OpenMLS proposal store so `commit_to_pending_proposals` can pick it up.
    //
    // The engine no longer leaves an observed proposal in a non-committing
    // member's live OpenMLS store (mdk#154): doing so tripped OpenMLS's
    // `create_message` PendingProposal guard and blocked all outbound app
    // payloads. The engine never commits received Update proposals by reference
    // (only the SelfRemove auto-committer commits received proposals), so this
    // test stages the by-reference commit explicitly here, exactly as a
    // hypothetical malicious/legacy committer would have, instead of relying on
    // an engine side-effect that no longer exists.
    let proposal_in = MlsMessageIn::tls_deserialize_exact(proposal.payload.as_slice())
        .expect("deserialize by-reference proposal");
    let protocol = match proposal_in.extract() {
        MlsMessageBodyIn::PrivateMessage(p) => openmls::framing::ProtocolMessage::from(p),
        MlsMessageBodyIn::PublicMessage(p) => openmls::framing::ProtocolMessage::from(p),
        other => panic!("expected a protocol message proposal, got {other:?}"),
    };
    let processed = mls_group
        .process_message(&provider, protocol)
        .expect("committer processes the by-reference proposal");
    match processed.into_content() {
        ProcessedMessageContent::ProposalMessage(queued) => {
            mls_group
                .store_pending_proposal(provider.storage(), *queued)
                .expect("committer stores the by-reference proposal");
        }
        other => panic!("expected a proposal message, got {other:?}"),
    }
}

fn external_join_proposal_with_signature(
    group_id: &GroupId,
    epoch: u64,
    valid_signature: bool,
) -> TransportMessage {
    let key_package_signer = SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm())
        .expect("external join key package signer");
    let other_signer = SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm())
        .expect("alternate external join signer");
    let proposal_signer = if valid_signature {
        &key_package_signer
    } else {
        &other_signer
    };
    let credential_with_key = CredentialWithKey {
        credential: BasicCredential::new(pad32(b"external-joiner")).into(),
        signature_key: key_package_signer.public().into(),
    };
    let key_package = openmls::key_packages::KeyPackage::builder()
        .leaf_node_capabilities(Capabilities::new(
            None,
            Some(&[DEFAULT_CIPHERSUITE]),
            None,
            None,
            Some(&[CredentialType::Basic]),
        ))
        .build(
            DEFAULT_CIPHERSUITE,
            &OpenMlsRustCrypto::default(),
            &key_package_signer,
            credential_with_key,
        )
        .expect("build external join key package")
        .key_package()
        .clone();
    let proposal_out = JoinProposal::new::<
        <OpenMlsRustCrypto as openmls_traits::OpenMlsProvider>::StorageProvider,
    >(
        key_package,
        openmls::group::GroupId::from_slice(group_id.as_slice()),
        openmls::group::GroupEpoch::from(epoch),
        proposal_signer,
    )
    .expect("build external join proposal");
    raw_message(proposal_out, group_id, "external-join-proposal")
}

#[test]
fn inbound_self_update_rejects_account_identity_spoofing() {
    // A non-admin self-update is an allowed commit shape, but the new update
    // path leaf must still prove and preserve the committer's account identity.
    // Without Marmot's per-update validation, OpenMLS accepts a self-update that
    // keeps Bob's MLS signature key while changing the credential identity to
    // Alice's admin account pubkey.
    let mut alice = legacy(b"alice");
    let (mut bob, bob_storage) = legacy_with_storage(b"bob");
    let bob_kp = bob.fresh_key_package().unwrap();

    let (group_id, mut welcomes) = create_legacy_group(
        &mut alice,
        group_request("spoofed-self-update", vec![bob_kp]),
    );
    join_raw(&mut bob, welcomes.remove(0)).unwrap();

    let before_epoch = alice.epoch(&group_id).expect("alice has group");
    let crypto = new_crypto();
    let spoofed = spoofed_self_update_commit(
        &bob_storage,
        &crypto,
        &bob.self_id(),
        &alice.self_id(),
        &group_id,
    );

    let spoofed_id = canonicalization_message_id(&spoofed);

    let outcome = alice.ingest(spoofed).unwrap();
    assert!(
        matches!(outcome, IngestOutcome::Buffered { .. }),
        "same-epoch commits are classified against the frozen pass, got {outcome:?}"
    );
    let result = alice
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("convergence should classify spoofed update");
    assert!(
        result.accepted_commits.is_empty(),
        "spoofed self-update must not be accepted, got {result:?}"
    );
    assert!(
        result.dropped_messages.iter().any(|dropped| {
            dropped.message_id == spoofed_id
                && dropped.reason == DroppedMessageReason::InvalidAgainstCandidateState
        }),
        "spoofed self-update must be terminally invalidated, got {result:?}"
    );
    assert_eq!(alice.epoch(&group_id).unwrap(), before_epoch);
}

#[test]
fn inbound_by_reference_update_rejects_account_identity_spoofing() {
    // Preserve standalone proof rejection and the later by-reference refusal.
    // Because the rejected proposal is never re-admitted, the later commit
    // does not independently isolate the staged Update proof validator.
    // Keep the real inputs rather than constructing an accepted spoof.
    // Bob's standalone spoof fails first; Alice's later real by-reference
    // commit must stay refused across the recipient's durable reconstruction.
    let (mut alice, alice_storage) = legacy_with_storage(b"alice");
    let (mut bob, bob_storage) = legacy_with_storage(b"bob");
    let (mut carol, carol_storage) = legacy_with_storage(b"carol");
    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();

    let (group_id, mut welcomes) = create_legacy_group(
        &mut alice,
        group_request("spoofed-by-reference-update", vec![bob_kp, carol_kp]),
    );
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    join_raw(&mut carol, welcomes.remove(0)).unwrap();

    let crypto = new_crypto();
    let spoofed_proposal = spoofed_update_proposal(
        &bob_storage,
        &crypto,
        &bob.self_id(),
        &alice.self_id(),
        &group_id,
    );
    let rejected_proposal_id =
        MessageId::new(sha2::Sha256::digest(&spoofed_proposal.payload).to_vec());

    for outcome in [
        alice.ingest(spoofed_proposal.clone()).unwrap(),
        carol.ingest(spoofed_proposal.clone()).unwrap(),
    ] {
        assert!(
            matches!(
                outcome,
                IngestOutcome::Rejected {
                    category: ProposalRejectionCategory::InvalidEncoding
                }
            ),
            "invalid standalone Update must be rejected before pending storage, got {outcome:?}"
        );
    }
    assert_eq!(
        carol_storage
            .get_message(&rejected_proposal_id)
            .expect("rejected proposal remains diagnosable")
            .state,
        cgka_traits::message::MessageState::Failed
    );
    assert!(
        carol.drain_auto_publish().is_empty(),
        "a rejected proposal cannot schedule auto-commit work"
    );

    let before_epoch = carol.epoch(&group_id).expect("carol has group");
    let by_reference_commit = commit_pending_proposals(
        &alice_storage,
        &crypto,
        &alice.self_id(),
        &group_id,
        &spoofed_proposal,
    );
    let commit_id = canonicalization_message_id(&by_reference_commit);

    let outcome = carol.ingest(by_reference_commit).unwrap();
    assert!(
        matches!(outcome, IngestOutcome::Buffered { .. }),
        "same-epoch commits are classified against the frozen pass, got {outcome:?}"
    );
    let result = carol
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("convergence should classify spoofed by-reference update");
    assert!(
        result.accepted_commits.is_empty(),
        "spoofed by-reference Update must not be accepted, got {result:?}"
    );
    assert!(
        result.dropped_messages.iter().any(|dropped| {
            dropped.message_id == commit_id
                && dropped.reason == DroppedMessageReason::InvalidAgainstCandidateState
        }),
        "spoofed by-reference Update must be terminally invalidated, got {result:?}"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), before_epoch);

    // A rejected proposal is terminal durable input, not pending work that a
    // restart can accidentally hydrate or schedule.
    drop(carol);
    let mut reopened = builder(
        b"carol",
        carol_storage.clone(),
        selfremove_registry(),
        mock_peeler(),
    )
    .build()
    .unwrap();
    reopened
        .hydrate_all_stored_groups()
        .expect("reopen after rejected proposal");
    assert!(reopened.drain_auto_publish().is_empty());
    assert_eq!(
        carol_storage
            .get_message(&rejected_proposal_id)
            .expect("rejected proposal remains failed after reopen")
            .state,
        cgka_traits::message::MessageState::Failed
    );
}

#[test]
fn current_by_reference_non_admin_update_is_rejected_at_commit() {
    let (mut alice, alice_storage) = current_with_storage(b"alice-by-ref-current");
    let (mut bob, bob_storage) = current_with_storage(b"bob-by-ref-current");
    let (mut carol, carol_storage) = current_with_storage(b"carol-by-ref-current");
    let group_id = establish_current_group(&mut alice, &mut bob, false, "current-by-reference");
    invite_carol(&mut alice, &mut bob, &mut carol, &group_id);

    let crypto = new_crypto();
    let proposal = self_update_proposal(&bob_storage, &crypto, &bob.self_id(), &group_id);
    store_pending_proposal(
        &carol_storage,
        &crypto,
        &carol.self_id(),
        &group_id,
        &proposal,
    );
    let commit = commit_pending_proposals(
        &alice_storage,
        &crypto,
        &alice.self_id(),
        &group_id,
        &proposal,
    );
    let before_epoch = carol.epoch(&group_id).expect("carol has current group");

    let commit_id = canonicalization_message_id(&commit);
    let outcome = carol.ingest(commit).unwrap();
    assert!(
        matches!(outcome, IngestOutcome::Buffered { .. }),
        "same-epoch commits are classified against the frozen pass, got {outcome:?}"
    );
    let result = carol
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("convergence should classify unauthorized by-reference update");
    assert!(
        result.dropped_messages.iter().any(|dropped| {
            dropped.message_id == commit_id
                && dropped.reason == DroppedMessageReason::InvalidAgainstCandidateState
                && dropped.rejection_category
                    == Some(ProposalRejectionCategory::AuthorizationFailed)
        }),
        "commit-time revalidation must reject a non-admin by-reference Update, got {result:?}"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), before_epoch);
}

/// A Commit refused only because its committer is not an admin is terminal
/// `authorization_failed` (`protocol-core/convergence.md`), in a group that
/// does not require account devices. Bob, not an admin, commits Alice's Add
/// by reference; the proposal passes on its own, so the committer check is
/// the only refusal. Carol's replay drops the Commit with the category,
/// records one `Rejection` for it and stays at the parent (mdk#2647).
#[test]
fn a_non_admin_committing_an_admins_proposal_fails_authorization_on_replay() {
    use marmot_forensics::AuditEventKind;

    let audit_dir = tempfile::TempDir::new().unwrap();
    let audit_path = audit_dir.path().join("committer-check.jsonl");
    let recorder = crate::support::open_test_audit_recorder(&audit_path, "committer-check-test");
    let (mut alice, alice_storage) = current_with_storage(b"alice-committer-check");
    let (mut bob, bob_storage) = current_with_storage(b"bob-committer-check");
    let mut carol = current_builder(b"carol-committer-check", memory())
        .recorder(Box::new(recorder))
        .build()
        .unwrap();
    let group_id = establish_current_group(&mut alice, &mut bob, false, "committer-check");
    invite_carol(&mut alice, &mut bob, &mut carol, &group_id);

    let crypto = new_crypto();
    let dave_kp = current(b"dave-committer-check")
        .fresh_key_package()
        .unwrap();
    let MlsMessageBodyIn::KeyPackage(dave_kp) =
        MlsMessageIn::tls_deserialize_exact(dave_kp.bytes())
            .unwrap()
            .extract()
    else {
        panic!("expected a KeyPackage")
    };
    let dave_kp = dave_kp
        .validate(&crypto, openmls::prelude::ProtocolVersion::Mls10)
        .unwrap();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let (mut alice_group, alice_signer) =
        load_group_and_signer(&alice_storage, &alice.self_id(), &group_id);
    let (add, _) = alice_group
        .propose_add_member(&provider, &alice_signer, &dave_kp)
        .expect("raw OpenMLS builds the Add proposal");
    alice_group
        .clear_pending_proposals(provider.storage())
        .unwrap();
    let proposal = raw_message(add, &group_id, "raw-add");
    let outcome = carol.ingest(proposal.clone()).unwrap();
    assert!(
        matches!(outcome, IngestOutcome::Processed),
        "an admin's Add proposal is admitted: {outcome:?}"
    );
    let commit =
        commit_pending_proposals(&bob_storage, &crypto, &bob.self_id(), &group_id, &proposal);
    let commit_id = canonicalization_message_id(&commit);
    let before_epoch = carol.epoch(&group_id).unwrap();

    carol.ingest(commit).unwrap();
    let result = carol
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("the committer check is a terminal disposition");
    assert!(result.accepted_commits.is_empty(), "{result:?}");
    let dropped = result
        .dropped_messages
        .iter()
        .find(|dropped| dropped.message_id == commit_id)
        .unwrap_or_else(|| panic!("dropped: {:?}", result.dropped_messages));
    assert_eq!(
        (dropped.reason, dropped.rejection_category),
        (
            DroppedMessageReason::InvalidAgainstCandidateState,
            Some(ProposalRejectionCategory::AuthorizationFailed)
        )
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), before_epoch);

    drop(carol);
    let expected_commit_ref =
        marmot_forensics::v5::EngineMessageRef::from_message_id(&hex::decode(&commit_id).unwrap())
            .unwrap()
            .as_str()
            .to_owned();
    let rejections = crate::support::read_operational_audit_rows(&audit_path)
        .into_iter()
        .filter_map(|event| match event.kind {
            AuditEventKind::Rejection { msg_id, reason } => Some((msg_id, reason)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rejections,
        vec![(expected_commit_ref, "authorization_failed".to_string())]
    );
}

#[test]
fn standalone_update_authorization_is_profile_specific() {
    let mut alice = current(b"alice-current");
    let (mut bob, bob_storage) = current_with_storage(b"bob-current");
    let group_id = establish_current_group(&mut alice, &mut bob, false, "current-proposal-policy");

    let crypto = new_crypto();
    let current_update = self_update_proposal(&bob_storage, &crypto, &bob.self_id(), &group_id);
    let outcome = alice.ingest(current_update).unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::Rejected {
                category: ProposalRejectionCategory::AuthorizationFailed
            }
        ),
        "current-profile non-admin standalone Update must be unauthorized, got {outcome:?}"
    );
    assert!(alice.drain_auto_publish().is_empty());

    // Existing legacy groups keep the deployed ordinary MLS member-update
    // proposal flow. This is deliberately not inferred from the new-engine
    // default; it follows the group's independently classified wire profile.
    let mut legacy_alice = legacy(b"alice-legacy");
    let (mut legacy_bob, legacy_bob_storage) = legacy_with_storage(b"bob-legacy");
    let legacy_bob_kp = legacy_bob.fresh_key_package().unwrap();
    let (legacy_group_id, mut welcomes) = create_legacy_group(
        &mut legacy_alice,
        group_request("legacy-proposal-policy", vec![legacy_bob_kp]),
    );
    join_raw(&mut legacy_bob, welcomes.remove(0)).unwrap();
    let legacy_update = self_update_proposal(
        &legacy_bob_storage,
        &crypto,
        &legacy_bob.self_id(),
        &legacy_group_id,
    );
    assert!(matches!(
        legacy_alice.ingest(legacy_update).unwrap(),
        IngestOutcome::Processed
    ));
}

#[test]
fn standalone_proposal_gate_distinguishes_authorization_encoding_support_and_signature() {
    use marmot_forensics::AuditEventKind;

    let audit_dir = tempfile::TempDir::new().unwrap();
    let audit_path = audit_dir.path().join("proposal-rejections.jsonl");
    let recorder = crate::support::open_test_audit_recorder(&audit_path, "proposal-gate-test");
    let alice_storage = memory();
    let mut alice = current_builder(b"alice-proposal-gate", alice_storage.clone())
        .recorder(Box::new(recorder))
        .build()
        .unwrap();
    let (mut bob, bob_storage) = current_with_storage(b"bob-proposal-gate");
    let (mut carol, carol_storage) = current_with_storage(b"carol-proposal-gate");
    let (mut dave, dave_storage) = current_with_storage(b"dave-proposal-gate");
    let (mut frank, frank_storage) = current_with_storage(b"frank-proposal-gate");
    let invalid_group = establish_current_group(&mut alice, &mut bob, true, "invalid-component");
    let unauthorized_group =
        establish_current_group(&mut alice, &mut carol, false, "unauthorized-component");
    let unsupported_group =
        establish_current_group(&mut alice, &mut dave, false, "unsupported-proposal");
    let self_remove_group =
        establish_current_group(&mut alice, &mut frank, true, "invalid-self-remove");

    let crypto = new_crypto();
    let invalid_component = app_data_update_proposal(
        &bob_storage,
        &crypto,
        &bob.self_id(),
        &invalid_group,
        vec![0xff],
    );
    let unauthorized_component = app_data_update_proposal(
        &carol_storage,
        &crypto,
        &carol.self_id(),
        &unauthorized_group,
        encode_component_vectors(&[b"new name", b"description"]),
    );
    let unsupported =
        unsupported_psk_proposal(&dave_storage, &crypto, &dave.self_id(), &unsupported_group);
    let invalid_signature = external_join_proposal_with_signature(
        &unauthorized_group,
        alice.epoch(&unauthorized_group).unwrap().0,
        false,
    );
    let invalid_self_remove = raw_self_remove_proposal(
        &frank_storage,
        &crypto,
        &frank.self_id(),
        &self_remove_group,
    );

    for (proposal, expected_category) in [
        (
            invalid_component,
            ProposalRejectionCategory::InvalidEncoding,
        ),
        (
            unauthorized_component,
            ProposalRejectionCategory::AuthorizationFailed,
        ),
        (unsupported, ProposalRejectionCategory::UnsupportedProposal),
        (
            invalid_signature,
            ProposalRejectionCategory::InvalidSignature,
        ),
        (
            invalid_self_remove,
            ProposalRejectionCategory::InvalidSelfRemove,
        ),
    ] {
        let outcome = alice.ingest(proposal).unwrap();
        assert_eq!(
            outcome,
            IngestOutcome::Rejected {
                category: expected_category,
            },
            "proposal rejection must be terminal, got {outcome:?}"
        );
    }
    assert!(alice.drain_auto_publish().is_empty());

    drop(alice);
    let events = crate::support::read_operational_audit_rows(&audit_path);
    let rejection_classes = events
        .iter()
        .filter_map(|event| match &event.kind {
            AuditEventKind::Rejection { reason, .. } => Some(reason.as_str()),
            _ => None,
        })
        .collect::<std::collections::BTreeSet<_>>();
    for expected in [
        "authorization_failed",
        "invalid_encoding",
        "unsupported_proposal",
        "invalid_signature",
        "invalid_self_remove",
    ] {
        assert!(
            rejection_classes.contains(expected),
            "missing privacy-safe rejection class {expected}: {rejection_classes:?}"
        );
    }
}

#[test]
fn external_join_proposal_is_rejected_before_pending_state() {
    let (mut alice, alice_storage) = legacy_with_storage(b"alice-external-join");
    let mut bob = legacy(b"bob-external-join");
    let bob_kp = bob.fresh_key_package().unwrap();
    let group_id = confirm_legacy_group(
        &mut alice,
        group_request("external-join-rejection", vec![bob_kp]),
    );

    let proposal =
        external_join_proposal_with_signature(&group_id, alice.epoch(&group_id).unwrap().0, true);
    assert_eq!(
        alice.ingest(proposal).unwrap(),
        IngestOutcome::Rejected {
            category: ProposalRejectionCategory::UnsupportedProposal,
        }
    );
    assert!(alice.drain_auto_publish().is_empty());

    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let mls_group = MlsGroup::load(
        provider.storage(),
        &openmls::group::GroupId::from_slice(group_id.as_slice()),
    )
    .expect("load group")
    .expect("group present");
    assert!(mls_group.pending_proposals().next().is_none());
}

#[test]
fn stale_standalone_proposal_never_schedules_or_reenters_pending_state() {
    let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    let alice_storage = memory();
    let mut alice = current_builder(b"alice-stale-proposal", alice_storage.clone())
        .convergence_clock(std::sync::Arc::new(clock.clone()))
        .build()
        .unwrap();
    let (mut bob, bob_storage) = current_with_storage(b"bob-stale-proposal");
    let group_id = establish_current_group(&mut alice, &mut bob, false, "stale-proposal");
    let crypto = new_crypto();
    let stale_self_remove =
        raw_self_remove_proposal(&bob_storage, &crypto, &bob.self_id(), &group_id);

    publish(
        &mut alice,
        SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("advanced".into()),
            description: None,
        },
    );

    let outcome = alice.ingest(stale_self_remove).unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::Buffered {
                epoch: cgka_traits::types::EpochId(1),
                ..
            }
        ),
        "in-horizon past-epoch proposal should be buffered for convergence without scheduling auto-commit, got {outcome:?}"
    );
    assert!(alice.drain_auto_publish().is_empty());
    // A past-epoch proposal must never enter live OpenMLS `pending_proposals`
    // or arm the SelfRemove auto-commit timer, and without a parked commit at
    // epoch 1 it must not open a convergence pass.
    let fresh = MlsGroup::load(
        alice_storage.mls_storage(),
        &openmls::group::GroupId::from_slice(group_id.as_slice()),
    )
    .unwrap()
    .unwrap();
    assert!(fresh.pending_proposals().next().is_none());
    assert_eq!(
        alice
            .scheduled_self_remove_auto_commit_delay_ms(&group_id)
            .unwrap(),
        None
    );
    clock.advance_ms(1_000);
    assert!(alice.advance_convergence(&group_id).unwrap().is_empty());
    assert!(alice.drain_auto_publish().is_empty());
    assert_eq!(
        alice
            .scheduled_self_remove_auto_commit_delay_ms(&group_id)
            .unwrap(),
        None
    );

    // Once the group advances beyond the rewind horizon (default max_rewind = 5),
    // a newly arriving proposal from epoch 3 has no retained anchor and still
    // takes the terminal `Stale { AlreadyAtEpoch }` path.
    let (mut carol, carol_storage) = current_with_storage(b"carol-stale-proposal");
    let (_, carol_welcome) = {
        let res = alice
            .send(SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages: vec![carol.fresh_key_package().unwrap()],
                initial_admins: vec![],
            })
            .unwrap();
        match res {
            SendResult::GroupEvolution {
                msg,
                welcomes,
                pending,
            } => {
                let w = crate::support::raw_inbox::seal_and_bind(&mut alice, &welcomes)
                    .into_iter()
                    .next()
                    .unwrap();
                alice.confirm_published(pending).unwrap();
                (msg, w)
            }
            other => panic!("expected GroupEvolution, got {other:?}"),
        }
    };
    crate::support::raw_inbox::join_raw(&mut carol, carol_welcome).unwrap();
    let beyond_horizon_self_remove =
        raw_self_remove_proposal(&carol_storage, &crypto, &carol.self_id(), &group_id);
    for step in 0..6 {
        publish(
            &mut alice,
            SendIntent::UpdateGroupData {
                group_id: group_id.clone(),
                name: Some(format!("advanced-{step}")),
                description: None,
            },
        );
    }
    let beyond_outcome = alice.ingest(beyond_horizon_self_remove).unwrap();
    assert!(
        matches!(
            beyond_outcome,
            IngestOutcome::Stale {
                reason: cgka_traits::ingest::StaleReason::AlreadyAtEpoch {
                    current: cgka_traits::types::EpochId(9),
                    msg_epoch: cgka_traits::types::EpochId(3),
                }
            }
        ),
        "beyond-horizon past-epoch proposal should still return AlreadyAtEpoch, got {beyond_outcome:?}"
    );
    let fresh = MlsGroup::load(
        alice_storage.mls_storage(),
        &openmls::group::GroupId::from_slice(group_id.as_slice()),
    )
    .unwrap()
    .unwrap();
    assert!(fresh.pending_proposals().next().is_none());
}

/// Carol has settled alice's epoch-1 branch and retained its anchor; bob's
/// competing commit is withheld, and eve — a member only bob's branch knows —
/// has authored a `Leave` proposal. Carol therefore cannot authenticate that
/// proposal's sender until the competing parent arrives, which is the
/// parent-dependent shape both tests below need.
fn carol_holding_a_parent_dependent_fork_proposal() -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    GroupId,
    TransportMessage,
    TransportMessage,
) {
    let mut alice = legacy(b"alice-parent-dependent");
    let mut bob = legacy(b"bob-parent-dependent");
    let (mut carol, carol_storage) = legacy_with_storage(b"carol-parent-dependent");
    let mut david = legacy(b"david-parent-dependent");
    let mut eve = legacy(b"eve-parent-dependent");

    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, mut welcomes) = create_legacy_group(
        &mut alice,
        CreateGroupRequest {
            required_features: vec![Feature("self-remove")],
            initial_admins: vec![bob.self_id()],
            ..group_request("parent-dependent-proposal", vec![bob_kp, carol_kp])
        },
    );
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    join_raw(&mut carol, welcomes.remove(0)).unwrap();

    let david_kp = david.fresh_key_package().unwrap();
    let alice_commit = publish(
        &mut alice,
        SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![david_kp],
            initial_admins: vec![],
        },
    );
    carol
        .buffer_openmls_convergence_message_at(&group_id, alice_commit, 1_000)
        .expect("buffer alice branch commit");
    carol
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("settle alice branch and retain the epoch-one anchor");
    assert_eq!(carol.epoch(&group_id).unwrap().0, 2);

    let eve_kp = eve.fresh_key_package().unwrap();
    let (bob_commit, bob_welcomes) = publish_invite(&mut bob, &group_id, eve_kp);
    let eve_welcome = bob_welcomes
        .into_iter()
        .find(|welcome| {
            matches!(
                &welcome.envelope,
                TransportEnvelope::Welcome { recipient } if recipient == &eve.self_id()
            )
        })
        .expect("bob welcome for eve");
    join_raw(&mut eve, eve_welcome).unwrap();

    let fork_proposal = match eve
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .unwrap()
    {
        SendResult::Proposal { msg } => msg,
        other => panic!("expected Proposal, got {other:?}"),
    };
    (carol, carol_storage, group_id, fork_proposal, bob_commit)
}

#[test]
fn parent_dependent_proposal_waits_for_retained_fork_parent() {
    let (mut carol, carol_storage, group_id, fork_proposal, bob_commit) =
        carol_holding_a_parent_dependent_fork_proposal();
    let proposal_message_id = MessageId::new(sha2::Sha256::digest(&fork_proposal.payload).to_vec());
    let proposal_id = canonicalization_message_id(&fork_proposal);

    let ingest_outcome = carol.ingest(fork_proposal).unwrap();
    assert!(
        matches!(ingest_outcome, IngestOutcome::Buffered { .. }),
        "parent-dependent authentication must defer until the candidate parent arrives, got {ingest_outcome:?}"
    );
    assert_ne!(
        carol_storage
            .get_message(&proposal_message_id)
            .expect("proposal durable row")
            .state,
        MessageState::Failed
    );

    carol
        .buffer_openmls_convergence_message_at(&group_id, bob_commit, 2_000)
        .expect("buffer competing fork commit");
    let result = carol
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("replay with retained alternate parent");
    assert!(
        !result.dropped_messages.iter().any(|dropped| {
            dropped.message_id == proposal_id
                && dropped.rejection_category == Some(ProposalRejectionCategory::InvalidSignature)
        }),
        "alternate-parent replay must not misclassify the proposal signature: {:?}",
        result.dropped_messages
    );
    assert_ne!(
        carol_storage
            .get_message(&proposal_message_id)
            .expect("proposal durable row after replay")
            .state,
        MessageState::Failed
    );
    // The alternate parent does not make this proposal canonical. Its positive
    // outcome is retained ownership while awaiting a canonical commit, not
    // acceptance into the live group's pending proposal store.
    assert!(result.deferred_messages.iter().any(|deferred| deferred.message_id == proposal_id && deferred.reason == cgka_engine::canonicalization::DeferredMessageReason::AwaitingCanonicalCommit));
    assert_eq!(
        carol_storage
            .get_message(&proposal_message_id)
            .unwrap()
            .state,
        MessageState::ConvergenceDeferred,
        "parent-dependent proposal remains explicitly owned for convergence"
    );
}

/// The same seam, reached through the retry lifecycle. It reports `Buffered`,
/// and a `Buffered` outcome is never the caller's to retire (AGENTS.md), so if
/// ingest does not retire the wrapper here then nothing does: the row would be
/// re-peeled on every later publish-cycle replay while still holding whatever
/// retry budget its lifecycle charges.
#[test]
fn a_retained_wrapper_is_retired_when_its_proposal_waits_for_its_fork_parent() {
    let (mut carol, carol_storage, group_id, fork_proposal, _bob_commit) =
        carol_holding_a_parent_dependent_fork_proposal();

    // Re-wrapped under a distinct transport id: wrapper and content are then
    // two rows, which is the only shape that has a wrapper to retire at all.
    let wrapper = TransportMessage {
        id: MessageId::new(b"parent-dependent-wrapper".to_vec()),
        ..fork_proposal
    };
    assert_ne!(
        wrapper.id,
        MessageId::new(sha2::Sha256::digest(&wrapper.payload).to_vec()),
        "the wrapper must not collapse onto its own content id"
    );

    // A staged publish halts ingest, so the wrapper is retained for replay
    // instead of peeling now.
    let pending = match carol
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .expect("self-update stages")
    {
        SendResult::GroupEvolution { pending, .. } => pending,
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    assert!(matches!(
        carol.ingest(wrapper.clone()).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    assert_eq!(
        carol_storage.get_message(&wrapper.id).unwrap().state,
        MessageState::Retryable
    );

    // The replay peels the retained row, fails sender authentication on the
    // still-missing fork parent, and hands the content to the pass.
    carol.publish_failed(pending).unwrap();

    assert_eq!(
        carol_storage.get_message(&wrapper.id).unwrap().state,
        MessageState::Processed,
        "the seam that buffers the proposal owns retiring its wrapper"
    );
    assert!(matches!(
        carol.ingest(wrapper).unwrap(),
        IngestOutcome::Ignored {
            category: cgka_traits::ingest::InputRejectionCategory::Duplicate
        }
    ));
}

#[test]
fn ordinary_commit_allowlist_accepts_self_update_and_requires_admin_for_psk() {
    // This classifier boundary covers pure SelfUpdate and repeated PSK
    // preparation. The real SelfRemove-only shape has its own test below.
    let (mut alice, alice_storage) = legacy_with_storage(b"alice");
    let mut bob = legacy(b"bob");
    let mut carol = legacy(b"carol");
    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();

    let group_id = confirm_legacy_group(
        &mut alice,
        CreateGroupRequest {
            required_features: vec![Feature("self-remove")],
            ..group_request("allowlist", vec![bob_kp, carol_kp])
        },
    );

    let crypto = new_crypto();
    let (mut group, signer) = load_group_and_signer(&alice_storage, &alice.self_id(), &group_id);

    // (a) Pure self-update: no by-reference proposals, just a path. ACCEPTED.
    assert!(
        !requires_admin_for_proposals(&alice_storage, &crypto, &mut group, &signer, vec![]),
        "a pure self-update commit must be allowed for non-admins"
    );

    // PSK-only commit. REJECTED (requires admin).
    let psk_id = PreSharedKeyId::external(vec![7u8; 32], vec![0u8; 32]);
    psk_id
        .store(
            &EngineOpenMlsProvider::<SqliteAccountStorage>::new(
                &crypto,
                alice_storage.mls_storage(),
            ),
            &[9u8; 32],
        )
        .expect("store psk secret");
    let psk_proposal = Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(psk_id)));
    assert!(
        requires_admin_for_proposals(
            &alice_storage,
            &crypto,
            &mut group,
            &signer,
            vec![psk_proposal.clone()],
        ),
        "a PreSharedKey commit must require admin"
    );

    // Repeat PSK preparation after the previous helper cleared its staged commit.
    // This checks retrying the same shape, not a second proposal combination.
    assert!(
        requires_admin_for_proposals(
            &alice_storage,
            &crypto,
            &mut group,
            &signer,
            vec![psk_proposal],
        ),
        "repeated PSK preparation must still require admin"
    );
}

#[test]
fn non_admin_commit_allowlist_accepts_self_remove_only_commit() {
    // spec/protocol-core/group-messaging.md:46-53 shape (b): a SelfRemove-only
    // commit that processes a pending SelfRemove proposal by reference is
    // allowed for non-admins. We drive the engine's real auto-commit (bob, a
    // non-admin, self-removes; a remaining member stages a SelfRemove-only
    // commit) and assert the allowlist classifies that staged commit as
    // not-admin-required.
    let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    let alice_storage = memory();
    let mut alice = legacy_builder(b"alice", alice_storage.clone())
        .convergence_clock(std::sync::Arc::new(clock.clone()))
        .build()
        .unwrap();
    let mut bob = legacy(b"bob");
    let mut carol = legacy(b"carol");
    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();

    let (group_id, mut welcomes) = create_legacy_group(
        &mut alice,
        CreateGroupRequest {
            required_features: vec![Feature("self-remove")],
            ..group_request("self-remove-only", vec![bob_kp, carol_kp])
        },
    );
    join_raw(&mut bob, welcomes.remove(0)).unwrap();

    // Bob (non-admin) self-removes -> SelfRemove proposal.
    let leave = bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .unwrap();
    let proposal = match leave {
        SendResult::Proposal { msg } => msg,
        other => panic!("expected SelfRemove proposal, got {other:?}"),
    };
    let routed = route_group_message(proposal, &group_id);
    // Alice ingests bob's SelfRemove and schedules the deferred auto-commit.
    let outcome = alice.ingest(routed).unwrap();
    assert!(matches!(outcome, IngestOutcome::Processed));
    clock.advance_ms(
        alice
            .scheduled_self_remove_auto_commit_delay_ms(&group_id)
            .unwrap()
            .unwrap(),
    );
    let advanced = alice.advance_convergence(&group_id).unwrap();
    assert!(advanced.is_empty());

    // The staged commit on alice's group is a SelfRemove-only commit. The
    // allowlist must classify it as a shape a non-admin is permitted to make.
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mls_group = MlsGroup::load(provider.storage(), &mls_gid)
        .expect("load alice group")
        .expect("alice group present");
    let staged = mls_group
        .pending_commit()
        .expect("alice staged a SelfRemove auto-commit");
    assert!(
        staged.queued_proposals().count() >= 1
            && staged
                .queued_proposals()
                .all(|q| matches!(q.proposal(), Proposal::SelfRemove)),
        "the staged commit should consume only SelfRemove proposals"
    );
    assert!(
        !classify_staged_commit(&mls_group, staged, Some(mls_group.own_leaf_index()))
            .expect("classify the staged commit")
            .requires_admin(),
        "a SelfRemove-only commit must be allowed for non-admins"
    );
}

#[test]
fn own_selfremove_echo_is_ignored_without_auto_commit() {
    // A locally sent SelfRemove returning as a transport echo is classified
    // OwnEcho before MLS/proposal policy. This checks that echo filter and no
    // auto-published commit, not auto_committer's we_are_target decision.
    let mut alice = legacy(b"alice");
    let mut bob = legacy(b"bob");
    let mut carol = legacy(b"carol");
    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, mut welcomes) =
        create_legacy_group(&mut alice, group_request("guards", vec![bob_kp, carol_kp]));
    let (welcome_for_bob, _welcome_for_carol) = (welcomes.remove(0), welcomes.remove(0));
    join_raw(&mut bob, welcome_for_bob).unwrap();

    // Bob produces his own SelfRemove proposal.
    let proposal = match bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .unwrap()
    {
        SendResult::Proposal { msg } => msg,
        _ => unreachable!(),
    };

    // Bob ingests his own proposal (e.g. transport echo). The OwnEcho
    // path takes precedence (we filter via sent_message_ids before MLS
    // sees it). No commit should be produced.
    let routed = route_group_message(proposal, &group_id);
    let outcome = bob.ingest(routed).unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::Ignored {
                category: cgka_traits::ingest::InputRejectionCategory::OwnEcho
            }
        ),
        "bob should classify his own proposal as OwnEcho"
    );
    let auto = bob.drain_auto_publish();
    assert!(
        auto.is_empty(),
        "bob must not produce a commit for his own SelfRemove"
    );
    let _ = carol;
}

// Admin cannot self-remove when they are the only admin.

#[test]
fn admin_cannot_self_remove_when_only_admin() {
    // Alice creates a group with Bob. Alice is sole admin by creator policy,
    // so her attempt to leave is rejected.
    let mut alice = legacy(b"alice");
    let mut bob = legacy(b"bob");
    let bob_kp = bob.fresh_key_package().unwrap();
    let group_id = confirm_legacy_group(&mut alice, group_request("alone", vec![bob_kp]));
    let err = alice
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .err()
        .unwrap();
    match err {
        cgka_traits::EngineError::AdminCannotSelfRemove { group_id: gid } => {
            assert_eq!(gid, group_id);
        }
        other => panic!("expected AdminCannotSelfRemove, got {other:?}"),
    }
}

#[test]
fn sole_admin_emptying_the_admin_policy_is_refused_as_admin_depletion() {
    // Self-demotion travels as an admin-policy component update, so MIP-03
    // §150 has to hold on that route too: the sole admin's demotion leaves
    // the group with no admin at all. The refusal is a policy verdict and must
    // name itself as one, not as a malformed payload.
    let mut alice = legacy(b"alice");
    let mut bob = legacy(b"bob");
    let bob_kp = bob.fresh_key_package().unwrap();
    let group_id = confirm_legacy_group(
        &mut alice,
        group_request("sole-admin-self-demote", vec![bob_kp]),
    );

    let mut empty_admin_policy = Vec::new();
    encode_quic_varint(0, &mut empty_admin_policy).unwrap();
    let err = alice
        .send(SendIntent::UpdateAppComponents {
            group_id: group_id.clone(),
            updates: vec![AppComponentData {
                component_id: GROUP_ADMIN_POLICY_COMPONENT_ID,
                data: empty_admin_policy,
            }],
        })
        .err()
        .unwrap();
    match err {
        cgka_traits::EngineError::AdminDepletion { group_id: gid } => {
            assert_eq!(gid, group_id);
        }
        other => panic!("expected AdminDepletion, got {other:?}"),
    }
}

/// Replay never checks this device's own Commits, so each send path holds the
/// Commit it built to the rules the other members' replay applies. This group
/// lists an admin who has no member leaf, and replay refuses every Commit that
/// leaves such a list in place. No current client makes one: raw OpenMLS
/// removes Carol here and keeps her on the list.
#[test]
fn no_send_path_publishes_a_commit_the_other_members_would_refuse() {
    let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    let open = |id: &[u8], storage: &SqliteAccountStorage| {
        let mut engine = current_builder(id, storage.clone())
            .convergence_clock(std::sync::Arc::new(clock.clone()))
            .build()
            .unwrap();
        engine.hydrate_all_stored_groups().unwrap();
        engine
    };
    let (alice_storage, bob_storage) = (memory(), memory());
    let mut alice = open(b"alice-orphaned-admin", &alice_storage);
    let mut bob = open(b"bob-orphaned-admin", &bob_storage);
    let mut carol = current(b"carol-orphaned-admin");
    let (alice_id, bob_id, carol_id) = (alice.self_id(), bob.self_id(), carol.self_id());
    let request = CreateGroupRequest {
        initial_admins: vec![carol_id.clone()],
        ..group_request(
            "orphaned-admin",
            vec![
                bob.fresh_key_package().unwrap(),
                carol.fresh_key_package().unwrap(),
            ],
        )
    };
    let (group_id, mut welcomes) = found_group(&mut alice, request);
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    drop((alice, bob));

    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let (mut group, signer) = load_group_and_signer(&alice_storage, &alice_id, &group_id);
    let carols_leaf = group
        .members()
        .find(|member| member.credential.serialized_content() == carol_id.as_slice())
        .unwrap()
        .index;
    let (removal, _, _) = group
        .remove_members(&provider, &signer, &[carols_leaf])
        .unwrap();
    group.merge_pending_commit(&provider).unwrap();
    let removal = MlsMessageIn::from(removal)
        .try_into_protocol_message()
        .unwrap();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, bob_storage.mls_storage());
    let (mut group, _) = load_group_and_signer(&bob_storage, &bob_id, &group_id);
    let ProcessedMessageContent::StagedCommitMessage(staged) = group
        .process_message(&provider, removal)
        .unwrap()
        .into_content()
    else {
        panic!("the raw removal is a commit")
    };
    group.merge_staged_commit(&provider, *staged).unwrap();
    for storage in [&alice_storage, &bob_storage] {
        use cgka_traits::storage::GroupStorage as _;
        let mut record = storage.get_group(&group_id).unwrap();
        record.epoch.0 += 1;
        record.members.retain(|member| member.id != carol_id);
        storage.put_group(&record).unwrap();
    }

    let mut alice = open(b"alice-orphaned-admin", &alice_storage);
    let mut bob = open(b"bob-orphaned-admin", &bob_storage);
    let epoch = alice.epoch(&group_id).unwrap();
    let is_the_orphan = |refusal: &cgka_traits::EngineError| {
        matches!(
            refusal,
            cgka_traits::EngineError::UnknownMember { member, .. } if *member == carol_id
        )
    };
    for (path, intent) in [
        (
            "self-update",
            SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            },
        ),
        (
            "group data",
            SendIntent::UpdateGroupData {
                group_id: group_id.clone(),
                name: Some("renamed".into()),
                description: None,
            },
        ),
        (
            "member add",
            SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages: vec![current(b"dave-orphaned-admin").fresh_key_package().unwrap()],
                initial_admins: vec![],
            },
        ),
    ] {
        let refusal = alice.send(intent).expect_err(path);
        assert!(is_the_orphan(&refusal), "{path}: {refusal:?}");
    }

    let SendResult::Proposal { msg: departure } = bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("a member leaves with a proposal")
    };
    alice
        .ingest(route_group_message(departure, &group_id))
        .unwrap();
    let due = alice
        .scheduled_self_remove_auto_commit_delay_ms(&group_id)
        .unwrap()
        .expect("Bob's departure waits for a commit");
    clock.advance_ms(due);
    alice.advance_convergence(&group_id).unwrap();
    assert!(alice.drain_auto_publish().is_empty(), "departure");
    assert_eq!(
        alice
            .scheduled_self_remove_auto_commit_delay_ms(&group_id)
            .unwrap(),
        None,
        "asking again in this epoch gives the same answer"
    );

    assert_eq!(alice.epoch(&group_id).unwrap(), epoch);
    let (group, _) = load_group_and_signer(&alice_storage, &alice_id, &group_id);
    assert!(group.pending_commit().is_none(), "nothing stays staged");

    // The waiting departure holds up neither messages nor the repair.
    let message = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, "still here"),
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap();
    assert!(matches!(message, SendResult::ApplicationMessage { .. }));
    let repair = alice
        .send(SendIntent::UpdateAppComponents {
            group_id: group_id.clone(),
            updates: vec![AppComponentData {
                component_id: GROUP_ADMIN_POLICY_COMPONENT_ID,
                data: encode_admin_policy_for_test(&[alice_id.as_slice().to_vec()]),
            }],
        })
        .unwrap();
    assert!(matches!(repair, SendResult::GroupEvolution { .. }));
}

#[test]
fn admin_cannot_self_remove_even_when_co_admin_present() {
    // Alice creates a group with bob, bootstrapping bob as a co-admin.
    // The Marmot admin policy now requires admins to leave the admin set
    // before sending a SelfRemove proposal.
    let mut alice = legacy(b"alice");
    let mut bob = legacy(b"bob");
    let mut carol = legacy(b"carol");
    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();
    let bob_id = bob.self_id();
    let (group_id, mut welcomes) = create_legacy_group(
        &mut alice,
        CreateGroupRequest {
            initial_admins: vec![bob_id],
            ..group_request("co-admins", vec![bob_kp, carol_kp])
        },
    );
    let (welcome_for_bob, _welcome_for_carol) = (welcomes.remove(0), welcomes.remove(0));
    join_raw(&mut bob, welcome_for_bob).unwrap();

    let res = alice.send(SendIntent::Leave {
        group_id: group_id.clone(),
    });
    match res {
        Err(cgka_traits::EngineError::AdminCannotSelfRemove {
            group_id: err_group,
        }) => {
            assert_eq!(err_group, group_id)
        }
        other => panic!("expected AdminCannotSelfRemove, got {other:?}"),
    }
}

#[test]
fn compact_authority_tracks_self_demotion_only_after_canonical_acceptance() {
    use cgka_traits::GroupLifecycleState;
    let mut alice = legacy(b"alice");
    let mut bob = legacy(b"bob");
    let bob_id = bob.self_id();
    let group_id = confirm_legacy_group(
        &mut alice,
        CreateGroupRequest {
            initial_admins: vec![bob_id.clone()],
            ..group_request("authority demotion", vec![bob.fresh_key_package().unwrap()])
        },
    );
    let initial = alice.group_authority(&group_id).unwrap();
    assert!(initial.facts.is_admin);
    assert_eq!(initial.facts.admin_count, 2);
    let mut policy = Vec::new();
    encode_quic_varint(32, &mut policy).unwrap();
    policy.extend_from_slice(bob_id.as_slice());
    for accept in [false, true] {
        let sent = alice
            .send(SendIntent::UpdateAppComponents {
                group_id: group_id.clone(),
                updates: vec![AppComponentData {
                    component_id: GROUP_ADMIN_POLICY_COMPONENT_ID,
                    data: policy.clone(),
                }],
            })
            .unwrap();
        let SendResult::GroupEvolution { pending, .. } = sent else {
            panic!("admin update commit");
        };
        let staged = alice.group_authority(&group_id).unwrap();
        assert_eq!(staged.lifecycle, GroupLifecycleState::PendingPublish);
        assert!(
            staged.facts.is_admin,
            "a staged policy is not canonical authority"
        );
        assert_eq!(staged.facts.admin_count, 2);
        if accept {
            alice.confirm_published(pending).unwrap();
            let committed = alice.group_authority(&group_id).unwrap();
            assert_eq!(committed.lifecycle, GroupLifecycleState::Stable);
            assert!(committed.facts.is_member);
            assert!(!committed.facts.is_admin);
            assert_eq!(committed.facts.admin_count, 1);
        } else {
            alice.publish_failed(pending).unwrap();
            assert_eq!(alice.group_authority(&group_id).unwrap(), initial);
        }
    }
}
