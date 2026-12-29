//! Trusted device-group sibling chat recovery (`kind 479`, `marmot-protocol/mdk#5252`).
//!
//! Verifies:
//! - D72 isolation: ordinary `kind 461` (`join_sibling_welcome`) stays held on
//!   active usable copies even when `kind 479` sibling recovery is available.
//! - `AlreadyConverged` refusal when `(epoch, epoch_authenticator_hash)` matches.
//! - Coordinator eligibility matrix: non-admin in `account-devices.v1` chat,
//!   admin vs non-admin in non-`account-devices.v1` chat, removed/absent leaf,
//!   self-removed sibling slot, and device-group self-healing prohibition.
//! - Peer-account corroboration across non-self commits, non-self processed
//!   application messages (surviving `ack_pending_application_event` and
//!   encrypted SQLite reopen), and uncorroborated own-account-only advances.
//! - Full atomic `RecoverMembers` + `join_sibling_recovery_welcome`:
//!   - auto-install on corroborated branch with zero missing/uncertain own
//!     messages (preserving admin role and pre-fork history, consuming private
//!     KP, setting `join_epoch = 0` and `local_copy_install_epoch`);
//!   - `AwaitingConfirmation` (`PendingWelcome` / `confirm_group_rejoin`) when
//!     uncorroborated OR when fork-local own messages exist/uncertain, plus
//!     `decline_group_rejoin`;
//!   - stale `local_state_token`, wrong `request_id`, wrong `coordinator_slot`,
//!     wrong `key_package_ref`, expired grant, and mismatched `group_id`
//!     refusals without consuming state or private KP;
//!   - `Unrecoverable` copy auto-install back to `Stable`;
//!   - `SiblingWelcomeV4` external ratchet-tree recovery end-to-end;
//!   - `#2672` `sign_group_recovery` still refuses usable copies.

use super::device_roster::slot;
use super::tagged_siblings::{RELAY, chat_device, found_routed_group, tagged_devices};
use super::*;
use crate::support::selfremove_registry;
use cgka_engine::private_key_packages::SiblingWelcome;
use cgka_engine::ratchet_tree_blob::decrypt_and_verify_ratchet_tree_blob;
use cgka_engine::{
    ExpectedSiblingRecoveryGrant, KIND_SIBLING_RECOVERY, RatchetTreeFetchInspection,
    SiblingRecoveryGrant, SiblingRecoveryIneligibleReason, SiblingRecoveryJoinOutcome,
    SiblingRecoveryMessage, SiblingRecoveryProbe, SiblingRecoveryProbeEvaluation,
    SiblingRecoveryStageOutcome, SiblingRecoveryWelcome,
};
use cgka_traits::app_components::{
    DEVICE_ROSTER_COMPONENT_ID, DeviceRosterV1, DeviceSlotId, decode_device_roster_v1,
};
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::engine::{ForwardedInvitation, OutboundWelcome};
use cgka_traits::group_recovery::{GroupRecoveryBody, GroupRecoveryMessage};
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeMode, RatchetTreeLocator, RatchetTreeReference,
};
use cgka_traits::storage::{GroupStorage, RatchetTreeCustodyStorage};
use cgka_traits::types::EpochId;
use cgka_traits::welcome::SiblingWelcomeJoin;
use storage_sqlite::SqlCipherKey;

fn current_roster(device: &Device, device_gid: &GroupId) -> DeviceRosterV1 {
    let bytes = device
        .engine
        .app_component(device_gid, DEVICE_ROSTER_COMPONENT_ID)
        .unwrap()
        .expect("device group must carry roster");
    decode_device_roster_v1(&bytes).unwrap()
}

fn future_expiry() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600
}

fn past_expiry() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(60)
}

fn send_app_msg(sender: &mut Device, gid: &GroupId, text: &str) -> TransportMessage {
    let payload = MarmotAppEvent::new(
        hex::encode(sender.engine.self_id().as_slice()),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        text,
    )
    .encode()
    .unwrap();
    let SendResult::ApplicationMessage { msg, .. } = sender
        .engine
        .send(SendIntent::AppMessage {
            group_id: gid.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap()
    else {
        panic!("expected ApplicationMessage");
    };
    msg
}

fn build_recovery_welcome_envelope(
    gid: &GroupId,
    request_id: [u8; 32],
    from: DeviceSlotId,
    to: DeviceSlotId,
    key_package_ref: Vec<u8>,
    outbound: &OutboundWelcome,
    ratchet_tree: Option<RatchetTreeReference>,
) -> SiblingRecoveryMessage {
    SiblingRecoveryMessage::RecoveryWelcome(SiblingRecoveryWelcome {
        group_id: gid.clone(),
        request_id,
        to,
        welcome: SiblingWelcome {
            from,
            to,
            invitation_generation: None,
            forwarded: ForwardedInvitation::default(),
            key_package_ref,
            welcome: outbound.payload.ciphertext.clone(),
            relays: vec![RELAY.into()],
            ratchet_tree,
        },
    })
}

fn device_with_storage(account: &[u8], storage: SqliteAccountStorage) -> Device {
    build_device(
        storage,
        account,
        &[
            ACCOUNT_DEVICES_COMPONENT_ID,
            DEVICE_ROSTER_COMPONENT_ID,
            cgka_traits::app_components::NOSTR_ROUTING_COMPONENT_ID,
        ],
        Box::new(PEELER),
        None,
    )
}

fn v4_capable_device(account: &[u8]) -> Device {
    use cgka_traits::ratchet_tree_reference::{
        RATCHET_TREE_REFERENCE_CAPABILITY, RATCHET_TREE_REFERENCE_FEATURE,
    };
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut reg = selfremove_registry();
    reg.register(
        RATCHET_TREE_REFERENCE_FEATURE,
        CapabilityRequirement {
            requires: RATCHET_TREE_REFERENCE_CAPABILITY,
            level: RequirementLevel::Optional,
            description: "external ratchet tree reference",
        },
    );
    let mut supported = default_group_components();
    supported.extend([
        ACCOUNT_DEVICES_COMPONENT_ID,
        DEVICE_ROSTER_COMPONENT_ID,
        cgka_traits::app_components::NOSTR_ROUTING_COMPONENT_ID,
    ]);
    let engine = EngineBuilder::new(storage.clone())
        .identity(pad32(account))
        .account_identity_proof_signer(support::proof_signer(account))
        .supported_app_components(supported)
        .feature_registry(reg)
        .peeler(Box::new(PEELER))
        .build()
        .unwrap();
    Device { engine, storage }
}

/// Set up a chat with `alice` (external account, admin) and two tagged siblings
/// of `bob` (`bob1` at slot 1, `bob2` at slot 2) in `bob`'s device group.
fn two_sibling_chat(
    require_account_devices: bool,
    bob_is_admin: bool,
) -> (Device, Device, Device, GroupId, GroupId) {
    let (mut bob1, mut rest, device_gid) = tagged_devices(b"bob", 1);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = chat_device(b"alice");
    let initial_admins = if bob_is_admin {
        vec![bob1.engine.self_id()]
    } else {
        vec![]
    };
    let gid = if require_account_devices && !bob_is_admin {
        found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2])
    } else {
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
        ];
        found_group_with_admins(
            &mut alice,
            kps,
            require_account_devices,
            initial_admins,
            &mut [&mut bob1, &mut bob2],
        )
    };
    (alice, bob1, bob2, gid, device_gid)
}

#[test]
fn kind_461_remains_d72_held_while_kind_479_auto_installs_corroborated_heal() {
    assert_eq!(KIND_SIBLING_RECOVERY, 479);
    let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, true);
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);

    // Pre-fork application message stored on bob2 so we can prove history stays.
    let pre_fork = send_app_msg(&mut alice, &gid, "pre-fork history");
    assert_eq!(
        bob1.engine.ingest(pre_fork.clone()).unwrap(),
        IngestOutcome::Processed
    );
    assert_eq!(
        bob2.engine.ingest(pre_fork.clone()).unwrap(),
        IngestOutcome::Processed
    );
    let pre_fork_row = bob2.storage.get_message(&pre_fork.id).unwrap();
    assert_eq!(pre_fork_row.state, cgka_traits::MessageState::Processed);

    // Alice (another account) advances the canonical branch; bob1 receives it,
    // while bob2 misses it (silently forked on the older epoch).
    let alice_commit = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &alice_commit, &gid);
    let bob1_admins_before = bob1.engine.admin_pubkeys(&gid).unwrap();

    // Existing #2672 NIP-59 `sign_group_recovery` MUST still refuse usable bob2.
    let req_id = [0x41; 32];
    let exp = future_expiry();
    let (probe_msg, local_token) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap();
    let SiblingRecoveryMessage::Probe(probe) =
        SiblingRecoveryMessage::decode(&probe_msg.encode().unwrap()).unwrap()
    else {
        panic!("expected probe");
    };

    let SiblingRecoveryProbeEvaluation::Eligible {
        source,
        already_converged,
        corroborated_by_other_account,
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible evaluation");
    };
    assert!(!already_converged);
    assert!(corroborated_by_other_account);

    let (recovery_kp, recovery_kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot)
        .unwrap();

    let nip59_attempt = GroupRecoveryMessage {
        group_id: gid.clone(),
        request_id: req_id,
        expires_at: exp,
        body: GroupRecoveryBody::Grant {
            source: source.clone(),
            key_package: recovery_kp.clone(),
            device_signature: vec![],
        },
    };
    assert!(matches!(
        bob2.engine
            .sign_group_recovery(&gid, &bob1.engine.self_id(), &nip59_attempt),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));

    // Sign the kind 479 grant using the explicit sibling recovery entry point.
    let grant_msg = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            req_id,
            exp,
            &local_token,
            &source,
            &recovery_kp,
        )
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) =
        SiblingRecoveryMessage::decode(&grant_msg.encode().unwrap()).unwrap()
    else {
        panic!("expected grant");
    };

    // Coordinator stages the atomic RecoverMembers Commit.
    let SiblingRecoveryStageOutcome::Staged(staged) = bob1
        .engine
        .stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.epoch,
            probe.epoch_authenticator_hash,
            &grant,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("expected staged recovery commit");
    };
    let SendResult::GroupEvolution {
        msg: recover_commit,
        welcomes,
        pending,
    } = *staged
    else {
        panic!("expected group evolution");
    };
    assert_eq!(welcomes.len(), 1);
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &recover_commit, &gid);

    // Admin roles are preserved across the atomic replacement.
    assert_eq!(bob1.engine.admin_pubkeys(&gid).unwrap(), bob1_admins_before);
    assert_eq!(
        alice.engine.admin_pubkeys(&gid).unwrap(),
        bob1_admins_before
    );

    // Build the RecoveryWelcome envelope and round-trip it through the kind 479 codec.
    let rw_msg = build_recovery_welcome_envelope(
        &gid,
        req_id,
        coord_slot,
        req_slot,
        recovery_kp_ref.clone(),
        &welcomes[0],
        None,
    );
    let rw_decoded = SiblingRecoveryMessage::decode(&rw_msg.encode().unwrap()).unwrap();
    let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_decoded else {
        panic!("expected RecoveryWelcome");
    };

    // D72 STRUCTURAL PRESERVATION: presenting the EXACT same SiblingWelcome via
    // ordinary `kind 461` (`join_sibling_welcome`) MUST still return Held on
    // usable `bob2` and leave the private KP unconsumed!
    assert_eq!(
        bob2.engine
            .join_sibling_welcome(&sha256_id(b"unsolicited-461"), &rw.welcome, None)
            .unwrap(),
        SiblingWelcomeJoin::Held {
            group_id: gid.clone()
        }
    );
    assert!(
        bob2.engine
            .issued_private_key_packages()
            .unwrap()
            .iter()
            .any(|rec| rec.key_package_ref == recovery_kp_ref)
    );

    // Now admit via `kind 479` (`join_sibling_recovery_welcome`) with corroborated
    // branch + zero missing/uncertain own messages -> auto-installs atomically!
    let expected_grant = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        local_state_token: local_token,
        coordinator_slot: coord_slot,
        key_package_ref: recovery_kp_ref.clone(),
        expires_at: exp,
        corroborated_by_other_account: true,
        allow_auto_install: true,
    };
    assert_eq!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"carrier-479"),
                &rw_decoded,
                &expected_grant,
                None,
                None,
            )
            .unwrap(),
        SiblingRecoveryJoinOutcome::Installed {
            group_id: gid.clone()
        }
    );

    // Verify post-heal state on bob2:
    // - synced to coordinator epoch
    // - private KP consumed
    // - join_epoch == 0, local_copy_install_epoch == new epoch
    // - pre-fork stored application history preserved
    // - admin role preserved
    // - bob2 can exchange messages with alice and bob1!
    let healed_epoch = bob1.engine.epoch(&gid).unwrap();
    assert_eq!(bob2.engine.epoch(&gid).unwrap(), healed_epoch);
    assert!(
        !bob2
            .engine
            .issued_private_key_packages()
            .unwrap()
            .iter()
            .any(|rec| rec.key_package_ref == recovery_kp_ref)
    );
    let healed_record = bob2.storage.get_group(&gid).unwrap();
    assert_eq!(healed_record.join_epoch, EpochId(0));
    assert_eq!(healed_record.local_copy_install_epoch, healed_epoch);
    assert_eq!(
        bob2.storage.get_message(&pre_fork.id).unwrap().state,
        cgka_traits::MessageState::Processed
    );
    assert_eq!(bob2.engine.admin_pubkeys(&gid).unwrap(), bob1_admins_before);

    let post_heal = send_app_msg(&mut bob2, &gid, "back online");
    assert_eq!(
        alice.engine.ingest(post_heal.clone()).unwrap(),
        IngestOutcome::Processed
    );
    assert_eq!(
        bob1.engine.ingest(post_heal).unwrap(),
        IngestOutcome::Processed
    );
}

#[test]
fn already_converged_refuses_probe_grant_signing_and_staging() {
    let (_alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let req_id = [0x42; 32];
    let exp = future_expiry();

    let (probe_msg, local_token) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap();
    let SiblingRecoveryMessage::Probe(probe) = probe_msg else {
        panic!("expected probe");
    };

    // Bob1 and Bob2 are at the exact same (epoch, epoch_authenticator_hash).
    let SiblingRecoveryProbeEvaluation::Eligible {
        source,
        already_converged,
        corroborated_by_other_account,
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    assert!(already_converged);
    assert!(!corroborated_by_other_account);

    // Requester refuses to sign a grant for an already-converged source.
    let (kp, _) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot)
        .unwrap();
    assert!(matches!(
        bob2.engine.sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            req_id,
            exp,
            &local_token,
            &source,
            &kp,
        ),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));

    // Even if a requester somehow sends a grant with matching (epoch, auth),
    // coordinator staging refuses with AlreadyConverged (zero Commit, zero Welcome).
    let epoch_before = bob1.engine.epoch(&gid).unwrap();
    let welcomes_before = bob1.engine.outstanding_sent_welcomes().unwrap().len();
    let fabricated_grant = SiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        expires_at: exp,
        to: coord_slot,
        source,
        key_package: kp,
        device_signature: vec![0xaa; 64],
    };
    assert!(matches!(
        bob1.engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.epoch,
                probe.epoch_authenticator_hash,
                &fabricated_grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap(),
        SiblingRecoveryStageOutcome::AlreadyConverged
    ));
    assert_eq!(bob1.engine.epoch(&gid).unwrap(), epoch_before);
    assert_eq!(
        bob1.engine.outstanding_sent_welcomes().unwrap().len(),
        welcomes_before
    );
}

#[test]
fn coordinator_eligibility_matrix_and_device_group_prohibition() {
    let req_id = [0x43; 32];
    let exp = future_expiry();
    let req_slot = slot(2);

    // 1. Device group itself is ALWAYS forbidden on both requester and coordinator.
    let (alice, bob1, bob2, _gid, device_gid) = two_sibling_chat(true, false);
    let roster = current_roster(&bob1, &device_gid);
    assert!(matches!(
        bob2.engine
            .build_sibling_recovery_probe(&device_gid, req_id, exp, vec![], false),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    let device_probe = SiblingRecoveryProbe {
        group_id: device_gid.clone(),
        request_id: req_id,
        expires_at: exp,
        epoch: EpochId(0),
        epoch_authenticator_hash: [0x11; 32],
        device_key_hash: bob2.engine.own_recovery_key_hash(&device_gid).unwrap(),
        recent_own_message_ids: vec![],
        recent_own_message_ids_truncated: false,
    };
    assert_eq!(
        bob1.engine
            .evaluate_sibling_recovery_probe(&device_gid, &roster, req_slot, &device_probe)
            .unwrap(),
        SiblingRecoveryProbeEvaluation::Ineligible {
            reason: SiblingRecoveryIneligibleReason::DeviceGroupForbidden,
        }
    );
    drop(alice);

    // 2. Non-admin in `account-devices.v1` chat -> Eligible.
    let (mut alice, mut bob1, bob2, gid, device_gid) = two_sibling_chat(true, false);
    let roster = current_roster(&bob1, &device_gid);
    let alice_commit = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &alice_commit, &gid);
    let (SiblingRecoveryMessage::Probe(probe), _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap()
    else {
        panic!("expected probe");
    };
    assert!(matches!(
        bob1.engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap(),
        SiblingRecoveryProbeEvaluation::Eligible {
            already_converged: false,
            corroborated_by_other_account: true,
            ..
        }
    ));

    // 3. Non-admin in non-`account-devices.v1` chat -> RequiresAdminAuthority.
    let (mut alice, mut bob1, bob2, gid, device_gid) = two_sibling_chat(false, false);
    let roster = current_roster(&bob1, &device_gid);
    let alice_commit = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &alice_commit, &gid);
    let (SiblingRecoveryMessage::Probe(probe), _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap()
    else {
        panic!("expected probe");
    };
    assert_eq!(
        bob1.engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap(),
        SiblingRecoveryProbeEvaluation::Ineligible {
            reason: SiblingRecoveryIneligibleReason::RequiresAdminAuthority,
        }
    );

    // 4. Admin in non-`account-devices.v1` chat -> Eligible.
    let (mut alice, mut bob1, bob2, gid, device_gid) = two_sibling_chat(false, true);
    let roster = current_roster(&bob1, &device_gid);
    let alice_commit = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &alice_commit, &gid);
    let (SiblingRecoveryMessage::Probe(probe), _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap()
    else {
        panic!("expected probe");
    };
    assert!(matches!(
        bob1.engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap(),
        SiblingRecoveryProbeEvaluation::Eligible {
            already_converged: false,
            corroborated_by_other_account: true,
            ..
        }
    ));

    // 5. Removed / absent leaf -> NotActiveLeaf.
    let bob2_key = load_group(&bob2, &gid)
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();
    let (mut alice, mut bob1, bob2, gid, device_gid) = two_sibling_chat(true, false);
    let roster = current_roster(&bob1, &device_gid);
    let (SiblingRecoveryMessage::Probe(probe), _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let bob2_sig_key = load_group(&bob2, &gid)
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();
    let remove_bob2 = send_commit(
        &mut bob1,
        SendIntent::RemoveOwnAccountDevices {
            group_id: gid.clone(),
            leaf_signature_keys: vec![bob2_sig_key],
        },
        &gid,
    );
    assert_accepted(&mut alice, &remove_bob2, &gid);
    assert_eq!(
        bob1.engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap(),
        SiblingRecoveryProbeEvaluation::Ineligible {
            reason: SiblingRecoveryIneligibleReason::NotActiveLeaf,
        }
    );
    let _ = bob2_key;

    // 6. Self-removed sibling slot -> SelfRemovedSibling (even if slot still in roster).
    let (_alice, bob1, bob2, gid, device_gid) = two_sibling_chat(true, false);
    let roster = current_roster(&bob1, &device_gid);
    let (SiblingRecoveryMessage::Probe(probe), _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let mut rec = bob1.storage.get_group(&gid).unwrap();
    rec.self_removed_sibling_slots.insert(req_slot);
    bob1.storage.put_group_keeping_roster(&rec).unwrap();
    assert_eq!(
        bob1.engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap(),
        SiblingRecoveryProbeEvaluation::Ineligible {
            reason: SiblingRecoveryIneligibleReason::SelfRemovedSibling,
        }
    );
}

#[test]
fn corroboration_distinguishes_own_activity_from_other_account_app_messages_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let bob1_path = dir.path().join("bob1.sqlite");
    let key = SqlCipherKey::raw([0x66; 32]);
    let bob1_storage = SqliteAccountStorage::open_encrypted(&bob1_path, &key).unwrap();

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        device_with_storage(b"bob", bob1_storage.clone()),
        super::device_roster::roster_device(b"bob"),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = chat_device(b"alice");
    let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2]);
    let roster = current_roster(&bob1, &device_gid);
    let req_slot = slot(2);
    let req_id = [0x44; 32];
    let exp = future_expiry();

    // Alice sends a message AT bob2's epoch (not above it) — must NOT corroborate!
    let at_epoch_msg = send_app_msg(&mut alice, &gid, "at probe epoch");
    assert_eq!(
        bob1.engine.ingest(at_epoch_msg).unwrap(),
        IngestOutcome::Processed
    );

    // Bob1 alone advances the epoch (own-account SelfUpdate only).
    let bob1_update = send_commit(&mut bob1, self_update(&gid), &gid);
    assert_accepted(&mut alice, &bob1_update, &gid);

    let (SiblingRecoveryMessage::Probe(probe), _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap()
    else {
        panic!("expected probe");
    };

    // Uncorroborated: only bob1 advanced above probe.epoch; alice's earlier
    // message was AT probe.epoch, not above it.
    let SiblingRecoveryProbeEvaluation::Eligible {
        already_converged,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    assert!(!already_converged);
    assert!(!corroborated_by_other_account);

    // Now Alice sends an application message ABOVE probe.epoch (no commit from Alice!).
    let above_msg = send_app_msg(&mut alice, &gid, "above probe epoch");
    assert_eq!(
        bob1.engine.ingest(above_msg).unwrap(),
        IngestOutcome::Processed
    );
    // Acknowledge (delete) all pending application events to prove corroboration
    // does not depend on unacknowledged pending events.
    let pending_ids: Vec<MessageId> = bob1
        .storage
        .list_pending_application_events()
        .unwrap()
        .into_iter()
        .filter_map(|event| match event {
            GroupEvent::MessageReceived { message_id, .. } => Some(message_id),
            _ => None,
        })
        .collect();
    bob1.storage
        .delete_pending_application_events(&pending_ids)
        .unwrap();
    assert!(
        bob1.storage
            .list_pending_application_events()
            .unwrap()
            .iter()
            .all(|e| !matches!(e, GroupEvent::MessageReceived { .. }))
    );

    // Close and reopen bob1's encrypted SQLite database to prove durability.
    drop(bob1);
    bob1_storage.close().unwrap();
    let reopened_storage = SqliteAccountStorage::open_encrypted(&bob1_path, &key).unwrap();
    let mut reopened_bob1 = device_with_storage(b"bob", reopened_storage.clone());
    reopened_bob1.engine.hydrate_all_stored_groups().unwrap();

    let SiblingRecoveryProbeEvaluation::Eligible {
        already_converged,
        corroborated_by_other_account,
        ..
    } = reopened_bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible after reopen");
    };
    assert!(!already_converged);
    assert!(corroborated_by_other_account);
    drop(reopened_bob1);
    reopened_storage.close().unwrap();
}

#[test]
fn hybrid_consent_awaits_confirmation_when_uncorroborated_or_fork_local_messages_exist() {
    for (corroborated, allow_auto, decline_instead) in [
        (false, true, false), // uncorroborated -> AwaitingConfirmation -> confirm
        (true, false, false), // fork-local own messages -> AwaitingConfirmation -> confirm
        (false, false, true), // uncorroborated + fork-local -> AwaitingConfirmation -> decline
    ] {
        let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
        let roster = current_roster(&bob1, &device_gid);
        let coord_slot = slot(1);
        let req_slot = slot(2);
        let req_id = [0x45; 32];
        let exp = future_expiry();

        // Advance coordinator branch (alice commit if corroborated, bob1 only if not).
        if corroborated {
            let c = send_commit(&mut alice, self_update(&gid), &gid);
            assert_accepted(&mut bob1, &c, &gid);
        } else {
            let c = send_commit(&mut bob1, self_update(&gid), &gid);
            assert_accepted(&mut alice, &c, &gid);
        }

        let pre_epoch = bob2.engine.epoch(&gid).unwrap();
        let (SiblingRecoveryMessage::Probe(probe), local_token) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            source,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        assert_eq!(corroborated_by_other_account, corroborated);

        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(&gid, coord_slot, req_id, exp, &local_token, &source, &kp)
            .unwrap()
        else {
            panic!("expected grant");
        };
        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.epoch,
                probe.epoch_authenticator_hash,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: recover_commit,
            welcomes,
            pending,
        } = *staged
        else {
            panic!("expected group evolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &recover_commit, &gid);

        let rw_msg = build_recovery_welcome_envelope(
            &gid,
            req_id,
            coord_slot,
            req_slot,
            kp_ref.clone(),
            &welcomes[0],
            None,
        );
        let expected_grant = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            local_state_token: local_token,
            coordinator_slot: coord_slot,
            key_package_ref: kp_ref.clone(),
            expires_at: exp,
            corroborated_by_other_account: corroborated,
            allow_auto_install: allow_auto,
        };

        // Must land as AwaitingConfirmation without consuming active copy or KP!
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            group_id,
            welcome_id,
            local_state_token,
        } = bob2
            .engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"confirm-carrier"),
                &rw_msg,
                &expected_grant,
                None,
                None,
            )
            .unwrap()
        else {
            panic!("expected AwaitingConfirmation");
        };
        assert_eq!(group_id, gid);
        assert_eq!(local_state_token, local_token);
        assert_eq!(bob2.engine.epoch(&gid).unwrap(), pre_epoch);
        assert!(
            bob2.engine
                .issued_private_key_packages()
                .unwrap()
                .iter()
                .any(|rec| rec.key_package_ref == kp_ref)
        );
        let offers = bob2.engine.pending_group_rejoins_for(Some(&gid)).unwrap();
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].message_id, welcome_id);
        assert_eq!(
            offers[0].rejoin.as_ref().unwrap().local_state_token,
            local_token.to_vec()
        );

        if decline_instead {
            bob2.engine.decline_group_rejoin(&welcome_id).unwrap();
            assert!(
                bob2.engine
                    .pending_group_rejoins_for(Some(&gid))
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(bob2.engine.epoch(&gid).unwrap(), pre_epoch);
            continue;
        }

        // User confirms via the existing `confirm_group_rejoin` flow!
        let stored = bob2
            .engine
            .stored_welcome(&welcome_id, &local_state_token)
            .unwrap();
        let peeled = bob2
            .engine
            .peel_stored_sibling_recovery_welcome(&stored)
            .unwrap()
            .expect("stored sibling recovery welcome peels cleanly");
        assert_eq!(
            bob2.engine
                .confirm_group_rejoin(&welcome_id, &local_state_token, peeled)
                .unwrap(),
            gid
        );
        assert_eq!(
            bob2.engine.epoch(&gid).unwrap(),
            bob1.engine.epoch(&gid).unwrap()
        );
        assert!(
            !bob2
                .engine
                .issued_private_key_packages()
                .unwrap()
                .iter()
                .any(|rec| rec.key_package_ref == kp_ref)
        );
        let post = send_app_msg(&mut bob2, &gid, "confirmed heal works");
        assert_eq!(alice.engine.ingest(post).unwrap(), IngestOutcome::Processed);
    }
}

#[test]
fn join_refuses_stale_token_mismatched_bindings_and_expired_grant() {
    let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let req_id = [0x46; 32];
    let exp = future_expiry();

    let c = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c, &gid);

    let (SiblingRecoveryMessage::Probe(probe), local_token) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible { source, .. } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(&gid, coord_slot, req_id, exp, &local_token, &source, &kp)
        .unwrap()
    else {
        panic!("expected grant");
    };
    let SiblingRecoveryStageOutcome::Staged(staged) = bob1
        .engine
        .stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.epoch,
            probe.epoch_authenticator_hash,
            &grant,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: recover_commit,
        welcomes,
        pending,
    } = *staged
    else {
        panic!("expected group evolution");
    };
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &recover_commit, &gid);

    let rw_msg = build_recovery_welcome_envelope(
        &gid,
        req_id,
        coord_slot,
        req_slot,
        kp_ref.clone(),
        &welcomes[0],
        None,
    );
    let base_grant = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        local_state_token: local_token,
        coordinator_slot: coord_slot,
        key_package_ref: kp_ref.clone(),
        expires_at: exp,
        corroborated_by_other_account: true,
        allow_auto_install: true,
    };

    // Wrong request_id
    let bad_req = ExpectedSiblingRecoveryGrant {
        request_id: [0x99; 32],
        ..base_grant.clone()
    };
    assert!(matches!(
        bob2.engine.join_sibling_recovery_welcome(
            &sha256_id(b"bad-req"),
            &rw_msg,
            &bad_req,
            None,
            None,
        ),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));

    // Wrong coordinator_slot
    let bad_coord = ExpectedSiblingRecoveryGrant {
        coordinator_slot: slot(3),
        ..base_grant.clone()
    };
    assert!(matches!(
        bob2.engine.join_sibling_recovery_welcome(
            &sha256_id(b"bad-coord"),
            &rw_msg,
            &bad_coord,
            None,
            None,
        ),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));

    // Wrong key_package_ref
    let bad_kp_ref = ExpectedSiblingRecoveryGrant {
        key_package_ref: vec![0x77; 32],
        ..base_grant.clone()
    };
    assert!(matches!(
        bob2.engine.join_sibling_recovery_welcome(
            &sha256_id(b"bad-kp"),
            &rw_msg,
            &bad_kp_ref,
            None,
            None,
        ),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));

    // Expired grant
    let expired = ExpectedSiblingRecoveryGrant {
        expires_at: past_expiry(),
        ..base_grant.clone()
    };
    assert!(matches!(
        bob2.engine.join_sibling_recovery_welcome(
            &sha256_id(b"expired"),
            &rw_msg,
            &expired,
            None,
            None,
        ),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));

    // Stale local_state_token: bob2's local branch moves after signing the grant!
    let _bob2_local_move = send_commit(&mut bob2, self_update(&gid), &gid);
    let moved_epoch = bob2.engine.epoch(&gid).unwrap();
    assert!(matches!(
        bob2.engine.join_sibling_recovery_welcome(
            &sha256_id(b"stale-token"),
            &rw_msg,
            &base_grant,
            None,
            None,
        ),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    // Moved local branch and private KP remain untouched!
    assert_eq!(bob2.engine.epoch(&gid).unwrap(), moved_epoch);
    assert!(
        bob2.engine
            .issued_private_key_packages()
            .unwrap()
            .iter()
            .any(|rec| rec.key_package_ref == kp_ref)
    );
}

#[test]
fn unrecoverable_copy_auto_installs_cleanly_via_sibling_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let bob2_path = dir.path().join("bob2-unrec.sqlite");
    let key = SqlCipherKey::raw([0x77; 32]);
    let bob2_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &key).unwrap();

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        super::device_roster::roster_device(b"bob"),
        device_with_storage(b"bob", bob2_storage.clone()),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = chat_device(b"alice");
    let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2]);
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let req_id = [0x47; 32];
    let exp = future_expiry();

    // Advance bob1 without alice corroboration, and halt bob2 durably as Unrecoverable.
    let c = send_commit(&mut bob1, self_update(&gid), &gid);
    assert_accepted(&mut alice, &c, &gid);

    let mut rec = bob2.storage.get_group(&gid).unwrap();
    rec.unrecoverable = true;
    bob2.storage.put_group_keeping_roster(&rec).unwrap();
    drop(bob2);
    bob2_storage.close().unwrap();

    let reopened_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &key).unwrap();
    let mut bob2 = device_with_storage(b"bob", reopened_storage);
    bob2.engine.hydrate_all_stored_groups().unwrap();
    assert!(bob2.engine.group_record(&gid).unwrap().unrecoverable);

    // Unrecoverable copy builds probe, signs grant, and auto-installs even
    // with corroborated_by_other_account=false and allow_auto_install=false!
    let (SiblingRecoveryMessage::Probe(probe), local_token) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible { source, .. } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(&gid, coord_slot, req_id, exp, &local_token, &source, &kp)
        .unwrap()
    else {
        panic!("expected grant");
    };
    let SiblingRecoveryStageOutcome::Staged(staged) = bob1
        .engine
        .stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.epoch,
            probe.epoch_authenticator_hash,
            &grant,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: recover_commit,
        welcomes,
        pending,
    } = *staged
    else {
        panic!("expected group evolution");
    };
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &recover_commit, &gid);

    let rw_msg = build_recovery_welcome_envelope(
        &gid,
        req_id,
        coord_slot,
        req_slot,
        kp_ref.clone(),
        &welcomes[0],
        None,
    );
    let expected_grant = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        local_state_token: local_token,
        coordinator_slot: coord_slot,
        key_package_ref: kp_ref.clone(),
        expires_at: exp,
        corroborated_by_other_account: false,
        allow_auto_install: false,
    };
    assert_eq!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"unrec-carrier"),
                &rw_msg,
                &expected_grant,
                None,
                None,
            )
            .unwrap(),
        SiblingRecoveryJoinOutcome::Installed {
            group_id: gid.clone()
        }
    );
    assert!(!bob2.engine.group_record(&gid).unwrap().unrecoverable);
    assert_eq!(
        bob2.engine.epoch(&gid).unwrap(),
        bob1.engine.epoch(&gid).unwrap()
    );
    let post = send_app_msg(&mut bob2, &gid, "healed from unrecoverable");
    assert_eq!(alice.engine.ingest(post).unwrap(), IngestOutcome::Processed);
    bob2.storage.close().unwrap();
}

#[test]
fn external_ratchet_tree_v4_sibling_recovery_round_trips_and_keeps_kind_461_held() {
    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_capable_device(b"bob"),
        v4_capable_device(b"bob"),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_capable_device(b"alice");
    let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2]);
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let req_id = [0x48; 32];
    let exp = future_expiry();

    let c = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c, &gid);

    let (SiblingRecoveryMessage::Probe(probe), local_token) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible { source, .. } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(&gid, coord_slot, req_id, exp, &local_token, &source, &kp)
        .unwrap()
    else {
        panic!("expected grant");
    };

    // Stage with ExternalReference (tree-less Welcome + encrypted Blossom blob).
    let SiblingRecoveryStageOutcome::Staged(staged) = bob1
        .engine
        .stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.epoch,
            probe.epoch_authenticator_hash,
            &grant,
            OutboundRatchetTreeMode::ExternalReference,
        )
        .unwrap()
    else {
        panic!("expected staged external-ref recovery");
    };
    let SendResult::GroupEvolution {
        msg: recover_commit,
        welcomes,
        pending,
    } = *staged
    else {
        panic!("expected group evolution");
    };
    let blob = bob1
        .storage
        .find_outbound_ratchet_tree_blob_by_commit(&gid, &recover_commit.id)
        .unwrap()
        .expect("staged external ratchet tree blob must exist");
    let locator = RatchetTreeLocator {
        kind: "blossom-v1".into(),
        value: "https://blossom.example/tree".into(),
    };
    bob1.storage
        .attach_ratchet_tree_blob_locators(
            &blob.blob_sha256,
            std::slice::from_ref(&locator),
            1_700_000_000,
        )
        .unwrap();
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &recover_commit, &gid);

    let rt_ref = RatchetTreeReference {
        version: 1,
        blob_sha256: blob.blob_sha256,
        blob_size: blob.blob_size,
        available_until: exp,
        locators: vec![locator],
    };
    let rw_msg = build_recovery_welcome_envelope(
        &gid,
        req_id,
        coord_slot,
        req_slot,
        kp_ref.clone(),
        &welcomes[0],
        Some(rt_ref.clone()),
    );
    let rw_decoded = SiblingRecoveryMessage::decode(&rw_msg.encode().unwrap()).unwrap();
    let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_decoded else {
        panic!("expected RecoveryWelcome");
    };

    // Ordinary kind 461 pre-fetch inspection MUST still return SiblingHeld (D72).
    assert!(matches!(
        bob2.engine
            .inspect_sibling_welcome_for_ratchet_tree_fetch(
                &sha256_id(b"v4-461"),
                &rw.welcome,
                None,
            )
            .unwrap(),
        RatchetTreeFetchInspection::SiblingHeld { ref group_id } if group_id == &gid
    ));

    // Kind 479 pre-fetch inspection yields the decryption key without consuming the KP.
    let expected_grant = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        local_state_token: local_token,
        coordinator_slot: coord_slot,
        key_package_ref: kp_ref,
        expires_at: exp,
        corroborated_by_other_account: true,
        allow_auto_install: true,
    };
    let RatchetTreeFetchInspection::Ready { tree_key, .. } = bob2
        .engine
        .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
            &sha256_id(b"v4-479"),
            &rw_decoded,
            &expected_grant,
            None,
        )
        .unwrap()
    else {
        panic!("expected Ready inspection for kind 479 V4 welcome");
    };
    let tree_bytes =
        decrypt_and_verify_ratchet_tree_blob(&blob.ciphertext, &rt_ref, &tree_key).unwrap();

    assert_eq!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"v4-479"),
                &rw_decoded,
                &expected_grant,
                Some(&tree_bytes),
                None,
            )
            .unwrap(),
        SiblingRecoveryJoinOutcome::Installed {
            group_id: gid.clone()
        }
    );
    assert_eq!(
        bob2.engine.epoch(&gid).unwrap(),
        bob1.engine.epoch(&gid).unwrap()
    );
}

#[test]
fn taller_losing_fork_awaits_confirmation_and_retires_superseded_commits_on_confirm() {
    let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let req_id = [0x49; 32];
    let exp = future_expiry();

    // Canonical branch advances 1 epoch (alice self-update).
    let alice_commit = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &alice_commit, &gid);

    // Bob2 forks on its own isolated branch and makes 3 commits so bob2's epoch
    // is strictly higher than the eventual replacement Welcome's epoch!
    let mut losing_commit_ids = Vec::new();
    for _ in 0..3 {
        let c = send_commit(&mut bob2, self_update(&gid), &gid);
        losing_commit_ids.push(c.id.clone());
    }
    let taller_fork_epoch = bob2.engine.epoch(&gid).unwrap();

    let (SiblingRecoveryMessage::Probe(probe), local_token) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap()
    else {
        panic!("expected probe");
    };
    // Coordinator is at a lower epoch than probe.epoch -> corroborated is fail-closed false.
    let SiblingRecoveryProbeEvaluation::Eligible {
        source,
        already_converged,
        corroborated_by_other_account,
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    assert!(!already_converged);
    assert!(!corroborated_by_other_account);

    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(&gid, coord_slot, req_id, exp, &local_token, &source, &kp)
        .unwrap()
    else {
        panic!("expected grant");
    };
    let SiblingRecoveryStageOutcome::Staged(staged) = bob1
        .engine
        .stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.epoch,
            probe.epoch_authenticator_hash,
            &grant,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: recover_commit,
        welcomes,
        pending,
    } = *staged
    else {
        panic!("expected group evolution");
    };
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &recover_commit, &gid);
    let canonical_epoch = bob1.engine.epoch(&gid).unwrap();
    assert!(taller_fork_epoch > canonical_epoch);

    let rw_msg = build_recovery_welcome_envelope(
        &gid,
        req_id,
        coord_slot,
        req_slot,
        kp_ref.clone(),
        &welcomes[0],
        None,
    );
    let expected_grant = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        local_state_token: local_token,
        coordinator_slot: coord_slot,
        key_package_ref: kp_ref,
        expires_at: exp,
        corroborated_by_other_account,
        allow_auto_install: true,
    };
    let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
        welcome_id,
        local_state_token,
        ..
    } = bob2
        .engine
        .join_sibling_recovery_welcome(
            &sha256_id(b"taller-fork-carrier"),
            &rw_msg,
            &expected_grant,
            None,
            None,
        )
        .unwrap()
    else {
        panic!("expected AwaitingConfirmation on taller local fork");
    };

    let stored = bob2
        .engine
        .stored_welcome(&welcome_id, &local_state_token)
        .unwrap();
    let peeled = bob2
        .engine
        .peel_stored_sibling_recovery_welcome(&stored)
        .unwrap()
        .expect("stored welcome peels cleanly");
    assert_eq!(
        bob2.engine
            .confirm_group_rejoin(&welcome_id, &local_state_token, peeled)
            .unwrap(),
        gid
    );
    assert_eq!(bob2.engine.epoch(&gid).unwrap(), canonical_epoch);

    // Every commit from the taller losing fork (including epochs > canonical_epoch)
    // must be retired (Stale), not left Processed/Pending.
    for commit_id in &losing_commit_ids {
        let row = bob2.storage.get_message(commit_id).unwrap();
        assert_eq!(
            row.state,
            cgka_traits::MessageState::EpochInvalidated,
            "taller losing-fork commit must be retired on replacement Welcome join"
        );
    }

    // Bob2 can apply the next canonical commit directly (without falsely
    // contesting against its retired losing-fork commit at the same epoch
    // number) and exchange messages on the canonical branch cleanly.
    let next_canonical = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &next_canonical, &gid);
    assert_accepted(&mut bob2, &next_canonical, &gid);
    assert_eq!(
        bob2.engine.epoch(&gid).unwrap(),
        bob1.engine.epoch(&gid).unwrap()
    );
    let post = send_app_msg(&mut bob2, &gid, "recovered from taller fork");
    assert_eq!(
        alice.engine.ingest(post.clone()).unwrap(),
        IngestOutcome::Processed
    );
    assert_eq!(bob1.engine.ingest(post).unwrap(), IngestOutcome::Processed);
}
