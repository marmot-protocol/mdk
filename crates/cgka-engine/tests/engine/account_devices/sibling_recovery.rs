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
use super::tagged_siblings::{chat_device, found_routed_group, tagged_devices};
use super::*;
use crate::support::selfremove_registry;
use cgka_engine::private_key_packages::MAX_RETAINED_PRIVATE_KEY_PACKAGES;
use cgka_engine::ratchet_tree_blob::decrypt_and_verify_ratchet_tree_blob;
use cgka_engine::{
    ExpectedSiblingRecoveryGrant, KIND_SIBLING_RECOVERY,
    MAX_RETAINED_SIBLING_RECOVERY_KPS_PER_GROUP_SLOT, OwedSiblingWelcome,
    RatchetTreeFetchInspection, SiblingRecoveryGrant, SiblingRecoveryIneligibleReason,
    SiblingRecoveryJoinOutcome, SiblingRecoveryMessage, SiblingRecoveryProbe,
    SiblingRecoveryProbeEvaluation, SiblingRecoveryStageOutcome,
};
use cgka_traits::app_components::{
    DEVICE_ROSTER_COMPONENT_ID, DeviceRosterV1, NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
    decode_device_roster_v1,
};
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::group_recovery::{GroupRecoveryBody, GroupRecoveryMessage};
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeBlobState, OutboundRatchetTreeMode, RatchetTreeLocator,
};
use cgka_traits::storage::{
    GroupStorage, OutboundIntentStorage, PrivateKeyPackageKind, PrivateKeyPackageStorage,
    RatchetTreeCustodyStorage, WelcomeStorage,
};
use cgka_traits::transport::Timestamp;
use cgka_traits::types::EpochId;
use cgka_traits::welcome::SiblingWelcomeJoin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use storage_sqlite::SqlCipherKey;

fn current_roster(device: &Device, device_gid: &GroupId) -> DeviceRosterV1 {
    let bytes = device
        .engine
        .app_component(device_gid, DEVICE_ROSTER_COMPONENT_ID)
        .unwrap()
        .expect("device group must carry roster");
    decode_device_roster_v1(&bytes).unwrap()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn future_expiry() -> u64 {
    now_secs() + 3600
}

fn past_expiry() -> u64 {
    now_secs().saturating_sub(60)
}

fn take_owed_recovery_welcome(
    coord: &Device,
    gid: &GroupId,
) -> (OwedSiblingWelcome, SiblingRecoveryMessage) {
    let owed: Vec<_> = coord
        .engine
        .owed_sibling_recovery_welcomes(Timestamp(now_secs()))
        .unwrap()
        .into_iter()
        .filter(|row| &row.group_id == gid)
        .collect();
    assert_eq!(
        owed.len(),
        1,
        "expected exactly one owed kind 479 recovery welcome"
    );
    let row = owed.into_iter().next().unwrap();
    let json = std::str::from_utf8(&row.content).unwrap();
    let msg = SiblingRecoveryMessage::decode(json).unwrap();
    (row, msg)
}

struct AtomicWallClock(Arc<AtomicU64>);
impl cgka_traits::maintenance::WallClock for AtomicWallClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.load(Ordering::SeqCst))
    }

    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst).saturating_mul(1000)
    }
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
    assert!(
        welcomes.is_empty(),
        "kind 479 recovery Welcome must not leak onto normal transport welcomes"
    );
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &recover_commit, &gid);

    // Admin roles are preserved across the atomic replacement.
    assert_eq!(bob1.engine.admin_pubkeys(&gid).unwrap(), bob1_admins_before);
    assert_eq!(
        alice.engine.admin_pubkeys(&gid).unwrap(),
        bob1_admins_before
    );

    // Coordinator reads the confirmed kind 479 RecoveryWelcome from durable
    // owed storage and settles delivery via carry -> send_failed -> re-carry -> delivered.
    let (owed_row, rw_msg) = take_owed_recovery_welcome(&bob1, &gid);
    let carrier_bytes_1 = b"kind-479-carrier-1";
    let carrier_bytes_2 = b"kind-479-carrier-2";
    assert!(
        bob1.engine
            .carry_sibling_recovery_welcome(&owed_row.id, carrier_bytes_1)
            .unwrap()
    );
    assert!(
        !bob1
            .engine
            .carry_sibling_recovery_welcome(&owed_row.id, b"dup")
            .unwrap()
    );
    assert!(
        bob1.engine
            .sibling_recovery_welcome_send_failed(&owed_row.id, carrier_bytes_1)
            .unwrap()
    );
    assert!(
        bob1.engine
            .carry_sibling_recovery_welcome(&owed_row.id, carrier_bytes_2)
            .unwrap()
    );
    assert!(
        bob1.engine
            .sibling_recovery_welcome_delivered(&owed_row.id, carrier_bytes_2)
            .unwrap()
    );
    assert!(
        bob1.engine
            .owed_sibling_recovery_welcomes(Timestamp(now_secs()))
            .unwrap()
            .is_empty()
    );
    let rw_decoded = SiblingRecoveryMessage::decode(&rw_msg.encode().unwrap()).unwrap();
    let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_decoded else {
        panic!("expected RecoveryWelcome");
    };

    // D72 + KIND ISOLATION:
    // 1. Presenting the kind 479 RecoveryWelcome via ordinary `kind 461`
    //    (`join_sibling_welcome`) MUST NOT install and MUST leave the
    //    `SiblingRecovery` private KP unconsumed (rejected as
    //    `NotAddressedToThisDevice` because `kind 461` only admits `Sibling` KPs).
    assert_eq!(
        bob2.engine
            .join_sibling_welcome(&sha256_id(b"unsolicited-461-from-479"), &rw.welcome, None)
            .unwrap(),
        SiblingWelcomeJoin::Settled(IngestOutcome::Ignored {
            category: cgka_traits::ingest::InputRejectionCategory::NotAddressedToThisDevice,
        })
    );
    assert!(
        bob2.storage
            .list_issued_private_key_packages()
            .unwrap()
            .iter()
            .any(|rec| rec.key_package_ref == recovery_kp_ref)
    );
    // 2. Presenting an ordinary `kind 461` SiblingWelcome (built for a `Sibling` KP)
    //    into a usable copy MUST STILL return `SiblingWelcomeJoin::Held` (D72 intact!).
    let (mut d72_bob1, mut d72_rest, _d72_dev) = tagged_devices(b"d72bob", 1);
    let mut d72_bob2 = d72_rest.pop().unwrap();
    let mut d72_alice = chat_device(b"d72alice");
    let d72_gid = found_routed_group(&mut d72_alice, &mut [&mut d72_bob1, &mut d72_bob2]);
    let d72_ord_req = sha256_id(b"d72-bob2-kp");
    d72_bob2
        .engine
        .issue_private_key_packages(&coord_slot, 1, Some(&d72_ord_req), now_secs())
        .unwrap();
    let d72_ord_rec = d72_bob2
        .engine
        .issued_private_key_packages()
        .unwrap()
        .into_iter()
        .find(|r| r.request_id.as_ref() == Some(&d72_ord_req))
        .expect("d72 ordinary sibling KP");
    let d72_remove = send_commit(
        &mut d72_bob1,
        SendIntent::RemoveOwnAccountDevices {
            group_id: d72_gid.clone(),
            leaf_signature_keys: vec![
                load_group(&d72_bob2, &d72_gid)
                    .own_leaf_node()
                    .unwrap()
                    .signature_key()
                    .as_slice()
                    .to_vec(),
            ],
        },
        &d72_gid,
    );
    assert_accepted(&mut d72_alice, &d72_remove, &d72_gid);
    let d72_readd = send_commit(
        &mut d72_bob1,
        SendIntent::AddOwnAccountDevices {
            group_id: d72_gid.clone(),
            siblings: vec![cgka_traits::engine::SiblingKeyPackage {
                slot: req_slot,
                key_package: cgka_traits::engine::KeyPackage::new(d72_ord_rec.key_package)
                    .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current),
            }],
            forwarded: Default::default(),
        },
        &d72_gid,
    );
    assert_accepted(&mut d72_alice, &d72_readd, &d72_gid);
    let d72_owed = d72_bob1
        .engine
        .owed_sibling_welcomes(Timestamp(now_secs()))
        .unwrap();
    let d72_sw =
        cgka_engine::private_key_packages::SiblingWelcome::decode(&d72_owed[0].content).unwrap();
    assert_eq!(
        d72_bob2
            .engine
            .join_sibling_welcome(&sha256_id(b"unsolicited-461-d72"), &d72_sw, None)
            .unwrap(),
        SiblingWelcomeJoin::Held { group_id: d72_gid }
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
    // Clear earlier live events so we check the exact GroupJoined emitted on auto-install.
    let _ = bob2.engine.drain_events();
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

    // Both live and stored GroupJoined events MUST agree: explicitly_confirmed == true.
    let live_joined = bob2
        .engine
        .drain_events()
        .into_iter()
        .find_map(|event| match event {
            GroupEvent::GroupJoined {
                group_id,
                explicitly_confirmed,
                ..
            } if group_id == gid => Some(explicitly_confirmed),
            _ => None,
        })
        .expect("live GroupJoined event must be emitted");
    let stored_joined = bob2
        .storage
        .list_pending_application_events()
        .unwrap()
        .into_iter()
        .rev()
        .find_map(|event| match event {
            GroupEvent::GroupJoined {
                group_id,
                explicitly_confirmed,
                ..
            } if group_id == gid => Some(explicitly_confirmed),
            _ => None,
        })
        .expect("stored GroupJoined event must be persisted");
    assert!(
        live_joined,
        "live GroupJoined must report explicitly_confirmed = true"
    );
    assert_eq!(
        live_joined, stored_joined,
        "live and stored GroupJoined must agree"
    );

    // Idempotent redelivery of the exact same carrier AND a resent carrier
    // returns Installed even though the local branch token moved on install.
    for redelivery_id in [b"carrier-479".as_slice(), b"carrier-479-resent".as_slice()] {
        assert_eq!(
            bob2.engine
                .join_sibling_recovery_welcome(
                    &sha256_id(redelivery_id),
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
    }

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
            .storage
            .list_issued_private_key_packages()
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
        requester_unrecoverable: false,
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
        unrecoverable: false,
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
        assert!(welcomes.is_empty());
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &recover_commit, &gid);

        let (_, rw_msg) = take_owed_recovery_welcome(&bob1, &gid);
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
            bob2.storage
                .list_issued_private_key_packages()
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
                .storage
                .list_issued_private_key_packages()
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
    assert!(welcomes.is_empty());
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &recover_commit, &gid);

    let (_, rw_msg) = take_owed_recovery_welcome(&bob1, &gid);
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
        bob2.storage
            .list_issued_private_key_packages()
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
    assert!(welcomes.is_empty());
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &recover_commit, &gid);

    let (_, rw_msg) = take_owed_recovery_welcome(&bob1, &gid);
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
    assert!(welcomes.is_empty());
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &recover_commit, &gid);

    let (_, rw_msg) = take_owed_recovery_welcome(&bob1, &gid);
    let rw_decoded = SiblingRecoveryMessage::decode(&rw_msg.encode().unwrap()).unwrap();
    let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_decoded else {
        panic!("expected RecoveryWelcome");
    };
    let rt_ref = rw
        .welcome
        .ratchet_tree
        .clone()
        .expect("confirm_published must stamp RatchetTreeReference onto owed kind 479 welcome");

    // Ordinary kind 461 pre-fetch inspection MUST refuse the kind 479 recovery
    // Welcome (cannot consume a `SiblingRecovery` KP via kind 461) without
    // yielding a tree key!
    assert!(matches!(
        bob2.engine
            .inspect_sibling_welcome_for_ratchet_tree_fetch(
                &sha256_id(b"v4-461"),
                &rw.welcome,
                None,
            )
            .unwrap(),
        RatchetTreeFetchInspection::Rejected(EngineError::WelcomeNotAddressedToThisDevice)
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
    assert!(welcomes.is_empty());
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &recover_commit, &gid);
    let canonical_epoch = bob1.engine.epoch(&gid).unwrap();
    assert!(taller_fork_epoch > canonical_epoch);

    let (_, rw_msg) = take_owed_recovery_welcome(&bob1, &gid);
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

    // Commits from the taller losing fork at or above canonical_epoch
    // (source_epoch >= canonical_epoch) must be retired to EpochInvalidated.
    let tall_commit_id = losing_commit_ids.last().unwrap();
    let row = bob2.storage.get_message(tall_commit_id).unwrap();
    assert_eq!(
        row.state,
        cgka_traits::MessageState::EpochInvalidated,
        "taller losing-fork commit at source_epoch >= canonical_epoch must be retired"
    );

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

#[test]
fn pq_0x8014_advertised_sibling_recovery_works_for_inline_and_external_tree() {
    use cgka_traits::ratchet_tree_reference::{
        RATCHET_TREE_REFERENCE_CAPABILITY, RATCHET_TREE_REFERENCE_FEATURE,
    };

    let build_0x8014_device = |account: &[u8]| {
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
            NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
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
    };

    for mode in [
        OutboundRatchetTreeMode::Inline,
        OutboundRatchetTreeMode::ExternalReference,
    ] {
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            build_0x8014_device(b"bob"),
            build_0x8014_device(b"bob"),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = build_0x8014_device(b"alice");
        let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2]);
        let roster = current_roster(&bob1, &device_gid);
        let coord_slot = slot(1);
        let req_slot = slot(2);
        let req_id = [0x51; 32];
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

        // Must succeed even though bob2 advertises 0x8014 and its private
        // sibling KeyPackage intentionally omits the 0x8014 wrap key extension!
        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.epoch,
                probe.epoch_authenticator_hash,
                &grant,
                mode,
            )
            .unwrap()
        else {
            panic!("expected staged for 0x8014 device");
        };
        let SendResult::GroupEvolution {
            msg: recover_commit,
            welcomes,
            pending,
        } = *staged
        else {
            panic!("expected group evolution");
        };
        assert!(welcomes.is_empty());

        let blob_opt = if mode == OutboundRatchetTreeMode::ExternalReference {
            let blob = bob1
                .storage
                .find_outbound_ratchet_tree_blob_by_commit(&gid, &recover_commit.id)
                .unwrap()
                .expect("staged external blob must exist");
            let locator = RatchetTreeLocator {
                kind: "blossom-v1".into(),
                value: "https://blossom.example/pq-tree".into(),
            };
            bob1.storage
                .attach_ratchet_tree_blob_locators(
                    &blob.blob_sha256,
                    std::slice::from_ref(&locator),
                    now_secs(),
                )
                .unwrap();
            Some(blob)
        } else {
            None
        };

        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &recover_commit, &gid);

        let (_, rw_msg) = take_owed_recovery_welcome(&bob1, &gid);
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
        let tree_bytes = if let Some(blob) = blob_opt {
            let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_msg else {
                panic!("expected RecoveryWelcome");
            };
            let rt_ref = rw.welcome.ratchet_tree.clone().expect("V4 ref stamped");
            let RatchetTreeFetchInspection::Ready { tree_key, .. } = bob2
                .engine
                .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                    &sha256_id(b"pq-v4"),
                    &rw_msg,
                    &expected_grant,
                    None,
                )
                .unwrap()
            else {
                panic!("expected Ready inspection");
            };
            Some(
                decrypt_and_verify_ratchet_tree_blob(&blob.ciphertext, &rt_ref, &tree_key).unwrap(),
            )
        } else {
            None
        };
        assert_eq!(
            bob2.engine
                .join_sibling_recovery_welcome(
                    &sha256_id(b"pq-carrier"),
                    &rw_msg,
                    &expected_grant,
                    tree_bytes.as_deref(),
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
}

#[test]
fn coordinator_restart_before_and_after_confirm_preserves_kind_479_welcome_without_transport_leak()
{
    use cgka_traits::ratchet_tree_reference::{
        RATCHET_TREE_REFERENCE_CAPABILITY, RATCHET_TREE_REFERENCE_FEATURE,
    };

    let build_v4_with_storage = |account: &[u8], storage: SqliteAccountStorage| {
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
    };

    for (idx, mode) in [
        OutboundRatchetTreeMode::Inline,
        OutboundRatchetTreeMode::ExternalReference,
    ]
    .into_iter()
    .enumerate()
    {
        let dir = tempfile::tempdir().unwrap();
        let bob1_path = dir.path().join(format!("bob1-restart-{idx}.sqlite"));
        let key = SqlCipherKey::raw([0x81 + idx as u8; 32]);
        let bob1_storage = SqliteAccountStorage::open_encrypted(&bob1_path, &key).unwrap();

        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            build_v4_with_storage(b"bob", bob1_storage.clone()),
            v4_capable_device(b"bob"),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_capable_device(b"alice");
        let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2]);
        let roster = current_roster(&bob1, &device_gid);
        let coord_slot = slot(1);
        let req_slot = slot(2);
        let req_id = [0x52 + idx as u8; 32];
        let exp = future_expiry();

        let c = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c, &gid);
        let transport_welcomes_before = bob1.engine.outstanding_sent_welcomes().unwrap().len();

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
                mode,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: recover_commit,
            welcomes,
            ..
        } = *staged
        else {
            panic!("expected group evolution");
        };
        assert!(welcomes.is_empty());

        let blob_opt = if mode == OutboundRatchetTreeMode::ExternalReference {
            let blob = bob1
                .storage
                .find_outbound_ratchet_tree_blob_by_commit(&gid, &recover_commit.id)
                .unwrap()
                .expect("staged blob");
            let locator = RatchetTreeLocator {
                kind: "blossom-v1".into(),
                value: "https://blossom.example/restart-tree".into(),
            };
            bob1.storage
                .attach_ratchet_tree_blob_locators(
                    &blob.blob_sha256,
                    std::slice::from_ref(&locator),
                    now_secs(),
                )
                .unwrap();
            Some(blob)
        } else {
            None
        };

        // Restart coordinator BEFORE confirming the staged Commit!
        drop(bob1);
        bob1_storage.close().unwrap();
        let reopened_storage_1 = SqliteAccountStorage::open_encrypted(&bob1_path, &key).unwrap();
        let mut bob1 = build_v4_with_storage(b"bob", reopened_storage_1.clone());
        bob1.engine.hydrate_all_stored_groups().unwrap();

        let auto_pub = bob1.engine.drain_auto_publish();
        assert_eq!(
            auto_pub.len(),
            1,
            "staged commit must resume via AutoPublish"
        );
        assert!(
            auto_pub[0].welcomes.is_empty(),
            "recovery Welcome must NEVER replay onto normal transport AutoPublish"
        );
        assert_eq!(
            bob1.engine.outstanding_sent_welcomes().unwrap().len(),
            transport_welcomes_before,
            "no unsealed or transport Welcome row may be created"
        );
        bob1.engine.confirm_published(auto_pub[0].pending).unwrap();
        assert_accepted(&mut alice, &auto_pub[0].msg, &gid);

        // Restart coordinator AGAIN AFTER confirm!
        drop(bob1);
        reopened_storage_1.close().unwrap();
        let reopened_storage_2 = SqliteAccountStorage::open_encrypted(&bob1_path, &key).unwrap();
        let mut bob1 = build_v4_with_storage(b"bob", reopened_storage_2.clone());
        bob1.engine.hydrate_all_stored_groups().unwrap();

        assert_eq!(
            bob1.engine.outstanding_sent_welcomes().unwrap().len(),
            transport_welcomes_before,
            "no transport Welcome row may exist after confirm + restart"
        );
        let (_, rw_msg) = take_owed_recovery_welcome(&bob1, &gid);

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
        let tree_bytes = if let Some(blob) = blob_opt {
            let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_msg else {
                panic!("expected RecoveryWelcome");
            };
            let rt_ref = rw
                .welcome
                .ratchet_tree
                .clone()
                .expect("V4 ref survives restart");
            let RatchetTreeFetchInspection::Ready { tree_key, .. } = bob2
                .engine
                .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                    &sha256_id(b"restart-v4"),
                    &rw_msg,
                    &expected_grant,
                    None,
                )
                .unwrap()
            else {
                panic!("expected Ready");
            };
            Some(
                decrypt_and_verify_ratchet_tree_blob(&blob.ciphertext, &rt_ref, &tree_key).unwrap(),
            )
        } else {
            None
        };
        assert_eq!(
            bob2.engine
                .join_sibling_recovery_welcome(
                    &sha256_id(b"restart-carrier"),
                    &rw_msg,
                    &expected_grant,
                    tree_bytes.as_deref(),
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
        drop(bob1);
        reopened_storage_2.close().unwrap();
    }
}

#[test]
fn unrecoverable_copy_at_same_epoch_heals_without_already_converged_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let bob2_path = dir.path().join("bob2-same-epoch-unrec.sqlite");
    let key = SqlCipherKey::raw([0x83; 32]);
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
    let req_id = [0x54; 32];
    let exp = future_expiry();

    // Halt bob2 as Unrecoverable at the EXACT same (epoch, epoch_authenticator)
    // as bob1 — zero commits on bob1!
    let mut rec = bob2.storage.get_group(&gid).unwrap();
    rec.unrecoverable = true;
    bob2.storage.put_group_keeping_roster(&rec).unwrap();
    drop(bob2);
    bob2_storage.close().unwrap();

    let reopened = SqliteAccountStorage::open_encrypted(&bob2_path, &key).unwrap();
    let mut bob2 = device_with_storage(b"bob", reopened);
    bob2.engine.hydrate_all_stored_groups().unwrap();
    assert_eq!(
        bob2.engine.epoch(&gid).unwrap(),
        bob1.engine.epoch(&gid).unwrap()
    );

    let (SiblingRecoveryMessage::Probe(probe), local_token) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap()
    else {
        panic!("expected probe");
    };
    assert!(probe.unrecoverable);
    let SiblingRecoveryProbeEvaluation::Eligible {
        source,
        already_converged,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible for same-epoch Unrecoverable copy");
    };
    assert!(
        !already_converged,
        "Unrecoverable copy at same epoch must not be refused as already_converged"
    );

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
    assert!(grant.requester_unrecoverable);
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
        panic!("expected staged even at same epoch when requester_unrecoverable is true");
    };
    let SendResult::GroupEvolution {
        msg: recover_commit,
        welcomes,
        pending,
    } = *staged
    else {
        panic!("expected group evolution");
    };
    assert!(welcomes.is_empty());
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &recover_commit, &gid);

    let (_, rw_msg) = take_owed_recovery_welcome(&bob1, &gid);
    let expected_grant = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        local_state_token: local_token,
        coordinator_slot: coord_slot,
        key_package_ref: kp_ref,
        expires_at: exp,
        corroborated_by_other_account: false,
        allow_auto_install: false,
    };
    assert_eq!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"same-epoch-unrec"),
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
    bob2.storage.close().unwrap();
}

#[test]
fn stored_recovery_offer_enforces_token_expiry_and_retry_after_removal_and_v4_fetch() {
    use cgka_traits::ratchet_tree_reference::{
        RATCHET_TREE_REFERENCE_CAPABILITY, RATCHET_TREE_REFERENCE_FEATURE,
    };

    let build_clocked_v4 = |account: &[u8], clock: Arc<AtomicU64>| {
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
            .maintenance_sources(
                Arc::new(AtomicWallClock(clock)),
                Arc::new(cgka_engine::OsEntropy),
            )
            .peeler(Box::new(PEELER))
            .build()
            .unwrap();
        Device { engine, storage }
    };

    // Helper that stages an uncorroborated V4 recovery welcome into AwaitingConfirmation.
    let setup_v4_offer = |clock: Arc<AtomicU64>, exp: u64| {
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            build_clocked_v4(b"bob", clock.clone()),
            build_clocked_v4(b"bob", clock.clone()),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = build_clocked_v4(b"alice", clock);
        let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2]);
        let roster = current_roster(&bob1, &device_gid);
        let coord_slot = slot(1);
        let req_slot = slot(2);
        let req_id = [0x55; 32];

        // Own-account-only advance on bob1 (uncorroborated -> AwaitingConfirmation).
        let c = send_commit(&mut bob1, self_update(&gid), &gid);
        assert_accepted(&mut alice, &c, &gid);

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
                OutboundRatchetTreeMode::ExternalReference,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: recover_commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        let blob = bob1
            .storage
            .find_outbound_ratchet_tree_blob_by_commit(&gid, &recover_commit.id)
            .unwrap()
            .expect("blob");
        let locator = RatchetTreeLocator {
            kind: "blossom-v1".into(),
            value: "https://blossom.example/offer-v4".into(),
        };
        bob1.storage
            .attach_ratchet_tree_blob_locators(
                &blob.blob_sha256,
                std::slice::from_ref(&locator),
                now_secs(),
            )
            .unwrap();
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &recover_commit, &gid);

        let (_, rw_msg) = take_owed_recovery_welcome(&bob1, &gid);
        let expected_grant = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            local_state_token: local_token,
            coordinator_slot: coord_slot,
            key_package_ref: kp_ref,
            expires_at: exp,
            corroborated_by_other_account: false,
            allow_auto_install: true,
        };
        let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_msg else {
            panic!("expected RecoveryWelcome");
        };
        let rt_ref = rw.welcome.ratchet_tree.clone().expect("V4 ref");
        let RatchetTreeFetchInspection::Ready { tree_key, .. } = bob2
            .engine
            .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                &sha256_id(b"offer-v4-inspect"),
                &rw_msg,
                &expected_grant,
                None,
            )
            .unwrap()
        else {
            panic!("expected Ready");
        };
        let tree_bytes =
            decrypt_and_verify_ratchet_tree_blob(&blob.ciphertext, &rt_ref, &tree_key).unwrap();
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id,
            local_state_token,
            ..
        } = bob2
            .engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"offer-v4-carrier"),
                &rw_msg,
                &expected_grant,
                Some(&tree_bytes),
                None,
            )
            .unwrap()
        else {
            panic!("expected AwaitingConfirmation");
        };
        (
            alice,
            bob1,
            bob2,
            gid,
            welcome_id,
            local_state_token,
            tree_bytes,
        )
    };

    // Sub-case 1: Stored V4 offer inspects cleanly via `inspect_rejoin_welcome_for_ratchet_tree_fetch`,
    // then advancing bob2's local branch hides it from `rejoin_offers` and blocks confirm even with
    // the new branch's token!
    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let (_alice, _bob1, mut bob2, gid, welcome_id, orig_token, tree_bytes) =
        setup_v4_offer(clock.clone(), t0 + 3600);
    let stored = bob2
        .engine
        .stored_welcome(&welcome_id, &orig_token)
        .unwrap();
    let peeled = bob2
        .engine
        .peel_stored_sibling_recovery_welcome(&stored)
        .unwrap()
        .unwrap();
    assert!(matches!(
        bob2.engine
            .inspect_rejoin_welcome_for_ratchet_tree_fetch(&stored, &peeled)
            .unwrap(),
        RatchetTreeFetchInspection::Ready { .. }
    ));

    // Move bob2's local branch -> rejoin_offers MUST NOT refresh the token!
    let _moved = send_commit(&mut bob2, self_update(&gid), &gid);
    let new_token = {
        let g = load_group(&bob2, &gid);
        sha2::Sha256::digest(g.epoch_authenticator().as_slice()).to_vec()
    };
    assert_ne!(new_token.as_slice(), orig_token.as_slice());
    assert!(
        bob2.engine
            .rejoin_offers(bob2.storage.list_welcomes().unwrap())
            .offers
            .is_empty(),
        "rejoin_offers must hide stored sibling recovery offer once local branch moved"
    );
    assert!(matches!(
        bob2.engine.confirm_group_rejoin_with_ratchet_tree(
            &welcome_id,
            &new_token,
            peeled.clone(),
            Some(&tree_bytes)
        ),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    assert!(matches!(
        bob2.engine
            .inspect_rejoin_welcome_for_ratchet_tree_fetch(&stored, &peeled)
            .unwrap(),
        RatchetTreeFetchInspection::Rejected(EngineError::GroupRecoverySourceMismatch { .. })
    ));

    // Sub-case 2: Grant expiry at exact equality (`now == expires_at`) hides
    // the offer and blocks confirm!
    let clock2 = Arc::new(AtomicU64::new(t0));
    let (_alice, _bob1, mut bob2, _gid, welcome_id, orig_token, tree_bytes) =
        setup_v4_offer(clock2.clone(), t0 + 60);
    let stored = bob2
        .engine
        .stored_welcome(&welcome_id, &orig_token)
        .unwrap();
    let peeled = bob2
        .engine
        .peel_stored_sibling_recovery_welcome(&stored)
        .unwrap()
        .unwrap();
    // Advance manual wall clock to EXACTLY expires_at (`now == expires_at`).
    clock2.store(t0 + 60, Ordering::SeqCst);
    assert!(
        bob2.engine
            .rejoin_offers(bob2.storage.list_welcomes().unwrap())
            .offers
            .is_empty()
    );
    assert!(matches!(
        bob2.engine.confirm_group_rejoin_with_ratchet_tree(
            &welcome_id,
            &orig_token,
            peeled,
            Some(&tree_bytes),
        ),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));

    // Sub-case 3: Automatic `rejoin_retry` (`PreparedRejoin::apply_with_ratchet_tree`) after
    // trusted removal on a moved branch refuses and retires the stale sibling recovery offer!
    let clock3 = Arc::new(AtomicU64::new(t0));
    let (_alice, _bob1, mut bob2, gid, welcome_id, orig_token, tree_bytes) =
        setup_v4_offer(clock3.clone(), t0 + 3600);
    let stored = bob2
        .engine
        .stored_welcome(&welcome_id, &orig_token)
        .unwrap();
    let peeled = bob2
        .engine
        .peel_stored_sibling_recovery_welcome(&stored)
        .unwrap()
        .unwrap();
    let _moved = send_commit(&mut bob2, self_update(&gid), &gid);
    let mut rec = bob2.storage.get_group(&gid).unwrap();
    rec.removed = true;
    bob2.storage.put_group_keeping_roster(&rec).unwrap();
    let mut retry = bob2.engine.rejoin_retry().unwrap();
    let prepared = retry
        .next_offer()
        .unwrap()
        .expect("removed group enters rejoin_retry");
    assert!(
        !prepared
            .apply_with_ratchet_tree(Ok(peeled), Some(&tree_bytes))
            .unwrap(),
        "rejoin_retry must refuse stale-branch sibling recovery offer after branch moved"
    );
    drop(retry);
    assert!(
        bob2.storage.list_welcomes().unwrap().is_empty(),
        "terminal GroupRecoverySourceMismatch must retire the stale offer"
    );
    assert!(
        bob2.storage
            .list_issued_private_key_packages()
            .unwrap()
            .iter()
            .all(|r| !matches!(r.kind, PrivateKeyPackageKind::SiblingRecovery { .. })),
        "retiring a stale sibling recovery offer must also release its reserved KP"
    );

    // Sub-case 4: `rejoin_retry` succeeds when group becomes Unrecoverable at the EXACT same
    // branch token and before grant expiry!
    let clock4 = Arc::new(AtomicU64::new(t0));
    let (_alice, bob1, mut bob2, gid, welcome_id, orig_token, tree_bytes) =
        setup_v4_offer(clock4.clone(), t0 + 3600);
    let stored = bob2
        .engine
        .stored_welcome(&welcome_id, &orig_token)
        .unwrap();
    let peeled = bob2
        .engine
        .peel_stored_sibling_recovery_welcome(&stored)
        .unwrap()
        .unwrap();
    let mut rec = bob2.storage.get_group(&gid).unwrap();
    rec.unrecoverable = true;
    bob2.storage.put_group_keeping_roster(&rec).unwrap();
    let mut retry = bob2.engine.rejoin_retry().unwrap();
    let prepared = retry
        .next_offer()
        .unwrap()
        .expect("unrecoverable group at matching token enters rejoin_retry");
    assert!(
        prepared
            .apply_with_ratchet_tree(Ok(peeled), Some(&tree_bytes))
            .unwrap(),
        "rejoin_retry must install valid unexpired V4 offer when token still matches"
    );
    drop(retry);
    assert_eq!(
        bob2.engine.epoch(&gid).unwrap(),
        bob1.engine.epoch(&gid).unwrap()
    );
}

#[test]
fn recovery_key_packages_are_isolated_from_ordinary_stock_at_cap_and_bounded() {
    let (_alice, _bob1, mut bob2, gid, _device_gid) = two_sibling_chat(true, false);
    let coord_slot = slot(1);
    let now = now_secs();

    // Fill ordinary `kind 460` sibling KP stock to capacity for `coord_slot`.
    let mut issued_ordinary = 0usize;
    while issued_ordinary < MAX_RETAINED_PRIVATE_KEY_PACKAGES {
        let req_id = sha256_id(format!("fill-ordinary-{issued_ordinary}").as_bytes());
        let added = bob2
            .engine
            .issue_private_key_packages(&coord_slot, 8, Some(&req_id), now)
            .unwrap();
        assert!(added > 0);
        issued_ordinary += added;
    }

    // Issue a `kind 479` sibling recovery KP for `(gid, coord_slot)`.
    let (_rec_kp, rec_kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot)
        .unwrap();
    // Invisible to ordinary `kind 460` listing (`issued_private_key_packages`),
    // while persisted in storage under `PrivateKeyPackageKind::SiblingRecovery`.
    assert!(
        !bob2
            .engine
            .issued_private_key_packages()
            .unwrap()
            .iter()
            .any(|r| r.key_package_ref == rec_kp_ref),
        "SiblingRecovery KP must not appear in ordinary kind 460 listing"
    );
    let rec_row = bob2
        .storage
        .list_issued_private_key_packages()
        .unwrap()
        .into_iter()
        .find(|r| r.key_package_ref == rec_kp_ref)
        .expect("recovery KP record exists in storage");
    assert_eq!(
        rec_row.kind,
        PrivateKeyPackageKind::SiblingRecovery {
            group_id: gid.clone(),
            grant_expires_at: None,
        }
    );

    // Trigger an at-cap ordinary `kind 459` request -> must NEVER reissue or
    // touch the `SiblingRecovery` KP!
    let cap_req = sha256_id(b"at-cap-request");
    bob2.engine
        .issue_private_key_packages(&coord_slot, 8, Some(&cap_req), now)
        .unwrap();
    let after_cap = bob2
        .storage
        .list_issued_private_key_packages()
        .unwrap()
        .into_iter()
        .find(|r| r.key_package_ref == rec_kp_ref)
        .expect("recovery KP still exists in storage");
    assert!(
        after_cap.request_id.is_none(),
        "ordinary at-cap reissuance must never claim a SiblingRecovery KeyPackage"
    );
    assert!(after_cap.hand_off_queued);
    assert!(!after_cap.counted);

    // Enforces per-(group, slot) retention cap cleanly, and releasing an
    // abandoned attempt immediately frees capacity for a 5th attempt.
    let mut extra_refs = vec![rec_kp_ref];
    for _ in 1..MAX_RETAINED_SIBLING_RECOVERY_KPS_PER_GROUP_SLOT {
        let (_, r) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot)
            .unwrap();
        extra_refs.push(r);
    }
    assert!(
        bob2.engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot)
            .is_err(),
        "exceeding MAX_RETAINED_SIBLING_RECOVERY_KPS_PER_GROUP_SLOT must be refused"
    );
    assert!(
        bob2.engine
            .abandon_sibling_recovery_key_package(&gid, &extra_refs[0])
            .unwrap()
    );
    assert!(
        !bob2
            .engine
            .abandon_sibling_recovery_key_package(&gid, &extra_refs[0])
            .unwrap()
    );
    // 5th attempt succeeds cleanly once one abandoned KP is released.
    let (_fifth_kp, fifth_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot)
        .unwrap();
    assert!(!fifth_ref.is_empty());

    // Signed grants whose `expires_at` passes are also reclaimed automatically
    // on the next issuance without waiting 30 days for the MLS KP lifetime.
    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let clocked_bob = |account: &[u8]| {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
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
            .feature_registry(selfremove_registry())
            .maintenance_sources(
                Arc::new(AtomicWallClock(clock.clone())),
                Arc::new(cgka_engine::OsEntropy),
            )
            .peeler(Box::new(PEELER))
            .build()
            .unwrap();
        Device { engine, storage }
    };
    let (mut cbob1, mut crest, cdev_gid) =
        super::tagged_siblings::tag_devices(vec![clocked_bob(b"cbob"), clocked_bob(b"cbob")]);
    let mut cbob2 = crest.pop().unwrap();
    let mut calice = clocked_bob(b"calice");
    let cgid = found_routed_group(&mut calice, &mut [&mut cbob1, &mut cbob2]);
    let croster = current_roster(&cbob1, &cdev_gid);
    let cadv = send_commit(&mut calice, self_update(&cgid), &cgid);
    assert_accepted(&mut cbob1, &cadv, &cgid);
    let (SiblingRecoveryMessage::Probe(cprobe), ctok) = cbob2
        .engine
        .build_sibling_recovery_probe(&cgid, [0x61; 32], t0 + 60, vec![], false)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible { source: csrc, .. } = cbob1
        .engine
        .evaluate_sibling_recovery_probe(&cgid, &croster, slot(2), &cprobe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    for attempt in 0..MAX_RETAINED_SIBLING_RECOVERY_KPS_PER_GROUP_SLOT {
        let (kp, _) = cbob2
            .engine
            .issue_sibling_recovery_key_package(&cgid, &coord_slot)
            .unwrap();
        cbob2
            .engine
            .sign_sibling_recovery_grant(
                &cgid,
                coord_slot,
                [0x62 + attempt as u8; 32],
                t0 + 60,
                &ctok,
                &csrc,
                &kp,
            )
            .unwrap();
    }
    assert!(
        cbob2
            .engine
            .issue_sibling_recovery_key_package(&cgid, &coord_slot)
            .is_err()
    );
    // Advance clock to grant expiry (only 60s, far short of 30-day KP lifetime)
    // -> expired grants are reclaimed and a 5th issuance succeeds!
    clock.store(t0 + 60, Ordering::SeqCst);
    cbob2
        .engine
        .issue_sibling_recovery_key_package(&cgid, &coord_slot)
        .unwrap();
}

#[test]
fn prefork_shared_commits_survive_full_branch_replacement_without_reissue_or_condemnation() {
    for via_confirm_rejoin in [false, true] {
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_capable_device(b"bob"),
            v4_capable_device(b"bob"),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_capable_device(b"alice");
        let mut carol = v4_capable_device(b"carol");
        let mut dave = v4_capable_device(b"dave");
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
            carol.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![bob1.engine.self_id()],
            &mut [&mut bob1, &mut bob2, &mut carol],
        );
        let roster = current_roster(&bob1, &device_gid);
        let coord_slot = slot(1);
        let req_slot = slot(2);
        let req_id = [0x56; 32];
        let exp = future_expiry();

        // Pre-fork shared Commit 1: bob2 (admin) removes carol -> records an OwnCommitIntent!
        let remove_carol = send_commit(
            &mut bob2,
            SendIntent::RemoveMembers {
                group_id: gid.clone(),
                members: vec![carol.engine.self_id()],
            },
            &gid,
        );
        assert_accepted(&mut alice, &remove_carol, &gid);
        assert_accepted(&mut bob1, &remove_carol, &gid);

        // Pre-fork shared Commit 2: bob2 invites dave with ExternalReference ->
        // leaves an owed outbound Welcome + non-condemned ratchet-tree blob!
        let dave_kp = dave.engine.fresh_key_package().unwrap();
        let SendResult::GroupEvolution {
            msg: invite_dave_commit,
            welcomes: invite_welcomes,
            pending: invite_pending,
        } = bob2
            .engine
            .send_host_change_with_ratchet_tree_mode_and_audit_context(
                SendIntent::Invite {
                    group_id: gid.clone(),
                    key_packages: vec![dave_kp],
                    initial_admins: vec![],
                },
                OutboundRatchetTreeMode::ExternalReference,
                None,
            )
            .unwrap()
        else {
            panic!("expected invite evolution");
        };
        assert_eq!(invite_welcomes.len(), 1);
        let dave_welcome_id = invite_welcomes[0].local_id.clone();
        let dave_blob = bob2
            .storage
            .find_outbound_ratchet_tree_blob_by_commit(&gid, &invite_dave_commit.id)
            .unwrap()
            .expect("pre-fork external ratchet-tree blob");
        bob2.storage
            .attach_ratchet_tree_blob_locators(
                &dave_blob.blob_sha256,
                std::slice::from_ref(&RatchetTreeLocator {
                    kind: "blossom-v1".into(),
                    value: "https://blossom.example/dave-tree".into(),
                }),
                now_secs(),
            )
            .unwrap();
        bob2.engine.confirm_published(invite_pending).unwrap();
        assert_accepted(&mut alice, &invite_dave_commit, &gid);
        assert_accepted(&mut bob1, &invite_dave_commit, &gid);

        // Canonical branch advances: alice re-adds carol (bob2 misses this -> forks!).
        let carol_kp2 = carol.engine.fresh_key_package().unwrap();
        let readd_carol = send_commit(
            &mut alice,
            SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![carol_kp2],
                initial_admins: vec![],
            },
            &gid,
        );
        assert_accepted(&mut bob1, &readd_carol, &gid);

        // Heal bob2 onto canonical branch (either auto-install or via confirm_group_rejoin).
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
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &recover_commit, &gid);
        let (_, rw_msg) = take_owed_recovery_welcome(&bob1, &gid);

        let expected_grant = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            local_state_token: local_token,
            coordinator_slot: coord_slot,
            key_package_ref: kp_ref,
            expires_at: exp,
            corroborated_by_other_account: true,
            allow_auto_install: !via_confirm_rejoin,
        };
        // Because bob2 holds a retained OwnCommitIntent (RemoveMembers(carol))
        // and an owed invite Welcome (dave), even with allow_auto_install=true
        // the engine MUST fail closed to AwaitingConfirmation so fork-local
        // own mutations can never be dropped silently. Confirming via
        // confirm_group_rejoin then preserves all pre-fork shared commits!
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id,
            local_state_token,
            ..
        } = bob2
            .engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"prefork-preserve"),
                &rw_msg,
                &expected_grant,
                None,
                None,
            )
            .unwrap()
        else {
            panic!(
                "usable copy with retained OwnCommitIntent/owed invite must require confirmation"
            );
        };
        let stored = bob2
            .engine
            .stored_welcome(&welcome_id, &local_state_token)
            .unwrap();
        let peeled = bob2
            .engine
            .peel_stored_sibling_recovery_welcome(&stored)
            .unwrap()
            .unwrap();
        bob2.engine
            .confirm_group_rejoin(&welcome_id, &local_state_token, peeled)
            .unwrap();

        // 1. Pre-fork shared Processed commits MUST stay Processed (NOT EpochInvalidated)!
        assert_eq!(
            bob2.storage.get_message(&remove_carol.id).unwrap().state,
            cgka_traits::MessageState::Processed
        );
        assert_eq!(
            bob2.storage
                .get_message(&invite_dave_commit.id)
                .unwrap()
                .state,
            cgka_traits::MessageState::Processed
        );

        // 2. Pre-fork OwnCommitIntent for RemoveMembers(carol) MUST NOT be
        //    owed or re-issued by the state-driven maintenance sweep!
        assert!(
            !bob2
                .engine
                .owes_superseded_own_commit_reissue(&gid)
                .unwrap(),
            "pre-fork canonical RemoveMembers(carol) must not be owed for reissue"
        );
        let reissued = bob2
            .engine
            .reissue_superseded_own_commits_from_state()
            .unwrap();
        assert!(
            reissued.is_empty(),
            "pre-fork canonical RemoveMembers(carol) must never be re-issued after heal"
        );
        assert!(
            bob2.engine
                .members(&gid)
                .unwrap()
                .iter()
                .any(|m| m.id == carol.engine.self_id()),
            "re-added carol remains in the group"
        );

        // 3. Pre-fork owed invite Welcome for dave MUST NOT be withdrawn/failed!
        assert_eq!(
            bob2.storage.get_message(&dave_welcome_id).unwrap().state,
            cgka_traits::MessageState::Sent
        );

        // 4. Pre-fork external ratchet-tree blob MUST NOT be condemned!
        let blob_after = bob2
            .storage
            .find_outbound_ratchet_tree_blob_by_commit(&gid, &invite_dave_commit.id)
            .unwrap()
            .expect("pre-fork blob still present");
        assert_ne!(
            blob_after.state,
            OutboundRatchetTreeBlobState::Condemned,
            "pre-fork canonical ratchet-tree blob must not be condemned"
        );
    }
}

#[test]
fn branch_rewind_and_replacement_discard_losing_branch_corroboration_even_with_pending_app_events()
{
    let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
    let roster = current_roster(&bob1, &device_gid);
    let req_slot = slot(2);
    let req_id = [0x57; 32];
    let exp = future_expiry();

    // Welcome join from alice (another account) records other_account_activity_epoch
    // at founding epoch directly in storage.
    let founding_epoch = bob1.engine.epoch(&gid).unwrap();
    assert_eq!(
        bob1.storage.other_account_activity_epoch(&gid).unwrap(),
        Some(founding_epoch),
        "Welcome join from another account must record other_account_activity_epoch"
    );

    // Fork at founding_epoch:
    // - Losing branch (depth 1): alice commits (founding -> +1) AND sends an
    //   unacknowledged application message at epoch +1! bob1 ingests both so
    //   bob1 has BOTH `other_account_activity_epoch == founding+1` AND an
    //   unacknowledged `MessageReceived` from alice in `pending_application_events`.
    // - Winning branch (depth 2, own-account ONLY): bob2 makes two consecutive
    //   SelfUpdate commits (founding -> +1 -> +2) with ZERO other-account activity!
    let alice_losing_commit = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &alice_losing_commit, &gid);
    let alice_losing_app = send_app_msg(&mut alice, &gid, "losing branch message");
    assert_eq!(
        bob1.engine.ingest(alice_losing_app).unwrap(),
        IngestOutcome::Processed
    );
    assert_eq!(
        bob1.storage.other_account_activity_epoch(&gid).unwrap(),
        Some(EpochId(founding_epoch.0 + 1))
    );
    assert!(
        bob1.storage
            .list_pending_application_events()
            .unwrap()
            .iter()
            .any(|e| matches!(e, GroupEvent::MessageReceived { group_id, .. } if group_id == &gid)),
        "unacknowledged losing-branch peer MessageReceived must remain in pending_application_events"
    );

    // Now bob2 (same account!) creates a deeper 2-commit branch from founding_epoch
    // and bob1 receives it + converges -> bob1 rewinds to founding_epoch and selects
    // the deeper own-account-only branch!
    let bob2_c1 = send_commit(&mut bob2, self_update(&gid), &gid);
    let bob2_c2 = send_commit(&mut bob2, self_update(&gid), &gid);
    let _ = bob1.engine.ingest(bob2_c1).unwrap();
    let _ = bob1.engine.ingest(bob2_c2).unwrap();
    for step in 1..=8u64 {
        let _ = bob1
            .engine
            .converge_stored_openmls_messages_at(&gid, 1_000_000 + step * 60_000);
        if bob1.engine.epoch(&gid).unwrap() == EpochId(founding_epoch.0 + 2)
            && bob1.engine.epoch_state(&gid).is_some_and(|s| s.is_stable())
        {
            break;
        }
    }
    assert_eq!(
        bob1.engine.epoch(&gid).unwrap(),
        EpochId(founding_epoch.0 + 2),
        "bob1 must converge onto the deeper own-account branch"
    );

    // Rewind MUST have cleared the losing branch's activity_epoch (> founding_epoch)
    // fail-closed, AND the lingering unacknowledged pending_application_event from
    // alice on the discarded branch MUST NOT falsely corroborate a probe at founding_epoch!
    assert!(
        bob1.storage
            .other_account_activity_epoch(&gid)
            .unwrap()
            .is_none_or(|ep| ep <= founding_epoch),
        "rewind must clear losing-branch other_account_activity_epoch above rewind anchor"
    );

    let probe = SiblingRecoveryProbe {
        group_id: gid.clone(),
        request_id: req_id,
        expires_at: exp,
        epoch: founding_epoch,
        epoch_authenticator_hash: [0x99; 32],
        device_key_hash: bob2.engine.own_recovery_key_hash(&gid).unwrap(),
        recent_own_message_ids: vec![],
        recent_own_message_ids_truncated: false,
        unrecoverable: false,
    };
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
    assert!(
        !corroborated_by_other_account,
        "unacknowledged pending application event from discarded branch must NEVER corroborate"
    );
}

#[test]
fn external_tree_restart_before_locator_attach_rolls_back_cleanly_without_publishing() {
    use cgka_traits::ratchet_tree_reference::{
        RATCHET_TREE_REFERENCE_CAPABILITY, RATCHET_TREE_REFERENCE_FEATURE,
    };

    let build_v4_with_storage = |account: &[u8], storage: SqliteAccountStorage| {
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
    };

    let dir = tempfile::tempdir().unwrap();
    let bob1_path = dir.path().join("bob1-pre-locator.sqlite");
    let key = SqlCipherKey::raw([0x91; 32]);
    let bob1_storage = SqliteAccountStorage::open_encrypted(&bob1_path, &key).unwrap();

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        build_v4_with_storage(b"bob", bob1_storage.clone()),
        v4_capable_device(b"bob"),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_capable_device(b"alice");
    let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2]);
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let req_id = [0x68; 32];
    let exp = future_expiry();

    let c = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c, &gid);
    let pre_stage_epoch = bob1.engine.epoch(&gid).unwrap();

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
    let (kp, _) = bob2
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

    // Stage ExternalReference Commit and crash BEFORE attaching blob locators!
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
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: staged_commit, ..
    } = *staged
    else {
        panic!("expected evolution");
    };

    // Simulate crash before upload/locator attachment.
    drop(bob1);
    bob1_storage.close().unwrap();

    let reopened_storage = SqliteAccountStorage::open_encrypted(&bob1_path, &key).unwrap();
    let mut bob1 = build_v4_with_storage(b"bob", reopened_storage.clone());
    bob1.engine.hydrate_all_stored_groups().unwrap();

    // Must NOT push the unuploaded tree-less Commit to AutoPublish; instead
    // rolls back cleanly to Stable, condemns the blob, and owes no Welcome!
    assert!(
        bob1.engine.drain_auto_publish().is_empty(),
        "unuploaded ExternalReference recovery Commit must not resume to AutoPublish"
    );
    assert!(bob1.engine.drain_events().iter().any(
        |e| matches!(e, GroupEvent::PendingCommitRecovered { group_id, .. } if group_id == &gid)
    ));
    assert_eq!(bob1.engine.epoch(&gid).unwrap(), pre_stage_epoch);
    assert!(bob1.engine.epoch_state(&gid).is_some_and(|s| s.is_stable()));
    assert!(
        bob1.engine
            .owed_sibling_recovery_welcomes(Timestamp(now_secs()))
            .unwrap()
            .is_empty()
    );
    let blob = bob1
        .storage
        .find_outbound_ratchet_tree_blob_by_commit(&gid, &staged_commit.id)
        .unwrap()
        .expect("condemned blob record remains");
    assert_eq!(blob.state, OutboundRatchetTreeBlobState::Condemned);

    // A fresh recovery staging attempt now succeeds cleanly on the rolled-back coordinator!
    let (kp2, kp2_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant2) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            [0x69; 32],
            exp,
            &local_token,
            &source,
            &kp2,
        )
        .unwrap()
    else {
        panic!("expected second grant");
    };
    let SiblingRecoveryStageOutcome::Staged(staged2) = bob1
        .engine
        .stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.epoch,
            probe.epoch_authenticator_hash,
            &grant2,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("fresh recovery after rollback must stage cleanly");
    };
    let SendResult::GroupEvolution {
        msg: commit2,
        pending: pending2,
        ..
    } = *staged2
    else {
        panic!("expected evolution");
    };
    bob1.engine.confirm_published(pending2).unwrap();
    assert_accepted(&mut alice, &commit2, &gid);
    let (_, rw2) = take_owed_recovery_welcome(&bob1, &gid);
    assert_eq!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"post-rollback-heal"),
                &rw2,
                &ExpectedSiblingRecoveryGrant {
                    group_id: gid.clone(),
                    request_id: [0x69; 32],
                    local_state_token: local_token,
                    coordinator_slot: coord_slot,
                    key_package_ref: kp2_ref,
                    expires_at: exp,
                    corroborated_by_other_account: true,
                    allow_auto_install: true,
                },
                None,
                None,
            )
            .unwrap(),
        SiblingRecoveryJoinOutcome::Installed {
            group_id: gid.clone()
        }
    );
    drop(bob1);
    reopened_storage.close().unwrap();
}

#[test]
fn trust_cut_and_device_removal_discard_recovery_keys_and_retire_owed_recovery_welcomes() {
    let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let recovery_only_slot = slot(9);
    let req_id = [0x6a; 32];
    let exp = future_expiry();

    let c = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c, &gid);

    // 1. Device removal (`discard_private_key_packages(now, Some(&slot))`) must
    //    discard `PrivateKeyPackageKind::SiblingRecovery` keys issued to that slot.
    let (_kp_for_removed, kp_removed_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &recovery_only_slot)
        .unwrap();
    let discarded = bob2
        .engine
        .discard_private_key_packages(now_secs(), Some(&recovery_only_slot))
        .unwrap();
    assert_eq!(discarded, 1);
    assert!(
        !bob2
            .storage
            .list_issued_private_key_packages()
            .unwrap()
            .iter()
            .any(|r| r.key_package_ref == kp_removed_ref)
    );

    // 2. Device-group trust cut (`retire_sibling_welcome_deliveries()`) must:
    //    (a) retire pending `OutboundSiblingRecoveryWelcome` rows on coordinator;
    //    (b) discard ALL `SiblingRecovery` private KPs on requester, including
    //        recovery-only slots with zero ordinary `kind 460` stock!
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
    let (kp, _) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot)
        .unwrap();
    let (_, recovery_only_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &recovery_only_slot)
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
        pending,
        ..
    } = *staged
    else {
        panic!("expected evolution");
    };
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &recover_commit, &gid);
    assert_eq!(
        bob1.engine
            .owed_sibling_recovery_welcomes(Timestamp(now_secs()))
            .unwrap()
            .len(),
        1
    );

    // Trust cut on coordinator retires pending kind 479 owed recovery Welcome!
    bob1.engine.retire_sibling_welcome_deliveries().unwrap();
    assert!(
        bob1.engine
            .owed_sibling_recovery_welcomes(Timestamp(now_secs()))
            .unwrap()
            .is_empty(),
        "trust cut must retire pending OutboundSiblingRecoveryWelcome rows"
    );

    // Trust cut on requester discards recovery-only slot's SiblingRecovery KP!
    bob2.engine.retire_sibling_welcome_deliveries().unwrap();
    assert!(
        !bob2
            .storage
            .list_issued_private_key_packages()
            .unwrap()
            .iter()
            .any(|r| r.key_package_ref == recovery_only_ref
                || matches!(r.kind, PrivateKeyPackageKind::SiblingRecovery { .. })),
        "trust cut must discard all SiblingRecovery private KeyPackages across all slots"
    );
}

#[test]
fn fork_local_remove_members_blocks_auto_install_and_owed_welcome_retires_on_condemned_blob_or_lost_commit()
 {
    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_capable_device(b"bob"),
        v4_capable_device(b"bob"),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_capable_device(b"alice");
    let mut mallory = v4_capable_device(b"mallory");
    let kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
        mallory.engine.fresh_key_package().unwrap(),
    ];
    let gid = found_group_with_admins(
        &mut alice,
        kps,
        true,
        vec![bob1.engine.self_id()],
        &mut [&mut bob1, &mut bob2, &mut mallory],
    );
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let req_id = [0x6b; 32];
    let exp = future_expiry();

    // Fork:
    // - bob2 (admin) removes mallory on its losing fork (no chat messages sent).
    // - alice advances canonical branch twice so canonical epoch > bob2's epoch.
    let _fork_remove_mallory = send_commit(
        &mut bob2,
        SendIntent::RemoveMembers {
            group_id: gid.clone(),
            members: vec![mallory.engine.self_id()],
        },
        &gid,
    );
    let a1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &a1, &gid);
    let a2 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &a2, &gid);

    // Also test pre-0270 Processed-commit corroboration fallback by clearing
    // `cgka_group_other_account_activity` to None on bob1!
    bob1.storage
        .put_other_account_activity_epoch(&gid, None)
        .unwrap();
    let (SiblingRecoveryMessage::Probe(probe), local_token) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp, vec![], false)
        .unwrap()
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
        panic!("expected eligible");
    };
    assert!(!already_converged);
    assert!(
        corroborated_by_other_account,
        "pre-0270 Processed-commit fallback must still corroborate from settled peer commit"
    );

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
            OutboundRatchetTreeMode::ExternalReference,
        )
        .unwrap()
    else {
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: recover_commit,
        pending,
        ..
    } = *staged
    else {
        panic!("expected evolution");
    };
    let blob = bob1
        .storage
        .find_outbound_ratchet_tree_blob_by_commit(&gid, &recover_commit.id)
        .unwrap()
        .expect("blob");
    bob1.storage
        .attach_ratchet_tree_blob_locators(
            &blob.blob_sha256,
            std::slice::from_ref(&RatchetTreeLocator {
                kind: "blossom-v1".into(),
                value: "https://blossom.example/mallory-tree".into(),
            }),
            now_secs(),
        )
        .unwrap();
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &recover_commit, &gid);

    let (owed_row, rw_msg) = take_owed_recovery_welcome(&bob1, &gid);
    let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_msg else {
        panic!("expected RecoveryWelcome");
    };
    let rt_ref = rw.welcome.ratchet_tree.clone().expect("V4 ref");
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
            &sha256_id(b"mallory-inspect"),
            &rw_msg,
            &expected_grant,
            None,
        )
        .unwrap()
    else {
        panic!("expected Ready");
    };
    let tree_bytes =
        decrypt_and_verify_ratchet_tree_blob(&blob.ciphertext, &rt_ref, &tree_key).unwrap();

    // Even though corroborated_by_other_account=true and allow_auto_install=true,
    // bob2 holds a retained OwnCommitIntent (RemoveMembers(mallory)) -> MUST NOT
    // silently auto-install! Must land in AwaitingConfirmation!
    let outcome = bob2
        .engine
        .join_sibling_recovery_welcome(
            &sha256_id(b"mallory-carrier"),
            &rw_msg,
            &expected_grant,
            Some(&tree_bytes),
            None,
        )
        .unwrap();
    assert!(
        matches!(
            outcome,
            SiblingRecoveryJoinOutcome::AwaitingConfirmation { .. }
        ),
        "fork-local RemoveMembers(mallory) must prevent silent auto-install"
    );
    assert!(
        !bob2
            .engine
            .members(&gid)
            .unwrap()
            .iter()
            .any(|m| m.id == mallory.engine.self_id()),
        "mallory remains removed on bob2 until user explicitly confirms"
    );

    // Condemning the external ratchet-tree blob expires the coordinator's owed
    // kind 479 Welcome automatically!
    bob1.storage
        .condemn_ratchet_tree_blob(&blob.blob_sha256, "test_condemn", true, now_secs())
        .unwrap();
    assert!(
        bob1.engine
            .owed_sibling_recovery_welcomes(Timestamp(now_secs()))
            .unwrap()
            .is_empty(),
        "owed kind 479 Welcome must retire once its external ratchet-tree blob is condemned"
    );
    assert_eq!(
        bob1.storage.get_message(&owed_row.id).unwrap().state,
        cgka_traits::MessageState::Failed
    );

    // Also exercise the lost/invalidated origin commit arm: stage & confirm an
    // inline recovery Welcome, then mark its origin Commit `EpochInvalidated`
    // and confirm `owed_sibling_recovery_welcomes` retires the Welcome row.
    let (kp2, _) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot)
        .unwrap();
    let SiblingRecoveryProbeEvaluation::Eligible {
        source: source2, ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let SiblingRecoveryMessage::Grant(grant2) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            [0x6c; 32],
            exp,
            &local_token,
            &source2,
            &kp2,
        )
        .unwrap()
    else {
        panic!("expected grant2");
    };
    let SiblingRecoveryStageOutcome::Staged(staged2) = bob1
        .engine
        .stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.epoch,
            probe.epoch_authenticator_hash,
            &grant2,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("expected staged2");
    };
    let SendResult::GroupEvolution {
        msg: recover_commit2,
        pending: pending2,
        ..
    } = *staged2
    else {
        panic!("expected evolution2");
    };
    bob1.engine.confirm_published(pending2).unwrap();
    let (owed2, _) = take_owed_recovery_welcome(&bob1, &gid);
    let mut commit_rec = bob1.storage.get_message(&recover_commit2.id).unwrap();
    commit_rec.state = cgka_traits::MessageState::EpochInvalidated;
    bob1.storage.put_message(&commit_rec).unwrap();
    assert!(
        bob1.engine
            .owed_sibling_recovery_welcomes(Timestamp(now_secs()))
            .unwrap()
            .is_empty(),
        "owed kind 479 Welcome must retire when its origin Commit is EpochInvalidated"
    );
    assert_eq!(
        bob1.storage.get_message(&owed2.id).unwrap().state,
        cgka_traits::MessageState::Failed
    );
}

#[test]
fn trust_cut_retires_staged_recovery_welcome_across_direct_confirm_and_restart() {
    use cgka_traits::ratchet_tree_reference::{
        RATCHET_TREE_REFERENCE_CAPABILITY, RATCHET_TREE_REFERENCE_FEATURE,
    };

    let build_v4_with_storage = |account: &[u8], storage: SqliteAccountStorage| {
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
    };

    let coord_slot = slot(1);
    let req_slot = slot(2);
    let exp = future_expiry();

    // Subcase A: direct confirmation after trust cut between staging and confirm
    // must NOT promote the retired `StagedSiblingRecoveryWelcome`.
    {
        let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
        let roster = current_roster(&bob1, &device_gid);
        let c = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c, &gid);

        let req_id = [0x70; 32];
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
        let (kp, _) = bob2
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
        let SendResult::GroupEvolution { pending, .. } = *staged else {
            panic!("expected evolution");
        };

        // Cut device-group trust while recovery Commit is staged (pre-confirm).
        bob1.engine.retire_sibling_welcome_deliveries().unwrap();
        bob1.engine.confirm_published(pending).unwrap();
        assert!(bob1.engine.epoch_state(&gid).is_some_and(|s| s.is_stable()));
        assert!(
            bob1.engine
                .owed_sibling_recovery_welcomes(Timestamp(now_secs()))
                .unwrap()
                .is_empty(),
            "direct confirm after trust cut must produce zero owed recovery Welcomes"
        );
    }

    // Subcase B: restart between trust cut and Commit confirmation must hydrate
    // cleanly without quarantining the chat and settle with zero owed Welcomes.
    {
        let dir = tempfile::tempdir().unwrap();
        let bob1_path = dir.path().join("bob1-trust-cut-restart.sqlite");
        let key = SqlCipherKey::raw([0x92; 32]);
        let bob1_storage = SqliteAccountStorage::open_encrypted(&bob1_path, &key).unwrap();

        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            build_v4_with_storage(b"bob", bob1_storage.clone()),
            v4_capable_device(b"bob"),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_capable_device(b"alice");
        let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2]);
        let roster = current_roster(&bob1, &device_gid);

        let c = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c, &gid);

        let req_id = [0x71; 32];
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
        let (kp, _) = bob2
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
            msg: staged_commit, ..
        } = *staged
        else {
            panic!("expected evolution");
        };

        // Cut trust before restart and before confirmation!
        bob1.engine.retire_sibling_welcome_deliveries().unwrap();
        drop(bob1);
        bob1_storage.close().unwrap();

        let reopened_storage = SqliteAccountStorage::open_encrypted(&bob1_path, &key).unwrap();
        let mut bob1 = build_v4_with_storage(b"bob", reopened_storage.clone());
        bob1.engine.hydrate_all_stored_groups().unwrap();

        assert!(
            bob1.engine.quarantined_groups().is_empty(),
            "deliberately retired StagedSiblingRecoveryWelcome must NOT quarantine the chat on restart"
        );
        let auto_pub = bob1.engine.drain_auto_publish();
        assert_eq!(auto_pub.len(), 1);
        assert_eq!(auto_pub[0].msg.id, staged_commit.id);
        bob1.engine.confirm_published(auto_pub[0].pending).unwrap();
        assert!(bob1.engine.epoch_state(&gid).is_some_and(|s| s.is_stable()));
        assert!(
            bob1.engine
                .owed_sibling_recovery_welcomes(Timestamp(now_secs()))
                .unwrap()
                .is_empty(),
            "post-restart confirm after trust cut must produce zero owed recovery Welcomes"
        );
        drop(bob1);
        reopened_storage.close().unwrap();
    }

    // Subcase C: direct confirmation of an ExternalReference staged recovery
    // Welcome whose blob has NO locators attached must refuse promotion (Failed).
    {
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_capable_device(b"bob"),
            v4_capable_device(b"bob"),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_capable_device(b"alice");
        let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2]);
        let roster = current_roster(&bob1, &device_gid);

        let c = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c, &gid);

        let req_id = [0x72; 32];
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
        let (kp, _) = bob2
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
                OutboundRatchetTreeMode::ExternalReference,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution { pending, .. } = *staged else {
            panic!("expected evolution");
        };
        // Confirm WITHOUT attaching any blob locators: `transition_staged_welcomes`
        // must fail-closed to `Failed` rather than promoting an unjoinable Welcome.
        bob1.engine.confirm_published(pending).unwrap();
        assert!(
            bob1.engine
                .owed_sibling_recovery_welcomes(Timestamp(now_secs()))
                .unwrap()
                .is_empty(),
            "ExternalReference staged recovery Welcome without locators must never be promoted"
        );
    }
}

#[test]
fn delivery_only_rejection_and_wrapper_error_preserve_recovery_key_for_retry_carrier() {
    let clock_val = Arc::new(AtomicU64::new(now_secs()));
    let build_v4_clocked = |account: &[u8]| {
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
            .maintenance_sources(
                Arc::new(AtomicWallClock(clock_val.clone())),
                Arc::new(cgka_engine::OsEntropy),
            )
            .peeler(Box::new(PEELER))
            .build()
            .unwrap();
        Device { engine, storage }
    };

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        build_v4_clocked(b"bob"),
        build_v4_clocked(b"bob"),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = build_v4_clocked(b"alice");
    let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2]);
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);

    // Advance bob1 without peer corroboration so offers land in AwaitingConfirmation.
    let s1 = send_commit(&mut bob1, self_update(&gid), &gid);
    assert_accepted(&mut alice, &s1, &gid);

    let stage_v4_recovery = |bob1: &mut Device,
                             bob2: &mut Device,
                             alice: &mut Device,
                             req_id: [u8; 32],
                             exp: u64| {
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
                OutboundRatchetTreeMode::ExternalReference,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: recover_commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        let blob = bob1
            .storage
            .find_outbound_ratchet_tree_blob_by_commit(&gid, &recover_commit.id)
            .unwrap()
            .expect("blob");
        bob1.storage
            .attach_ratchet_tree_blob_locators(
                &blob.blob_sha256,
                std::slice::from_ref(&RatchetTreeLocator {
                    kind: "blossom-v1".into(),
                    value: "https://blossom.example/retry-tree".into(),
                }),
                clock_val.load(Ordering::SeqCst),
            )
            .unwrap();
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(alice, &recover_commit, &gid);
        let (owed_row, rw_msg) = take_owed_recovery_welcome(bob1, &gid);
        assert!(
            bob1.engine
                .carry_sibling_recovery_welcome(&owed_row.id, &req_id)
                .unwrap()
        );
        assert!(
            bob1.engine
                .sibling_recovery_welcome_delivered(&owed_row.id, &req_id)
                .unwrap()
        );
        let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_msg else {
            panic!("expected RecoveryWelcome");
        };
        let rt_ref = rw.welcome.ratchet_tree.clone().expect("V4 ref");
        let expected_grant = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            local_state_token: local_token,
            coordinator_slot: coord_slot,
            key_package_ref: kp_ref,
            expires_at: exp,
            corroborated_by_other_account: false,
            allow_auto_install: false,
        };
        let RatchetTreeFetchInspection::Ready { tree_key, .. } = bob2
            .engine
            .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                &sha256_id(&req_id),
                &rw_msg,
                &expected_grant,
                None,
            )
            .unwrap()
        else {
            panic!("expected Ready");
        };
        let tree_bytes =
            decrypt_and_verify_ratchet_tree_blob(&blob.ciphertext, &rt_ref, &tree_key).unwrap();
        (rw_msg, expected_grant, tree_bytes)
    };

    // Part A: Rule R4 `reject_rejoin_offer_delivery_only` preserves the
    // reserved KP AND records the wrapper dedup marker; a second valid carrier
    // of the same MLS Welcome before grant expiry still joins cleanly!
    let exp1 = clock_val.load(Ordering::SeqCst) + 300;
    let (rw1, expected1, tree1) =
        stage_v4_recovery(&mut bob1, &mut bob2, &mut alice, [0x73; 32], exp1);
    let carrier1 = sha256_id(b"bad-delivery-carrier-1");
    let SiblingRecoveryJoinOutcome::AwaitingConfirmation { welcome_id: w1, .. } = bob2
        .engine
        .join_sibling_recovery_welcome(&carrier1, &rw1, &expected1, Some(&tree1), None)
        .unwrap()
    else {
        panic!("expected AwaitingConfirmation");
    };

    // Reject ONLY carrier 1's delivery wrapper.
    bob2.engine.reject_rejoin_offer_delivery_only(&w1).unwrap();
    assert!(bob2.storage.list_welcomes().unwrap().is_empty());
    assert!(
        bob2.storage
            .list_issued_private_key_packages()
            .unwrap()
            .iter()
            .any(|r| r.key_package_ref == expected1.key_package_ref),
        "reject_rejoin_offer_delivery_only must preserve the reserved recovery KP"
    );
    // Re-delivering the exact rejected carrier1 wrapper is blocked by ingress dedup!
    assert!(matches!(
        bob2.engine
            .join_sibling_recovery_welcome(&carrier1, &rw1, &expected1, Some(&tree1), None),
        Err(EngineError::WelcomeAlreadyProcessed)
    ));

    // Part B: Wrapper-only error (`PeelerError::DecryptFailed`) passing through
    // `PreparedRejoin::apply` / `finish_failed_rejoin` also preserves the KP!
    let carrier2 = sha256_id(b"wrapper-error-carrier-2");
    let SiblingRecoveryJoinOutcome::AwaitingConfirmation { welcome_id: w2, .. } = bob2
        .engine
        .join_sibling_recovery_welcome(&carrier2, &rw1, &expected1, Some(&tree1), None)
        .unwrap()
    else {
        panic!("expected AwaitingConfirmation on carrier2");
    };
    // Simulate a wrapper-only decrypt failure on carrier2 via a synthetic
    // rejoin attempt (using the internal offer on a fresh carrier before
    // testing valid admission on carrier3).
    let stored_w2 = bob2
        .engine
        .stored_welcome(&w2, &expected1.local_state_token)
        .unwrap();
    // Calling `confirm_group_rejoin_with_ratchet_tree` with corrupted external
    // ratchet tree bytes fails with `InvalidWelcome` without consuming the KP
    // or offer, and `reject_rejoin_offer_delivery_only` clears carrier2 cleanly.
    let peeled_w2 = bob2
        .engine
        .peel_stored_sibling_recovery_welcome(&stored_w2)
        .unwrap()
        .expect("peeled");
    assert!(matches!(
        bob2.engine.confirm_group_rejoin_with_ratchet_tree(
            &w2,
            &expected1.local_state_token,
            peeled_w2,
            Some(b"not-a-valid-tls-ratchet-tree"),
        ),
        Err(EngineError::InvalidWelcome)
    ));
    bob2.engine.reject_rejoin_offer_delivery_only(&w2).unwrap();
    assert!(
        bob2.storage
            .list_issued_private_key_packages()
            .unwrap()
            .iter()
            .any(|r| r.key_package_ref == expected1.key_package_ref),
        "wrapper/tree rejection must preserve the reserved recovery KP"
    );

    // Now deliver the exact same MLS Welcome under carrier 3 before grant expiry
    // and confirm -> succeeds using the preserved reserved KP!
    let carrier3 = sha256_id(b"valid-retry-carrier-3");
    let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
        welcome_id: w3,
        local_state_token: tok3,
        ..
    } = bob2
        .engine
        .join_sibling_recovery_welcome(&carrier3, &rw1, &expected1, Some(&tree1), None)
        .unwrap()
    else {
        panic!("expected AwaitingConfirmation on carrier3");
    };
    let stored_w3 = bob2.engine.stored_welcome(&w3, &tok3).unwrap();
    let peeled_w3 = bob2
        .engine
        .peel_stored_sibling_recovery_welcome(&stored_w3)
        .unwrap()
        .expect("peeled");
    assert_eq!(
        bob2.engine
            .confirm_group_rejoin_with_ratchet_tree(&w3, &tok3, peeled_w3, Some(&tree1))
            .unwrap(),
        gid
    );
    assert_eq!(
        bob2.engine.epoch(&gid).unwrap(),
        bob1.engine.epoch(&gid).unwrap()
    );

    // Part C: `retire_expired_rejoin_offer` DOES delete the reserved KP for an
    // expired offer!
    let s2 = send_commit(&mut bob1, self_update(&gid), &gid);
    assert_accepted(&mut alice, &s2, &gid);
    let exp2 = clock_val.load(Ordering::SeqCst) + 60;
    let (rw2, expected2, tree2) =
        stage_v4_recovery(&mut bob1, &mut bob2, &mut alice, [0x74; 32], exp2);
    let SiblingRecoveryJoinOutcome::AwaitingConfirmation { welcome_id: w4, .. } = bob2
        .engine
        .join_sibling_recovery_welcome(
            &sha256_id(b"expiring-offer-carrier"),
            &rw2,
            &expected2,
            Some(&tree2),
            None,
        )
        .unwrap()
    else {
        panic!("expected AwaitingConfirmation");
    };
    clock_val.store(exp2, Ordering::SeqCst);
    bob2.engine.retire_expired_rejoin_offer(&w4).unwrap();
    assert!(
        !bob2
            .storage
            .list_issued_private_key_packages()
            .unwrap()
            .iter()
            .any(|r| r.key_package_ref == expected2.key_package_ref),
        "retire_expired_rejoin_offer must reclaim the expired grant's reserved KP"
    );
}

#[test]
fn authored_group_mutation_flag_fails_closed_and_resets_only_on_explicit_rejoin() {
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let exp = future_expiry();

    let run_corroborated_heal = |bob1: &mut Device,
                                 bob2: &mut Device,
                                 alice: &mut Device,
                                 gid: &GroupId,
                                 roster: &DeviceRosterV1,
                                 req_id: [u8; 32]|
     -> SiblingRecoveryJoinOutcome {
        let (SiblingRecoveryMessage::Probe(probe), local_token) = bob2
            .engine
            .build_sibling_recovery_probe(gid, req_id, exp, vec![], false)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            source,
            already_converged,
            corroborated_by_other_account,
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(gid, roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        assert!(!already_converged);
        assert!(corroborated_by_other_account);
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(gid, &coord_slot)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(gid, coord_slot, req_id, exp, &local_token, &source, &kp)
            .unwrap()
        else {
            panic!("expected grant");
        };
        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                gid,
                roster,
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
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(alice, &recover_commit, gid);
        let (_, rw) = take_owed_recovery_welcome(bob1, gid);
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(&req_id),
                &rw,
                &ExpectedSiblingRecoveryGrant {
                    group_id: gid.clone(),
                    request_id: req_id,
                    local_state_token: local_token,
                    coordinator_slot: coord_slot,
                    key_package_ref: kp_ref,
                    expires_at: exp,
                    corroborated_by_other_account: true,
                    allow_auto_install: true,
                },
                None,
                None,
            )
            .unwrap()
    };

    // Case A: Aged-out fork-local RemoveMembers (>5 fork epochs + maintenance
    // sweep deletes OwnCommitIntent + SQLite reopen) still blocks auto-install!
    {
        let dir = tempfile::tempdir().unwrap();
        let bob2_path = dir.path().join("bob2-aged-removal.sqlite");
        let key = SqlCipherKey::raw([0x93; 32]);
        let build_with_storage = |account: &[u8], storage: SqliteAccountStorage| {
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
                .feature_registry(selfremove_registry())
                .peeler(Box::new(PEELER))
                .build()
                .unwrap();
            Device { engine, storage }
        };
        let bob2_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &key).unwrap();
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_capable_device(b"bob"),
            build_with_storage(b"bob", bob2_storage.clone()),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_capable_device(b"alice");
        let mut mallory = v4_capable_device(b"mallory");
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
            mallory.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![bob1.engine.self_id()],
            &mut [&mut bob1, &mut bob2, &mut mallory],
        );
        let roster = current_roster(&bob1, &device_gid);

        // Fork: bob2 removes mallory, then runs 6 fork-local SelfUpdates and
        // maintenance so OwnCommitIntent ages out past max_rewind_commits (5).
        let _fork_rm = send_commit(
            &mut bob2,
            SendIntent::RemoveMembers {
                group_id: gid.clone(),
                members: vec![mallory.engine.self_id()],
            },
            &gid,
        );
        for _ in 0..6 {
            let _ = send_commit(&mut bob2, self_update(&gid), &gid);
        }
        bob2.engine
            .reissue_superseded_own_commits_from_state()
            .unwrap();
        assert!(
            bob2.storage
                .list_own_commit_intents(Some(&gid))
                .unwrap()
                .is_empty(),
            "OwnCommitIntent must have aged out before healing"
        );

        // Restart bob2 to prove durable mutation tracking survives restart.
        drop(bob2);
        bob2_storage.close().unwrap();
        let reopened_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &key).unwrap();
        let mut bob2 = build_with_storage(b"bob", reopened_storage.clone());
        bob2.engine.hydrate_all_stored_groups().unwrap();

        // Canonical branch advances past bob2's epoch with mallory still present.
        for _ in 0..8 {
            let c = send_commit(&mut alice, self_update(&gid), &gid);
            assert_accepted(&mut bob1, &c, &gid);
        }

        let outcome =
            run_corroborated_heal(&mut bob1, &mut bob2, &mut alice, &gid, &roster, [0x81; 32]);
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id,
            local_state_token,
            ..
        } = outcome
        else {
            panic!("aged-out fork-local RemoveMembers must still block silent auto-install");
        };
        assert_eq!(
            bob2.storage.group_authored_mutation(&gid).unwrap(),
            Some(true)
        );

        // Explicit `confirm_group_rejoin` resets `authored_group_mutation` to
        // `Some(false)` on the newly joined epoch so a subsequent corroborated
        // fork with only a SelfUpdate auto-heals silently!
        let stored_w = bob2
            .engine
            .stored_welcome(&welcome_id, &local_state_token)
            .unwrap();
        let peeled_w = bob2
            .engine
            .peel_stored_sibling_recovery_welcome(&stored_w)
            .unwrap()
            .expect("peeled");
        assert_eq!(
            bob2.engine
                .confirm_group_rejoin(&welcome_id, &local_state_token, peeled_w)
                .unwrap(),
            gid
        );
        assert_eq!(
            bob2.storage.group_authored_mutation(&gid).unwrap(),
            Some(false),
            "explicit confirm_group_rejoin must reset authored_group_mutation to false"
        );
        let (owed_prev, _) = take_owed_recovery_welcome(&bob1, &gid);
        assert!(
            bob1.engine
                .carry_sibling_recovery_welcome(&owed_prev.id, &[0x81; 32])
                .unwrap()
        );
        assert!(
            bob1.engine
                .sibling_recovery_welcome_delivered(&owed_prev.id, &[0x81; 32])
                .unwrap()
        );

        // Now bob2 only does a SelfUpdate on a new fork while alice advances;
        // corroborated heal auto-installs cleanly and preserves `Some(false)`.
        let _bob2_su = send_commit(&mut bob2, self_update(&gid), &gid);
        assert_eq!(
            bob2.storage.group_authored_mutation(&gid).unwrap(),
            Some(false),
            "SelfUpdate must never flip authored_group_mutation to true"
        );
        for _ in 0..2 {
            let c = send_commit(&mut alice, self_update(&gid), &gid);
            assert_accepted(&mut bob1, &c, &gid);
        }
        assert_eq!(
            run_corroborated_heal(&mut bob1, &mut bob2, &mut alice, &gid, &roster, [0x86; 32]),
            SiblingRecoveryJoinOutcome::Installed {
                group_id: gid.clone()
            },
            "ordinary SelfUpdate-only copy after explicit rejoin must auto-install cleanly"
        );
        assert_eq!(
            bob2.storage.group_authored_mutation(&gid).unwrap(),
            Some(false)
        );
        drop(bob2);
        reopened_storage.close().unwrap();
    }

    // Case B: Fork-local RemoveOwnAccountDevices (which never creates an
    // OwnCommitIntent) sets authored_group_mutation = true and blocks auto-install.
    {
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_capable_device(b"bob"),
            v4_capable_device(b"bob"),
            v4_capable_device(b"bob"),
        ]);
        let mut bob3 = rest.pop().unwrap();
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_capable_device(b"alice");
        let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2, &mut bob3]);
        let roster = current_roster(&bob1, &device_gid);

        let bob3_sig_key = load_group(&bob3, &gid)
            .own_leaf_node()
            .unwrap()
            .signature_key()
            .as_slice()
            .to_vec();
        let _fork_rm_dev = send_commit(
            &mut bob2,
            SendIntent::RemoveOwnAccountDevices {
                group_id: gid.clone(),
                leaf_signature_keys: vec![bob3_sig_key],
            },
            &gid,
        );
        assert!(
            bob2.storage
                .list_own_commit_intents(Some(&gid))
                .unwrap()
                .is_empty(),
            "RemoveOwnAccountDevices creates no OwnCommitIntent"
        );
        assert_eq!(
            bob2.storage.group_authored_mutation(&gid).unwrap(),
            Some(true)
        );

        let r = send_commit(&mut bob3, self_update(&gid), &gid);
        assert_accepted(&mut alice, &r, &gid);
        assert_accepted(&mut bob1, &r, &gid);
        let a1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &a1, &gid);
        let a2 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &a2, &gid);

        let outcome =
            run_corroborated_heal(&mut bob1, &mut bob2, &mut alice, &gid, &roster, [0x82; 32]);
        assert!(
            matches!(
                outcome,
                SiblingRecoveryJoinOutcome::AwaitingConfirmation { .. }
            ),
            "fork-local RemoveOwnAccountDevices must block auto-install"
        );
    }

    // Case C: Three-way partition where another account (charlie) speaks AND
    // commits on bob2's losing fork after bob2 removes mallory — peer activity
    // on the losing fork MUST NEVER clear protection!
    {
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_capable_device(b"bob"),
            v4_capable_device(b"bob"),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_capable_device(b"alice");
        let mut charlie = v4_capable_device(b"charlie");
        let mut mallory = v4_capable_device(b"mallory");
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
            charlie.engine.fresh_key_package().unwrap(),
            mallory.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![bob1.engine.self_id()],
            &mut [&mut bob1, &mut bob2, &mut charlie, &mut mallory],
        );
        let roster = current_roster(&bob1, &device_gid);

        // Losing fork B (bob2 + charlie): bob2 removes mallory, charlie accepts
        // it, then charlie sends a chat message AND commits on fork B!
        let rm_mallory = send_commit(
            &mut bob2,
            SendIntent::RemoveMembers {
                group_id: gid.clone(),
                members: vec![mallory.engine.self_id()],
            },
            &gid,
        );
        assert_accepted(&mut charlie, &rm_mallory, &gid);
        let charlie_msg = send_app_msg(&mut charlie, &gid, "charlie on losing fork B");
        assert_eq!(
            bob2.engine.ingest(charlie_msg).unwrap(),
            IngestOutcome::Processed
        );
        let charlie_commit = send_commit(&mut charlie, self_update(&gid), &gid);
        assert_accepted(&mut bob2, &charlie_commit, &gid);
        assert!(
            bob2.storage
                .other_account_activity_epoch(&gid)
                .unwrap()
                .is_some_and(|e| e >= bob2.engine.epoch(&gid).unwrap()),
            "charlie advanced other_account_activity_epoch on losing fork B"
        );

        // Canonical fork A (alice + bob1 + mallory): alice advances past fork B.
        for _ in 0..3 {
            let a = send_commit(&mut alice, self_update(&gid), &gid);
            assert_accepted(&mut bob1, &a, &gid);
        }

        let outcome =
            run_corroborated_heal(&mut bob1, &mut bob2, &mut alice, &gid, &roster, [0x83; 32]);
        assert!(
            matches!(
                outcome,
                SiblingRecoveryJoinOutcome::AwaitingConfirmation { .. }
            ),
            "peer activity on losing fork B in a 3-way partition must never clear removal protection"
        );
    }

    // Case D: Missing/unknown history (`None`, e.g. custom storage using default
    // trait methods) AND pre-0271 upgraded groups (`Some(true)` backfilled by
    // migration 0271) BOTH fail closed to `AwaitingConfirmation`, whereas an
    // ordinary member with only chat messages + SelfUpdates (`Some(false)`)
    // auto-heals silently.
    {
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_capable_device(b"bob"),
            v4_capable_device(b"bob"),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_capable_device(b"alice");
        let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2]);
        let roster = current_roster(&bob1, &device_gid);

        assert_eq!(
            bob2.storage.group_authored_mutation(&gid).unwrap(),
            Some(false)
        );
        // bob2 sends an ordinary chat message (delivered) and a SelfUpdate.
        let chat = send_app_msg(&mut bob2, &gid, "ordinary chat msg");
        assert_eq!(
            bob1.engine.ingest(chat.clone()).unwrap(),
            IngestOutcome::Processed
        );
        assert_eq!(alice.engine.ingest(chat).unwrap(), IngestOutcome::Processed);
        let _bob2_su = send_commit(&mut bob2, self_update(&gid), &gid);
        assert_eq!(
            bob2.storage.group_authored_mutation(&gid).unwrap(),
            Some(false)
        );

        let a1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &a1, &gid);
        let a2 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &a2, &gid);

        // 1. Missing row (`None`, as from default-trait custom storage) fails closed!
        bob2.storage
            .put_group_authored_mutation(&gid, None)
            .unwrap();
        let outcome_none =
            run_corroborated_heal(&mut bob1, &mut bob2, &mut alice, &gid, &roster, [0x84; 32]);
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id: w_none, ..
        } = outcome_none
        else {
            panic!("missing authored_group_mutation row (None) must fail closed");
        };
        bob2.engine.decline_group_rejoin(&w_none).unwrap();
        let (owed_none, _) = take_owed_recovery_welcome(&bob1, &gid);
        assert!(
            bob1.engine
                .carry_sibling_recovery_welcome(&owed_none.id, &[0x84; 32])
                .unwrap()
        );
        assert!(
            bob1.engine
                .sibling_recovery_welcome_delivered(&owed_none.id, &[0x84; 32])
                .unwrap()
        );

        // 2. Upgraded pre-0271 group (`Some(true)` backfilled by migration 0271) fails closed!
        bob2.storage
            .put_group_authored_mutation(&gid, Some(true))
            .unwrap();
        let outcome_upgrade =
            run_corroborated_heal(&mut bob1, &mut bob2, &mut alice, &gid, &roster, [0x87; 32]);
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id: w_up, ..
        } = outcome_upgrade
        else {
            panic!("pre-0271 upgraded group (Some(true)) must fail closed");
        };
        bob2.engine.decline_group_rejoin(&w_up).unwrap();
        let (owed_up, _) = take_owed_recovery_welcome(&bob1, &gid);
        assert!(
            bob1.engine
                .carry_sibling_recovery_welcome(&owed_up.id, &[0x87; 32])
                .unwrap()
        );
        assert!(
            bob1.engine
                .sibling_recovery_welcome_delivered(&owed_up.id, &[0x87; 32])
                .unwrap()
        );

        // 3. Verified clean copy (`Some(false)`) auto-heals silently!
        bob2.storage
            .put_group_authored_mutation(&gid, Some(false))
            .unwrap();
        assert_eq!(
            run_corroborated_heal(&mut bob1, &mut bob2, &mut alice, &gid, &roster, [0x88; 32]),
            SiblingRecoveryJoinOutcome::Installed {
                group_id: gid.clone()
            },
            "ordinary member with only chat + SelfUpdates must auto-heal silently"
        );
        assert_eq!(
            bob2.storage.group_authored_mutation(&gid).unwrap(),
            Some(false)
        );
    }

    // Case E: Isolated owed outbound invite Welcome (even if `authored_group_mutation`
    // is `Some(false)` and `OwnCommitIntent` is cleared!) must still require confirmation.
    {
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_capable_device(b"bob"),
            v4_capable_device(b"bob"),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_capable_device(b"alice");
        let mut dave = v4_capable_device(b"dave");
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![bob1.engine.self_id()],
            &mut [&mut bob1, &mut bob2],
        );
        let roster = current_roster(&bob1, &device_gid);

        // bob2 invites dave and binds dave's sealed outbound invite Welcome
        // before confirming so it promotes to an owed `OutboundWelcome` in
        // `MessageState::Sent` on bob2 (while alice and bob1 accept the Add!).
        let dave_kp = dave.engine.fresh_key_package().unwrap();
        let SendResult::GroupEvolution {
            msg: add_dave,
            pending,
            welcomes,
            ..
        } = bob2
            .engine
            .send(SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![dave_kp],
                initial_admins: vec![],
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution");
        };
        assert_eq!(welcomes.len(), 1);
        let sealed_dave = cgka_traits::engine::SealedWelcome {
            local_id: welcomes[0].local_id.clone(),
            message: TransportMessage {
                id: sha256_id(b"sealed-dave-invite-welcome"),
                source: cgka_traits::transport::TransportSource("test".into()),
                timestamp: Timestamp(now_secs()),
                envelope: cgka_traits::transport::TransportEnvelope::Welcome {
                    recipient: dave.engine.self_id(),
                },
                payload: welcomes[0].payload.ciphertext.clone(),
                causal_deps: vec![],
            },
            rewrap_material: None,
        };
        bob2.engine
            .bind_sealed_welcomes(&[sealed_dave], None)
            .unwrap();
        bob2.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &add_dave, &gid);
        assert_accepted(&mut bob1, &add_dave, &gid);
        // Isolate the owed-invite check from both `authored_group_mutation` and
        // `OwnCommitIntent` so removing the owed-Welcome loop fails this test.
        bob2.storage
            .put_group_authored_mutation(&gid, Some(false))
            .unwrap();
        for intent in bob2.storage.list_own_commit_intents(Some(&gid)).unwrap() {
            bob2.storage
                .delete_own_commit_intent(&intent.commit_id)
                .unwrap();
        }

        // Now bob2 forks (misses alice's commits) while still owing dave's Welcome.
        let a1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &a1, &gid);
        let a2 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &a2, &gid);

        let outcome =
            run_corroborated_heal(&mut bob1, &mut bob2, &mut alice, &gid, &roster, [0x85; 32]);
        assert!(
            matches!(
                outcome,
                SiblingRecoveryJoinOutcome::AwaitingConfirmation { .. }
            ),
            "owed outbound invite Welcome alone must block silent auto-install"
        );
    }
}
