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
    RatchetTreeFetchInspection, SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS, SiblingRecoveryGrant,
    SiblingRecoveryGrantOptions, SiblingRecoveryIneligibleReason, SiblingRecoveryJoinOutcome,
    SiblingRecoveryMessage, SiblingRecoveryProbe, SiblingRecoveryProbeEvaluation,
    SiblingRecoveryProbeTip, SiblingRecoveryStageOutcome, SiblingRecoveryWelcome,
};
use cgka_traits::app_components::{
    DEVICE_ROSTER_COMPONENT_ID, DeviceRosterV1, DeviceSlotId, NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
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
    now_secs() + 600
}

fn synthetic_kind_461_wrapper(
    from: DeviceSlotId,
    rw: &SiblingRecoveryWelcome,
) -> cgka_engine::private_key_packages::SiblingWelcome {
    cgka_engine::private_key_packages::SiblingWelcome {
        from,
        to: rw.to,
        invitation_generation: None,
        forwarded: Default::default(),
        key_package_ref: rw.key_package_ref.clone(),
        welcome: rw.welcome.clone(),
        relays: rw.relays.clone(),
        ratchet_tree: rw.ratchet_tree.clone(),
    }
}

fn past_expiry() -> u64 {
    now_secs().saturating_sub(60)
}

/// Persist a `Processed` device-group carrier message record in `device`'s
/// storage so stored `kind 479` rejoin offers can verify their carrier was not
/// withdrawn by device-group branch selection.
fn record_dg_carrier(device: &Device, carrier_id: &MessageId) {
    use cgka_traits::MessageState;
    use cgka_traits::storage::{GroupStorage as _, MessageStorage as _};
    let group_id = device
        .storage
        .list_groups()
        .unwrap()
        .into_iter()
        .next()
        .expect("device has at least one group");
    device
        .storage
        .put_message(&cgka_traits::MessageRecord {
            id: carrier_id.clone(),
            group_id,
            epoch: EpochId(1),
            state: MessageState::Processed,
            payload: vec![],
            deferred_peel: None,
        })
        .unwrap();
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

fn found_routed_group_with_admins(
    alice: &mut Device,
    mut members: Vec<KeyPackage>,
    require: bool,
    initial_admins: Vec<MemberId>,
    joiners: &mut [&mut Device],
) -> GroupId {
    use cgka_traits::app_components::{
        AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, encode_nostr_routing_v1,
    };
    let mut outsider = None;
    if !require {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let mut device = build_device(
            storage,
            b"outsider",
            &[NOSTR_ROUTING_COMPONENT_ID],
            Box::new(PEELER),
            None,
        );
        members.push(device.engine.fresh_key_package().unwrap());
        outsider = Some(device.engine.self_id());
    }
    static ROUTE_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = ROUTE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut route_id = [0x43; 32];
    route_id[..8].copy_from_slice(&seq.to_be_bytes());
    let routing = NostrRoutingV1::new(route_id, vec!["wss://relay.example".into()]).unwrap();
    let (gid, created) = alice
        .engine
        .create_group(CreateGroupRequest {
            name: "routed-admin".into(),
            description: String::new(),
            members,
            required_features: vec![],
            app_components: vec![AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: encode_nostr_routing_v1(&routing).unwrap(),
            }],
            initial_admins,
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("current-profile founding group");
    };
    let welcomes = seal_and_bind(&mut alice.engine, &welcomes);
    for (joiner, welcome) in joiners.iter_mut().zip(welcomes) {
        join_raw(&mut joiner.engine, welcome).unwrap();
    }
    if let Some(outsider) = outsider {
        let remove = send_commit(
            alice,
            SendIntent::RemoveMembers {
                group_id: gid.clone(),
                members: vec![outsider],
            },
            &gid,
        );
        for joiner in joiners.iter_mut() {
            assert_accepted(joiner, &remove, &gid);
        }
    }
    gid
}

fn device_with_clock(account: &[u8], clock: Arc<AtomicU64>) -> Device {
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
            Arc::new(AtomicWallClock(clock)),
            Arc::new(cgka_engine::OsEntropy),
        )
        .peeler(Box::new(PEELER))
        .build()
        .unwrap();
    Device { engine, storage }
}

fn finish_two_sibling_chat(
    mut alice: Device,
    mut bob1: Device,
    mut bob2: Device,
    device_gid: GroupId,
    require_account_devices: bool,
    bob_is_admin: bool,
) -> (Device, Device, Device, GroupId, GroupId) {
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
        found_routed_group_with_admins(
            &mut alice,
            kps,
            require_account_devices,
            initial_admins,
            &mut [&mut bob1, &mut bob2],
        )
    };
    (alice, bob1, bob2, gid, device_gid)
}

/// Set up a chat with `alice` (external account, admin) and two tagged siblings
/// of `bob` (`bob1` at slot 1, `bob2` at slot 2) in `bob`'s device group.
fn two_sibling_chat(
    require_account_devices: bool,
    bob_is_admin: bool,
) -> (Device, Device, Device, GroupId, GroupId) {
    let (bob1, mut rest, device_gid) = tagged_devices(b"bob", 1);
    let bob2 = rest.pop().unwrap();
    let alice = chat_device(b"alice");
    finish_two_sibling_chat(
        alice,
        bob1,
        bob2,
        device_gid,
        require_account_devices,
        bob_is_admin,
    )
}

/// Same as [`two_sibling_chat`] with all three engines pinned to `clock`.
fn two_sibling_chat_with_clock(
    require_account_devices: bool,
    bob_is_admin: bool,
    clock: Arc<AtomicU64>,
) -> (Device, Device, Device, GroupId, GroupId) {
    let (bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        device_with_clock(b"bob", clock.clone()),
        device_with_clock(b"bob", clock.clone()),
    ]);
    let bob2 = rest.pop().unwrap();
    let alice = device_with_clock(b"alice", clock);
    finish_two_sibling_chat(
        alice,
        bob1,
        bob2,
        device_gid,
        require_account_devices,
        bob_is_admin,
    )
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
    let (probe_msg, local_token, old_device_key_hash) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap();
    let SiblingRecoveryMessage::Probe(probe) =
        SiblingRecoveryMessage::decode(&probe_msg.encode().unwrap()).unwrap()
    else {
        panic!("expected probe");
    };

    let SiblingRecoveryProbeEvaluation::Eligible {
        epoch: coord_epoch,
        epoch_authenticator_hash: coord_auth_hash,
        coordinator_key_hash,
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
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();

    let nip59_attempt = GroupRecoveryMessage {
        group_id: gid.clone(),
        request_id: req_id,
        expires_at: exp,
        body: GroupRecoveryBody::Grant {
            source: cgka_traits::group_recovery::GroupRecoverySource {
                epoch: coord_epoch,
                epoch_authenticator_hash: coord_auth_hash,
                leaf_index: 0,
                leaf_hash: [0u8; 32],
                device_key_hash: old_device_key_hash,
                coordinator_key_hash,
            },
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
            coordinator_key_hash,
            req_id,
            exp,
            &local_token,
            &recovery_kp,
            SiblingRecoveryGrantOptions::default(),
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
            probe.tip,
            corroborated_by_other_account,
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
            .carry_sibling_recovery_welcome(&owed_row, carrier_bytes_1)
            .unwrap()
    );
    assert!(
        !bob1
            .engine
            .carry_sibling_recovery_welcome(&owed_row, b"dup")
            .unwrap()
    );
    assert!(
        bob1.engine
            .sibling_recovery_welcome_send_failed(&owed_row.id, carrier_bytes_1)
            .unwrap()
    );
    assert!(
        bob1.engine
            .carry_sibling_recovery_welcome(&owed_row, carrier_bytes_2)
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
    let synthetic_461 = synthetic_kind_461_wrapper(coord_slot, rw);
    assert_eq!(
        bob2.engine
            .join_sibling_welcome(
                &sha256_id(b"unsolicited-461-from-479"),
                &synthetic_461,
                None
            )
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
        requester_slot: req_slot,
        local_state_token: local_token,
        old_device_key_hash,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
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
                coord_slot,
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
                    coord_slot,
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

    let (probe_msg, _local_token, old_device_key_hash) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap();
    let SiblingRecoveryMessage::Probe(probe) = probe_msg else {
        panic!("expected probe");
    };

    // Bob1 and Bob2 are at the exact same (epoch, epoch_authenticator_hash).
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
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
    assert!(already_converged);
    assert!(!corroborated_by_other_account);

    let (kp, _) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();

    // Even if a requester somehow sends a grant for a probe whose tip matches
    // the coordinator's current tip, coordinator staging refuses with
    // AlreadyConverged (zero Commit, zero Welcome).
    let epoch_before = bob1.engine.epoch(&gid).unwrap();
    let welcomes_before = bob1.engine.outstanding_sent_welcomes().unwrap().len();
    let fabricated_grant = SiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        to: coord_slot,
        expires_at: exp,
        old_device_key_hash,
        coordinator_key_hash,
        key_package: kp.bytes().to_vec(),
        device_signature: vec![0xaa; 64],
    };
    assert!(matches!(
        bob1.engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                false,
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
            .build_sibling_recovery_probe(&device_gid, req_id, exp),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    let device_probe = SiblingRecoveryProbe {
        group_id: device_gid.clone(),
        request_id: req_id,
        expires_at: exp,
        old_device_key_hash: bob2.engine.own_recovery_key_hash(&device_gid).unwrap(),
        tip: Some(SiblingRecoveryProbeTip {
            epoch: EpochId(0),
            epoch_authenticator_hash: [0x11; 32],
        }),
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
    let (SiblingRecoveryMessage::Probe(probe), _, _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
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
    let (SiblingRecoveryMessage::Probe(probe), _, _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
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
    let (SiblingRecoveryMessage::Probe(probe), _, _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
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
    let (SiblingRecoveryMessage::Probe(probe), _, _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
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
    let (SiblingRecoveryMessage::Probe(probe), _, _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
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

    let (SiblingRecoveryMessage::Probe(probe), _, _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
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
    reopened_bob1
        .engine
        .set_device_tag_group(Some(device_gid.clone()))
        .unwrap();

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
        let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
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
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &local_token,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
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
            requester_slot: req_slot,
            local_state_token: local_token,
            old_device_key_hash,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_ref.clone(),
            expires_at: exp,
            corroborated_by_other_account: corroborated,
            allow_auto_install: allow_auto,
        };

        // Must land as AwaitingConfirmation without consuming active copy or KP!
        let confirm_carrier = sha256_id(b"confirm-carrier");
        record_dg_carrier(&bob2, &confirm_carrier);
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            group_id,
            welcome_id,
            local_state_token,
        } = bob2
            .engine
            .join_sibling_recovery_welcome(
                &confirm_carrier,
                coord_slot,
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

    let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &local_token,
            &kp,
            SiblingRecoveryGrantOptions::default(),
        )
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
            probe.tip,
            corroborated_by_other_account,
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
        requester_slot: req_slot,
        local_state_token: local_token,
        old_device_key_hash,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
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
            coord_slot,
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
            coord_slot,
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
            coord_slot,
            &rw_msg,
            &bad_kp_ref,
            None,
            None,
        ),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));

    // Under `marmot#574`, `grant.expires_at` is ONLY the staging deadline:
    // passing `expected.expires_at` does NOT reject a valid Welcome before
    // `Lifetime.not_after`.
    // Moving bob2's local branch breaks the probe baseline -> auto-install is
    // disallowed, returning `AwaitingConfirmation` while keeping the moved
    // local branch and private KP untouched!
    let _bob2_local_move = send_commit(&mut bob2, self_update(&gid), &gid);
    let moved_epoch = bob2.engine.epoch(&gid).unwrap();
    let expired_grant_deadline = ExpectedSiblingRecoveryGrant {
        expires_at: past_expiry(),
        ..base_grant.clone()
    };
    assert!(matches!(
        bob2.engine.join_sibling_recovery_welcome(
            &sha256_id(b"stale-token"),
            coord_slot,
            &rw_msg,
            &expired_grant_deadline,
            None,
            None,
        ),
        Ok(SiblingRecoveryJoinOutcome::AwaitingConfirmation { .. })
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
    bob2.engine
        .set_device_tag_group(Some(device_gid.clone()))
        .unwrap();
    assert!(bob2.engine.group_record(&gid).unwrap().unrecoverable);

    // Unrecoverable copy builds probe, signs grant, and auto-installs even
    // with corroborated_by_other_account=false and allow_auto_install=false!
    let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    assert!(probe.tip.is_none());
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &local_token,
            &kp,
            SiblingRecoveryGrantOptions::default(),
        )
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
            probe.tip,
            corroborated_by_other_account,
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
        requester_slot: req_slot,
        local_state_token: local_token,
        old_device_key_hash,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref.clone(),
        expires_at: exp,
        corroborated_by_other_account: false,
        allow_auto_install: false,
    };
    assert_eq!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"unrec-carrier"),
                coord_slot,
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

    let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &local_token,
            &kp,
            SiblingRecoveryGrantOptions::default(),
        )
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
            probe.tip,
            corroborated_by_other_account,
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
        .ratchet_tree
        .clone()
        .expect("confirm_published must stamp RatchetTreeReference onto owed kind 479 welcome");

    // Ordinary kind 461 pre-fetch inspection MUST refuse the kind 479 recovery
    // Welcome (cannot consume a `SiblingRecovery` KP via kind 461) without
    // yielding a tree key!
    let synthetic_461 = synthetic_kind_461_wrapper(coord_slot, rw);
    assert!(matches!(
        bob2.engine
            .inspect_sibling_welcome_for_ratchet_tree_fetch(
                &sha256_id(b"v4-461"),
                &synthetic_461,
                None,
            )
            .unwrap(),
        RatchetTreeFetchInspection::Rejected(EngineError::WelcomeNotAddressedToThisDevice)
    ));

    // Kind 479 pre-fetch inspection yields the decryption key without consuming the KP.
    let expected_grant = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        requester_slot: req_slot,
        local_state_token: local_token,
        old_device_key_hash,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref,
        expires_at: exp,
        corroborated_by_other_account: true,
        allow_auto_install: true,
    };
    let RatchetTreeFetchInspection::Ready { tree_key, .. } = bob2
        .engine
        .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
            &sha256_id(b"v4-479"),
            coord_slot,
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
                coord_slot,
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

    let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    // Coordinator is at a lower epoch than probe.epoch -> corroborated is fail-closed false.
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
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

    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &local_token,
            &kp,
            SiblingRecoveryGrantOptions::default(),
        )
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
            probe.tip,
            corroborated_by_other_account,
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
        requester_slot: req_slot,
        local_state_token: local_token,
        old_device_key_hash,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref,
        expires_at: exp,
        corroborated_by_other_account,
        allow_auto_install: true,
    };
    let taller_carrier = sha256_id(b"taller-fork-carrier");
    record_dg_carrier(&bob2, &taller_carrier);
    let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
        welcome_id,
        local_state_token,
        ..
    } = bob2
        .engine
        .join_sibling_recovery_welcome(
            &taller_carrier,
            coord_slot,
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

        let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &local_token,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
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
            requester_slot: req_slot,
            local_state_token: local_token,
            old_device_key_hash,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_ref,
            expires_at: exp,
            corroborated_by_other_account: true,
            allow_auto_install: true,
        };
        let tree_bytes = if let Some(blob) = blob_opt {
            let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_msg else {
                panic!("expected RecoveryWelcome");
            };
            let rt_ref = rw.ratchet_tree.clone().expect("V4 ref stamped");
            let RatchetTreeFetchInspection::Ready { tree_key, .. } = bob2
                .engine
                .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                    &sha256_id(b"pq-v4"),
                    coord_slot,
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
                    coord_slot,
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

        let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &local_token,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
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
            requester_slot: req_slot,
            local_state_token: local_token,
            old_device_key_hash,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_ref,
            expires_at: exp,
            corroborated_by_other_account: true,
            allow_auto_install: true,
        };
        let tree_bytes = if let Some(blob) = blob_opt {
            let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_msg else {
                panic!("expected RecoveryWelcome");
            };
            let rt_ref = rw.ratchet_tree.clone().expect("V4 ref survives restart");
            let RatchetTreeFetchInspection::Ready { tree_key, .. } = bob2
                .engine
                .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                    &sha256_id(b"restart-v4"),
                    coord_slot,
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
                    coord_slot,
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
    bob2.engine
        .set_device_tag_group(Some(device_gid.clone()))
        .unwrap();
    assert_eq!(
        bob2.engine.epoch(&gid).unwrap(),
        bob1.engine.epoch(&gid).unwrap()
    );

    let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    assert!(probe.tip.is_none());
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        already_converged,
        corroborated_by_other_account,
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
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &local_token,
            &kp,
            SiblingRecoveryGrantOptions::default(),
        )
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
            probe.tip,
            corroborated_by_other_account,
            &grant,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("expected staged even at same epoch when probe.tip is None (Unrecoverable)");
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
        requester_slot: req_slot,
        local_state_token: local_token,
        old_device_key_hash,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref,
        expires_at: exp,
        corroborated_by_other_account: false,
        allow_auto_install: false,
    };
    assert_eq!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"same-epoch-unrec"),
                coord_slot,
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

        let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &local_token,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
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
            requester_slot: req_slot,
            local_state_token: local_token,
            old_device_key_hash,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_ref,
            expires_at: exp,
            corroborated_by_other_account: false,
            allow_auto_install: true,
        };
        let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_msg else {
            panic!("expected RecoveryWelcome");
        };
        let rt_ref = rw.ratchet_tree.clone().expect("V4 ref");
        let RatchetTreeFetchInspection::Ready { tree_key, .. } = bob2
            .engine
            .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                &sha256_id(b"offer-v4-inspect"),
                coord_slot,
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
        let offer_v4_carrier = sha256_id(b"offer-v4-carrier");
        record_dg_carrier(&bob2, &offer_v4_carrier);
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id,
            local_state_token,
            ..
        } = bob2
            .engine
            .join_sibling_recovery_welcome(
                &offer_v4_carrier,
                coord_slot,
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
        setup_v4_offer(clock.clone(), t0 + 600);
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

    // Move bob2's local branch -> stale `orig_token` is rejected, while
    // `rejoin_offers` refreshes `local_state_token` to `new_token` so the user
    // can still give fresh explicit confirmation before `Lifetime.not_after`!
    let _moved = send_commit(&mut bob2, self_update(&gid), &gid);
    let new_token = {
        let g = load_group(&bob2, &gid);
        sha2::Sha256::digest(g.epoch_authenticator().as_slice()).to_vec()
    };
    assert_ne!(new_token.as_slice(), orig_token.as_slice());
    let refreshed = bob2
        .engine
        .rejoin_offers(bob2.storage.list_welcomes().unwrap())
        .offers;
    assert_eq!(refreshed.len(), 1);
    assert_eq!(
        refreshed[0].rejoin.as_ref().unwrap().local_state_token,
        new_token
    );
    assert!(matches!(
        bob2.engine.confirm_group_rejoin_with_ratchet_tree(
            &welcome_id,
            &orig_token,
            peeled.clone(),
            Some(&tree_bytes)
        ),
        Err(EngineError::InvalidTransition(_))
    ));
    assert!(matches!(
        bob2.engine
            .inspect_rejoin_welcome_for_ratchet_tree_fetch(&stored, &peeled)
            .unwrap(),
        RatchetTreeFetchInspection::Ready { .. }
    ));

    // Sub-case 2: `grant.expires_at` elapsing keeps the offer valid (`marmot#574`),
    // while `kp_not_after` (30 days) hides the offer and blocks confirm (discarding the grant)!
    let clock2 = Arc::new(AtomicU64::new(t0));
    let (_alice, _bob1, mut bob2, gid2, welcome_id, orig_token, tree_bytes) =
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
    // Advance manual wall clock to `grant.expires_at` -> STILL valid!
    clock2.store(t0 + 60, Ordering::SeqCst);
    assert_eq!(
        bob2.engine
            .rejoin_offers(bob2.storage.list_welcomes().unwrap())
            .offers
            .len(),
        1
    );
    // Advance manual wall clock to `kp_not_after` -> hidden & refused!
    let kp_not_after = bob2
        .engine
        .active_sibling_recovery_grant(&gid2)
        .unwrap()
        .unwrap()
        .kp_not_after;
    clock2.store(kp_not_after, Ordering::SeqCst);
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

    // Sub-case 3: Automatic `rejoin_retry` NEVER auto-installs a stored
    // `kind 479` sibling recovery offer (which is only stored when explicit
    // confirmation is required), even if `group.removed` or `group.unrecoverable`
    // is set! Explicit `confirm_group_rejoin_with_ratchet_tree` succeeds when
    // the active grant is valid and the caller confirms the live token.
    let clock3 = Arc::new(AtomicU64::new(t0));
    let (_alice, bob1, mut bob2, gid, welcome_id, orig_token, tree_bytes) =
        setup_v4_offer(clock3.clone(), t0 + 600);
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
    assert!(
        !bob2.engine.has_retryable_rejoin_offers().unwrap(),
        "rejoin_retry must skip stored sibling recovery offers awaiting explicit confirmation"
    );
    assert!(
        bob2.engine
            .rejoin_retry()
            .unwrap()
            .next_offer()
            .unwrap()
            .is_none(),
        "rejoin_retry must never silently install a stored sibling recovery offer"
    );
    // Explicit confirmation on the live token installs cleanly!
    bob2.engine
        .confirm_group_rejoin_with_ratchet_tree(&welcome_id, &orig_token, peeled, Some(&tree_bytes))
        .unwrap();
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
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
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
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        extra_refs.push(r);
    }
    assert!(
        bob2.engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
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
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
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
    let (SiblingRecoveryMessage::Probe(cprobe), ctok, _) = cbob2
        .engine
        .build_sibling_recovery_probe(&cgid, [0x61; 32], t0 + 60)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash: c_coord_key_hash,
        ..
    } = cbob1
        .engine
        .evaluate_sibling_recovery_probe(&cgid, &croster, slot(2), &cprobe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    for attempt in 0..MAX_RETAINED_SIBLING_RECOVERY_KPS_PER_GROUP_SLOT {
        let (kp, _) = cbob2
            .engine
            .issue_sibling_recovery_key_package(&cgid, &coord_slot, true)
            .unwrap();
        if attempt == 0 {
            cbob2
                .engine
                .sign_sibling_recovery_grant(
                    &cgid,
                    coord_slot,
                    c_coord_key_hash,
                    [0x62 + attempt as u8; 32],
                    t0 + 60,
                    &ctok,
                    &kp,
                    SiblingRecoveryGrantOptions::default(),
                )
                .unwrap();
        } else {
            // Single active grant per group: a second grant before `grant.expires_at` is refused.
            assert!(matches!(
                cbob2.engine.sign_sibling_recovery_grant(
                    &cgid,
                    coord_slot,
                    c_coord_key_hash,
                    [0x62 + attempt as u8; 32],
                    t0 + 60,
                    &ctok,
                    &kp,
                    SiblingRecoveryGrantOptions::default(),
                ),
                Err(EngineError::SiblingRecoveryGrantActive { .. })
            ));
        }
    }
    assert!(
        cbob2
            .engine
            .issue_sibling_recovery_key_package(&cgid, &coord_slot, true)
            .is_err()
    );
    // Advance clock to `grant.expires_at` (60s): under `#574`, timeout alone
    // NEVER deletes recovery KPs (still at cap until `Lifetime.not_after`)!
    clock.store(t0 + 60, Ordering::SeqCst);
    assert!(
        cbob2
            .engine
            .issue_sibling_recovery_key_package(&cgid, &coord_slot, true)
            .is_err()
    );
    // Advance clock to `kp_not_after` (30 days): expired KPs are reclaimed and
    // a fresh issuance succeeds!
    let kp_not_after = cbob2
        .engine
        .active_sibling_recovery_grant(&cgid)
        .unwrap()
        .unwrap()
        .kp_not_after;
    clock.store(kp_not_after, Ordering::SeqCst);
    cbob2
        .engine
        .issue_sibling_recovery_key_package(&cgid, &coord_slot, true)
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
        let gid = found_routed_group_with_admins(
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
        let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &local_token,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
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
            requester_slot: req_slot,
            local_state_token: local_token,
            old_device_key_hash,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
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
        let prefork_carrier = sha256_id(b"prefork-preserve");
        record_dg_carrier(&bob2, &prefork_carrier);
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id,
            local_state_token,
            ..
        } = bob2
            .engine
            .join_sibling_recovery_welcome(
                &prefork_carrier,
                coord_slot,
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
        old_device_key_hash: bob2.engine.own_recovery_key_hash(&gid).unwrap(),
        tip: Some(SiblingRecoveryProbeTip {
            epoch: founding_epoch,
            epoch_authenticator_hash: [0x99; 32],
        }),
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

    let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, _) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &local_token,
            &kp,
            SiblingRecoveryGrantOptions::default(),
        )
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
            probe.tip,
            corroborated_by_other_account,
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
    bob1.engine
        .set_device_tag_group(Some(device_gid.clone()))
        .unwrap();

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
    bob2.engine.discard_sibling_recovery_grant(&gid).unwrap();
    let (kp2, kp2_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant2) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            [0x69; 32],
            exp,
            &local_token,
            &kp2,
            SiblingRecoveryGrantOptions::default(),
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
            probe.tip,
            corroborated_by_other_account,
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
                coord_slot,
                &rw2,
                &ExpectedSiblingRecoveryGrant {
                    group_id: gid.clone(),
                    request_id: [0x69; 32],
                    requester_slot: req_slot,
                    local_state_token: local_token,
                    old_device_key_hash,
                    coordinator_slot: coord_slot,
                    coordinator_key_hash,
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
        .issue_sibling_recovery_key_package(&gid, &recovery_only_slot, true)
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
    let (SiblingRecoveryMessage::Probe(probe), local_token, _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, _) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let (_, recovery_only_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &recovery_only_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &local_token,
            &kp,
            SiblingRecoveryGrantOptions::default(),
        )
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
            probe.tip,
            corroborated_by_other_account,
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
    let gid = found_routed_group_with_admins(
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
    let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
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
        corroborated_by_other_account,
        "pre-0270 Processed-commit fallback must still corroborate from settled peer commit"
    );

    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &local_token,
            &kp,
            SiblingRecoveryGrantOptions::default(),
        )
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
            probe.tip,
            corroborated_by_other_account,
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
    let rt_ref = rw.ratchet_tree.clone().expect("V4 ref");
    let expected_grant = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        requester_slot: req_slot,
        local_state_token: local_token,
        old_device_key_hash,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref,
        expires_at: exp,
        corroborated_by_other_account: true,
        allow_auto_install: true,
    };
    let RatchetTreeFetchInspection::Ready { tree_key, .. } = bob2
        .engine
        .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
            &sha256_id(b"mallory-inspect"),
            coord_slot,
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
            coord_slot,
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
    bob2.engine.discard_sibling_recovery_grant(&gid).unwrap();
    let (kp2, _) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash: coord_key_hash2,
        corroborated_by_other_account: corr2,
        ..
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
            coord_key_hash2,
            [0x6c; 32],
            exp,
            &local_token,
            &kp2,
            SiblingRecoveryGrantOptions::default(),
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
            probe.tip,
            corr2,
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
        let (SiblingRecoveryMessage::Probe(probe), local_token, _) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, _) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &local_token,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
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
        let (SiblingRecoveryMessage::Probe(probe), local_token, _) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, _) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &local_token,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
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
        let (SiblingRecoveryMessage::Probe(probe), local_token, _) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, _) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &local_token,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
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

    let stage_v4_recovery =
        |bob1: &mut Device, bob2: &mut Device, alice: &mut Device, req_id: [u8; 32], exp: u64| {
            let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
                .engine
                .build_sibling_recovery_probe(&gid, req_id, exp)
                .unwrap()
            else {
                panic!("expected probe");
            };
            let SiblingRecoveryProbeEvaluation::Eligible {
                coordinator_key_hash,
                corroborated_by_other_account,
                ..
            } = bob1
                .engine
                .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
                .unwrap()
            else {
                panic!("expected eligible");
            };
            let (kp, kp_ref) = bob2
                .engine
                .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
                .unwrap();
            let SiblingRecoveryMessage::Grant(grant) = bob2
                .engine
                .sign_sibling_recovery_grant(
                    &gid,
                    coord_slot,
                    coordinator_key_hash,
                    req_id,
                    exp,
                    &local_token,
                    &kp,
                    SiblingRecoveryGrantOptions::default(),
                )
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
                    probe.tip,
                    corroborated_by_other_account,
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
            let now = Timestamp(clock_val.load(Ordering::SeqCst));
            let (owed_row, rw_msg) = take_owed_recovery_welcome_at(bob1, &gid, now);
            assert!(
                bob1.engine
                    .carry_sibling_recovery_welcome(&owed_row, &req_id)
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
            let rt_ref = rw.ratchet_tree.clone().expect("V4 ref");
            let expected_grant = ExpectedSiblingRecoveryGrant {
                group_id: gid.clone(),
                request_id: req_id,
                requester_slot: req_slot,
                local_state_token: local_token,
                old_device_key_hash,
                coordinator_slot: coord_slot,
                coordinator_key_hash,
                key_package_ref: kp_ref,
                expires_at: exp,
                corroborated_by_other_account: false,
                allow_auto_install: false,
            };
            let RatchetTreeFetchInspection::Ready { tree_key, .. } = bob2
                .engine
                .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                    &sha256_id(&req_id),
                    coord_slot,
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
    record_dg_carrier(&bob2, &carrier1);
    let SiblingRecoveryJoinOutcome::AwaitingConfirmation { welcome_id: w1, .. } = bob2
        .engine
        .join_sibling_recovery_welcome(&carrier1, coord_slot, &rw1, &expected1, Some(&tree1), None)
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
        bob2.engine.join_sibling_recovery_welcome(
            &carrier1,
            coord_slot,
            &rw1,
            &expected1,
            Some(&tree1),
            None
        ),
        Err(EngineError::WelcomeAlreadyProcessed)
    ));

    // Part B: Wrapper-only error (`PeelerError::DecryptFailed`) passing through
    // `PreparedRejoin::apply` / `finish_failed_rejoin` also preserves the KP!
    let carrier2 = sha256_id(b"wrapper-error-carrier-2");
    record_dg_carrier(&bob2, &carrier2);
    let SiblingRecoveryJoinOutcome::AwaitingConfirmation { welcome_id: w2, .. } = bob2
        .engine
        .join_sibling_recovery_welcome(&carrier2, coord_slot, &rw1, &expected1, Some(&tree1), None)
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
    record_dg_carrier(&bob2, &carrier3);
    let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
        welcome_id: w3,
        local_state_token: tok3,
        ..
    } = bob2
        .engine
        .join_sibling_recovery_welcome(&carrier3, coord_slot, &rw1, &expected1, Some(&tree1), None)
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
            coord_slot,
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
        let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
            .engine
            .build_sibling_recovery_probe(gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            already_converged,
            corroborated_by_other_account,
            ..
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
            .issue_sibling_recovery_key_package(gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &local_token,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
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
        let req_carrier = sha256_id(&req_id);
        record_dg_carrier(bob2, &req_carrier);
        bob2.engine
            .join_sibling_recovery_welcome(
                &req_carrier,
                coord_slot,
                &rw,
                &ExpectedSiblingRecoveryGrant {
                    group_id: gid.clone(),
                    request_id: req_id,
                    requester_slot: req_slot,
                    local_state_token: local_token,
                    old_device_key_hash,
                    coordinator_slot: coord_slot,
                    coordinator_key_hash,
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
        let gid = found_routed_group_with_admins(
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
        bob2.engine
            .set_device_tag_group(Some(device_gid.clone()))
            .unwrap();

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
                .carry_sibling_recovery_welcome(&owed_prev, &[0x81; 32])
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
        let gid = found_routed_group_with_admins(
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
                .carry_sibling_recovery_welcome(&owed_none, &[0x84; 32])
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
                .carry_sibling_recovery_welcome(&owed_up, &[0x87; 32])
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
        let gid = found_routed_group_with_admins(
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

#[test]
fn round_trip_retained_and_fresh_signer_and_discarding_unused_retained_grant_keeps_chat_signing() {
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let exp = future_expiry();

    // 1. Both retain_signer=true AND retain_signer=false complete full round trips,
    //    and bob2 can sign both messages and SelfUpdate commits afterwards.
    for (idx, retain_signer) in [true, false].into_iter().enumerate() {
        let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
        let roster = current_roster(&bob1, &device_gid);
        let old_sig_key = load_group(&bob2, &gid)
            .own_leaf_node()
            .unwrap()
            .signature_key()
            .as_slice()
            .to_vec();

        // Advance canonical branch with peer corroboration.
        let c = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c, &gid);

        let req_id = [0x90 + idx as u8; 32];
        let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, retain_signer)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &local_token,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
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
            requester_slot: req_slot,
            local_state_token: local_token,
            old_device_key_hash,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_ref,
            expires_at: exp,
            corroborated_by_other_account: true,
            allow_auto_install: true,
        };
        assert_eq!(
            bob2.engine
                .join_sibling_recovery_welcome(
                    &sha256_id(&[0x90 + idx as u8; 4]),
                    coord_slot,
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

        let new_sig_key = load_group(&bob2, &gid)
            .own_leaf_node()
            .unwrap()
            .signature_key()
            .as_slice()
            .to_vec();
        if retain_signer {
            assert_eq!(
                new_sig_key, old_sig_key,
                "retain_signer=true must preserve existing chat signing key"
            );
        } else {
            assert_ne!(
                new_sig_key, old_sig_key,
                "retain_signer=false must rotate to a fresh leaf signing key"
            );
        }

        // Post-heal messaging AND SelfUpdate commit must both succeed with the
        // retained OR fresh signing key!
        let post_msg = send_app_msg(&mut bob2, &gid, "post-heal msg");
        assert_eq!(
            alice.engine.ingest(post_msg.clone()).unwrap(),
            IngestOutcome::Processed
        );
        assert_eq!(
            bob1.engine.ingest(post_msg).unwrap(),
            IngestOutcome::Processed
        );
        let post_su = send_commit(&mut bob2, self_update(&gid), &gid);
        assert_accepted(&mut alice, &post_su, &gid);
        assert_accepted(&mut bob1, &post_su, &gid);
    }

    // 2. Discarding an unused retained-signer grant (abandon + expiry) MUST
    //    NEVER delete the chat's live signing key; bob2 can still sign both
    //    messages and commits in the existing chat afterwards!
    {
        let (mut alice, mut bob1, mut bob2, gid, _device_gid) = two_sibling_chat(true, false);
        let (_kp_retained, kp_retained_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        assert!(
            bob2.engine
                .abandon_sibling_recovery_key_package(&gid, &kp_retained_ref)
                .unwrap()
        );
        // Also issue & abandon a fresh-signer grant to verify fresh signer cleanup
        // does not touch the active chat's signing key either.
        let (_kp_fresh, kp_fresh_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, false)
            .unwrap();
        assert!(
            bob2.engine
                .abandon_sibling_recovery_key_package(&gid, &kp_fresh_ref)
                .unwrap()
        );

        let still_signs_msg = send_app_msg(&mut bob2, &gid, "still signs after abandon");
        assert_eq!(
            alice.engine.ingest(still_signs_msg.clone()).unwrap(),
            IngestOutcome::Processed
        );
        assert_eq!(
            bob1.engine.ingest(still_signs_msg).unwrap(),
            IngestOutcome::Processed
        );
        let still_signs_commit = send_commit(&mut bob2, self_update(&gid), &gid);
        assert_accepted(&mut alice, &still_signs_commit, &gid);
        assert_accepted(&mut bob1, &still_signs_commit, &gid);
    }
}

#[test]
fn coordinator_ordinary_epoch_advancement_between_offer_and_grant_succeeds() {
    let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let req_id = [0x95; 32];
    let exp = future_expiry();

    // Advance canonical branch so bob2 is behind.
    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);

    let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        epoch: offer_epoch,
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };

    // Requester signs grant (pinning NEITHER epoch NOR leaf_index).
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &local_token,
            &kp,
            SiblingRecoveryGrantOptions::default(),
        )
        .unwrap()
    else {
        panic!("expected grant");
    };

    // Coordinator advances through 3 ordinary Commits AFTER offer and BEFORE grant!
    for _ in 0..2 {
        let a_adv = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &a_adv, &gid);
    }
    let b_adv = send_commit(&mut bob1, self_update(&gid), &gid);
    assert_accepted(&mut alice, &b_adv, &gid);
    assert_eq!(bob1.engine.epoch(&gid).unwrap().0, offer_epoch.0 + 3);

    // Grant staging MUST succeed by resolving old_device_key_hash on current settled state!
    let SiblingRecoveryStageOutcome::Staged(staged) = bob1
        .engine
        .stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.tip,
            corroborated_by_other_account,
            &grant,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("expected staged even after 3 ordinary commits between offer and grant");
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
        requester_slot: req_slot,
        local_state_token: local_token,
        old_device_key_hash,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref,
        expires_at: exp,
        corroborated_by_other_account: true,
        allow_auto_install: true,
    };
    assert_eq!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"epoch-adv-carrier"),
                coord_slot,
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
    assert_eq!(bob2.engine.epoch(&gid).unwrap().0, offer_epoch.0 + 4);
}

#[test]
fn negative_grant_and_tentative_welcome_validations_reject_without_mutating_state() {
    use cgka_traits::app_components::NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID;
    use openmls::prelude::{Lifetime, MlsMessageOut};
    use tls_codec::Serialize as _;

    let now = now_secs();
    let clock = Arc::new(AtomicU64::new(now));
    let (mut alice, mut bob1, mut bob2, gid, device_gid) =
        two_sibling_chat_with_clock(true, true, clock.clone());
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let req_id = [0x96; 32];
    let exp = now + 300;

    let c = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c, &gid);

    let (SiblingRecoveryMessage::Probe(probe), local_token, old_device_key_hash) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(valid_grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &local_token,
            &kp,
            SiblingRecoveryGrantOptions::default(),
        )
        .unwrap()
    else {
        panic!("expected grant");
    };

    // 1. expires_at > now + 660 (clock skew exceeded) rejected on both probe and grant,
    //    while the exact `now + 660` boundary is still accepted on probe evaluation.
    //    Shift the pinned wall clock relative to `exp` so both checks are deterministic
    //    and `valid_grant` keeps a valid TBS signature (testing the TTL check rather
    //    than failing later on signature mismatch).
    clock.store(
        exp - SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS,
        Ordering::SeqCst,
    );
    assert!(matches!(
        bob1.engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe),
        Ok(SiblingRecoveryProbeEvaluation::Eligible { .. })
    ));
    clock.store(
        exp - SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS - 1,
        Ordering::SeqCst,
    );
    assert!(matches!(
        bob1.engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    assert!(matches!(
        bob1.engine.stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.tip,
            corroborated_by_other_account,
            &valid_grant,
            OutboundRatchetTreeMode::Inline,
        ),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    clock.store(now, Ordering::SeqCst);

    // 2. Corrupted device_signature rejected on coordinator staging.
    let mut bad_sig_grant = valid_grant.clone();
    bad_sig_grant.device_signature[0] ^= 0xff;
    assert!(matches!(
        bob1.engine.stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.tip,
            corroborated_by_other_account,
            &bad_sig_grant,
            OutboundRatchetTreeMode::Inline,
        ),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));

    // 3. Wrong requester slot (0x800f tag mismatch) rejected.
    assert!(matches!(
        bob1.engine.stage_sibling_recovery_grant(
            &gid,
            &roster,
            slot(9),
            probe.tip,
            corroborated_by_other_account,
            &valid_grant,
            OutboundRatchetTreeMode::Inline,
        ),
        Ok(SiblingRecoveryStageOutcome::Ineligible(
            SiblingRecoveryIneligibleReason::NotActiveLeaf
        ))
    ));

    // 4. KeyPackage carrying 0x8014 (NOSTR_WELCOME_WRAP_KEY) AND short
    //    Lifetime (< grant.expires_at + 86_400) rejected on coordinator, with a
    //    positive control proving the exact same valid builder succeeds when
    //    neither defect is present!
    {
        use cgka_traits::app_components::{
            NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
            NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN, NostrWelcomeWrapKeyV1,
            encode_nostr_welcome_wrap_key_v1,
        };
        use openmls::extensions::{AppDataDictionaryExtension, Extension, Extensions};
        use openmls::prelude::AppDataDictionary;

        let mls_group = load_group(&bob2, &gid);
        let own_leaf = mls_group.own_leaf_node().unwrap();
        let suite = mls_group.ciphersuite();
        let signer = openmls_basic_credential::SignatureKeyPair::read(
            bob2.storage.mls_storage(),
            own_leaf.signature_key().as_slice(),
            suite.signature_algorithm(),
        )
        .expect("bob2 leaf signer");
        let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();

        let build_grant = |lifetime: Lifetime, add_0x8014: bool| -> SiblingRecoveryGrant {
            let mut builder = openmls::prelude::KeyPackage::builder()
                .key_package_lifetime(lifetime)
                .leaf_node_capabilities(own_leaf.capabilities().clone())
                .leaf_node_extensions(own_leaf.extensions().clone());
            if add_0x8014 {
                let mut dict = AppDataDictionary::new();
                let wrap_key = NostrWelcomeWrapKeyV1::new(
                    NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
                    vec![0x01; NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN],
                )
                .unwrap();
                dict.insert(
                    NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
                    encode_nostr_welcome_wrap_key_v1(&wrap_key).unwrap(),
                );
                let kp_exts = Extensions::single(Extension::AppDataDictionary(
                    AppDataDictionaryExtension::new(dict),
                ))
                .unwrap();
                builder = builder.key_package_extensions(kp_exts);
            }
            let bundle = builder
                .build(
                    suite,
                    &provider,
                    &signer,
                    openmls::prelude::CredentialWithKey {
                        credential: own_leaf.credential().clone(),
                        signature_key: own_leaf.signature_key().clone(),
                    },
                )
                .unwrap();
            let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .unwrap();
            let tbs = cgka_traits::sibling_recovery::sibling_recovery_grant_tbs(
                &gid,
                &req_id,
                exp,
                &coord_slot,
                &old_device_key_hash,
                &coordinator_key_hash,
                &kp_bytes,
            )
            .unwrap();
            let sig = openmls_traits::signatures::Signer::sign(&signer, &tbs).unwrap();
            SiblingRecoveryGrant {
                group_id: gid.clone(),
                request_id: req_id,
                to: coord_slot,
                expires_at: exp,
                old_device_key_hash,
                coordinator_key_hash,
                key_package: kp_bytes,
                device_signature: sig,
            }
        };

        // (a) Valid capabilities + valid 0x800f + valid lifetime + valid TBS sig,
        //     ONLY defect = 0x8014 extension present -> MUST reject!
        let bad_0x8014_grant =
            build_grant(Lifetime::init(now.saturating_sub(60), exp + 86_400), true);
        assert!(matches!(
            bob1.engine.stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                corroborated_by_other_account,
                &bad_0x8014_grant,
                OutboundRatchetTreeMode::Inline,
            ),
            Err(EngineError::GroupRecoverySourceMismatch { .. })
        ));

        // (b) Valid capabilities + valid 0x800f + no 0x8014 + valid TBS sig,
        //     ONLY defect = short Lifetime (< grant.expires_at + 86_400) -> MUST reject!
        let short_grant = build_grant(Lifetime::init(now.saturating_sub(60), exp + 3600), false);
        assert!(matches!(
            bob1.engine.stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                corroborated_by_other_account,
                &short_grant,
                OutboundRatchetTreeMode::Inline,
            ),
            Err(EngineError::GroupRecoverySourceMismatch { .. })
        ));

        // (c) Positive control: exact same builder with valid Lifetime (>= exp + 86_400)
        //     and no 0x8014 MUST stage cleanly (then roll back so subsequent checks reuse bob1)!
        let control_grant =
            build_grant(Lifetime::init(now.saturating_sub(60), exp + 86_400), false);
        let control_staged = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                corroborated_by_other_account,
                &control_grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap();
        let SiblingRecoveryStageOutcome::Staged(staged) = control_staged else {
            panic!("positive control grant must stage cleanly");
        };
        let SendResult::GroupEvolution { pending, .. } = *staged else {
            panic!("expected GroupEvolution");
        };
        bob1.engine.publish_failed(pending).unwrap();
    }

    // 6. Missing 0x8004 routing relays on a group refuses coordinator staging.
    {
        let (mut r_bob1, mut r_rest, r_dev_gid) = tagged_devices(b"noroute", 1);
        let mut r_bob2 = r_rest.pop().unwrap();
        let mut r_alice = chat_device(b"noroute-alice");
        let kps = vec![
            r_bob1.engine.fresh_key_package().unwrap(),
            r_bob2.engine.fresh_key_package().unwrap(),
        ];
        // `found_group_with_admins` intentionally omits 0x8004 relays!
        let nr_gid = found_group_with_admins(
            &mut r_alice,
            kps,
            true,
            vec![r_bob1.engine.self_id()],
            &mut [&mut r_bob1, &mut r_bob2],
        );
        let nr_roster = current_roster(&r_bob1, &r_dev_gid);
        let nr_c = send_commit(&mut r_alice, self_update(&nr_gid), &nr_gid);
        assert_accepted(&mut r_bob1, &nr_c, &nr_gid);
        let (SiblingRecoveryMessage::Probe(nr_probe), nr_tok, _) = r_bob2
            .engine
            .build_sibling_recovery_probe(&nr_gid, [0x97; 32], exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash: nr_coord_kh,
            corroborated_by_other_account: nr_corr,
            ..
        } = r_bob1
            .engine
            .evaluate_sibling_recovery_probe(&nr_gid, &nr_roster, req_slot, &nr_probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (nr_kp, _) = r_bob2
            .engine
            .issue_sibling_recovery_key_package(&nr_gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(nr_grant) = r_bob2
            .engine
            .sign_sibling_recovery_grant(
                &nr_gid,
                coord_slot,
                nr_coord_kh,
                [0x97; 32],
                exp,
                &nr_tok,
                &nr_kp,
                SiblingRecoveryGrantOptions::default(),
            )
            .unwrap()
        else {
            panic!("expected grant");
        };
        assert!(matches!(
            r_bob1.engine.stage_sibling_recovery_grant(
                &nr_gid,
                &nr_roster,
                req_slot,
                nr_probe.tip,
                nr_corr,
                &nr_grant,
                OutboundRatchetTreeMode::Inline,
            ),
            Err(EngineError::GroupRecoverySourceMismatch { .. })
        ));
    }

    // 7. Requester tentative Welcome checks (all leave bob2's epoch & KP intact):
    //    (a) Wrong GroupInfo.signer (expected_coordinator_key_hash mismatch)
    //    (b) Another active leaf in resulting tree retaining old_device_key_hash
    //        (Add without Remove!)
    //    (c) Mismatched LeafNode (ordinary Invite using a different KP while
    //        expected_grant expects kp_ref)
    {
        let bob2_epoch_before = bob2.engine.epoch(&gid).unwrap();

        // First stage a valid recovery commit to get a genuine Welcome for (a).
        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                corroborated_by_other_account,
                &valid_grant,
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
        let (_, valid_rw) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(now));

        // (a) Wrong coordinator_key_hash in expected_grant -> GroupInfo.signer check rejects!
        let wrong_signer_grant = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            requester_slot: req_slot,
            local_state_token: local_token,
            old_device_key_hash,
            coordinator_slot: coord_slot,
            coordinator_key_hash: [0xee; 32],
            key_package_ref: kp_ref.clone(),
            expires_at: exp,
            corroborated_by_other_account: true,
            allow_auto_install: true,
        };
        assert!(matches!(
            bob2.engine.join_sibling_recovery_welcome(
                &sha256_id(b"wrong-signer"),
                coord_slot,
                &valid_rw,
                &wrong_signer_grant,
                None,
                None,
            ),
            Err(EngineError::GroupRecoverySourceMismatch { .. })
        ));
        assert_eq!(bob2.engine.epoch(&gid).unwrap(), bob2_epoch_before);
        assert!(
            bob2.storage
                .list_issued_private_key_packages()
                .unwrap()
                .iter()
                .any(|r| r.key_package_ref == kp_ref),
            "tentative rejection must NOT consume grant.key_package"
        );
    }

    // (b) Resulting tree still contains another active leaf with old_device_key_hash:
    //     bob1 invites a fresh-signer sibling recovery KP WITHOUT removing bob2's old leaf!
    {
        let (mut alice2, mut bob1_2, mut bob2_2, gid2, device_gid2) = two_sibling_chat(true, true);
        let _roster2 = current_roster(&bob1_2, &device_gid2);
        let bob2_old_epoch = bob2_2.engine.epoch(&gid2).unwrap();
        let (SiblingRecoveryMessage::Probe(_), local_tok2, old_kh2) = bob2_2
            .engine
            .build_sibling_recovery_probe(&gid2, [0x98; 32], exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let coord_kh2: [u8; 32] = sha2::Sha256::digest(
            load_group(&bob1_2, &gid2)
                .own_leaf_node()
                .unwrap()
                .signature_key()
                .as_slice(),
        )
        .into();
        // Issue a fresh-signer sibling recovery KP and sign its matching active
        // grant BEFORE moving `fresh_kp` into `SendIntent::Invite`, so the test
        // exercises tentative Welcome validation (old leaf still present in the
        // resulting tree) rather than tripping missing-grant early.
        let (fresh_kp, fresh_kp_ref) = bob2_2
            .engine
            .issue_sibling_recovery_key_package(&gid2, &coord_slot, false)
            .unwrap();
        let _active_grant = bob2_2
            .engine
            .sign_sibling_recovery_grant(
                &gid2,
                coord_slot,
                coord_kh2,
                [0x98; 32],
                exp,
                &local_tok2,
                &fresh_kp,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: true,
                    ..Default::default()
                },
            )
            .unwrap();
        // Malicious coordinator stages an ordinary Invite (Add ONLY, no Remove of old leaf)!
        let SendResult::GroupEvolution {
            msg: add_only_commit,
            welcomes: add_welcomes,
            pending: add_pending,
        } = bob1_2
            .engine
            .send(SendIntent::Invite {
                group_id: gid2.clone(),
                key_packages: vec![fresh_kp],
                initial_admins: vec![],
            })
            .unwrap()
        else {
            panic!("expected evolution");
        };
        bob1_2.engine.confirm_published(add_pending).unwrap();
        assert_accepted(&mut alice2, &add_only_commit, &gid2);
        let forged_rw = SiblingRecoveryMessage::RecoveryWelcome(SiblingRecoveryWelcome {
            group_id: gid2.clone(),
            request_id: [0x98; 32],
            to: req_slot,
            key_package_ref: fresh_kp_ref.clone(),
            corroborated_by_other_account: true,
            welcome: add_welcomes[0].payload.ciphertext.clone(),
            relays: vec!["wss://relay.example".into()],
            ratchet_tree: None,
        });
        let expected_grant2 = ExpectedSiblingRecoveryGrant {
            group_id: gid2.clone(),
            request_id: [0x98; 32],
            requester_slot: req_slot,
            local_state_token: local_tok2,
            old_device_key_hash: old_kh2,
            coordinator_slot: coord_slot,
            coordinator_key_hash: coord_kh2,
            key_package_ref: fresh_kp_ref.clone(),
            expires_at: exp,
            corroborated_by_other_account: true,
            allow_auto_install: true,
        };
        assert!(matches!(
            bob2_2.engine.join_sibling_recovery_welcome(
                &sha256_id(b"add-without-remove"),
                coord_slot,
                &forged_rw,
                &expected_grant2,
                None,
                None,
            ),
            Err(EngineError::GroupRecoverySourceMismatch { .. })
        ));
        let retained_grant = bob2_2
            .engine
            .active_sibling_recovery_grant(&gid2)
            .unwrap()
            .expect("Add-without-Remove tentative rejection must preserve active grant");
        assert_eq!(retained_grant.request_id, [0x98; 32]);
        assert!(
            !retained_grant.matching_welcome_observed,
            "tentative rejection must not mark matching_welcome_observed"
        );
        assert_eq!(bob2_2.engine.epoch(&gid2).unwrap(), bob2_old_epoch);
        assert!(
            bob2_2
                .storage
                .list_issued_private_key_packages()
                .unwrap()
                .iter()
                .any(|r| r.key_package_ref == fresh_kp_ref),
            "Add-without-Remove tentative rejection must NOT consume grant.key_package"
        );
    }

    // (c) Mismatched LeafNode in resulting tree: tamper with the stored
    //     `IssuedPrivateKeyPackage.key_package` bytes so the joined LeafNode
    //     does NOT match `grant.key_package`'s LeafNode byte-for-byte ->
    //     tentative Welcome validation MUST reject without mutating state or
    //     consuming `grant.key_package`!
    {
        let (mut alice3, mut bob1_3, mut bob2_3, gid3, device_gid3) = two_sibling_chat(true, false);
        let roster3 = current_roster(&bob1_3, &device_gid3);
        let c3 = send_commit(&mut alice3, self_update(&gid3), &gid3);
        assert_accepted(&mut bob1_3, &c3, &gid3);
        let bob2_3_epoch = bob2_3.engine.epoch(&gid3).unwrap();
        let (SiblingRecoveryMessage::Probe(probe3), tok3, old_kh3) = bob2_3
            .engine
            .build_sibling_recovery_probe(&gid3, [0x9a; 32], exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash: coord_kh3,
            corroborated_by_other_account: corr3,
            ..
        } = bob1_3
            .engine
            .evaluate_sibling_recovery_probe(&gid3, &roster3, req_slot, &probe3)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp3, kp3_ref) = bob2_3
            .engine
            .issue_sibling_recovery_key_package(&gid3, &coord_slot, true)
            .unwrap();
        let (other_kp3, _) = bob2_3
            .engine
            .issue_sibling_recovery_key_package(&gid3, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant3) = bob2_3
            .engine
            .sign_sibling_recovery_grant(
                &gid3,
                coord_slot,
                coord_kh3,
                [0x9a; 32],
                exp,
                &tok3,
                &kp3,
                SiblingRecoveryGrantOptions::default(),
            )
            .unwrap()
        else {
            panic!("expected grant");
        };
        let SiblingRecoveryStageOutcome::Staged(staged3) = bob1_3
            .engine
            .stage_sibling_recovery_grant(
                &gid3,
                &roster3,
                req_slot,
                probe3.tip,
                corr3,
                &grant3,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: rec3,
            pending: p3,
            ..
        } = *staged3
        else {
            panic!("expected evolution");
        };
        bob1_3.engine.confirm_published(p3).unwrap();
        assert_accepted(&mut alice3, &rec3, &gid3);
        let (_, rw3) = take_owed_recovery_welcome(&bob1_3, &gid3);

        // Swap the stored issued record's `key_package` bytes to `other_kp3`
        // (distinct LeafNode encryption key!) while keeping `kp3_ref` so
        // OpenMLS decrypts the Welcome with `kp3`'s init_key, then the
        // byte-for-byte LeafNode equality check catches the mismatch!
        let mut issued_rec = bob2_3
            .storage
            .list_issued_private_key_packages()
            .unwrap()
            .into_iter()
            .find(|r| r.key_package_ref == kp3_ref)
            .unwrap();
        issued_rec.key_package = other_kp3.bytes().to_vec();
        bob2_3
            .storage
            .put_issued_private_key_package(&issued_rec)
            .unwrap();

        let expected3 = ExpectedSiblingRecoveryGrant {
            group_id: gid3.clone(),
            request_id: [0x9a; 32],
            requester_slot: req_slot,
            local_state_token: tok3,
            old_device_key_hash: old_kh3,
            coordinator_slot: coord_slot,
            coordinator_key_hash: coord_kh3,
            key_package_ref: kp3_ref.clone(),
            expires_at: exp,
            corroborated_by_other_account: true,
            allow_auto_install: true,
        };
        assert!(matches!(
            bob2_3.engine.join_sibling_recovery_welcome(
                &sha256_id(b"mismatched-leaf"),
                coord_slot,
                &rw3,
                &expected3,
                None,
                None,
            ),
            Err(EngineError::GroupRecoverySourceMismatch { .. })
        ));
        assert_eq!(bob2_3.engine.epoch(&gid3).unwrap(), bob2_3_epoch);
        assert!(
            bob2_3
                .storage
                .list_issued_private_key_packages()
                .unwrap()
                .iter()
                .any(|r| r.key_package_ref == kp3_ref),
            "mismatched LeafNode tentative rejection must NOT consume grant.key_package"
        );
    }

    // (d) ReInit resumption PSK in Welcome GroupSecrets MUST be rejected on
    //     sibling recovery without mutating state or consuming `grant.key_package`!
    {
        use openmls::messages::proposals::{Proposal, ReInitProposal};
        use openmls::prelude::{
            MlsGroupCreateConfig, MlsMessageBodyIn, MlsMessageIn, ProtocolVersion,
        };
        use tls_codec::DeserializeBytes as _;

        let (mut alice4, bob1_4, mut bob2_4, gid4, _device_gid4) = two_sibling_chat(true, true);
        let bob2_4_epoch = bob2_4.engine.epoch(&gid4).unwrap();
        let (SiblingRecoveryMessage::Probe(_), tok4, old_kh4) = bob2_4
            .engine
            .build_sibling_recovery_probe(&gid4, [0x9b; 32], exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let coord_kh4: [u8; 32] = sha2::Sha256::digest(
            load_group(&bob1_4, &gid4)
                .own_leaf_node()
                .unwrap()
                .signature_key()
                .as_slice(),
        )
        .into();
        let (kp4, kp4_ref) = bob2_4
            .engine
            .issue_sibling_recovery_key_package(&gid4, &coord_slot, true)
            .unwrap();
        bob2_4
            .engine
            .sign_sibling_recovery_grant(
                &gid4,
                coord_slot,
                coord_kh4,
                [0x9b; 32],
                exp,
                &tok4,
                &kp4,
                SiblingRecoveryGrantOptions::default(),
            )
            .unwrap();

        // Build a real OpenMLS ReInit Welcome (carrying a `usage = reinit`
        // resumption PSK in GroupSecrets) addressed to bob2_4's `kp4`!
        let bob1_mls = load_group(&bob1_4, &gid4);
        let suite = bob1_mls.ciphersuite();
        let bob1_signer = openmls_basic_credential::SignatureKeyPair::read(
            bob1_4.storage.mls_storage(),
            bob1_mls.own_leaf_node().unwrap().signature_key().as_slice(),
            suite.signature_algorithm(),
        )
        .expect("bob1 signer");
        let bob1_provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
        let cred = openmls::prelude::CredentialWithKey {
            credential: bob1_mls.own_leaf_node().unwrap().credential().clone(),
            signature_key: bob1_mls.own_leaf_node().unwrap().signature_key().clone(),
        };
        let mut reinit_group = openmls::group::MlsGroup::new_with_group_id(
            &bob1_provider,
            &bob1_signer,
            &MlsGroupCreateConfig::builder()
                .ciphersuite(suite)
                .use_ratchet_tree_extension(true)
                .build(),
            openmls::group::GroupId::from_slice(&[0xfe; 16]),
            cred.clone(),
        )
        .unwrap();
        let reinit_proposal = ReInitProposal::new(
            openmls::group::GroupId::from_slice(gid4.as_slice()),
            ProtocolVersion::Mls10,
            suite,
            reinit_group.extensions().clone(),
        );
        reinit_group
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(false)
            .add_proposal(Proposal::re_init(reinit_proposal.clone()))
            .load_psks(bob1_provider.storage())
            .unwrap()
            .build(bob1_provider.crypto(), &bob1_signer, |_| true)
            .unwrap()
            .stage_commit(&bob1_provider)
            .unwrap();
        reinit_group.merge_pending_commit(&bob1_provider).unwrap();
        let reinit_info = reinit_group.reinit_info(reinit_proposal).unwrap();
        let (kp4_msg, rest) = MlsMessageIn::tls_deserialize_bytes(kp4.bytes()).unwrap();
        assert!(rest.is_empty());
        let kp4_in = match kp4_msg.extract() {
            MlsMessageBodyIn::KeyPackage(kp_in) => kp_in
                .validate(bob1_provider.crypto(), ProtocolVersion::Mls10)
                .unwrap(),
            _ => panic!("expected key package"),
        };
        let (_new_group, bundle) = openmls::group::MlsGroup::builder()
            .use_ratchet_tree_extension(true)
            .reinit(reinit_info)
            .force_self_update(false)
            .build_reinit(&bob1_provider, &bob1_signer, cred, vec![kp4_in])
            .unwrap();
        let (_commit, reinit_welcome, _gi) = bundle.into_messages();
        let _ = &mut alice4;
        let reinit_welcome_bytes = reinit_welcome
            .expect("reinit welcome")
            .tls_serialize_detached()
            .unwrap();
        let reinit_rw = SiblingRecoveryMessage::RecoveryWelcome(SiblingRecoveryWelcome {
            group_id: gid4.clone(),
            request_id: [0x9b; 32],
            to: req_slot,
            key_package_ref: kp4_ref.clone(),
            corroborated_by_other_account: true,
            welcome: reinit_welcome_bytes,
            relays: vec!["wss://relay.example".into()],
            ratchet_tree: None,
        });
        let expected4 = ExpectedSiblingRecoveryGrant {
            group_id: gid4.clone(),
            request_id: [0x9b; 32],
            requester_slot: req_slot,
            local_state_token: tok4,
            old_device_key_hash: old_kh4,
            coordinator_slot: coord_slot,
            coordinator_key_hash: coord_kh4,
            key_package_ref: kp4_ref.clone(),
            expires_at: exp,
            corroborated_by_other_account: true,
            allow_auto_install: true,
        };
        assert!(
            matches!(
                bob2_4.engine.join_sibling_recovery_welcome(
                    &sha256_id(b"reinit-psk-welcome"),
                    coord_slot,
                    &reinit_rw,
                    &expected4,
                    None,
                    None,
                ),
                Err(EngineError::InvalidWelcome)
            ),
            "Welcome carrying ReInit resumption PSK MUST be rejected with InvalidWelcome on sibling recovery"
        );
        assert_eq!(bob2_4.engine.epoch(&gid4).unwrap(), bob2_4_epoch);
        assert!(
            bob2_4
                .storage
                .list_issued_private_key_packages()
                .unwrap()
                .iter()
                .any(|r| r.key_package_ref == kp4_ref),
            "ReInit PSK tentative rejection must NOT consume grant.key_package"
        );
    }

    let _ = NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID;
}

#[test]
fn pre_574_stored_pending_sibling_recovery_welcome_rejected_on_reopen_without_quarantine() {
    let dir = tempfile::tempdir().unwrap();
    let bob2_path = dir.path().join("bob2-pre574-offer.sqlite");
    let key = SqlCipherKey::raw([0x99; 32]);
    let bob2_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &key).unwrap();

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        super::device_roster::roster_device(b"bob"),
        device_with_storage(b"bob", bob2_storage.clone()),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = chat_device(b"alice");
    let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2]);

    // Seed a REAL pre-#574 (version = 1) StoredSiblingRecoveryOffer into
    // `cgka_welcomes` directly (exact v1 field schema from before #574),
    // simulating an upgrade from 0.26.0-rc.3 with a pending offer on disk.
    let legacy_offer_bytes = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "group_id": gid,
        "request_id": vec![0x44u8; 32],
        "coordinator_slot": slot(1),
        "key_package_ref": vec![0xaa; 32],
        "local_state_token": vec![0xbbu8; 32],
        "expires_at": future_expiry(),
        "welcome": vec![0xcc; 64],
    }))
    .unwrap();
    let legacy_welcome_id = sha256_id(b"legacy-572-pending-offer");
    let legacy_transport = TransportMessage {
        id: legacy_welcome_id.clone(),
        source: cgka_traits::transport::TransportSource(
            cgka_engine::sibling_recovery::SIBLING_RECOVERY_WELCOME_SOURCE.into(),
        ),
        timestamp: Timestamp(now_secs()),
        envelope: cgka_traits::transport::TransportEnvelope::Welcome {
            recipient: bob2.engine.self_id(),
        },
        payload: legacy_offer_bytes,
        causal_deps: vec![],
    };
    let legacy_pending = cgka_traits::welcome::PendingWelcome {
        message_id: legacy_welcome_id.clone(),
        group_id: gid.clone(),
        welcome_bytes: serde_json::to_vec(&legacy_transport).unwrap(),
        rejoin: Some(cgka_traits::welcome::RejoinWelcome {
            epoch: EpochId(1),
            content_id: sha256_id(b"legacy-content"),
            welcomer: bob1.engine.self_id(),
            local_state_token: vec![0xbb; 32],
        }),
        reinit_deferred: None,
    };
    bob2.storage.put_welcome(&legacy_pending).unwrap();

    // Close and reopen bob2's encrypted database.
    drop(bob2);
    bob2_storage.close().unwrap();

    let reopened_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &key).unwrap();
    let mut reopened_bob2 = device_with_storage(b"bob", reopened_storage.clone());
    reopened_bob2.engine.hydrate_all_stored_groups().unwrap();
    reopened_bob2
        .engine
        .set_device_tag_group(Some(device_gid.clone()))
        .unwrap();

    // Zero quarantined groups!
    assert!(
        reopened_bob2.engine.quarantined_groups().is_empty(),
        "pre-#574 stored sibling recovery offer must NEVER quarantine the group"
    );
    // `retire_expired_sibling_recovery_offers` cleanly retires the incompatible v1 offer!
    let retired = reopened_bob2
        .engine
        .retire_expired_sibling_recovery_offers()
        .unwrap();
    assert_eq!(retired, vec![gid.clone()]);
    assert!(
        reopened_bob2.storage.list_welcomes().unwrap().is_empty(),
        "incompatible v1 stored offer must be retired cleanly on reopen"
    );
    // Attempting to peel a raw legacy v1 payload directly fails closed.
    assert!(
        reopened_bob2
            .engine
            .peel_stored_sibling_recovery_welcome(&legacy_transport)
            .is_err()
    );
    // Active chat remains healthy and usable!
    let msg = send_app_msg(&mut reopened_bob2, &gid, "still healthy after upgrade");
    assert_eq!(
        alice.engine.ingest(msg.clone()).unwrap(),
        IngestOutcome::Processed
    );
    assert_eq!(bob1.engine.ingest(msg).unwrap(), IngestOutcome::Processed);

    drop(reopened_bob2);
    reopened_storage.close().unwrap();
}

#[test]
fn maybe_delete_unused_sibling_recovery_signer_covers_delete_and_all_preserve_guards() {
    use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn};
    use tls_codec::Deserialize as _;

    let extract_sig_key = |kp: &KeyPackage| -> (Vec<u8>, openmls_traits::types::SignatureScheme) {
        let msg = MlsMessageIn::tls_deserialize_exact(kp.bytes()).unwrap();
        let MlsMessageBodyIn::KeyPackage(kp_in) = msg.extract() else {
            panic!("expected key package");
        };
        let crypto = openmls_rust_crypto::OpenMlsRustCrypto::default();
        let validated = kp_in
            .validate(crypto.crypto(), openmls::prelude::ProtocolVersion::Mls10)
            .unwrap();
        (
            validated.leaf_node().signature_key().as_slice().to_vec(),
            validated.ciphersuite().signature_algorithm(),
        )
    };
    let signer_exists = |dev: &Device,
                         pub_key: &[u8],
                         scheme: openmls_traits::types::SignatureScheme|
     -> bool {
        openmls_basic_credential::SignatureKeyPair::read(dev.storage.mls_storage(), pub_key, scheme)
            .is_some()
    };

    let coord_slot = slot(1);
    let req_slot = slot(2);

    // 1. Unreferenced `retain_signer = false` grant discarded -> fresh signing
    //    keypair MUST actually be deleted from OpenMLS storage.
    {
        let (_alice, _bob1, mut bob2, gid, _device_gid) = two_sibling_chat(true, false);
        let (kp_fresh, kp_fresh_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, false)
            .unwrap();
        let (fresh_pk, scheme) = extract_sig_key(&kp_fresh);
        assert!(
            signer_exists(&bob2, &fresh_pk, scheme),
            "fresh signer must exist right after issuing grant"
        );
        assert!(
            bob2.engine
                .abandon_sibling_recovery_key_package(&gid, &kp_fresh_ref)
                .unwrap()
        );
        assert!(
            !signer_exists(&bob2, &fresh_pk, scheme),
            "unreferenced fresh signing keypair must be deleted when its grant is discarded"
        );
    }

    // 2. Join with `retain_signer = false` (chat now owns non-device signer
    //    `K_fresh`), then test ALL remaining preserve guards:
    //    - Guard 3 (live group own leaf): discarding a `retain_signer = true`
    //      grant for `K_fresh` preserves `K_fresh` even though it is NOT the
    //      device's persistent signer binding (step 1).
    //    - Guard 2 (other issued private KeyPackage): after forgetting the
    //      chat while two `retain_signer = true` grants share `K_fresh`,
    //      discarding the first preserves `K_fresh`; discarding the last
    //      deletes `K_fresh` unless a stored bundle (Guard 4) holds it!
    //    - Guard 4 (stored KeyPackage bundle): `fresh_group_recovery_key_package`
    //      persists a non-private bundle referencing `K_fresh`, so even after
    //      forgetting the chat and discarding every private grant, `K_fresh`
    //      stays preserved!
    {
        let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
        let roster = current_roster(&bob1, &device_gid);
        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);

        let exp = future_expiry();
        let req_id = [0xa1; 32];
        let (SiblingRecoveryMessage::Probe(probe), tok, _) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp_fresh, kp_fresh_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, false)
            .unwrap();
        let (fresh_pk, scheme) = extract_sig_key(&kp_fresh);
        let grant_msg = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &tok,
                &kp_fresh,
                SiblingRecoveryGrantOptions::default(),
            )
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = grant_msg else {
            panic!("expected grant");
        };
        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                corroborated_by_other_account,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected GroupEvolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &commit, &gid);
        let (_, rw) = take_owed_recovery_welcome(&bob1, &gid);
        let expected = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            requester_slot: req_slot,
            local_state_token: tok,
            old_device_key_hash: probe.old_device_key_hash,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_fresh_ref,
            expires_at: exp,
            corroborated_by_other_account,
            allow_auto_install: true,
        };
        assert!(matches!(
            bob2.engine
                .join_sibling_recovery_welcome(
                    &sha256_id(b"guard-test-rw"),
                    coord_slot,
                    &rw,
                    &expected,
                    None,
                    None,
                )
                .unwrap(),
            SiblingRecoveryJoinOutcome::Installed { .. }
        ));
        // Chat now uses non-device signer `fresh_pk`.
        assert_eq!(
            load_group(&bob2, &gid)
                .own_leaf_node()
                .unwrap()
                .signature_key()
                .as_slice(),
            fresh_pk.as_slice()
        );

        // Issue two retained-signer grants sharing `fresh_pk`.
        let (_kp_r1, ref_r1) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let (_kp_r2, ref_r2) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();

        // Guard 3 + Guard 2: abandoning ref_r1 preserves `fresh_pk` and chat still signs.
        assert!(
            bob2.engine
                .abandon_sibling_recovery_key_package(&gid, &ref_r1)
                .unwrap()
        );
        assert!(signer_exists(&bob2, &fresh_pk, scheme));
        let msg = send_app_msg(&mut bob2, &gid, "fresh signer still signs");
        assert_eq!(alice.engine.ingest(msg).unwrap(), IngestOutcome::Processed);

        // Now issue a third retained-signer grant (`ref_r3`) AND a stored
        // recovery bundle (Guard 4) via `fresh_group_recovery_key_package`,
        // then test Guard 2 (other issued private KP) vs Guard 4 (stored bundle).
        let (_kp_r3, ref_r3) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let (_recovery_kp, recovery_kp_ref) = bob2
            .engine
            .fresh_group_recovery_key_package(&gid, future_expiry())
            .unwrap()
            .expect("custom-signer chat must emit group recovery KeyPackage");

        // Remove the live group row from storage (without deleting the private
        // grants) so Guard 3 (live group own leaf) no longer holds!
        bob2.storage.delete_group(&gid).unwrap();
        // Abandon `ref_r2`: Guard 2 (`ref_r3`) + `recovery_kp` preserve `fresh_pk`.
        assert!(
            bob2.engine
                .abandon_sibling_recovery_key_package(&gid, &ref_r2)
                .unwrap()
        );
        assert!(signer_exists(&bob2, &fresh_pk, scheme));

        // Remove ONLY the `IssuedPrivateKeyPackage` metadata row for
        // `recovery_kp_ref` while leaving its OpenMLS `KeyPackageBundle` in
        // storage so Guard 4 (stored OpenMLS KeyPackageBundle) is isolated!
        bob2.storage
            .delete_issued_private_key_package(&recovery_kp_ref)
            .unwrap();

        // Abandon `ref_r3` (the LAST private grant): Guard 4 (stored OpenMLS
        // KeyPackage bundle) STILL preserves `fresh_pk`!
        assert!(
            bob2.engine
                .abandon_sibling_recovery_key_package(&gid, &ref_r3)
                .unwrap()
        );
        assert!(
            signer_exists(&bob2, &fresh_pk, scheme),
            "Guard 4 (stored KeyPackage bundle) must preserve fresh_pk after all private grants are discarded"
        );
    }

    // 3. Guard 2 alone (no live group, no stored recovery bundle): discarding
    //    the first of two private grants preserves `K_fresh`; discarding the
    //    second deletes `K_fresh`.
    {
        let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
        let roster = current_roster(&bob1, &device_gid);
        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);
        let exp = future_expiry();
        let req_id = [0xa2; 32];
        let (SiblingRecoveryMessage::Probe(probe), tok, _) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp_fresh, kp_fresh_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, false)
            .unwrap();
        let (fresh_pk, scheme) = extract_sig_key(&kp_fresh);
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &tok,
                &kp_fresh,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected GroupEvolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &commit, &gid);
        let (_, rw) = take_owed_recovery_welcome(&bob1, &gid);
        let expected = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            requester_slot: req_slot,
            local_state_token: tok,
            old_device_key_hash: probe.old_device_key_hash,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_fresh_ref,
            expires_at: exp,
            corroborated_by_other_account,
            allow_auto_install: true,
        };
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"guard2-only-rw"),
                coord_slot,
                &rw,
                &expected,
                None,
                None,
            )
            .unwrap();

        let (_kp_a, ref_a) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let (_kp_b, ref_b) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        // Remove the live group row from storage so only the two issued private grants reference `fresh_pk`.
        bob2.storage.delete_group(&gid).unwrap();
        assert!(
            bob2.engine
                .abandon_sibling_recovery_key_package(&gid, &ref_a)
                .unwrap()
        );
        assert!(
            signer_exists(&bob2, &fresh_pk, scheme),
            "Guard 2 (second issued private grant) must keep fresh_pk alive"
        );
        assert!(
            bob2.engine
                .abandon_sibling_recovery_key_package(&gid, &ref_b)
                .unwrap()
        );
        assert!(
            !signer_exists(&bob2, &fresh_pk, scheme),
            "once group and last private grant are gone, unreferenced fresh_pk must be deleted"
        );
    }
}

#[test]
fn fresh_signer_sibling_recovery_followed_by_unrecoverable_inbox_recovery_succeeds() {
    use cgka_traits::group_recovery::{
        GroupMemberRecovery, GroupRecoveryBody, GroupRecoveryMessage,
    };

    let dir = tempfile::tempdir().unwrap();
    let bob2_path = dir.path().join("bob2-fresh-inbox.sqlite");
    let key = SqlCipherKey::raw([0x88; 32]);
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

    // Default-signer chat returns `None` from `fresh_group_recovery_key_package`.
    assert!(
        bob2.engine
            .fresh_group_recovery_key_package(&gid, future_expiry())
            .unwrap()
            .is_none()
    );

    // Step 1: Perform a `retain_signer = false` sibling recovery join so bob2
    // now uses a fresh per-group signing key distinct from its default device signer.
    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);
    let exp = future_expiry();
    let req_id = [0xa3; 32];
    let (SiblingRecoveryMessage::Probe(probe), tok, _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp_fresh, kp_fresh_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, false)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &tok,
            &kp_fresh,
            SiblingRecoveryGrantOptions::default(),
        )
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
            probe.tip,
            corroborated_by_other_account,
            &grant,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: commit,
        pending,
        ..
    } = *staged
    else {
        panic!("expected GroupEvolution");
    };
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &commit, &gid);
    let (_, rw) = take_owed_recovery_welcome(&bob1, &gid);
    let expected = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        requester_slot: req_slot,
        local_state_token: tok,
        old_device_key_hash: probe.old_device_key_hash,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_fresh_ref,
        expires_at: exp,
        corroborated_by_other_account,
        allow_auto_install: true,
    };
    assert!(matches!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"inbox-fallback-step1"),
                coord_slot,
                &rw,
                &expected,
                None,
                None,
            )
            .unwrap(),
        SiblingRecoveryJoinOutcome::Installed { .. }
    ));

    // Step 2: Transition bob2 to `Unrecoverable` on `gid` across a restart,
    // then execute the `#2672` NIP-59 account-inbox recovery handshake with
    // admin `alice` using `fresh_group_recovery_key_package`!
    let mut rec = bob2.storage.get_group(&gid).unwrap();
    rec.unrecoverable = true;
    bob2.storage.put_group_keeping_roster(&rec).unwrap();
    drop(bob2);
    bob2_storage.close().unwrap();

    let reopened_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &key).unwrap();
    let mut bob2 = device_with_storage(b"bob", reopened_storage.clone());
    bob2.engine.hydrate_all_stored_groups().unwrap();
    bob2.engine
        .set_device_tag_group(Some(device_gid.clone()))
        .unwrap();
    let bob2_device_key_hash: [u8; 32] = sha2::Sha256::digest(
        load_group(&bob2, &gid)
            .own_leaf_node()
            .unwrap()
            .signature_key()
            .as_slice(),
    )
    .into();
    let source = alice
        .engine
        .group_recovery_source(&gid, &bob2.engine.self_id(), &bob2_device_key_hash)
        .unwrap();

    let inbox_req_id = [0xa4; 32];
    let inbox_exp = future_expiry();
    let (recovery_kp, recovery_kp_ref) = bob2
        .engine
        .fresh_group_recovery_key_package(&gid, inbox_exp)
        .unwrap()
        .expect("custom-signer chat must issue a custom-signer #2672 recovery KeyPackage");
    assert!(
        recovery_kp.source.is_none(),
        "unpublished custom-signer recovery KeyPackage must not fabricate KeyPackageSource"
    );
    assert!(
        bob2.storage
            .issued_private_key_package(&recovery_kp_ref)
            .unwrap()
            .is_some_and(|rec| matches!(
                rec.kind,
                PrivateKeyPackageKind::AccountInboxRecovery { ref group_id } if group_id == &gid
            )),
        "custom-signer recovery KeyPackage must be durably tracked in PrivateKeyPackageStorage"
    );
    let grant_message = GroupRecoveryMessage {
        group_id: gid.clone(),
        request_id: inbox_req_id,
        expires_at: inbox_exp,
        body: GroupRecoveryBody::Grant {
            source: source.clone(),
            key_package: recovery_kp.clone(),
            device_signature: Vec::new(),
        },
    };
    let sig = bob2
        .engine
        .sign_group_recovery(&gid, &alice.engine.self_id(), &grant_message)
        .expect("sign_group_recovery must succeed with fresh-signer recovery KeyPackage");

    let SendResult::GroupEvolution {
        msg: inbox_commit,
        welcomes,
        pending: inbox_pending,
        ..
    } = alice
        .engine
        .send(SendIntent::RecoverMembers {
            group_id: gid.clone(),
            members: vec![GroupMemberRecovery {
                member: bob2.engine.self_id(),
                source,
                key_package: recovery_kp.clone(),
                request_id: inbox_req_id,
                expires_at: inbox_exp,
                device_signature: sig,
            }],
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution from #2672 RecoverMembers");
    };
    alice.engine.confirm_published(inbox_pending).unwrap();
    assert_accepted(&mut bob1, &inbox_commit, &gid);

    let outbound_welcome = welcomes
        .into_iter()
        .find(|w| w.recipient == bob2.engine.self_id())
        .expect("welcome addressed to bob2");
    let meta = outbound_welcome
        .metadata
        .as_ref()
        .expect("unpublished recovery Welcome must carry explicit i-tag metadata");
    assert!(
        meta.key_package_event_id.as_slice().is_empty(),
        "unpublished custom-signer recovery Welcome must not carry a fabricated event id"
    );
    assert_eq!(
        meta.key_package_ref.as_deref(),
        Some(recovery_kp_ref.as_slice()),
        "unpublished custom-signer recovery Welcome must name the KeyPackageRef via i-tag metadata"
    );
    let welcome_msg = TransportMessage {
        id: sha256_id(b"inbox-fallback-welcome"),
        source: cgka_traits::transport::TransportSource("inbox".into()),
        timestamp: Timestamp(now_secs()),
        envelope: cgka_traits::transport::TransportEnvelope::Welcome {
            recipient: bob2.engine.self_id(),
        },
        payload: outbound_welcome.payload.ciphertext.clone(),
        causal_deps: vec![],
    };
    let peeled = cgka_traits::ingest::PeeledMessage {
        id: welcome_msg.id.clone(),
        group_id: None,
        sender: Some(alice.engine.self_id()),
        content: cgka_traits::ingest::PeeledContent::Welcome {
            bytes: outbound_welcome.payload.ciphertext,
            created_at: Some(Timestamp(now_secs())),
            key_package_event_id: None,
            key_package_ref: Some(recovery_kp_ref.clone()),
            ratchet_tree_reference: None,
            pq_welcome: None,
        },
        origin: welcome_msg.clone(),
    };
    // Delayed Welcome survival: advancing past `inbox_exp` and running
    // `discard_private_key_packages`, AND issuing a replacement
    // `AccountInboxRecovery` KeyPackage on retry, must NOT discard the
    // already-committed `recovery_kp_ref` before its MLS KeyPackage lifetime!
    let discarded_at_request_expiry = bob2
        .engine
        .discard_private_key_packages(inbox_exp.saturating_add(10), None)
        .unwrap();
    assert_eq!(
        discarded_at_request_expiry, 0,
        "passing grant expires_at must not sweep an AccountInboxRecovery KeyPackage before its MLS lifetime"
    );
    let (_retry_kp, retry_kp_ref) = bob2
        .engine
        .fresh_group_recovery_key_package(&gid, inbox_exp.saturating_add(600))
        .unwrap()
        .expect("re-issuing AccountInboxRecovery KeyPackage must succeed");
    assert_ne!(retry_kp_ref, recovery_kp_ref);
    assert!(
        bob2.storage
            .issued_private_key_package(&recovery_kp_ref)
            .unwrap()
            .is_some(),
        "re-issuing an AccountInboxRecovery KeyPackage must not eagerly delete an earlier committed record"
    );
    let retry_not_after = bob2
        .storage
        .issued_private_key_package(&retry_kp_ref)
        .unwrap()
        .expect("retry AccountInboxRecovery record must exist")
        .not_after;

    bob2.engine
        .join_welcome_with_ratchet_tree(welcome_msg, peeled, None)
        .expect("bob2 must join delayed #2672 unpublished i-tag recovery Welcome cleanly");
    assert!(
        bob2.storage
            .issued_private_key_package(&recovery_kp_ref)
            .unwrap()
            .is_none(),
        "joining must consume and delete the AccountInboxRecovery tracking record"
    );
    assert!(!bob2.storage.get_group(&gid).unwrap().unrecoverable);

    // Once the unused retry KeyPackage reaches its MLS `not_after`, expiry
    // sweep cleans up its metadata and 0x8014 wrap key without touching the
    // healed chat's live signing key.
    let swept = bob2
        .engine
        .discard_private_key_packages(retry_not_after.saturating_add(1), None)
        .unwrap();
    assert_eq!(swept, 1);
    assert!(
        bob2.storage
            .issued_private_key_package(&retry_kp_ref)
            .unwrap()
            .is_none()
    );
    assert!(
        cgka_traits::storage::KeyPackageBundleStorage::welcome_wrap_key(
            &bob2.storage,
            &retry_kp_ref,
        )
        .unwrap()
        .is_none()
    );
    let post_msg = send_app_msg(
        &mut bob2,
        &gid,
        "healed via inbox fallback after fresh signer",
    );
    assert_eq!(
        alice.engine.ingest(post_msg).unwrap(),
        IngestOutcome::Processed
    );
    drop(bob2);
    reopened_storage.close().unwrap();
}

#[test]
fn coordinator_refuses_removed_sibling_within_30_days_and_consumed_kp_ref() {
    use cgka_traits::storage::{RosterTagKey, RosterTagKeyStorage as _};

    // 1. 30-day `removed` exclusion recorded in `roster_tag_keys` causes
    //    coordinator to refuse probe even if slot appears in roster!
    {
        let (mut alice, mut bob1, bob2, gid, device_gid) = two_sibling_chat(true, false);
        let roster = current_roster(&bob1, &device_gid);
        let req_slot = slot(2);
        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);

        let exp = future_expiry();
        let (SiblingRecoveryMessage::Probe(probe), _, _) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, [0xa5; 32], exp)
            .unwrap()
        else {
            panic!("expected probe");
        };

        bob1.storage
            .record_roster_tag_keys(
                &device_gid,
                &[RosterTagKey {
                    slot: req_slot,
                    tag_signature_key: vec![0x55; 32],
                    held_as_removed: true,
                }],
                now_secs(),
            )
            .unwrap();
        assert_eq!(
            bob1.engine
                .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
                .unwrap(),
            SiblingRecoveryProbeEvaluation::Ineligible {
                reason: SiblingRecoveryIneligibleReason::NotActiveLeaf,
            },
            "coordinator must refuse probe from a sibling covered by 30-day removed exclusion"
        );
    }

    // 2. Consumed KeyPackage ref: coordinator refuses a second grant reusing
    //    the same `grant.key_package` (even under a fresh `request_id`), AND
    //    requester rejects replaying the `recovery_welcome` for that consumed ref!
    {
        let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
        let roster = current_roster(&bob1, &device_gid);
        let coord_slot = slot(1);
        let req_slot = slot(2);
        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);

        let exp = future_expiry();
        let req_id = [0xa6; 32];
        let (SiblingRecoveryMessage::Probe(probe), tok, _) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected GroupEvolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &commit, &gid);

        let (_, rw) = take_owed_recovery_welcome(&bob1, &gid);
        let expected = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            requester_slot: req_slot,
            local_state_token: tok,
            old_device_key_hash: probe.old_device_key_hash,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_ref,
            expires_at: exp,
            corroborated_by_other_account,
            allow_auto_install: true,
        };
        assert!(matches!(
            bob2.engine
                .join_sibling_recovery_welcome(
                    &sha256_id(b"consumed-kp-first"),
                    coord_slot,
                    &rw,
                    &expected,
                    None,
                    None,
                )
                .unwrap(),
            SiblingRecoveryJoinOutcome::Installed { .. }
        ));

        // Advance bob2's leaf encryption key (SelfUpdate) AND bob1's settled
        // epoch so replaying the already-consumed `kp` does NOT trip the
        // reused-encryption-key guard at `maintenance.rs` — isolating the
        // coordinator's `is_sibling_recovery_kp_ref_consumed` check!
        let su = send_commit(&mut bob2, self_update(&gid), &gid);
        assert_accepted(&mut alice, &su, &gid);
        assert_accepted(&mut bob1, &su, &gid);
        let c_ahead = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c_ahead, &gid);

        let req_id_2 = [0xa7; 32];
        let (SiblingRecoveryMessage::Probe(probe_2), _, old_kh_2) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id_2, exp)
            .unwrap()
        else {
            panic!("expected probe 2");
        };
        // Sign `SiblingRecoveryGrantTBS` directly with bob2's leaf signer so
        // this exercises the coordinator's `is_sibling_recovery_kp_ref_consumed`
        // guard specifically (bob2's leaf encryption key already rotated via
        // `su`, so the reused-encryption-key guard does not mask it).
        let bob2_mls = load_group(&bob2, &gid);
        let bob2_leaf = bob2_mls.own_leaf_node().unwrap();
        let bob2_signer = openmls_basic_credential::SignatureKeyPair::read(
            bob2.storage.mls_storage(),
            bob2_leaf.signature_key().as_slice(),
            bob2_mls.ciphersuite().signature_algorithm(),
        )
        .expect("bob2 leaf signer");
        let tbs_2 = cgka_traits::sibling_recovery::sibling_recovery_grant_tbs(
            &gid,
            &req_id_2,
            exp,
            &coord_slot,
            &old_kh_2,
            &coordinator_key_hash,
            kp.bytes(),
        )
        .unwrap();
        let sig_2 = openmls_traits::signatures::Signer::sign(&bob2_signer, &tbs_2).unwrap();
        let reused_kp_grant = SiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id_2,
            to: coord_slot,
            expires_at: exp,
            old_device_key_hash: old_kh_2,
            coordinator_key_hash,
            key_package: kp.bytes().to_vec(),
            device_signature: sig_2,
        };
        assert!(
            matches!(
                bob1.engine.stage_sibling_recovery_grant(
                    &gid,
                    &roster,
                    req_slot,
                    probe_2.tip,
                    true,
                    &reused_kp_grant,
                    OutboundRatchetTreeMode::Inline,
                ),
                Err(EngineError::GroupRecoverySourceMismatch { .. })
            ),
            "coordinator must refuse a grant reusing an already-consumed key_package_ref even after leaf encryption key rotation"
        );
        // Attempting to join a fresh Welcome carrier referencing the
        // already-consumed `key_package_ref` (distinct digest from the
        // idempotently accepted Welcome) MUST fail closed on requester!
        let SiblingRecoveryMessage::RecoveryWelcome(mut forged_rw) = rw.clone() else {
            panic!("expected recovery welcome");
        };
        forged_rw.request_id = [0xa9; 32];
        // Build a distinct Welcome payload targeting an unrelated KeyPackage
        // while claiming the already-consumed `key_package_ref`.
        let mut stray = chat_device(b"stray-forged");
        let stray_kp = stray.engine.fresh_key_package().unwrap();
        let SendResult::GroupEvolution {
            welcomes: stray_welcomes,
            ..
        } = alice
            .engine
            .send(SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![stray_kp],
                initial_admins: vec![],
            })
            .unwrap()
        else {
            panic!("expected evolution");
        };
        forged_rw.welcome = stray_welcomes[0].payload.ciphertext.clone();
        let (_, replay_token, _) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, [0xa9; 32], exp)
            .unwrap();
        let replay_expected = ExpectedSiblingRecoveryGrant {
            request_id: [0xa9; 32],
            local_state_token: replay_token,
            ..expected
        };
        assert!(
            bob2.engine
                .join_sibling_recovery_welcome(
                    &sha256_id(b"consumed-kp-replay"),
                    coord_slot,
                    &SiblingRecoveryMessage::RecoveryWelcome(forged_rw),
                    &replay_expected,
                    None,
                    None,
                )
                .is_err(),
            "joining a recovery_welcome for an already-consumed key_package_ref must fail"
        );
    }
}

/// Regression test (`codex` review finding): forgetting a group whose leaf
/// (or unused issued recovery KeyPackage) used a fresh per-group signing
/// keypair (`retain_signer = false`) MUST reclaim those unreferenced signers
/// across close/reopen, while preserving shared signers (such as the device's
/// default signer used by other groups).
#[test]
fn forget_group_local_reclaims_unreferenced_fresh_recovery_signer_across_reopen() {
    use storage_sqlite::SqlCipherKey;

    let dir = tempfile::tempdir().unwrap();
    let bob2_path = dir.path().join("bob2-forget-signer.sqlite");
    let key = SqlCipherKey::raw([0x7a; 32]);
    let bob2_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &key).unwrap();
    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        super::device_roster::roster_device(b"bob"),
        device_with_storage(b"bob", bob2_storage.clone()),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = chat_device(b"alice");
    let mut carol = chat_device(b"carol");

    let gid = found_routed_group(&mut alice, &mut [&mut bob1, &mut bob2]);
    let other_kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
    ];
    let other_gid = found_routed_group_with_admins(
        &mut carol,
        other_kps,
        true,
        vec![],
        &mut [&mut bob1, &mut bob2],
    );
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);

    let scheme = load_group(&bob2, &gid).ciphersuite().signature_algorithm();
    let default_pk = load_group(&bob2, &other_gid)
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();

    // Heal `bob2` on `gid` with `retain_signer = false` so `gid` now owns a
    // fresh per-group signing keypair `fresh_leaf_pk` distinct from `default_pk`.
    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);
    let exp = future_expiry();
    let req_id = [0xc1; 32];
    let (SiblingRecoveryMessage::Probe(probe), tok, _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp_fresh, kp_fresh_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, false)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &tok,
            &kp_fresh,
            SiblingRecoveryGrantOptions::default(),
        )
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
            probe.tip,
            corroborated_by_other_account,
            &grant,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: commit,
        pending,
        ..
    } = *staged
    else {
        panic!("expected GroupEvolution");
    };
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &commit, &gid);
    let (_, rw) = take_owed_recovery_welcome(&bob1, &gid);
    let expected = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        requester_slot: req_slot,
        local_state_token: tok,
        old_device_key_hash: probe.old_device_key_hash,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_fresh_ref,
        expires_at: exp,
        corroborated_by_other_account,
        allow_auto_install: true,
    };
    assert!(matches!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"forget-fresh-signer-join"),
                coord_slot,
                &rw,
                &expected,
                None,
                None,
            )
            .unwrap(),
        SiblingRecoveryJoinOutcome::Installed { .. }
    ));
    let fresh_leaf_pk = load_group(&bob2, &gid)
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();
    assert_ne!(fresh_leaf_pk, default_pk);

    // Also issue an UNUSED fresh-signer grant for `gid` so forget must reclaim
    // BOTH the group's own fresh leaf signer AND the unused issued grant's
    // fresh signer!
    let (unused_kp, _unused_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, false)
        .unwrap();
    let unused_grant_pk = {
        use openmls::prelude::tls_codec::Deserialize as _;
        use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider as _};
        let msg = MlsMessageIn::tls_deserialize_exact(unused_kp.bytes()).unwrap();
        let MlsMessageBodyIn::KeyPackage(kp_in) = msg.extract() else {
            panic!("expected key package");
        };
        let crypto = openmls_rust_crypto::OpenMlsRustCrypto::default();
        kp_in
            .validate(crypto.crypto(), openmls::prelude::ProtocolVersion::Mls10)
            .unwrap()
            .leaf_node()
            .signature_key()
            .as_slice()
            .to_vec()
    };
    assert_ne!(unused_grant_pk, fresh_leaf_pk);
    assert_ne!(unused_grant_pk, default_pk);

    assert!(
        openmls_basic_credential::SignatureKeyPair::read(
            bob2.storage.mls_storage(),
            &fresh_leaf_pk,
            scheme,
        )
        .is_some()
    );
    assert!(
        openmls_basic_credential::SignatureKeyPair::read(
            bob2.storage.mls_storage(),
            &unused_grant_pk,
            scheme,
        )
        .is_some()
    );

    let observer = crate::fault_storage::open_observer(&bob2_path, &key);
    let intent_count = || -> i64 {
        observer
            .query_row(
                "SELECT count(*) FROM secure_delete_checkpoint_intents",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };

    // Corrupted-row resilience: an unrelated undecodable row in
    // `cgka_private_key_packages` must make `reclaim_unused_signers` fail safe
    // (return `Ok(())` and preserve keys) rather than blocking `forget_group_local`.
    let pre_candidates = cgka_engine::private_key_packages::collect_group_recovery_signers(
        &bob2.storage,
        std::slice::from_ref(&gid),
    );
    assert_eq!(pre_candidates.len(), 2);
    observer
        .execute(
            "INSERT INTO cgka_private_key_packages (key_package_ref, issued_at, record)
             VALUES (?1, 1, ?2)",
            rusqlite::params![[0xfdu8; 32].as_slice(), b"corrupt-cbor".as_slice()],
        )
        .unwrap();
    cgka_engine::private_key_packages::reclaim_unused_signers(&bob2.storage, &pre_candidates)
        .expect("undecodable issued KP row must fail safe instead of failing signer reclamation");
    assert!(
        openmls_basic_credential::SignatureKeyPair::read(
            bob2.storage.mls_storage(),
            &fresh_leaf_pk,
            scheme,
        )
        .is_some()
    );
    assert!(
        openmls_basic_credential::SignatureKeyPair::read(
            bob2.storage.mls_storage(),
            &unused_grant_pk,
            scheme,
        )
        .is_some()
    );
    observer
        .execute(
            "DELETE FROM cgka_private_key_packages WHERE key_package_ref = ?1",
            rusqlite::params![[0xfdu8; 32].as_slice()],
        )
        .unwrap();

    // Real engine atomicity test: install a SQLite trigger that aborts deletion
    // of the `SignatureKeyPair` row inside `Engine::forget_group_local(&gid)`.
    // Because wipe and signer reclamation share one `with_secure_delete_transaction`,
    // the entire forget rolls back atomically with zero checkpoint intent left.
    observer
        .execute_batch(
            "CREATE TRIGGER refuse_recovery_signer_delete
             BEFORE DELETE ON openmls_values
             WHEN OLD.label = CAST('SignatureKeyPair' AS BLOB)
             BEGIN
                 SELECT RAISE(ABORT, 'injected signer reclaim fault');
             END;",
        )
        .unwrap();
    let forget_err = bob2
        .engine
        .forget_group_local(&gid)
        .expect_err("trigger abort during signer reclamation must fail forget_group_local");
    assert!(
        forget_err
            .to_string()
            .contains("injected signer reclaim fault"),
        "expected injected trigger error, got: {forget_err}"
    );
    assert!(
        !bob2.storage.is_group_forgotten(&gid).unwrap(),
        "failed signer-cleanup transaction must roll back the group wipe atomically"
    );
    assert!(
        bob2.storage.get_group(&gid).is_ok(),
        "group row must survive rolled-back forget so retry still discovers its fresh signer"
    );
    assert!(
        bob2.storage
            .issued_private_key_package(&_unused_ref)
            .unwrap()
            .is_some(),
        "issued private KeyPackage row must survive rolled-back forget"
    );
    assert!(
        openmls_basic_credential::SignatureKeyPair::read(
            bob2.storage.mls_storage(),
            &fresh_leaf_pk,
            scheme,
        )
        .is_some()
    );
    assert!(
        openmls_basic_credential::SignatureKeyPair::read(
            bob2.storage.mls_storage(),
            &unused_grant_pk,
            scheme,
        )
        .is_some()
    );
    assert_eq!(
        intent_count(),
        0,
        "rolled-back forget must leave zero secure_delete_checkpoint_intents rows"
    );

    // Drop trigger, retry real `Engine::forget_group_local(&gid)` -> commits
    // wipe + signer reclamation atomically AND clears the deferred WAL
    // checkpoint intent BEFORE closing storage!
    observer
        .execute_batch("DROP TRIGGER refuse_recovery_signer_delete;")
        .unwrap();
    assert!(bob2.engine.forget_group_local(&gid).unwrap());
    assert_eq!(
        intent_count(),
        0,
        "successful uncontended Engine::forget_group_local must clear secure_delete_checkpoint_intents before close"
    );
    drop(observer);
    drop(bob2);
    bob2_storage.close().unwrap();

    let reopened_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &key).unwrap();
    assert!(
        openmls_basic_credential::SignatureKeyPair::read(
            reopened_storage.mls_storage(),
            &fresh_leaf_pk,
            scheme,
        )
        .is_none(),
        "forgotten group's unreferenced fresh leaf signer must be reclaimed across reopen"
    );
    assert!(
        openmls_basic_credential::SignatureKeyPair::read(
            reopened_storage.mls_storage(),
            &unused_grant_pk,
            scheme,
        )
        .is_none(),
        "forgotten group's unused fresh-signer grant keypair must be reclaimed across reopen"
    );
    assert!(
        openmls_basic_credential::SignatureKeyPair::read(
            reopened_storage.mls_storage(),
            &default_pk,
            scheme,
        )
        .is_some(),
        "shared device default signer must be preserved after forgetting a group"
    );

    // Surviving group still signs cleanly after reopen.
    let mut reopened_bob2 = device_with_storage(b"bob", reopened_storage.clone());
    reopened_bob2.engine.hydrate_all_stored_groups().unwrap();
    let msg = send_app_msg(&mut reopened_bob2, &other_gid, "other chat still signs");
    assert_eq!(carol.engine.ingest(msg).unwrap(), IngestOutcome::Processed);
    drop(reopened_bob2);
    reopened_storage.close().unwrap();
}

// ============================================================================
// Wave 2A (`marmot#574` @ 36b695e6) — Engine Lifecycle Alignment Tests
// ============================================================================

pub(super) fn v4_device_with_storage_and_clock(
    account: &[u8],
    storage: SqliteAccountStorage,
    clock: Arc<AtomicU64>,
) -> Device {
    use cgka_traits::ratchet_tree_reference::{
        RATCHET_TREE_REFERENCE_CAPABILITY, RATCHET_TREE_REFERENCE_FEATURE,
    };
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
        .maintenance_sources(
            Arc::new(AtomicWallClock(clock)),
            Arc::new(cgka_engine::OsEntropy),
        )
        .build()
        .unwrap();
    Device { engine, storage }
}

fn ingest_and_converge(receiver: &mut Device, msg: &TransportMessage, gid: &GroupId) {
    receiver.engine.ingest(msg.clone()).unwrap();
    let _ = receiver
        .engine
        .converge_stored_openmls_messages_at(gid, 1_000_000)
        .unwrap();
}

fn take_owed_recovery_welcome_at(
    coord: &Device,
    gid: &GroupId,
    now: Timestamp,
) -> (OwedSiblingWelcome, SiblingRecoveryMessage) {
    let owed: Vec<_> = coord
        .engine
        .owed_sibling_recovery_welcomes(now)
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

#[test]
fn grant_expires_at_separates_staging_from_kp_not_after_release_and_install() {
    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_slot = slot(1);
    let req_slot = slot(2);

    // Part A: Commit staged BEFORE `grant.expires_at`; `grant.expires_at` elapses
    // before Welcome release and install -> Welcome STILL releases & installs
    // cleanly while `Lifetime.not_after` has not passed!
    {
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_device_with_storage_and_clock(
            b"alice",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        );
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_routed_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![],
            &mut [&mut bob1, &mut bob2],
        );
        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);

        let roster = current_roster(&bob1, &device_gid);
        let req_id = [0xa1; 32];
        let grant_exp = t0 + 60;
        let (SiblingRecoveryMessage::Probe(probe), local_token, old_key_hash) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, grant_exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                grant_exp,
                &local_token,
                &kp,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: corroborated_by_other_account,
                    ..Default::default()
                },
            )
            .unwrap()
        else {
            panic!("expected grant");
        };
        // Stage BEFORE `grant.expires_at`.
        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                corroborated_by_other_account,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };

        // Now advance clock PAST `grant.expires_at` (still well before 30-day `kp_not_after`)!
        clock.store(grant_exp + 300, Ordering::SeqCst);
        assert!(
            !bob1
                .engine
                .staged_sibling_recovery_welcome_expired(
                    &gid,
                    &commit.id,
                    Timestamp(grant_exp + 300),
                )
                .unwrap()
        );
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &commit, &gid);

        let (_owed, rw_msg) =
            take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(grant_exp + 300));
        let expected = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            requester_slot: req_slot,
            local_state_token: local_token,
            old_device_key_hash: old_key_hash,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_ref,
            expires_at: grant_exp,
            corroborated_by_other_account: true,
            allow_auto_install: true,
        };
        assert_eq!(
            bob2.engine
                .join_sibling_recovery_welcome(
                    &sha256_id(b"late-after-grant-exp"),
                    coord_slot,
                    &rw_msg,
                    &expected,
                    None,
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

    // Part B: `Lifetime.not_after` passes BEFORE first publication of a
    // never-attempted Commit with uploaded external blob -> hydration abandons
    // Commit & condemns uploaded blob without publishing!
    {
        clock.store(t0, Ordering::SeqCst);
        let dir = tempfile::tempdir().unwrap();
        let bob1_path = dir.path().join("bob1-exp-before-pub.sqlite");
        let db_key = SqlCipherKey::raw([0x41; 32]);
        let bob1_storage = SqliteAccountStorage::open_encrypted(&bob1_path, &db_key).unwrap();
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_device_with_storage_and_clock(b"bob", bob1_storage.clone(), clock.clone()),
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_device_with_storage_and_clock(
            b"alice",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        );
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_routed_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![],
            &mut [&mut bob1, &mut bob2],
        );
        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);

        let roster = current_roster(&bob1, &device_gid);
        let (SiblingRecoveryMessage::Probe(probe), tok, _) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, [0xa2; 32], t0 + 60)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, _) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                [0xa2; 32],
                t0 + 60,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
            .unwrap()
        else {
            panic!("expected grant");
        };
        let kp_not_after = bob2
            .engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap()
            .kp_not_after;
        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                corroborated_by_other_account,
                &grant,
                OutboundRatchetTreeMode::ExternalReference,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution { msg: commit, .. } = *staged else {
            panic!("expected evolution");
        };
        // Attach uploaded Blossom locator before first publish.
        let blob = bob1
            .storage
            .find_outbound_ratchet_tree_blob_by_commit(&gid, &commit.id)
            .unwrap()
            .expect("outbound blob");
        let locator =
            RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &blob.blob_sha256)
                .unwrap();
        bob1.storage
            .attach_ratchet_tree_blob_locators(&blob.blob_sha256, &[locator], t0)
            .unwrap();

        // Advance clock to `kp_not_after` BEFORE first publication!
        clock.store(kp_not_after, Ordering::SeqCst);
        assert!(
            bob1.engine
                .staged_sibling_recovery_welcome_expired(&gid, &commit.id, Timestamp(kp_not_after))
                .unwrap()
        );
        // Simulate restart/hydration with zero relay exposure: Commit is abandoned
        // and uploaded blob is condemned!
        drop(bob1);
        bob1_storage.close().unwrap();
        let reopened_storage = SqliteAccountStorage::open_encrypted(&bob1_path, &db_key).unwrap();
        let mut reopened =
            v4_device_with_storage_and_clock(b"bob", reopened_storage.clone(), clock.clone());
        reopened.engine.hydrate_all_stored_groups().unwrap();
        assert!(
            reopened
                .engine
                .epoch_state(&gid)
                .is_some_and(|st| st.is_stable()),
            "expired never-attempted recovery Commit must be abandoned on hydrate"
        );
        let blob_after = reopened
            .storage
            .find_outbound_ratchet_tree_blob_by_commit(&gid, &commit.id)
            .unwrap()
            .expect("condemned blob retained for deletion");
        assert_eq!(blob_after.state, OutboundRatchetTreeBlobState::Condemned);
        assert!(
            reopened
                .engine
                .owed_sibling_recovery_welcomes(Timestamp(kp_not_after))
                .unwrap()
                .is_empty()
        );
        drop(reopened);
        reopened_storage.close().unwrap();
    }

    // Part C: `Lifetime.not_after` passes BEFORE releasing `recovery_welcome`
    // (Commit confirmed late after `kp_not_after`) -> MUST NOT release
    // `recovery_welcome` and MUST condemn uploaded blob!
    {
        clock.store(t0, Ordering::SeqCst);
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_device_with_storage_and_clock(
            b"alice",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        );
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_routed_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![],
            &mut [&mut bob1, &mut bob2],
        );
        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);
        let roster = current_roster(&bob1, &device_gid);
        let (SiblingRecoveryMessage::Probe(probe), tok, _) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, [0xa3; 32], t0 + 60)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, _) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                [0xa3; 32],
                t0 + 60,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
            .unwrap()
        else {
            panic!("expected grant");
        };
        let kp_not_after = bob2
            .engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap()
            .kp_not_after;
        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                corroborated_by_other_account,
                &grant,
                OutboundRatchetTreeMode::ExternalReference,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        let blob = bob1
            .storage
            .find_outbound_ratchet_tree_blob_by_commit(&gid, &commit.id)
            .unwrap()
            .expect("outbound blob");
        let locator =
            RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &blob.blob_sha256)
                .unwrap();
        bob1.storage
            .attach_ratchet_tree_blob_locators(&blob.blob_sha256, &[locator], t0)
            .unwrap();

        // Advance clock to `kp_not_after` BEFORE `confirm_published` releases
        // `recovery_welcome`!
        clock.store(kp_not_after, Ordering::SeqCst);
        bob1.engine.confirm_published(pending).unwrap();
        assert!(
            bob1.engine
                .owed_sibling_recovery_welcomes(Timestamp(kp_not_after))
                .unwrap()
                .is_empty(),
            "expired recovery_welcome MUST NOT be released after kp_not_after"
        );
        let blob_after = bob1
            .storage
            .find_outbound_ratchet_tree_blob_by_commit(&gid, &commit.id)
            .unwrap()
            .expect("condemned blob record");
        assert_eq!(blob_after.state, OutboundRatchetTreeBlobState::Condemned);
    }
}

#[test]
fn corroboration_loss_refuses_staging_and_welcome_downgrade_forces_confirmation_on_all_paths() {
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let exp = future_expiry();

    // Part A: Coordinator usable-copy offer reported `corroborated == true`,
    // then branch selection switches to an uncorroborated parent before staging
    // -> `stage_sibling_recovery_grant` returns `CorroborationLost` WITHOUT
    // staging or publishing any Commit!
    {
        let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
        let roster = current_roster(&bob1, &device_gid);
        let (SiblingRecoveryMessage::Probe(probe), tok, _) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, [0xb1; 32], exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        // Alice advances to E+1 -> bob1 ingests -> corroborated_by_other_account == true!
        let alice_c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &alice_c1, &gid);
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        assert!(corroborated_by_other_account);

        let (kp, _) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                [0xb1; 32],
                exp,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: true,
                    ..Default::default()
                },
            )
            .unwrap()
        else {
            panic!("expected grant");
        };

        // Now bob2 (same account!) creates a taller 2-commit own-account-only branch from E!
        // When bob1 ingests bob2's taller branch, bob1 rewinds past Alice's E+1 and switches
        // onto the own-account-only branch (clearing `other_account_activity_epoch`)!
        // Keep bob2's leaf signature key unchanged by using `UpdateGroupData` or a 3rd bob sibling?
        // Actually `self_update` rotates bob2's leaf encryption key, keeping bob2's signature key intact!
        let bob2_c1 = send_commit(&mut bob2, self_update(&gid), &gid);
        let bob2_c2 = send_commit(&mut bob2, self_update(&gid), &gid);
        ingest_and_converge(&mut bob1, &bob2_c1, &gid);
        ingest_and_converge(&mut bob1, &bob2_c2, &gid);
        assert_eq!(
            bob1.engine.epoch(&gid).unwrap(),
            bob2.engine.epoch(&gid).unwrap()
        );
        let epoch_before_stage = bob1.engine.epoch(&gid).unwrap();

        // Offer claimed `offer_corroborated = true`, actual parent has zero other-account
        // activity above `probe.epoch` -> MUST return `CorroborationLost` without staging!
        let stage_res = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                true,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap();
        assert!(
            matches!(stage_res, SiblingRecoveryStageOutcome::CorroborationLost),
            "expected CorroborationLost, got {stage_res:?}"
        );
        assert_eq!(bob1.engine.epoch(&gid).unwrap(), epoch_before_stage);
        assert!(
            bob1.engine
                .epoch_state(&gid)
                .is_some_and(|st| st.is_stable())
        );
    }

    // Part B: `recovery_welcome` corroboration downgrade (`offer = true` ->
    // `welcome = false`) forces fresh explicit confirmation on ALL 3 paths:
    // (1) automatic grant, (2) pre-confirmed grant, (3) Commit-first delivery!
    for path_kind in ["automatic", "pre_confirmed", "commit_first"] {
        let (mut alice, mut bob1, mut bob2, gid, device_gid) = two_sibling_chat(true, false);
        let roster = current_roster(&bob1, &device_gid);
        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);

        let req_id = [0xb2; 32];
        let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        assert!(corroborated_by_other_account);
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: true,
                    user_confirmed: path_kind != "automatic",
                    confirm_supersede_retained_signer: false,
                    ..Default::default()
                },
            )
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
                probe.tip,
                true,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: rec_commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &rec_commit, &gid);

        if path_kind == "commit_first" {
            // Deliver Alice's c1 and bob1's replacement Commit to bob2 BEFORE Welcome!
            assert_accepted(&mut bob2, &c1, &gid);
            ingest_and_converge(&mut bob2, &rec_commit, &gid);
            let active = bob2
                .engine
                .active_sibling_recovery_grant(&gid)
                .unwrap()
                .expect("covered active grant must survive Commit-first removal");
            assert!(active.covered_by_active_commit);
        }

        // Downgrade `corroborated_by_other_account` to `false` on the wire `recovery_welcome`.
        let (_owed, SiblingRecoveryMessage::RecoveryWelcome(mut rw)) =
            take_owed_recovery_welcome(&bob1, &gid)
        else {
            panic!("expected recovery_welcome");
        };
        rw.corroborated_by_other_account = false;
        let downgraded_msg = SiblingRecoveryMessage::RecoveryWelcome(rw);

        let expected = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            requester_slot: req_slot,
            local_state_token: tok,
            old_device_key_hash: old_kh,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_ref,
            expires_at: exp,
            corroborated_by_other_account: true,
            allow_auto_install: true,
        };
        let dg_carrier = sha256_id(format!("downgrade-{path_kind}").as_bytes());
        record_dg_carrier(&bob2, &dg_carrier);
        let outcome = bob2
            .engine
            .join_sibling_recovery_welcome(
                &dg_carrier,
                coord_slot,
                &downgraded_msg,
                &expected,
                None,
                None,
            )
            .unwrap();
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id,
            local_state_token,
            ..
        } = outcome
        else {
            panic!(
                "path {path_kind}: corroboration downgrade MUST require fresh confirmation, got {outcome:?}"
            );
        };
        // Explicit fresh confirmation installs cleanly!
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
        assert_eq!(
            bob2.engine.epoch(&gid).unwrap(),
            bob1.engine.epoch(&gid).unwrap()
        );
    }
}

#[test]
fn deferred_branch_suspends_and_resumes_recovery_welcome_until_terminal_invalidation() {
    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_slot = slot(1);
    let req_slot = slot(2);

    let dir = tempfile::tempdir().unwrap();
    let bob1_path = dir.path().join("bob1-deferred.sqlite");
    let db_key = SqlCipherKey::raw([0x42; 32]);
    let bob1_storage = SqliteAccountStorage::open_encrypted(&bob1_path, &db_key).unwrap();

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_device_with_storage_and_clock(b"bob", bob1_storage.clone(), clock.clone()),
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_device_with_storage_and_clock(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        clock.clone(),
    );
    let mut carol = v4_device_with_storage_and_clock(
        b"carol",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        clock.clone(),
    );
    let kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
        carol.engine.fresh_key_package().unwrap(),
    ];
    let gid = found_routed_group_with_admins(
        &mut alice,
        kps,
        true,
        vec![],
        &mut [&mut bob1, &mut bob2, &mut carol],
    );
    // Advance Alice+bob1+carol together by 1 epoch so bob1 is corroborated.
    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);
    assert_accepted(&mut carol, &c1, &gid);

    let roster = current_roster(&bob1, &device_gid);
    let (SiblingRecoveryMessage::Probe(probe), tok, _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, [0xc1; 32], t0 + 600)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, _) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            [0xc1; 32],
            t0 + 600,
            &tok,
            &kp,
            SiblingRecoveryGrantOptions::default(),
        )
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
            probe.tip,
            corroborated_by_other_account,
            &grant,
            OutboundRatchetTreeMode::ExternalReference,
        )
        .unwrap()
    else {
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: rec_commit,
        pending,
        ..
    } = *staged
    else {
        panic!("expected evolution");
    };
    let blob = bob1
        .storage
        .find_outbound_ratchet_tree_blob_by_commit(&gid, &rec_commit.id)
        .unwrap()
        .expect("outbound blob");
    let locator =
        RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &blob.blob_sha256)
            .unwrap();
    bob1.storage
        .attach_ratchet_tree_blob_locators(&blob.blob_sha256, &[locator], t0)
        .unwrap();
    bob1.engine.confirm_published(pending).unwrap();
    // Deliver rec_commit to carol so carol can later extend bob1's branch!
    assert_accepted(&mut carol, &rec_commit, &gid);

    // Initially `owed_sibling_recovery_welcomes` returns the finalized Welcome.
    let (owed_initial, _) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));

    // Alice creates a taller 2-commit competing branch from c1 (within max_rewind_commits = 5):
    // bob1 rewinds -> `rec_commit` becomes `ConvergenceDeferred`!
    let alice_comp_1 = send_commit(&mut alice, self_update(&gid), &gid);
    let alice_comp_2 = send_commit(&mut alice, self_update(&gid), &gid);
    ingest_and_converge(&mut bob1, &alice_comp_1, &gid);
    ingest_and_converge(&mut bob1, &alice_comp_2, &gid);
    assert_eq!(
        bob1.storage.get_message(&rec_commit.id).unwrap().state,
        cgka_traits::message::MessageState::ConvergenceDeferred
    );
    // Delivery is suspended while deferred, yet row stays `Sent` and blob is NOT condemned!
    assert!(
        bob1.engine
            .owed_sibling_recovery_welcomes(Timestamp(t0 + 10))
            .unwrap()
            .is_empty(),
        "deferred branch MUST suspend releasing recovery_welcome"
    );
    assert_eq!(
        bob1.storage.get_message(&owed_initial.id).unwrap().state,
        cgka_traits::message::MessageState::Sent
    );
    assert_ne!(
        bob1.storage
            .find_outbound_ratchet_tree_blob_by_commit(&gid, &rec_commit.id)
            .unwrap()
            .unwrap()
            .state,
        OutboundRatchetTreeBlobState::Condemned,
        "deferred branch MUST retain uploaded ratchet-tree blob"
    );

    // Restart coordinator across the deferred state -> prepared Welcome & blob survive!
    drop(bob1);
    bob1_storage.close().unwrap();
    let reopened_storage = SqliteAccountStorage::open_encrypted(&bob1_path, &db_key).unwrap();
    let mut bob1 =
        v4_device_with_storage_and_clock(b"bob", reopened_storage.clone(), clock.clone());
    bob1.engine.hydrate_all_stored_groups().unwrap();
    bob1.engine
        .set_device_tag_group(Some(device_gid.clone()))
        .unwrap();
    assert!(
        bob1.engine
            .owed_sibling_recovery_welcomes(Timestamp(t0 + 20))
            .unwrap()
            .is_empty()
    );
    assert_ne!(
        bob1.storage
            .find_outbound_ratchet_tree_blob_by_commit(&gid, &rec_commit.id)
            .unwrap()
            .unwrap()
            .state,
        OutboundRatchetTreeBlobState::Condemned
    );

    // Carol extends `rec_commit`'s branch by 2 commits (height 3 > Alice's height 2) ->
    // convergence reselects `rec_commit` BEFORE `kp_not_after`, resuming delivery!
    let carol_ext_1 = send_commit(&mut carol, self_update(&gid), &gid);
    let carol_ext_2 = send_commit(&mut carol, self_update(&gid), &gid);
    ingest_and_converge(&mut bob1, &carol_ext_1, &gid);
    ingest_and_converge(&mut bob1, &carol_ext_2, &gid);
    assert_eq!(
        bob1.storage.get_message(&rec_commit.id).unwrap().state,
        cgka_traits::message::MessageState::Processed
    );
    let (resumed_owed, _) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0 + 30));
    assert_eq!(resumed_owed.id, owed_initial.id);

    // Now Alice builds a winning branch that pushes `rec_commit` past `max_rewind_commits = 5`
    // (6 more commits -> height 8, anchor moves past rec_commit's source epoch) ->
    // `rec_commit` becomes `EpochInvalidated` (terminally invalidated)!
    for _ in 0..6 {
        let comp = send_commit(&mut alice, self_update(&gid), &gid);
        ingest_and_converge(&mut bob1, &comp, &gid);
    }
    assert_eq!(
        bob1.storage.get_message(&rec_commit.id).unwrap().state,
        cgka_traits::message::MessageState::EpochInvalidated
    );
    // `owed_sibling_recovery_welcomes` permanently retires the row AND condemns the blob!
    assert!(
        bob1.engine
            .owed_sibling_recovery_welcomes(Timestamp(t0 + 40))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        bob1.storage.get_message(&owed_initial.id).unwrap().state,
        cgka_traits::message::MessageState::Failed
    );
    assert_eq!(
        bob1.storage
            .find_outbound_ratchet_tree_blob_by_commit(&gid, &rec_commit.id)
            .unwrap()
            .unwrap()
            .state,
        OutboundRatchetTreeBlobState::Condemned,
        "terminal invalidation MUST condemn uploaded ratchet-tree blob"
    );
    assert!(
        bob1.engine
            .sibling_recovery_welcome_resend_has_ended(&owed_initial.id, Timestamp(t0 + 40))
            .unwrap()
    );

    drop(bob1);
    reopened_storage.close().unwrap();
}

#[test]
fn heartbeat_driven_resend_rearms_recovery_welcome_until_leaf_updates_or_expires() {
    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_slot = slot(1);
    let req_slot = slot(2);

    let dir = tempfile::tempdir().unwrap();
    let bob1_path = dir.path().join("bob1-resend.sqlite");
    let db_key = SqlCipherKey::raw([0x43; 32]);
    let bob1_storage = SqliteAccountStorage::open_encrypted(&bob1_path, &db_key).unwrap();

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_device_with_storage_and_clock(b"bob", bob1_storage.clone(), clock.clone()),
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_device_with_storage_and_clock(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        clock.clone(),
    );
    let kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
    ];
    let gid =
        found_routed_group_with_admins(&mut alice, kps, true, vec![], &mut [&mut bob1, &mut bob2]);
    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);

    let roster = current_roster(&bob1, &device_gid);
    let req_id = [0xd1; 32];
    let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, t0 + 600)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            t0 + 600,
            &tok,
            &kp,
            SiblingRecoveryGrantOptions {
                offer_corroborated: corroborated_by_other_account,
                ..Default::default()
            },
        )
        .unwrap()
    else {
        panic!("expected grant");
    };
    let kp_not_after = bob2
        .engine
        .active_sibling_recovery_grant(&gid)
        .unwrap()
        .unwrap()
        .kp_not_after;
    let SiblingRecoveryStageOutcome::Staged(staged) = bob1
        .engine
        .stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.tip,
            corroborated_by_other_account,
            &grant,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: rec_commit,
        pending,
        ..
    } = *staged
    else {
        panic!("expected evolution");
    };
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &rec_commit, &gid);

    // Initial delivery on carrier_1 (dropped before bob2 sees it!).
    let (owed1, _rw1) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));
    let carrier_1 = b"dg-carrier-1".to_vec();
    assert!(
        bob1.engine
            .carry_sibling_recovery_welcome(&owed1, &carrier_1)
            .unwrap()
    );
    assert!(
        bob1.engine
            .sibling_recovery_welcome_delivered(&owed1.id, &carrier_1)
            .unwrap()
    );
    assert!(
        bob1.engine
            .owed_sibling_recovery_welcomes(Timestamp(t0 + 10))
            .unwrap()
            .is_empty()
    );

    // Restart coordinator and simulate requester heartbeat `>= 600s` later!
    drop(bob1);
    bob1_storage.close().unwrap();
    let reopened_storage = SqliteAccountStorage::open_encrypted(&bob1_path, &db_key).unwrap();
    let mut bob1 =
        v4_device_with_storage_and_clock(b"bob", reopened_storage.clone(), clock.clone());
    bob1.engine.hydrate_all_stored_groups().unwrap();
    bob1.engine
        .set_device_tag_group(Some(device_gid.clone()))
        .unwrap();

    // Before expiry, resend has NOT ended.
    assert!(
        !bob1
            .engine
            .sibling_recovery_welcome_resend_has_ended(&owed1.id, Timestamp(t0 + 600))
            .unwrap()
    );

    // Heartbeat >= 600s later re-arms delivery!
    assert_eq!(
        bob1.engine
            .rearm_sibling_recovery_welcome(&owed1.id, &carrier_1, Timestamp(t0 + 600), &roster)
            .unwrap(),
        cgka_engine::SiblingWelcomeResendOutcome::Rearmed
    );
    let (owed2, rw2) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0 + 600));
    assert_eq!(owed2.id, owed1.id);
    let carrier_2 = b"dg-carrier-2".to_vec();
    assert!(
        bob1.engine
            .carry_sibling_recovery_welcome(&owed2, &carrier_2)
            .unwrap()
    );
    assert!(
        bob1.engine
            .sibling_recovery_welcome_delivered(&owed2.id, &carrier_2)
            .unwrap()
    );

    // Bob2 installs the resent recovery_welcome and performs a post-join self-update!
    let expected = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        requester_slot: req_slot,
        local_state_token: tok,
        old_device_key_hash: old_kh,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref,
        expires_at: t0 + 600,
        corroborated_by_other_account: true,
        allow_auto_install: true,
    };
    assert_eq!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"resend-carrier-2"),
                coord_slot,
                &rw2,
                &expected,
                None,
                None,
            )
            .unwrap(),
        SiblingRecoveryJoinOutcome::Installed {
            group_id: gid.clone()
        }
    );
    let bob2_post_join = send_commit(&mut bob2, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &bob2_post_join, &gid);

    // Once the newly added leaf updates/commits, resend ends!
    assert_eq!(
        bob1.engine
            .rearm_sibling_recovery_welcome(&owed2.id, &carrier_2, Timestamp(t0 + 1200), &roster)
            .unwrap(),
        cgka_engine::SiblingWelcomeResendOutcome::Complete
    );
    // And after `kp_not_after`, `sibling_recovery_welcome_resend_has_ended` returns `true`!
    assert!(
        bob1.engine
            .sibling_recovery_welcome_resend_has_ended(&owed2.id, Timestamp(kp_not_after))
            .unwrap()
    );

    drop(bob1);
    reopened_storage.close().unwrap();
}

#[test]
fn cancellation_retains_private_keys_across_restart_and_requires_fresh_confirmation() {
    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_slot = slot(1);
    let req_slot = slot(2);

    let dir = tempfile::tempdir().unwrap();
    let bob2_path = dir.path().join("bob2-cancel.sqlite");
    let db_key = SqlCipherKey::raw([0x44; 32]);
    let bob2_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &db_key).unwrap();

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
        v4_device_with_storage_and_clock(b"bob", bob2_storage.clone(), clock.clone()),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_device_with_storage_and_clock(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        clock.clone(),
    );
    let kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
    ];
    let gid =
        found_routed_group_with_admins(&mut alice, kps, true, vec![], &mut [&mut bob1, &mut bob2]);
    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);

    let roster = current_roster(&bob1, &device_gid);
    let req_id = [0xe1; 32];
    let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, t0 + 600)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    // Pre-confirmed grant!
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            t0 + 600,
            &tok,
            &kp,
            SiblingRecoveryGrantOptions {
                offer_corroborated: corroborated_by_other_account,
                user_confirmed: true,
                confirm_supersede_retained_signer: false,
                ..Default::default()
            },
        )
        .unwrap()
    else {
        panic!("expected grant");
    };

    // Cancel after sending grant -> marks cancelled & withdraws confirmation
    // WITHOUT deleting private keys while `Lifetime.not_after` has not passed!
    assert!(bob2.engine.cancel_sibling_recovery_grant(&gid).unwrap());
    let cancelled = bob2
        .engine
        .active_sibling_recovery_grant(&gid)
        .unwrap()
        .expect("active grant retained after cancellation");
    assert!(cancelled.cancelled);
    assert!(!cancelled.user_confirmed);
    assert!(
        bob2.storage
            .issued_private_key_package(&kp_ref)
            .unwrap()
            .is_some(),
        "cancellation MUST retain private recovery KP until kp_not_after"
    );

    // Restart requester from encrypted SQLite DB.
    drop(bob2);
    bob2_storage.close().unwrap();
    let reopened_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &db_key).unwrap();
    let mut bob2 =
        v4_device_with_storage_and_clock(b"bob", reopened_storage.clone(), clock.clone());
    bob2.engine.hydrate_all_stored_groups().unwrap();
    bob2.engine
        .set_device_tag_group(Some(device_gid.clone()))
        .unwrap();
    assert!(
        bob2.engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap()
            .cancelled
    );
    assert!(
        bob2.storage
            .issued_private_key_package(&kp_ref)
            .unwrap()
            .is_some()
    );

    // Coordinator still stages & confirms the already-sent grant -> deliver
    // matching Commit + `recovery_welcome` to bob2.
    let SiblingRecoveryStageOutcome::Staged(staged) = bob1
        .engine
        .stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.tip,
            corroborated_by_other_account,
            &grant,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: rec_commit,
        pending,
        ..
    } = *staged
    else {
        panic!("expected evolution");
    };
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &rec_commit, &gid);
    assert_accepted(&mut bob2, &c1, &gid);
    ingest_and_converge(&mut bob2, &rec_commit, &gid);

    let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));
    let expected = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        requester_slot: req_slot,
        local_state_token: tok,
        old_device_key_hash: old_kh,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref,
        expires_at: t0 + 600,
        corroborated_by_other_account: true,
        allow_auto_install: true,
    };
    let cancel_carrier = sha256_id(b"cancelled-welcome");
    record_dg_carrier(&bob2, &cancel_carrier);
    let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
        welcome_id,
        local_state_token,
        ..
    } = bob2
        .engine
        .join_sibling_recovery_welcome(&cancel_carrier, coord_slot, &rw_msg, &expected, None, None)
        .unwrap()
    else {
        panic!("cancelled grant MUST refuse auto-install and return AwaitingConfirmation");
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
    assert_eq!(
        bob2.engine.epoch(&gid).unwrap(),
        bob1.engine.epoch(&gid).unwrap()
    );

    drop(bob2);
    reopened_storage.close().unwrap();
}

#[test]
fn timeout_supersession_and_chained_retained_public_pairs_conformance_case_8() {
    use cgka_traits::sibling_recovery::RetainedSiblingRecoveryPair;

    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_a_slot = slot(1);
    let coord_b_slot = slot(2);
    let req_slot = slot(3);

    // Sub-case 1: A -> B supersession (retained signer requires consent, carries
    // forward A's public pair, deletes A's private KP while preserving shared
    // signer); A's Commit delivered before B -> restart -> reject A's Welcome,
    // preserve B's keys, require fresh explicit confirmation to install B!
    {
        let dir = tempfile::tempdir().unwrap();
        let bob3_path = dir.path().join("bob3-case8-a.sqlite");
        let db_key = SqlCipherKey::raw([0x45; 32]);
        let bob3_storage = SqliteAccountStorage::open_encrypted(&bob3_path, &db_key).unwrap();

        let (mut bob_a, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
            v4_device_with_storage_and_clock(b"bob", bob3_storage.clone(), clock.clone()),
        ]);
        let mut bob_req = rest.pop().unwrap();
        let mut bob_b = rest.pop().unwrap();
        let mut alice = v4_device_with_storage_and_clock(
            b"alice",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        );
        let kps = vec![
            bob_a.engine.fresh_key_package().unwrap(),
            bob_b.engine.fresh_key_package().unwrap(),
            bob_req.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_routed_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![],
            &mut [&mut bob_a, &mut bob_b, &mut bob_req],
        );
        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob_a, &c1, &gid);
        assert_accepted(&mut bob_b, &c1, &gid);

        let roster = current_roster(&bob_a, &device_gid);
        let req_a = [0xf1; 32];
        let exp_a = t0 + 60;
        let (SiblingRecoveryMessage::Probe(probe_a), tok_a, old_kh) = bob_req
            .engine
            .build_sibling_recovery_probe(&gid, req_a, exp_a)
            .unwrap()
        else {
            panic!("expected probe_a");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash: coord_a_kh,
            corroborated_by_other_account: corr_a,
            ..
        } = bob_a
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe_a)
            .unwrap()
        else {
            panic!("expected eligible A");
        };
        let (kp_a, kp_a_ref) = bob_req
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_a_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant_a) = bob_req
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_a_slot,
                coord_a_kh,
                req_a,
                exp_a,
                &tok_a,
                &kp_a,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: corr_a,
                    user_confirmed: true,
                    confirm_supersede_retained_signer: false,
                    ..Default::default()
                },
            )
            .unwrap()
        else {
            panic!("expected grant_a");
        };

        // Coordinator A stages grant A before exp_a (will deliver late).
        let SiblingRecoveryStageOutcome::Staged(staged_a) = bob_a
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe_a.tip,
                corr_a,
                &grant_a,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged A");
        };
        let SendResult::GroupEvolution {
            msg: commit_a,
            pending: pending_a,
            ..
        } = *staged_a
        else {
            panic!("expected evolution A");
        };
        bob_a.engine.confirm_published(pending_a).unwrap();
        let (_owed_a, rw_a) = take_owed_recovery_welcome_at(&bob_a, &gid, Timestamp(t0));

        // Before `exp_a`: signing Grant B is refused (`SiblingRecoveryGrantActive`).
        let req_b = [0xf2; 32];
        let (SiblingRecoveryMessage::Probe(probe_b), tok_b, _) = bob_req
            .engine
            .build_sibling_recovery_probe(&gid, req_b, t0 + 180)
            .unwrap()
        else {
            panic!("expected probe_b");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash: coord_b_kh,
            corroborated_by_other_account: corr_b,
            ..
        } = bob_b
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe_b)
            .unwrap()
        else {
            panic!("expected eligible B");
        };
        let (kp_b, kp_b_ref) = bob_req
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_b_slot, true)
            .unwrap();
        assert!(matches!(
            bob_req.engine.sign_sibling_recovery_grant(
                &gid,
                coord_b_slot,
                coord_b_kh,
                req_b,
                t0 + 180,
                &tok_b,
                &kp_b,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: corr_b,
                    user_confirmed: true,
                    confirm_supersede_retained_signer: true,
                    ..Default::default()
                },
            ),
            Err(EngineError::SiblingRecoveryGrantActive { .. })
        ));

        // Advance clock to `exp_a`: silent supersession of retained-signer grant A
        // MUST fail with `SiblingRecoverySupersessionConfirmationRequired`!
        clock.store(exp_a, Ordering::SeqCst);
        assert!(matches!(
            bob_req.engine.sign_sibling_recovery_grant(
                &gid,
                coord_b_slot,
                coord_b_kh,
                req_b,
                exp_a + 120,
                &tok_b,
                &kp_b,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: corr_b,
                    user_confirmed: true,
                    confirm_supersede_retained_signer: false,
                    ..Default::default()
                },
            ),
            Err(EngineError::SiblingRecoverySupersessionConfirmationRequired { .. })
        ));
        assert_eq!(
            bob_req
                .engine
                .active_sibling_recovery_grant(&gid)
                .unwrap()
                .unwrap()
                .request_id,
            req_a
        );
        assert!(
            bob_req
                .storage
                .issued_private_key_package(&kp_a_ref)
                .unwrap()
                .is_some()
        );

        // With explicit supersession confirmation: B supersedes A, carries
        // forward ONLY A's public pair, deletes A's unused private KP, and
        // preserves the shared chat leaf signer!
        let SiblingRecoveryMessage::Grant(grant_b) = bob_req
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_b_slot,
                coord_b_kh,
                req_b,
                exp_a + 120,
                &tok_b,
                &kp_b,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: corr_b,
                    user_confirmed: true,
                    confirm_supersede_retained_signer: true,
                    ..Default::default()
                },
            )
            .unwrap()
        else {
            panic!("expected grant_b");
        };
        assert!(
            bob_req
                .storage
                .issued_private_key_package(&kp_a_ref)
                .unwrap()
                .is_none(),
            "superseded grant A's unused private KP must be deleted"
        );
        let active_b = bob_req
            .engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap();
        assert_eq!(active_b.request_id, req_b);
        assert_eq!(
            active_b.retained_superseded_pairs,
            vec![RetainedSiblingRecoveryPair {
                coordinator_key_hash: coord_a_kh,
                key_package_ref: kp_a_ref.clone(),
            }]
        );

        // Coordinator B receives commit_a (A's Commit won first!) and then stages
        // B's replacement Commit on top (matching `old_device_key_hash` since A
        // reused the signer!).
        assert_accepted(&mut bob_b, &commit_a, &gid);
        let SiblingRecoveryStageOutcome::Staged(staged_b) = bob_b
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe_b.tip,
                corr_b,
                &grant_b,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged B after A");
        };
        let SendResult::GroupEvolution {
            msg: _commit_b,
            pending: pending_b,
            ..
        } = *staged_b
        else {
            panic!("expected evolution B");
        };
        bob_b.engine.confirm_published(pending_b).unwrap();
        let (_owed_b, rw_b) = take_owed_recovery_welcome_at(&bob_b, &gid, Timestamp(exp_a));

        // Deliver A's Commit BEFORE B to requester -> covered by retained pair!
        assert_accepted(&mut bob_req, &c1, &gid);
        ingest_and_converge(&mut bob_req, &commit_a, &gid);
        assert!(bob_req.storage.get_group(&gid).unwrap().removed);
        let covered_b = bob_req
            .engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .expect("B's active grant MUST be preserved on retained-pair Commit-first removal");
        assert!(covered_b.covered_by_retained_pair);
        assert!(!covered_b.covered_by_active_commit);
        assert!(
            bob_req
                .storage
                .issued_private_key_package(&kp_b_ref)
                .unwrap()
                .is_some()
        );

        // Restart requester from encrypted SQLite DB.
        drop(bob_req);
        bob3_storage.close().unwrap();
        let reopened_storage = SqliteAccountStorage::open_encrypted(&bob3_path, &db_key).unwrap();
        let mut bob_req =
            v4_device_with_storage_and_clock(b"bob", reopened_storage.clone(), clock.clone());
        bob_req.engine.hydrate_all_stored_groups().unwrap();
        bob_req
            .engine
            .set_device_tag_group(Some(device_gid.clone()))
            .unwrap();
        assert!(
            bob_req
                .engine
                .active_sibling_recovery_grant(&gid)
                .unwrap()
                .unwrap()
                .covered_by_retained_pair
        );

        // Deliver superseded A's Welcome -> REJECTED without discarding B's grant/keys!
        let expected_a = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_a,
            requester_slot: req_slot,
            local_state_token: tok_a,
            old_device_key_hash: old_kh,
            coordinator_slot: coord_a_slot,
            coordinator_key_hash: coord_a_kh,
            key_package_ref: kp_a_ref,
            expires_at: exp_a,
            corroborated_by_other_account: true,
            allow_auto_install: true,
        };
        assert!(matches!(
            bob_req.engine.join_sibling_recovery_welcome(
                &sha256_id(b"superseded-welcome-a"),
                coord_a_slot,
                &rw_a,
                &expected_a,
                None,
                None,
            ),
            Err(EngineError::GroupRecoverySourceMismatch { .. })
        ));
        assert!(
            bob_req
                .engine
                .active_sibling_recovery_grant(&gid)
                .unwrap()
                .is_some()
        );
        assert!(
            bob_req
                .storage
                .issued_private_key_package(&kp_b_ref)
                .unwrap()
                .is_some()
        );

        // Deliver active B's Welcome -> MUST require fresh explicit confirmation
        // (even though B was pre-confirmed!) because removal matched retained pair A!
        let expected_b = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_b,
            requester_slot: req_slot,
            local_state_token: tok_b,
            old_device_key_hash: old_kh,
            coordinator_slot: coord_b_slot,
            coordinator_key_hash: coord_b_kh,
            key_package_ref: kp_b_ref,
            expires_at: exp_a + 120,
            corroborated_by_other_account: true,
            allow_auto_install: true,
        };
        let active_b_carrier = sha256_id(b"active-welcome-b");
        record_dg_carrier(&bob_req, &active_b_carrier);
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id,
            local_state_token,
            ..
        } = bob_req
            .engine
            .join_sibling_recovery_welcome(
                &active_b_carrier,
                coord_b_slot,
                &rw_b,
                &expected_b,
                None,
                None,
            )
            .unwrap()
        else {
            panic!("retained-pair Commit-first MUST require fresh explicit confirmation for B");
        };
        let stored = bob_req
            .engine
            .stored_welcome(&welcome_id, &local_state_token)
            .unwrap();
        let peeled = bob_req
            .engine
            .peel_stored_sibling_recovery_welcome(&stored)
            .unwrap()
            .unwrap();
        bob_req
            .engine
            .confirm_group_rejoin(&welcome_id, &local_state_token, peeled)
            .unwrap();
        assert_eq!(
            bob_req.engine.epoch(&gid).unwrap(),
            bob_b.engine.epoch(&gid).unwrap()
        );
        assert!(
            bob_req
                .engine
                .active_sibling_recovery_grant(&gid)
                .unwrap()
                .is_none()
        );
        drop(bob_req);
        reopened_storage.close().unwrap();
    }

    // Sub-case 2: Unrelated removal immediately discards active grant B,
    // clears retained pairs, deletes unused private KP, and rejects both Welcomes!
    {
        clock.store(t0, Ordering::SeqCst);
        let (mut bob_a, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
        ]);
        let mut bob_req = rest.pop().unwrap();
        let mut alice = v4_device_with_storage_and_clock(
            b"alice",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        );
        let kps = vec![
            bob_a.engine.fresh_key_package().unwrap(),
            bob_req.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_routed_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![],
            &mut [&mut bob_a, &mut bob_req],
        );
        let roster = current_roster(&bob_a, &device_gid);
        let req_a = [0xf3; 32];
        let (SiblingRecoveryMessage::Probe(probe_a), tok_a, old_kh) = bob_req
            .engine
            .build_sibling_recovery_probe(&gid, req_a, t0 + 60)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash: coord_a_kh,
            ..
        } = bob_a
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, slot(2), &probe_a)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp_a, kp_a_ref) = bob_req
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_a_slot, true)
            .unwrap();
        let _ = bob_req
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_a_slot,
                coord_a_kh,
                req_a,
                t0 + 60,
                &tok_a,
                &kp_a,
                SiblingRecoveryGrantOptions::default(),
            )
            .unwrap();
        clock.store(t0 + 60, Ordering::SeqCst);
        let (kp_b, kp_b_ref) = bob_req
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_a_slot, true)
            .unwrap();
        let _ = bob_req
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_a_slot,
                coord_a_kh,
                [0xf4; 32],
                t0 + 180,
                &tok_a,
                &kp_b,
                SiblingRecoveryGrantOptions {
                    confirm_supersede_retained_signer: true,
                    ..Default::default()
                },
            )
            .unwrap();

        // Unrelated removal: Alice removes Bob's account completely!
        let unrelated_remove = send_commit(
            &mut alice,
            SendIntent::RemoveMembers {
                group_id: gid.clone(),
                members: vec![bob_req.engine.self_id()],
            },
            &gid,
        );
        ingest_and_converge(&mut bob_req, &unrelated_remove, &gid);
        assert!(bob_req.storage.get_group(&gid).unwrap().removed);
        assert!(
            bob_req
                .engine
                .active_sibling_recovery_grant(&gid)
                .unwrap()
                .is_none(),
            "unrelated removal MUST immediately discard active grant and retained pairs"
        );
        assert!(
            bob_req
                .storage
                .issued_private_key_package(&kp_b_ref)
                .unwrap()
                .is_none(),
            "unrelated removal MUST delete unused private recovery KP"
        );
        let _ = (kp_a_ref, old_kh);
    }

    // Sub-case 3: Chained `A -> B -> C` carrying BOTH pairs across restart +
    // delayed A removal preserving C's keys + SQLite persistence failure atomicity!
    {
        clock.store(t0, Ordering::SeqCst);
        let dir = tempfile::tempdir().unwrap();
        let bob_req_path = dir.path().join("bob-chain-abc.sqlite");
        let db_key = SqlCipherKey::raw([0x46; 32]);
        let bob_req_storage = SqliteAccountStorage::open_encrypted(&bob_req_path, &db_key).unwrap();

        let (mut bob_a, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
            v4_device_with_storage_and_clock(b"bob", bob_req_storage.clone(), clock.clone()),
        ]);
        let mut bob_req = rest.pop().unwrap();
        let mut alice = v4_device_with_storage_and_clock(
            b"alice",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        );
        let kps = vec![
            bob_a.engine.fresh_key_package().unwrap(),
            bob_req.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_routed_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![],
            &mut [&mut bob_a, &mut bob_req],
        );
        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob_a, &c1, &gid);
        let roster = current_roster(&bob_a, &device_gid);

        let (SiblingRecoveryMessage::Probe(probe_a), tok, _) = bob_req
            .engine
            .build_sibling_recovery_probe(&gid, [0xf5; 32], t0 + 60)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash: coord_a_kh,
            corroborated_by_other_account: corr_a,
            ..
        } = bob_a
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, slot(2), &probe_a)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        // Grant A
        let (kp_a, kp_a_ref) = bob_req
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_a_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant_a) = bob_req
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_a_slot,
                coord_a_kh,
                [0xf5; 32],
                t0 + 60,
                &tok,
                &kp_a,
                SiblingRecoveryGrantOptions::default(),
            )
            .unwrap()
        else {
            panic!("expected grant_a");
        };
        // Stage A's Commit now (will be delivered after A -> B -> C + restart!)
        let SiblingRecoveryStageOutcome::Staged(staged_a) = bob_a
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                slot(2),
                probe_a.tip,
                corr_a,
                &grant_a,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged A");
        };
        let SendResult::GroupEvolution {
            msg: commit_a,
            pending: pending_a,
            ..
        } = *staged_a
        else {
            panic!("expected evolution A");
        };
        bob_a.engine.confirm_published(pending_a).unwrap();

        // Timeout -> supersede A -> B
        clock.store(t0 + 60, Ordering::SeqCst);
        let (kp_b, kp_b_ref) = bob_req
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_a_slot, true)
            .unwrap();
        let _ = bob_req
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_a_slot,
                coord_a_kh,
                [0xf6; 32],
                t0 + 120,
                &tok,
                &kp_b,
                SiblingRecoveryGrantOptions {
                    confirm_supersede_retained_signer: true,
                    ..Default::default()
                },
            )
            .unwrap();

        // Timeout -> supersede B -> C
        clock.store(t0 + 120, Ordering::SeqCst);
        let (kp_c, kp_c_ref) = bob_req
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_a_slot, true)
            .unwrap();
        let _ = bob_req
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_a_slot,
                coord_a_kh,
                [0xf7; 32],
                t0 + 180,
                &tok,
                &kp_c,
                SiblingRecoveryGrantOptions {
                    confirm_supersede_retained_signer: true,
                    ..Default::default()
                },
            )
            .unwrap();

        // Restart requester -> BOTH A and B public pairs survive on C!
        drop(bob_req);
        bob_req_storage.close().unwrap();
        let reopened_storage =
            SqliteAccountStorage::open_encrypted(&bob_req_path, &db_key).unwrap();
        let mut bob_req =
            v4_device_with_storage_and_clock(b"bob", reopened_storage.clone(), clock.clone());
        bob_req.engine.hydrate_all_stored_groups().unwrap();
        bob_req
            .engine
            .set_device_tag_group(Some(device_gid.clone()))
            .unwrap();
        let active_c = bob_req
            .engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap();
        assert_eq!(active_c.request_id, [0xf7; 32]);
        assert_eq!(active_c.retained_superseded_pairs.len(), 2);
        assert!(
            active_c
                .retained_superseded_pairs
                .contains(&RetainedSiblingRecoveryPair {
                    coordinator_key_hash: coord_a_kh,
                    key_package_ref: kp_a_ref.clone(),
                })
        );
        assert!(
            active_c
                .retained_superseded_pairs
                .contains(&RetainedSiblingRecoveryPair {
                    coordinator_key_hash: coord_a_kh,
                    key_package_ref: kp_b_ref.clone(),
                })
        );

        // Inject SQLite failure when persisting C -> D supersession: MUST fail
        // atomically keeping C active with BOTH retained pairs and C's KP intact!
        clock.store(t0 + 180, Ordering::SeqCst);
        let (kp_d, kp_d_ref) = bob_req
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_a_slot, true)
            .unwrap();
        let observer = crate::fault_storage::open_observer(&bob_req_path, &db_key);
        observer
            .execute_batch(
                "CREATE TRIGGER fail_grant_supersede
                 BEFORE INSERT ON cgka_sibling_recovery_grants
                 BEGIN
                     SELECT RAISE(ABORT, 'injected pair persistence fault');
                 END;",
            )
            .unwrap();
        let err = bob_req
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_a_slot,
                coord_a_kh,
                [0xf8; 32],
                t0 + 240,
                &tok,
                &kp_d,
                SiblingRecoveryGrantOptions {
                    confirm_supersede_retained_signer: true,
                    ..Default::default()
                },
            )
            .expect_err("pair persistence failure must refuse supersession");
        assert!(err.to_string().contains("injected pair persistence fault"));
        observer
            .execute_batch("DROP TRIGGER fail_grant_supersede;")
            .unwrap();
        drop(observer);
        // C is STILL active with its 2 retained pairs and C's private KP!
        let still_c = bob_req
            .engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap();
        assert_eq!(still_c.request_id, [0xf7; 32]);
        assert_eq!(still_c.retained_superseded_pairs.len(), 2);
        assert!(
            bob_req
                .storage
                .issued_private_key_package(&kp_c_ref)
                .unwrap()
                .is_some()
        );
        let _ = bob_req
            .engine
            .abandon_sibling_recovery_key_package(&gid, &kp_d_ref);

        // Now deliver delayed A's Commit -> matches A's carried-forward pair on C
        // -> preserves C's active grant & private KP!
        assert_accepted(&mut bob_req, &c1, &gid);
        ingest_and_converge(&mut bob_req, &commit_a, &gid);
        let covered_c = bob_req
            .engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .expect("delayed A Commit must preserve C via carried-forward pair");
        assert_eq!(covered_c.request_id, [0xf7; 32]);
        assert!(covered_c.covered_by_retained_pair);
        assert!(
            bob_req
                .storage
                .issued_private_key_package(&kp_c_ref)
                .unwrap()
                .is_some()
        );

        drop(bob_req);
        reopened_storage.close().unwrap();
    }
}

#[test]
fn withdrawn_held_carrier_discards_without_mutating_grant_and_post_install_withdrawal_keeps_join() {
    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_slot = slot(1);
    let req_slot = slot(2);

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_device_with_storage_and_clock(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        clock.clone(),
    );
    let kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
    ];
    let gid =
        found_routed_group_with_admins(&mut alice, kps, true, vec![], &mut [&mut bob1, &mut bob2]);
    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);

    let roster = current_roster(&bob1, &device_gid);
    let req_id = [0xd5; 32];
    let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, t0 + 600)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            t0 + 600,
            &tok,
            &kp,
            SiblingRecoveryGrantOptions {
                offer_corroborated: corroborated_by_other_account,
                ..Default::default()
            },
        )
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
            probe.tip,
            corroborated_by_other_account,
            &grant,
            OutboundRatchetTreeMode::ExternalReference,
        )
        .unwrap()
    else {
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: commit,
        pending,
        ..
    } = *staged
    else {
        panic!("expected evolution");
    };
    let blob = bob1
        .storage
        .find_outbound_ratchet_tree_blob_by_commit(&gid, &commit.id)
        .unwrap()
        .expect("outbound blob");
    let locator =
        RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &blob.blob_sha256)
            .unwrap();
    bob1.storage
        .attach_ratchet_tree_blob_locators(&blob.blob_sha256, &[locator], t0)
        .unwrap();
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &commit, &gid);

    let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));
    let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_msg else {
        panic!("expected recovery_welcome");
    };
    let rt_ref = rw.ratchet_tree.clone().expect("external ratchet tree ref");

    let expected_hold = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        requester_slot: req_slot,
        local_state_token: tok,
        old_device_key_hash: old_kh,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref.clone(),
        expires_at: t0 + 600,
        corroborated_by_other_account: true,
        allow_auto_install: false, // force stored held offer on carrier_1
    };
    let carrier_1_id = sha256_id(b"withdrawn-carrier-1");
    let RatchetTreeFetchInspection::Ready { tree_key, .. } = bob2
        .engine
        .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
            &carrier_1_id,
            coord_slot,
            &rw_msg,
            &expected_hold,
            None,
        )
        .unwrap()
    else {
        panic!("expected Ready");
    };
    let tree_bytes =
        decrypt_and_verify_ratchet_tree_blob(&blob.ciphertext, &rt_ref, &tree_key).unwrap();
    // Hold carrier_1 as an unconsumed offer (simulating held unconsumed delivery).
    let epoch_before = bob2.engine.epoch(&gid).unwrap();
    assert!(matches!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &carrier_1_id,
                coord_slot,
                &rw_msg,
                &expected_hold,
                Some(&tree_bytes),
                None,
            )
            .unwrap(),
        SiblingRecoveryJoinOutcome::AwaitingConfirmation { .. }
    ));

    // Device-group withdrawal discards carrier_1 WITHOUT mutating chat state,
    // `active_grant`, or its private KeyPackage!
    assert!(
        bob2.engine
            .discard_withdrawn_sibling_recovery_welcome_carrier(&carrier_1_id)
            .unwrap()
    );
    assert!(bob2.storage.list_welcomes().unwrap().is_empty());
    assert_eq!(bob2.engine.epoch(&gid).unwrap(), epoch_before);
    assert!(
        bob2.engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .is_some(),
        "withdrawn held carrier MUST NOT discard active_grant"
    );
    assert!(
        bob2.storage
            .issued_private_key_package(&kp_ref)
            .unwrap()
            .is_some(),
        "withdrawn held carrier MUST NOT discard grant.key_package"
    );

    // Fresh resend carrier_2 installs cleanly!
    let expected_install = ExpectedSiblingRecoveryGrant {
        allow_auto_install: true,
        ..expected_hold
    };
    let carrier_2_id = sha256_id(b"fresh-resend-carrier-2");
    assert_eq!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &carrier_2_id,
                coord_slot,
                &rw_msg,
                &expected_install,
                Some(&tree_bytes),
                None,
            )
            .unwrap(),
        SiblingRecoveryJoinOutcome::Installed {
            group_id: gid.clone()
        }
    );
    let installed_epoch = bob2.engine.epoch(&gid).unwrap();
    assert_eq!(installed_epoch, bob1.engine.epoch(&gid).unwrap());

    // Post-install withdrawal of carrier_2 does NOT undo the join!
    assert!(
        !bob2
            .engine
            .discard_withdrawn_sibling_recovery_welcome_carrier(&carrier_2_id)
            .unwrap()
    );
    assert_eq!(bob2.engine.epoch(&gid).unwrap(), installed_epoch);
}

fn encode_admins_v1_for_test(admins: &[[u8; 32]]) -> Vec<u8> {
    let mut sorted = admins.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out = Vec::new();
    cgka_traits::app_components::encode_quic_varint((sorted.len() * 32) as u64, &mut out).unwrap();
    for pk in sorted {
        out.extend_from_slice(&pk);
    }
    out
}

#[test]
fn post_grant_disbanding_leaving_and_reinitializing_three_outcomes_conformance_case_7() {
    use cgka_traits::maintenance::MaintenanceTrigger;
    use cgka_traits::storage::{
        DisbandFailureReason, DisbandRequestStatus, DisbandRequestStorage as _,
        DisbandTombstoneStorage as _, LeaveBlockReason, LeaveRequestStorage as _,
    };

    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_slot = slot(1);
    let req_slot = slot(2);

    // Helper: set up a disband-enabled 0x800d group with Alice + bob1 + bob2,
    // advance Alice+bob1 by 1 commit, and sign a grant on bob2.
    let setup_with_grant = |clock: Arc<AtomicU64>,
                            bob2_path: Option<(&std::path::Path, &SqlCipherKey)>,
                            bob_is_admin: bool,
                            alice_is_admin: bool,
                            retain_signer: bool| {
        let bob2_storage = match bob2_path {
            Some((path, key)) => SqliteAccountStorage::open_encrypted(path, key).unwrap(),
            None => SqliteAccountStorage::in_memory_for_test().unwrap(),
        };
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
            v4_device_with_storage_and_clock(b"bob", bob2_storage.clone(), clock.clone()),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_device_with_storage_and_clock(
            b"alice",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        );
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
        ];
        let admins = if bob_is_admin {
            vec![bob1.engine.self_id()]
        } else {
            vec![]
        };
        let gid = found_routed_group_with_admins(
            &mut alice,
            kps,
            true,
            admins,
            &mut [&mut bob1, &mut bob2],
        );
        if !alice_is_admin && bob_is_admin {
            let bob_pk: [u8; 32] = bob1.engine.self_id().as_slice().try_into().unwrap();
            let only_bob = send_commit(
                &mut alice,
                SendIntent::UpdateAppComponents {
                    group_id: gid.clone(),
                    updates: vec![cgka_traits::app_components::AppComponentData {
                        component_id: cgka_traits::app_components::GROUP_ADMIN_POLICY_COMPONENT_ID,
                        data: encode_admins_v1_for_test(&[bob_pk]),
                    }],
                },
                &gid,
            );
            assert_accepted(&mut bob1, &only_bob, &gid);
            assert_accepted(&mut bob2, &only_bob, &gid);
        }
        // Advance Alice+bob1 by 1 commit so bob1 is ahead and corroborated.
        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);

        let roster = current_roster(&bob1, &device_gid);
        let req_id = [0x71; 32];
        let grant_exp = t0 + 60;
        let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, grant_exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, retain_signer)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                grant_exp,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: corroborated_by_other_account,
                    user_confirmed: true,
                    confirm_supersede_retained_signer: false,
                    ..Default::default()
                },
            )
            .unwrap()
        else {
            panic!("expected grant");
        };
        let expected = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            requester_slot: req_slot,
            local_state_token: tok,
            old_device_key_hash: old_kh,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_ref.clone(),
            expires_at: grant_exp,
            corroborated_by_other_account: true,
            allow_auto_install: true,
        };
        (
            alice,
            bob1,
            bob2,
            bob2_storage,
            gid,
            device_gid,
            roster,
            c1,
            probe,
            grant,
            expected,
            kp,
            kp_ref,
        )
    };

    // Outcome (1): Old leaf still present (no matching removing Commit applied).
    // Discarding grant or letting `grant.expires_at` / `kp_not_after` pass leaves
    // both `Disbanding` and `Leaving` unchanged so old leaf carries them out!
    {
        clock.store(t0, Ordering::SeqCst);
        let (_alice, _bob1, mut bob2, _st, gid, _dg, _roster, _c1, _probe, _grant, _exp, _kp, _kpr) =
            setup_with_grant(clock.clone(), None, true, true, true);
        let _ = bob2
            .engine
            .send(SendIntent::Disband {
                group_id: gid.clone(),
            })
            .unwrap();
        assert!(bob2.engine.disbanding_in_progress(&gid).unwrap());
        assert!(bob2.engine.discard_sibling_recovery_grant(&gid).unwrap());
        assert_eq!(
            bob2.storage.disband_request(&gid).unwrap().unwrap().status,
            DisbandRequestStatus::Pending,
            "Outcome (1): discarding grant while old leaf is intact MUST keep Disbanding pending"
        );
        // Old leaf completes preparing the disband Commit!
        let drained = bob2.engine.advance_convergence(&gid).unwrap();
        assert!(
            drained
                .iter()
                .any(|res| matches!(res, SendResult::GroupEvolution { .. })),
            "old leaf must still carry out Disbanding after grant discard"
        );
    }
    {
        clock.store(t0, Ordering::SeqCst);
        let (_alice, _bob1, mut bob2, _st, gid, _dg, _roster, _c1, _probe, _grant, _exp, _kp, _kpr) =
            setup_with_grant(clock.clone(), None, true, true, true);
        let _ = bob2
            .engine
            .send(SendIntent::StepDownAndLeave {
                group_id: gid.clone(),
            })
            .unwrap();
        assert!(bob2.engine.leave_in_progress(&gid).unwrap());
        let kp_not_after = bob2
            .engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap()
            .kp_not_after;
        clock.store(kp_not_after, Ordering::SeqCst);
        bob2.engine
            .retire_expired_sibling_recovery_offers()
            .unwrap();
        assert!(
            bob2.engine.leave_in_progress(&gid).unwrap(),
            "Outcome (1): grant expiry while old leaf is intact MUST keep Leaving active"
        );
    }

    // Outcome (2a): Commit-first covered removal + restart + `grant.expires_at`
    // elapses + Welcome arrives before `kp_not_after` -> `Disbanding` survives,
    // install preserves gate WITHOUT scheduling `PostJoin` self-update, and new
    // leaf regenerates disband Commit!
    {
        clock.store(t0, Ordering::SeqCst);
        let dir = tempfile::tempdir().unwrap();
        let bob2_path = dir.path().join("bob2-outcome-2a.sqlite");
        let db_key = SqlCipherKey::raw([0x47; 32]);
        let (
            mut alice,
            mut bob1,
            mut bob2,
            bob2_storage,
            gid,
            device_gid,
            roster,
            c1,
            probe,
            grant,
            expected,
            _kp,
            _kpr,
        ) = setup_with_grant(clock.clone(), Some((&bob2_path, &db_key)), true, true, true);

        // Start Disbanding AFTER grant issuance.
        let _ = bob2
            .engine
            .send(SendIntent::Disband {
                group_id: gid.clone(),
            })
            .unwrap();
        assert!(bob2.engine.disbanding_in_progress(&gid).unwrap());

        // Coordinator stages & confirms replacement Commit -> Commit-first to bob2!
        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                true,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: rec_commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &rec_commit, &gid);

        assert_accepted(&mut bob2, &c1, &gid);
        ingest_and_converge(&mut bob2, &rec_commit, &gid);
        assert!(bob2.storage.get_group(&gid).unwrap().removed);
        assert!(
            bob2.engine
                .active_sibling_recovery_grant(&gid)
                .unwrap()
                .unwrap()
                .covered_by_active_commit
        );
        // Drain while covered-removed: Disbanding MUST pause (stay Pending, NOT fail)!
        let _ = bob2.engine.advance_convergence(&gid).unwrap();
        assert_eq!(
            bob2.storage.disband_request(&gid).unwrap().unwrap().status,
            DisbandRequestStatus::Pending
        );

        // Restart bob2 AND advance clock past `grant.expires_at` (still < kp_not_after)!
        clock.store(t0 + 600, Ordering::SeqCst);
        drop(bob2);
        bob2_storage.close().unwrap();
        let reopened_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &db_key).unwrap();
        let mut bob2 =
            v4_device_with_storage_and_clock(b"bob", reopened_storage.clone(), clock.clone());
        bob2.engine.hydrate_all_stored_groups().unwrap();
        bob2.engine
            .set_device_tag_group(Some(device_gid.clone()))
            .unwrap();
        assert_eq!(
            bob2.storage.disband_request(&gid).unwrap().unwrap().status,
            DisbandRequestStatus::Pending,
            "Disbanding gate must survive restart and grant.expires_at while covered"
        );

        // Welcome arrives before `kp_not_after`: because local gates changed
        // post-probe, auto-install returns `AwaitingConfirmation`; fresh
        // explicit confirmation installs cleanly, preserves Disbanding, emits
        // NO PostJoin self-update, and regenerates disband Commit!
        let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0 + 600));
        let o2a_carrier = sha256_id(b"outcome-2a-welcome");
        record_dg_carrier(&bob2, &o2a_carrier);
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id,
            local_state_token,
            ..
        } = bob2
            .engine
            .join_sibling_recovery_welcome(&o2a_carrier, coord_slot, &rw_msg, &expected, None, None)
            .unwrap()
        else {
            panic!(
                "post-grant Disbanding gate changes probe baseline -> must require fresh confirmation"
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
        assert!(bob2.engine.disbanding_in_progress(&gid).unwrap());
        let post_join_obs: Vec<_> = bob2
            .storage
            .maintenance_storage()
            .unwrap()
            .list_maintenance_obligations()
            .unwrap()
            .into_iter()
            .filter(|ob| ob.group_id == gid && ob.trigger == MaintenanceTrigger::PostJoin)
            .collect();
        assert!(
            post_join_obs.is_empty(),
            "Outcome (2): MUST NOT schedule PostJoin self-update while Disbanding gate is active"
        );
        let drained = bob2.engine.advance_convergence(&gid).unwrap();
        assert!(
            drained
                .iter()
                .any(|res| matches!(res, SendResult::GroupEvolution { .. })),
            "new leaf must regenerate disband Commit when still active admin"
        );
        drop(bob2);
        reopened_storage.close().unwrap();
    }

    // Outcome (2b): Disbanding after replacement install when NO LONGER admin ->
    // fails with `DisbandFailureReason::NoLongerAdmin`!
    {
        clock.store(t0, Ordering::SeqCst);
        let (
            mut alice,
            mut bob1,
            mut bob2,
            _st,
            gid,
            _dg,
            roster,
            c1,
            probe,
            grant,
            expected,
            _kp,
            _kpr,
        ) = setup_with_grant(clock.clone(), None, true, true, true);
        let _ = bob2
            .engine
            .send(SendIntent::Disband {
                group_id: gid.clone(),
            })
            .unwrap();
        // Alice demotes Bob on canonical branch before bob1 stages replacement!
        let alice_pk: [u8; 32] = alice.engine.self_id().as_slice().try_into().unwrap();
        let demote = send_commit(
            &mut alice,
            SendIntent::UpdateAppComponents {
                group_id: gid.clone(),
                updates: vec![cgka_traits::app_components::AppComponentData {
                    component_id: cgka_traits::app_components::GROUP_ADMIN_POLICY_COMPONENT_ID,
                    data: encode_admins_v1_for_test(&[alice_pk]),
                }],
            },
            &gid,
        );
        assert_accepted(&mut bob1, &demote, &gid);
        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                true,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: rec_commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut bob2, &c1, &gid);
        assert_accepted(&mut bob2, &demote, &gid);
        ingest_and_converge(&mut bob2, &rec_commit, &gid);
        let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));
        let o2b_carrier = sha256_id(b"outcome-2b-welcome");
        record_dg_carrier(&bob2, &o2b_carrier);
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id,
            local_state_token,
            ..
        } = bob2
            .engine
            .join_sibling_recovery_welcome(&o2b_carrier, coord_slot, &rw_msg, &expected, None, None)
            .unwrap()
        else {
            panic!("expected AwaitingConfirmation on post-grant Disbanding gate");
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
        let _ = bob2.engine.advance_convergence(&gid).unwrap();
        assert_eq!(
            bob2.storage.disband_request(&gid).unwrap().unwrap().status,
            DisbandRequestStatus::Failed(DisbandFailureReason::NoLongerAdmin)
        );
    }

    // Outcome (2c): Commit-first covered removal + restart + `grant.expires_at`
    // elapses + Welcome install with active `Leaving` (last-admin block & step-down)!
    {
        clock.store(t0, Ordering::SeqCst);
        let dir = tempfile::tempdir().unwrap();
        let bob2_path = dir.path().join("bob2-outcome-2c.sqlite");
        let db_key = SqlCipherKey::raw([0x48; 32]);
        let (
            mut alice,
            mut bob1,
            mut bob2,
            bob2_storage,
            gid,
            device_gid,
            roster,
            c1,
            probe,
            grant,
            expected,
            _kp,
            _kpr,
        ) = setup_with_grant(clock.clone(), Some((&bob2_path, &db_key)), true, true, true);

        let _ = bob2
            .engine
            .send(SendIntent::StepDownAndLeave {
                group_id: gid.clone(),
            })
            .unwrap();
        assert!(bob2.engine.leave_in_progress(&gid).unwrap());

        // Make Bob the last active admin on canonical branch so after install
        // the repaired Leaving gate hits `LeaveBlockReason::LastActiveAdmin`!
        let bob_pk: [u8; 32] = bob1.engine.self_id().as_slice().try_into().unwrap();
        let only_bob = send_commit(
            &mut alice,
            SendIntent::UpdateAppComponents {
                group_id: gid.clone(),
                updates: vec![cgka_traits::app_components::AppComponentData {
                    component_id: cgka_traits::app_components::GROUP_ADMIN_POLICY_COMPONENT_ID,
                    data: encode_admins_v1_for_test(&[bob_pk]),
                }],
            },
            &gid,
        );
        assert_accepted(&mut bob1, &only_bob, &gid);

        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                true,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: rec_commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut bob2, &c1, &gid);
        assert_accepted(&mut bob2, &only_bob, &gid);
        ingest_and_converge(&mut bob2, &rec_commit, &gid);
        assert!(bob2.storage.get_group(&gid).unwrap().removed);
        assert!(
            bob2.engine.leave_in_progress(&gid).unwrap(),
            "covered removal MUST preserve LeaveRequest"
        );

        // Restart bob2 + advance past `grant.expires_at`!
        clock.store(t0 + 600, Ordering::SeqCst);
        drop(bob2);
        bob2_storage.close().unwrap();
        let reopened_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &db_key).unwrap();
        let mut bob2 =
            v4_device_with_storage_and_clock(b"bob", reopened_storage.clone(), clock.clone());
        bob2.engine.hydrate_all_stored_groups().unwrap();
        bob2.engine
            .set_device_tag_group(Some(device_gid.clone()))
            .unwrap();
        assert!(
            bob2.engine.leave_in_progress(&gid).unwrap(),
            "Leaving gate MUST survive restart while covered-removed"
        );

        let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0 + 600));
        let o2c_carrier = sha256_id(b"outcome-2c-welcome");
        record_dg_carrier(&bob2, &o2c_carrier);
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id,
            local_state_token,
            ..
        } = bob2
            .engine
            .join_sibling_recovery_welcome(&o2c_carrier, coord_slot, &rw_msg, &expected, None, None)
            .unwrap()
        else {
            panic!("expected AwaitingConfirmation on post-grant Leaving gate");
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
        assert!(bob2.engine.leave_in_progress(&gid).unwrap());
        let post_join_obs: Vec<_> = bob2
            .storage
            .maintenance_storage()
            .unwrap()
            .list_maintenance_obligations()
            .unwrap()
            .into_iter()
            .filter(|ob| ob.group_id == gid && ob.trigger == MaintenanceTrigger::PostJoin)
            .collect();
        assert!(
            post_join_obs.is_empty(),
            "Outcome (2): MUST NOT schedule PostJoin self-update while Leaving gate is active"
        );
        let _ = bob2.engine.advance_convergence(&gid).unwrap();
        assert_eq!(
            bob2.storage.leave_request(&gid).unwrap().unwrap().blocked,
            Some(LeaveBlockReason::LastActiveAdmin),
            "repaired Leaving gate must apply ordinary last-admin block rule"
        );
        drop(bob2);
        reopened_storage.close().unwrap();
    }

    // Outcome (3): Commit-first covered removal + grant discard / `kp_not_after`
    // expiry without installation -> `Disbanding` resolves with local typed
    // failure (`NoLongerMember`) and `Leaving` ends cleanly!
    {
        clock.store(t0, Ordering::SeqCst);
        let (_alice, mut bob1, mut bob2, _st, gid, _dg, roster, c1, probe, grant, _exp, _kp, _kpr) =
            setup_with_grant(clock.clone(), None, true, true, true);
        let _ = bob2
            .engine
            .send(SendIntent::Disband {
                group_id: gid.clone(),
            })
            .unwrap();
        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                true,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: rec_commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut bob2, &c1, &gid);
        ingest_and_converge(&mut bob2, &rec_commit, &gid);
        assert!(bob2.engine.discard_sibling_recovery_grant(&gid).unwrap());
        assert_eq!(
            bob2.storage.disband_request(&gid).unwrap().unwrap().status,
            DisbandRequestStatus::Failed(DisbandFailureReason::NoLongerMember)
        );
    }
    {
        clock.store(t0, Ordering::SeqCst);
        let (_alice, mut bob1, mut bob2, _st, gid, _dg, roster, c1, probe, grant, _exp, _kp, _kpr) =
            setup_with_grant(clock.clone(), None, true, true, true);
        let _ = bob2
            .engine
            .send(SendIntent::StepDownAndLeave {
                group_id: gid.clone(),
            })
            .unwrap();
        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                true,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: rec_commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut bob2, &c1, &gid);
        ingest_and_converge(&mut bob2, &rec_commit, &gid);
        let kp_not_after = bob2
            .engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap()
            .kp_not_after;
        clock.store(kp_not_after, Ordering::SeqCst);
        bob2.engine
            .retire_expired_sibling_recovery_offers()
            .unwrap();
        assert!(
            !bob2.engine.leave_in_progress(&gid).unwrap(),
            "Outcome (3): kp_not_after expiry after covered removal must end Leaving"
        );
        assert!(bob2.storage.leave_request(&gid).unwrap().is_none());
    }

    // Post-grant `Reinitializing` gate cleared on competing non-`ReInit` replacement install!
    {
        clock.store(t0, Ordering::SeqCst);
        let (
            mut alice,
            mut bob1,
            mut bob2,
            _st,
            gid,
            _dg,
            roster,
            _c1,
            probe,
            grant,
            expected,
            _kp,
            _kpr,
        ) = setup_with_grant(clock.clone(), None, true, true, true);
        // Put bob2 under a local `Reinitializing` gate AFTER grant issuance.
        let maint = bob2.storage.maintenance_storage().unwrap();
        let mut st = maint.group_maintenance(&gid).unwrap().unwrap_or(
            cgka_traits::maintenance::GroupMaintenanceState {
                group_id: gid.clone(),
                enrolled_at: Some(Timestamp(t0)),
                periodic_enrolled: false,
                last_own_leaf_rotation_at: None,
                next_periodic_rotation_at: None,
                leaf_refresh_due_at: None,
                post_join_history: None,
                reinit_request: None,
                reinit_candidates: Vec::new(),
                reinit_auto_upgrade: None,
            },
        );
        st.reinit_request = Some(cgka_traits::maintenance::ReInitRequest {
            target_ciphersuite: 0x0020,
            new_group_id: GroupId::new(vec![0xaa; 16]),
            primary_creator_signature_key: vec![0xbb; 32],
            staged_offers: Vec::new(),
            last_prepared_epoch: None,
            requested_at_ms: t0 * 1000,
        });
        maint.put_group_maintenance(&st).unwrap();
        assert!(bob2.engine.reinitializing_in_progress(&gid).unwrap());

        let SiblingRecoveryStageOutcome::Staged(staged) = bob1
            .engine
            .stage_sibling_recovery_grant(
                &gid,
                &roster,
                req_slot,
                probe.tip,
                true,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: rec_commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &rec_commit, &gid);
        let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));
        let reinit_carrier = sha256_id(b"clear-reinit-gate");
        record_dg_carrier(&bob2, &reinit_carrier);
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id,
            local_state_token,
            ..
        } = bob2
            .engine
            .join_sibling_recovery_welcome(
                &reinit_carrier,
                coord_slot,
                &rw_msg,
                &expected,
                None,
                None,
            )
            .unwrap()
        else {
            panic!("expected AwaitingConfirmation on post-grant Reinitializing gate");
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
        assert!(
            !bob2.engine.reinitializing_in_progress(&gid).unwrap(),
            "installing competing non-ReInit replacement branch MUST clear Reinitializing"
        );
    }

    // Fresh per-group recovery signer reclamation around `mls_group.delete` in `disband.rs`!
    {
        use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn};
        use tls_codec::Deserialize as _;

        clock.store(t0, Ordering::SeqCst);
        let (
            mut alice,
            _bob1,
            mut bob2,
            _st,
            gid,
            _dg,
            _roster,
            c1,
            _probe,
            _grant,
            _exp,
            kp_fresh,
            kp_fresh_ref,
        ) = setup_with_grant(clock.clone(), None, true, true, false);
        let (fresh_pk, scheme) = match MlsMessageIn::tls_deserialize_exact(kp_fresh.bytes())
            .unwrap()
            .extract()
        {
            MlsMessageBodyIn::KeyPackage(kp_in) => {
                let crypto = openmls_rust_crypto::OpenMlsRustCrypto::default();
                let validated = kp_in
                    .validate(crypto.crypto(), openmls::prelude::ProtocolVersion::Mls10)
                    .unwrap();
                (
                    validated.leaf_node().signature_key().as_slice().to_vec(),
                    validated.ciphersuite().signature_algorithm(),
                )
            }
            _ => panic!("expected key package"),
        };
        assert!(
            openmls_basic_credential::SignatureKeyPair::read(
                bob2.storage.mls_storage(),
                &fresh_pk,
                scheme,
            )
            .is_some()
        );
        // Alice disbands the group; bob2 ingests c1 + disband Commit ->
        // `settle_disband_after_convergence` deletes active grant, recovery KP,
        // and reclaims the unreferenced fresh recovery signer!
        let _ = alice
            .engine
            .send(SendIntent::Disband {
                group_id: gid.clone(),
            })
            .unwrap();
        let disband_commits = alice.engine.advance_convergence(&gid).unwrap();
        let SendResult::GroupEvolution {
            msg: disband_msg,
            pending: dp,
            ..
        } = disband_commits.into_iter().next().unwrap()
        else {
            panic!("expected disband evolution");
        };
        alice.engine.confirm_published(dp).unwrap();
        assert_accepted(&mut bob2, &c1, &gid);
        ingest_and_converge(&mut bob2, &disband_msg, &gid);
        assert!(bob2.storage.disband_tombstone(&gid).unwrap().is_some());
        assert!(
            bob2.engine
                .active_sibling_recovery_grant(&gid)
                .unwrap()
                .is_none()
        );
        assert!(
            bob2.storage
                .issued_private_key_package(&kp_fresh_ref)
                .unwrap()
                .is_none()
        );
        assert!(
            openmls_basic_credential::SignatureKeyPair::read(
                bob2.storage.mls_storage(),
                &fresh_pk,
                scheme,
            )
            .is_none(),
            "disband settlement must reclaim unreferenced fresh recovery signer"
        );
    }
}

#[test]
fn installation_gate_holds_unsettled_and_refuses_terminal_even_with_confirmation() {
    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_slot = slot(1);
    let req_slot = slot(2);

    // Part A: Hold while `PendingPublish` (both initial `join_sibling_recovery_welcome`
    // AND `confirm_group_rejoin` on an already-stored offer!), then succeed once settled!
    {
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_device_with_storage_and_clock(
            b"alice",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        );
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_routed_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![],
            &mut [&mut bob1, &mut bob2],
        );
        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);

        let roster = current_roster(&bob1, &device_gid);
        let req_id = [0x81; 32];
        let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, t0 + 600)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                t0 + 600,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
                &grant,
                OutboundRatchetTreeMode::Inline,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: rec_commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        bob1.engine.confirm_published(pending).unwrap();
        assert_accepted(&mut alice, &rec_commit, &gid);
        let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));

        // Put bob2 into `PendingPublish` by staging an unconfirmed self-update.
        let SendResult::GroupEvolution {
            pending: bob2_pending,
            ..
        } = bob2.engine.send(self_update(&gid)).unwrap()
        else {
            panic!("expected bob2 pending commit");
        };
        let expected = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            requester_slot: req_slot,
            local_state_token: tok,
            old_device_key_hash: old_kh,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_ref.clone(),
            expires_at: t0 + 600,
            corroborated_by_other_account: true,
            allow_auto_install: false,
        };
        assert_eq!(
            bob2.engine
                .join_sibling_recovery_welcome(
                    &sha256_id(b"hold-pending-publish"),
                    coord_slot,
                    &rw_msg,
                    &expected,
                    None,
                    None,
                )
                .unwrap(),
            SiblingRecoveryJoinOutcome::PendingSettlement {
                group_id: gid.clone()
            }
        );
        assert!(
            bob2.storage
                .issued_private_key_package(&kp_ref)
                .unwrap()
                .is_some(),
            "PendingSettlement hold MUST NOT consume grant KP"
        );

        // Settle bob2's pending commit (roll back), store offer via AwaitingConfirmation,
        // then stage another PendingPublish -> `confirm_group_rejoin` MUST ALSO hold!
        bob2.engine.publish_failed(bob2_pending).unwrap();
        let hold_confirm_carrier = sha256_id(b"hold-confirm-test");
        record_dg_carrier(&bob2, &hold_confirm_carrier);
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id,
            local_state_token,
            ..
        } = bob2
            .engine
            .join_sibling_recovery_welcome(
                &hold_confirm_carrier,
                coord_slot,
                &rw_msg,
                &expected,
                None,
                None,
            )
            .unwrap()
        else {
            panic!("expected AwaitingConfirmation");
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
        let SendResult::GroupEvolution {
            pending: bob2_pending_2,
            ..
        } = bob2.engine.send(self_update(&gid)).unwrap()
        else {
            panic!("expected second pending commit");
        };
        assert!(matches!(
            bob2.engine
                .confirm_group_rejoin(&welcome_id, &local_state_token, peeled.clone()),
            Err(EngineError::GroupRecoveryUnsettled { .. })
        ));
        // Confirmation hold MUST NOT retire offer or delete KP!
        assert!(!bob2.storage.list_welcomes().unwrap().is_empty());
        assert!(
            bob2.storage
                .issued_private_key_package(&kp_ref)
                .unwrap()
                .is_some()
        );

        // Settle -> confirmation succeeds cleanly!
        bob2.engine.publish_failed(bob2_pending_2).unwrap();
        bob2.engine
            .confirm_group_rejoin(&welcome_id, &local_state_token, peeled)
            .unwrap();
        assert_eq!(
            bob2.engine.epoch(&gid).unwrap(),
            bob1.engine.epoch(&gid).unwrap()
        );
    }

    // Part B: Refusal on `Disbanded` discards active grant & private KP, and
    // confirmation NEVER bypasses refusal!
    {
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_device_with_storage_and_clock(
            b"alice",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        );
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_routed_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![],
            &mut [&mut bob1, &mut bob2],
        );
        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);

        let roster = current_roster(&bob1, &device_gid);
        let req_id = [0x82; 32];
        let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, t0 + 600)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                t0 + 600,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions::default(),
            )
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
                probe.tip,
                corroborated_by_other_account,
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
        bob1.engine.confirm_published(pending).unwrap();
        let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));

        // Alice disbands -> bob2 settles Disbanded.
        let _ = alice
            .engine
            .send(SendIntent::Disband {
                group_id: gid.clone(),
            })
            .unwrap();
        let SendResult::GroupEvolution {
            msg: disband_msg,
            pending: dp,
            ..
        } = alice
            .engine
            .advance_convergence(&gid)
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
        else {
            panic!("expected disband commit");
        };
        alice.engine.confirm_published(dp).unwrap();
        assert_accepted(&mut bob2, &c1, &gid);
        ingest_and_converge(&mut bob2, &disband_msg, &gid);

        let expected = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            requester_slot: req_slot,
            local_state_token: tok,
            old_device_key_hash: old_kh,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_ref.clone(),
            expires_at: t0 + 600,
            corroborated_by_other_account: true,
            allow_auto_install: true,
        };
        assert!(matches!(
            bob2.engine.join_sibling_recovery_welcome(
                &sha256_id(b"refuse-disbanded"),
                coord_slot,
                &rw_msg,
                &expected,
                None,
                None,
            ),
            Err(EngineError::GroupRecoverySourceMismatch { .. })
        ));
        assert!(
            bob2.engine
                .active_sibling_recovery_grant(&gid)
                .unwrap()
                .is_none()
        );
        assert!(
            bob2.storage
                .issued_private_key_package(&kp_ref)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn sibling_recovery_at_max_leaves_per_account_succeeds_without_sibling_add_full_history() {
    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_slot = slot(1);
    let req_slot = slot(2);

    // Create 2 tagged Bob devices (`bob1` coordinator + `bob2` requester) plus
    // 18 more Bob devices so Bob occupies ALL 20 (`MAX_LEAVES_PER_ACCOUNT`) leaves!
    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut extra_bobs: Vec<Device> = (0..(MAX_LEAVES_PER_ACCOUNT - 2))
        .map(|_| {
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            )
        })
        .collect();
    let mut alice = v4_device_with_storage_and_clock(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        clock.clone(),
    );

    let mut kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
    ];
    for extra in &mut extra_bobs {
        kps.push(extra.engine.fresh_key_package().unwrap());
    }
    let mut joiners: Vec<&mut Device> = vec![&mut bob1, &mut bob2];
    for extra in &mut extra_bobs {
        joiners.push(extra);
    }
    let gid = found_routed_group_with_admins(&mut alice, kps, true, vec![], &mut joiners);

    // Verify Bob has exactly `MAX_LEAVES_PER_ACCOUNT` (20) leaves in the 0x800d chat.
    let bob_id = bob1.engine.self_id();
    let bob_leaves = load_group(&bob1, &gid)
        .members()
        .filter(|m| m.credential.serialized_content() == bob_id.as_slice())
        .count();
    assert_eq!(bob_leaves, MAX_LEAVES_PER_ACCOUNT);

    // Advance Alice + bob1 so bob1 is ahead and corroborated.
    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);

    let roster = current_roster(&bob1, &device_gid);
    let req_id = [0x99; 32];
    let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, t0 + 600)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible at max_leaves_per_account");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            t0 + 600,
            &tok,
            &kp,
            SiblingRecoveryGrantOptions {
                offer_corroborated: corroborated_by_other_account,
                ..Default::default()
            },
        )
        .unwrap()
    else {
        panic!("expected grant");
    };

    // Atomic `Remove(bob2_old) + Add(bob2_new)` MUST succeed at 20 leaves!
    let _ = bob1.engine.drain_events();
    let SiblingRecoveryStageOutcome::Staged(staged) = bob1
        .engine
        .stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.tip,
            corroborated_by_other_account,
            &grant,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("atomic Remove+Add must succeed at max_leaves_per_account (20 leaves)");
    };
    let SendResult::GroupEvolution {
        msg: rec_commit,
        pending,
        ..
    } = *staged
    else {
        panic!("expected evolution");
    };
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &rec_commit, &gid);

    // Must NOT emit `SiblingDevicesAdded` (no mandatory full-history `kind 473`)
    // and must NOT owe an ordinary `kind 461` sibling Welcome!
    assert!(
        bob1.storage
            .sibling_add_storage()
            .unwrap()
            .sibling_adds()
            .unwrap()
            .is_empty(),
        "kind 479 recovery MUST NOT record SiblingAdd / trigger mandatory full-history 473"
    );
    assert!(
        bob1.engine
            .owed_sibling_welcomes(Timestamp(t0))
            .unwrap()
            .is_empty()
    );

    let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));
    let expected = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        requester_slot: req_slot,
        local_state_token: tok,
        old_device_key_hash: old_kh,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref,
        expires_at: t0 + 600,
        corroborated_by_other_account: true,
        allow_auto_install: true,
    };
    assert_eq!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"max-20-leaves-welcome"),
                coord_slot,
                &rw_msg,
                &expected,
                None,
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
    assert_eq!(
        load_group(&bob1, &gid)
            .members()
            .filter(|m| m.credential.serialized_content() == bob_id.as_slice())
            .count(),
        MAX_LEAVES_PER_ACCOUNT
    );
}

#[test]
fn rejoin_offers_and_retirement_preserve_offer_and_keys_on_storage_read_failure() {
    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let dir = tempfile::tempdir().unwrap();
    let bob2_path = dir.path().join("bob2-read-err.sqlite");
    let db_key_bytes = [0x61; 32];
    let db_key = SqlCipherKey::raw(db_key_bytes);
    let bob2_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &db_key).unwrap();

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
        v4_device_with_storage_and_clock(b"bob", bob2_storage.clone(), clock.clone()),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_device_with_storage_and_clock(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        clock.clone(),
    );
    let kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
    ];
    let gid =
        found_routed_group_with_admins(&mut alice, kps, true, vec![], &mut [&mut bob1, &mut bob2]);
    let roster = current_roster(&bob1, &device_gid);

    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);

    let req_id = [0x62; 32];
    let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, t0 + 600)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            t0 + 600,
            &tok,
            &kp,
            SiblingRecoveryGrantOptions {
                offer_corroborated: corroborated_by_other_account,
                ..Default::default()
            },
        )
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
            probe.tip,
            corroborated_by_other_account,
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
    bob1.engine.confirm_published(pending).unwrap();

    let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));
    let expected = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        requester_slot: req_slot,
        local_state_token: tok,
        old_device_key_hash: old_kh,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref.clone(),
        expires_at: t0 + 600,
        corroborated_by_other_account: true,
        allow_auto_install: false,
    };
    let read_err_carrier = sha256_id(b"read-err-offer");
    record_dg_carrier(&bob2, &read_err_carrier);
    let SiblingRecoveryJoinOutcome::AwaitingConfirmation { welcome_id, .. } = bob2
        .engine
        .join_sibling_recovery_welcome(
            &read_err_carrier,
            coord_slot,
            &rw_msg,
            &expected,
            None,
            None,
        )
        .unwrap()
    else {
        panic!("expected AwaitingConfirmation");
    };

    // Inject a read error on `cgka_sibling_recovery_grants` by saving and
    // replacing the `record` blob with undecodable bytes, then verify
    // `rejoin_offers` marks the scan incomplete (`every_offer_read == false`)
    // and `retire_expired_sibling_recovery_offers` preserves BOTH the stored
    // offer and its private KeyPackage!
    let raw = rusqlite::Connection::open(&bob2_path).unwrap();
    raw.pragma_update(None, "key", format!("x'{}'", hex::encode(db_key_bytes)))
        .unwrap();
    let original_blob: Vec<u8> = raw
        .query_row(
            "SELECT record FROM cgka_sibling_recovery_grants WHERE group_id = ?1",
            [gid.as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    raw.execute(
        "UPDATE cgka_sibling_recovery_grants SET record = X'ff00deadbeef' WHERE group_id = ?1",
        [gid.as_slice()],
    )
    .unwrap();

    let stored = bob2.storage.list_welcomes().unwrap();
    let checked = bob2.engine.rejoin_offers(stored);
    assert!(
        !checked.every_offer_read,
        "active-grant storage read failure MUST mark every_offer_read = false"
    );
    assert!(
        bob2.engine
            .retire_expired_sibling_recovery_offers()
            .is_err(),
        "storage read failure MUST propagate error instead of retiring a valid sibling recovery offer"
    );
    assert!(
        bob2.storage
            .list_welcomes()
            .unwrap()
            .iter()
            .any(|w| w.message_id == welcome_id),
        "stored rejoin offer MUST survive transient active-grant read failure"
    );
    assert!(
        bob2.storage
            .list_issued_private_key_packages()
            .unwrap()
            .iter()
            .any(|r| r.key_package_ref == kp_ref),
        "private recovery KeyPackage MUST survive transient active-grant read failure"
    );

    // Restore valid row -> offer is readable and live again.
    raw.execute(
        "UPDATE cgka_sibling_recovery_grants SET record = ?1 WHERE group_id = ?2",
        rusqlite::params![original_blob, gid.as_slice()],
    )
    .unwrap();
    let checked_ok = bob2
        .engine
        .rejoin_offers(bob2.storage.list_welcomes().unwrap());
    assert!(checked_ok.every_offer_read);
    assert_eq!(checked_ok.offers.len(), 1);
}

#[test]
fn pending_settlement_records_matching_welcome_observed_and_refuses_supersession_after_restart() {
    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let dir = tempfile::tempdir().unwrap();
    let bob2_path = dir.path().join("bob2-pending-observed.sqlite");
    let db_key = SqlCipherKey::raw([0x63; 32]);
    let bob2_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &db_key).unwrap();

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
        v4_device_with_storage_and_clock(b"bob", bob2_storage.clone(), clock.clone()),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_device_with_storage_and_clock(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        clock.clone(),
    );
    let kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
    ];
    let gid =
        found_routed_group_with_admins(&mut alice, kps, true, vec![], &mut [&mut bob1, &mut bob2]);
    let roster = current_roster(&bob1, &device_gid);

    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);

    let req_id = [0x64; 32];
    let grant_exp = t0 + 600;
    let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, grant_exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            grant_exp,
            &tok,
            &kp,
            SiblingRecoveryGrantOptions {
                offer_corroborated: corroborated_by_other_account,
                ..Default::default()
            },
        )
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
            probe.tip,
            corroborated_by_other_account,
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
    bob1.engine.confirm_published(pending).unwrap();
    let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));
    let expected = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        requester_slot: req_slot,
        local_state_token: tok,
        old_device_key_hash: old_kh,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref.clone(),
        expires_at: grant_exp,
        corroborated_by_other_account: true,
        allow_auto_install: true,
    };

    // Put requester into `PendingPublish` before the matching Welcome arrives.
    let SendResult::GroupEvolution {
        pending: bob2_pending,
        ..
    } = bob2.engine.send(self_update(&gid)).unwrap()
    else {
        panic!("expected pending evolution");
    };
    assert_eq!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"pending-observed-w1"),
                coord_slot,
                &rw_msg,
                &expected,
                None,
                None,
            )
            .unwrap(),
        SiblingRecoveryJoinOutcome::PendingSettlement {
            group_id: gid.clone()
        }
    );
    assert!(
        bob2.engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap()
            .matching_welcome_observed,
        "PendingSettlement MUST durably record matching_welcome_observed"
    );

    // Roll back the local pending publish, restart requester, and advance
    // past `grant.expires_at`.
    bob2.engine.publish_failed(bob2_pending).unwrap();
    drop(bob2);
    bob2_storage.close().unwrap();
    clock.store(grant_exp + 120, Ordering::SeqCst);
    let reopened_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &db_key).unwrap();
    let mut bob2 =
        v4_device_with_storage_and_clock(b"bob", reopened_storage.clone(), clock.clone());
    bob2.engine.hydrate_all_stored_groups().unwrap();
    bob2.engine
        .set_device_tag_group(Some(device_gid.clone()))
        .unwrap();

    // Timeout supersession MUST be refused because a matching Welcome was
    // already observed (even with `confirm_supersede_retained_signer: true`).
    let (kp2, _) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let supersede_err = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            [0x65; 32],
            grant_exp + 720,
            &tok,
            &kp2,
            SiblingRecoveryGrantOptions {
                offer_corroborated: true,
                user_confirmed: true,
                confirm_supersede_retained_signer: true,
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(
        matches!(
            supersede_err,
            EngineError::SiblingRecoveryGrantActive { .. }
        ),
        "observed matching Welcome via PendingSettlement MUST refuse timeout supersession across restart, got {supersede_err:?}"
    );
    assert!(
        bob2.storage
            .list_issued_private_key_packages()
            .unwrap()
            .iter()
            .any(|r| r.key_package_ref == kp_ref),
        "original private KeyPackage MUST remain intact"
    );

    // Now that the local copy is settled, the matching Welcome installs cleanly.
    assert_eq!(
        bob2.engine
            .join_sibling_recovery_welcome(
                &sha256_id(b"pending-observed-w1"),
                coord_slot,
                &rw_msg,
                &expected,
                None,
                None,
            )
            .unwrap(),
        SiblingRecoveryJoinOutcome::Installed {
            group_id: gid.clone()
        }
    );
}

#[test]
fn device_group_trust_cut_clears_live_in_memory_leaving_gate_without_reopen() {
    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_slot = slot(1);
    let req_slot = slot(2);
    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_device_with_storage_and_clock(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        clock.clone(),
    );
    let kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
    ];
    let gid =
        found_routed_group_with_admins(&mut alice, kps, true, vec![], &mut [&mut bob1, &mut bob2]);
    let roster = current_roster(&bob1, &device_gid);

    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);

    let req_id = [0x66; 32];
    let (SiblingRecoveryMessage::Probe(probe), tok, _old_kh) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, t0 + 600)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, _kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            t0 + 600,
            &tok,
            &kp,
            SiblingRecoveryGrantOptions {
                offer_corroborated: corroborated_by_other_account,
                user_confirmed: true,
                confirm_supersede_retained_signer: false,
                ..Default::default()
            },
        )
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
            probe.tip,
            corroborated_by_other_account,
            &grant,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: rec_commit,
        pending,
        ..
    } = *staged
    else {
        panic!("expected evolution");
    };
    bob1.engine.confirm_published(pending).unwrap();

    // Start Leaving gate on requester, then apply Commit-first covered removal.
    let _ = bob2
        .engine
        .send(SendIntent::StepDownAndLeave {
            group_id: gid.clone(),
        })
        .unwrap();
    assert!(bob2.engine.leave_in_progress(&gid).unwrap());
    assert_accepted(&mut bob2, &c1, &gid);
    assert_accepted(&mut bob2, &rec_commit, &gid);
    assert!(
        bob2.engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap()
            .covered_by_active_commit
    );
    assert!(bob2.engine.leave_in_progress(&gid).unwrap());

    // Device-group trust cut (`retire_sibling_welcome_deliveries`) MUST clear
    // the live in-memory `Leaving` gate immediately WITHOUT reopening the engine!
    bob2.engine.retire_sibling_welcome_deliveries().unwrap();
    assert!(
        bob2.engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .is_none()
    );
    assert!(
        !bob2.engine.leave_in_progress(&gid).unwrap(),
        "device-group trust cut MUST clear live in-memory leaving gate without reopening engine"
    );
    let _ = &mut alice;
}

#[test]
fn expired_sibling_recovery_commit_with_pending_fanout_abandoned_when_unexposed_and_retained_when_possibly_exposed()
 {
    use cgka_traits::engine_state::EpochState;
    use cgka_traits::ratchet_tree_reference::{OutboundRatchetTreeBlobState, RatchetTreeLocator};
    use cgka_traits::storage::{OutboundFanoutStorage as _, RatchetTreeCustodyStorage as _};
    use cgka_traits::transport_adapter::{
        FanoutPendingKind, OutboundFanout, TransportPublishRequest, TransportPublishTarget,
    };

    let t0 = now_secs();
    let coord_slot = slot(1);
    let req_slot = slot(2);

    let run_case = |mark_possibly_exposed: bool| {
        let clock = Arc::new(AtomicU64::new(t0));
        let tmp = tempfile::tempdir().unwrap();
        let coord_path = tmp.path().join("bob1.sqlite");
        let coord_key = SqlCipherKey::raw([0x61; 32]);
        let coord_storage = SqliteAccountStorage::open_encrypted(&coord_path, &coord_key).unwrap();

        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_device_with_storage_and_clock(b"bob", coord_storage.clone(), clock.clone()),
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_device_with_storage_and_clock(
            b"alice",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        );
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_routed_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![],
            &mut [&mut bob1, &mut bob2],
        );
        let roster = current_roster(&bob1, &device_gid);

        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);

        let req_id = [0x81; 32];
        let (SiblingRecoveryMessage::Probe(probe), tok, _old_kh) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, t0 + 600)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, _kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                t0 + 600,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: corroborated_by_other_account,
                    user_confirmed: true,
                    confirm_supersede_retained_signer: false,
                    ..Default::default()
                },
            )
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
                probe.tip,
                corroborated_by_other_account,
                &grant,
                OutboundRatchetTreeMode::ExternalReference,
            )
            .unwrap()
        else {
            panic!("expected staged");
        };
        let SendResult::GroupEvolution {
            msg: commit,
            pending,
            ..
        } = *staged
        else {
            panic!("expected evolution");
        };
        let blob = bob1
            .storage
            .find_outbound_ratchet_tree_blob_by_commit(&gid, &commit.id)
            .unwrap()
            .expect("outbound blob");
        let locator =
            RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &blob.blob_sha256)
                .unwrap();
        bob1.storage
            .attach_ratchet_tree_blob_locators(&blob.blob_sha256, &[locator], t0)
            .unwrap();

        // Persist a durable pending OutboundFanout for the staged Commit.
        let TransportEnvelope::GroupMessage { transport_group_id } = &commit.envelope else {
            panic!("expected group envelope");
        };
        let request = TransportPublishRequest {
            account_id: bob1.engine.self_id(),
            message: commit.clone(),
            target: TransportPublishTarget::Group {
                group_id: gid.clone(),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec!["wss://relay.example".into()],
            },
            required_acks: 1,
        };
        let mut fanout = OutboundFanout::stage_with_post_confirmation_welcomes(
            request,
            Some(pending),
            Some(gid.clone()),
            t0 * 1_000,
            Some(commit.id.clone()),
            Some(FanoutPendingKind::GroupEvolution),
            Vec::new(),
        )
        .unwrap();
        if mark_possibly_exposed {
            fanout.mark_attempt_started_at(0, t0 * 1_000).unwrap();
            assert!(fanout.possible_exposure());
        } else {
            assert!(!fanout.possible_exposure());
        }
        bob1.storage.put_outbound_fanout(&fanout).unwrap();

        // Advance past `Lifetime.not_after` (30d + 60s) and reopen coordinator!
        clock.store(t0 + 30 * 86_400 + 60, Ordering::SeqCst);
        drop(bob1);
        coord_storage.close().unwrap();

        let reopened_storage =
            SqliteAccountStorage::open_encrypted(&coord_path, &coord_key).unwrap();
        let mut reopened =
            v4_device_with_storage_and_clock(b"bob", reopened_storage.clone(), clock.clone());
        reopened.engine.hydrate_all_stored_groups().unwrap();

        if mark_possibly_exposed {
            assert!(
                matches!(
                    reopened.engine.epoch_state(&gid),
                    Some(EpochState::PendingPublish { .. })
                ),
                "possibly-exposed expired sibling-recovery pending fanout MUST be retained on hydrate"
            );
            assert!(
                reopened_storage
                    .outbound_fanout(&commit.id)
                    .unwrap()
                    .is_some(),
                "possibly-exposed pending fanout MUST remain stored"
            );
        } else {
            assert!(
                matches!(
                    reopened.engine.epoch_state(&gid),
                    Some(EpochState::Stable { .. })
                ),
                "never-attempted expired sibling-recovery pending fanout MUST be abandoned on hydrate"
            );
            assert!(
                reopened_storage
                    .outbound_fanout(&commit.id)
                    .unwrap()
                    .is_none(),
                "abandoned expired pending fanout MUST be deleted so drive_outbound_fanout cannot publish it"
            );
            let blob_after = reopened_storage
                .find_outbound_ratchet_tree_blob_by_commit(&gid, &commit.id)
                .unwrap()
                .expect("blob row retained for condemned GC");
            assert_eq!(
                blob_after.state,
                OutboundRatchetTreeBlobState::Condemned,
                "uploaded blob for abandoned expired Commit MUST be condemned"
            );
        }
        drop(reopened);
        reopened_storage.close().unwrap();
    };

    run_case(false);
    run_case(true);
}

#[test]
fn second_convergence_advance_after_covered_removal_preserves_durable_leave_request() {
    covered_removal_settles_the_leave(LeaveBeforeRecovery::Recorded);
}

/// A leave that waits for convergence in the queue was accepted all the same,
/// so the covered removal keeps it too: it follows the copy the recovery
/// installs.
#[test]
fn covered_removal_keeps_a_leave_that_still_waits_in_the_queue() {
    covered_removal_settles_the_leave(LeaveBeforeRecovery::Queued);
}

#[test]
fn covered_removal_keeps_an_admins_queued_step_down_and_leave() {
    covered_removal_settles_the_leave(LeaveBeforeRecovery::QueuedByAdmin);
}

/// The engine refuses an admin's plain `Leave` once it prepares it. Kept as a
/// request it would step the admin down instead, so it ends with the queue.
#[test]
fn covered_removal_never_turns_an_admins_plain_leave_into_a_step_down() {
    covered_removal_settles_the_leave(LeaveBeforeRecovery::PlainQueuedByAdmin);
}

#[derive(Clone, Copy, PartialEq)]
enum LeaveBeforeRecovery {
    Recorded,
    Queued,
    QueuedByAdmin,
    PlainQueuedByAdmin,
}

fn covered_removal_settles_the_leave(leave: LeaveBeforeRecovery) {
    use cgka_traits::storage::LeaveRequestStorage as _;

    let still_queued = leave != LeaveBeforeRecovery::Recorded;
    let as_admin = matches!(
        leave,
        LeaveBeforeRecovery::QueuedByAdmin | LeaveBeforeRecovery::PlainQueuedByAdmin
    );
    let kept = leave != LeaveBeforeRecovery::PlainQueuedByAdmin;

    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_slot = slot(1);
    let req_slot = slot(2);

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_device_with_storage_and_clock(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        clock.clone(),
    );
    let kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
    ];
    let admins = as_admin.then(|| bob1.engine.self_id());
    let gid = found_routed_group_with_admins(
        &mut alice,
        kps,
        true,
        admins.into_iter().collect(),
        &mut [&mut bob1, &mut bob2],
    );
    let roster = current_roster(&bob1, &device_gid);

    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);

    let req_id = [0x82; 32];
    let (SiblingRecoveryMessage::Probe(probe), tok, _old_kh) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, t0 + 600)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, _kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            t0 + 600,
            &tok,
            &kp,
            SiblingRecoveryGrantOptions {
                offer_corroborated: corroborated_by_other_account,
                user_confirmed: true,
                confirm_supersede_retained_signer: false,
                ..Default::default()
            },
        )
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
            probe.tip,
            corroborated_by_other_account,
            &grant,
            OutboundRatchetTreeMode::Inline,
        )
        .unwrap()
    else {
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: rec_commit,
        pending,
        ..
    } = *staged
    else {
        panic!("expected evolution");
    };
    bob1.engine.confirm_published(pending).unwrap();
    assert_accepted(&mut alice, &rec_commit, &gid);

    // Requester starts Leaving gate, then receives Commit-first covered removal.
    if still_queued {
        bob2.engine.ingest(c1.clone()).unwrap();
    }
    if leave == LeaveBeforeRecovery::QueuedByAdmin {
        // An admin's step-down waits only behind an intent queued before it.
        let queued = bob2.engine.send(self_update(&gid)).unwrap();
        assert!(matches!(queued, SendResult::Queued { .. }));
    }
    let group_id = gid.clone();
    let left = bob2
        .engine
        .send(if leave == LeaveBeforeRecovery::PlainQueuedByAdmin {
            SendIntent::Leave { group_id }
        } else {
            SendIntent::StepDownAndLeave { group_id }
        })
        .unwrap();
    assert_eq!(matches!(left, SendResult::Queued { .. }), still_queued);
    assert_eq!(
        bob2.storage.leave_request(&gid).unwrap().is_none(),
        still_queued
    );
    if !still_queued {
        assert_accepted(&mut bob2, &c1, &gid);
    }
    ingest_and_converge(&mut bob2, &rec_commit, &gid);
    assert!(
        bob2.engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap()
            .covered_by_active_commit
    );
    assert_eq!(bob2.storage.leave_request(&gid).unwrap().is_some(), kept);

    // A SECOND convergence advance arrives on the already-removed copy while
    // the covered grant is still live (`prepare_convergence_input_advance` ->
    // `discard_queued_outbound_intents_with_termination`).
    let c2 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c2, &gid);
    let _ = bob2.engine.ingest(c2).unwrap();
    let _ = bob2.engine.advance_convergence(&gid).unwrap();

    assert_eq!(
        bob2.storage.leave_request(&gid).unwrap().is_some(),
        kept,
        "second convergence advance after covered removal MUST preserve durable LeaveRequest while covered grant is live"
    );
    assert_eq!(
        bob2.engine.leave_in_progress(&gid).unwrap(),
        kept,
        "in-memory leaving gate MUST remain active across subsequent convergence advances"
    );
}

#[test]
fn ratchet_tree_inspection_refuse_and_discard_clears_covered_grant_and_unblocks_disbanding() {
    use cgka_traits::ratchet_tree_reference::RatchetTreeLocator;
    use cgka_traits::storage::{
        DisbandFailureReason, DisbandRequestStatus, DisbandRequestStorage as _,
        RatchetTreeCustodyStorage as _,
    };

    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let coord_slot = slot(1);
    let req_slot = slot(2);

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_device_with_storage_and_clock(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        clock.clone(),
    );

    let kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
    ];
    let gid = found_routed_group_with_admins(
        &mut alice,
        kps,
        true,
        vec![bob1.engine.self_id()],
        &mut [&mut bob1, &mut bob2],
    );
    let roster = current_roster(&bob1, &device_gid);

    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);

    let req_id = [0x83; 32];
    let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, t0 + 600)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            t0 + 600,
            &tok,
            &kp,
            SiblingRecoveryGrantOptions {
                offer_corroborated: corroborated_by_other_account,
                user_confirmed: true,
                confirm_supersede_retained_signer: false,
                ..Default::default()
            },
        )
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
            probe.tip,
            corroborated_by_other_account,
            &grant,
            OutboundRatchetTreeMode::ExternalReference,
        )
        .unwrap()
    else {
        panic!("expected staged");
    };
    let SendResult::GroupEvolution {
        msg: rec_commit,
        pending,
        ..
    } = *staged
    else {
        panic!("expected evolution");
    };
    let blob = bob1
        .storage
        .find_outbound_ratchet_tree_blob_by_commit(&gid, &rec_commit.id)
        .unwrap()
        .expect("outbound blob");
    let locator =
        RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &blob.blob_sha256)
            .unwrap();
    bob1.storage
        .attach_ratchet_tree_blob_locators(&blob.blob_sha256, &[locator], t0)
        .unwrap();
    bob1.engine.confirm_published(pending).unwrap();

    let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));
    let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = rw_msg else {
        panic!("expected recovery_welcome");
    };
    let rt_available_until = rw
        .ratchet_tree
        .as_ref()
        .expect("external tree")
        .available_until;

    // Requester starts Disbanding, then receives Commit-first covered removal.
    let _ = bob2
        .engine
        .send(SendIntent::Disband {
            group_id: gid.clone(),
        })
        .unwrap();
    assert_accepted(&mut bob2, &c1, &gid);
    assert_accepted(&mut bob2, &rec_commit, &gid);
    assert!(
        bob2.engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap()
            .covered_by_active_commit
    );
    assert_eq!(
        bob2.storage.disband_request(&gid).unwrap().unwrap().status,
        DisbandRequestStatus::Pending,
        "covered removal must pause Disbanding while grant is live"
    );

    let expected = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        requester_slot: req_slot,
        local_state_token: tok,
        old_device_key_hash: old_kh,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref.clone(),
        expires_at: t0 + 600,
        corroborated_by_other_account,
        allow_auto_install: true,
    };

    // 1. Spoofed / mismatched external-tree Welcome MUST NOT discard live grant!
    let mut spoofed_rw = rw.clone();
    spoofed_rw.request_id = [0xEE; 32];
    let spoofed_expected = ExpectedSiblingRecoveryGrant {
        request_id: [0xEE; 32],
        ..expected.clone()
    };
    assert!(matches!(
        bob2.engine
            .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                &sha256_id(b"spoofed-rt-carrier"),
                coord_slot,
                &SiblingRecoveryMessage::RecoveryWelcome(spoofed_rw),
                &spoofed_expected,
                None,
            )
            .unwrap(),
        RatchetTreeFetchInspection::Rejected(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    assert!(
        bob2.engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .is_some(),
        "unrelated/spoofed Welcome MUST NOT discard active grant"
    );
    assert_eq!(
        bob2.storage.disband_request(&gid).unwrap().unwrap().status,
        DisbandRequestStatus::Pending
    );

    // 2. Advance past `ratchet_tree.available_until` (while still < `kp_not_after`)
    // and inspect the matching Welcome: `RefuseAndDiscard` MUST discard the live
    // grant, delete its unused private KeyPackage, and unblock Disbanding with
    // `NoLongerMember`!
    clock.store(rt_available_until + 10, Ordering::SeqCst);
    assert!(matches!(
        bob2.engine
            .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                &sha256_id(b"expired-rt-carrier"),
                coord_slot,
                &rw_msg,
                &expected,
                None,
            )
            .unwrap(),
        RatchetTreeFetchInspection::Rejected(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    assert!(
        bob2.engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .is_none(),
        "RefuseAndDiscard during ratchet-tree inspection MUST discard live grant"
    );
    assert!(
        bob2.storage
            .issued_private_key_package(&kp_ref)
            .unwrap()
            .is_none(),
        "unused private KeyPackage MUST be deleted on RefuseAndDiscard"
    );
    assert_eq!(
        bob2.storage.disband_request(&gid).unwrap().unwrap().status,
        DisbandRequestStatus::Failed(DisbandFailureReason::NoLongerMember),
        "discarding covered grant on expired external tree inspection MUST unblock Disbanding with NoLongerMember"
    );
}

/// Regression (Wave 2A follow-up a — Conformance Case 8):
/// When a stored `SIBLING_RECOVERY_WELCOME_SOURCE` rejoin offer's device-group
/// carrier message is withdrawn (`MessageState::EpochInvalidated`) and the
/// engine reopens before `discard_withdrawn_sibling_recovery_welcome_carrier`
/// removes the stored offer row:
/// 1. `rejoin_offers` MUST NOT surface the withdrawn offer after reopen;
/// 2. `confirm_group_rejoin` MUST reject it with `InvalidWelcome` WITHOUT
///    discarding `active_grant` or deleting its private KeyPackage;
/// 3. A fresh valid resend carrier for the same `active_grant` MUST still
///    install cleanly!
#[test]
fn withdrawn_offer_carrier_rejected_on_reopen_and_confirm_while_preserving_grant_for_resend() {
    use cgka_traits::MessageState;
    use cgka_traits::storage::{
        MessageStorage as _, PrivateKeyPackageStorage as _, WelcomeStorage as _,
    };

    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let tmp = tempfile::tempdir().unwrap();
    let bob2_path = tmp.path().join("bob2.sqlite");
    let bob2_key = SqlCipherKey::raw([0x77; 32]);
    let bob2_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &bob2_key).unwrap();
    let bob1_storage = SqliteAccountStorage::in_memory_for_test().unwrap();

    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_device_with_storage_and_clock(b"bob", bob1_storage, clock.clone()),
        v4_device_with_storage_and_clock(b"bob", bob2_storage, clock.clone()),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_device_with_storage_and_clock(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        clock.clone(),
    );

    let kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
    ];
    let gid = found_routed_group_with_admins(
        &mut alice,
        kps,
        true,
        vec![bob1.engine.self_id()],
        &mut [&mut bob1, &mut bob2],
    );
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);

    // Advance bob1 past bob2 via Alice (corroborated).
    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);

    let req_id = [0x91; 32];
    let exp = t0 + 600;
    let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &tok,
            &kp,
            SiblingRecoveryGrantOptions {
                offer_corroborated: corroborated_by_other_account,
                user_confirmed: false,
                confirm_supersede_retained_signer: false,
                ..Default::default()
            },
        )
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
            probe.tip,
            corroborated_by_other_account,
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
    bob1.engine.confirm_published(pending).unwrap();
    let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));

    // Persist a `Processed` device-group carrier message record in bob2's storage
    // so `StoredSiblingRecoveryOffer` binds `carrier_message_id = Some(carrier_1)`.
    let carrier_1 = sha256_id(b"dg-carrier-withdrawn-reopen");
    bob2.storage
        .put_message(&cgka_traits::MessageRecord {
            id: carrier_1.clone(),
            group_id: device_gid.clone(),
            epoch: EpochId(1),
            state: MessageState::Processed,
            payload: vec![],
            deferred_peel: None,
        })
        .unwrap();

    let expected_prompt = ExpectedSiblingRecoveryGrant {
        group_id: gid.clone(),
        request_id: req_id,
        requester_slot: req_slot,
        local_state_token: tok,
        old_device_key_hash: old_kh,
        coordinator_slot: coord_slot,
        coordinator_key_hash,
        key_package_ref: kp_ref.clone(),
        expires_at: exp,
        corroborated_by_other_account,
        allow_auto_install: false, // force stored rejoin offer
    };
    let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
        welcome_id,
        local_state_token,
        ..
    } = bob2
        .engine
        .join_sibling_recovery_welcome(
            &carrier_1,
            coord_slot,
            &rw_msg,
            &expected_prompt,
            None,
            Some(Timestamp(t0)),
        )
        .unwrap()
    else {
        panic!("expected AwaitingConfirmation");
    };

    // Peel the stored offer before withdrawal so we can also prove
    // `confirm_group_rejoin` directly rejects it after withdrawal + reopen.
    let pre_withdraw_stored = bob2
        .engine
        .stored_welcome(&welcome_id, &local_state_token)
        .unwrap();
    let peeled_before_withdraw = bob2
        .engine
        .peel_stored_sibling_recovery_welcome(&pre_withdraw_stored)
        .unwrap()
        .expect("peel stored offer before withdrawal");

    // Simulate device-group branch withdrawal marking `carrier_1` as
    // `EpochInvalidated` BEFORE `discard_withdrawn_sibling_recovery_welcome_carrier`
    // deletes the stored offer row, then REOPEN bob2's engine!
    let mut carrier_rec = bob2.storage.get_message(&carrier_1).unwrap();
    carrier_rec.state = MessageState::EpochInvalidated;
    bob2.storage.put_message(&carrier_rec).unwrap();
    drop(bob2);

    let reopened_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &bob2_key).unwrap();
    let mut reopened = v4_device_with_storage_and_clock(b"bob", reopened_storage, clock.clone());
    reopened.engine.hydrate_all_stored_groups().unwrap();
    reopened
        .engine
        .set_device_tag_group(Some(device_gid.clone()))
        .unwrap();

    // 1. `rejoin_offers` MUST NOT surface the withdrawn offer after reopen.
    let raw_welcomes = reopened.storage.list_welcomes().unwrap();
    assert!(
        raw_welcomes.iter().any(|w| w.message_id == welcome_id),
        "stale stored offer row is still in cgka_welcomes before retirement"
    );
    let surfaced = reopened.engine.rejoin_offers(raw_welcomes);
    assert!(surfaced.every_offer_read);
    assert!(
        surfaced.offers.is_empty(),
        "withdrawn carrier offer MUST NOT be surfaced by rejoin_offers after reopen"
    );

    // 2. Attempting to read OR confirm the withdrawn offer MUST fail with
    //    `InvalidWelcome` WITHOUT discarding `active_grant` or its private KeyPackage!
    let stored_err = reopened
        .engine
        .stored_welcome(&welcome_id, &local_state_token)
        .unwrap_err();
    assert!(
        matches!(stored_err, EngineError::InvalidWelcome),
        "withdrawn carrier stored_welcome MUST return InvalidWelcome, got {stored_err:?}"
    );
    let confirm_err = reopened
        .engine
        .confirm_group_rejoin(&welcome_id, &local_state_token, peeled_before_withdraw)
        .unwrap_err();
    assert!(
        matches!(confirm_err, EngineError::InvalidWelcome),
        "withdrawn carrier confirm MUST return InvalidWelcome (preserving grant), got {confirm_err:?}"
    );
    assert!(
        reopened
            .engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .is_some(),
        "rejecting withdrawn offer MUST preserve active_grant for valid resend"
    );
    assert!(
        reopened
            .storage
            .issued_private_key_package(&kp_ref)
            .unwrap()
            .is_some(),
        "rejecting withdrawn offer MUST preserve private KeyPackage for valid resend"
    );

    // 3. Delivering the same `recovery_welcome` on a fresh `Processed` resend
    //    carrier heals cleanly!
    let carrier_2 = sha256_id(b"dg-carrier-valid-resend");
    reopened
        .storage
        .put_message(&cgka_traits::MessageRecord {
            id: carrier_2.clone(),
            group_id: device_gid.clone(),
            epoch: EpochId(2),
            state: MessageState::Processed,
            payload: vec![],
            deferred_peel: None,
        })
        .unwrap();
    let expected_auto = ExpectedSiblingRecoveryGrant {
        allow_auto_install: true,
        ..expected_prompt
    };
    assert!(matches!(
        reopened
            .engine
            .join_sibling_recovery_welcome(
                &carrier_2,
                coord_slot,
                &rw_msg,
                &expected_auto,
                None,
                Some(Timestamp(t0 + 60)),
            )
            .unwrap(),
        SiblingRecoveryJoinOutcome::Installed { .. }
    ));
    assert_eq!(
        reopened.engine.epoch(&gid).unwrap(),
        bob1.engine.epoch(&gid).unwrap(),
        "fresh valid resend carrier MUST heal after withdrawn offer was rejected"
    );
}

/// Regression (Review Round 1 — codex #1 + claude #2 + codex #3):
/// 1. Cancel a live grant while a stored `AwaitingConfirmation` offer exists,
///    withdraw its device-group carrier, reopen, and run
///    `retire_expired_sibling_recovery_offers` directly (skipping app
///    reconciliation): engine sweep MUST distinguish carrier withdrawal from
///    expiry, retire ONLY the delivery wrapper, keep `active_grant` and its
///    private KeyPackage intact, and allow a valid resend carrier to install
///    on fresh confirmation!
/// 2. Legacy v3 stored offers without `carrier_message_id` MUST fail closed in
///    `rejoin_offers` and retire delivery-only in
///    `retire_expired_sibling_recovery_offers` without deleting the private KP.
#[test]
fn cancelled_offer_withdrawn_or_legacy_v3_retires_delivery_only_and_preserves_keys_for_resend() {
    use cgka_traits::MessageState;
    use cgka_traits::storage::{
        MessageStorage as _, PrivateKeyPackageStorage as _, WelcomeStorage as _,
    };

    for legacy_v3_without_carrier in [false, true] {
        let t0 = now_secs();
        let clock = Arc::new(AtomicU64::new(t0));
        let tmp = tempfile::tempdir().unwrap();
        let bob2_path = tmp.path().join("bob2.sqlite");
        let bob2_key = SqlCipherKey::raw([0x79; 32]);
        let bob2_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &bob2_key).unwrap();
        let bob1_storage = SqliteAccountStorage::in_memory_for_test().unwrap();

        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_device_with_storage_and_clock(b"bob", bob1_storage, clock.clone()),
            v4_device_with_storage_and_clock(b"bob", bob2_storage, clock.clone()),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_device_with_storage_and_clock(
            b"alice",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        );
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_routed_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![bob1.engine.self_id()],
            &mut [&mut bob1, &mut bob2],
        );
        let roster = current_roster(&bob1, &device_gid);
        let coord_slot = slot(1);
        let req_slot = slot(2);

        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);

        let req_id = [0x92; 32];
        let exp = t0 + 600;
        let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: corroborated_by_other_account,
                    user_confirmed: false,
                    confirm_supersede_retained_signer: false,
                    ..Default::default()
                },
            )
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
                probe.tip,
                corroborated_by_other_account,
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
        bob1.engine.confirm_published(pending).unwrap();
        let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));

        let carrier_1 = sha256_id(b"dg-carrier-cancelled-withdraw");
        record_dg_carrier(&bob2, &carrier_1);
        let expected_prompt = ExpectedSiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            requester_slot: req_slot,
            local_state_token: tok,
            old_device_key_hash: old_kh,
            coordinator_slot: coord_slot,
            coordinator_key_hash,
            key_package_ref: kp_ref.clone(),
            expires_at: exp,
            corroborated_by_other_account,
            allow_auto_install: false,
        };
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation { welcome_id, .. } = bob2
            .engine
            .join_sibling_recovery_welcome(
                &carrier_1,
                coord_slot,
                &rw_msg,
                &expected_prompt,
                None,
                Some(Timestamp(t0)),
            )
            .unwrap()
        else {
            panic!("expected AwaitingConfirmation");
        };

        // Cancel grant while stored offer exists!
        assert!(bob2.engine.cancel_sibling_recovery_grant(&gid).unwrap());

        if legacy_v3_without_carrier {
            // Strip `carrier_message_id` from the stored JSON offer to simulate
            // a legacy v3 offer persisted prior to Wave 2B.
            let mut stored_pw = bob2
                .storage
                .list_welcomes()
                .unwrap()
                .into_iter()
                .find(|w| w.message_id == welcome_id)
                .unwrap();
            let mut tm: TransportMessage =
                serde_json::from_slice(&stored_pw.welcome_bytes).unwrap();
            let mut json: serde_json::Value = serde_json::from_slice(&tm.payload).unwrap();
            json.as_object_mut().unwrap().remove("carrier_message_id");
            tm.payload = serde_json::to_vec(&json).unwrap();
            stored_pw.welcome_bytes = serde_json::to_vec(&tm).unwrap();
            bob2.storage.put_welcome(&stored_pw).unwrap();
        } else {
            // Withdraw the device-group carrier without running app cleanup.
            let mut rec = bob2.storage.get_message(&carrier_1).unwrap();
            rec.state = MessageState::EpochInvalidated;
            bob2.storage.put_message(&rec).unwrap();
        }
        drop(bob2);

        // Reopen and call `retire_expired_sibling_recovery_offers` directly!
        let reopened_storage = SqliteAccountStorage::open_encrypted(&bob2_path, &bob2_key).unwrap();
        let mut reopened =
            v4_device_with_storage_and_clock(b"bob", reopened_storage, clock.clone());
        reopened.engine.hydrate_all_stored_groups().unwrap();
        reopened
            .engine
            .set_device_tag_group(Some(device_gid.clone()))
            .unwrap();

        let retired = reopened
            .engine
            .retire_expired_sibling_recovery_offers()
            .unwrap();
        assert_eq!(retired, vec![gid.clone()]);
        assert!(
            reopened
                .storage
                .list_welcomes()
                .unwrap()
                .iter()
                .all(|w| w.message_id != welcome_id),
            "withdrawn/legacy wrapper must be retired from cgka_welcomes"
        );
        assert!(
            reopened
                .engine
                .active_sibling_recovery_grant(&gid)
                .unwrap()
                .is_some_and(|g| g.cancelled && g.request_id == req_id),
            "active cancelled grant MUST survive engine retirement sweep"
        );
        assert!(
            reopened
                .storage
                .issued_private_key_package(&kp_ref)
                .unwrap()
                .is_some(),
            "engine retirement sweep MUST NOT delete private KeyPackage on withdrawn/legacy carrier (legacy={legacy_v3_without_carrier})"
        );

        // Valid resend on a fresh `Processed` carrier lands in
        // `AwaitingConfirmation` (because grant is cancelled) and installs cleanly
        // after fresh user confirmation!
        let carrier_2 = sha256_id(b"dg-carrier-cancelled-resend");
        record_dg_carrier(&reopened, &carrier_2);
        let SiblingRecoveryJoinOutcome::AwaitingConfirmation {
            welcome_id: w2,
            local_state_token: tok2,
            ..
        } = reopened
            .engine
            .join_sibling_recovery_welcome(
                &carrier_2,
                coord_slot,
                &rw_msg,
                &ExpectedSiblingRecoveryGrant {
                    allow_auto_install: true,
                    ..expected_prompt
                },
                None,
                Some(Timestamp(t0 + 60)),
            )
            .unwrap()
        else {
            panic!("cancelled grant resend must land in AwaitingConfirmation");
        };
        let stored_w2 = reopened.engine.stored_welcome(&w2, &tok2).unwrap();
        let peeled_w2 = reopened
            .engine
            .peel_stored_sibling_recovery_welcome(&stored_w2)
            .unwrap()
            .expect("peel resent offer");
        reopened
            .engine
            .confirm_group_rejoin(&w2, &tok2, peeled_w2)
            .unwrap();
        assert_eq!(
            reopened.engine.epoch(&gid).unwrap(),
            bob1.engine.epoch(&gid).unwrap()
        );
    }
}

/// Regression (Review Round 1 — claude #5):
/// Isolate engine-level probe baseline invalidation hooks:
/// 1. Same-epoch `Engine::send(SendIntent::Message { .. })` MUST set
///    `active_grant.baseline_intact = false` and force `AwaitingConfirmation`
///    on a corroborated clean offer even though epoch number did not advance.
/// 2. Own non-`SelfUpdate` commit in `publish.rs` MUST set
///    `active_grant.baseline_intact = false` (whereas `SelfUpdate` keeps it intact).
#[test]
fn engine_same_epoch_app_send_and_non_self_update_commit_invalidate_probe_baseline() {
    let t0 = now_secs();
    let clock = Arc::new(AtomicU64::new(t0));
    let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
        v4_device_with_storage_and_clock(
            b"bob",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        ),
    ]);
    let mut bob2 = rest.pop().unwrap();
    let mut alice = v4_device_with_storage_and_clock(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        clock.clone(),
    );
    let kps = vec![
        bob1.engine.fresh_key_package().unwrap(),
        bob2.engine.fresh_key_package().unwrap(),
    ];
    let gid = found_routed_group_with_admins(
        &mut alice,
        kps,
        true,
        vec![bob1.engine.self_id()],
        &mut [&mut bob1, &mut bob2],
    );
    let roster = current_roster(&bob1, &device_gid);
    let coord_slot = slot(1);
    let req_slot = slot(2);

    let c1 = send_commit(&mut alice, self_update(&gid), &gid);
    assert_accepted(&mut bob1, &c1, &gid);

    let req_id = [0x93; 32];
    let exp = t0 + 600;
    let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, req_id, exp)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = bob1
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    assert!(corroborated_by_other_account);
    let (kp, kp_ref) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            req_id,
            exp,
            &tok,
            &kp,
            SiblingRecoveryGrantOptions {
                offer_corroborated: true,
                user_confirmed: false,
                confirm_supersede_retained_signer: false,
                probe_baseline_broken: false,
            },
        )
        .unwrap()
    else {
        panic!("expected grant");
    };
    assert!(
        bob2.engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap()
            .baseline_intact
    );

    // 1. Same-epoch application message send MUST flip `baseline_intact = false`
    //    without changing the epoch!
    let epoch_before = bob2.engine.epoch(&gid).unwrap();
    let _app_msg = send_app_msg(&mut bob2, &gid, "same-epoch-engine-hook");
    assert_eq!(bob2.engine.epoch(&gid).unwrap(), epoch_before);
    assert!(
        !bob2
            .engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap()
            .baseline_intact,
        "Engine::send(Message) at same epoch MUST invalidate active_grant.baseline_intact"
    );

    // Corroborated recovery_welcome with allow_auto_install = true MUST now
    // require explicit confirmation (`AwaitingConfirmation`)!
    let SiblingRecoveryStageOutcome::Staged(staged) = bob1
        .engine
        .stage_sibling_recovery_grant(
            &gid,
            &roster,
            req_slot,
            probe.tip,
            true,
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
    bob1.engine.confirm_published(pending).unwrap();
    let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));
    let carrier = sha256_id(b"dg-carrier-same-epoch-send");
    record_dg_carrier(&bob2, &carrier);
    let outcome = bob2
        .engine
        .join_sibling_recovery_welcome(
            &carrier,
            coord_slot,
            &rw_msg,
            &ExpectedSiblingRecoveryGrant {
                group_id: gid.clone(),
                request_id: req_id,
                requester_slot: req_slot,
                local_state_token: tok,
                old_device_key_hash: old_kh,
                coordinator_slot: coord_slot,
                coordinator_key_hash,
                key_package_ref: kp_ref,
                expires_at: exp,
                corroborated_by_other_account: true,
                allow_auto_install: true,
            },
            None,
            Some(Timestamp(t0)),
        )
        .unwrap();
    assert!(
        matches!(
            outcome,
            SiblingRecoveryJoinOutcome::AwaitingConfirmation { .. }
        ),
        "same-epoch Engine::send(Message) MUST block auto-install and require confirmation, got {outcome:?}"
    );

    // 2. Verify publish.rs hook directly: sign a fresh grant (discarding the
    //    old one), stage an own non-SelfUpdate commit (`UpdateGroupData`) ->
    //    `active_grant.baseline_intact` MUST flip to `false` immediately!
    bob2.engine.discard_sibling_recovery_grant(&gid).unwrap();
    let (SiblingRecoveryMessage::Probe(_), tok2, _) = bob2
        .engine
        .build_sibling_recovery_probe(&gid, [0x94; 32], exp)
        .unwrap()
    else {
        panic!("expected probe 2");
    };
    let (kp2, _) = bob2
        .engine
        .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
        .unwrap();
    let _ = bob2
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            coord_slot,
            coordinator_key_hash,
            [0x94; 32],
            exp,
            &tok2,
            &kp2,
            SiblingRecoveryGrantOptions {
                offer_corroborated: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(
        bob2.engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap()
            .baseline_intact
    );
    let SendResult::GroupEvolution { pending, .. } = bob2
        .engine
        .send(SendIntent::UpdateGroupData {
            group_id: gid.clone(),
            name: Some("publish-hook-mutation".into()),
            description: None,
        })
        .unwrap()
    else {
        panic!("expected group evolution");
    };
    bob2.engine.confirm_published(pending).unwrap();
    assert!(
        !bob2
            .engine
            .active_sibling_recovery_grant(&gid)
            .unwrap()
            .unwrap()
            .baseline_intact,
        "non-SelfUpdate own commit in publish.rs MUST invalidate active_grant.baseline_intact"
    );
}

mod grant_read_fault {
    use super::*;
    use crate::support::signed_builder;
    use cgka_traits::storage::{
        CommittedMembers, DisbandCandidateStorage, DisbandRequestStorage, DisbandTombstoneStorage,
        GroupStateCheckpointRef, GroupStorage, KeyPackageBundleStorage, LeaveRequestStorage,
        MaintenanceStorage, MessageStorage, OutboundIntentStorage, PrivateKeyPackageStorage,
        SiblingRecoveryGrantStorage, StorageError, StorageProvider, StorageResult,
        StoredKeyPackageBundle,
    };
    use cgka_traits::{
        ActiveSiblingRecoveryGrant, Backend, DisbandCandidate, DisbandRequest,
        DurableGroupEvolution, DurableTransportFanout, Group, GroupMaintenanceState,
        KeyPackageLifecycleState, LeaveRequest, MaintenanceObligation, MessageRecord, MessageState,
        PeriodicMaintenancePolicy, QueuedOutboundIntent,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FaultStorage {
        inner: SqliteAccountStorage,
        fail_active_grant_read: Arc<AtomicBool>,
    }

    include!("../../support/sqlite_forward.rs");

    impl GroupStorage for FaultStorage {
        forward_group_records!();
        forward_sqlite! {
            fn get_group(&self, id: &GroupId) -> StorageResult<Group>;
            fn put_group_with_roster(
                &self,
                group: &Group,
                committed: &CommittedMembers,
            ) -> StorageResult<()>;
            fn put_group_keeping_roster(&self, group: &Group) -> StorageResult<()>;
            fn list_group_records(&self) -> StorageResult<Vec<Group>>;
        }
    }

    impl MessageStorage for FaultStorage {
        forward_message_records!();
        forward_message_records!(deferred_metadata);
        forward_sqlite! {
            fn put_message(&self, record: &MessageRecord) -> StorageResult<()>;
            fn update_message_state(&self, id: &MessageId, state: MessageState) -> StorageResult<()>;
            fn list_messages(
                &self,
                group_id: &GroupId,
                at_or_after_epoch: EpochId,
            ) -> StorageResult<Vec<MessageRecord>>;
            fn delete_message(&self, id: &MessageId) -> StorageResult<()>;
            fn put_pending_application_event(
                &self,
                event: &cgka_traits::engine::GroupEvent,
            ) -> StorageResult<()>;
            fn create_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()>;
            fn rollback_group_to_snapshot(
                &self,
                group_id: &GroupId,
                name: &str,
            ) -> StorageResult<()>;
            fn rollback_group_state_to_snapshot(
                &self,
                group_id: &GroupId,
                name: &str,
            ) -> StorageResult<()>;
            fn release_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()>;
            fn release_message_for_replay(&self, record: &MessageRecord) -> StorageResult<()>;
            fn list_messages_in_states(
                &self,
                group_id: &GroupId,
                states: &[MessageState],
                at_or_after_epoch: EpochId,
            ) -> StorageResult<Vec<MessageRecord>>;
            fn create_group_state_snapshot(
                &self,
                group_id: &GroupId,
                name: &str,
            ) -> StorageResult<()>;
        }
    }

    impl OutboundIntentStorage for FaultStorage {
        forward_intent_records!();
        forward_intent_records!(writes);
        forward_sqlite! {
            fn list_queued_outbound_intents(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<QueuedOutboundIntent>>;
        }
    }

    impl LeaveRequestStorage for FaultStorage {
        forward_sqlite! {
            fn put_leave_request(&self, request: &LeaveRequest) -> StorageResult<()>;
            fn leave_request(&self, group_id: &GroupId) -> StorageResult<Option<LeaveRequest>>;
            fn clear_leave_request(&self, group_id: &GroupId) -> StorageResult<()>;
        }
    }

    impl DisbandRequestStorage for FaultStorage {
        forward_sqlite! {
            fn put_disband_request(&self, request: &DisbandRequest) -> StorageResult<()>;
            fn disband_request(&self, group_id: &GroupId) -> StorageResult<Option<DisbandRequest>>;
            fn clear_disband_request(&self, group_id: &GroupId) -> StorageResult<()>;
        }
    }

    impl DisbandCandidateStorage for FaultStorage {
        forward_disband_candidates!();
        forward_sqlite! {
            fn list_disband_candidates(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<DisbandCandidate>>;
        }
    }

    impl DisbandTombstoneStorage for FaultStorage {
        forward_disband_tombstones!();
        forward_sqlite! {
            fn disband_tombstone(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Option<cgka_traits::DisbandTombstone>>;
            fn mark_disband_tombstone_announced(&self, group_id: &GroupId) -> StorageResult<()>;
        }
    }

    impl KeyPackageBundleStorage for FaultStorage {
        forward_key_package_keys!();

        fn stored_key_package_bundles<
            B: openmls_traits::storage::traits::KeyPackage<
                    { openmls_traits::storage::CURRENT_VERSION },
                >,
        >(
            &self,
        ) -> StorageResult<Vec<StoredKeyPackageBundle<B>>> {
            self.inner.stored_key_package_bundles()
        }
    }

    impl MaintenanceStorage for FaultStorage {
        forward_sqlite! {
            fn key_package_lifecycle(
                &self,
                ciphersuite: u16,
            ) -> StorageResult<Option<KeyPackageLifecycleState>>;
            fn put_key_package_lifecycle(
                &self,
                ciphersuite: u16,
                state: &KeyPackageLifecycleState,
            ) -> StorageResult<()>;
            fn list_key_package_lifecycles(
                &self,
            ) -> StorageResult<Vec<(u16, KeyPackageLifecycleState)>>;
            fn group_maintenance(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Option<GroupMaintenanceState>>;
            fn put_group_maintenance(&self, state: &GroupMaintenanceState) -> StorageResult<()>;
            fn delete_group_maintenance(&self, group_id: &GroupId) -> StorageResult<()>;
            fn put_maintenance_obligation(&self, record: &MaintenanceObligation) -> StorageResult<()>;
            fn maintenance_obligation(
                &self,
                id: &MessageId,
            ) -> StorageResult<Option<MaintenanceObligation>>;
            fn list_maintenance_obligations(&self) -> StorageResult<Vec<MaintenanceObligation>>;
            fn list_maintenance_obligations_for_group(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<MaintenanceObligation>>;
            fn delete_maintenance_obligation(&self, id: &MessageId) -> StorageResult<()>;
            fn put_group_evolution(&self, record: &DurableGroupEvolution) -> StorageResult<()>;
            fn group_evolution(&self, id: &MessageId) -> StorageResult<Option<DurableGroupEvolution>>;
            fn list_group_evolutions(&self) -> StorageResult<Vec<DurableGroupEvolution>>;
            fn list_group_evolutions_for_group(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<DurableGroupEvolution>>;
            fn delete_group_evolution(&self, id: &MessageId) -> StorageResult<()>;
            fn put_transport_fanout(&self, record: &DurableTransportFanout) -> StorageResult<()>;
            fn transport_fanout(
                &self,
                id: &MessageId,
            ) -> StorageResult<Option<DurableTransportFanout>>;
            fn list_transport_fanouts(&self) -> StorageResult<Vec<DurableTransportFanout>>;
            fn delete_transport_fanout(&self, id: &MessageId) -> StorageResult<()>;
            fn transport_fanouts_by_ids(
                &self,
                ids: &[MessageId],
            ) -> StorageResult<std::collections::HashMap<MessageId, DurableTransportFanout>>;
            fn list_group_transport_fanouts(&self) -> StorageResult<Vec<DurableTransportFanout>>;
            fn list_transport_fanout_schedules(
                &self,
            ) -> StorageResult<Vec<cgka_traits::maintenance::TransportFanoutSchedule>>;
            fn list_reinit_guard_group_ids(
                &self,
                group_ids: &[GroupId],
            ) -> StorageResult<Vec<GroupId>>;
            fn periodic_maintenance_policy(&self) -> StorageResult<PeriodicMaintenancePolicy>;
            fn put_periodic_maintenance_policy(
                &self,
                policy: PeriodicMaintenancePolicy,
            ) -> StorageResult<()>;
        }
    }

    impl SiblingRecoveryGrantStorage for FaultStorage {
        fn active_sibling_recovery_grant(
            &self,
            group_id: &GroupId,
        ) -> StorageResult<Option<ActiveSiblingRecoveryGrant>> {
            if self.fail_active_grant_read.load(Ordering::SeqCst) {
                return Err(StorageError::Busy(
                    "injected active_grant read error".into(),
                ));
            }
            self.inner.active_sibling_recovery_grant(group_id)
        }

        forward_sqlite! {
            fn put_active_sibling_recovery_grant(
                &self,
                grant: &ActiveSiblingRecoveryGrant,
            ) -> StorageResult<()>;
            fn delete_active_sibling_recovery_grant(&self, group_id: &GroupId) -> StorageResult<()>;
            fn list_active_sibling_recovery_grants(
                &self,
            ) -> StorageResult<Vec<ActiveSiblingRecoveryGrant>>;
        }
    }

    impl StorageProvider for FaultStorage {
        type Mls = <SqliteAccountStorage as StorageProvider>::Mls;

        forward_provider!();
        forward_provider!(snapshot_loader);
        forward_provider!(transactions);
        forward_sqlite! {
            fn private_key_package_storage(&self) -> Option<&dyn PrivateKeyPackageStorage>;
        }

        fn maintenance_storage(&self) -> Option<&dyn MaintenanceStorage> {
            Some(self)
        }

        fn sibling_recovery_grant_storage(&self) -> Option<&dyn SiblingRecoveryGrantStorage> {
            Some(self)
        }
    }

    /// Regression (Wave 2B review round 2 codex #1 + claude #2):
    /// When `retire_expired_sibling_recovery_offers` encounters a transient
    /// storage read failure on `active_sibling_recovery_grant` (after
    /// `list_active_sibling_recovery_grants` succeeded) for a withdrawn offer,
    /// it MUST skip retirement rather than treating `Err` as `active_grant_live = false`
    /// and deleting the live private KeyPackage!
    #[test]
    fn retire_expired_offers_skips_retirement_and_preserves_key_on_grant_read_error() {
        let t0 = now_secs();
        let clock = Arc::new(AtomicU64::new(t0));
        let (mut bob1, mut rest, device_gid) = super::tagged_siblings::tag_devices(vec![
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
            v4_device_with_storage_and_clock(
                b"bob",
                SqliteAccountStorage::in_memory_for_test().unwrap(),
                clock.clone(),
            ),
        ]);
        let mut bob2 = rest.pop().unwrap();
        let mut alice = v4_device_with_storage_and_clock(
            b"alice",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            clock.clone(),
        );
        let kps = vec![
            bob1.engine.fresh_key_package().unwrap(),
            bob2.engine.fresh_key_package().unwrap(),
        ];
        let gid = found_routed_group_with_admins(
            &mut alice,
            kps,
            true,
            vec![bob1.engine.self_id()],
            &mut [&mut bob1, &mut bob2],
        );
        let roster = current_roster(&bob1, &device_gid);
        let coord_slot = slot(1);
        let req_slot = slot(2);

        let c1 = send_commit(&mut alice, self_update(&gid), &gid);
        assert_accepted(&mut bob1, &c1, &gid);

        let req_id = [0x99; 32];
        let exp = t0 + 600;
        let (SiblingRecoveryMessage::Probe(probe), tok, old_kh) = bob2
            .engine
            .build_sibling_recovery_probe(&gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            ..
        } = bob1
            .engine
            .evaluate_sibling_recovery_probe(&gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, kp_ref) = bob2
            .engine
            .issue_sibling_recovery_key_package(&gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = bob2
            .engine
            .sign_sibling_recovery_grant(
                &gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: false,
                    user_confirmed: true,
                    confirm_supersede_retained_signer: false,
                    probe_baseline_broken: false,
                },
            )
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
                probe.tip,
                false,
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
        bob1.engine.confirm_published(pending).unwrap();
        let (_owed, rw_msg) = take_owed_recovery_welcome_at(&bob1, &gid, Timestamp(t0));

        // Deliver offer (lands in AwaitingConfirmation), cancel grant, then
        // withdraw the device-group carrier.
        let carrier = sha256_id(b"dg-carrier-grant-read-fault");
        record_dg_carrier(&bob2, &carrier);
        let outcome = bob2
            .engine
            .join_sibling_recovery_welcome(
                &carrier,
                coord_slot,
                &rw_msg,
                &ExpectedSiblingRecoveryGrant {
                    group_id: gid.clone(),
                    request_id: req_id,
                    requester_slot: req_slot,
                    local_state_token: tok,
                    old_device_key_hash: old_kh,
                    coordinator_slot: coord_slot,
                    coordinator_key_hash,
                    key_package_ref: kp_ref.clone(),
                    expires_at: exp,
                    corroborated_by_other_account: false,
                    allow_auto_install: false,
                },
                None,
                Some(Timestamp(t0)),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            SiblingRecoveryJoinOutcome::AwaitingConfirmation { .. }
        ));
        bob2.engine.cancel_sibling_recovery_grant(&gid).unwrap();

        let mut rec = MessageStorage::get_message(&bob2.storage, &carrier).unwrap();
        rec.state = MessageState::EpochInvalidated;
        MessageStorage::put_message(&bob2.storage, &rec).unwrap();

        // Build an engine over `FaultStorage` wrapping bob2's SQLite store with
        // `fail_active_grant_read = true`: `list_active_sibling_recovery_grants`
        // succeeds, while `active_sibling_recovery_grant` fails with `Busy`.
        let fail_flag = Arc::new(AtomicBool::new(true));
        let faulty_storage = FaultStorage {
            inner: bob2.storage.clone(),
            fail_active_grant_read: Arc::clone(&fail_flag),
        };
        clock.store(t0 + 10, Ordering::SeqCst);
        let mut faulty_engine = signed_builder(faulty_storage, b"bob")
            .maintenance_sources(
                Arc::new(AtomicWallClock(clock.clone())),
                Arc::new(cgka_engine::OsEntropy),
            )
            .feature_registry(selfremove_registry())
            .peeler(Box::new(MockPeeler::DEFAULT))
            .build()
            .unwrap();

        let retired_during_fault = faulty_engine
            .retire_expired_sibling_recovery_offers()
            .unwrap();
        assert!(
            retired_during_fault.is_empty(),
            "transient active_sibling_recovery_grant read error MUST skip retirement"
        );
        assert!(
            PrivateKeyPackageStorage::issued_private_key_package(&bob2.storage, &kp_ref)
                .unwrap()
                .is_some(),
            "private KeyPackage MUST NOT be deleted when active_grant lookup fails"
        );
        assert_eq!(
            WelcomeStorage::list_welcomes(&bob2.storage).unwrap().len(),
            1,
            "pending welcome row stays untouched when skipped on transient read error"
        );

        // Once the transient read error clears, the sweep retires ONLY the
        // withdrawn wrapper while still preserving the private KeyPackage!
        fail_flag.store(false, Ordering::SeqCst);
        let retired_after_recovery = faulty_engine
            .retire_expired_sibling_recovery_offers()
            .unwrap();
        assert_eq!(retired_after_recovery, vec![gid.clone()]);
        assert!(
            WelcomeStorage::list_welcomes(&bob2.storage)
                .unwrap()
                .is_empty()
        );
        assert!(
            PrivateKeyPackageStorage::issued_private_key_package(&bob2.storage, &kp_ref)
                .unwrap()
                .is_some(),
            "private KeyPackage MUST remain intact after delivery-only retirement"
        );
    }
}
