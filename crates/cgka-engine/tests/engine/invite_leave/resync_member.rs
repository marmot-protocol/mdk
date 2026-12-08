//! `SendIntent::ResyncMember`: an admin replaces a stuck member's device
//! leaves with fresh KeyPackages from the same devices in one Commit.

use super::*;
use cgka_traits::storage::WelcomeStorage as _;

fn resync_key_packages(
    admin: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    member: MemberId,
    key_packages: Vec<KeyPackage>,
) -> Result<SendResult, EngineError> {
    admin.send(SendIntent::ResyncMember {
        group_id: group_id.clone(),
        member,
        key_packages,
    })
}

fn removed_leaves(
    storage: &SqliteAccountStorage,
    admin: &MemberId,
    group_id: &GroupId,
) -> Vec<u32> {
    let (staged, _) = load_group_and_signer(storage, admin, group_id);
    let commit = staged.pending_commit().expect("staged re-sync commit");
    let mut removed = commit
        .remove_proposals()
        .map(|proposal| proposal.remove_proposal().removed().u32())
        .collect::<Vec<_>>();
    removed.sort_unstable();
    removed
}

fn stored_rejoin_offer(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
) -> cgka_traits::welcome::PendingWelcome {
    storage
        .list_welcomes()
        .unwrap()
        .into_iter()
        .find(|welcome| &welcome.group_id == group_id && welcome.rejoin.is_some())
        .expect("rejoin offer stored")
}

fn rebuild_admin(storage: SqliteAccountStorage) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .identity(pad32(b"recovery-admin"))
        .account_identity_proof_signer(proof_signer(b"recovery-admin"))
        .feature_registry(selfremove_registry())
        .supported_app_components(
            cgka_traits::app_components::default_group_components()
                .into_iter()
                .collect::<Vec<_>>(),
        )
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap()
}

#[test]
fn resync_member_replaces_every_device_and_keeps_admin() {
    let (mut admin, storage, mut target, mut sibling, group_id, target_storage) =
        member_recovery_fixture();
    let target_leaf = target.own_leaf_index(&group_id).unwrap();
    let sibling_leaf = sibling.own_leaf_index(&group_id).unwrap();
    let admins = admin.admin_pubkeys(&group_id).unwrap();
    assert!(
        admins
            .iter()
            .any(|key| key.as_slice() == target.self_id().as_slice()),
        "the re-synced member is an admin"
    );
    let key_packages = vec![
        target.fresh_key_package().unwrap(),
        sibling.fresh_key_package().unwrap(),
    ];
    let SendResult::GroupEvolution {
        msg,
        pending,
        welcomes,
    } = resync_key_packages(&mut admin, &group_id, target.self_id(), key_packages)
        .expect("an admin re-syncs a current member")
    else {
        panic!("re-sync evolution")
    };
    let mut welcomes = seal_and_bind(&mut admin, &welcomes);
    assert_eq!(welcomes.len(), 2);
    let mut expected = vec![target_leaf, sibling_leaf];
    expected.sort_unstable();
    assert_eq!(
        removed_leaves(&storage, &admin.self_id(), &group_id),
        expected
    );
    let (staged, _) = load_group_and_signer(&storage, &admin.self_id(), &group_id);
    let commit = staged.pending_commit().unwrap();
    assert_eq!(commit.add_proposals().count(), 2);
    assert_eq!(
        commit.queued_proposals().count(),
        4,
        "two Removes and two Adds, with no admin-policy update"
    );
    assert!(
        admin.outstanding_sent_welcomes().unwrap().is_empty(),
        "no Welcome before the Commit is acknowledged"
    );
    admin.confirm_published(pending).unwrap();
    assert_eq!(admin.outstanding_sent_welcomes().unwrap().len(), 2);
    assert_eq!(admin.admin_pubkeys(&group_id).unwrap(), admins);
    assert_eq!(admin.members(&group_id).unwrap().len(), 3);

    // The sibling applies the Commit, sees its leaf removed by an admin and
    // rejoins from its Welcome without a prompt.
    sibling.ingest(msg).unwrap();
    converge_buffered_commit(&mut sibling, &group_id);
    join_raw(&mut sibling, welcomes.remove(1)).expect("sibling rejoins after a trusted removal");

    // The stuck device never saw the Commit: its usable copy gets an offer
    // and changes only once the member confirms it.
    let offer_result = join_raw(&mut target, welcomes.remove(0));
    assert!(offer_result.is_err(), "a usable copy needs consent");
    let offer = stored_rejoin_offer(&target_storage, &group_id);
    let token = offer.rejoin.unwrap().local_state_token;
    let stored = target.stored_welcome(&offer.message_id, &token).unwrap();
    target
        .confirm_group_rejoin(&offer.message_id, &token, raw_unseal(&stored))
        .unwrap();

    assert_eq!(target.admin_pubkeys(&group_id).unwrap(), admins);
    let chat = post_eviction_app_message(&mut admin, &group_id, b"both devices read this");
    assert!(matches!(
        target.ingest(chat.clone()).unwrap(),
        IngestOutcome::Processed
    ));
    assert!(matches!(
        sibling.ingest(chat).unwrap(),
        IngestOutcome::Processed
    ));
}

#[test]
fn resync_member_keeps_a_device_without_a_fresh_key_package() {
    let (mut admin, storage, mut target, mut sibling, group_id, _) =
        rejoin_fixture(RejoinFixture::Member);
    let target_leaf = target.own_leaf_index(&group_id).unwrap();
    let sibling_leaf = sibling.own_leaf_index(&group_id).unwrap();
    let admins = admin.admin_pubkeys(&group_id).unwrap();
    let target_kp = target.fresh_key_package().unwrap();
    let SendResult::GroupEvolution {
        msg,
        pending,
        welcomes,
    } = resync_key_packages(
        &mut admin,
        &group_id,
        target.self_id(),
        // A second package from the same device is skipped.
        vec![target_kp.clone(), target.fresh_key_package().unwrap()],
    )
    .expect("one matching device is enough")
    else {
        panic!("re-sync evolution")
    };
    assert_eq!(seal_and_bind(&mut admin, &welcomes).len(), 1);
    assert_eq!(
        removed_leaves(&storage, &admin.self_id(), &group_id),
        vec![target_leaf]
    );
    admin.confirm_published(pending).unwrap();
    assert_eq!(admin.admin_pubkeys(&group_id).unwrap(), admins);
    assert_eq!(admin.members(&group_id).unwrap().len(), 3);

    sibling.ingest(msg).unwrap();
    converge_buffered_commit(&mut sibling, &group_id);
    assert_eq!(sibling.own_leaf_index(&group_id).unwrap(), sibling_leaf);
    let chat = post_eviction_app_message(&mut admin, &group_id, b"sibling keeps its leaf");
    assert!(matches!(
        sibling.ingest(chat).unwrap(),
        IngestOutcome::Processed
    ));
}

#[test]
fn resync_member_adds_a_new_device_alongside_a_replaced_one() {
    let (mut admin, storage, mut target, _, group_id, _) = rejoin_fixture(RejoinFixture::Member);
    let target_leaf = target.own_leaf_index(&group_id).unwrap();
    let mut new_device = EngineBuilder::new(SqliteAccountStorage::in_memory().unwrap())
        .identity(pad32(b"recovery-member"))
        .account_identity_proof_signer(proof_signer(b"recovery-member"))
        .feature_registry(selfremove_registry())
        .supported_app_components(
            cgka_traits::app_components::default_group_components()
                .into_iter()
                .collect::<Vec<_>>(),
        )
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    let SendResult::GroupEvolution {
        pending, welcomes, ..
    } = resync_key_packages(
        &mut admin,
        &group_id,
        target.self_id(),
        vec![
            target.fresh_key_package().unwrap(),
            new_device.fresh_key_package().unwrap(),
        ],
    )
    .unwrap()
    else {
        panic!("re-sync evolution")
    };
    assert_eq!(welcomes.len(), 2);
    assert_eq!(
        removed_leaves(&storage, &admin.self_id(), &group_id),
        vec![target_leaf]
    );
    admin.confirm_published(pending).unwrap();
    assert_eq!(admin.members(&group_id).unwrap().len(), 4);
}

#[test]
fn resync_member_refusals_stage_nothing() {
    let (mut admin, storage, mut target, mut sibling, group_id, _) =
        rejoin_fixture(RejoinFixture::Member);
    let epoch = admin.epoch(&group_id).unwrap();
    let members = admin.members(&group_id).unwrap();
    let assert_nothing_staged = |admin: &Engine<SqliteAccountStorage>| {
        assert_eq!(admin.epoch(&group_id).unwrap(), epoch);
        assert_eq!(admin.members(&group_id).unwrap(), members);
        let (group, _) = load_group_and_signer(&storage, &admin.self_id(), &group_id);
        assert!(group.pending_commit().is_none());
    };

    // Self as the target.
    let own = admin.fresh_key_package().unwrap();
    let admin_id = admin.self_id();
    assert!(matches!(
        resync_key_packages(&mut admin, &group_id, admin_id, vec![own]),
        Err(EngineError::Other(_))
    ));
    assert_nothing_staged(&admin);

    // No KeyPackage at all.
    assert!(matches!(
        resync_key_packages(&mut admin, &group_id, target.self_id(), vec![]),
        Err(EngineError::Other(_))
    ));
    assert_nothing_staged(&admin);

    // A target that is not a member.
    let outsider_id = MemberId::new(pad32(b"recovery-outsider"));
    let outsider_kp = target.fresh_key_package().unwrap();
    assert!(matches!(
        resync_key_packages(&mut admin, &group_id, outsider_id, vec![outsider_kp]),
        Err(EngineError::UnknownMember { .. })
    ));
    assert_nothing_staged(&admin);

    // A KeyPackage from another account: the admin's own.
    let foreign = admin.fresh_key_package().unwrap();
    assert!(matches!(
        resync_key_packages(&mut admin, &group_id, target.self_id(), vec![foreign]),
        Err(EngineError::Other(_))
    ));
    assert_nothing_staged(&admin);

    // No KeyPackage matches a current leaf: only a brand-new device.
    let mut new_device = EngineBuilder::new(SqliteAccountStorage::in_memory().unwrap())
        .identity(pad32(b"recovery-member"))
        .account_identity_proof_signer(proof_signer(b"recovery-member"))
        .feature_registry(selfremove_registry())
        .supported_app_components(
            cgka_traits::app_components::default_group_components()
                .into_iter()
                .collect::<Vec<_>>(),
        )
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    let unmatched = new_device.fresh_key_package().unwrap();
    assert!(matches!(
        resync_key_packages(&mut admin, &group_id, target.self_id(), vec![unmatched]),
        Err(EngineError::Other(_))
    ));
    assert_nothing_staged(&admin);

    // A non-admin committer.
    let admin_kp = admin.fresh_key_package().unwrap();
    assert!(matches!(
        resync_key_packages(&mut sibling, &group_id, admin.self_id(), vec![admin_kp]),
        Err(EngineError::NotGroupAdmin { .. })
    ));

    // An unsettled group: the admin's own Commit is still in flight.
    let SendResult::GroupEvolution { pending, .. } = admin
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("self-update evolution")
    };
    let target_kp = target.fresh_key_package().unwrap();
    assert!(matches!(
        resync_key_packages(&mut admin, &group_id, target.self_id(), vec![target_kp]),
        Err(EngineError::GroupRecoveryUnsettled { .. })
    ));
    assert!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty(),
        "a re-sync is never queued"
    );
    admin.publish_failed(pending).unwrap();

    // Every refusal left the group able to re-sync.
    let target_kp = target.fresh_key_package().unwrap();
    assert!(matches!(
        resync_key_packages(&mut admin, &group_id, target.self_id(), vec![target_kp]),
        Ok(SendResult::GroupEvolution { .. })
    ));
}

#[test]
fn resync_member_staged_before_publication_is_abandoned_on_reopen() {
    let (mut admin, storage, mut target, mut sibling, group_id, _) = member_recovery_fixture();
    let members = admin.members(&group_id).unwrap();
    let admins = admin.admin_pubkeys(&group_id).unwrap();
    let SendResult::GroupEvolution { welcomes, .. } = resync_key_packages(
        &mut admin,
        &group_id,
        target.self_id(),
        vec![
            target.fresh_key_package().unwrap(),
            sibling.fresh_key_package().unwrap(),
        ],
    )
    .unwrap() else {
        panic!("re-sync evolution")
    };
    let staged_welcomes = seal_and_bind(&mut admin, &welcomes);
    // The process dies after staging and before anything was handed to a
    // relay: neither confirm_published nor publish_failed runs.
    drop(admin);

    let mut admin = rebuild_admin(storage.clone());
    admin.hydrate_all_stored_groups().unwrap();
    assert_eq!(
        admin.members(&group_id).unwrap(),
        members,
        "the whole Commit is dropped: every leaf of the member is still there"
    );
    assert_eq!(admin.admin_pubkeys(&group_id).unwrap(), admins);
    let (group, _) = load_group_and_signer(&storage, &admin.self_id(), &group_id);
    assert!(group.pending_commit().is_none());
    assert!(
        admin
            .outstanding_sent_welcomes()
            .unwrap()
            .iter()
            .all(|(_, welcome)| staged_welcomes.iter().all(|staged| staged.id != welcome.id)),
        "no Welcome of the abandoned Commit stays deliverable"
    );

    // The admin can simply re-sync again.
    let SendResult::GroupEvolution { pending, .. } = resync_key_packages(
        &mut admin,
        &group_id,
        target.self_id(),
        vec![
            target.fresh_key_package().unwrap(),
            sibling.fresh_key_package().unwrap(),
        ],
    )
    .unwrap() else {
        panic!("re-sync evolution")
    };
    admin.confirm_published(pending).unwrap();
    assert_eq!(admin.members(&group_id).unwrap().len(), members.len());
    assert_eq!(admin.admin_pubkeys(&group_id).unwrap(), admins);
}

#[test]
fn resync_member_handoff_cannot_leave_out_a_withdrawn_welcome() {
    use cgka_traits::engine::SealedWelcome;
    use cgka_traits::maintenance::GroupEvolutionSemantic;
    use cgka_traits::storage::{MaintenanceStorage as _, OutboundFanoutStorage as _};
    use cgka_traits::{
        FanoutPendingKind, OutboundFanout, TransportEndpoint, TransportPublishRequest,
        TransportPublishTarget,
    };

    let (mut admin, storage, mut target, mut sibling, group_id, _) = member_recovery_fixture();
    let SendResult::GroupEvolution {
        msg,
        pending,
        welcomes,
    } = resync_key_packages(
        &mut admin,
        &group_id,
        target.self_id(),
        vec![
            target.fresh_key_package().unwrap(),
            sibling.fresh_key_package().unwrap(),
        ],
    )
    .unwrap()
    else {
        panic!("re-sync evolution")
    };
    let resync_records = |storage: &SqliteAccountStorage| {
        storage
            .list_group_evolutions_for_group(&group_id)
            .unwrap()
            .into_iter()
            .filter(|record| matches!(record.semantic, GroupEvolutionSemantic::ResyncMember { .. }))
            .count()
    };
    // The host freezes the Commit's fanout together with its sealed Welcomes,
    // as the session runtime does before any relay attempt.
    let sealed: Vec<SealedWelcome> = welcomes
        .iter()
        .map(|welcome| SealedWelcome {
            local_id: welcome.local_id.clone(),
            message: raw_seal(welcome),
            rewrap_material: None,
        })
        .collect();
    let TransportEnvelope::GroupMessage { transport_group_id } = &msg.envelope else {
        panic!("a group message")
    };
    let fanout = OutboundFanout::stage_with_post_confirmation_welcomes(
        TransportPublishRequest {
            account_id: admin.self_id(),
            target: TransportPublishTarget::Group {
                group_id: group_id.clone(),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![TransportEndpoint("wss://resync.example".into())],
            },
            message: msg.clone(),
            required_acks: 1,
        },
        Some(pending),
        Some(group_id.clone()),
        0,
        Some(admin.pending_origin_message_id(pending).unwrap()),
        Some(FanoutPendingKind::GroupEvolution),
        sealed.iter().map(|seal| seal.message.clone()).collect(),
    )
    .unwrap();
    // A Welcome withdrawn before binding still belongs to the commit: left
    // out of the fanout, the re-sync would publish with no Welcome for that
    // device and no failed row for the send check to find.
    assert_eq!(sealed.len(), 2);
    admin.withdraw_sent_welcome(&sealed[1].local_id).unwrap();
    assert!(
        admin
            .bind_sealed_welcomes(&sealed[..1], Some(&fanout))
            .is_err()
    );
    assert_eq!(resync_records(&storage), 1);
    assert!(
        storage
            .outbound_fanout(fanout.message_id())
            .unwrap()
            .is_none()
    );
}

#[test]
fn resync_member_with_a_stored_fanout_resumes_the_same_commit_on_reopen() {
    use cgka_traits::engine::SealedWelcome;
    use cgka_traits::maintenance::GroupEvolutionSemantic;
    use cgka_traits::storage::{MaintenanceStorage as _, OutboundFanoutStorage as _};
    use cgka_traits::{
        FanoutPendingKind, OutboundFanout, TransportEndpoint, TransportPublishRequest,
        TransportPublishTarget,
    };

    let (mut admin, storage, mut target, mut sibling, group_id, _) = member_recovery_fixture();
    let members = admin.members(&group_id).unwrap();
    let admins = admin.admin_pubkeys(&group_id).unwrap();
    let SendResult::GroupEvolution {
        msg,
        pending,
        welcomes,
    } = resync_key_packages(
        &mut admin,
        &group_id,
        target.self_id(),
        vec![
            target.fresh_key_package().unwrap(),
            sibling.fresh_key_package().unwrap(),
        ],
    )
    .unwrap()
    else {
        panic!("re-sync evolution")
    };
    let removed = removed_leaves(&storage, &admin.self_id(), &group_id);
    let resync_records = |storage: &SqliteAccountStorage| {
        storage
            .list_group_evolutions_for_group(&group_id)
            .unwrap()
            .into_iter()
            .filter(|record| matches!(record.semantic, GroupEvolutionSemantic::ResyncMember { .. }))
            .count()
    };
    assert_eq!(
        resync_records(&storage),
        1,
        "staging owns a Preparing record"
    );

    // The host freezes the Commit's fanout together with its sealed Welcomes,
    // as the session runtime does before any relay attempt.
    let sealed: Vec<SealedWelcome> = welcomes
        .iter()
        .map(|welcome| SealedWelcome {
            local_id: welcome.local_id.clone(),
            message: raw_seal(welcome),
            rewrap_material: None,
        })
        .collect();
    let TransportEnvelope::GroupMessage { transport_group_id } = &msg.envelope else {
        panic!("a group message")
    };
    let fanout = OutboundFanout::stage_with_post_confirmation_welcomes(
        TransportPublishRequest {
            account_id: admin.self_id(),
            target: TransportPublishTarget::Group {
                group_id: group_id.clone(),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![TransportEndpoint("wss://resync.example".into())],
            },
            message: msg.clone(),
            required_acks: 1,
        },
        Some(pending),
        Some(group_id.clone()),
        0,
        Some(admin.pending_origin_message_id(pending).unwrap()),
        Some(FanoutPendingKind::GroupEvolution),
        sealed.iter().map(|seal| seal.message.clone()).collect(),
    )
    .unwrap();
    // A fanout that binds only one of the two Welcomes cannot take over:
    // on confirmation the unbound Welcome would be marked failed and its
    // device left with no usable Welcome.
    assert_eq!(sealed.len(), 2);
    assert!(
        admin
            .bind_sealed_welcomes(&sealed[..1], Some(&fanout))
            .is_err()
    );
    assert_eq!(
        resync_records(&storage),
        1,
        "an incomplete handoff rolls back with the descriptor in place"
    );
    assert!(
        storage
            .outbound_fanout(fanout.message_id())
            .unwrap()
            .is_none(),
        "nor is the fanout written"
    );
    assert!(!fanout.is_member_resync());
    admin.bind_sealed_welcomes(&sealed, Some(&fanout)).unwrap();
    assert_eq!(
        resync_records(&storage),
        0,
        "the fanout takes over the publication in the same transaction"
    );
    assert!(
        storage
            .outbound_fanout(fanout.message_id())
            .unwrap()
            .expect("the fanout is stored")
            .is_member_resync(),
        "the stored fanout is marked a member re-sync even though the host did not mark it"
    );
    drop(admin);

    let mut admin = rebuild_admin(storage.clone());
    admin.hydrate_all_stored_groups().unwrap();
    assert_eq!(
        removed_leaves(&storage, &admin.self_id(), &group_id),
        removed,
        "reopen keeps the same staged Commit for the fanout to publish"
    );
    admin.confirm_published(pending).unwrap();
    assert_eq!(admin.members(&group_id).unwrap().len(), members.len());
    assert_eq!(admin.admin_pubkeys(&group_id).unwrap(), admins);
}
