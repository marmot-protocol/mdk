//! PR 2.3b-2 (`marmot-protocol/mdk#3976`) integration tests:
//! dedicated `Reinitialized` lifecycle projection & capabilities, automatic push
//! `SignedRecord` retirement on `G_old` and registration on rotated `G_new`, and
//! linked-sibling `ReInit` Welcome auto-accept vs negative/normal cases.

use std::sync::Arc;

use super::*;
use crate::conversation_presentation::{ConversationAuthority, ConversationParticipation};
use cgka_traits::DEFAULT_CIPHERSUITE_ID;
use cgka_traits::Timestamp;
use cgka_traits::app_components::{
    AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, encode_nostr_routing_v1,
};
use cgka_traits::engine::{CreateGroupRequest, GroupEvent, GroupStateChange};
use cgka_traits::group::{Group, GroupReInitLineage, GroupReInitLineageEdge, ReInitTombstone};
use cgka_traits::storage::GroupStorage as _;
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use marmot_session::AccountDeviceEffects;
use nostr::prelude::Keys;
use storage_sqlite::{ConversationOpenQuery, ConversationOpenTarget, ConversationWindowQuery};

const RELAY: &str = "wss://relay.example";

fn hex_of(group_id: &GroupId) -> String {
    hex::encode(group_id.as_slice())
}

fn synthetic_reinit_tombstone(
    old_group: &Group,
    new_group_id: &GroupId,
    new_ciphersuite: u16,
) -> ReInitTombstone {
    ReInitTombstone {
        old_group_epoch: old_group.epoch,
        old_ciphersuite: DEFAULT_CIPHERSUITE_ID,
        new_group_id: new_group_id.clone(),
        new_version: 1,
        new_ciphersuite,
        new_extensions_tls: Vec::new(),
        primary_creator: MemberId::new(vec![0x11; 32]),
        old_creator_leaf_index: 0,
        primary_creator_signature_key: vec![0x22; 32],
        local_was_committer_leaf: true,
        old_leaf_keys: Vec::new(),
        former_members: old_group.members.clone(),
        origin_commit_id: None,
        commit_digest: [0x33; 32],
        openmls_reinit_info: None,
        resumption_psk_erased: true,
        staged_creator_offers: None,
        settled_at: unix_now_seconds(),
        abandonment_deadline: unix_now_seconds().saturating_add(7 * 24 * 60 * 60),
        dismissed: false,
        announced: true,
        accepted_reinit_welcomes: Vec::new(),
    }
}

fn stamp_authenticated_reinit_edge(
    client: &AppClient,
    old_id: &GroupId,
    new_id: &GroupId,
    new_ciphersuite: u16,
    reinit_welcome_verified: bool,
) {
    let storage = client.app.account_storage(&client.state.label).unwrap();
    let mut old_group = storage.get_group(old_id).unwrap();
    let old_epoch = old_group.epoch;
    if old_group.reinitialized.is_none() {
        old_group.reinitialized = Some(synthetic_reinit_tombstone(
            &old_group,
            new_id,
            new_ciphersuite,
        ));
        storage.put_group(&old_group).unwrap();
    }
    let mut new_group = storage.get_group(new_id).unwrap();
    new_group.reinit_origin = Some(GroupReInitLineage {
        old_group_id: old_id.clone(),
        old_group_epoch: old_epoch,
        welcome_digest: reinit_welcome_verified.then_some([0xaa; 32]),
        epoch1_external_ratchet_tree: None,
        reinit_welcome_verified,
    });
    storage.put_group(&new_group).unwrap();
    storage
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: old_id.clone(),
            successor_group_id: new_id.clone(),
            old_group_epoch: old_epoch,
            new_ciphersuite,
            authenticated_at: Timestamp(unix_now_seconds()),
        })
        .unwrap();
}

async fn create_engine_only_group(
    client: &mut AppClient,
    name: &str,
    nostr_group_id: [u8; 32],
) -> GroupId {
    let routing_bytes = encode_nostr_routing_v1(&NostrRoutingV1 {
        nostr_group_id,
        relays: vec![RELAY.to_owned()],
    })
    .unwrap();
    let (group_id, _) = client
        .runtime
        .create_group(CreateGroupRequest {
            name: name.to_owned(),
            description: String::new(),
            members: Vec::new(),
            // Pinned as an app create pins it, so push v1 stays usable.
            required_features: vec![
                crate::client::push_v2_readiness::ACCOUNT_IDENTITY_PROOF_V2_FEATURE,
            ],
            app_components: vec![AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: routing_bytes,
            }],
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    group_id
}

async fn observe_welcome_and_save(
    app: &MarmotApp,
    client: &mut AppClient,
    group_id: &GroupId,
    welcome_byte: u8,
    source_id: &str,
) -> AppGroupRecord {
    let evt = GroupEvent::GroupJoined {
        group_id: group_id.clone(),
        via_welcome: MessageId::new(vec![welcome_byte; 32]),
        welcomer: Some(MemberId::new(vec![0xee; 32])),
        explicitly_confirmed: false,
        forwarded: Default::default(),
    };
    let mut summary = SyncSummary::default();
    client
        .observe_account_device_effects(
            &AccountDeviceEffects {
                events: vec![evt],
                ..Default::default()
            },
            &mut summary,
            source_id,
            unix_now_seconds(),
        )
        .await
        .unwrap();
    client
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();
    app.group(&client.state.label, &hex_of(group_id))
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_lifecycle_projection_capabilities_and_offline_snapshot_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let alice = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();

    let g1 = client
        .create_group("Lifecycle Upgrade Chat", &[])
        .await
        .unwrap()
        .operation
        .expect("G1");
    let g1_hex = hex_of(&g1);
    let g2_placeholder = GroupId::new(vec![0x77; 16]);

    // Pre-ReInit: stable lifecycle and active capabilities.
    assert_eq!(
        client.group_mls_state(&g1).unwrap().lifecycle_state,
        AppGroupLifecycleState::Stable
    );
    let active_auth = ConversationAuthority {
        is_member: true,
        self_membership: SelfMembership::Member,
        is_admin: true,
        admin_count: 1,
        pending_confirmation: false,
        leave_request_pending: false,
        leave_blocked: false,
        lifecycle: AppGroupLifecycleState::Stable,
        unrecoverable: false,
        disbanding: false,
        disbanding_enabled: true,
        has_disbanding_blockers: false,
        admin_leave_steps_down: false,
    };
    let active_caps = active_auth.capabilities();
    assert_eq!(active_caps.participation, ConversationParticipation::Active);
    assert!(active_caps.can_send && active_caps.can_invite && active_caps.can_disband);

    // Stamp ReInit tombstone + removed=true on engine G1 and observe GroupReinitialized.
    {
        let storage = app.account_storage("alice").unwrap();
        let mut stored_g1 = storage.get_group(&g1).unwrap();
        stored_g1.removed = true;
        stored_g1.reinitialized = Some(synthetic_reinit_tombstone(
            &stored_g1,
            &g2_placeholder,
            0x0020,
        ));
        storage.put_group(&stored_g1).unwrap();
    }
    let event = GroupEvent::GroupStateChanged {
        group_id: g1.clone(),
        epoch: EpochId(1),
        actor: None,
        change: GroupStateChange::GroupReinitialized {
            new_group_id: g2_placeholder,
            new_ciphersuite: 0x0020,
        },
        origin_commit_id: None,
    };
    let mut summary = SyncSummary::default();
    client
        .observe_event_projection_effects(&event, &mut summary)
        .unwrap();
    client
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();

    let projected = app.group("alice", &g1_hex).unwrap().unwrap();
    assert!(projected.reinitialized);
    assert!(!projected.disbanded);
    assert_eq!(projected.self_membership, SelfMembership::Member);

    let reinit_caps = ConversationAuthority {
        lifecycle: AppGroupLifecycleState::Reinitialized,
        ..active_auth
    }
    .capabilities();
    assert_eq!(
        reinit_caps.participation,
        ConversationParticipation::Unavailable
    );
    assert!(
        !reinit_caps.can_send
            && !reinit_caps.can_invite
            && !reinit_caps.can_edit_group
            && !reinit_caps.can_leave
            && !reinit_caps.can_disband
    );

    // Reopen app and check offline + hydrated state stay `Reinitialized` (never `Removed` or `Disbanded`).
    drop(client);
    drop(app);
    let reopened = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let query = ConversationWindowQuery {
        opening: ConversationOpenQuery {
            target: ConversationOpenTarget::Latest,
            limit: 20,
        },
        before_anchor: None,
    };
    let offline = reopened
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .conversation_account_snapshot(&g1_hex, query)
        .unwrap();
    assert!(offline.reinitialized);
    assert!(!offline.disbanded);

    let reopened_client = reopened.client("alice").await.unwrap();
    assert_eq!(reopened_client.state.label, alice.label);
    let after_reopen = reopened.group("alice", &g1_hex).unwrap().unwrap();
    assert!(after_reopen.reinitialized);
    assert!(!after_reopen.disbanded);
    assert_eq!(after_reopen.self_membership, SelfMembership::Member);
    assert_eq!(
        reopened_client
            .group_mls_state(&g1)
            .unwrap()
            .lifecycle_state,
        AppGroupLifecycleState::Reinitialized
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_push_rotation_retires_old_group_and_registers_rotated_successor() {
    let dir = tempfile::tempdir().unwrap();
    let alice = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let server = Keys::generate();
    let app = MarmotApp::with_relay(dir.path(), RELAY).with_test_relay_client(relay);
    let mut client = app.client("alice").await.unwrap();

    app.set_native_push_enabled("alice", true).unwrap();
    let reg1 = app
        .upsert_push_registration(
            "alice",
            PushPlatform::Fcm,
            "fcm-token-1",
            &server.public_key().to_hex(),
            Some(RELAY.to_owned()),
        )
        .unwrap();

    let g1 = client
        .create_group("Push Rotation Chat", &[])
        .await
        .unwrap()
        .operation
        .expect("G1");
    let g1_hex = hex_of(&g1);
    client.share_push_registration().await.unwrap();
    assert!(
        !app.stored_group_push_tokens("alice", &g1_hex)
            .unwrap()
            .is_empty()
    );

    // Seed remaining G1 push tables (gossip + stale removal row + pending share) to test full atomic retirement.
    {
        let storage = app.account_storage("alice").unwrap();
        let app_store = storage.app_storage();
        app_store
            .record_group_push_gossip_join(&g1_hex, 50)
            .unwrap();
        app.queue_push_registration_removal_for_group("alice", &g1_hex, &reg1)
            .unwrap();
        app.queue_push_registration_share_for_group("alice", &g1_hex, &reg1)
            .unwrap();
    }

    // Create engine-only G2 (no prior account_groups row) with rotated Nostr route and wire G1 -> G2.
    let g2 = create_engine_only_group(&mut client, "Push Rotation Chat", [0x22; 32]).await;
    let g2_hex = hex_of(&g2);
    assert!(app.group("alice", &g2_hex).unwrap().is_none());
    assert!(
        !app.stored_group_push_tokens("alice", &g1_hex)
            .unwrap()
            .is_empty()
    );
    let _ = client.take_queued_push_registration_share();

    stamp_authenticated_reinit_edge(&client, &g1, &g2, 0x0020, false);
    let mut summary = SyncSummary::default();
    let effects = AccountDeviceEffects {
        events: vec![
            GroupEvent::GroupStateChanged {
                group_id: g1.clone(),
                epoch: EpochId(1),
                actor: None,
                change: GroupStateChange::GroupReinitialized {
                    new_group_id: g2.clone(),
                    new_ciphersuite: 0x0020,
                },
                origin_commit_id: None,
            },
            GroupEvent::GroupCreated {
                group_id: g2.clone(),
            },
        ],
        ..Default::default()
    };
    client
        .observe_account_device_effects(
            &effects,
            &mut summary,
            "reinit-push-src",
            unix_now_seconds(),
        )
        .await
        .unwrap();
    client
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();
    let route_refresh = client.refresh_group_routes().unwrap();
    assert!(
        route_refresh.routing_changed,
        "ReInit must prune terminal G1 route and install rotated G2 route"
    );

    // G1 push state across all 4 tables is retired, and NO removal rumor was queued for G1.
    assert!(
        app.stored_group_push_tokens("alice", &g1_hex)
            .unwrap()
            .is_empty()
    );
    assert!(
        app.group_push_gossip_state("alice", &g1_hex)
            .unwrap()
            .is_none()
    );
    let removals = app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .pending_push_registration_removals()
        .unwrap();
    assert!(
        removals.iter().all(|r| r.group_id_hex != g1_hex),
        "ReInit must not queue removal rumor on dead G1: {removals:?}"
    );
    let pending = app
        .pending_push_registration_shares("alice", &reg1.token_fingerprint, reg1.updated_at_ms)
        .unwrap();
    assert!(
        pending.contains(&g2_hex) && !pending.contains(&g1_hex),
        "expected only G2 pending share queued atomically by save_account_projection_state, got {pending:?}"
    );
    assert!(summary.joined_groups.contains(&g2));
    assert!(
        client.has_pending_push_registration_work(),
        "new G2 row must report pending push registration work"
    );

    // Sharing now publishes a SignedRecord onto G2's Nostr group while leaving G1 empty.
    client.share_push_registration().await.unwrap();
    assert!(
        !app.stored_group_push_tokens("alice", &g2_hex)
            .unwrap()
            .is_empty(),
        "G2 must hold published SignedRecord push token after rotation"
    );
    assert!(
        app.stored_group_push_tokens("alice", &g1_hex)
            .unwrap()
            .is_empty()
    );

    // Subsequent push registration upserts queue G2 and exclude G1.
    let reg2 = app
        .upsert_push_registration(
            "alice",
            PushPlatform::Fcm,
            "fcm-token-2",
            &server.public_key().to_hex(),
            Some(RELAY.to_owned()),
        )
        .unwrap();
    assert_eq!(alice.label, "alice");
    let pending2 = app
        .pending_push_registration_shares("alice", &reg2.token_fingerprint, reg2.updated_at_ms)
        .unwrap();
    assert_eq!(pending2, vec![g2_hex]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_linked_sibling_auto_accepts_accepted_chat_and_preserves_other_cases() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        RELAY,
        MarmotAppConfig::white_noise().with_device_groups(true),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();

    // Case A: Accepted & archived G1 -> G2 auto-accepts via Welcome while preserving `archived = true`.
    let g1 = client
        .create_group("Accepted Archived", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let g1_hex = hex_of(&g1);
    client.set_group_archived(&g1, true).unwrap();
    let g2 = client
        .create_group("Accepted Archived", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let g2_hex = hex_of(&g2);
    {
        let rec = client.state.groups.get_hex_mut(&g2_hex).unwrap();
        rec.pending_confirmation = true;
        rec.archived = true;
    }
    client.mark_group_projection_dirty(&g2);
    client
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();
    stamp_authenticated_reinit_edge(&client, &g1, &g2, 0x0020, true);
    assert!(client.verified_reinit_origin(&g2).unwrap().is_some());

    let saved_g2 = observe_welcome_and_save(&app, &mut client, &g2, 0xaa, "case-a-src").await;
    assert!(!saved_g2.pending_confirmation);
    assert!(saved_g2.archived);
    assert_eq!(
        app.group("alice", &g1_hex).unwrap().unwrap().group_id_hex,
        g2_hex
    );
    assert!(
        app.exact_group("alice", &g1_hex)
            .unwrap()
            .unwrap()
            .reinitialized
    );

    // Case B: Pending-confirmation predecessor G1_p -> G2_p MUST NOT auto-accept.
    let g1_p = client
        .create_group("Pending Pred", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let g1_p_hex = hex_of(&g1_p);
    client
        .state
        .groups
        .get_hex_mut(&g1_p_hex)
        .unwrap()
        .pending_confirmation = true;
    client
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();
    let g2_p = create_engine_only_group(&mut client, "Pending Succ", [0xb2; 32]).await;
    // Simulate Welcome admission (not created_locally) so pending_confirmation stays set on effects and add_group.
    app.account_storage("alice")
        .unwrap()
        .put_invitation_admission(
            &g2_p,
            Some(&cgka_traits::group::InvitationAdmission {
                generation: [0x11; 32],
                created_locally: false,
                via_welcome: Some(MessageId::new(vec![0xcc; 32])),
            }),
        )
        .unwrap();
    stamp_authenticated_reinit_edge(&client, &g1_p, &g2_p, 0x0020, true);
    let saved_g2_p = observe_welcome_and_save(&app, &mut client, &g2_p, 0xcc, "case-b-src").await;
    assert!(
        saved_g2_p.pending_confirmation,
        "G2_p MUST stay pending when G1_p was pending"
    );
    let g2_p_hex = hex_of(&g2_p);
    client
        .state
        .groups
        .retain(|group| group.group_id_hex != g2_p_hex);
    client.add_group(&g2_p).unwrap();
    assert!(
        client
            .state_group_record(&g2_p)
            .unwrap()
            .pending_confirmation,
        "add_group recovery must keep G2_p pending when G1_p was pending"
    );

    // Case C: Declined predecessor G1_d -> G2_d MUST NOT auto-accept.
    let g1_d = client
        .create_group("Declined Pred", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let g1_d_hex = hex_of(&g1_d);
    let storage = app.account_storage("alice").unwrap();
    let adm = storage.invitation_admission(&g1_d).unwrap().unwrap();
    storage
        .app_storage()
        .record_invitation_decision(&g1_d_hex, adm.generation, true)
        .unwrap();
    let g2_d = create_engine_only_group(&mut client, "Declined Succ", [0xc2; 32]).await;
    stamp_authenticated_reinit_edge(&client, &g1_d, &g2_d, 0x0020, true);
    let saved_g2_d = observe_welcome_and_save(&app, &mut client, &g2_d, 0xc3, "case-c-src").await;
    assert!(saved_g2_d.pending_confirmation);

    // Case D: Locally deleted predecessor G1_del -> G2_del MUST NOT auto-accept.
    let g1_del = client
        .create_group("Deleted Pred", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let g2_del = create_engine_only_group(&mut client, "Deleted Succ", [0xd2; 32]).await;
    stamp_authenticated_reinit_edge(&client, &g1_del, &g2_del, 0x0020, true);
    assert!(client.delete_group_local(&g1_del).await.unwrap());
    let saved_g2_del =
        observe_welcome_and_save(&app, &mut client, &g2_del, 0xd3, "case-d-src").await;
    assert!(saved_g2_del.pending_confirmation);

    // Case E: Spoofed `reinit_origin` (no cgka_group_reinit_lineage edge) and normal non-ReInit group.
    let normal = create_engine_only_group(&mut client, "Normal Invite", [0xe1; 32]).await;
    assert!(client.verified_reinit_origin(&normal).unwrap().is_none());

    let mut spoofed = storage.get_group(&normal).unwrap();
    spoofed.reinit_origin = Some(GroupReInitLineage {
        old_group_id: g1.clone(),
        old_group_epoch: EpochId(99),
        welcome_digest: Some([0xaa; 32]),
        epoch1_external_ratchet_tree: None,
        reinit_welcome_verified: true,
    });
    storage.put_group(&spoofed).unwrap();
    assert!(client.verified_reinit_origin(&normal).unwrap().is_none());
    let saved_normal =
        observe_welcome_and_save(&app, &mut client, &normal, 0xe2, "case-e-src").await;
    assert!(saved_normal.pending_confirmation);

    // Case F (claude #1 & claude R2 #1 consent guards):
    // 1. Leaving or removal from G2 blocks BOTH stale sibling forwards (`reinit_welcome_verified = true`)
    //    and subsequent ordinary Delivery re-invites (`reinit_welcome_verified = false`).
    // 2. A declined successor G2_ds blocks a verified sibling forward (`invitation_allows_sibling_add`).
    // 3. An un-departed fresh G2_ord with `reinit_welcome_verified = false` stays pending.
    for (idx, departed) in [SelfMembership::Left, SelfMembership::Removed]
        .into_iter()
        .enumerate()
    {
        for (verified_forward, tag, welcome_base) in [
            (true, "stale-sibling", 0xd0_u8),
            (false, "reinvite", 0xdd_u8),
        ] {
            app.set_group_self_membership("alice", &g2_hex, departed)
                .unwrap();
            {
                let rec = client.state.groups.get_hex_mut(&g2_hex).unwrap();
                rec.pending_confirmation = false;
                rec.self_membership = departed;
            }
            client.mark_group_projection_dirty(&g2);
            client
                .save_state_with_pending_local_group_deletion_frontier_clears()
                .unwrap();

            stamp_authenticated_reinit_edge(&client, &g1, &g2, 0x0020, verified_forward);
            let after_reinvite = observe_welcome_and_save(
                &app,
                &mut client,
                &g2,
                welcome_base + idx as u8,
                &format!("{tag}-src-{idx}"),
            )
            .await;
            assert!(
                after_reinvite.pending_confirmation,
                "{tag} after {departed:?} MUST stay pending confirmation"
            );
        }
    }

    let g1_ds = client
        .create_group("Declined Succ Pred", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let g2_ds = create_engine_only_group(&mut client, "Declined Succ", [0xf1; 32]).await;
    let g2_ds_hex = hex_of(&g2_ds);
    stamp_authenticated_reinit_edge(&client, &g1_ds, &g2_ds, 0x0020, true);
    storage
        .put_invitation_admission(
            &g2_ds,
            Some(&cgka_traits::group::InvitationAdmission {
                generation: [0x77; 32],
                created_locally: false,
                via_welcome: Some(MessageId::new(vec![0x78; 32])),
            }),
        )
        .unwrap();
    storage
        .app_storage()
        .record_invitation_decision(&g2_ds_hex, [0x77; 32], true)
        .unwrap();
    let saved_g2_ds =
        observe_welcome_and_save(&app, &mut client, &g2_ds, 0x78, "declined-succ-src").await;
    assert!(
        saved_g2_ds.pending_confirmation,
        "declined successor MUST NOT auto-accept a verified sibling ReInit Welcome"
    );

    let g1_ord = client
        .create_group("Ordinary Pred", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let g2_ord = create_engine_only_group(&mut client, "Ordinary ReInvite", [0xf2; 32]).await;
    stamp_authenticated_reinit_edge(&client, &g1_ord, &g2_ord, 0x0020, false);
    let saved_g2_ord =
        observe_welcome_and_save(&app, &mut client, &g2_ord, 0x79, "ordinary-delivery-src").await;
    assert!(
        saved_g2_ord.pending_confirmation,
        "ordinary Delivery Welcome (reinit_welcome_verified = false) MUST stay pending confirmation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn welcome_and_terminal_reinit_without_app_projection_drains_effects_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();

    // Create an engine-only group (no account_groups row in memory or SQLite) and mark it removed + ReInit-terminal.
    let g_unproj =
        create_engine_only_group(&mut client, "Unprojected Terminal ReInit", [0x44; 32]).await;
    let g_unproj_hex = hex_of(&g_unproj);
    let g_succ = GroupId::new(vec![0x55; 16]);
    {
        let storage = app.account_storage("alice").unwrap();
        let mut stored = storage.get_group(&g_unproj).unwrap();
        stored.removed = true;
        stored.reinitialized = Some(synthetic_reinit_tombstone(&stored, &g_succ, 0x0020));
        storage.put_group(&stored).unwrap();
    }
    assert!(app.group("alice", &g_unproj_hex).unwrap().is_none());

    let effects = AccountDeviceEffects {
        events: vec![
            GroupEvent::GroupJoined {
                group_id: g_unproj.clone(),
                via_welcome: MessageId::new(vec![0xab; 32]),
                welcomer: Some(MemberId::new(vec![0xcd; 32])),
                explicitly_confirmed: false,
                forwarded: Default::default(),
            },
            GroupEvent::GroupStateChanged {
                group_id: g_unproj.clone(),
                epoch: EpochId(1),
                actor: None,
                change: GroupStateChange::GroupReinitialized {
                    new_group_id: g_succ,
                    new_ciphersuite: 0x0020,
                },
                origin_commit_id: None,
            },
        ],
        ..Default::default()
    };
    let mut summary = SyncSummary::default();
    client
        .observe_account_device_effects(&effects, &mut summary, "terminal-batch-src", unix_now_seconds())
        .await
        .expect("Welcome + terminal ReInit without prior app projection must not fail with UnknownGroup");
    assert!(
        client.pending_applied_effects.is_empty(),
        "effects batch must drain without remaining stuck for retry"
    );
    assert!(app.group("alice", &g_unproj_hex).unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locally_created_reinit_successor_crash_between_membership_restore_and_checkpoint_stays_pending()
 {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();

    let g1 = client
        .create_group("Pred", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let g2_local = client
        .create_group("Local Succ", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let g2_local_hex = hex_of(&g2_local);
    let initial = app.group("alice", &g2_local_hex).unwrap().unwrap();
    assert!(!initial.pending_confirmation);
    assert!(initial.via_welcome_message_id_hex.is_none());

    // After removal, simulate an authenticated sibling ReInit Welcome where crash happens right after
    // `restore_joined_self_membership` commits `self_membership = Member` before checkpoint save.
    stamp_authenticated_reinit_edge(&client, &g1, &g2_local, 0x0020, true);
    app.set_group_self_membership("alice", &g2_local_hex, SelfMembership::Removed)
        .unwrap();
    {
        let rec = client.state.groups.get_hex_mut(&g2_local_hex).unwrap();
        rec.pending_confirmation = false;
        rec.self_membership = SelfMembership::Removed;
    }
    client.mark_group_projection_dirty(&g2_local);
    client
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();

    let reinvite_evt = GroupEvent::GroupJoined {
        group_id: g2_local.clone(),
        via_welcome: MessageId::new(vec![0xee; 32]),
        welcomer: Some(MemberId::new(vec![0xef; 32])),
        explicitly_confirmed: false,
        forwarded: Default::default(),
    };
    let mut summary = SyncSummary::default();
    client
        .observe_account_device_effects(
            &AccountDeviceEffects {
                events: vec![reinvite_evt.clone()],
                ..Default::default()
            },
            &mut summary,
            "crash-window-src",
            unix_now_seconds(),
        )
        .await
        .unwrap();

    // Crash BEFORE `save_state_with_pending_local_group_deletion_frontier_clears()`: SQLite has
    // `Member`, `pending_confirmation = false`, and `via_welcome_message_id_hex = None`.
    let crashed_row = app.group("alice", &g2_local_hex).unwrap().unwrap();
    assert_eq!(crashed_row.self_membership, SelfMembership::Member);
    assert!(!crashed_row.pending_confirmation);
    assert!(crashed_row.via_welcome_message_id_hex.is_none());

    drop(client);
    drop(app);
    let reopened = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut reopened_client = reopened.client("alice").await.unwrap();
    let mut replay_summary = SyncSummary::default();
    reopened_client
        .observe_account_device_effects(
            &AccountDeviceEffects {
                events: vec![reinvite_evt],
                ..Default::default()
            },
            &mut replay_summary,
            "crash-replay-src",
            unix_now_seconds(),
        )
        .await
        .unwrap();
    reopened_client
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();
    let after_replay = reopened.group("alice", &g2_local_hex).unwrap().unwrap();
    assert!(
        after_replay.pending_confirmation,
        "replaying GroupJoined on a resolved locally-created successor without prior Welcome MUST stay pending confirmation"
    );
}

/// A reinitialized group whose successor never joins tells the host so
/// (mdk#4185): `group`, `groups` and the runtime's conversation snapshot all
/// name the successor and read `Awaiting`, then `NotReceived` once the notice
/// delay has passed since the group settled, and dismissing the notice
/// through the runtime erases the engine's resumption secret and reads
/// `Dismissed`. Catches a status missing from any read path, a delay the
/// reads ignore, a published snapshot that keeps the old status, and a
/// dismissal that never reaches the engine.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_successor_not_received_reads_on_the_group_record_until_dismissed() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let g1 = client
        .create_group("Successor Wait Chat", &[])
        .await
        .unwrap()
        .operation
        .expect("G1");
    let g1_hex = hex_of(&g1);
    let g2 = GroupId::new(vec![0x77; 16]);

    let storage = app.account_storage("alice").unwrap();
    let mut stored_g1 = storage.get_group(&g1).unwrap();
    stored_g1.removed = true;
    stored_g1.reinitialized = Some(ReInitTombstone {
        resumption_psk_erased: false,
        abandonment_deadline: unix_now_seconds() + 30 * 24 * 60 * 60,
        ..synthetic_reinit_tombstone(&stored_g1, &g2, 0x0020)
    });
    storage.put_group(&stored_g1).unwrap();
    let event = GroupEvent::GroupStateChanged {
        group_id: g1.clone(),
        epoch: EpochId(1),
        actor: None,
        change: GroupStateChange::GroupReinitialized {
            new_group_id: g2.clone(),
            new_ciphersuite: 0x0020,
        },
        origin_commit_id: None,
    };
    client
        .observe_event_projection_effects(&event, &mut SyncSummary::default())
        .unwrap();
    client
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();

    let assert_status = |record: AppGroupRecord, expected: AppReInitSuccessorStatus| {
        assert!(record.reinitialized);
        assert_eq!(record.successor_group_id_hex, Some(hex_of(&g2)));
        assert_eq!(record.successor_status, Some(expected));
    };
    let read = |expected: AppReInitSuccessorStatus| {
        assert_status(app.group("alice", &g1_hex).unwrap().unwrap(), expected);
        let listed = app
            .groups("alice")
            .unwrap()
            .into_iter()
            .find(|group| group.group_id_hex == g1_hex)
            .expect("an unjoined successor keeps G1 listed");
        assert_status(listed, expected);
    };
    let chat_view_contains = |view: storage_sqlite::ChatListView| -> bool {
        app.account_storage("alice")
            .unwrap()
            .app_storage()
            .chat_list_ids(view, unix_now_seconds() as i64)
            .unwrap()
            .iter()
            .any(|id| id == &g1_hex)
    };
    let has_reinit_system_row = || -> bool {
        app.messages("alice").unwrap().into_iter().any(|row| {
            row.group_id_hex == g1_hex
                && row.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                && row.plaintext.contains("\"group_reinitialized\"")
        })
    };
    read(AppReInitSuccessorStatus::Awaiting);
    assert!(
        chat_view_contains(storage_sqlite::ChatListView::Chats),
        "an awaiting reinitialized chat must stay in Chats instead of vanishing into Left"
    );
    assert!(
        !chat_view_contains(storage_sqlite::ChatListView::Left),
        "an awaiting reinitialized chat must not be moved to Left"
    );
    assert!(
        !has_reinit_system_row(),
        "Phase 1 settlement must not synthesize a past-tense group_reinitialized row before G_new stitches"
    );

    let mut stored_g1 = storage.get_group(&g1).unwrap();
    stored_g1.reinitialized.as_mut().unwrap().settled_at =
        unix_now_seconds() - crate::REINIT_SUCCESSOR_NOTICE_DELAY_SECS;
    storage.put_group(&stored_g1).unwrap();
    read(AppReInitSuccessorStatus::NotReceived);
    assert!(chat_view_contains(storage_sqlite::ChatListView::Chats));
    drop(client);

    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    let snapshot = runtime
        .group_conversation_snapshot("alice", &g1)
        .await
        .unwrap();
    assert_status(snapshot.group, AppReInitSuccessorStatus::NotReceived);

    runtime
        .dismiss_reinit_successor_notice("alice", &g1)
        .await
        .unwrap();
    let tombstone = storage.get_group(&g1).unwrap().reinitialized.unwrap();
    assert!(tombstone.dismissed && tombstone.resumption_psk_erased);
    read(AppReInitSuccessorStatus::Dismissed);
    assert!(
        !chat_view_contains(storage_sqlite::ChatListView::Chats),
        "dismissing the successor-not-received notice moves the chat out of Chats"
    );
    assert!(
        chat_view_contains(storage_sqlite::ChatListView::Left),
        "dismissing the successor-not-received notice moves the chat to Left"
    );
    assert!(
        !has_reinit_system_row(),
        "dismissing a failed upgrade must never synthesize a group_reinitialized row"
    );
    let snapshot = runtime
        .group_conversation_snapshot("alice", &g1)
        .await
        .unwrap();
    assert_status(snapshot.group, AppReInitSuccessorStatus::Dismissed);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_mls_state_encryption_status_tracks_active_suite_and_hides_terminal_records() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());

    // Create a classical group (0x0001).
    let classical_app = MarmotApp::with_relay_and_config(
        dir.path(),
        RELAY,
        MarmotAppConfig::white_noise().with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID]),
    )
    .with_test_relay_client(relay.clone());
    let (g_classical, g_pred) = {
        let mut client = classical_app.client("alice").await.unwrap();
        let g_classical = client
            .create_group("Classical Chat", &[])
            .await
            .unwrap()
            .operation
            .expect("classical group");
        let g_pred = client
            .create_group("Upgrading Chat", &[])
            .await
            .unwrap()
            .operation
            .expect("predecessor group");
        let state = client.group_mls_state(&g_classical).unwrap();
        assert_eq!(state.ciphersuite, DEFAULT_CIPHERSUITE_ID);
        assert_eq!(state.encryption_status, AppGroupEncryptionStatus::Classical);
        (g_classical, g_pred)
    };
    drop(classical_app);

    // Reopen with default suites (includes PQ 0x0020).
    let pq_app =
        MarmotApp::with_relay_and_config(dir.path(), RELAY, MarmotAppConfig::white_noise())
            .with_test_relay_client(relay.clone());
    let (g_pq, g_succ, g_retired, g_removed, g_disbanded) = {
        let mut client = pq_app.client("alice").await.unwrap();
        let g_pq = client
            .create_group("Fresh PQ Chat", &[])
            .await
            .unwrap()
            .operation
            .expect("pq group");
        let g_succ = client
            .create_group("Upgrading Chat", &[])
            .await
            .unwrap()
            .operation
            .expect("successor group");
        let g_retired = client
            .create_group("Retired PQ Chat", &[])
            .await
            .unwrap()
            .operation
            .expect("retired group");
        let g_removed = client
            .create_group("Removed PQ Chat", &[])
            .await
            .unwrap()
            .operation
            .expect("removed group");
        let g_disbanded = client
            .create_group("Disbanded PQ Chat", &[])
            .await
            .unwrap()
            .operation
            .expect("disbanded group");

        let pq_suite = client.group_mls_state(&g_pq).unwrap().ciphersuite;
        assert!(
            marmot_session::is_post_quantum_ciphersuite_id(pq_suite),
            "default white_noise config should create a post-quantum group, got {pq_suite:#06x}"
        );

        assert_eq!(
            client
                .group_mls_state(&g_classical)
                .unwrap()
                .encryption_status,
            AppGroupEncryptionStatus::Classical
        );
        assert_eq!(
            client.group_mls_state(&g_pq).unwrap().encryption_status,
            AppGroupEncryptionStatus::PostQuantum
        );

        // Stitch classical predecessor -> PQ successor: both resolve to the active successor.
        reinit_continuity::record_and_stitch_reinit(&mut client, &g_pred, &g_succ, pq_suite);
        assert_eq!(
            client.group_mls_state(&g_succ).unwrap().encryption_status,
            AppGroupEncryptionStatus::PostQuantum
        );
        assert_eq!(
            client.group_mls_state(&g_pred).unwrap().encryption_status,
            AppGroupEncryptionStatus::PostQuantum
        );

        (g_pq, g_succ, g_retired, g_removed, g_disbanded)
    };

    // Stamp terminal tombstones directly so the test exercises the exact
    // storage shapes `group_mls_state_unchecked` classifies without waiting on
    // convergence timers: a reinitialized predecessor retaining its historical
    // ciphersuite, a removed group whose OpenMLS state is still present, and a
    // disbanded tombstone.
    {
        let storage = pq_app.account_storage("alice").unwrap();
        let mut stored_retired = storage.get_group(&g_retired).unwrap();
        let missing_successor = GroupId::new(vec![0x99; 16]);
        stored_retired.reinitialized = Some(synthetic_reinit_tombstone(
            &stored_retired,
            &missing_successor,
            0x0020,
        ));
        storage.put_group(&stored_retired).unwrap();

        let mut stored_removed = storage.get_group(&g_removed).unwrap();
        stored_removed.removed = true;
        storage.put_group(&stored_removed).unwrap();

        let mut stored_disbanded = storage.get_group(&g_disbanded).unwrap();
        stored_disbanded.disbanded = Some(cgka_traits::DisbandTombstone {
            epoch: stored_disbanded.epoch,
            actor: stored_disbanded.members[0].id.clone(),
            origin_commit_id: None,
            commit_digest: [0; 32],
            local_was_committer_leaf: false,
            former_members: stored_disbanded.members.clone(),
            announced: true,
        });
        storage.put_group(&stored_disbanded).unwrap();
    }
    drop(pq_app);

    let reopened =
        MarmotApp::with_relay_and_config(dir.path(), RELAY, MarmotAppConfig::white_noise())
            .with_test_relay_client(relay);
    let client = reopened.client("alice").await.unwrap();

    // Terminal reinitialized predecessor with historical non-zero ciphersuite -> Unavailable.
    let retired_state = client.group_mls_state(&g_retired).unwrap();
    assert_eq!(
        retired_state.lifecycle_state,
        AppGroupLifecycleState::Reinitialized
    );
    assert_ne!(retired_state.ciphersuite, 0);
    assert_eq!(
        retired_state.encryption_status,
        AppGroupEncryptionStatus::Unavailable
    );

    // Terminal removed group whose historical MLS ciphersuite is still readable
    // (and whose lifecycle_state stays Stable) -> Unavailable.
    let removed_state = client.group_mls_state(&g_removed).unwrap();
    assert_eq!(
        removed_state.lifecycle_state,
        AppGroupLifecycleState::Stable
    );
    assert_ne!(removed_state.ciphersuite, 0);
    assert_eq!(
        removed_state.encryption_status,
        AppGroupEncryptionStatus::Unavailable
    );

    // Terminal disbanded group (ciphersuite == 0) -> Unavailable.
    let disbanded_state = client.group_mls_state(&g_disbanded).unwrap();
    assert_eq!(
        disbanded_state.lifecycle_state,
        AppGroupLifecycleState::Disbanded
    );
    assert_eq!(disbanded_state.ciphersuite, 0);
    assert_eq!(
        disbanded_state.encryption_status,
        AppGroupEncryptionStatus::Unavailable
    );

    // Active groups keep their status after reopen.
    assert_eq!(
        client
            .group_mls_state(&g_classical)
            .unwrap()
            .encryption_status,
        AppGroupEncryptionStatus::Classical
    );
    assert_eq!(
        client.group_mls_state(&g_pq).unwrap().encryption_status,
        AppGroupEncryptionStatus::PostQuantum
    );
    assert_eq!(
        client.group_mls_state(&g_succ).unwrap().encryption_status,
        AppGroupEncryptionStatus::PostQuantum
    );

    // Direct suite classifier fails closed for zero and unknown/unoperated suites.
    assert_eq!(
        AppGroupEncryptionStatus::from_live_ciphersuite(0),
        AppGroupEncryptionStatus::Unavailable
    );
    assert_eq!(
        AppGroupEncryptionStatus::from_live_ciphersuite(0xffff),
        AppGroupEncryptionStatus::Unavailable
    );
    assert_eq!(
        AppGroupEncryptionStatus::from_live_ciphersuite(DEFAULT_CIPHERSUITE_ID),
        AppGroupEncryptionStatus::Classical
    );
    assert_eq!(
        AppGroupEncryptionStatus::from_live_ciphersuite(0x0020),
        AppGroupEncryptionStatus::PostQuantum
    );

    // Missing/unknown ciphersuites and serde default deserialization fail closed to Unavailable.
    let deserialized: AppGroupMlsState = serde_json::from_value(serde_json::json!({
        "group_id_hex": hex_of(&g_classical),
        "protocol_profile": "current",
        "lifecycle_state": "stable",
        "epoch": 0,
        "member_count": 1,
        "required_app_components": [],
        "disbanding_enabled": false,
    }))
    .unwrap();
    assert_eq!(
        deserialized.encryption_status,
        AppGroupEncryptionStatus::Unavailable
    );
}
