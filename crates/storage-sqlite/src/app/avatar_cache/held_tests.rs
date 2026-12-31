//! A held chat's avatars (a pending invitation, an ended membership) are
//! fetched only once the host asks for one or the hold ends. A blocked
//! account's (a blocked peer's picture, a blocked member's own) are fetched
//! only once the account is unblocked, whatever the host asks (mdk#4230).
use super::*;
use crate::{
    ChatListAvatar, ConversationPresentation, PresentationResolution, PresentationSource,
    PresentationText, SqliteAccountStorage, StoredChatPresentation,
};

const GROUP: &str = "11";

fn peer() -> String {
    "bb".repeat(32)
}

fn remote(key: &str) -> SelectedAvatar {
    SelectedAvatar::RemoteImage {
        url: format!("https://example.com/{key}.png"),
        cache_key: key.into(),
    }
}

fn encrypted(key: &str) -> SelectedAvatar {
    SelectedAvatar::EncryptedGroupImage {
        image: ChatListAvatar {
            image_hash_hex: "cc".repeat(32),
            image_key_hex: "dd".repeat(32),
            image_nonce_hex: "ee".repeat(12),
            image_upload_key_hex: String::new(),
            media_type: Some("image/png".into()),
        },
        cache_key: key.into(),
    }
}

/// A two-account chat; `pending` makes it an invitation not yet accepted.
fn chat(pending: bool) -> (SqliteAccountStorage, SqliteAppStorage) {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let conn = store.lock().unwrap();
    conn.execute(
        "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at, member_count, pending_confirmation)
         VALUES (?1, 'fixture', '', 7, 2, ?2)",
        params![GROUP, pending],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO chat_list_rows(group_id_hex, activity_sort_at, updated_at, pending_confirmation)
         VALUES (?1, 19, 7, ?2)",
        params![GROUP, pending],
    )
    .unwrap();
    drop(conn);
    app.set_chat_presentation_members(GROUP, &["aa".repeat(32), peer()])
        .unwrap();
    (store, app)
}

/// Commits `avatar` as the chat's selected presentation: the peer's picture
/// for a `RemoteImage`, the group's image otherwise.
fn select(app: &SqliteAppStorage, avatar: SelectedAvatar, revision: u64) {
    let source = if matches!(avatar, SelectedAvatar::RemoteImage { .. }) {
        PresentationSource::PeerProfile
    } else {
        PresentationSource::Group
    };
    let value = StoredChatPresentation {
        presentation: ConversationPresentation {
            title: PresentationText::Literal("Chat".into()),
            avatar,
            title_source: PresentationSource::PeerProfile,
            avatar_source: source,
            peer_id: Some(peer()),
            resolution: PresentationResolution::Cached,
        },
        profile_version: Some(ChatPresentationVersion {
            store_epoch: vec![3; 16],
            revision,
        }),
    };
    let input = app.chat_presentation_input(GROUP).unwrap().unwrap();
    assert_eq!(
        app.store_chat_presentation(&input, &value).unwrap(),
        crate::ChatPresentationWrite::Applied
    );
}

fn execute(store: &SqliteAccountStorage, sql: &str) {
    store.lock().unwrap().execute(sql, [GROUP]).unwrap();
}

/// What the avatar pass would fetch now, after the bootstrap pass.
fn claimable(app: &SqliteAppStorage) -> Option<SelectedAvatar> {
    while app.bootstrap_avatar_acquisition().unwrap() {}
    app.claim_avatar_acquisition(0)
        .unwrap()
        .map(|job| job.descriptor)
}

/// The host's click: a request for the chat avatar target the screen shows.
fn host_request(app: &SqliteAppStorage, avatar: &SelectedAvatar) {
    let target = app
        .avatar_target_presentation(GROUP, None, avatar, 0)
        .unwrap()
        .unwrap()
        .target;
    let requested = app.request_avatar_target(&target, avatar, None, 0).unwrap();
    assert!(requested.reference.is_some());
}

fn request_member(app: &SqliteAppStorage) -> ChatPresentationVersion {
    let version = ChatPresentationVersion {
        store_epoch: vec![3; 16],
        revision: 1,
    };
    app.request_identity_avatar_acquisition(GROUP, &peer(), &remote("member"), &version)
        .unwrap();
    version
}

fn refresh_member(
    app: &SqliteAppStorage,
    version: ChatPresentationVersion,
) -> AvatarIdentityDemand {
    let identity = app.requested_avatar_identities_after("").unwrap().remove(0);
    let newer = ChatPresentationVersion {
        revision: 2,
        ..version
    };
    app.maintain_identity_avatar_acquisition(&identity, &remote("member-changed"), &newer)
        .unwrap();
    identity
}

fn block_peer(store: &SqliteAccountStorage) {
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES (?1, 0, 1)",
            [peer()],
        )
        .unwrap();
}

#[test]
fn pending_invitation_avatar_waits_for_a_host_request() {
    for avatar in [remote("peer"), encrypted("group")] {
        let (_store, app) = chat(true);
        select(&app, avatar.clone(), 1);
        assert!(app.chat_avatar_reference(GROUP).unwrap().is_some());
        assert!(claimable(&app).is_none());
        assert_eq!(app.avatar_work_schedule().unwrap(), (None, false));
        host_request(&app, &avatar);
        assert!(claimable(&app) == Some(avatar));
    }
}

#[test]
fn accepting_an_invitation_queues_its_avatar() {
    let (store, app) = chat(true);
    select(&app, remote("peer"), 1);
    assert!(claimable(&app).is_none());
    // The projection accepts through an upsert, whose ABORT policy a trigger's
    // own conflict clause cannot soften, while bootstrap work may be queued.
    execute(
        &store,
        "INSERT INTO avatar_acquisition_bootstrap(group_id_hex) VALUES (?1)",
    );
    execute(
        &store,
        "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at)
         VALUES (?1, 'fixture', '', 8)
         ON CONFLICT(group_id_hex) DO UPDATE SET pending_confirmation = 0",
    );
    assert!(claimable(&app) == Some(remote("peer")));
}

#[test]
fn decline_and_removal_drop_queued_avatar_work() {
    let (store, app) = chat(true);
    select(&app, remote("peer"), 1);
    host_request(&app, &remote("peer"));
    // A decline records the Leave before it clears the invitation.
    execute(
        &store,
        "UPDATE account_groups SET self_membership = 'left' WHERE group_id_hex = ?1",
    );
    execute(
        &store,
        "UPDATE account_groups SET pending_confirmation = 0, archived = 1 WHERE group_id_hex = ?1",
    );
    assert!(claimable(&app).is_none());
    app.maintain_chat_avatar(GROUP, Some(&remote("peer")), &remote("changed"))
        .unwrap();
    assert!(claimable(&app).is_none());

    let (store, app) = chat(false);
    select(&app, encrypted("group"), 1);
    execute(
        &store,
        "UPDATE account_groups SET self_membership = 'removed' WHERE group_id_hex = ?1",
    );
    assert!(claimable(&app).is_none());
}

#[test]
fn blocked_peer_avatar_waits_until_unblocked() {
    let (store, app) = chat(false);
    select(&app, remote("peer"), 1);
    // The host also registered the peer's own avatar, as a conversation
    // header does.
    let version = request_member(&app);
    block_peer(&store);
    assert!(claimable(&app).is_none());
    select(&app, remote("changed"), 2);
    refresh_member(&app, version);
    assert!(claimable(&app).is_none());
    store
        .lock()
        .unwrap()
        .execute("DELETE FROM user_blocks", [])
        .unwrap();
    assert!(claimable(&app) == Some(remote("changed")));
}

#[test]
fn blocked_member_identity_waits_in_an_unheld_chat() {
    let (store, app) = chat(false);
    // A group image, so the chat itself is not held by the block.
    select(&app, encrypted("group"), 1);
    assert!(claimable(&app) == Some(encrypted("group")));
    let version = request_member(&app);
    block_peer(&store);
    refresh_member(&app, version);
    assert!(claimable(&app).is_none());
}

#[test]
fn bootstrap_and_identity_maintenance_queue_nothing_for_a_pending_invitation() {
    let (store, app) = chat(true);
    select(&app, remote("peer"), 1);
    // A chat stored before this account had any avatar work.
    execute(
        &store,
        "INSERT INTO avatar_acquisition_bootstrap(group_id_hex) VALUES (?1)",
    );
    assert!(claimable(&app).is_none());
    let version = request_member(&app);
    assert!(
        claimable(&app) == Some(remote("member")),
        "a host-registered identity is the host's request"
    );
    let identity = refresh_member(&app, version);
    assert!(app.avatar_reference(&identity.owner).unwrap().is_some());
    assert!(claimable(&app).is_none());
}

/// mdk#4230: a host's view of the block list can be stale, so its request for
/// a blocked account's avatar, made before or after the block, fetches nothing
/// and refreshes nothing until the account is unblocked.
#[test]
fn host_requests_never_fetch_a_blocked_accounts_avatar() {
    let (store, app) = chat(false);
    select(&app, remote("peer"), 1);
    // Fetched and due for refresh before the block.
    let job = app.claim_avatar_acquisition(0).unwrap().unwrap();
    assert!(app.settle_avatar_acquisition(&job, Some(5)).unwrap());
    block_peer(&store);
    // A stale screen asks again for the peer's picture and its own avatar.
    host_request(&app, &remote("peer"));
    request_member(&app);
    assert!(
        app.claim_avatar_acquisition(u64::MAX >> 2)
            .unwrap()
            .is_none()
    );
    assert_eq!(app.avatar_work_schedule().unwrap(), (None, false));
    for member in [None, Some(peer())] {
        let avatar = if member.is_some() {
            remote("member")
        } else {
            remote("peer")
        };
        let presentation = app
            .avatar_target_presentation(GROUP, member.as_deref(), &avatar, 0)
            .unwrap()
            .unwrap();
        assert_eq!(
            presentation.acquisition,
            Some(AvatarAcquisitionState::HeldForBlockedAccount)
        );
    }
    store
        .lock()
        .unwrap()
        .execute("DELETE FROM user_blocks", [])
        .unwrap();
    let mut fetched = Vec::new();
    while let Some(job) = app.claim_avatar_acquisition(0).unwrap() {
        fetched.push(job.descriptor);
    }
    assert!(fetched.contains(&remote("peer")) && fetched.contains(&remote("member")));
}

/// mdk#4230: the hold follows the block list, not the identity's request
/// registration. Registrations and assets are evicted by separate recency
/// (a read refreshes the asset only), so a registration can be dropped while
/// its asset and queued refresh stay.
#[test]
fn a_blocked_members_avatar_stays_held_without_its_registration() {
    let (store, app) = chat(false);
    request_member(&app);
    store
        .lock()
        .unwrap()
        .execute("DELETE FROM avatar_identity_demand", [])
        .unwrap();
    block_peer(&store);
    assert!(
        app.claim_avatar_acquisition(u64::MAX >> 2)
            .unwrap()
            .is_none()
    );
}

/// RemoteImage avatars auto-load from arbitrary hosts for accepted chats,
/// members of accepted chats, Nostr follows, explicit trusted senders, own
/// account, and explicitly tapped owners; pending/ended chats from strangers
/// remain gated by `TrustedServersOnly`, while `TrustedOnly`, network rules,
/// `acquire_public_avatars = false`, and `user_blocks` remain enforced.
#[test]
fn remote_image_avatars_respect_automatic_fetch_policy_filter() {
    let (store, app) = chat(true);
    let version = ChatPresentationVersion {
        store_epoch: vec![4; 16],
        revision: 1,
    };
    let untrusted_peer = "44".repeat(32);
    let trusted_peer = "55".repeat(32);
    let own_account = "66".repeat(32);
    let followed_peer = "99".repeat(32);
    let untrusted_remote = SelectedAvatar::RemoteImage {
        cache_key: "k:untrusted".into(),
        url: "https://attacker.example/avatar.png".into(),
    };
    let trusted_host_remote = SelectedAvatar::RemoteImage {
        cache_key: "k:trusted-host".into(),
        url: "https://media.trusted.example/avatar.png".into(),
    };
    let trusted_sender_remote = SelectedAvatar::RemoteImage {
        cache_key: "k:trusted-sender".into(),
        url: "https://other.example/avatar.png".into(),
    };
    let followed_remote = SelectedAvatar::RemoteImage {
        cache_key: "k:followed".into(),
        url: "https://nostr.build/followed.png".into(),
    };
    app.request_identity_avatar_acquisition(GROUP, &untrusted_peer, &untrusted_remote, &version)
        .unwrap();

    let strict_filter = crate::AvatarWorkFilter {
        acquire_public_avatars: true,
        include_public: true,
        own_account_id_hex: Some(own_account.clone()),
        sender_audience: crate::AutoFetchSenderAudience::AllMembers,
        host_policy: crate::AutoFetchHostPolicy::TrustedServersOnly,
        trusted_origins: vec!["https://media.trusted.example".into()],
        followed_accounts: std::collections::HashSet::from([followed_peer.clone()]),
    };
    let allowed = |peer: &str, url: &str, filter: &crate::AvatarWorkFilter| {
        app.avatar_remote_image_allowed(GROUP, Some(peer), url, filter)
            .unwrap()
    };
    let claim = |filter: &crate::AvatarWorkFilter| {
        app.claim_avatar_acquisition_filtered(u64::MAX >> 2, filter)
            .unwrap()
    };
    // Pending chat + untrusted host + untrusted stranger -> held (not scheduled, not claimed).
    assert_eq!(
        app.avatar_work_schedule_filtered(&strict_filter).unwrap(),
        (None, false)
    );
    assert!(claim(&strict_filter).is_none());
    assert!(!allowed(
        &untrusted_peer,
        "https://attacker.example/avatar.png",
        &strict_filter
    ));

    // Pending chat + Nostr follow on arbitrary host -> allowed without redirect restriction.
    app.request_identity_avatar_acquisition(GROUP, &followed_peer, &followed_remote, &version)
        .unwrap();
    assert!(allowed(
        &followed_peer,
        "https://nostr.build/followed.png",
        &strict_filter
    ));
    let claimed_followed = claim(&strict_filter).unwrap();
    assert!(claimed_followed.descriptor == followed_remote);
    assert!(!claimed_followed.restrict_redirects_to_trusted_origins());

    // Pending chat + deployment-trusted host under AllMembers + TrustedServersOnly ->
    // allowed, with redirects restricted to trusted origins.
    app.request_identity_avatar_acquisition(GROUP, &untrusted_peer, &trusted_host_remote, &version)
        .unwrap();
    assert!(allowed(
        &untrusted_peer,
        "https://media.trusted.example/avatar.png",
        &strict_filter
    ));
    let claimed = claim(&strict_filter).unwrap();
    assert!(claimed.descriptor == trusted_host_remote);
    assert!(claimed.restrict_redirects_to_trusted_origins());

    // Prefix lookalike host must NOT match trusted origin.
    assert!(!allowed(
        &untrusted_peer,
        "https://media.trusted.example.evil.com/avatar.png",
        &strict_filter
    ));

    // TrustedOnly: requires explicit sender trust (or own account), even on a trusted host
    // or for a Nostr follow.
    let trusted_only_filter = crate::AvatarWorkFilter {
        sender_audience: crate::AutoFetchSenderAudience::TrustedOnly,
        ..strict_filter.clone()
    };
    assert!(!allowed(
        &untrusted_peer,
        "https://media.trusted.example/avatar.png",
        &trusted_only_filter
    ));
    assert!(!allowed(
        &followed_peer,
        "https://nostr.build/followed.png",
        &trusted_only_filter
    ));
    assert!(allowed(
        &own_account,
        "https://attacker.example/own.png",
        &trusted_only_filter
    ));

    app.request_identity_avatar_acquisition(GROUP, &trusted_peer, &trusted_sender_remote, &version)
        .unwrap();
    assert!(claim(&trusted_only_filter).is_none());
    app.set_trusted_fetch_sender(&trusted_peer, true, 10)
        .unwrap();
    let claimed_trusted = claim(&trusted_only_filter).unwrap();
    assert!(claimed_trusted.descriptor == trusted_sender_remote);
    assert!(!claimed_trusted.restrict_redirects_to_trusted_origins());

    // include_public = false (e.g. Restricted/Lockdown Mode or remote_avatars = Never):
    // automatic RemoteImage denied, EncryptedGroupImage still allowed.
    let encrypted = SelectedAvatar::EncryptedGroupImage {
        cache_key: "k:group-img".into(),
        image: crate::ChatListAvatar {
            image_hash_hex: "aa".repeat(32),
            image_key_hex: "bb".repeat(32),
            image_nonce_hex: "cc".repeat(12),
            image_upload_key_hex: "dd".repeat(32),
            media_type: Some("image/png".into()),
        },
    };
    app.request_avatar_acquisition("chat:encrypted", &encrypted, true)
        .unwrap();
    let restricted_filter = crate::AvatarWorkFilter {
        include_public: false,
        ..trusted_only_filter
    };
    let claimed_group = claim(&restricted_filter).unwrap();
    assert!(claimed_group.descriptor == encrypted);

    // sync_avatar_policy_holds persists policy_held = 1 without altering state/due
    // so snapshots and subscriptions report HeldForPolicy and due-work scans skip
    // held rows, then releases them back to Queued when the policy permits them.
    let held_peer = "77".repeat(32);
    app.request_identity_avatar_acquisition(GROUP, &held_peer, &untrusted_remote, &version)
        .unwrap();
    let sync =
        |now, filter: &crate::AvatarWorkFilter, peer: &str, avatar: &SelectedAvatar, expected| {
            assert!(app.sync_avatar_policy_holds(now, filter).unwrap());
            let view = app
                .avatar_target_presentation(GROUP, Some(peer), avatar, now)
                .unwrap()
                .unwrap();
            assert_eq!(view.acquisition, Some(expected));
        };
    sync(
        20,
        &strict_filter,
        &held_peer,
        &untrusted_remote,
        AvatarAcquisitionState::HeldForPolicy,
    );
    let allow_all_filter = crate::AvatarWorkFilter::allow_all_public();
    sync(
        25,
        &allow_all_filter,
        &held_peer,
        &untrusted_remote,
        AvatarAcquisitionState::Queued,
    );

    // Regression for review-local R3 (`claude #1`): holding and releasing a
    // cached idle avatar (state = 0, future refresh `due`) must preserve both
    // `state = 0` and its original `due` timestamp instead of re-queueing it
    // for immediate re-download.
    let idle_peer = "88".repeat(32);
    let idle_remote = SelectedAvatar::RemoteImage {
        cache_key: "k:idle-refresh".into(),
        url: "https://media.trusted.example/idle.png".into(),
    };
    app.request_identity_avatar_acquisition(GROUP, &idle_peer, &idle_remote, &version)
        .unwrap();
    let idle_ref = app
        .avatar_target_presentation(GROUP, Some(&idle_peer), &idle_remote, 25)
        .unwrap()
        .unwrap()
        .reference
        .unwrap();
    let future_refresh_due: i64 = 100_000;
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE avatar_acquisition SET state = 0, due = ?2 WHERE token = ?1",
            rusqlite::params![&idle_ref.token, future_refresh_due],
        )
        .unwrap();
    }
    let offline_filter = crate::AvatarWorkFilter {
        include_public: false,
        ..strict_filter.clone()
    };
    sync(
        30,
        &offline_filter,
        &idle_peer,
        &idle_remote,
        AvatarAcquisitionState::HeldForPolicy,
    );
    sync(
        35,
        &strict_filter,
        &idle_peer,
        &idle_remote,
        AvatarAcquisitionState::Idle,
    );
    let (state_after, due_after): (i64, Option<i64>) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT state, due FROM avatar_acquisition WHERE token = ?1",
            [&idle_ref.token],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(state_after, 0, "idle avatar must stay Idle after release");
    assert_eq!(
        due_after,
        Some(future_refresh_due),
        "idle avatar refresh deadline must be preserved across hold/release"
    );
}

#[test]
fn accepted_chat_and_explicit_tap_allow_arbitrary_remote_avatar_hosts() {
    let (store, app) = chat(false);
    let version = ChatPresentationVersion {
        store_epoch: vec![4; 16],
        revision: 1,
    };
    let peer_in_accepted = peer();
    let arbitrary_remote = SelectedAvatar::RemoteImage {
        cache_key: "k:nostr-build".into(),
        url: "https://image.nostr.build/peer.png".into(),
    };
    select(&app, arbitrary_remote.clone(), 1);

    let strict_filter = crate::AvatarWorkFilter {
        acquire_public_avatars: true,
        include_public: true,
        own_account_id_hex: Some("aa".repeat(32)),
        sender_audience: crate::AutoFetchSenderAudience::AllMembers,
        host_policy: crate::AutoFetchHostPolicy::TrustedServersOnly,
        trusted_origins: vec!["https://media.trusted.example".into()],
        followed_accounts: std::collections::HashSet::new(),
    };

    // Accepted DM/group auto-loads arbitrary hosts without redirect restriction.
    assert!(
        app.avatar_remote_image_allowed(
            GROUP,
            None,
            "https://image.nostr.build/peer.png",
            &strict_filter,
        )
        .unwrap()
    );
    let claimed = app
        .claim_avatar_acquisition_filtered(10, &strict_filter)
        .unwrap()
        .expect("accepted chat avatar on arbitrary host must be claimable");
    assert!(claimed.descriptor == arbitrary_remote);
    assert!(!claimed.restrict_redirects_to_trusted_origins());

    // A second pending chat with the same peer (already a member of the accepted
    // chat) also auto-loads from arbitrary hosts.
    let pending_group = "22";
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at, member_count, pending_confirmation)
             VALUES (?1, 'fixture', '', 7, 2, 1)",
            [pending_group],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chat_list_rows(group_id_hex, activity_sort_at, updated_at, pending_confirmation)
             VALUES (?1, 20, 7, 1)",
            [pending_group],
        )
        .unwrap();
    }
    assert!(
        app.avatar_remote_image_allowed(
            pending_group,
            Some(&peer_in_accepted),
            "https://image.nostr.build/peer.png",
            &strict_filter,
        )
        .unwrap()
    );

    // A stranger in the pending chat is held until explicitly tapped.
    let stranger = "cc".repeat(32);
    let stranger_remote = SelectedAvatar::RemoteImage {
        cache_key: "k:stranger".into(),
        url: "https://stranger.example/avatar.png".into(),
    };
    let stranger_target = app
        .avatar_target_presentation(pending_group, Some(&stranger), &stranger_remote, 10)
        .unwrap()
        .unwrap()
        .target;
    let initial = app
        .request_avatar_target(&stranger_target, &stranger_remote, Some(&version), 10)
        .unwrap();
    let initial_ref = initial.reference.as_ref().unwrap();
    app.set_avatar_policy_held(initial_ref, true, 10).unwrap();
    assert!(
        app.claim_avatar_acquisition_filtered(10, &strict_filter)
            .unwrap()
            .is_none()
    );

    // Explicit tap marks the row explicit_request = 1, clears policy_held, and
    // persists the owner in approved_avatar_owners.
    let tapped = app
        .request_explicit_avatar_target(&stranger_target, &stranger_remote, Some(&version), 15)
        .unwrap();
    assert_eq!(tapped.acquisition, Some(AvatarAcquisitionState::Queued));
    assert_eq!(
        app.approved_avatar_owners().unwrap(),
        vec![stranger.clone()]
    );

    // Even under Restricted/Never (include_public = false), the explicitly tapped
    // job is claimable and sync_avatar_policy_holds does not re-hold it.
    let restricted_filter = crate::AvatarWorkFilter {
        include_public: false,
        ..strict_filter.clone()
    };
    assert!(
        !app.sync_avatar_policy_holds(16, &restricted_filter)
            .unwrap()
    );
    let claimed_tapped = app
        .claim_avatar_acquisition_filtered(16, &restricted_filter)
        .unwrap()
        .expect("explicitly tapped avatar must be claimable even when include_public = false");
    assert!(claimed_tapped.is_explicit());
    assert!(claimed_tapped.descriptor == stranger_remote);

    // When the stranger later changes their profile picture, approved_avatar_owners
    // keeps them allowed automatically under AllMembers without another tap.
    let stranger_remote_v2 = SelectedAvatar::RemoteImage {
        cache_key: "k:stranger-v2".into(),
        url: "https://stranger.example/avatar-v2.png".into(),
    };
    assert!(
        app.avatar_remote_image_allowed(
            pending_group,
            Some(&stranger),
            "https://stranger.example/avatar-v2.png",
            &strict_filter,
        )
        .unwrap()
    );

    // Regression (`codex #2`): under TrustedOnly, approved_avatar_owners must NOT
    // bypass sender_audience for an untrusted sender's future URLs or refreshes.
    let trusted_only_filter = crate::AvatarWorkFilter {
        sender_audience: crate::AutoFetchSenderAudience::TrustedOnly,
        ..strict_filter.clone()
    };
    assert!(
        !app.avatar_remote_image_allowed(
            pending_group,
            Some(&stranger),
            "https://stranger.example/avatar-v2.png",
            &trusted_only_filter,
        )
        .unwrap(),
        "TrustedOnly must reject future automatic fetches for a previously tapped untrusted owner"
    );

    // Regression (`codex #1` + `claude #2`): settling a tapped fetch clears the
    // one-shot `explicit_request` bypass so the 24 h refresh obeys `Restricted` /
    // `include_public = false`, while still allowing refresh when `include_public = true`.
    let image = crate::AvatarImage::new(vec![1; 8], crate::AvatarImageFormat::Png, 1, 1).unwrap();
    let refresh_due = 86_400;
    assert_eq!(
        app.complete_avatar_acquisition(&claimed_tapped, &image, Some(refresh_due))
            .unwrap(),
        crate::AvatarPublishResult::Published {
            content_revision: 1
        }
    );
    assert!(
        app.sync_avatar_policy_holds(refresh_due, &restricted_filter)
            .unwrap(),
        "settled tapped avatar's future refresh must be held under include_public = false"
    );
    assert!(
        app.claim_avatar_acquisition_filtered(refresh_due, &restricted_filter)
            .unwrap()
            .is_none(),
        "settled tapped avatar's 24 h refresh must not bypass Restricted/Never"
    );
    assert!(
        app.sync_avatar_policy_holds(refresh_due, &strict_filter)
            .unwrap(),
        "releasing back to AllMembers + include_public = true restores refresh via approved_avatar_owners"
    );
    assert!(
        app.claim_avatar_acquisition_filtered(refresh_due, &strict_filter)
            .unwrap()
            .is_some()
    );

    // Blocking the stranger deletes their approved_avatar_owners entry and
    // refuses even explicit taps with HeldForBlockedAccount.
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES (?1, 0, 20)",
            [&stranger],
        )
        .unwrap();
    }
    assert!(app.approved_avatar_owners().unwrap().is_empty());
    let stranger_v2_target = app
        .avatar_target_presentation(pending_group, Some(&stranger), &stranger_remote_v2, 20)
        .unwrap()
        .unwrap()
        .target;
    let blocked_tap = app
        .request_explicit_avatar_target(
            &stranger_v2_target,
            &stranger_remote_v2,
            Some(&version),
            20,
        )
        .unwrap();
    assert_eq!(
        blocked_tap.acquisition,
        Some(AvatarAcquisitionState::HeldForBlockedAccount)
    );
    assert!(app.approved_avatar_owners().unwrap().is_empty());
    assert!(
        app.claim_avatar_acquisition_filtered(20, &strict_filter)
            .unwrap()
            .is_none()
    );
}

/// Regression (`claude #1` + `claude #2`):
/// 1. Members of a 3+ member accepted group (whose `chat_presentation_members`
///    is empty because that table stores only 2-party chats) still auto-load in
///    a new pending DM via `cgka_committed_roster_members`.
/// 2. An ownerless group `avatar_url` tapped once retains `user_approved = 1`
///    after settlement so it refreshes under `AllMembers` while still being
///    held under `include_public = false` or `TrustedOnly`.
#[test]
fn multi_member_accepted_group_roster_and_ownerless_group_avatar_approval() {
    use crate::base::test_support::{gid, sample_group};
    use cgka_traits::storage::{CommittedMembers, GroupStorage};
    use cgka_traits::types::MemberId;

    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();

    let alice_id = "aa".repeat(32);
    let bob_id = "bb".repeat(32);
    let carol_id = "cc".repeat(32);
    let group_id = gid(0x42);
    let group_hex = hex::encode(group_id.as_slice());

    // Accepted 3-member group with a committed roster and NO chat_presentation_members rows.
    let record = sample_group(group_id.clone(), 1, 3);
    let committed = CommittedMembers::from_ids(vec![
        MemberId::new(hex::decode(&alice_id).unwrap()),
        MemberId::new(hex::decode(&bob_id).unwrap()),
        MemberId::new(hex::decode(&carol_id).unwrap()),
    ]);
    store.put_group_with_roster(&record, &committed).unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at, member_count, pending_confirmation)
             VALUES (?1, 'fixture', 'Team', 7, 3, 0)",
            [&group_hex],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chat_list_rows(group_id_hex, activity_sort_at, updated_at, pending_confirmation)
             VALUES (?1, 19, 7, 0)",
            [&group_hex],
        )
        .unwrap();
    }
    // Setting 3 members intentionally clears chat_presentation_members (2-party only).
    app.set_chat_presentation_members(
        &group_hex,
        &[alice_id.clone(), bob_id.clone(), carol_id.clone()],
    )
    .unwrap();
    let pres_count: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM chat_presentation_members WHERE group_id_hex = ?1",
            [&group_hex],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pres_count, 0);

    // Pending DM invite from Carol (member of the 3-person accepted group).
    let pending_dm = "99".repeat(16);
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at, member_count, pending_confirmation)
             VALUES (?1, 'fixture', '', 8, 2, 1)",
            [&pending_dm],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chat_list_rows(group_id_hex, activity_sort_at, updated_at, pending_confirmation)
             VALUES (?1, 20, 8, 1)",
            [&pending_dm],
        )
        .unwrap();
    }
    let strict_filter = crate::AvatarWorkFilter {
        acquire_public_avatars: true,
        include_public: true,
        own_account_id_hex: Some(alice_id),
        sender_audience: crate::AutoFetchSenderAudience::AllMembers,
        host_policy: crate::AutoFetchHostPolicy::TrustedServersOnly,
        trusted_origins: vec!["https://media.trusted.example".into()],
        followed_accounts: std::collections::HashSet::new(),
    };
    assert!(
        app.avatar_remote_image_allowed(
            &pending_dm,
            Some(&carol_id),
            "https://nostr.build/carol.png",
            &strict_filter,
        )
        .unwrap(),
        "member of an accepted 3+ person group must auto-load in a pending DM via committed roster"
    );

    // Ownerless group avatar URL in a pending group: tapping sets both
    // explicit_request and user_approved; after settlement explicit_request
    // clears while user_approved keeps refreshes working under AllMembers.
    let pending_group = "77".repeat(16);
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at, member_count, pending_confirmation)
             VALUES (?1, 'fixture', 'Pending Group', 9, 4, 1)",
            [&pending_group],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chat_list_rows(group_id_hex, activity_sort_at, updated_at, pending_confirmation)
             VALUES (?1, 21, 9, 1)",
            [&pending_group],
        )
        .unwrap();
    }
    let group_url_avatar = SelectedAvatar::RemoteImage {
        cache_key: "k:pending-group-url".into(),
        url: "https://third-party.example/group.png".into(),
    };
    let input = app
        .chat_presentation_input(&pending_group)
        .unwrap()
        .unwrap();
    app.store_chat_presentation(
        &input,
        &StoredChatPresentation {
            presentation: ConversationPresentation {
                title: PresentationText::Literal("Pending Group".into()),
                avatar: group_url_avatar.clone(),
                title_source: PresentationSource::Group,
                avatar_source: PresentationSource::Group,
                peer_id: None,
                resolution: PresentationResolution::Cached,
            },
            profile_version: None,
        },
    )
    .unwrap();
    let target = app
        .avatar_target_presentation(&pending_group, None, &group_url_avatar, 10)
        .unwrap()
        .unwrap()
        .target;
    let tapped = app
        .request_explicit_avatar_target(&target, &group_url_avatar, None, 10)
        .unwrap();
    assert_eq!(tapped.acquisition, Some(AvatarAcquisitionState::Queued));
    let job = app
        .claim_avatar_acquisition_filtered(10, &strict_filter)
        .unwrap()
        .unwrap();
    assert!(job.is_explicit());
    let image = crate::AvatarImage::new(vec![2; 8], crate::AvatarImageFormat::Png, 1, 1).unwrap();
    let refresh_due = 90_000;
    app.complete_avatar_acquisition(&job, &image, Some(refresh_due))
        .unwrap();

    // Held under Restricted (include_public = false)...
    let restricted = crate::AvatarWorkFilter {
        include_public: false,
        ..strict_filter.clone()
    };
    assert!(
        app.sync_avatar_policy_holds(refresh_due, &restricted)
            .unwrap()
    );
    assert!(
        app.claim_avatar_acquisition_filtered(refresh_due, &restricted)
            .unwrap()
            .is_none()
    );
    // ...release back so policy_held = 0, then verify TrustedOnly itself holds
    // the row (without relying on the prior Restricted hold)...
    assert!(
        app.sync_avatar_policy_holds(refresh_due, &strict_filter)
            .unwrap()
    );
    let trusted_only = crate::AvatarWorkFilter {
        sender_audience: crate::AutoFetchSenderAudience::TrustedOnly,
        ..strict_filter.clone()
    };
    assert!(
        app.sync_avatar_policy_holds(refresh_due, &trusted_only)
            .unwrap()
    );
    assert!(
        app.claim_avatar_acquisition_filtered(refresh_due, &trusted_only)
            .unwrap()
            .is_none()
    );
    // ...and still allowed to refresh under AllMembers + include_public = true via user_approved!
    assert!(
        app.sync_avatar_policy_holds(refresh_due, &strict_filter)
            .unwrap()
    );
    let refresh_job = app
        .claim_avatar_acquisition_filtered(refresh_due, &strict_filter)
        .unwrap()
        .expect(
            "tapped ownerless group avatar must keep refreshing under AllMembers via user_approved",
        );
    assert!(!refresh_job.is_explicit());
}

/// Regression (Round 2 / Arbiter): the one-shot `explicit_request` bypass is
/// armed only when an immediate fetch is queued and consumed atomically at
/// claim time, so cached re-taps, retryable failures, and interrupted claims
/// all obey `Restricted` / `Never` / `TrustedOnly` while remaining claimable
/// (with `is_explicit() == false`) when automatic policy permits.
#[test]
fn explicit_request_one_shot_bypass_closes_cached_retap_retry_and_restart_paths() {
    let (_store, app) = chat(true);
    let version = ChatPresentationVersion {
        store_epoch: vec![4; 16],
        revision: 1,
    };
    let strict_filter = crate::AvatarWorkFilter {
        acquire_public_avatars: true,
        include_public: true,
        own_account_id_hex: Some("aa".repeat(32)),
        sender_audience: crate::AutoFetchSenderAudience::AllMembers,
        host_policy: crate::AutoFetchHostPolicy::TrustedServersOnly,
        trusted_origins: vec!["https://media.trusted.example".into()],
        followed_accounts: std::collections::HashSet::new(),
    };
    let restricted_filter = crate::AvatarWorkFilter {
        include_public: false,
        ..strict_filter.clone()
    };
    let image = crate::AvatarImage::new(vec![1; 8], crate::AvatarImageFormat::Png, 1, 1).unwrap();

    // 1. Cached re-tap path: tap -> claim -> settle with future refresh -> re-tap
    // while already cached & idle -> future refresh must stay held under Restricted
    // and become claimable without explicit bypass when automatic policy permits.
    let cached_peer = "41".repeat(32);
    let cached_remote = SelectedAvatar::RemoteImage {
        cache_key: "k:cached-retap".into(),
        url: "https://stranger.example/cached.png".into(),
    };
    let cached_target = app
        .avatar_target_presentation(GROUP, Some(&cached_peer), &cached_remote, 10)
        .unwrap()
        .unwrap()
        .target;
    app.request_explicit_avatar_target(&cached_target, &cached_remote, Some(&version), 10)
        .unwrap();
    let job = app
        .claim_avatar_acquisition_filtered(10, &restricted_filter)
        .unwrap()
        .expect("initial tap on missing avatar must claim under Restricted");
    assert!(job.is_explicit());
    let refresh_due = 86_400;
    app.complete_avatar_acquisition(&job, &image, Some(refresh_due))
        .unwrap();
    assert!(
        app.sync_avatar_policy_holds(15, &restricted_filter)
            .unwrap()
    );
    // User taps the already-cached avatar again while Restricted.
    let retapped = app
        .request_explicit_avatar_target(&cached_target, &cached_remote, Some(&version), 15)
        .unwrap();
    assert_eq!(
        retapped.acquisition,
        Some(AvatarAcquisitionState::HeldForPolicy),
        "re-tapping an already-cached idle avatar under Restricted must not arm explicit_request"
    );
    assert!(
        !app.sync_avatar_policy_holds(refresh_due, &restricted_filter)
            .unwrap()
    );
    assert!(
        app.claim_avatar_acquisition_filtered(refresh_due, &restricted_filter)
            .unwrap()
            .is_none(),
        "cached re-tap must not bypass Restricted on the 24 h refresh"
    );
    assert!(
        app.sync_avatar_policy_holds(refresh_due, &strict_filter)
            .unwrap()
    );
    let refresh_job = app
        .claim_avatar_acquisition_filtered(refresh_due, &strict_filter)
        .unwrap()
        .expect("settled cached avatar must refresh automatically once policy permits");
    assert!(!refresh_job.is_explicit());
    app.complete_avatar_acquisition(&refresh_job, &image, None)
        .unwrap();

    // 2. Retryable failure path: tap -> claim -> fail_avatar_acquisition(retryable=true) ->
    // subsequent automatic retry must be held under Restricted and claimable
    // without explicit bypass once automatic policy permits.
    let retry_peer = "42".repeat(32);
    let retry_remote = SelectedAvatar::RemoteImage {
        cache_key: "k:retry-fail".into(),
        url: "https://stranger.example/retry.png".into(),
    };
    let retry_target = app
        .avatar_target_presentation(GROUP, Some(&retry_peer), &retry_remote, 20)
        .unwrap()
        .unwrap()
        .target;
    app.request_explicit_avatar_target(&retry_target, &retry_remote, Some(&version), 20)
        .unwrap();
    let retry_job = app
        .claim_avatar_acquisition_filtered(20, &restricted_filter)
        .unwrap()
        .expect("initial tap must claim under Restricted");
    assert!(retry_job.is_explicit());
    assert!(app.fail_avatar_acquisition(&retry_job, 20, true).unwrap());
    assert!(
        app.sync_avatar_policy_holds(1_000, &restricted_filter)
            .unwrap()
    );
    assert!(
        app.claim_avatar_acquisition_filtered(1_000, &restricted_filter)
            .unwrap()
            .is_none(),
        "automatic retry after a failed tap must not bypass Restricted"
    );
    assert!(app.sync_avatar_policy_holds(1_000, &strict_filter).unwrap());
    let retried = app
        .claim_avatar_acquisition_filtered(1_000, &strict_filter)
        .unwrap()
        .expect("failed tapped avatar must retry automatically once policy permits");
    assert!(!retried.is_explicit());
    app.complete_avatar_acquisition(&retried, &image, None)
        .unwrap();

    // 3. Interrupted claim (restart) path: tap -> claim -> resume_avatar_acquisition ->
    // resumed job must be held under Restricted and claimable without explicit
    // bypass once automatic policy permits.
    let restart_peer = "43".repeat(32);
    let restart_remote = SelectedAvatar::RemoteImage {
        cache_key: "k:restart".into(),
        url: "https://stranger.example/restart.png".into(),
    };
    let restart_target = app
        .avatar_target_presentation(GROUP, Some(&restart_peer), &restart_remote, 30)
        .unwrap()
        .unwrap()
        .target;
    app.request_explicit_avatar_target(&restart_target, &restart_remote, Some(&version), 30)
        .unwrap();
    let interrupted = app
        .claim_avatar_acquisition_filtered(30, &restricted_filter)
        .unwrap()
        .expect("initial tap must claim under Restricted");
    assert!(interrupted.is_explicit());
    app.resume_avatar_acquisition().unwrap();
    assert!(
        app.sync_avatar_policy_holds(35, &restricted_filter)
            .unwrap()
    );
    assert!(
        app.claim_avatar_acquisition_filtered(35, &restricted_filter)
            .unwrap()
            .is_none(),
        "resumed attempt after crash must not inherit explicit bypass under Restricted"
    );
    assert!(app.sync_avatar_policy_holds(35, &strict_filter).unwrap());
    let resumed = app
        .claim_avatar_acquisition_filtered(35, &strict_filter)
        .unwrap()
        .expect("resumed tapped avatar must run automatically once policy permits");
    assert!(!resumed.is_explicit());
}

/// Regression (`codex` blocker): blocking a peer whose `avatar_identity_demand`
/// registration was evicted must still clear `approved_avatar_owners`,
/// `avatar_acquisition.user_approved`, and `avatar_acquisition.explicit_request`
/// so neither durable approval nor a one-shot bypass survives after unblocking.
#[test]
fn blocking_peer_after_demand_eviction_clears_explicit_request_and_user_approved() {
    let (store, app) = chat(true);
    let stranger = peer();
    let version = ChatPresentationVersion {
        store_epoch: vec![7; 16],
        revision: 1,
    };
    let remote_avatar = SelectedAvatar::RemoteImage {
        cache_key: "k:evicted-block".into(),
        url: "https://stranger.example/evicted-block.png".into(),
    };
    let target = app
        .avatar_target_presentation(GROUP, Some(&stranger), &remote_avatar, 10)
        .unwrap()
        .unwrap()
        .target;
    app.request_explicit_avatar_target(&target, &remote_avatar, Some(&version), 10)
        .unwrap();
    assert_eq!(
        app.approved_avatar_owners().unwrap(),
        vec![stranger.clone()]
    );

    // Evict avatar_identity_demand (as capacity eviction can do independently of
    // avatar_assets / avatar_acquisition), then block and later unblock the peer.
    store
        .lock()
        .unwrap()
        .execute("DELETE FROM avatar_identity_demand", [])
        .unwrap();
    block_peer(&store);
    assert!(app.approved_avatar_owners().unwrap().is_empty());

    store
        .lock()
        .unwrap()
        .execute("DELETE FROM user_blocks WHERE public_key = ?1", [&stranger])
        .unwrap();

    let strict_filter = AvatarWorkFilter {
        acquire_public_avatars: true,
        include_public: true,
        own_account_id_hex: Some("aa".repeat(32)),
        sender_audience: crate::AutoFetchSenderAudience::AllMembers,
        host_policy: crate::AutoFetchHostPolicy::TrustedServersOnly,
        trusted_origins: vec!["https://blossom.primal.net".into()],
        followed_accounts: std::collections::HashSet::new(),
    };
    let restricted_filter = AvatarWorkFilter {
        include_public: false,
        ..strict_filter.clone()
    };
    assert!(
        app.claim_avatar_acquisition_filtered(20, &restricted_filter)
            .unwrap()
            .is_none(),
        "explicit_request must not survive block/unblock after demand eviction"
    );
    assert!(
        app.claim_avatar_acquisition_filtered(20, &strict_filter)
            .unwrap()
            .is_none(),
        "user_approved must not survive block/unblock after demand eviction"
    );
    assert!(
        !app.avatar_remote_image_allowed(
            GROUP,
            Some(&stranger),
            "https://stranger.example/evicted-block.png",
            &strict_filter,
        )
        .unwrap()
    );
}

/// Regression (`claude` should-fix): a permanent failure (`state = 4`) from a
/// redirect-restricted attempt (`restrict_redirects_to_trusted_origins = true`)
/// must stay blocked while pending, then requeue automatically once policy
/// becomes unrestricted (e.g. accepting the chat), whereas a non-restricted
/// permanent failure stays blocked.
#[test]
fn restricted_redirect_refusal_requeues_when_policy_becomes_unrestricted() {
    let (store, app) = chat(true);
    let stranger = peer();
    let other_peer = "77".repeat(32);
    let version = ChatPresentationVersion {
        store_epoch: vec![8; 16],
        revision: 1,
    };
    let trusted_remote = SelectedAvatar::RemoteImage {
        cache_key: "k:redirect-trusted".into(),
        url: "https://blossom.primal.net/redirect.png".into(),
    };
    let strict_filter = AvatarWorkFilter {
        acquire_public_avatars: true,
        include_public: true,
        own_account_id_hex: Some("aa".repeat(32)),
        sender_audience: crate::AutoFetchSenderAudience::AllMembers,
        host_policy: crate::AutoFetchHostPolicy::TrustedServersOnly,
        trusted_origins: vec!["https://blossom.primal.net".into()],
        followed_accounts: std::collections::HashSet::new(),
    };

    // Pending chat on trusted origin: claimed with redirect restriction, then
    // permanently refused (e.g. off-origin redirect).
    let target = app
        .avatar_target_presentation(GROUP, Some(&stranger), &trusted_remote, 10)
        .unwrap()
        .unwrap()
        .target;
    app.request_avatar_target(&target, &trusted_remote, Some(&version), 10)
        .unwrap();
    let restricted_job = app
        .claim_avatar_acquisition_filtered(10, &strict_filter)
        .unwrap()
        .expect("trusted-origin avatar in pending chat must be claimable");
    assert!(restricted_job.restrict_redirects_to_trusted_origins());
    assert!(
        app.fail_avatar_acquisition(&restricted_job, 10, false)
            .unwrap()
    );

    // While still pending (still restricted), it stays Blocked and unscheduled.
    assert!(
        !app.sync_avatar_policy_holds(20, &strict_filter).unwrap(),
        "still-restricted Blocked row must not requeue while chat is pending"
    );
    assert_eq!(
        app.avatar_work_schedule_filtered(&strict_filter).unwrap(),
        (None, false)
    );
    assert!(
        app.claim_avatar_acquisition_filtered(20, &strict_filter)
            .unwrap()
            .is_none()
    );

    // Accept the chat: verdict becomes unrestricted, schedule wakes immediately,
    // sync requeues the restricted refusal, and claim runs unrestricted.
    execute(
        &store,
        "UPDATE account_groups SET pending_confirmation = 0 WHERE group_id_hex = ?1",
    );
    execute(
        &store,
        "UPDATE chat_list_rows SET pending_confirmation = 0 WHERE group_id_hex = ?1",
    );
    while app.bootstrap_avatar_acquisition().unwrap() {}
    assert_eq!(
        app.avatar_work_schedule_filtered(&strict_filter).unwrap(),
        (Some(0), false),
        "restricted refusal must schedule work immediately once policy becomes unrestricted"
    );
    assert!(
        app.sync_avatar_policy_holds(30, &strict_filter).unwrap(),
        "sync must requeue restricted refusal once policy becomes unrestricted"
    );
    let unrestricted_job = app
        .claim_avatar_acquisition_filtered(30, &strict_filter)
        .unwrap()
        .expect("requeued avatar must claim unrestricted after chat accept");
    assert!(!unrestricted_job.restrict_redirects_to_trusted_origins());

    // A permanent failure on an already-unrestricted attempt must NOT requeue.
    let bad_remote = SelectedAvatar::RemoteImage {
        cache_key: "k:unrestricted-bad".into(),
        url: "https://attacker.example/bad.png".into(),
    };
    let bad_target = app
        .avatar_target_presentation(GROUP, Some(&other_peer), &bad_remote, 40)
        .unwrap()
        .unwrap()
        .target;
    app.request_avatar_target(&bad_target, &bad_remote, Some(&version), 40)
        .unwrap();
    let bad_job = app
        .claim_avatar_acquisition_filtered(40, &strict_filter)
        .unwrap()
        .unwrap();
    assert!(!bad_job.restrict_redirects_to_trusted_origins());
    assert!(app.fail_avatar_acquisition(&bad_job, 40, false).unwrap());
    assert!(
        !app.sync_avatar_policy_holds(50, &strict_filter).unwrap(),
        "unrestricted permanent failure must remain Blocked"
    );
    assert!(
        app.claim_avatar_acquisition_filtered(50, &strict_filter)
            .unwrap()
            .is_none()
    );
}

#[test]
fn sync_avatar_policy_holds_batches_queries_and_skips_write_tx_when_idle() {
    use crate::base::test_support::sample_group;
    use cgka_traits::storage::{CommittedMembers, CommittedRosterStorage};
    use cgka_traits::types::{GroupId, MemberId};
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::RefCell;

    thread_local! {
        static TRACE_SQL: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }
    fn record_sql(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(_, sql) = event {
            TRACE_SQL.with(|log| log.borrow_mut().push(sql.to_owned()));
        }
    }
    let trace_call =
        |store: &SqliteAccountStorage, run: &dyn Fn() -> bool| -> (bool, Vec<String>) {
            TRACE_SQL.with(|log| log.borrow_mut().clear());
            store
                .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(record_sql))
                .unwrap();
            let changed = run();
            store
                .trace_queries_for_test(TraceEventCodes::empty(), None)
                .unwrap();
            let sqls = TRACE_SQL.with(|log| std::mem::take(&mut *log.borrow_mut()));
            (changed, sqls)
        };

    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();

    let own_pk = "01".repeat(32);
    let trusted_pk = "02".repeat(32);
    let approved_pk = "03".repeat(32);
    let followed_pk = "04".repeat(32);
    let committed_roster_pk = "05".repeat(32);
    let pres_member_pk = "06".repeat(32);

    app.set_trusted_fetch_sender(&trusted_pk, true, 1).unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO approved_avatar_owners(public_key, created_at) VALUES (?1, 1)",
            [&approved_pk],
        )
        .unwrap();

    // Seed two accepted anchor chats that carry committed-roster and
    // presentation-member memberships for `committed_roster_pk` and `pres_member_pk`.
    {
        let conn = store.lock().unwrap();
        for group_hex in ["aa01", "aa02"] {
            conn.execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at, member_count, pending_confirmation)
                 VALUES (?1, 'fixture', '', 7, 2, 0)",
                [group_hex],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO chat_list_rows(group_id_hex, activity_sort_at, updated_at, pending_confirmation)
                 VALUES (?1, 19, 7, 0)",
                [group_hex],
            )
            .unwrap();
        }
    }
    let anchor_gid = GroupId::new(hex::decode("aa01").unwrap());
    store
        .put_group(&sample_group(anchor_gid.clone(), 1, 2))
        .unwrap();
    store
        .put_committed_roster(
            &anchor_gid,
            &CommittedMembers::from_ids(vec![MemberId::new(
                hex::decode(&committed_roster_pk).unwrap(),
            )]),
        )
        .unwrap();
    app.set_chat_presentation_members("aa02", &[own_pk.clone(), pres_member_pk.clone()])
        .unwrap();

    let version = ChatPresentationVersion {
        store_epoch: vec![9; 16],
        revision: 1,
    };

    // Seed 24 pending chats (12 chat-level avatars + 12 identity avatars)
    // exercising every remote-image policy branch plus disallowed strangers.
    let mut expected_held_by_owner: std::collections::HashMap<String, bool> =
        std::collections::HashMap::new();
    let branch_cases: Vec<(String, String, bool)> = vec![
        (
            trusted_pk.clone(),
            "https://stranger.example/trusted.png".into(),
            false,
        ),
        (
            own_pk.clone(),
            "https://stranger.example/own.png".into(),
            false,
        ),
        (
            approved_pk.clone(),
            "https://stranger.example/approved.png".into(),
            false,
        ),
        (
            followed_pk.clone(),
            "https://stranger.example/followed.png".into(),
            false,
        ),
        (
            committed_roster_pk.clone(),
            "https://stranger.example/roster.png".into(),
            false,
        ),
        (
            pres_member_pk.clone(),
            "https://stranger.example/pres.png".into(),
            false,
        ),
        (
            "07".repeat(32),
            "https://blossom.primal.net/trusted-origin.png".into(),
            false,
        ),
    ];

    for idx in 0u8..24 {
        let group_hex = format!("b0{idx:02x}");
        let is_accepted_chat = idx == 7;
        let pending = i64::from(!is_accepted_chat);
        let (member_pk, url, expected_held) = if let Some(case) = branch_cases.get(idx as usize) {
            case.clone()
        } else if is_accepted_chat {
            (
                "08".repeat(32),
                "https://stranger.example/accepted-chat.png".into(),
                false,
            )
        } else {
            (
                format!("{:02x}", 0x20 + idx).repeat(32),
                format!("https://stranger.example/stranger-{idx}.png"),
                true,
            )
        };
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at, member_count, pending_confirmation)
                 VALUES (?1, 'fixture', '', 7, 2, ?2)",
                params![group_hex, pending],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO chat_list_rows(group_id_hex, activity_sort_at, updated_at, pending_confirmation)
                 VALUES (?1, 19, 7, ?2)",
                params![group_hex, pending],
            )
            .unwrap();
        }
        app.set_chat_presentation_members(&group_hex, &[own_pk.clone(), member_pk.clone()])
            .unwrap();
        let avatar = SelectedAvatar::RemoteImage {
            url,
            cache_key: format!("k:batch-{idx}"),
        };
        if idx % 2 == 0 {
            let value = StoredChatPresentation {
                presentation: ConversationPresentation {
                    title: PresentationText::Literal(format!("Chat {idx}")),
                    avatar: avatar.clone(),
                    title_source: PresentationSource::PeerProfile,
                    avatar_source: PresentationSource::PeerProfile,
                    peer_id: Some(member_pk.clone()),
                    resolution: PresentationResolution::Cached,
                },
                profile_version: Some(version.clone()),
            };
            let input = app.chat_presentation_input(&group_hex).unwrap().unwrap();
            assert_eq!(
                app.store_chat_presentation(&input, &value).unwrap(),
                crate::ChatPresentationWrite::Applied
            );
            let target = app
                .avatar_target_presentation(&group_hex, None, &avatar, 0)
                .unwrap()
                .unwrap()
                .target;
            let req = app
                .request_avatar_target(&target, &avatar, None, 0)
                .unwrap();
            let token = req.reference.unwrap().token;
            // Clear explicit_request / user_approved so automatic policy rules
            // govern the queued row (and remove any auto-added approved owner).
            let conn = store.lock().unwrap();
            conn.execute(
                "UPDATE avatar_acquisition SET state = 1, due = 0, explicit_request = 0, user_approved = 0 WHERE token = ?1",
                [&token],
            )
            .unwrap();
            if member_pk != approved_pk {
                conn.execute(
                    "DELETE FROM approved_avatar_owners WHERE public_key = ?1",
                    [&member_pk],
                )
                .unwrap();
            }
            let owner_key: String = conn
                .query_row(
                    "SELECT owner_key FROM avatar_assets WHERE token = ?1",
                    [&token],
                    |r| r.get(0),
                )
                .unwrap();
            expected_held_by_owner.insert(owner_key, expected_held);
        } else {
            app.request_identity_avatar_acquisition(&group_hex, &member_pk, &avatar, &version)
                .unwrap();
            let conn = store.lock().unwrap();
            let row_epoch: Vec<u8> = conn
                .query_row(
                    "SELECT presentation_row_epoch FROM chat_list_rows WHERE group_id_hex = ?1",
                    [&group_hex],
                    |r| r.get(0),
                )
                .unwrap();
            let owner_key = format!("identity:chat:{}:{member_pk}", hex::encode(row_epoch));
            conn.execute(
                "UPDATE avatar_acquisition SET state = 1, due = 0 WHERE token = (SELECT token FROM avatar_assets WHERE owner_key = ?1)",
                [&owner_key],
            )
            .unwrap();
            expected_held_by_owner.insert(owner_key, expected_held);
        }
    }

    let strict_filter = AvatarWorkFilter {
        acquire_public_avatars: true,
        include_public: true,
        own_account_id_hex: Some(own_pk.clone()),
        sender_audience: crate::AutoFetchSenderAudience::AllMembers,
        host_policy: crate::AutoFetchHostPolicy::TrustedServersOnly,
        trusted_origins: vec!["https://blossom.primal.net".into()],
        followed_accounts: std::collections::HashSet::from([followed_pk.clone()]),
    };

    // 1. Initial transition: holds the 16 disallowed stranger rows in one batched UPDATE.
    let (changed, transition_sqls) = trace_call(&store, &|| {
        app.sync_avatar_policy_holds(10, &strict_filter).unwrap()
    });
    assert!(changed);
    let update_count = transition_sqls
        .iter()
        .filter(|sql| sql.trim_start().starts_with("UPDATE avatar_acquisition"))
        .count();
    assert_eq!(
        update_count, 1,
        "holding 16 rows must execute a single batched UPDATE, got: {transition_sqls:?}"
    );
    // Verify every single row's resulting policy_held bit.
    {
        let conn = store.lock().unwrap();
        for (owner_key, expected_held) in &expected_held_by_owner {
            let actual_held: bool = conn
                .query_row(
                    "SELECT q.policy_held
                     FROM avatar_acquisition q JOIN avatar_assets a USING(token)
                     WHERE a.owner_key = ?1",
                    [owner_key],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                actual_held, *expected_held,
                "unexpected policy_held for {owner_key}"
            );
        }
    }

    // 2. Steady-state idle pass: zero write transactions, zero UPDATEs, O(1) SELECTs.
    let (changed_idle, idle_sqls) = trace_call(&store, &|| {
        app.sync_avatar_policy_holds(20, &strict_filter).unwrap()
    });
    assert!(!changed_idle);
    assert!(
        !idle_sqls
            .iter()
            .any(|sql| sql.contains("BEGIN IMMEDIATE") || sql.trim_start().starts_with("UPDATE")),
        "idle sync_avatar_policy_holds must not start a write tx or UPDATE: {idle_sqls:?}"
    );
    let idle_selects = idle_sqls
        .iter()
        .filter(|sql| sql.trim_start().starts_with("SELECT"))
        .count();
    assert!(
        idle_selects <= 7,
        "idle sync over 24 avatars must stay O(1) batched SELECTs (<= 7), got {idle_selects}: {idle_sqls:?}"
    );

    // 3. Disabling public avatars (`include_public = false`) short-circuits
    //    before any secondary lookup: idle re-check takes exactly 1 SELECT and 0 writes.
    let no_public_filter = AvatarWorkFilter {
        include_public: false,
        ..strict_filter.clone()
    };
    assert!(app.sync_avatar_policy_holds(30, &no_public_filter).unwrap());
    let (changed_no_pub, no_pub_sqls) = trace_call(&store, &|| {
        app.sync_avatar_policy_holds(40, &no_public_filter).unwrap()
    });
    assert!(!changed_no_pub);
    assert!(
        !no_pub_sqls
            .iter()
            .any(|sql| sql.contains("BEGIN IMMEDIATE") || sql.trim_start().starts_with("UPDATE")),
        "idle include_public=false sync must skip write tx: {no_pub_sqls:?}"
    );
    let no_pub_selects = no_pub_sqls
        .iter()
        .filter(|sql| sql.trim_start().starts_with("SELECT"))
        .count();
    assert_eq!(
        no_pub_selects, 1,
        "include_public=false must short-circuit with 1 SELECT, got: {no_pub_sqls:?}"
    );

    // 4. Flipping back to strict_filter releases the 8 allowed rows in 1 batched UPDATE.
    let (changed_release, release_sqls) = trace_call(&store, &|| {
        app.sync_avatar_policy_holds(50, &strict_filter).unwrap()
    });
    assert!(changed_release);
    let release_updates = release_sqls
        .iter()
        .filter(|sql| sql.trim_start().starts_with("UPDATE avatar_acquisition"))
        .count();
    assert_eq!(
        release_updates, 1,
        "releasing 8 rows must execute a single batched UPDATE, got: {release_sqls:?}"
    );

    // 5. TrustedOnly holds everyone except own + trusted_fetch_senders in 1 batched UPDATE
    //    and short-circuits without querying approved_avatar_owners or committed rosters.
    let trusted_only_filter = AvatarWorkFilter {
        sender_audience: crate::AutoFetchSenderAudience::TrustedOnly,
        ..strict_filter.clone()
    };
    let (changed_trusted_only, trusted_only_sqls) = trace_call(&store, &|| {
        app.sync_avatar_policy_holds(60, &trusted_only_filter)
            .unwrap()
    });
    assert!(changed_trusted_only);
    assert!(
        !trusted_only_sqls.iter().any(|sql| {
            sql.contains("approved_avatar_owners") || sql.contains("cgka_committed_roster_members")
        }),
        "TrustedOnly must short-circuit before approved_avatar_owners/rosters: {trusted_only_sqls:?}"
    );
    let trusted_only_updates = trusted_only_sqls
        .iter()
        .filter(|sql| sql.trim_start().starts_with("UPDATE avatar_acquisition"))
        .count();
    assert_eq!(trusted_only_updates, 1);

    // 6. Batched requeue of multiple restricted_refusal rows runs in a single UPDATE.
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE avatar_acquisition
             SET state = 4, due = NULL, policy_held = 0, restricted_refusal = 1
             WHERE token IN (SELECT token FROM avatar_assets WHERE owner_key LIKE 'identity:%' LIMIT 3)",
            [],
        )
        .unwrap();
    }
    let allow_all_filter = AvatarWorkFilter::allow_all_public();
    let (changed_requeue, requeue_sqls) = trace_call(&store, &|| {
        app.sync_avatar_policy_holds(70, &allow_all_filter).unwrap()
    });
    assert!(changed_requeue);
    let requeue_updates = requeue_sqls
        .iter()
        .filter(|sql| sql.contains("SET state = 1, due = 0"))
        .count();
    assert_eq!(
        requeue_updates, 1,
        "requeuing 3 restricted refusals must use a single batched UPDATE: {requeue_sqls:?}"
    );
    let remaining_refusals: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM avatar_acquisition WHERE state = 4 AND restricted_refusal = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(remaining_refusals, 0);

    // 7. File-backed WAL database: idle pass uses the read-only companion with zero write locks.
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wal-avatar-holds.sqlite");
        let wal_store =
            SqliteAccountStorage::open_encrypted(&path, &crate::SqlCipherKey::raw([0x42; 32]))
                .unwrap();
        let wal_app = wal_store.app_storage();
        assert!(wal_store.connection.has_read_only_companion());
        let (wal_changed, wal_sqls) = trace_call(&wal_store, &|| {
            wal_app
                .sync_avatar_policy_holds(10, &strict_filter)
                .unwrap()
        });
        assert!(!wal_changed);
        assert!(
            !wal_sqls.iter().any(|sql| sql.contains("BEGIN IMMEDIATE")),
            "file-backed WAL idle sync must not acquire a write transaction: {wal_sqls:?}"
        );
    }

    // 8. Verify EXPLAIN QUERY PLAN for both accepted_chat_members_conn rarray queries uses indexes.
    {
        let conn = store.lock().unwrap();
        let member_blobs =
            crate::base::codec::blob_array([hex::decode(&committed_roster_pk).unwrap().as_slice()]);
        let plan_committed: Vec<String> = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT DISTINCT m.member_id
                 FROM cgka_committed_roster_members AS m
                 JOIN chat_list_rows AS r
                   ON r.group_id_hex = lower(hex(m.group_id))
                 LEFT JOIN account_groups AS g
                   ON g.group_id_hex = r.group_id_hex
                 WHERE m.member_id IN rarray(?1)
                   AND COALESCE(g.pending_confirmation, r.pending_confirmation) = 0
                   AND COALESCE(g.self_membership, r.self_membership)
                       NOT IN ('left', 'removed', 'device_removed')",
            )
            .unwrap()
            .query_map(params![member_blobs], |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            plan_committed
                .iter()
                .any(|line| line.contains("cgka_committed_roster_members_member_idx")),
            "expected indexed seek on cgka_committed_roster_members_member_idx: {plan_committed:?}"
        );

        let member_texts = crate::base::codec::text_array([pres_member_pk.as_str()]);
        let plan_pres: Vec<String> = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT DISTINCT m.member_id_hex
                 FROM chat_presentation_members m
                 JOIN chat_list_rows r ON r.group_id_hex = m.group_id_hex
                 LEFT JOIN account_groups g ON g.group_id_hex = r.group_id_hex
                 WHERE m.member_id_hex IN rarray(?1)
                   AND COALESCE(g.pending_confirmation, r.pending_confirmation) = 0
                   AND COALESCE(g.self_membership, r.self_membership)
                       NOT IN ('left', 'removed', 'device_removed')",
            )
            .unwrap()
            .query_map(params![member_texts], |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            plan_pres
                .iter()
                .any(|line| line.contains("chat_presentation_members_member_idx")),
            "expected indexed seek on chat_presentation_members_member_idx: {plan_pres:?}"
        );
    }
}
