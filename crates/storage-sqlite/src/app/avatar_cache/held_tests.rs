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
fn seed(store: &SqliteAccountStorage, pending: bool) {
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
    store
        .app_storage()
        .set_chat_presentation_members(GROUP, &["aa".repeat(32), peer()])
        .unwrap();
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

#[test]
fn pending_invitation_avatar_waits_for_a_host_request() {
    for avatar in [remote("peer"), encrypted("group")] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        seed(&store, true);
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
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, true);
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
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, true);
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

    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, false);
    select(&app, encrypted("group"), 1);
    execute(
        &store,
        "UPDATE account_groups SET self_membership = 'removed' WHERE group_id_hex = ?1",
    );
    assert!(claimable(&app).is_none());
}

#[test]
fn blocked_peer_avatar_waits_until_unblocked() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, false);
    select(&app, remote("peer"), 1);
    // The host also registered the peer's own avatar, as a conversation
    // header does.
    let version = ChatPresentationVersion {
        store_epoch: vec![3; 16],
        revision: 1,
    };
    app.request_identity_avatar_acquisition(GROUP, &peer(), &remote("member"), &version)
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES (?1, 0, 1)",
            [peer()],
        )
        .unwrap();
    assert!(claimable(&app).is_none());
    select(&app, remote("changed"), 2);
    let identity = app.requested_avatar_identities_after("").unwrap().remove(0);
    let newer = ChatPresentationVersion {
        revision: 2,
        ..version
    };
    app.maintain_identity_avatar_acquisition(&identity, &remote("member-changed"), &newer)
        .unwrap();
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
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, false);
    // A group image, so the chat itself is not held by the block.
    select(&app, encrypted("group"), 1);
    assert!(claimable(&app) == Some(encrypted("group")));
    let version = ChatPresentationVersion {
        store_epoch: vec![3; 16],
        revision: 1,
    };
    app.request_identity_avatar_acquisition(GROUP, &peer(), &remote("member"), &version)
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES (?1, 0, 1)",
            [peer()],
        )
        .unwrap();
    let identity = app.requested_avatar_identities_after("").unwrap().remove(0);
    let newer = ChatPresentationVersion {
        revision: 2,
        ..version
    };
    app.maintain_identity_avatar_acquisition(&identity, &remote("member-changed"), &newer)
        .unwrap();
    assert!(claimable(&app).is_none());
}

#[test]
fn bootstrap_and_identity_maintenance_queue_nothing_for_a_pending_invitation() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, true);
    select(&app, remote("peer"), 1);
    // A chat stored before this account had any avatar work.
    execute(
        &store,
        "INSERT INTO avatar_acquisition_bootstrap(group_id_hex) VALUES (?1)",
    );
    assert!(claimable(&app).is_none());
    let version = ChatPresentationVersion {
        store_epoch: vec![3; 16],
        revision: 1,
    };
    app.request_identity_avatar_acquisition(GROUP, &peer(), &remote("member"), &version)
        .unwrap();
    assert!(
        claimable(&app) == Some(remote("member")),
        "a host-registered identity is the host's request"
    );
    let identity = app.requested_avatar_identities_after("").unwrap().remove(0);
    let newer = ChatPresentationVersion {
        revision: 2,
        ..version
    };
    app.maintain_identity_avatar_acquisition(&identity, &remote("member-changed"), &newer)
        .unwrap();
    assert!(app.avatar_reference(&identity.owner).unwrap().is_some());
    assert!(claimable(&app).is_none());
}

/// mdk#4230: a host's view of the block list can be stale, so its request for
/// a blocked account's avatar, made before or after the block, fetches nothing
/// and refreshes nothing until the account is unblocked.
#[test]
fn host_requests_never_fetch_a_blocked_accounts_avatar() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, false);
    select(&app, remote("peer"), 1);
    let version = ChatPresentationVersion {
        store_epoch: vec![3; 16],
        revision: 1,
    };
    let block = || {
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES (?1, 0, 1)",
                [peer()],
            )
            .unwrap();
    };
    // Fetched and due for refresh before the block.
    let job = app.claim_avatar_acquisition(0).unwrap().unwrap();
    assert!(app.settle_avatar_acquisition(&job, Some(5)).unwrap());
    block();
    // A stale screen asks again for the peer's picture and its own avatar.
    host_request(&app, &remote("peer"));
    app.request_identity_avatar_acquisition(GROUP, &peer(), &remote("member"), &version)
        .unwrap();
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
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, false);
    let version = ChatPresentationVersion {
        store_epoch: vec![3; 16],
        revision: 1,
    };
    app.request_identity_avatar_acquisition(GROUP, &peer(), &remote("member"), &version)
        .unwrap();
    let conn = store.lock().unwrap();
    conn.execute("DELETE FROM avatar_identity_demand", [])
        .unwrap();
    conn.execute(
        "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES (?1, 0, 1)",
        [peer()],
    )
    .unwrap();
    drop(conn);
    assert!(
        app.claim_avatar_acquisition(u64::MAX >> 2)
            .unwrap()
            .is_none()
    );
}

/// mdk#4225 + mdk#2512 (Decision 3A): RemoteImage avatars are held by
/// `AvatarWorkFilter` unless their host is deployment-trusted or their owner is
/// in `trusted_fetch_senders` (or own account), while `EncryptedGroupImage`
/// avatars remain claimable regardless of public-avatar host/sender policy.
#[test]
fn remote_image_avatars_respect_automatic_fetch_policy_filter() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, false);
    let version = ChatPresentationVersion {
        store_epoch: vec![4; 16],
        revision: 1,
    };
    let untrusted_peer = "44".repeat(32);
    let trusted_peer = "55".repeat(32);
    let own_account = "66".repeat(32);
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
    app.request_identity_avatar_acquisition(GROUP, &untrusted_peer, &untrusted_remote, &version)
        .unwrap();

    let strict_filter = crate::AvatarWorkFilter {
        include_public: true,
        own_account_id_hex: Some(own_account.clone()),
        sender_audience: crate::AutoFetchSenderAudience::AllMembers,
        host_policy: crate::AutoFetchHostPolicy::TrustedServersOnly,
        trusted_origins: vec!["https://media.trusted.example".into()],
    };
    // Untrusted host + untrusted sender -> held (not scheduled, not claimed).
    assert_eq!(
        app.avatar_work_schedule_filtered(&strict_filter).unwrap(),
        (None, false)
    );
    assert!(
        app.claim_avatar_acquisition_filtered(u64::MAX >> 2, &strict_filter)
            .unwrap()
            .is_none()
    );
    assert!(
        !app.avatar_remote_image_allowed(
            GROUP,
            Some(&untrusted_peer),
            "https://attacker.example/avatar.png",
            &strict_filter,
        )
        .unwrap()
    );

    // Deployment-trusted host under AllMembers + TrustedServersOnly -> allowed.
    app.request_identity_avatar_acquisition(GROUP, &untrusted_peer, &trusted_host_remote, &version)
        .unwrap();
    assert!(
        app.avatar_remote_image_allowed(
            GROUP,
            Some(&untrusted_peer),
            "https://media.trusted.example/avatar.png",
            &strict_filter,
        )
        .unwrap()
    );
    let claimed = app
        .claim_avatar_acquisition_filtered(u64::MAX >> 2, &strict_filter)
        .unwrap()
        .unwrap();
    assert!(claimed.descriptor == trusted_host_remote);

    // Prefix lookalike host must NOT match trusted origin.
    assert!(
        !app.avatar_remote_image_allowed(
            GROUP,
            Some(&untrusted_peer),
            "https://media.trusted.example.evil.com/avatar.png",
            &strict_filter,
        )
        .unwrap()
    );

    // TrustedOnly: requires explicit sender trust (or own account), even on a trusted host.
    let trusted_only_filter = crate::AvatarWorkFilter {
        sender_audience: crate::AutoFetchSenderAudience::TrustedOnly,
        ..strict_filter.clone()
    };
    assert!(
        !app.avatar_remote_image_allowed(
            GROUP,
            Some(&untrusted_peer),
            "https://media.trusted.example/avatar.png",
            &trusted_only_filter,
        )
        .unwrap()
    );
    assert!(
        app.avatar_remote_image_allowed(
            GROUP,
            Some(&own_account),
            "https://attacker.example/own.png",
            &trusted_only_filter,
        )
        .unwrap()
    );

    app.request_identity_avatar_acquisition(GROUP, &trusted_peer, &trusted_sender_remote, &version)
        .unwrap();
    assert!(
        app.claim_avatar_acquisition_filtered(u64::MAX >> 2, &trusted_only_filter)
            .unwrap()
            .is_none()
    );
    app.set_trusted_fetch_sender(&trusted_peer, true, 10)
        .unwrap();
    let claimed_trusted = app
        .claim_avatar_acquisition_filtered(u64::MAX >> 2, &trusted_only_filter)
        .unwrap()
        .unwrap();
    assert!(claimed_trusted.descriptor == trusted_sender_remote);

    // include_public = false (e.g. Restricted/Lockdown Mode or remote_avatars = Never):
    // RemoteImage denied, EncryptedGroupImage still allowed.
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
    let claimed_group = app
        .claim_avatar_acquisition_filtered(u64::MAX >> 2, &restricted_filter)
        .unwrap()
        .unwrap();
    assert!(claimed_group.descriptor == encrypted);

    // sync_avatar_policy_holds persists policy_held = 1 (due = NULL) so snapshots
    // and subscriptions report HeldForPolicy and due-work scans skip held rows,
    // then releases them back to Queued when the policy permits them.
    let held_peer = "77".repeat(32);
    app.request_identity_avatar_acquisition(GROUP, &held_peer, &untrusted_remote, &version)
        .unwrap();
    assert!(app.sync_avatar_policy_holds(20, &strict_filter).unwrap());
    let held_view = app
        .avatar_target_presentation(GROUP, Some(&held_peer), &untrusted_remote, 20)
        .unwrap()
        .unwrap();
    assert_eq!(
        held_view.acquisition,
        Some(AvatarAcquisitionState::HeldForPolicy)
    );
    let allow_all_filter = crate::AvatarWorkFilter::allow_all_public();
    assert!(app.sync_avatar_policy_holds(25, &allow_all_filter).unwrap());
    let released_view = app
        .avatar_target_presentation(GROUP, Some(&held_peer), &untrusted_remote, 25)
        .unwrap()
        .unwrap();
    assert_eq!(
        released_view.acquisition,
        Some(AvatarAcquisitionState::Queued)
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
    assert!(app.sync_avatar_policy_holds(30, &offline_filter).unwrap());
    assert_eq!(
        app.avatar_target_presentation(GROUP, Some(&idle_peer), &idle_remote, 30)
            .unwrap()
            .unwrap()
            .acquisition,
        Some(AvatarAcquisitionState::HeldForPolicy)
    );
    assert!(app.sync_avatar_policy_holds(35, &strict_filter).unwrap());
    assert_eq!(
        app.avatar_target_presentation(GROUP, Some(&idle_peer), &idle_remote, 35)
            .unwrap()
            .unwrap()
            .acquisition,
        Some(AvatarAcquisitionState::Idle)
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
