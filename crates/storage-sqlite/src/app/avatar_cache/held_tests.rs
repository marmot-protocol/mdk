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
