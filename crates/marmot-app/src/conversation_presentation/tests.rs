use super::*;
use crate::*;
use std::collections::BTreeMap;
use storage_sqlite::{
    ChatListAvatar, ChatPresentationInput, StoredAppEvent, TimelineReactionSummary,
    TimelineReplyPreview,
};

fn authority() -> ConversationAuthority {
    ConversationAuthority {
        is_member: true,
        self_membership: SelfMembership::Member,
        is_admin: false,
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
    }
}
fn state() -> ConversationHeaderState {
    ConversationHeaderState {
        authority: authority(),
        archived: false,
        epoch: Some(1),
    }
}
fn setup() -> (tempfile::TempDir, MarmotApp, ChatPresentationInput) {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    app.ensure_account_state("alice").unwrap();
    let store = app.account_storage("alice").unwrap();
    let input = ChatPresentationInput {
        group_id_hex: "11".repeat(16),
        source_version: store.app_storage().chat_presentation_version().unwrap(),
        row_epoch: vec![1; 16],
        group_name: String::new(),
        member_count: Some(2),
        self_membership: SelfMembership::Member,
        members: vec![account.account_id_hex, "bb".repeat(32)],
        avatar_url: None,
        avatar: None,
        group_description: String::new(),
        search_peer_names: Vec::new(),
    };
    (dir, app, input)
}
fn message(group: &str, sender: &str) -> TimelineMessageRecord {
    TimelineMessageRecord {
        client_token: None,
        has_reports: false,
        group_system: None,
        poll: None,
        edit: None,
        message_id_hex: "01".repeat(32),
        source_message_id_hex: Some("02".repeat(32)),
        source_epoch: Some(1),
        retention_seconds: None,
        retention_expires_at: None,
        direction: "received".into(),
        group_id_hex: group.into(),
        sender: sender.into(),
        plaintext: "hello".into(),
        kind: 9,
        tags: vec![],
        timeline_at: 1,
        received_at: 1,
        reply_to_message_id_hex: None,
        reply_preview: None,
        thread: None,
        media: None,
        reactions: TimelineReactionSummary::default(),
        deleted: false,
        deletion_source: Default::default(),
        deleted_by_message_id_hex: None,
        invalidation_status: None,
        recipient_confirmed: false,
        imported_from: None,
        history_import_provenance: None,
        agent_item: None,
        timeline_order_seq: 0,
        lineage_hop_index: 0,
        agent_item_first_event_missing: false,
    }
}
fn page(messages: Vec<TimelineMessageRecord>) -> TimelinePage {
    TimelinePage {
        messages,
        has_more_before: false,
        has_more_after: false,
    }
}
fn project(
    app: &MarmotApp,
    input: &ChatPresentationInput,
    page: &TimelinePage,
) -> ConversationWindowPresentation {
    let prepared = prepare(app, page.clone());
    app.conversation_window_presentation("alice", input, state(), &prepared)
        .unwrap()
}
fn prepare(app: &MarmotApp, page: TimelinePage) -> ConversationPresentationPage {
    app.account_storage("alice")
        .unwrap()
        .app_storage()
        .conversation_presentation_page(page)
        .unwrap()
}
fn profile(app: &MarmotApp, id: &str, name: &str, at: u64) {
    let mut record = app.directory().empty_directory_record_for_test(id);
    record.profile = Some(UserProfileMetadata {
        display_name: Some(name.into()),
        picture: Some("https://example.com/avatar.png".into()),
        created_at: at,
        ..Default::default()
    });
    app.directory()
        .save_directory_entry_for_test(&record)
        .unwrap();
}

#[test]
fn conversation_capabilities_follow_membership_and_lifecycle_without_profiles() {
    let mut input = authority();
    let unknown = ConversationAuthority {
        is_member: false,
        ..input
    }
    .capabilities();
    assert_eq!(
        unknown.participation,
        ConversationParticipation::Unavailable
    );
    assert!(!unknown.can_send);
    assert!(input.capabilities().can_send && input.capabilities().can_leave);
    input.is_admin = true;
    assert!(input.capabilities().can_invite && input.capabilities().is_last_admin);
    assert!(!input.capabilities().can_leave);
    assert!(!input.member_actions(true, true).can_remove);
    assert!(!input.member_actions(false, true).can_demote);
    assert!(input.capabilities().requires_self_demote_before_leave);
    input.admin_count = 2;
    assert!(input.member_actions(false, true).can_demote);
    // Without device groups an admin demotes first, even with another admin
    // (mdk#3014 interim); with them, Leave demotes it (D99).
    assert!(!input.capabilities().can_leave);
    assert!(input.capabilities().requires_self_demote_before_leave);
    input.admin_leave_steps_down = true;
    assert!(input.capabilities().can_leave);
    assert!(!input.capabilities().requires_self_demote_before_leave);
    input.admin_count = 1;
    assert!(!input.capabilities().can_leave);
    assert!(!input.capabilities().requires_self_demote_before_leave);
    input.admin_count = 2;
    input.admin_leave_steps_down = false;
    for (membership, leaving, pending, lifecycle, expected) in [
        (
            SelfMembership::Member,
            false,
            true,
            AppGroupLifecycleState::Stable,
            ConversationParticipation::PendingInvitation,
        ),
        (
            SelfMembership::Member,
            true,
            false,
            AppGroupLifecycleState::Stable,
            ConversationParticipation::Leaving,
        ),
        (
            SelfMembership::Left,
            true,
            false,
            AppGroupLifecycleState::Stable,
            ConversationParticipation::Leaving,
        ),
        (
            SelfMembership::Left,
            false,
            false,
            AppGroupLifecycleState::Stable,
            ConversationParticipation::Left,
        ),
        (
            SelfMembership::Removed,
            false,
            false,
            AppGroupLifecycleState::Stable,
            ConversationParticipation::Removed,
        ),
        (
            SelfMembership::DeviceRemoved,
            false,
            false,
            AppGroupLifecycleState::Stable,
            ConversationParticipation::DeviceRemoved,
        ),
        (
            SelfMembership::Member,
            false,
            false,
            AppGroupLifecycleState::Disbanded,
            ConversationParticipation::Disbanded,
        ),
        (
            SelfMembership::Member,
            false,
            false,
            AppGroupLifecycleState::Reinitialized,
            ConversationParticipation::Unavailable,
        ),
    ] {
        let a = ConversationAuthority {
            self_membership: membership,
            leave_request_pending: leaving,
            leave_blocked: false,
            pending_confirmation: pending,
            lifecycle,
            ..input
        };
        let c = a.capabilities();
        assert_eq!(c.participation, expected);
        assert!(!c.can_send && !c.can_invite && !c.can_disband && !c.can_leave);
        assert!(!a.member_actions(false, false).can_promote);
        assert_eq!(c.is_self_admin, membership == SelfMembership::Member);
        assert!(!c.is_last_admin); // Two actual admins in this fixture.
        // Declining is a Leave: an admin invitee demotes first.
        assert_eq!(
            c.requires_self_demote_before_leave,
            expected == ConversationParticipation::PendingInvitation
        );
        let stepping_down = ConversationAuthority {
            admin_leave_steps_down: true,
            ..a
        };
        assert!(
            !stepping_down
                .capabilities()
                .requires_self_demote_before_leave
        );
        // A blocked leave still reads as leaving and offers Cancel; the
        // marker offers nothing outside a pending leave (mdk#3014).
        assert!(!c.can_cancel_leave);
        let blocked = ConversationAuthority {
            leave_blocked: true,
            ..a
        }
        .capabilities();
        assert_eq!(blocked.participation, expected);
        assert_eq!(
            blocked.can_cancel_leave,
            expected == ConversationParticipation::Leaving
        );
    }
    input.unrecoverable = true;
    assert!(!input.capabilities().can_send);
    input.unrecoverable = false;
    input.disbanding = true;
    assert!(!input.capabilities().can_send);
}

#[test]
fn conversation_dictionary_includes_former_members_replies_mentions_and_peer() {
    let (_dir, app, input) = setup();
    let former = "cc".repeat(32);
    let reply = "dd".repeat(32);
    let mentioned = "ee".repeat(32);
    let mut row = message(&input.group_id_hex, &former.to_uppercase());
    row.plaintext = format!("hello @{}", npub_for_account_id(&mentioned).unwrap());
    row.reply_preview = Some(TimelineReplyPreview {
        message_id_hex: "03".repeat(32),
        reply_to_message_id_hex: None,
        sender: reply.clone(),
        plaintext: "earlier".into(),
        tags: Vec::new(),
        kind: 9,
        source_epoch: Some(0),
        retention_seconds: None,
        retention_expires_at: None,
        media: None,
        deleted: false,
        deletion_source: Default::default(),
        invalidation_status: None,
        thread: None,
    });
    let result = project(&app, &input, &page(vec![row]));
    assert_eq!(result.identities.len(), 4);
    for id in [&former, &reply, &mentioned, &"bb".repeat(32)] {
        assert!(result.identities.contains_key(id));
        assert!(!result.identities[id].display_name.is_empty());
    }
    assert_eq!(result.messages[0].sender.as_ref(), Some(&former));
    assert_eq!(result.messages[0].reply_author.as_ref(), Some(&reply));
    assert_eq!(result.messages[0].mentions, vec![mentioned.clone()]);
    assert!(!result.depends_on_profile(&"ff".repeat(32)));
    assert!(result.depends_on_profile(&former.to_uppercase()));

    // A thread message, and a thread message quoted, carry mentions like
    // kind 9; a kind-1111 custom event does not.
    let thread_tags = vec![vec!["e".to_owned(), "03".repeat(32)]];
    for (tags, mentions) in [(thread_tags, true), (Vec::new(), false)] {
        let mut thread = message(&input.group_id_hex, &former);
        thread.kind = cgka_traits::NIP22_COMMENT_KIND;
        thread.tags = tags.clone();
        thread.plaintext = format!("hello @{}", npub_for_account_id(&mentioned).unwrap());
        let mut quoting = message(&input.group_id_hex, &former);
        quoting.reply_preview = Some(TimelineReplyPreview {
            kind: cgka_traits::NIP22_COMMENT_KIND,
            tags,
            plaintext: thread.plaintext.clone(),
            ..row_reply_preview(&reply)
        });
        let result = project(&app, &input, &page(vec![thread, quoting]));
        let expected = if mentions {
            vec![mentioned.clone()]
        } else {
            Vec::new()
        };
        assert_eq!(result.messages[0].mentions, expected);
        assert_eq!(result.messages[1].reply_mentions, expected);
    }
}

fn row_reply_preview(sender: &str) -> TimelineReplyPreview {
    TimelineReplyPreview {
        message_id_hex: "03".repeat(32),
        reply_to_message_id_hex: None,
        sender: sender.to_owned(),
        plaintext: String::new(),
        tags: Vec::new(),
        kind: 9,
        source_epoch: Some(0),
        retention_seconds: None,
        retention_expires_at: None,
        media: None,
        deleted: false,
        deletion_source: Default::default(),
        invalidation_status: None,
        thread: None,
    }
}

#[test]
fn conversation_header_reuses_custom_name_and_encrypted_avatar_precedence() {
    let (_dir, app, mut input) = setup();
    profile(&app, &"bb".repeat(32), "Peer", 1);
    let empty = page(vec![]);
    let initial = project(&app, &input, &empty);
    assert!(initial.header.selected.title == PresentationText::Literal("Peer".into()));
    input.group_name = "Custom".into();
    input.avatar_url = Some("https://example.com/group.png".into());
    input.avatar = Some(ChatListAvatar {
        image_hash_hex: "11".repeat(32),
        image_key_hex: "22".repeat(32),
        image_nonce_hex: "33".repeat(12),
        image_upload_key_hex: "44".repeat(32),
        media_type: Some("image/png".into()),
    });
    let result = project(&app, &input, &empty);
    assert!(result.header.selected.title == PresentationText::Literal("Custom".into()));
    assert!(matches!(
        result.header.selected.avatar,
        SelectedAvatar::EncryptedGroupImage { .. }
    ));
}

#[test]
fn conversation_profile_only_commit_invalidates_historical_author_and_refreshes() {
    let (_dir, app, input) = setup();
    let id = "cc".repeat(32);
    let page = page(vec![message(&input.group_id_hex, &id)]);
    let before = project(&app, &input, &page);
    let mut signals = app.inner.presentation_signals.profile_updates.subscribe();
    profile(&app, &id, "New name", 1);
    let changed = signals.try_recv().unwrap();
    assert!(before.depends_on_profile(&changed));
    let after = project(&app, &input, &page);
    assert_eq!(after.identities[&id].display_name, "New name");
    assert!(after.header == before.header);
    assert!(after.messages == before.messages);
    let debug = format!("{after:?}");
    assert_eq!(
        debug,
        "ConversationWindowPresentation { messages: 1, identities: 2, .. }"
    );
}

#[test]
fn conversation_bounds_ancillary_references_but_preserves_reaction_counts() {
    let (_dir, app, input) = setup();
    let mut row = message(&input.group_id_hex, &"aa".repeat(32));
    for i in 0..40 {
        row.tags.push(vec!["p".into(), format!("{i:064x}")]);
    }
    row.reactions.by_emoji = (0..12)
        .map(|i| {
            (
                format!("emoji{i:02}"),
                (0..30)
                    .map(|j| format!("{:064x}", 100 + i * 30 + j))
                    .collect(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    row.reactions.by_emoji.insert(
        "emoji11".into(),
        (0..100).map(|i| format!("{:064x}", 1000 + i)).collect(),
    );
    let result = project(&app, &input, &page(vec![row]));
    let row = &result.messages[0];
    assert!(row.mentions_truncated);
    assert_eq!(row.mentions.len(), MAX_CONVERSATION_MENTIONS);
    assert_eq!(row.reactions.total_count, 430);
    assert_eq!(row.reactions.items[0].emoji, "emoji11");
    assert_eq!(row.reactions.omitted_kinds, 4);
    for reaction in &row.reactions.items {
        assert_eq!(
            reaction.count,
            if reaction.emoji == "emoji11" { 100 } else { 30 }
        );
        assert_eq!(reaction.reactors.len(), MAX_CONVERSATION_REACTOR_PREVIEWS);
        assert!(
            reaction
                .reactors
                .iter()
                .all(|id| result.identities.contains_key(id))
        );
    }
    assert!(result.identities.len() < 40);
}

#[test]
fn conversation_system_references_require_matching_stored_commit_provenance() {
    let (_dir, app, input) = setup();
    let store = app.account_storage("alice").unwrap();
    let actor = "cc".repeat(32);
    let subject = "dd".repeat(32);
    let mut row = message(&input.group_id_hex, &"bb".repeat(32));
    row.kind = MARMOT_APP_EVENT_KIND_GROUP_SYSTEM;
    row.plaintext = format!(
        r#"{{"v":1,"system_type":"member_added","text":"added","data":{{"actor":"{actor}","subject":"{subject}"}}}}"#
    );
    // Parsing member-authored JSON is not evidence.
    let untrusted = project(&app, &input, &page(vec![row.clone()]));
    assert!(untrusted.messages[0].system.is_none());
    row.direction = "system".into();
    row.source_message_id_hex = None;
    store
        .app_storage()
        .record_app_event(&StoredAppEvent {
            group_id_hex: row.group_id_hex.clone(),
            message_id_hex: row.message_id_hex.clone(),
            source_message_id_hex: None,
            source_epoch: row.source_epoch,
            direction: row.direction.clone(),
            sender: row.sender.clone(),
            plaintext: row.plaintext.clone(),
            kind: row.kind,
            tags: vec![],
            recorded_at: 1,
            received_at: 1,
            origin_commit_id: Some("aa".repeat(32)),
            moderation_grant: false,
        })
        .unwrap();
    // Public row DTOs cannot smuggle a different typed subject into a capture.
    let mut fake = crate::group_system_event_from_message(row.kind, &row.plaintext).unwrap();
    fake.subject_account_id_hex = Some("ee".repeat(32));
    row.group_system = Some(fake);
    let captured = store
        .app_storage()
        .conversation_presentation_page(page(vec![row.clone()]))
        .unwrap();
    assert_eq!(
        captured.page().messages[0]
            .group_system
            .as_ref()
            .unwrap()
            .subject_account_id_hex
            .as_ref(),
        Some(&subject)
    );
    let trusted = project(&app, &input, &page(vec![row.clone()]));
    let system = trusted.messages[0]
        .system
        .as_ref()
        .expect("synthesized system");
    assert_eq!(system.actor.as_ref(), Some(&actor));
    assert_eq!(system.subject.as_ref(), Some(&subject));
    assert!(trusted.identities.contains_key(&subject));
    // Matching trusted storage must not bless a caller row with different
    // direction, inner-source provenance or epoch.
    for forged in 0..3 {
        let mut altered = row.clone();
        match forged {
            0 => altered.direction = "received".into(),
            1 => altered.source_message_id_hex = Some("ff".repeat(32)),
            _ => altered.source_epoch = Some(2),
        }
        assert!(
            project(&app, &input, &page(vec![altered])).messages[0]
                .system
                .is_none()
        );
    }
    // Capture in the existing caller-owned account transaction; enrichment
    // happens afterwards. The wrapper owns exactly the checked page.
    use cgka_traits::StorageProvider;
    let captured = store
        .with_transaction::<_, cgka_traits::storage::StorageError, _>(|store| {
            store
                .app_storage()
                .conversation_presentation_page(page(vec![row.clone(); MAX_TIMELINE_LIMIT]))
        })
        .unwrap();
    assert_eq!(captured.page().messages.len(), MAX_TIMELINE_LIMIT);
    for index in 0..MAX_TIMELINE_LIMIT {
        assert_eq!(
            captured.authenticated_system_content(index),
            Some(row.plaintext.as_str())
        );
    }
    assert!(
        captured
            .authenticated_system_content(MAX_TIMELINE_LIMIT)
            .is_none()
    );
    assert_eq!(
        app.conversation_window_presentation("alice", &input, state(), &captured)
            .unwrap()
            .messages
            .iter()
            .filter(|m| m.system.is_some())
            .count(),
        MAX_TIMELINE_LIMIT
    );
    row.plaintext.push(' ');
    assert!(
        project(&app, &input, &page(vec![row])).messages[0]
            .system
            .is_none()
    );
}

#[test]
fn conversation_scope_and_row_limit_fail_before_directory_hydration() {
    let (_dir, app, mut input) = setup();
    let row = message("22", &"aa".repeat(32));
    assert!(matches!(
        app.conversation_window_presentation(
            "alice",
            &input,
            state(),
            &prepare(&app, page(vec![row]))
        ),
        Err(ConversationPresentationError::GroupMismatch)
    ));
    let row = message(&input.group_id_hex, &"aa".repeat(32));
    assert!(
        app.account_storage("alice")
            .unwrap()
            .app_storage()
            .conversation_presentation_page(page(vec![row; 201]))
            .is_err()
    );
    // Opaque MLS ids are not pubkeys or 32-byte routing ids. The input id is
    // not copied into this bounded output, so do not impose a new length rule.
    input.group_id_hex = "ab".repeat(600);
    project(&app, &input, &page(vec![]));
    input.source_version.store_epoch = vec![0; 32];
    assert!(matches!(
        app.conversation_window_presentation(
            "alice",
            &input,
            state(),
            &prepare(&app, page(vec![]))
        ),
        Err(ConversationPresentationError::StoreMismatch)
    ));
}

#[test]
fn conversation_prepared_page_cannot_cross_account_stores() {
    let (_dir, app, input) = setup();
    let (_other_dir, other, _) = setup();
    let prepared = prepare(&other, page(vec![]));
    assert!(matches!(
        app.conversation_window_presentation("alice", &input, state(), &prepared),
        Err(ConversationPresentationError::StoreMismatch)
    ));
}

#[test]
fn conversation_peer_avatar_keys_match_header_and_change_with_store_identity() {
    let (_dir, app, mut input) = setup();
    let peer = "bb".repeat(32);
    let fallback = project(&app, &input, &page(vec![]));
    assert!(fallback.header.selected.avatar == fallback.identities[&peer].avatar);
    profile(&app, &peer, "Peer", 1);
    let loaded = project(&app, &input, &page(vec![]));
    assert!(loaded.header.selected.avatar == loaded.identities[&peer].avatar);
    let local = app.account_home().account("alice").unwrap().account_id_hex;
    input.source_version.store_epoch.reverse();
    input.source_version.store_epoch.push(1);
    let reset = crate::chat_presentation::select_chat_presentation(&input, &local, None);
    assert!(reset.avatar != fallback.header.selected.avatar);
}

#[test]
fn conversation_review_mentions_keep_visible_document_order_before_tags() {
    let (_dir, app, input) = setup();
    let visible: Vec<_> = (0..9).rev().map(|i| format!("{:064x}", 1000 + i)).collect();
    let mut row = message(&input.group_id_hex, &"bb".repeat(32));
    row.plaintext = format!("hello @{}", npub_for_account_id(&visible[0]).unwrap());
    row.tags = (0..8)
        .map(|i| vec!["p".into(), format!("{i:064x}")])
        .collect();
    let result = project(&app, &input, &page(vec![row.clone()]));
    assert_eq!(result.messages[0].mentions.first(), Some(&visible[0]));
    assert!(result.identities.contains_key(&visible[0]));
    row.plaintext = visible
        .iter()
        .map(|id| format!("@{}", npub_for_account_id(id).unwrap()))
        .collect::<Vec<_>>()
        .join(" ");
    row.tags.clear();
    let result = project(&app, &input, &page(vec![row]));
    assert_eq!(result.messages[0].mentions, visible[..8]);
    assert!(result.messages[0].mentions_truncated);
}

#[test]
fn conversation_review_large_window_acquires_directory_handles_once() {
    let (_dir, app, input) = setup();
    let rows = (1000..1200)
        .map(|i| message(&input.group_id_hex, &format!("{i:064x}")))
        .collect();
    let before = app.directory_handle_acquire_count_for_test();
    let result = project(&app, &input, &page(rows));
    assert_eq!(result.identities.len(), 201);
    assert_eq!(app.directory_handle_acquire_count_for_test(), before + 1);
}

#[test]
fn conversation_input_guards_reject_inconsistent_membership_and_oversized_fields() {
    let (_dir, app, mut input) = setup();
    let prepared = prepare(&app, page(vec![]));
    let mut stale = state();
    stale.authority.self_membership = SelfMembership::Left;
    assert!(matches!(
        app.conversation_window_presentation("alice", &input, stale, &prepared),
        Err(ConversationPresentationError::MembershipMismatch)
    ));
    let mut row = message(&input.group_id_hex, &"bb".repeat(32));
    row.message_id_hex = "a".repeat(1025);
    let long_id = prepare(&app, page(vec![row]));
    assert!(matches!(
        app.conversation_window_presentation("alice", &input, state(), &long_id),
        Err(ConversationPresentationError::LimitExceeded)
    ));
    input.avatar = Some(ChatListAvatar {
        image_hash_hex: "11".repeat(32),
        image_key_hex: "22".repeat(32),
        image_nonce_hex: "33".repeat(12),
        image_upload_key_hex: "44".repeat(32),
        media_type: Some("a".repeat(129)),
    });
    assert!(matches!(
        app.conversation_window_presentation("alice", &input, state(), &prepared),
        Err(ConversationPresentationError::LimitExceeded)
    ));
}

#[test]
fn conversation_reply_mentions_have_independent_limits_and_complete_identities() {
    let (_dir, app, input) = setup();
    let main = "aa".repeat(32);
    let reply_author = "cc".repeat(32);
    let reply_ids: Vec<_> = (1000..1009).rev().map(|i| format!("{i:064x}")).collect();
    let mut row = message(&input.group_id_hex, &"bb".repeat(32));
    row.plaintext = format!("@{}", npub_for_account_id(&main).unwrap());
    row.reply_preview = Some(TimelineReplyPreview {
        message_id_hex: "03".repeat(32),
        reply_to_message_id_hex: None,
        sender: reply_author.clone(),
        plaintext: reply_ids
            .iter()
            .map(|id| format!("@{}", npub_for_account_id(id).unwrap()))
            .collect::<Vec<_>>()
            .join(" "),
        tags: Vec::new(),
        kind: 9,
        source_epoch: Some(0),
        retention_seconds: None,
        retention_expires_at: None,
        media: None,
        deleted: false,
        deletion_source: Default::default(),
        invalidation_status: None,
        thread: None,
    });
    let result = project(&app, &input, &page(vec![row.clone()]));
    assert_eq!(result.messages[0].mentions, vec![main]);
    assert!(!result.messages[0].mentions_truncated);
    assert_eq!(result.messages[0].reply_mentions, reply_ids[..8]);
    assert!(result.messages[0].reply_mentions_truncated);
    assert!(result.identities.contains_key(&reply_author));
    for id in &reply_ids[..8] {
        assert!(result.identities.contains_key(id));
        assert!(result.depends_on_profile(id));
    }
    assert!(!result.identities.contains_key(&reply_ids[8]));
    let mention = format!("@{}", npub_for_account_id(&reply_ids[0]).unwrap());
    row.reply_preview.as_mut().unwrap().plaintext = format!("{mention} {mention}");
    let complete = project(&app, &input, &page(vec![row]));
    assert_eq!(complete.messages[0].reply_mentions, reply_ids[..1]);
    assert!(!complete.messages[0].reply_mentions_truncated);
}

#[test]
fn conversation_viewer_reaction_is_account_scoped_and_independent_of_preview() {
    let (_dir, app, input) = setup();
    let viewer = app.account_home().account("alice").unwrap().account_id_hex;
    let previews = vec!["00".repeat(32), format!("{:064x}", 1)];
    let mut row = message(&input.group_id_hex, &"ff".repeat(32));
    let mut reactors = previews.clone();
    // The viewing account must not need an identity slot to highlight its reaction.
    reactors.push(viewer.to_uppercase());
    row.reactions.by_emoji.insert("👍".into(), reactors);
    row.reactions.by_emoji.insert("🎉".into(), previews.clone());
    let result = project(&app, &input, &page(vec![row.clone()]));
    let reactions = &result.messages[0].reactions;
    let mine = reactions.items.iter().find(|r| r.emoji == "👍").unwrap();
    assert!(mine.viewer_reacted);
    assert_eq!(mine.count, 3);
    assert_eq!(mine.reactors, previews);
    assert!(!result.identities.contains_key(&viewer));
    assert!(
        !reactions
            .items
            .iter()
            .find(|r| r.emoji == "🎉")
            .unwrap()
            .viewer_reacted
    );
    assert_eq!(reactions.total_count, 5);

    // The same reaction content viewed by a different account is not "mine".
    let (_other_dir, other_app, other_input) = setup();
    let other = project(&other_app, &other_input, &page(vec![row.clone()]));
    assert!(
        other.messages[0]
            .reactions
            .items
            .iter()
            .all(|r| !r.viewer_reacted)
    );

    // Removing the viewer leaves peers' reactions visible but unselected.
    row.reactions.by_emoji.get_mut("👍").unwrap().pop();
    let removed = project(&app, &input, &page(vec![row]));
    let reaction = removed.messages[0]
        .reactions
        .items
        .iter()
        .find(|r| r.emoji == "👍")
        .unwrap();
    assert!(!reaction.viewer_reacted);
    assert_eq!(reaction.count, 2);
    assert_eq!(reaction.reactors, previews);
}

#[test]
fn custom_emoji_reaction_names_its_earliest_event() {
    let (_dir, app, input) = setup();
    let target = "ff".repeat(32);
    let mut row = message(&input.group_id_hex, &target);
    let reaction = |id: &str, emoji: &str, at| TimelineUserReaction {
        reaction_message_id_hex: id.into(),
        target_message_id_hex: target.clone(),
        sender: "00".repeat(32),
        emoji: emoji.into(),
        reacted_at: at,
    };
    row.reactions.user_reactions = vec![
        reaction("first-cat", ":cat:", 1),
        reaction("thumb", "👍", 2),
        reaction("second-cat", ":cat:", 3),
    ];
    row.reactions
        .by_emoji
        .insert(":cat:".into(), vec!["00".repeat(32)]);
    let result = project(&app, &input, &page(vec![row]));
    let cat = &result.messages[0].reactions.items[0];
    assert_eq!(cat.reaction_message_id_hex.as_deref(), Some("first-cat"));
}

#[test]
fn conversation_mentions_viewer_matches_shared_classifier_across_bounds_accounts_and_edits() {
    use cgka_traits::MARMOT_APP_EVENT_KIND_POLL;
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_EDIT};

    let (_dir, app, input) = setup();
    let viewer = app.account_home().account("alice").unwrap().account_id_hex;
    let viewer_npub = npub_for_account_id(&viewer).unwrap();
    let peer = "bb".repeat(32);
    let peer_npub = npub_for_account_id(&peer).unwrap();

    // 1. Ordinary message, inline mention, tag-only mention, duplicate references.
    let ordinary = message(&input.group_id_hex, &peer);
    let mut inline = message(&input.group_id_hex, &peer);
    inline.message_id_hex = "02".repeat(32);
    inline.plaintext = format!("hello @{viewer_npub}");
    let mut tag_only = message(&input.group_id_hex, &peer);
    tag_only.message_id_hex = "03".repeat(32);
    tag_only.plaintext = "plain text without handle".into();
    tag_only.tags = vec![vec!["p".into(), viewer.to_uppercase()]];
    let mut duplicate = message(&input.group_id_hex, &peer);
    duplicate.message_id_hex = "04".repeat(32);
    duplicate.plaintext = format!("@{viewer_npub} @{viewer_npub}");
    duplicate.tags = vec![
        vec!["p".into(), viewer.clone()],
        vec!["p".into(), viewer_npub.clone()],
    ];

    // 2. Bounded reference overflow: inline (> MAX_CONVERSATION_MENTIONS) and p-tag (> MAX_CONVERSATION_TAG_SCAN).
    let other_ids: Vec<_> = (100..100 + MAX_CONVERSATION_MENTIONS)
        .map(|i| format!("{i:064x}"))
        .collect();
    let mut inline_overflow = message(&input.group_id_hex, &peer);
    inline_overflow.message_id_hex = "05".repeat(32);
    inline_overflow.plaintext = other_ids
        .iter()
        .chain(std::iter::once(&viewer))
        .map(|id| format!("@{}", npub_for_account_id(id).unwrap()))
        .collect::<Vec<_>>()
        .join(" ");
    let mut tag_overflow = message(&input.group_id_hex, &peer);
    tag_overflow.message_id_hex = "06".repeat(32);
    tag_overflow.plaintext = "plain overflow".into();
    for i in 0..=MAX_CONVERSATION_TAG_SCAN {
        tag_overflow
            .tags
            .push(vec!["p".into(), format!("{:064x}", 1000 + i)]);
    }
    tag_overflow.tags.push(vec!["p".into(), viewer.clone()]);

    // 3. Thread message (kind 1111 with lowercase `e`), non-chat kind (poll), and deleted row.
    let mut thread_mention = message(&input.group_id_hex, &peer);
    thread_mention.message_id_hex = "07".repeat(32);
    thread_mention.kind = cgka_traits::NIP22_COMMENT_KIND;
    thread_mention.tags = vec![
        vec!["e".into(), "01".repeat(32)],
        vec!["p".into(), viewer.clone()],
    ];
    let mut poll_non_chat = message(&input.group_id_hex, &peer);
    poll_non_chat.message_id_hex = "08".repeat(32);
    poll_non_chat.kind = MARMOT_APP_EVENT_KIND_POLL;
    poll_non_chat.tags = vec![vec!["p".into(), viewer.clone()]];
    let mut deleted = message(&input.group_id_hex, &peer);
    deleted.message_id_hex = "09".repeat(32);
    deleted.deleted = true;
    deleted.tags = vec![vec!["p".into(), viewer.clone()]];
    deleted.plaintext = format!("@{viewer_npub}");
    let mut other_mention = message(&input.group_id_hex, &peer);
    other_mention.message_id_hex = "0a".repeat(32);
    other_mention.plaintext = format!("hello @{peer_npub}");
    other_mention.tags = vec![vec!["p".into(), peer.clone()]];

    let rows = vec![
        ordinary,
        inline,
        tag_only,
        duplicate,
        inline_overflow.clone(),
        tag_overflow.clone(),
        thread_mention,
        poll_non_chat,
        deleted,
        other_mention,
    ];
    let result = project(&app, &input, &page(rows.clone()));
    let flags: Vec<bool> = result.messages.iter().map(|m| m.mentions_viewer).collect();
    assert_eq!(
        flags,
        vec![
            false, true, true, true, true, true, true, false, false, false
        ]
    );
    // Duplicate references stay deduplicated in display mentions.
    assert_eq!(result.messages[3].mentions, vec![viewer.clone()]);
    assert!(!result.messages[3].mentions_truncated);
    // Overflow cases keep display limits and do not hydrate an extra identity slot for the viewer.
    for overflow_row in [&result.messages[4], &result.messages[5]] {
        assert!(overflow_row.mentions_truncated);
        assert_eq!(overflow_row.mentions.len(), MAX_CONVERSATION_MENTIONS);
        assert!(!overflow_row.mentions.contains(&viewer));
    }
    let overflow_only = project(&app, &input, &page(vec![inline_overflow, tag_overflow]));
    assert!(overflow_only.messages.iter().all(|m| m.mentions_viewer));
    assert!(!overflow_only.identities.contains_key(&viewer));

    // Account isolation: the same rows viewed by a different account do not mention that viewer.
    let (_other_dir, other_app, other_input) = setup();
    let other_result = project(&other_app, &other_input, &page(rows));
    assert!(other_result.messages.iter().all(|m| !m.mentions_viewer));

    // Edits: mention classification follows the original message body, matching unread_mention_count.
    let store = app.account_storage("alice").unwrap().app_storage();
    let classifier = MarmotApp::chat_list_mention_classifier(&viewer);
    store
        .save_account_projection_state(
            &storage_sqlite::StoredAccountState {
                label: "alice".into(),
                groups: vec![storage_sqlite::StoredAccountGroup {
                    group_id_hex: input.group_id_hex.clone(),
                    endpoint: "wss://relay.example".into(),
                    profile_name: "Team".into(),
                    profile_description: String::new(),
                    image_hash_hex: String::new(),
                    image_key_hex: String::new(),
                    image_nonce_hex: String::new(),
                    image_upload_key_hex: String::new(),
                    image_media_type: None,
                    admin_keys_hex: String::new(),
                    archived: false,
                    pending_confirmation: false,
                    member_count: Some(2),
                    direct_member_ids_hex: None,
                    presentation_member_ids_hex: None,
                    welcomer_account_id_hex: None,
                    via_welcome_message_id_hex: None,
                    nostr_routing_last_epoch: 0,
                    prior_nostr_routes: Vec::new(),
                    self_membership: SelfMembership::Member,
                    reinitialized: false,
                    components: Vec::new(),
                }],
                ..storage_sqlite::StoredAccountState::default()
            },
            256,
            300,
        )
        .unwrap();
    store
        .initialize_chat_read_state(&viewer, &input.group_id_hex, &classifier)
        .unwrap();
    let record = |id: &str, kind: u64, at: u64, plaintext: &str, tags: Vec<Vec<String>>| {
        store
            .record_app_event(&StoredAppEvent {
                group_id_hex: input.group_id_hex.clone(),
                message_id_hex: id.into(),
                source_message_id_hex: Some(format!("src-{id}")),
                source_epoch: Some(1),
                direction: "received".into(),
                sender: peer.clone(),
                plaintext: plaintext.into(),
                kind,
                tags,
                recorded_at: at,
                received_at: at,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
    };
    // Message A: inline-only mention edited away -> still counts as mention.
    record(
        "m-removed",
        MARMOT_APP_EVENT_KIND_CHAT,
        10,
        &format!("hey @{viewer_npub}"),
        vec![],
    );
    record(
        "e-removed",
        MARMOT_APP_EVENT_KIND_EDIT,
        11,
        "hey everyone",
        vec![vec!["e".into(), "m-removed".into()]],
    );
    // Message B: ordinary message edited to include inline mention -> still not counted.
    record("m-added", MARMOT_APP_EVENT_KIND_CHAT, 12, "plain", vec![]);
    record(
        "e-added",
        MARMOT_APP_EVENT_KIND_EDIT,
        13,
        &format!("edited @{viewer_npub}"),
        vec![vec!["e".into(), "m-added".into()]],
    );
    let chat_row = store
        .refresh_chat_list_row(&viewer, &input.group_id_hex, &classifier)
        .unwrap()
        .expect("chat row");
    assert_eq!(chat_row.unread_mention_count, 1);
    let stored_page = store
        .message_timeline(storage_sqlite::TimelineMessageQuery {
            group_id_hex: Some(input.group_id_hex.clone()),
            ..Default::default()
        })
        .unwrap();
    let edited_presentation = project(&app, &input, &stored_page);
    let by_id: BTreeMap<_, _> = edited_presentation
        .messages
        .iter()
        .map(|m| (m.message_id_hex.as_str(), m.mentions_viewer))
        .collect();
    assert_eq!(by_id.get("m-removed"), Some(&true));
    assert_eq!(by_id.get("m-added"), Some(&false));
    let counted = edited_presentation
        .messages
        .iter()
        .filter(|m| m.mentions_viewer)
        .count() as u64;
    assert_eq!(counted, chat_row.unread_mention_count);
}
