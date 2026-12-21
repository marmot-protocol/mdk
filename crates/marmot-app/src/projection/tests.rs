use super::*;

#[test]
#[cfg(unix)]
fn legacy_projection_db_is_owner_only_on_disk() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let key = SqlCipherKey::raw([0x51; 32]);
    let path = dir.path().join("app.sqlite3");
    let _db = LegacyAccountProjectionDb::open(path.clone(), &key).unwrap();

    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn save_state_rolls_back_all_tables_when_component_write_fails() {
    let dir = tempfile::tempdir().unwrap();
    let key = SqlCipherKey::raw([0x51; 32]);
    let mut db = LegacyAccountProjectionDb::open(dir.path().join("app.sqlite3"), &key).unwrap();
    let original = AccountState {
        label: "alice".to_owned(),
        seen_events: vec!["event-before".to_owned()],
        last_transport_timestamp: Some(1_700_000_001),
        groups: vec![AppGroupRecord::new(
            "aa".to_owned(),
            test_routing([0xAA; 32], "ws://127.0.0.1:18080"),
            "before".to_owned(),
            "".to_owned(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        )]
        .into(),
    };
    db.save_state(&original).unwrap();
    db.conn
        .execute_batch(
            "CREATE TRIGGER fail_image_component_insert
             BEFORE INSERT ON group_app_components
             WHEN NEW.component_id = 32770
             BEGIN
                SELECT RAISE(FAIL, 'image component write failed');
             END;",
        )
        .unwrap();

    let updated = AccountState {
        label: "alice".to_owned(),
        seen_events: vec!["event-after".to_owned()],
        last_transport_timestamp: Some(1_700_000_002),
        groups: vec![AppGroupRecord::new(
            "bb".to_owned(),
            test_routing([0xBB; 32], "ws://127.0.0.1:18081"),
            "after".to_owned(),
            "".to_owned(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        )]
        .into(),
    };

    assert!(db.save_state(&updated).is_err());

    let restored = db.load_state("alice").unwrap();
    assert_eq!(restored.seen_events, original.seen_events);
    assert_eq!(
        restored.last_transport_timestamp,
        original.last_transport_timestamp
    );
    assert_eq!(restored.groups[0].group_id_hex, "aa");
    assert_eq!(restored.groups[0].profile.name, "before");
}

#[test]
fn load_state_keeps_the_retired_agent_text_stream_component_row() {
    let dir = tempfile::tempdir().unwrap();
    let key = SqlCipherKey::raw([0x51; 32]);
    let mut db = LegacyAccountProjectionDb::open(dir.path().join("app.sqlite3"), &key).unwrap();
    let mut group = AppGroupRecord::new(
        "aa".to_owned(),
        test_routing([0xAA; 32], "ws://127.0.0.1:18080"),
        "agent".to_owned(),
        "".to_owned(),
        AppGroupImageInput::default(),
        AppGroupAdminPolicyComponent::new(Vec::new()),
        AppGroupMessageRetentionComponent::disabled(),
    );
    let retired = AppGroupOpaqueComponent {
        component_id: 0x8006,
        component: "marmot.group.agent-text-stream.quic.v1".to_owned(),
        data_hex: "010300001000000000000000".to_owned(),
    };
    group.unknown_components.push(retired.clone());
    let state = AccountState {
        label: "alice".to_owned(),
        seen_events: Vec::new(),
        last_transport_timestamp: Some(1_700_000_003),
        groups: vec![group].into(),
    };

    db.save_state(&state).unwrap();
    let restored = db.load_state("alice").unwrap();

    assert_eq!(restored.last_transport_timestamp, Some(1_700_000_003));
    assert_eq!(restored.groups[0].unknown_components, vec![retired]);
}

#[test]
fn save_state_does_not_rewrite_unchanged_group_rows() {
    let dir = tempfile::tempdir().unwrap();
    let key = SqlCipherKey::raw([0x51; 32]);
    let mut db = LegacyAccountProjectionDb::open(dir.path().join("app.sqlite3"), &key).unwrap();
    let state = AccountState {
        label: "alice".to_owned(),
        seen_events: Vec::new(),
        last_transport_timestamp: Some(1_700_000_003),
        groups: vec![
            AppGroupRecord::new(
                "aa".to_owned(),
                test_routing([0xAA; 32], "ws://127.0.0.1:18080"),
                "alpha".to_owned(),
                "".to_owned(),
                AppGroupImageInput::default(),
                AppGroupAdminPolicyComponent::new(Vec::new()),
                AppGroupMessageRetentionComponent::disabled(),
            ),
            AppGroupRecord::new(
                "bb".to_owned(),
                test_routing([0xBB; 32], "ws://127.0.0.1:18081"),
                "beta".to_owned(),
                "".to_owned(),
                AppGroupImageInput::default(),
                AppGroupAdminPolicyComponent::new(Vec::new()),
                AppGroupMessageRetentionComponent::disabled(),
            ),
        ]
        .into(),
    };
    db.save_state(&state).unwrap();
    db.conn
        .execute_batch(
            "CREATE TABLE write_audit (table_name TEXT NOT NULL);
             CREATE TRIGGER audit_groups_insert
             AFTER INSERT ON groups
             BEGIN
                INSERT INTO write_audit (table_name) VALUES ('groups');
             END;
             CREATE TRIGGER audit_groups_update
             AFTER UPDATE ON groups
             BEGIN
                INSERT INTO write_audit (table_name) VALUES ('groups');
             END;
             CREATE TRIGGER audit_components_insert
             AFTER INSERT ON group_app_components
             BEGIN
                INSERT INTO write_audit (table_name) VALUES ('group_app_components');
             END;
             CREATE TRIGGER audit_components_update
             AFTER UPDATE ON group_app_components
             BEGIN
                INSERT INTO write_audit (table_name) VALUES ('group_app_components');
             END;
             CREATE TRIGGER audit_components_delete
             AFTER DELETE ON group_app_components
             BEGIN
                INSERT INTO write_audit (table_name) VALUES ('group_app_components');
             END;",
        )
        .unwrap();

    let mut state_with_seen_event = state.clone();
    state_with_seen_event
        .seen_events
        .push("event-after".to_owned());
    db.save_state(&state_with_seen_event).unwrap();

    let group_rewrites: i64 = db
        .conn
        .query_row("SELECT count(*) FROM write_audit", [], |row| row.get(0))
        .unwrap();
    assert_eq!(group_rewrites, 0);
}

#[test]
fn save_state_retains_only_recent_seen_events() {
    let dir = tempfile::tempdir().unwrap();
    let key = SqlCipherKey::raw([0x51; 32]);
    let mut db = LegacyAccountProjectionDb::open(dir.path().join("app.sqlite3"), &key).unwrap();
    let seen_events = (0..(crate::MAX_SEEN_EVENT_IDS + 2))
        .map(|index| format!("event-{index:05}"))
        .collect::<Vec<_>>();
    let state = AccountState {
        label: "alice".to_owned(),
        seen_events,
        last_transport_timestamp: Some(1_700_000_004),
        groups: vec![AppGroupRecord::new(
            "aa".to_owned(),
            test_routing([0xAA; 32], "ws://127.0.0.1:18080"),
            "chat".to_owned(),
            "".to_owned(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        )]
        .into(),
    };

    db.conn
        .execute(
            "INSERT INTO seen_events (event_id, seen_at) VALUES ('old', 1)",
            [],
        )
        .unwrap();
    db.save_state(&state).unwrap();
    let stored: i64 = db
        .conn
        .query_row("SELECT count(*) FROM seen_events", [], |row| row.get(0))
        .unwrap();
    assert_eq!(stored, i64::try_from(crate::MAX_SEEN_EVENT_IDS).unwrap());
    assert_eq!(
        db.load_state("alice").unwrap().seen_events,
        state.seen_events[2..]
    );

    db.conn.execute_batch(
        "INSERT INTO seen_events (event_id, seen_at) SELECT 'also-recent', MAX(seen_at) FROM seen_events;
         INSERT INTO seen_events (event_id, seen_at) VALUES ('late-but-old', 1);",
    ).unwrap();
    let restored = db.load_state("alice").unwrap();
    let (last, earlier) = restored.seen_events.split_last().unwrap();
    assert_eq!(earlier, &state.seen_events[3..]);
    assert_eq!(last, "also-recent");
}

#[test]
fn save_state_refreshes_reseen_event_recency() {
    let dir = tempfile::tempdir().unwrap();
    let key = SqlCipherKey::raw([0x51; 32]);
    let mut db = LegacyAccountProjectionDb::open(dir.path().join("app.sqlite3"), &key).unwrap();
    db.conn
        .execute(
            "INSERT INTO seen_events (event_id, seen_at) VALUES (?1, ?2)",
            rusqlite::params!["repeat", 1_i64],
        )
        .unwrap();

    let state = AccountState {
        label: "alice".to_owned(),
        seen_events: vec!["repeat".to_owned()],
        last_transport_timestamp: Some(1_700_000_005),
        groups: Vec::new().into(),
    };

    db.save_state(&state).unwrap();

    let refreshed_seen_at: i64 = db
        .conn
        .query_row(
            "SELECT seen_at FROM seen_events WHERE event_id = ?1",
            rusqlite::params!["repeat"],
            |row| row.get(0),
        )
        .unwrap();
    assert!(refreshed_seen_at > 1);
}

#[test]
fn prune_group_messages_before_removes_only_expired_group_rows() {
    let dir = tempfile::tempdir().unwrap();
    let key = SqlCipherKey::raw([0x51; 32]);
    let db = LegacyAccountProjectionDb::open(dir.path().join("app.sqlite3"), &key).unwrap();
    for (message_id_hex, group_id_hex, recorded_at) in [
        ("old-aa", "aa", 10),
        ("new-aa", "aa", 20),
        ("old-bb", "bb", 10),
    ] {
        db.record_message(&AppMessageProjection {
            authority: None,
            message_id_hex: message_id_hex.to_owned(),
            source_message_id_hex: None,
            direction: "received".to_owned(),
            group_id_hex: group_id_hex.to_owned(),
            sender: "sender".to_owned(),
            plaintext: message_id_hex.to_owned(),
            kind: 9,
            tags: Vec::new(),
            source_epoch: None,
            retention: None,
            recorded_at: Some(recorded_at),
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();
    }

    assert_eq!(db.prune_group_messages_before("aa", 15).unwrap(), 1);

    let aa = db
        .messages(AppMessageQuery {
            group_id_hex: Some("aa".to_owned()),
            kinds: None,
            limit: None,
        })
        .unwrap();
    assert_eq!(aa.len(), 1);
    assert_eq!(aa[0].message_id_hex, "new-aa");
    let bb = db
        .messages(AppMessageQuery {
            group_id_hex: Some("bb".to_owned()),
            kinds: None,
            limit: None,
        })
        .unwrap();
    assert_eq!(bb.len(), 1);
    assert_eq!(bb[0].message_id_hex, "old-bb");
}

fn test_routing(nostr_group_id: [u8; 32], relay: &str) -> AppGroupNostrRoutingComponent {
    AppGroupNostrRoutingComponent::new(
        crate::NostrRoutingV1::new(nostr_group_id, vec![relay.to_owned()]).unwrap(),
    )
    .unwrap()
}
