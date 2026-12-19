use super::*;

fn open_projection() -> (tempfile::TempDir, LegacyAccountProjectionDb) {
    let dir = tempfile::tempdir().unwrap();
    let key = SqlCipherKey::new("test-key").unwrap();
    let db = LegacyAccountProjectionDb::open(dir.path().join("app.sqlite3"), &key).unwrap();
    (dir, db)
}

#[test]
#[cfg(unix)]
fn legacy_projection_db_is_owner_only_on_disk() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, _db) = open_projection();
    let path = dir.path().join("app.sqlite3");

    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn save_state_rolls_back_all_tables_when_component_write_fails() {
    let (_dir, mut db) = open_projection();
    let original = AccountState {
        label: "alice".to_owned(),
        seen_events: vec!["event-before".to_owned()],
        last_transport_timestamp: Some(1_700_000_001),
        groups: vec![test_group(0xaa, 18080, "before")].into(),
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
        groups: vec![test_group(0xbb, 18081, "after")].into(),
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
    let (_dir, mut db) = open_projection();
    let mut group = test_group(0xaa, 18080, "agent");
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
    let (_dir, mut db) = open_projection();
    let state = AccountState {
        label: "alice".to_owned(),
        seen_events: Vec::new(),
        last_transport_timestamp: Some(1_700_000_003),
        groups: vec![
            test_group(0xaa, 18080, "alpha"),
            test_group(0xbb, 18081, "beta"),
        ]
        .into(),
    };
    db.save_state(&state).unwrap();
    db.conn
        .execute_batch("CREATE TABLE write_audit (table_name TEXT NOT NULL);")
        .unwrap();
    for (table, action) in [
        ("groups", "INSERT"),
        ("groups", "UPDATE"),
        ("group_app_components", "INSERT"),
        ("group_app_components", "UPDATE"),
        ("group_app_components", "DELETE"),
    ] {
        db.conn
            .execute_batch(&format!(
                "CREATE TRIGGER audit_{table}_{action} AFTER {action} ON {table}
             BEGIN
                INSERT INTO write_audit (table_name) VALUES ('{table}');
             END;"
            ))
            .unwrap();
    }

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
    let (_dir, mut db) = open_projection();
    let seen_events = (0..(crate::MAX_SEEN_EVENT_IDS + 2))
        .map(|index| format!("event-{index:05}"))
        .collect::<Vec<_>>();
    let state = AccountState {
        label: "alice".to_owned(),
        seen_events,
        last_transport_timestamp: Some(1_700_000_004),
        groups: vec![test_group(0xaa, 18080, "chat")].into(),
    };

    db.save_state(&state).unwrap();

    let restored = db.load_state("alice").unwrap();
    assert_eq!(restored.seen_events.len(), crate::MAX_SEEN_EVENT_IDS);
    assert_eq!(
        restored.seen_events.first().map(String::as_str),
        Some("event-00002")
    );
    let expected_last = format!("event-{:05}", crate::MAX_SEEN_EVENT_IDS + 1);
    assert_eq!(
        restored.seen_events.last().map(String::as_str),
        Some(expected_last.as_str())
    );
}

#[test]
fn save_state_refreshes_reseen_event_recency() {
    let (_dir, mut db) = open_projection();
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
    let (_dir, db) = open_projection();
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

    for (group, expected) in [("aa", "new-aa"), ("bb", "old-bb")] {
        let messages = db
            .messages(AppMessageQuery {
                group_id_hex: Some(group.to_owned()),
                kinds: None,
                limit: None,
            })
            .unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].message_id_hex, expected);
    }
}

fn test_group(byte: u8, port: u16, name: &str) -> AppGroupRecord {
    let relay = format!("ws://127.0.0.1:{port}");
    let routing = crate::NostrRoutingV1::new([byte; 32], vec![relay]).unwrap();
    AppGroupRecord::new(
        hex::encode([byte]),
        AppGroupNostrRoutingComponent::new(routing).unwrap(),
        name.to_owned(),
        String::new(),
        AppGroupImageInput::default(),
        AppGroupAdminPolicyComponent::new(Vec::new()),
        AppGroupMessageRetentionComponent::disabled(),
    )
}
