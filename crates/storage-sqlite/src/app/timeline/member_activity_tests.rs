use super::*;
use crate::app::timeline::{LOCAL_PUBLISH_FAILED_REASON, StoredAppEvent};
use crate::{SqliteAccountStorage, SqliteAppStorage};
use cgka_traits::NIP22_COMMENT_KIND;
use cgka_traits::app_event::{
    AppMessageRetentionDecision, EVENT_REF_TAG, MARMOT_APP_EVENT_KIND_DELETE,
    MARMOT_APP_EVENT_KIND_EDIT, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM, MARMOT_APP_EVENT_KIND_REACTION,
};

const NOW: u64 = 1_000;

fn group() -> String {
    "11".repeat(32)
}

fn member(byte: &str) -> String {
    byte.repeat(32)
}

fn event(id: &str, sender: &str, kind: u64, at: u64, target: Option<&str>) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: group(),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("{id}0")),
        source_epoch: None,
        direction: "received".to_owned(),
        sender: sender.to_owned(),
        plaintext: "text".to_owned(),
        kind,
        tags: target
            .map(|target| vec![vec![EVENT_REF_TAG.to_owned(), target.to_owned()]])
            .unwrap_or_default(),
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

fn chat(id: &str, sender: &str, at: u64) -> StoredAppEvent {
    event(id, sender, MARMOT_APP_EVENT_KIND_CHAT, at, None)
}

fn read(
    app: &SqliteAppStorage,
    roster: &[String],
    query: GroupMemberActivityQuery,
) -> GroupMemberActivityPage {
    app.group_member_activity_at(&group(), roster, &query, NOW)
        .unwrap()
}

fn latest(page: &GroupMemberActivityPage) -> Vec<(String, Option<u64>, Option<String>)> {
    page.members
        .iter()
        .map(|row| {
            (
                row.member_id_hex.clone(),
                row.last_message_at,
                row.last_message_id_hex.clone(),
            )
        })
        .collect()
}

fn row(
    member_id_hex: &str,
    at: Option<u64>,
    id: Option<&str>,
) -> (String, Option<u64>, Option<String>) {
    (member_id_hex.to_owned(), at, id.map(str::to_owned))
}

/// Only a message the timeline still shows counts: reactions, edits,
/// deletions, votes and group-system rows never do, nor a deleted, expired,
/// withdrawn, failed or unpublished message.
#[test]
fn only_visible_authored_messages_count() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let (alice, bob, carol, dave, erin) = (
        member("aa"),
        member("bb"),
        member("cc"),
        member("dd"),
        member("ee"),
    );
    for stored in [
        chat("a1", &alice, 10),
        chat("a2", &alice, 15),
        event("a3", &alice, MARMOT_APP_EVENT_KIND_DELETE, 16, Some("a2")),
        event("a4", &alice, MARMOT_APP_EVENT_KIND_REACTION, 20, Some("b1")),
        event("a5", &alice, MARMOT_APP_EVENT_KIND_EDIT, 30, Some("a1")),
        event("a6", &alice, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM, 40, None),
        event(
            "b1",
            &bob,
            cgka_traits::MARMOT_APP_EVENT_KIND_POLL,
            12,
            None,
        ),
        chat("c1", &carol, 5),
        chat("c2", &carol, 50),
        chat("d1", &dave, 7),
        chat("d2", &dave, 60),
        chat("e1", &erin, 8),
    ] {
        app.record_app_event(&stored).unwrap();
    }
    // Carol's newest message expired at `NOW`, the retention sweep's bound.
    app.record_app_event_with_retention(
        &chat("c3", &carol, 70),
        Some(AppMessageRetentionDecision {
            retention_seconds: NOW - 70,
            expires_at: Some(NOW),
        }),
    )
    .unwrap();
    // Dave's newest message was withdrawn after it was accepted.
    app.invalidate_app_event_by_source("d20", "withdrawn")
        .unwrap();
    // Erin's own sends: one still waiting for publication, one that failed.
    let mut pending = chat("e2", &erin, 80);
    pending.direction = "sent".to_owned();
    pending.source_message_id_hex = None;
    app.record_app_event(&pending).unwrap();
    let mut failed = chat("e3", &erin, 90);
    failed.direction = "sent".to_owned();
    app.record_app_event(&failed).unwrap();
    app.invalidate_app_event_by_source("e30", LOCAL_PUBLISH_FAILED_REASON)
        .unwrap();

    let roster = [&alice, &bob, &carol, &dave, &erin].map(|id| id.clone());
    assert_eq!(
        latest(&read(&app, &roster, GroupMemberActivityQuery::default())),
        [
            row(&carol, Some(50), Some("c2")),
            row(&bob, Some(12), Some("b1")),
            row(&alice, Some(10), Some("a1")),
            row(&erin, Some(8), Some("e1")),
            row(&dave, Some(7), Some("d1")),
        ]
    );
}

/// The roster decides who is reported: a removed account with messages is
/// absent, an account listed twice (one per device) appears once, and an
/// account with no message reads `None` and sorts after every message in
/// latest-first order and before them in oldest-first order.
#[test]
fn roster_decides_rows_and_silent_members_sort_at_the_old_end() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let (alice, bob, removed, silent) = (member("aa"), member("bb"), member("cc"), member("dd"));
    for stored in [
        chat("a1", &alice, 10),
        chat("a2", &alice, 11),
        chat("b1", &bob, 20),
        chat("c1", &removed, 30),
    ] {
        app.record_app_event(&stored).unwrap();
    }
    let roster = vec![
        alice.clone(),
        silent.clone(),
        bob.clone(),
        alice.to_ascii_uppercase(),
    ];
    assert_eq!(
        latest(&read(&app, &roster, GroupMemberActivityQuery::default())),
        [
            row(&bob, Some(20), Some("b1")),
            row(&alice, Some(11), Some("a2")),
            row(&silent, None, None),
        ]
    );
    assert_eq!(
        latest(&read(
            &app,
            &roster,
            GroupMemberActivityQuery {
                order: GroupMemberActivityOrder::OldestFirst,
                ..GroupMemberActivityQuery::default()
            }
        )),
        [
            row(&silent, None, None),
            row(&alice, Some(11), Some("a2")),
            row(&bob, Some(20), Some("b1")),
        ]
    );
}

/// With no history every member reads `None`, ordered by member id.
#[test]
fn empty_history_reports_every_member_without_a_message() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let roster = vec![member("bb"), member("aa")];
    assert_eq!(
        latest(&read(&app, &roster, GroupMemberActivityQuery::default())),
        [
            row(&member("bb"), None, None),
            row(&member("aa"), None, None)
        ]
    );
}

/// Equal times break by message id in the page's direction, within one
/// account and across accounts. Members without a message break by member
/// id, which the cursor tests cover.
#[test]
fn equal_times_break_by_message_id() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let (alice, bob, carol) = (member("aa"), member("bb"), member("cc"));
    for stored in [
        chat("a1", &alice, 10),
        chat("a9", &alice, 10),
        chat("b5", &bob, 10),
        chat("c5", &carol, 10),
    ] {
        app.record_app_event(&stored).unwrap();
    }
    let roster = vec![alice.clone(), bob.clone(), carol.clone()];
    assert_eq!(
        latest(&read(&app, &roster, GroupMemberActivityQuery::default())),
        [
            row(&carol, Some(10), Some("c5")),
            row(&bob, Some(10), Some("b5")),
            row(&alice, Some(10), Some("a9")),
        ]
    );
    let oldest = read(
        &app,
        &roster,
        GroupMemberActivityQuery {
            order: GroupMemberActivityOrder::OldestFirst,
            ..GroupMemberActivityQuery::default()
        },
    );
    assert_eq!(
        latest(&oldest),
        [
            row(&alice, Some(10), Some("a9")),
            row(&bob, Some(10), Some("b5")),
            row(&carol, Some(10), Some("c5")),
        ]
    );
}

/// A later read sees a message recorded after the first read.
#[test]
fn a_new_message_moves_its_sender() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let (alice, bob) = (member("aa"), member("bb"));
    app.record_app_event(&chat("a1", &alice, 10)).unwrap();
    app.record_app_event(&chat("b1", &bob, 20)).unwrap();
    let roster = vec![alice.clone(), bob.clone()];
    assert_eq!(
        latest(&read(&app, &roster, GroupMemberActivityQuery::default()))[0],
        row(&bob, Some(20), Some("b1"))
    );
    app.record_app_event(&chat("a2", &alice, 30)).unwrap();
    assert_eq!(
        latest(&read(&app, &roster, GroupMemberActivityQuery::default())),
        [
            row(&alice, Some(30), Some("a2")),
            row(&bob, Some(20), Some("b1")),
        ]
    );
}

/// `inactive_since` keeps members whose latest message is older than the
/// cutoff, and members with none; a message exactly at the cutoff is active.
#[test]
fn inactive_since_keeps_members_quiet_since_the_cutoff() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let (alice, bob, carol, silent) = (member("aa"), member("bb"), member("cc"), member("dd"));
    for stored in [
        chat("a1", &alice, 10),
        chat("a2", &alice, 100),
        chat("b1", &bob, 50),
        chat("c1", &carol, 99),
    ] {
        app.record_app_event(&stored).unwrap();
    }
    let roster = vec![alice.clone(), bob.clone(), carol.clone(), silent.clone()];
    assert_eq!(
        latest(&read(
            &app,
            &roster,
            GroupMemberActivityQuery {
                order: GroupMemberActivityOrder::OldestFirst,
                inactive_since: Some(100),
                ..GroupMemberActivityQuery::default()
            }
        )),
        [
            row(&silent, None, None),
            row(&bob, Some(50), Some("b1")),
            row(&carol, Some(99), Some("c1")),
        ]
    );
}

/// Pages chained by `next_cursor` return the single-page order exactly,
/// in both orders, and the last page has no cursor.
#[test]
fn cursor_pages_concatenate_to_the_full_order() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let roster = (0..7u8)
        .map(|index| format!("{index:02x}").repeat(32))
        .collect::<Vec<_>>();
    for (index, sender) in roster.iter().enumerate().take(5) {
        // Two members share a time, so a page boundary falls inside a tie.
        let at = 10 + (index as u64 / 2);
        app.record_app_event(&chat(&format!("{index:02x}"), sender, at))
            .unwrap();
    }
    for order in [
        GroupMemberActivityOrder::LatestFirst,
        GroupMemberActivityOrder::OldestFirst,
    ] {
        let full = read(
            &app,
            &roster,
            GroupMemberActivityQuery {
                order,
                ..GroupMemberActivityQuery::default()
            },
        );
        assert_eq!(full.members.len(), roster.len());
        assert_eq!(full.next_cursor, None);
        let mut paged = Vec::new();
        let mut cursor = None;
        loop {
            let page = read(
                &app,
                &roster,
                GroupMemberActivityQuery {
                    order,
                    cursor: cursor.take(),
                    limit: Some(2),
                    ..GroupMemberActivityQuery::default()
                },
            );
            paged.extend(page.members);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(paged, full.members, "{order:?}");
    }
}

/// Every malformed cursor, and one read with another order or another
/// `inactive_since`, is an invalid query, never a storage fault.
#[test]
fn bad_limits_and_cursors_are_refused() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let roster = vec![member("aa"), member("bb")];
    let refused = |query: GroupMemberActivityQuery| {
        app.group_member_activity_at(&group(), &roster, &query, NOW)
            .unwrap_err()
    };
    for limit in [0, MAX_GROUP_MEMBER_ACTIVITY_PAGE + 1] {
        assert!(matches!(
            refused(GroupMemberActivityQuery {
                limit: Some(limit),
                ..GroupMemberActivityQuery::default()
            }),
            GroupMemberActivityError::InvalidLimit
        ));
    }
    let cursor = read(
        &app,
        &roster,
        GroupMemberActivityQuery {
            limit: Some(1),
            ..GroupMemberActivityQuery::default()
        },
    )
    .next_cursor
    .unwrap();
    let latest = GroupMemberActivityOrder::LatestFirst;
    for (order, inactive_since, cursor) in [
        (GroupMemberActivityOrder::OldestFirst, None, cursor.clone()),
        (latest, Some(5), cursor.clone()),
        (latest, None, format!("{cursor}.")),
        (latest, None, cursor.replace("m1", "m0")),
        (latest, None, "m1.l.-.5.-.aa".to_owned()),
        (latest, None, "m1.l.-.-.-.AA".to_owned()),
        (latest, None, "m1.l.-.-5.aa.aa".to_owned()),
        (latest, None, "m1.l.-.9223372036854775808.aa.aa".to_owned()),
        (latest, None, "m1.l.x.-.-.aa".to_owned()),
        (latest, Some(5), "m1.l.6.-.-.aa".to_owned()),
    ] {
        assert!(
            matches!(
                refused(GroupMemberActivityQuery {
                    order,
                    inactive_since,
                    cursor: Some(cursor.clone()),
                    ..GroupMemberActivityQuery::default()
                }),
                GroupMemberActivityError::InvalidCursor
            ),
            "{cursor}"
        );
    }
}

/// Pages chained under `inactive_since` return the filtered single-page
/// order, and a cutoff later than any storable time keeps every member.
#[test]
fn inactive_since_pages_concatenate_to_the_filtered_order() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let roster = (0..6u8)
        .map(|index| format!("{index:02x}").repeat(32))
        .collect::<Vec<_>>();
    for (index, sender) in roster.iter().enumerate().take(5) {
        app.record_app_event(&chat(&format!("{index:02x}"), sender, 10 * index as u64))
            .unwrap();
    }
    for (inactive_since, expected) in [(Some(35), 5), (Some(u64::MAX), 6)] {
        let query = GroupMemberActivityQuery {
            order: GroupMemberActivityOrder::OldestFirst,
            inactive_since,
            ..GroupMemberActivityQuery::default()
        };
        let full = read(&app, &roster, query.clone());
        assert_eq!(full.members.len(), expected);
        let mut paged = Vec::new();
        let mut cursor = None;
        loop {
            let page = read(
                &app,
                &roster,
                GroupMemberActivityQuery {
                    cursor: cursor.take(),
                    limit: Some(2),
                    ..query.clone()
                },
            );
            paged.extend(page.members);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(paged, full.members, "{inactive_since:?}");
    }
}

/// A cursor marks a position in the order, not a snapshot: each page reads
/// the messages stored when it runs. A member whose new message moves it
/// before the cursor is skipped, and one whose message moves it after the
/// cursor is listed again, so hosts re-read from the first page after a
/// timeline change.
#[test]
fn a_message_between_pages_is_read_live() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let (alice, bob, carol, dave) = (member("aa"), member("bb"), member("cc"), member("dd"));
    for stored in [
        chat("a1", &alice, 40),
        chat("b1", &bob, 30),
        chat("c1", &carol, 20),
        chat("d1", &dave, 10),
    ] {
        app.record_app_event(&stored).unwrap();
    }
    let roster = vec![alice.clone(), bob.clone(), carol.clone(), dave.clone()];
    let page = |order, cursor| {
        read(
            &app,
            &roster,
            GroupMemberActivityQuery {
                order,
                cursor,
                limit: Some(2),
                ..GroupMemberActivityQuery::default()
            },
        )
    };

    let first = page(GroupMemberActivityOrder::LatestFirst, None);
    assert_eq!(
        latest(&first),
        [
            row(&alice, Some(40), Some("a1")),
            row(&bob, Some(30), Some("b1"))
        ]
    );
    // Carol writes: she now sorts first, before the cursor.
    app.record_app_event(&chat("c2", &carol, 50)).unwrap();
    assert_eq!(
        latest(&page(
            GroupMemberActivityOrder::LatestFirst,
            first.next_cursor
        )),
        [row(&dave, Some(10), Some("d1"))]
    );

    let first = page(GroupMemberActivityOrder::OldestFirst, None);
    assert_eq!(
        latest(&first),
        [
            row(&dave, Some(10), Some("d1")),
            row(&bob, Some(30), Some("b1"))
        ]
    );
    // Dave writes: he now sorts last, after the cursor.
    app.record_app_event(&chat("d2", &dave, 60)).unwrap();
    let second = page(GroupMemberActivityOrder::OldestFirst, first.next_cursor);
    assert_eq!(
        latest(&second),
        [
            row(&alice, Some(40), Some("a1")),
            row(&carol, Some(50), Some("c2")),
        ]
    );
    assert_eq!(
        latest(&page(
            GroupMemberActivityOrder::OldestFirst,
            second.next_cursor
        )),
        [row(&dave, Some(60), Some("d2"))]
    );
}

/// Only the asked group's messages count, and nothing from a blocked
/// account or from a group whose invitation is blocked: those members keep
/// their row with no message.
#[test]
fn other_groups_and_blocked_accounts_never_count() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let (alice, bob) = (member("aa"), member("bb"));
    let mut elsewhere = chat("a2", &alice, 90);
    elsewhere.group_id_hex = "22".repeat(32);
    for stored in [chat("a1", &alice, 10), elsewhere, chat("b1", &bob, 20)] {
        app.record_app_event(&stored).unwrap();
    }
    let roster = vec![alice.clone(), bob.clone()];
    assert_eq!(
        latest(&read(&app, &roster, GroupMemberActivityQuery::default())),
        [
            row(&bob, Some(20), Some("b1")),
            row(&alice, Some(10), Some("a1"))
        ]
    );
    store
        .lock()
        .unwrap()
        .execute("INSERT INTO user_blocks VALUES (?1, 0, 0)", [&bob])
        .unwrap();
    assert_eq!(
        latest(&read(&app, &roster, GroupMemberActivityQuery::default())),
        [row(&alice, Some(10), Some("a1")), row(&bob, None, None)]
    );
    store
        .lock()
        .unwrap()
        .execute("INSERT INTO blocked_pending_invites VALUES (?1)", [group()])
        .unwrap();
    assert_eq!(
        latest(&read(&app, &roster, GroupMemberActivityQuery::default())),
        [row(&bob, None, None), row(&alice, None, None)]
    );
}

/// A kind-1111 event counts only as a thread message (one with a parent),
/// an attachment message counts like any chat message, and a membership
/// row the chat list promotes to activity does not; a message whose
/// retention has not run out counts.
#[test]
fn threads_and_attachments_count_but_promoted_system_rows_do_not() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let (alice, bob, carol, dave) = (member("aa"), member("bb"), member("cc"), member("dd"));
    let mut attachment = chat("b2", &bob, 25);
    attachment.tags = vec![vec![
        "imeta".to_owned(),
        "url https://example.com/a.png".to_owned(),
        "m image/png".to_owned(),
    ]];
    let mut unparented = event("c2", &carol, NIP22_COMMENT_KIND, 35, None);
    unparented.tags = vec![vec!["k".to_owned(), "9".to_owned()]];
    let mut promoted = event("d2", &dave, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM, 45, None);
    promoted.tags = vec![vec![
        cgka_traits::app_event::GROUP_SYSTEM_TYPE_TAG.to_owned(),
        cgka_traits::app_event::GROUP_SYSTEM_TYPE_MEMBER_ADDED.to_owned(),
    ]];
    for stored in [
        chat("a1", &alice, 10),
        event("a2", &alice, NIP22_COMMENT_KIND, 15, Some("a1")),
        chat("b1", &bob, 20),
        attachment,
        chat("c1", &carol, 30),
        unparented,
        event("c3", &carol, NIP22_COMMENT_KIND, 36, None),
        chat("d1", &dave, 40),
        promoted,
    ] {
        app.record_app_event(&stored).unwrap();
    }
    app.record_app_event_with_retention(
        &chat("d3", &dave, 50),
        Some(AppMessageRetentionDecision {
            retention_seconds: NOW,
            expires_at: Some(NOW + 1),
        }),
    )
    .unwrap();
    let roster = vec![alice.clone(), bob.clone(), carol.clone(), dave.clone()];
    assert_eq!(
        latest(&read(&app, &roster, GroupMemberActivityQuery::default())),
        [
            row(&dave, Some(50), Some("d3")),
            row(&carol, Some(30), Some("c1")),
            row(&bob, Some(25), Some("b2")),
            row(&alice, Some(15), Some("a2")),
        ]
    );
}
