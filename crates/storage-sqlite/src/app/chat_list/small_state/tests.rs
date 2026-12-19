use super::*;
use crate::{
    SelfMembership, SqliteAccountStorage, StoredAccountGroup, StoredAccountState, StoredAppEvent,
};
use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT;
use std::cell::Cell;

const LOCAL: &str = "aa";
const REMOTE: &str = "bb";
const MAX_FUTURE_SKEW_SECS: u64 = 5 * 60;
/// A mute end far in the future, in seconds.
const MUTE_UNTIL: u64 = 4_000_000_000;

/// Highest version wins, then the lowest change id; the furthest read wins.
/// Change ids count up from 1, so a sibling's id can sort either side.
/// Pins go first unless `pin_last`.
struct TestRule {
    next: Cell<u8>,
    pin_last: bool,
}

impl TestRule {
    fn new() -> Self {
        Self {
            next: Cell::new(0),
            pin_last: false,
        }
    }
}

impl SmallStateRule for TestRule {
    fn wins(&self, incoming: &SmallStateItem, held: &SmallStateItem) -> bool {
        match (&incoming.value, &held.value, incoming.version, held.version) {
            (SmallStateValue::Read(incoming), SmallStateValue::Read(held), _, _) => incoming > held,
            (_, _, Some(incoming), Some(held)) => {
                (incoming.version, std::cmp::Reverse(incoming.change_id))
                    > (held.version, std::cmp::Reverse(held.change_id))
            }
            _ => false,
        }
    }

    fn new_change_id(&self) -> [u8; 16] {
        self.next.set(self.next.get() + 1);
        [self.next.get(); 16]
    }

    fn pin_index(&self, _pinned: &[String]) -> usize {
        if self.pin_last { usize::MAX } else { 0 }
    }
}

fn no_mentions(_plaintext: &str, _tags: &[Vec<String>]) -> bool {
    false
}

fn group(id: &str, archived: bool) -> StoredAccountGroup {
    StoredAccountGroup {
        group_id_hex: id.to_owned(),
        endpoint: "relay".to_owned(),
        profile_name: format!("Chat {id}"),
        profile_description: String::new(),
        image_hash_hex: String::new(),
        image_key_hex: String::new(),
        image_nonce_hex: String::new(),
        image_upload_key_hex: String::new(),
        image_media_type: None,
        admin_keys_hex: String::new(),
        archived,
        pending_confirmation: false,
        member_count: None,
        direct_member_ids_hex: None,
        presentation_member_ids_hex: None,
        welcomer_account_id_hex: None,
        via_welcome_message_id_hex: None,
        nostr_routing_last_epoch: 0,
        prior_nostr_routes: Vec::new(),
        self_membership: SelfMembership::Member,
        reinitialized: false,
        components: Vec::new(),
    }
}

fn save_groups(store: &SqliteAccountStorage, groups: &[(&str, bool)]) {
    store
        .app_storage()
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups: groups
                    .iter()
                    .map(|(id, archived)| group(id, *archived))
                    .collect(),
                ..StoredAccountState::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();
    store
        .app_storage()
        .refresh_chat_list_rows(LOCAL, &no_mentions)
        .unwrap();
}

fn started_store(groups: &[(&str, bool)]) -> SqliteAccountStorage {
    let store = SqliteAccountStorage::in_memory().unwrap();
    save_groups(&store, groups);
    assert!(store.app_storage().start_small_state().unwrap());
    store
}

fn sync(
    store: &SqliteAccountStorage,
    incoming: &[SmallStateItem],
    rule: &TestRule,
) -> SmallStateSync {
    store
        .app_storage()
        .sync_small_state(LOCAL, incoming, rule, &no_mentions)
        .unwrap()
}

fn pins(store: &SqliteAccountStorage) -> Vec<String> {
    pinned_chat_order_tx(&store.lock().unwrap()).unwrap()
}

fn versioned(group: &str, value: SmallStateValue, version: u64, id: u8) -> SmallStateItem {
    SmallStateItem {
        group_id_hex: group.to_owned(),
        value,
        version: Some(SmallStateVersion {
            version,
            change_id: [id; 16],
        }),
    }
}

/// A message id: 64 lowercase hex characters.
fn message(n: u8) -> String {
    format!("{n:064x}")
}

fn read(group: &str, epoch: u64, at: u64, id: u8) -> SmallStateItem {
    SmallStateItem {
        group_id_hex: group.to_owned(),
        value: SmallStateValue::Read(ReadPosition {
            epoch,
            at,
            message_id_hex: message(id),
        }),
        version: None,
    }
}

fn delivered_chat(group: &str, id: u8, epoch: u64, at: u64) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: group.to_owned(),
        message_id_hex: message(id),
        source_message_id_hex: Some(format!("source-{id}")),
        source_epoch: Some(epoch),
        direction: "received".to_owned(),
        sender: REMOTE.to_owned(),
        plaintext: format!("message {id}"),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

#[test]
fn nothing_is_recorded_or_applied_before_small_state_starts() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    save_groups(&store, &[("11", false)]);
    let app = store.app_storage();
    app.set_chat_pinned("11", true).unwrap();
    let rule = TestRule::new();

    let incoming = versioned("11", SmallStateValue::Pin(false), 9, 1);
    assert_eq!(sync(&store, &[incoming], &rule), SmallStateSync::default());
    assert!(!app.small_state_started().unwrap());
    assert!(app.small_state_items().unwrap().is_empty());
    assert_eq!(pins(&store), vec!["11"]);

    assert_eq!(app.small_state_schedule().unwrap(), None);
    app.owe_small_state_broadcast_request().unwrap();
    app.owe_small_state_broadcast_answer().unwrap();
    app.begin_small_state_broadcast(100, 4, &BTreeMap::new())
        .unwrap();
    assert_eq!(app.small_state_schedule().unwrap(), None);

    // Starting owes a broadcast request, and no broadcast has been made.
    assert!(app.start_small_state().unwrap());
    assert!(!app.start_small_state().unwrap());
    assert!(app.small_state_started().unwrap());
    assert_eq!(
        app.small_state_schedule().unwrap(),
        Some(SmallStateSchedule {
            last_broadcast: None,
            request_owed: true,
            answer_owed: false,
        })
    );
}

#[test]
fn starting_seeds_only_settings_that_differ_from_the_default() {
    let store = started_store(&[("11", false), ("22", true), ("33", false)]);
    let app = store.app_storage();
    app.set_chat_pinned("11", true).unwrap();
    app.set_chat_muted("33", None).unwrap();
    let rule = TestRule::new();

    let outcome = sync(&store, &[], &rule);
    assert_eq!(outcome.recorded, 3);
    assert!(outcome.applied.is_empty());
    assert!(outcome.archive_to_apply.is_empty());
    let owed = app.unsent_small_state_items().unwrap();
    assert_eq!(
        owed.iter()
            .map(|item| (item.group_id_hex.as_str(), item.value.clone()))
            .collect::<Vec<_>>(),
        vec![
            ("11", SmallStateValue::Pin(true)),
            ("22", SmallStateValue::Archive(true)),
            ("33", SmallStateValue::Mute(MuteSetting::Muted)),
        ]
    );
    assert!(
        owed.iter()
            .all(|item| item.version.is_some_and(|version| version.version == 1))
    );

    // Unchanged state records nothing more.
    assert_eq!(sync(&store, &[], &rule).recorded, 0);
}

/// Every maintenance pass runs one with nothing received (mdk#3479): one
/// that finds nothing changed takes no writer transaction, and the next local
/// change is still recorded.
#[test]
fn a_pass_with_nothing_to_do_takes_no_writer() {
    let store = started_store(&[("11", false), ("22", false)]);
    let app = store.app_storage();
    let rule = TestRule::new();
    app.set_chat_pinned("11", true).unwrap();
    assert_eq!(sync(&store, &[], &rule).recorded, 1);
    let writers = std::sync::Arc::new(std::sync::Mutex::new(0usize));
    let counted = writers.clone();
    store.set_timing_observer(Some(std::sync::Arc::new(
        move |operation, _duration, _success| {
            if operation == crate::SqliteTimingOperation::WriteBegin {
                *counted.lock().unwrap() += 1;
            }
        },
    )));
    assert!(!app.start_small_state().unwrap());
    assert_eq!(sync(&store, &[], &rule), SmallStateSync::default());
    assert_eq!(*writers.lock().unwrap(), 0);

    app.set_chat_pinned("22", true).unwrap();
    let writes = *writers.lock().unwrap();
    assert_eq!(sync(&store, &[], &rule).recorded, 1);
    assert_eq!(*writers.lock().unwrap(), writes + 1);
}

#[test]
fn a_local_change_raises_the_version_and_stays_owed_until_sent() {
    let store = started_store(&[("11", false)]);
    let app = store.app_storage();
    let rule = TestRule::new();
    app.set_chat_pinned("11", true).unwrap();
    sync(&store, &[], &rule);
    let first = app.unsent_small_state_items().unwrap();
    assert_eq!(first.len(), 1);

    app.set_chat_pinned("11", false).unwrap();
    assert_eq!(sync(&store, &[], &rule).recorded, 1);
    // The first update reached the relays only after the second change: the
    // second stays owed.
    app.mark_small_state_sent(&first).unwrap();
    let second = app.unsent_small_state_items().unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].value, SmallStateValue::Pin(false));
    assert_eq!(second[0].version.unwrap().version, 2);

    app.mark_small_state_sent(&second).unwrap();
    assert!(app.unsent_small_state_items().unwrap().is_empty());
    assert_eq!(app.small_state_items().unwrap(), second);

    // After a small-state message is withdrawn, every item held is owed
    // again unchanged, a sibling's included.
    let sibling = versioned("22", SmallStateValue::Archive(true), 1, 9);
    sync(&store, std::slice::from_ref(&sibling), &rule);
    assert_eq!(app.owe_all_small_state_items().unwrap(), 2);
    assert_eq!(
        app.unsent_small_state_items().unwrap(),
        vec![second[0].clone(), sibling]
    );
    assert_eq!(app.owe_all_small_state_items().unwrap(), 0);
}

#[test]
fn an_item_at_the_highest_version_cannot_be_changed() {
    let store = started_store(&[("11", false)]);
    let app = store.app_storage();
    let rule = TestRule::new();
    let fixed = versioned("11", SmallStateValue::Pin(true), MAX_SMALL_STATE_NUMBER, 9);
    sync(&store, std::slice::from_ref(&fixed), &rule);
    assert_eq!(pins(&store), vec!["11"]);

    // The user's unpin is put back, and nothing is owed.
    app.set_chat_pinned("11", false).unwrap();
    let outcome = sync(&store, &[], &rule);
    assert_eq!(outcome.recorded, 0);
    assert_eq!(
        outcome.applied.get("11"),
        Some(&BTreeSet::from([SmallStateItemName::Pin]))
    );
    assert_eq!(pins(&store), vec!["11"]);
    assert_eq!(app.small_state_items().unwrap(), vec![fixed]);
    assert!(app.unsent_small_state_items().unwrap().is_empty());
    assert_eq!(sync(&store, &[], &rule), SmallStateSync::default());

    // Archiving unpins, and the pin is put back once the chat is unarchived.
    save_groups(&store, &[("11", true)]);
    sync(&store, &[], &rule);
    assert!(pins(&store).is_empty());
    save_groups(&store, &[("11", false)]);
    sync(&store, &[], &rule);
    assert_eq!(pins(&store), vec!["11"]);
    assert!(
        app.unsent_small_state_items()
            .unwrap()
            .iter()
            .all(|item| item.name() != SmallStateItemName::Pin)
    );
}

#[test]
fn a_broadcast_owes_every_item_and_answers_requests_read_before_it() {
    let store = started_store(&[("11", false), ("22", false)]);
    let app = store.app_storage();
    let rule = TestRule::new();
    app.set_chat_pinned("11", true).unwrap();
    app.set_chat_pinned("22", true).unwrap();
    sync(&store, &[], &rule);
    app.mark_small_state_sent(&app.unsent_small_state_items().unwrap())
        .unwrap();
    app.small_state_broadcast_request_sent().unwrap();
    app.owe_small_state_broadcast_answer().unwrap();
    assert_eq!(
        app.small_state_schedule().unwrap(),
        Some(SmallStateSchedule {
            last_broadcast: None,
            request_owed: false,
            answer_owed: true,
        })
    );

    // A broadcast owes every item held, keeps when, at which tip and for
    // which devices it began, and answers the request.
    let phone_and_laptop = BTreeMap::from([([1; 32], 10), ([2; 32], 20)]);
    app.begin_small_state_broadcast(100, 4, &phone_and_laptop)
        .unwrap();
    assert_eq!(app.unsent_small_state_items().unwrap().len(), 2);
    assert_eq!(
        app.small_state_schedule().unwrap(),
        Some(SmallStateSchedule {
            last_broadcast: Some(SmallStateBroadcast {
                at: 100,
                tip: 4,
                devices: phone_and_laptop,
            }),
            request_owed: false,
            answer_owed: false,
        })
    );

    // A withdrawn request is owed again; a later broadcast replaces the
    // earlier one, its devices with it.
    app.owe_small_state_broadcast_request().unwrap();
    let phone_and_relinked_laptop = BTreeMap::from([([1; 32], 10), ([2; 32], 30)]);
    app.begin_small_state_broadcast(200, 9, &phone_and_relinked_laptop)
        .unwrap();
    assert_eq!(
        app.small_state_schedule().unwrap(),
        Some(SmallStateSchedule {
            last_broadcast: Some(SmallStateBroadcast {
                at: 200,
                tip: 9,
                devices: phone_and_relinked_laptop,
            }),
            request_owed: true,
            answer_owed: false,
        })
    );
}

#[test]
fn a_winning_pin_or_mute_is_applied_once_and_never_taken_for_a_local_change() {
    let store = started_store(&[("11", false), ("22", false)]);
    let app = store.app_storage();
    let rule = TestRule::new();
    app.set_chat_pinned("11", true).unwrap();
    sync(&store, &[], &rule);
    app.mark_small_state_sent(&app.unsent_small_state_items().unwrap())
        .unwrap();

    let outcome = sync(
        &store,
        &[
            versioned("22", SmallStateValue::Pin(true), 1, 9),
            versioned(
                "22",
                SmallStateValue::Mute(MuteSetting::MutedUntil(MUTE_UNTIL)),
                4,
                9,
            ),
        ],
        &rule,
    );
    assert_eq!(outcome.recorded, 0);
    assert_eq!(
        outcome.applied.get("22"),
        Some(&BTreeSet::from([
            SmallStateItemName::Pin,
            SmallStateItemName::Mute
        ]))
    );
    // A newly pinned chat goes first, as this device's own pins do.
    assert_eq!(pins(&store), vec!["22", "11"]);
    assert_eq!(
        app.chat_notification_settings("22").unwrap().muted_until_ms,
        Some(4_000_000_000_000)
    );
    assert!(app.unsent_small_state_items().unwrap().is_empty());
    assert_eq!(sync(&store, &[], &rule), SmallStateSync::default());

    // The same values again change nothing; an older version loses.
    let outcome = sync(
        &store,
        &[
            versioned("22", SmallStateValue::Pin(true), 1, 9),
            versioned("22", SmallStateValue::Mute(MuteSetting::Unmuted), 3, 1),
        ],
        &rule,
    );
    assert_eq!(outcome, SmallStateSync::default());
    assert!(app.chat_notification_settings("22").unwrap().muted);

    // The user unmutes here: a change one version above the winner.
    app.clear_chat_muted("22").unwrap();
    assert_eq!(sync(&store, &[], &rule).recorded, 1);
    let owed = app.unsent_small_state_items().unwrap();
    assert_eq!(owed.len(), 1);
    assert_eq!(owed[0].value, SmallStateValue::Mute(MuteSetting::Unmuted));
    assert_eq!(owed[0].version.unwrap().version, 5);

    // A winning unmute from another device clears a mute set here.
    app.set_chat_muted("22", None).unwrap();
    assert_eq!(sync(&store, &[], &rule).recorded, 1);
    let outcome = sync(
        &store,
        &[versioned(
            "22",
            SmallStateValue::Mute(MuteSetting::Unmuted),
            9,
            9,
        )],
        &rule,
    );
    assert_eq!(
        outcome.applied.get("22"),
        Some(&BTreeSet::from([SmallStateItemName::Mute]))
    );
    assert!(!app.chat_notification_settings("22").unwrap().muted);
}

#[test]
fn a_concurrent_change_resolves_by_the_rule_on_both_sides() {
    let store = started_store(&[("11", false)]);
    let app = store.app_storage();
    let rule = TestRule::new();
    app.set_chat_pinned("11", true).unwrap();
    sync(&store, &[], &rule);
    let ours = app.unsent_small_state_items().unwrap();
    assert_eq!(ours[0].version.unwrap().change_id, [1; 16]);

    // A sibling's change at the same version with a higher change id loses.
    let losing = versioned("11", SmallStateValue::Pin(false), 1, 7);
    assert_eq!(sync(&store, &[losing], &rule).applied.len(), 0);
    assert_eq!(app.small_state_items().unwrap(), ours);
    assert_eq!(app.unsent_small_state_items().unwrap(), ours);

    // A lower one wins, is applied, and is not owed: its sender has it.
    let winning = SmallStateItem {
        version: Some(SmallStateVersion {
            version: 1,
            change_id: [0; 16],
        }),
        ..versioned("11", SmallStateValue::Pin(false), 1, 0)
    };
    sync(&store, std::slice::from_ref(&winning), &rule);
    assert!(pins(&store).is_empty());
    assert_eq!(app.small_state_items().unwrap(), vec![winning]);
    assert!(app.unsent_small_state_items().unwrap().is_empty());
}

#[test]
fn archive_winners_go_back_to_the_caller_and_settle_once_applied() {
    let store = started_store(&[("11", false)]);
    let app = store.app_storage();
    let rule = TestRule::new();
    app.set_chat_pinned("11", true).unwrap();
    sync(&store, &[], &rule);
    app.mark_small_state_sent(&app.unsent_small_state_items().unwrap())
        .unwrap();

    let archive = versioned("11", SmallStateValue::Archive(true), 1, 9);
    let outcome = sync(&store, std::slice::from_ref(&archive), &rule);
    assert_eq!(outcome.archive_to_apply, vec![("11".to_owned(), true)]);
    // Still owed to the caller until the chat is archived.
    assert_eq!(
        sync(&store, &[], &rule).archive_to_apply,
        vec![("11".to_owned(), true)]
    );

    // Archiving unpins: that unpin is this device's change, sent on.
    save_groups(&store, &[("11", true)]);
    let outcome = sync(&store, &[], &rule);
    assert!(outcome.archive_to_apply.is_empty());
    assert_eq!(outcome.recorded, 1);
    let owed = app.unsent_small_state_items().unwrap();
    assert_eq!(owed.len(), 1);
    assert_eq!(owed[0].value, SmallStateValue::Pin(false));
    assert_eq!(sync(&store, &[], &rule).recorded, 0);

    // A pin that wins while the chat is archived is not applied here.
    let pin = versioned("11", SmallStateValue::Pin(true), 5, 9);
    let outcome = sync(&store, &[pin], &rule);
    assert!(outcome.applied.is_empty());
    assert!(pins(&store).is_empty());
    assert_eq!(sync(&store, &[], &rule).recorded, 0);
}

#[test]
fn a_pin_for_an_archived_chat_waits_until_it_is_unarchived() {
    let store = started_store(&[("11", true), ("22", true)]);
    let rule = TestRule::new();
    sync(&store, &[], &rule);
    let unarchive = |chat: &str| versioned(chat, SmallStateValue::Archive(false), 2, 9);
    let pin = |chat: &str| versioned(chat, SmallStateValue::Pin(true), 1, 9);
    // One chat's pin comes with its unarchive, the other's before it.
    let outcome = sync(&store, &[unarchive("11"), pin("11"), pin("22")], &rule);
    assert_eq!(outcome.archive_to_apply, vec![("11".to_owned(), false)]);
    assert!(outcome.applied.is_empty());
    let outcome = sync(&store, &[unarchive("22")], &rule);
    assert_eq!(
        outcome.archive_to_apply,
        vec![("11".to_owned(), false), ("22".to_owned(), false)]
    );
    assert!(pins(&store).is_empty());

    // Once the caller unarchives, the pins go on, as no change of this
    // device's.
    save_groups(&store, &[("11", false), ("22", false)]);
    let outcome = sync(&store, &[], &rule);
    assert!(outcome.archive_to_apply.is_empty());
    assert_eq!(pins(&store).len(), 2);
    assert_eq!(outcome.recorded, 0);
    assert_eq!(sync(&store, &[], &rule).recorded, 0);
}

#[test]
fn items_for_a_chat_not_held_yet_apply_when_it_arrives() {
    let store = started_store(&[("11", false)]);
    let app = store.app_storage();
    let rule = TestRule::new();
    let incoming = [
        versioned("22", SmallStateValue::Pin(true), 2, 9),
        versioned("22", SmallStateValue::Mute(MuteSetting::Muted), 1, 9),
    ];
    assert!(sync(&store, &incoming, &rule).applied.is_empty());

    save_groups(&store, &[("11", false), ("22", false)]);
    let outcome = sync(&store, &[], &rule);
    assert_eq!(outcome.recorded, 0);
    assert_eq!(outcome.applied.len(), 1);
    assert_eq!(pins(&store), vec!["22"]);
    assert!(app.chat_notification_settings("22").unwrap().muted);

    // Leaving the chat is not a change to its settings, and coming back
    // applies them again.
    save_groups(&store, &[("11", false)]);
    assert_eq!(sync(&store, &[], &rule), SmallStateSync::default());
    assert_eq!(app.small_state_items().unwrap().len(), 2);
    app.clear_chat_muted("22").unwrap();
    save_groups(&store, &[("11", false), ("22", false)]);
    let outcome = sync(&store, &[], &rule);
    assert_eq!(outcome.recorded, 0);
    assert_eq!(outcome.applied.len(), 1);
    assert_eq!(pins(&store), vec!["22"]);
    assert!(app.chat_notification_settings("22").unwrap().muted);
    assert!(app.unsent_small_state_items().unwrap().is_empty());
}

#[test]
fn read_positions_only_move_forward() {
    let store = started_store(&[("11", false)]);
    let app = store.app_storage();
    let rule = TestRule::new();
    app.initialize_chat_read_state(LOCAL, "11", &no_mentions)
        .unwrap();
    for (id, epoch, at) in [(7, 7, 200), (8, 8, 150), (9, 8, 160)] {
        app.record_app_event(&delivered_chat("11", id, epoch, at))
            .unwrap();
    }
    app.refresh_chat_list_row(LOCAL, "11", &no_mentions)
        .unwrap();

    app.mark_timeline_message_read(LOCAL, "11", &message(7), &no_mentions)
        .unwrap();
    assert_eq!(sync(&store, &[], &rule).recorded, 1);
    assert_eq!(
        app.unsent_small_state_items().unwrap(),
        vec![read("11", 7, 200, 7)]
    );

    // A sibling read further: the marker follows, and nothing is owed back.
    let outcome = sync(&store, &[read("11", 8, 150, 8)], &rule);
    assert_eq!(
        outcome.applied.get("11"),
        Some(&BTreeSet::from([SmallStateItemName::Read]))
    );
    assert!(app.unsent_small_state_items().unwrap().is_empty());
    let row = app.chat_list_row("11").unwrap().unwrap();
    assert_eq!(row.last_read_message_id_hex, Some(message(8)));
    assert_eq!(row.unread_count, 1);

    // An older position, or the same one, changes nothing.
    let outcome = sync(
        &store,
        &[read("11", 7, 900, 7), read("11", 8, 150, 8)],
        &rule,
    );
    assert_eq!(outcome, SmallStateSync::default());
    assert_eq!(
        app.small_state_items().unwrap(),
        vec![read("11", 8, 150, 8)]
    );

    // A sibling's read keeps this device's manual-unread reminder.
    app.set_chat_manually_unread(LOCAL, "11", true, &no_mentions)
        .unwrap();
    sync(&store, &[read("11", 8, 160, 9)], &rule);
    let row = app.chat_list_row("11").unwrap().unwrap();
    assert_eq!(row.last_read_message_id_hex, Some(message(9)));
    assert_eq!(row.unread_count, 0);
    assert!(row.manually_marked_unread);
}

#[test]
fn a_read_marker_on_a_row_no_position_names_gives_the_message_before_it() {
    let store = started_store(&[("11", false)]);
    let app = store.app_storage();
    let rule = TestRule::new();
    app.initialize_chat_read_state(LOCAL, "11", &no_mentions)
        .unwrap();
    for (id, epoch, at) in [(7, 7, 200), (8, 8, 150)] {
        app.record_app_event(&delivered_chat("11", id, epoch, at))
            .unwrap();
    }
    // A send not delivered yet sorts after every delivered message.
    app.record_app_event(&StoredAppEvent {
        source_message_id_hex: None,
        source_epoch: None,
        direction: "sent".to_owned(),
        sender: LOCAL.to_owned(),
        ..delivered_chat("11", 10, 0, 300)
    })
    .unwrap();
    app.refresh_chat_list_row(LOCAL, "11", &no_mentions)
        .unwrap();

    app.mark_timeline_message_read(LOCAL, "11", &message(10), &no_mentions)
        .unwrap();
    assert_eq!(sync(&store, &[], &rule).recorded, 1);
    assert_eq!(
        app.unsent_small_state_items().unwrap(),
        vec![read("11", 8, 150, 8)]
    );

    // A delivered message whose time is out of range is not named either.
    app.mark_small_state_sent(&app.unsent_small_state_items().unwrap())
        .unwrap();
    app.record_app_event(&delivered_chat("11", 11, 9, MAX_SMALL_STATE_NUMBER + 1))
        .unwrap();
    app.mark_timeline_message_read(LOCAL, "11", &message(11), &no_mentions)
        .unwrap();
    assert_eq!(sync(&store, &[], &rule).recorded, 0);
    assert!(app.unsent_small_state_items().unwrap().is_empty());
}

#[test]
fn items_that_break_the_rules_are_skipped() {
    let long_chat = "11".repeat(257);
    let store = started_store(&[("11", false), (long_chat.as_str(), false)]);
    let app = store.app_storage();
    let rule = TestRule::new();
    // A chat whose MLS group id is longer than 256 bytes has no small state.
    app.set_chat_pinned(&long_chat, true).unwrap();
    assert_eq!(sync(&store, &[], &rule).recorded, 0);
    assert!(versioned(&"11".repeat(256), SmallStateValue::Pin(true), 1, 1).is_valid());
    let too_large = MAX_SMALL_STATE_NUMBER + 1;
    let invalid = [
        versioned(&long_chat, SmallStateValue::Pin(false), 9, 1),
        versioned("11", SmallStateValue::Pin(true), 0, 1),
        versioned("11", SmallStateValue::Pin(true), too_large, 1),
        versioned("1", SmallStateValue::Pin(true), 1, 1),
        versioned("AB", SmallStateValue::Pin(true), 1, 1),
        versioned(
            "11",
            SmallStateValue::Mute(MuteSetting::MutedUntil(too_large)),
            1,
            1,
        ),
        SmallStateItem {
            version: None,
            ..versioned("11", SmallStateValue::Archive(true), 1, 1)
        },
        read("11", too_large, 1, 1),
        SmallStateItem {
            value: SmallStateValue::Read(ReadPosition {
                epoch: 1,
                at: 1,
                message_id_hex: "m1".to_owned(),
            }),
            ..read("11", 1, 1, 1)
        },
        SmallStateItem {
            version: Some(SmallStateVersion {
                version: 1,
                change_id: [1; 16],
            }),
            ..read("11", 1, 1, 1)
        },
    ];
    assert!(invalid.iter().all(|item| !item.is_valid()));
    assert_eq!(sync(&store, &invalid, &rule), SmallStateSync::default());
    assert!(app.small_state_items().unwrap().is_empty());
    assert_eq!(pins(&store), vec![long_chat]);
}

#[test]
fn the_rule_places_a_pin_that_arrives_through_small_state() {
    let store = started_store(&[("11", false), ("22", false), ("33", false)]);
    let app = store.app_storage();
    let rule = TestRule {
        pin_last: true,
        ..TestRule::new()
    };
    app.set_chat_pinned("11", true).unwrap();
    app.set_chat_pinned("22", true).unwrap();
    sync(&store, &[], &rule);
    sync(
        &store,
        &[versioned("33", SmallStateValue::Pin(true), 1, 9)],
        &rule,
    );
    assert_eq!(pins(&store), vec!["22", "11", "33"]);
}

#[test]
fn mute_times_round_to_whole_seconds_without_a_spurious_change() {
    let store = started_store(&[("11", false)]);
    let app = store.app_storage();
    let rule = TestRule::new();
    app.set_chat_muted("11", Some(1_500)).unwrap();
    assert_eq!(sync(&store, &[], &rule).recorded, 1);
    assert_eq!(
        app.unsent_small_state_items().unwrap()[0].value,
        SmallStateValue::Mute(MuteSetting::MutedUntil(2))
    );
    assert_eq!(sync(&store, &[], &rule).recorded, 0);
}

#[test]
fn reinit_lineage_excludes_superseded_hops_shifts_read_positions_and_remaps_incoming_items() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let g1 = "01".repeat(16);
    let g2 = "02".repeat(16);
    let store = started_store(&[(&g1, false), (&g2, false)]);
    let app = store.app_storage();

    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
            successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
            old_group_epoch: EpochId(4),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(100),
        })
        .unwrap();
    store.stitch_all_pending_reinit_continuity(120).unwrap();

    app.record_app_event(&delivered_chat(&g1, 1, 2, 100))
        .unwrap();
    app.record_app_event(&delivered_chat(&g2, 2, 1, 200))
        .unwrap();

    let rule = TestRule::new();

    // Pinning/muting superseded G1 is ignored or redirected via head, and outgoing small state
    // only emits items for canonical head G2, never G1.
    app.set_chat_pinned(&g2, true).unwrap();
    sync(&store, &[], &rule);
    assert!(
        app.small_state_items()
            .unwrap()
            .into_iter()
            .all(|item| item.group_id_hex == g2)
    );

    // Incoming versioned Pin/Mute/Archive targeting legacy G1 remap onto head G2, while an
    // incoming Read targeting G1 stays keyed under origin G1 until G2 itself holds a Read item.
    let out = sync(
        &store,
        &[
            versioned(
                &g1,
                SmallStateValue::Mute(MuteSetting::MutedUntil(500)),
                1,
                10,
            ),
            versioned(&g1, SmallStateValue::Archive(true), 1, 11),
            read(&g1, 1, 200, 2),
        ],
        &rule,
    );
    assert!(out.archive_to_apply.contains(&(g2.clone(), true)));
    assert!(!out.archive_to_apply.iter().any(|(id, _)| id == &g1));
    let held_after_g1_sync = app.small_state_items().unwrap();
    assert!(
        held_after_g1_sync
            .iter()
            .filter(|item| item.name() != SmallStateItemName::Read)
            .all(|item| item.group_id_hex == g2)
    );
    assert!(held_after_g1_sync.contains(&read(&g1, 1, 200, 2)));
    assert!(
        !held_after_g1_sync
            .iter()
            .any(|item| item.name() == SmallStateItemName::Read && item.group_id_hex == g2)
    );

    // Mark message in G2 read and verify ReadPosition supersedes G1's Read item and stores on G2's
    // shifted hop order class.
    app.mark_timeline_message_read(LOCAL, &g2, &message(2), &no_mentions)
        .unwrap();
    let stored_order_class: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT last_read_order_class FROM conversation_read_state WHERE group_id_hex = ?1",
            rusqlite::params![&g2],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored_order_class, 5);
    sync(&store, &[], &rule);
    assert!(
        app.small_state_items()
            .unwrap()
            .into_iter()
            .all(|item| item.group_id_hex == g2)
    );
    let read_pos = app
        .small_state_items()
        .unwrap()
        .into_iter()
        .find_map(|item| match item.value {
            SmallStateValue::Read(pos) if item.group_id_hex == g2 => Some(pos),
            _ => None,
        })
        .expect("head ReadPosition recorded");
    assert_eq!(read_pos.message_id_hex, message(2));
    assert_eq!(read_pos.epoch, 1);
}

#[test]
fn reinit_archived_pin_drops_pin_position_clears_observed_for_unarchive_and_notifies_read() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let g1 = "21".repeat(32);
    let g2 = "22".repeat(32);
    let store = started_store(&[(&g1, false), (&g2, false)]);
    let app = store.app_storage();
    let rule = TestRule::new();

    app.record_app_event(&delivered_chat(&g1, 1, 1, 100))
        .unwrap();
    app.record_app_event(&delivered_chat(&g2, 2, 1, 200))
        .unwrap();
    app.set_chat_pinned(&g1, true).unwrap();
    assert_eq!(sync(&store, &[], &rule).recorded, 1);
    app.mark_small_state_sent(&app.unsent_small_state_items().unwrap())
        .unwrap();
    save_groups(&store, &[(&g1, false), (&g2, true)]);

    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
            successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
            old_group_epoch: EpochId(1),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(300),
        })
        .unwrap();
    store.stitch_all_pending_reinit_continuity(310).unwrap();

    // Archived head has no chat_pin_positions row and clears `observed` so winning Pin(true) waits
    // unobserved until unarchived without triggering a spurious Pin(false) broadcast.
    assert!(pins(&store).is_empty());
    let g2_observed: Option<String> = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT observed FROM small_state_items WHERE group_id_hex = ?1 AND item = 'pin'",
            rusqlite::params![&g2],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(g2_observed, None);

    // Remapped Read item targeting legacy G1 emits SmallStateItemName::Read under applied[g2],
    // while the unobserved archived Pin does not synthesize a bogus Pin(false) edit (the only
    // recorded change is the local g2 Archive(true) flip from `save_groups`).
    let out = sync(&store, &[read(&g1, 1, 200, 2)], &rule);
    assert!(
        !app.unsent_small_state_items()
            .unwrap()
            .iter()
            .any(|item| matches!(item.value, SmallStateValue::Pin(_))),
        "unobserved archived Pin must not re-emit Pin(false); recorded={}",
        out.recorded
    );
    assert!(
        out.applied
            .get(&g2)
            .is_some_and(|kinds| kinds.contains(&SmallStateItemName::Read)),
        "remapped Read must notify SmallStateItemName::Read on head g2"
    );
}

#[test]
fn reinit_conflicting_small_state_mute_and_pin_preserve_higher_version_winner_across_sync() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let rule = TestRule::new();

    // Case 1: G1 has synced v5 MutedUntil(MUTE_UNTIL) and G2 has synced v2 Muted (indefinite).
    // Stitching G1 -> G2 must adopt v5's MutedUntil(MUTE_UNTIL * 1000) in
    // chat_notification_settings AND keep `observed` in sync so the next sync records 0 changes
    // instead of republishing v6.
    {
        let g1 = "41".repeat(32);
        let g2 = "42".repeat(32);
        let store = started_store(&[(&g1, false), (&g2, false)]);
        let app = store.app_storage();

        let _ = sync(
            &store,
            &[
                versioned(
                    &g1,
                    SmallStateValue::Mute(MuteSetting::MutedUntil(MUTE_UNTIL)),
                    5,
                    1,
                ),
                versioned(&g2, SmallStateValue::Mute(MuteSetting::Muted), 2, 2),
            ],
            &rule,
        );
        let g1_settings = app.chat_notification_settings(&g1).unwrap();
        assert!(g1_settings.muted);
        assert_eq!(g1_settings.muted_until_ms, Some((MUTE_UNTIL * 1000) as i64));
        let g2_settings = app.chat_notification_settings(&g2).unwrap();
        assert!(g2_settings.muted);
        assert_eq!(g2_settings.muted_until_ms, None);

        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
                successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
                old_group_epoch: EpochId(3),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();
        store.stitch_all_pending_reinit_continuity(310).unwrap();

        let head_settings = app.chat_notification_settings(&g2).unwrap();
        assert!(head_settings.muted);
        assert_eq!(
            head_settings.muted_until_ms,
            Some((MUTE_UNTIL * 1000) as i64)
        );
        let next = sync(&store, &[], &rule);
        assert_eq!(next.recorded, 0);
        assert!(app.unsent_small_state_items().unwrap().is_empty());
        assert_eq!(
            app.small_state_items().unwrap(),
            vec![versioned(
                &g2,
                SmallStateValue::Mute(MuteSetting::MutedUntil(MUTE_UNTIL)),
                5,
                1
            )]
        );
    }

    // Case 2 (reverse direction): G1 has v2 Muted and G2 has v5 Unmuted.
    // Head G2 keeps v5 Unmuted (no row) and next sync emits 0 changes.
    {
        let g1 = "43".repeat(32);
        let g2 = "44".repeat(32);
        let store = started_store(&[(&g1, false), (&g2, false)]);
        let app = store.app_storage();

        let _ = sync(
            &store,
            &[
                versioned(&g1, SmallStateValue::Mute(MuteSetting::Muted), 2, 1),
                versioned(&g2, SmallStateValue::Mute(MuteSetting::Unmuted), 5, 2),
            ],
            &rule,
        );
        assert!(app.chat_notification_settings(&g1).unwrap().muted);
        assert!(!app.chat_notification_settings(&g2).unwrap().muted);

        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
                successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
                old_group_epoch: EpochId(3),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();
        store.stitch_all_pending_reinit_continuity(310).unwrap();

        assert!(!app.chat_notification_settings(&g2).unwrap().muted);
        let next = sync(&store, &[], &rule);
        assert_eq!(next.recorded, 0);
        assert_eq!(
            app.small_state_items().unwrap(),
            vec![versioned(
                &g2,
                SmallStateValue::Mute(MuteSetting::Unmuted),
                5,
                2
            )]
        );
    }

    // Case 3 (conflicting pin): G1 has synced v5 Pin(false) and G2 has synced v2 Pin(true) (pinned).
    // Stitching drops G2's pin slot and preserves v5 Pin(false) with 0 local re-emissions.
    {
        let g1 = "45".repeat(32);
        let g2 = "46".repeat(32);
        let store = started_store(&[(&g1, false), (&g2, false)]);
        let app = store.app_storage();

        let _ = sync(
            &store,
            &[
                versioned(&g1, SmallStateValue::Pin(false), 5, 1),
                versioned(&g2, SmallStateValue::Pin(true), 2, 2),
            ],
            &rule,
        );
        assert_eq!(pins(&store), vec![g2.clone()]);

        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
                successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
                old_group_epoch: EpochId(3),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();
        store.stitch_all_pending_reinit_continuity(310).unwrap();

        assert!(pins(&store).is_empty());
        let next = sync(&store, &[], &rule);
        assert_eq!(next.recorded, 0);
        assert_eq!(
            app.small_state_items().unwrap(),
            vec![versioned(&g2, SmallStateValue::Pin(false), 5, 1)]
        );
    }
}

#[test]
fn reinit_predecessor_read_exports_and_syncs_across_two_stitched_stores_and_supersedes_on_head_read()
 {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let g1 = "31".repeat(32);
    let g2 = "32".repeat(32);
    let stitch = |store: &SqliteAccountStorage| {
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
                successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
                old_group_epoch: EpochId(5),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();
        store.stitch_all_pending_reinit_continuity(310).unwrap();
    };
    let seed_messages = |store: &SqliteAccountStorage| {
        let app = store.app_storage();
        app.record_app_event(&delivered_chat(&g1, 1, 5, 100))
            .unwrap();
        app.record_app_event(&delivered_chat(&g1, 2, 5, 110))
            .unwrap();
        app.record_app_event(&delivered_chat(&g2, 3, 1, 200))
            .unwrap();
    };

    let store_a = started_store(&[(&g1, false), (&g2, false)]);
    let store_b = started_store(&[(&g1, false), (&g2, false)]);
    seed_messages(&store_a);
    seed_messages(&store_b);
    stitch(&store_a);
    stitch(&store_b);
    let app_a = store_a.app_storage();
    let app_b = store_b.app_storage();
    let rule = TestRule::new();

    // 1. Store A reads a pre-upgrade G1 message through head G2 (higher raw epoch 5 than G2's epoch 1).
    app_a
        .mark_timeline_message_read(LOCAL, &g2, &message(1), &no_mentions)
        .unwrap();
    assert_eq!(sync(&store_a, &[], &rule).recorded, 1);
    let outgoing_g1 = app_a.unsent_small_state_items().unwrap();
    assert_eq!(outgoing_g1, vec![read(&g1, 5, 100, 1)]);
    app_a.mark_small_state_sent(&outgoing_g1).unwrap();
    assert_eq!(sync(&store_a, &[], &rule).recorded, 0);
    assert!(app_a.unsent_small_state_items().unwrap().is_empty());

    // 2. Store B ingests Store A's outgoing item: advances G2's read marker to G1 message 1 with zero echo.
    let out_b = sync(&store_b, &outgoing_g1, &rule);
    assert!(
        out_b
            .applied
            .get(&g2)
            .is_some_and(|kinds| kinds.contains(&SmallStateItemName::Read))
    );
    let (b_read_msg, b_read_class): (Option<String>, Option<i64>) = store_b
        .lock()
        .unwrap()
        .query_row(
            "SELECT last_read_message_id_hex, last_read_order_class
             FROM conversation_read_state WHERE group_id_hex = ?1",
            rusqlite::params![&g2],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(b_read_msg.as_deref(), Some(message(1).as_str()));
    assert_eq!(b_read_class, Some(1));
    assert_eq!(sync(&store_b, &[], &rule).recorded, 0);
    assert!(app_b.unsent_small_state_items().unwrap().is_empty());

    // 3. Periodic broadcast on Store A re-emits the origin-keyed G1 Read item.
    app_a
        .begin_small_state_broadcast(500, 10, &BTreeMap::new())
        .unwrap();
    assert_eq!(
        app_a.unsent_small_state_items().unwrap(),
        vec![read(&g1, 5, 100, 1)]
    );
    app_a.mark_small_state_sent(&outgoing_g1).unwrap();

    // 4. Store A reads G2 message 3 (lower raw epoch 1 < G1's epoch 5); G1's Read item is pruned.
    app_a
        .mark_timeline_message_read(LOCAL, &g2, &message(3), &no_mentions)
        .unwrap();
    assert_eq!(sync(&store_a, &[], &rule).recorded, 1);
    let outgoing_g2 = app_a.unsent_small_state_items().unwrap();
    assert_eq!(outgoing_g2, vec![read(&g2, 1, 200, 3)]);
    let a_g1_read_rows: i64 = store_a
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM small_state_items WHERE group_id_hex = ?1 AND item = 'read'",
            rusqlite::params![&g1],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(a_g1_read_rows, 0);

    // 5. Store B ingests G2 Read, prunes (G1, 'read'), advances to G2, and ignores stale (G1, Read).
    let out_b2 = sync(&store_b, &outgoing_g2, &rule);
    assert!(
        out_b2
            .applied
            .get(&g2)
            .is_some_and(|kinds| kinds.contains(&SmallStateItemName::Read))
    );
    let (b_read_msg_2, b_read_class_2): (Option<String>, Option<i64>) = store_b
        .lock()
        .unwrap()
        .query_row(
            "SELECT last_read_message_id_hex, last_read_order_class
             FROM conversation_read_state WHERE group_id_hex = ?1",
            rusqlite::params![&g2],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(b_read_msg_2.as_deref(), Some(message(3).as_str()));
    assert_eq!(b_read_class_2, Some(5));

    // Replaying stale G1 Read must not regress Store B or resurrect a (G1, 'read') row.
    let stale_out = sync(&store_b, &outgoing_g1, &rule);
    assert!(stale_out.applied.is_empty());
    let (b_after_stale, b_g1_read_rows): (Option<String>, i64) = {
        let conn = store_b.lock().unwrap();
        let msg = conn
            .query_row(
                "SELECT last_read_message_id_hex FROM conversation_read_state WHERE group_id_hex = ?1",
                rusqlite::params![&g2],
                |r| r.get(0),
            )
            .unwrap();
        let count = conn
            .query_row(
                "SELECT COUNT(*) FROM small_state_items WHERE group_id_hex = ?1 AND item = 'read'",
                rusqlite::params![&g1],
                |r| r.get(0),
            )
            .unwrap();
        (msg, count)
    };
    assert_eq!(b_after_stale.as_deref(), Some(message(3).as_str()));
    assert_eq!(b_g1_read_rows, 0);

    // 6. Store C whose read marker sits on a non-delivered pending send in G2 (with no delivered
    // messages in G2) walks backwards down the chain and exports G1's latest delivered message.
    let store_c = started_store(&[(&g1, false), (&g2, false)]);
    let app_c = store_c.app_storage();
    app_c
        .record_app_event(&delivered_chat(&g1, 1, 5, 100))
        .unwrap();
    app_c
        .record_app_event(&delivered_chat(&g1, 2, 5, 110))
        .unwrap();
    app_c
        .record_app_event(&StoredAppEvent {
            source_message_id_hex: None,
            source_epoch: None,
            direction: "sent".to_owned(),
            sender: LOCAL.to_owned(),
            ..delivered_chat(&g2, 9, 0, 150)
        })
        .unwrap();
    stitch(&store_c);
    app_c
        .mark_timeline_message_read(LOCAL, &g2, &message(9), &no_mentions)
        .unwrap();
    assert_eq!(sync(&store_c, &[], &rule).recorded, 1);
    assert_eq!(
        app_c.unsent_small_state_items().unwrap(),
        vec![read(&g1, 5, 110, 2)]
    );
}
