use super::*;
use cgka_traits::app_components::DeviceEntryV1;
use storage_sqlite::SmallStateBroadcast;

fn versioned(chat: &str, value: SmallStateValue, version: u64, id: u8) -> SmallStateItem {
    SmallStateItem {
        group_id_hex: chat.to_owned(),
        value,
        version: Some(SmallStateVersion {
            version,
            change_id: [id; 16],
        }),
    }
}

fn read(chat: &str, epoch: u64, at: u64, id: u8) -> SmallStateItem {
    SmallStateItem {
        group_id_hex: chat.to_owned(),
        value: SmallStateValue::Read(ReadPosition {
            epoch,
            at,
            message_id_hex: format!("{id:064x}"),
        }),
        version: None,
    }
}

fn every_kind() -> Vec<SmallStateItem> {
    vec![
        read("0a0b", 7, 1_700_000_000, 1),
        versioned("0a0b", SmallStateValue::Pin(true), 3, 0xab),
        versioned("0a0b", SmallStateValue::Mute(MuteSetting::Unmuted), 1, 1),
        versioned("0c0d", SmallStateValue::Mute(MuteSetting::Muted), 2, 2),
        versioned(
            "0e0f",
            SmallStateValue::Mute(MuteSetting::MutedUntil(1_800_000_000)),
            MAX_SMALL_STATE_NUMBER,
            3,
        ),
        versioned("0e0f", SmallStateValue::Archive(false), 9, 4),
    ]
}

fn many(count: u32) -> Vec<SmallStateItem> {
    (0..count)
        .map(|n| {
            versioned(
                &format!("{n:064x}"),
                SmallStateValue::Pin(n.is_multiple_of(2)),
                u64::from(n) + 1,
                1,
            )
        })
        .collect()
}

const PIN: &str = "{\"chat\":\"0a\",\"item\":\"pin\",\"value\":true,\"version\":1,\"change\":\"01010101010101010101010101010101\"}";

#[test]
fn items_are_written_in_the_wire_form_and_read_back() {
    let pages = encode_small_state_update(&every_kind());
    assert_eq!(pages.len(), 1);
    let (content, carried) = &pages[0];
    assert_eq!(carried, &every_kind());
    let pin_change = "ab".repeat(16);
    assert!(content.starts_with(&format!(
        "{{\"v\":1,\"items\":[{{\"chat\":\"0a0b\",\"item\":\"read\",\"value\":{{\"epoch\":7,\"at\":1700000000,\"id\":\"{:064x}\"}}}},{{\"chat\":\"0a0b\",\"item\":\"pin\",\"value\":true,\"version\":3,\"change\":\"{pin_change}\"}},",
        1
    )));
    assert!(content.contains("\"value\":false,\"version\":1,"));
    assert!(content.contains("\"value\":1800000000,\"version\":9007199254740991,"));
    assert!(!content.contains(' '));
    assert_eq!(decode_small_state_update(content).unwrap(), every_kind());
}

#[test]
fn long_item_lists_split_into_updates_that_each_stand_alone() {
    let items = many(2_000);
    let pages = encode_small_state_update(&items);
    assert!(pages.len() > 1);
    let mut decoded = Vec::new();
    for (content, carried) in &pages {
        assert!(content.len() <= MAX_SMALL_STATE_CONTENT_BYTES);
        let page = decode_small_state_update(content).unwrap();
        assert_eq!(&page, carried);
        decoded.extend(page);
    }
    assert_eq!(decoded, items);

    // An item that cannot fit alone is left out; an invalid one is never sent.
    let huge = versioned(&"ab".repeat(20_000), SmallStateValue::Pin(true), 1, 1);
    let invalid = versioned("0a", SmallStateValue::Pin(true), 0, 1);
    assert!(encode_small_state_update(&[huge, invalid]).is_empty());
}

#[test]
fn unknown_and_invalid_items_are_skipped() {
    let change = "01".repeat(16);
    let content = format!(
        "{{\"v\":1,\"items\":[\
         {{\"chat\":\"0a\",\"item\":\"invite\",\"value\":true}},\
         {{\"chat\":\"01\",\"item\":\"pin\",\"value\":1,\"version\":1,\"change\":\"{change}\"}},\
         {{\"chat\":\"02\",\"item\":\"pin\",\"value\":true,\"version\":0,\"change\":\"{change}\"}},\
         {{\"chat\":\"03\",\"item\":\"pin\",\"value\":true,\"version\":9007199254740992,\"change\":\"{change}\"}},\
         {{\"chat\":\"04\",\"item\":\"pin\",\"value\":true,\"version\":1.5,\"change\":\"{change}\"}},\
         {{\"chat\":\"05\",\"item\":\"pin\",\"value\":true,\"version\":1,\"change\":\"{}\"}},\
         {{\"chat\":\"06\",\"item\":\"pin\",\"value\":true,\"version\":1,\"change\":\"0101\"}},\
         {{\"chat\":\"07\",\"item\":\"pin\",\"value\":true}},\
         {{\"chat\":\"0A\",\"item\":\"pin\",\"value\":true,\"version\":1,\"change\":\"{change}\"}},\
         {{\"chat\":\"08\",\"item\":\"mute\",\"value\":-1,\"version\":1,\"change\":\"{change}\"}},\
         {{\"chat\":\"09\",\"item\":\"read\",\"value\":{{\"epoch\":1,\"at\":2,\"id\":\"{}\"}}}},\
         {{\"chat\":\"0b\",\"item\":\"read\",\"value\":{{\"epoch\":1,\"at\":2}}}},\
         {{\"chat\":\"0c\",\"item\":\"read\",\"value\":{{\"epoch\":1,\"at\":2,\"id\":\"{:064x}\",\"x\":1}}}},\
         {{\"chat\":\"0d\",\"item\":\"read\",\"value\":{{\"epoch\":1,\"at\":2,\"id\":\"{:064x}\"}},\"version\":1}},\
         {{\"chat\":\"0e\",\"item\":\"pin\",\"value\":true,\"version\":1,\"change\":\"{change}\",\"x\":1}},\
         {{\"chat\":\"0a\",\"item\":\"archive\",\"value\":true,\"version\":2,\"change\":\"{change}\"}},\
         7\
         ]}}",
        "ab".repeat(16).to_uppercase(),
        format!("{:064x}", 0xab).to_uppercase(),
        1,
        1,
    );
    assert_eq!(
        decode_small_state_update(&content).unwrap(),
        vec![versioned("0a", SmallStateValue::Archive(true), 2, 1)]
    );
}

#[test]
fn content_of_the_wrong_shape_is_refused() {
    for content in [
        String::new(),
        "[]".to_owned(),
        "{\"items\":[]}".to_owned(),
        "{\"v\":1,\"items\":[]}".to_owned(),
        "{\"v\":1}".to_owned(),
        format!("{{\"v\":2,\"items\":[{PIN}]}}"),
        format!("{{\"v\":\"1\",\"items\":[{PIN}]}}"),
        format!("{{\"v\":1,\"items\":{PIN}}}"),
        // Another member.
        format!("{{\"v\":1,\"items\":[{PIN}],\"x\":1}}"),
        // A member name repeated, at the top or in an item or value.
        format!("{{\"v\":1,\"v\":1,\"items\":[{PIN}]}}"),
        format!("{{\"v\":1,\"items\":[{}]}}", PIN.replace("\"value\":true", "\"value\":true,\"value\":false")),
        "{\"v\":1,\"items\":[{\"chat\":\"0a\",\"item\":\"invite\",\"value\":{\"a\":1,\"a\":2}}]}"
            .to_owned(),
        // Two items for the same chat and item, even an unknown one.
        format!("{{\"v\":1,\"items\":[{PIN},{}]}}", PIN.replace("true", "false")),
        "{\"v\":1,\"items\":[{\"chat\":\"0a\",\"item\":\"invite\"},{\"chat\":\"0a\",\"item\":\"invite\"}]}"
            .to_owned(),
    ] {
        assert!(matches!(decode_small_state_update(&content), Err(AppError::DeviceGroupRefused("malformed_small_state"))), "{content}");
    }
    let mut padded = format!("{{\"v\":1,\"items\":[{PIN}]}}");
    padded.extend(std::iter::repeat_n(' ', 32_768 - padded.len()));
    assert_eq!(
        decode_small_state_update(&padded).unwrap(),
        [versioned("0a", SmallStateValue::Pin(true), 1, 1)]
    );
    padded.push(' ');
    assert!(matches!(
        decode_small_state_update(&padded),
        Err(AppError::DeviceGroupRefused("malformed_small_state"))
    ));
    assert_eq!(
        decode_small_state_update(&format!("{{\"v\":1,\"items\":[{PIN}]}}"))
            .unwrap()
            .len(),
        1
    );
    // The same chat under two item names is two items.
    let mute = PIN.replace("\"pin\"", "\"mute\"");
    assert_eq!(
        decode_small_state_update(&format!("{{\"v\":1,\"items\":[{PIN},{mute}]}}"))
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn a_broadcast_request_is_exactly_its_version() {
    assert_eq!(BROADCAST_REQUEST, "{\"v\":1}");
    assert!(decode_broadcast_request(BROADCAST_REQUEST).is_ok());
    for content in [
        "",
        "{}",
        "{\"v\":2}",
        "{\"v\":\"1\"}",
        "{\"v\":1,\"v\":1}",
        "{\"v\":1,\"to\":\"5a\"}",
        "{\"v\":1,\"items\":[]}",
    ] {
        assert!(decode_broadcast_request(content).is_err(), "{content}");
    }
    // A broadcast request is not an update.
    assert!(decode_small_state_update(BROADCAST_REQUEST).is_err());
}

#[test]
fn a_broadcast_is_due_daily_past_the_window_for_a_new_device_and_an_hour_after_a_request() {
    const DAY: u64 = 24 * 60 * 60;
    const HOUR: u64 = 60 * 60;
    let roster = |devices: &[([u8; 32], u64)]| DeviceRosterV1 {
        devices: devices
            .iter()
            .map(|(slot, linked_at)| {
                let entry = DeviceEntryV1 {
                    linked_at: *linked_at,
                    ..Default::default()
                };
                (*slot, entry)
            })
            .collect(),
        ..Default::default()
    };
    let phone_and_laptop = roster(&[([1; 32], 10), ([2; 32], 20)]);
    let schedule = |at, tip, answer_owed| SmallStateSchedule {
        last_broadcast: Some(SmallStateBroadcast {
            at,
            tip,
            devices: broadcast_devices(&phone_and_laptop),
        }),
        request_owed: false,
        answer_owed,
    };
    let first = SmallStateSchedule {
        last_broadcast: None,
        request_owed: true,
        answer_owed: false,
    };
    assert!(broadcast_due(&first, 0, 0, 5, &phone_and_laptop));

    let at = 1_000_000;
    let quiet = schedule(at, 10, false);
    let due = |schedule, now, tip| broadcast_due(schedule, now, tip, 5, &phone_and_laptop);
    assert!(!due(&quiet, at, 10));
    assert!(!due(&quiet, at + DAY - 1, 15));
    assert!(due(&quiet, at + DAY, 10));
    assert!(due(&quiet, at + 1, 16));
    // A clock set back before the last broadcast never holds one back.
    assert!(due(&quiet, at - 1, 10));

    let asked = schedule(at, 10, true);
    assert!(!due(&asked, at + HOUR - 1, 10));
    assert!(due(&asked, at + HOUR, 10));

    // A device the last broadcast was not made for is owed one at once,
    // whether its slot is new or linked again; one that left is not.
    for roster in [
        roster(&[([1; 32], 10), ([2; 32], 20), ([3; 32], 30)]),
        roster(&[([1; 32], 10), ([2; 32], 40)]),
    ] {
        assert!(broadcast_due(&asked, at + 1, 10, 5, &roster));
    }
    assert!(!broadcast_due(
        &quiet,
        at + 1,
        10,
        5,
        &roster(&[([1; 32], 10)])
    ));
}

#[test]
fn the_merge_rule_picks_the_same_winner_in_any_order() {
    let rule = SmallStateMergeRule;
    let low = versioned("0a", SmallStateValue::Pin(true), 2, 1);
    let high_id = versioned("0a", SmallStateValue::Pin(false), 2, 9);
    let newer = versioned("0a", SmallStateValue::Pin(false), 3, 9);
    assert!(rule.wins(&low, &high_id));
    assert!(!rule.wins(&high_id, &low));
    assert!(rule.wins(&newer, &low));
    assert!(!rule.wins(&low, &newer));
    assert!(!rule.wins(&low, &low));

    // The same version and change id with two values: the lower encoding
    // wins, `false` before `true`, a time before both.
    let same_false = versioned("0a", SmallStateValue::Pin(false), 2, 1);
    assert!(rule.wins(&same_false, &low));
    assert!(!rule.wins(&low, &same_false));
    let until = versioned(
        "0a",
        SmallStateValue::Mute(MuteSetting::MutedUntil(5)),
        2,
        1,
    );
    let muted = versioned("0a", SmallStateValue::Mute(MuteSetting::Muted), 2, 1);
    assert!(rule.wins(&until, &muted));
    assert!(!rule.wins(&muted, &until));

    let further = read("0a", 8, 1, 1);
    let earlier = read("0a", 7, 9, 9);
    assert!(rule.wins(&further, &earlier));
    assert!(!rule.wins(&earlier, &further));
    assert!(!rule.wins(&further, &low));

    assert_ne!(rule.new_change_id(), rule.new_change_id());
    assert_eq!(rule.pin_index(&["0b".to_owned()]), 0);
}

#[test]
fn invitation_pages_preserve_every_generation_and_skip_invalid_items() {
    use storage_sqlite::InvitationDecision;
    let mut decisions: Vec<_> = (0..80u8)
        .map(|generation| InvitationDecision {
            group_id_hex: "0102".into(),
            generation: [generation; 32],
            version: MAX_SMALL_STATE_NUMBER,
            declined: true,
        })
        .collect();
    decisions.extend((0..80u8).map(|chat| InvitationDecision {
        group_id_hex: hex::encode([chat; 256]),
        generation: [0xff; 32],
        version: MAX_SMALL_STATE_NUMBER,
        declined: true,
    }));
    let pages = encode_invitation_decision_updates(&decisions);
    assert!(pages.len() > 80);
    let mut decoded = Vec::new();
    for (content, carried) in pages {
        assert!(content.len() <= MAX_SMALL_STATE_CONTENT_BYTES);
        assert!(
            decode_small_state_update(&content).unwrap().is_empty(),
            "old item decoder skips invite"
        );
        let page = decode_invitation_decisions(&content).unwrap();
        assert_eq!(page, carried);
        decoded.extend(page);
    }
    assert_eq!(decoded, decisions);
    let valid = "{\"v\":1,\"items\":[{\"chat\":\"0102\",\"item\":\"invite\",\"generation\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"value\":\"accept\",\"version\":1}]}";
    assert_eq!(
        encode_invitation_decision_updates(&decode_invitation_decisions(valid).unwrap())[0].0,
        valid
    );
    for invalid in [
        valid.replace("accept", "accepted"),
        valid.replace("\"version\":1", "\"version\":0"),
        valid.replace("\"version\":1", "\"version\":1,\"change\":\"00\""),
    ] {
        assert!(decode_invitation_decisions(&invalid).unwrap().is_empty());
    }
    let repeated = valid.replace("]}", &format!(",{}]}}", &valid[16..valid.len() - 2]));
    assert!(matches!(
        decode_invitation_decisions(&repeated),
        Err(AppError::DeviceGroupRefused("malformed_small_state"))
    ));
}
