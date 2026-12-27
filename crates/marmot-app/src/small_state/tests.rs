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

// ---------------------------------------------------------------------------
// Deterministic seeded CRDT algebraic property tests (mdk#3810, mdk#3792)
// ---------------------------------------------------------------------------

use storage_sqlite::{
    InvitationDecision, SelfMembership, SmallStateSync, SqliteAccountStorage, StoredAccountGroup,
    StoredAccountState,
};

/// Zero-dependency deterministic PRNG (SplitMix64) for seeded CRDT property tests.
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        debug_assert!(upper > 0);
        (self.next_u64() % (upper as u64)) as usize
    }

    fn gen_bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.gen_range(i + 1);
            slice.swap(i, j);
        }
    }
}

const CRDT_CHATS: [&str; 4] = ["0101", "0202", "0303", "0404"];

type DeviceState = BTreeMap<(String, SmallStateItemName), SmallStateItem>;

fn colliding_change_ids() -> [[u8; 16]; 6] {
    let mut last_byte = [0u8; 16];
    last_byte[15] = 1;
    let mut mid_byte = [0u8; 16];
    mid_byte[7] = 1;
    let mut first_byte = [0u8; 16];
    first_byte[0] = 1;
    [
        [0x00; 16], last_byte, mid_byte, first_byte, [0x7f; 16], [0xff; 16],
    ]
}

fn gen_version(rng: &mut SplitMix64) -> u64 {
    match rng.gen_range(8) {
        0 => 1,
        1 => 2,
        2 => 3,
        3 => 4,
        4 => MAX_SMALL_STATE_NUMBER - 1,
        5 => MAX_SMALL_STATE_NUMBER,
        _ => 1 + (rng.next_u64() % MAX_SMALL_STATE_NUMBER),
    }
}

fn gen_change_id(rng: &mut SplitMix64) -> [u8; 16] {
    let pool = colliding_change_ids();
    if rng.gen_range(4) < 3 {
        pool[rng.gen_range(pool.len())]
    } else {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&rng.next_u64().to_be_bytes());
        id[8..].copy_from_slice(&rng.next_u64().to_be_bytes());
        id
    }
}

fn gen_mute_setting(rng: &mut SplitMix64) -> MuteSetting {
    match rng.gen_range(10) {
        0 | 1 => MuteSetting::Unmuted,
        2 | 3 => MuteSetting::Muted,
        4 => MuteSetting::MutedUntil(0),
        5 => MuteSetting::MutedUntil(2),
        6 => MuteSetting::MutedUntil(9),
        7 => MuteSetting::MutedUntil(10),
        8 => MuteSetting::MutedUntil(MAX_SMALL_STATE_NUMBER),
        _ => MuteSetting::MutedUntil(rng.next_u64() % (MAX_SMALL_STATE_NUMBER + 1)),
    }
}

fn gen_read_position(rng: &mut SplitMix64) -> ReadPosition {
    let epoch = match rng.gen_range(6) {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => MAX_SMALL_STATE_NUMBER,
        _ => rng.next_u64() % (MAX_SMALL_STATE_NUMBER + 1),
    };
    let at = match rng.gen_range(6) {
        0 => 0,
        1 => 10,
        2 => 11,
        3 => MAX_SMALL_STATE_NUMBER,
        _ => rng.next_u64() % (MAX_SMALL_STATE_NUMBER + 1),
    };
    let message_id_hex = match rng.gen_range(6) {
        0 => format!("{:064x}", 0u64),
        1 => format!("{:064x}", 1u64),
        2 => format!("{:064x}", 0x0au64),
        3 => format!("{:064x}", 0x0fu64),
        4 => "ff".repeat(32),
        _ => format!(
            "{:016x}{:016x}{:016x}{:016x}",
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
        ),
    };
    ReadPosition {
        epoch,
        at,
        message_id_hex,
    }
}

fn gen_item_for(rng: &mut SplitMix64, chat: &str, name: SmallStateItemName) -> SmallStateItem {
    let value = match name {
        SmallStateItemName::Read => SmallStateValue::Read(gen_read_position(rng)),
        SmallStateItemName::Pin => SmallStateValue::Pin(rng.gen_bool()),
        SmallStateItemName::Mute => SmallStateValue::Mute(gen_mute_setting(rng)),
        SmallStateItemName::Archive => SmallStateValue::Archive(rng.gen_bool()),
    };
    let version = (name != SmallStateItemName::Read).then(|| SmallStateVersion {
        version: gen_version(rng),
        change_id: gen_change_id(rng),
    });
    let item = SmallStateItem {
        group_id_hex: chat.to_owned(),
        value,
        version,
    };
    assert!(item.is_valid(), "generated item must be valid: {item:?}");
    item
}

fn gen_invitation_decision(
    rng: &mut SplitMix64,
    chat: &str,
    generation: [u8; 32],
) -> InvitationDecision {
    let decision = InvitationDecision {
        group_id_hex: chat.to_owned(),
        generation,
        version: gen_version(rng),
        declined: rng.gen_bool(),
    };
    assert!(
        decision.is_valid(),
        "generated invitation decision must be valid: {decision:?}"
    );
    decision
}

fn gen_device_state(rng: &mut SplitMix64) -> DeviceState {
    let mut state = DeviceState::new();
    for &chat in &CRDT_CHATS {
        for name in SmallStateItemName::ALL {
            if rng.gen_range(3) != 0 {
                state.insert((chat.to_owned(), name), gen_item_for(rng, chat, name));
            }
        }
    }
    state
}

fn gen_device_decisions(rng: &mut SplitMix64, generations: &[[u8; 32]]) -> Vec<InvitationDecision> {
    let mut out = Vec::new();
    for &chat in &CRDT_CHATS {
        for &generation in generations {
            if rng.gen_bool() {
                out.push(gen_invitation_decision(rng, chat, generation));
            }
        }
    }
    out
}

fn apply_item(rule: &SmallStateMergeRule, state: &mut DeviceState, incoming: &SmallStateItem) {
    let key = (incoming.group_id_hex.clone(), incoming.name());
    if state.get(&key).is_none_or(|held| rule.wins(incoming, held)) {
        state.insert(key, incoming.clone());
    }
}

fn merge_device_states(
    rule: &SmallStateMergeRule,
    held: &DeviceState,
    incoming: &DeviceState,
) -> DeviceState {
    let mut merged = held.clone();
    for item in incoming.values() {
        apply_item(rule, &mut merged, item);
    }
    merged
}

/// Verify strict total order (irreflexivity, asymmetry, trichotomy, transitivity)
/// and join-semilattice laws (commutativity, associativity, idempotence, absorption)
/// for any `wins(incoming, held)` relation over a single register.
fn assert_order_and_semilattice_laws<T: Clone + Eq + fmt::Debug>(
    a: &T,
    b: &T,
    c: &T,
    wins: impl Fn(&T, &T) -> bool,
) {
    let merge = |held: &T, incoming: &T| -> T {
        if wins(incoming, held) {
            incoming.clone()
        } else {
            held.clone()
        }
    };

    assert!(!wins(a, a), "irreflexivity failed for {a:?}");
    assert_eq!(merge(a, a), *a, "idempotence failed for {a:?}");

    for (x, y) in [(a, b), (b, c), (a, c)] {
        if x == y {
            assert!(!wins(x, y) && !wins(y, x));
        } else {
            assert_ne!(
                wins(x, y),
                wins(y, x),
                "strict total order failed for {x:?} vs {y:?}"
            );
        }
    }

    for (x, y, z) in [
        (a, b, c),
        (a, c, b),
        (b, a, c),
        (b, c, a),
        (c, a, b),
        (c, b, a),
    ] {
        if wins(x, y) && wins(y, z) {
            assert!(wins(x, z), "transitivity failed: {x:?} > {y:?} > {z:?}");
        }
    }

    let ab = merge(a, b);
    let ba = merge(b, a);
    assert_eq!(ab, ba, "commutativity failed for {a:?} vs {b:?}");

    let ab_c = merge(&ab, c);
    let a_bc = merge(a, &merge(b, c));
    assert_eq!(ab_c, a_bc, "associativity failed for ({a:?}, {b:?}, {c:?})");

    assert_eq!(merge(&ab, a), ab);
    assert_eq!(merge(&ab, b), ab);
    assert!(!wins(a, &ab_c) && !wins(b, &ab_c) && !wins(c, &ab_c));
}

/// Produce a strictly dominated valid item if one exists in the domain.
fn stale_predecessor(item: &SmallStateItem) -> Option<SmallStateItem> {
    let group_id_hex = item.group_id_hex.clone();
    match (&item.value, item.version) {
        (SmallStateValue::Read(pos), None) => {
            let zero_id = format!("{:064x}", 0u64);
            let prev = if pos.epoch > 0 {
                ReadPosition {
                    epoch: pos.epoch - 1,
                    at: MAX_SMALL_STATE_NUMBER,
                    message_id_hex: "ff".repeat(32),
                }
            } else if pos.at > 0 {
                ReadPosition {
                    epoch: 0,
                    at: pos.at - 1,
                    message_id_hex: "ff".repeat(32),
                }
            } else if pos.message_id_hex != zero_id {
                ReadPosition {
                    epoch: 0,
                    at: 0,
                    message_id_hex: zero_id,
                }
            } else {
                return None;
            };
            Some(SmallStateItem {
                group_id_hex,
                value: SmallStateValue::Read(prev),
                version: None,
            })
        }
        (value, Some(ver)) => {
            if ver.version > 1 {
                let other_value = match value {
                    SmallStateValue::Pin(b) => SmallStateValue::Pin(!b),
                    SmallStateValue::Archive(b) => SmallStateValue::Archive(!b),
                    SmallStateValue::Mute(_) => SmallStateValue::Mute(MuteSetting::Unmuted),
                    SmallStateValue::Read(_) => unreachable!(),
                };
                Some(SmallStateItem {
                    group_id_hex,
                    value: other_value,
                    version: Some(SmallStateVersion {
                        version: ver.version - 1,
                        change_id: [0x00; 16],
                    }),
                })
            } else if ver.change_id != [0xff; 16] {
                Some(SmallStateItem {
                    group_id_hex,
                    value: value.clone(),
                    version: Some(SmallStateVersion {
                        version: ver.version,
                        change_id: [0xff; 16],
                    }),
                })
            } else {
                // Equal (version, change_id) secondary tie-break: higher JSON encoding loses.
                let losing_value = match value {
                    SmallStateValue::Pin(false) => Some(SmallStateValue::Pin(true)),
                    SmallStateValue::Archive(false) => Some(SmallStateValue::Archive(true)),
                    SmallStateValue::Mute(setting) if *setting != MuteSetting::Muted => {
                        Some(SmallStateValue::Mute(MuteSetting::Muted))
                    }
                    _ => None,
                }?;
                Some(SmallStateItem {
                    group_id_hex,
                    value: losing_value,
                    version: Some(ver),
                })
            }
        }
        _ => None,
    }
}

#[test]
fn crdt_small_state_merge_rule_satisfies_semilattice_and_total_order_laws() {
    let rule = SmallStateMergeRule;
    let mut rng = SplitMix64::new(0x5a11_57a7_e000_0001);

    // 1. Seeded triples across every SmallStateItemName (1,600 triples).
    for name in SmallStateItemName::ALL {
        for _ in 0..400 {
            let a = gen_item_for(&mut rng, "0101", name);
            let b = gen_item_for(&mut rng, "0101", name);
            let c = gen_item_for(&mut rng, "0101", name);
            assert_order_and_semilattice_laws(&a, &b, &c, |inc, held| rule.wins(inc, held));

            // Monotonicity: advancing version or read position strictly dominates.
            match (&a.value, a.version) {
                (SmallStateValue::Read(pos), None) => {
                    if pos.epoch < MAX_SMALL_STATE_NUMBER {
                        let next = read("0101", pos.epoch + 1, 0, 0);
                        assert!(rule.wins(&next, &a) && !rule.wins(&a, &next));
                    } else if pos.at < MAX_SMALL_STATE_NUMBER {
                        let next = read("0101", pos.epoch, pos.at + 1, 0);
                        assert!(rule.wins(&next, &a) && !rule.wins(&a, &next));
                    }
                }
                (_, Some(ver)) if ver.version < MAX_SMALL_STATE_NUMBER => {
                    let mut bumped = gen_item_for(&mut rng, "0101", name);
                    bumped.version = Some(SmallStateVersion {
                        version: ver.version + 1,
                        change_id: [0xff; 16],
                    });
                    assert!(rule.wins(&bumped, &a) && !rule.wins(&a, &bumped));
                }
                _ => {}
            }
            if let Some(stale) = stale_predecessor(&a) {
                assert!(stale.is_valid());
                assert!(rule.wins(&a, &stale) && !rule.wins(&stale, &a));
            }
        }
    }

    // 2. Exhaustive equal-(version, change_id) tie-break matrix for MuteSetting,
    //    including numeric-vs-lexicographic encodings ("0" < "10" < "2" < "false" < "true").
    let mute_variants: Vec<SmallStateItem> = [
        MuteSetting::MutedUntil(0),
        MuteSetting::MutedUntil(1),
        MuteSetting::MutedUntil(10),
        MuteSetting::MutedUntil(2),
        MuteSetting::MutedUntil(9),
        MuteSetting::MutedUntil(MAX_SMALL_STATE_NUMBER),
        MuteSetting::Unmuted,
        MuteSetting::Muted,
    ]
    .into_iter()
    .map(|setting| versioned("0101", SmallStateValue::Mute(setting), 7, 0x42))
    .collect();
    for a in &mute_variants {
        for b in &mute_variants {
            for c in &mute_variants {
                assert_order_and_semilattice_laws(a, b, c, |inc, held| rule.wins(inc, held));
            }
        }
    }
    assert!(rule.wins(
        &versioned(
            "0101",
            SmallStateValue::Mute(MuteSetting::MutedUntil(10)),
            7,
            0x42
        ),
        &versioned(
            "0101",
            SmallStateValue::Mute(MuteSetting::MutedUntil(2)),
            7,
            0x42
        ),
    ));
    assert!(rule.wins(
        &versioned(
            "0101",
            SmallStateValue::Mute(MuteSetting::MutedUntil(2)),
            7,
            0x42
        ),
        &versioned("0101", SmallStateValue::Mute(MuteSetting::Unmuted), 7, 0x42),
    ));
    assert!(rule.wins(
        &versioned("0101", SmallStateValue::Mute(MuteSetting::Unmuted), 7, 0x42),
        &versioned("0101", SmallStateValue::Mute(MuteSetting::Muted), 7, 0x42),
    ));

    // Exhaustive equal-version different-change-id matrix (first/middle/last byte diffs).
    let change_id_variants: Vec<SmallStateItem> = colliding_change_ids()
        .into_iter()
        .enumerate()
        .map(|(idx, change_id)| SmallStateItem {
            group_id_hex: "0101".to_owned(),
            value: SmallStateValue::Pin(idx.is_multiple_of(2)),
            version: Some(SmallStateVersion {
                version: 5,
                change_id,
            }),
        })
        .collect();
    for a in &change_id_variants {
        for b in &change_id_variants {
            for c in &change_id_variants {
                assert_order_and_semilattice_laws(a, b, c, |inc, held| rule.wins(inc, held));
            }
        }
    }
    // Verify required big-endian byte ordering of change_id tie-breaks:
    // each earlier ID in `colliding_change_ids()` is lexicographically smaller and must win.
    for i in 0..change_id_variants.len() {
        for j in (i + 1)..change_id_variants.len() {
            assert!(
                rule.wins(&change_id_variants[i], &change_id_variants[j]),
                "expected smaller big-endian change_id[{i}] to beat change_id[{j}]"
            );
            assert!(!rule.wins(&change_id_variants[j], &change_id_variants[i]));
        }
    }

    // 3. InvitationDecision CRDT laws (500 seeded triples, equal-version decline beats accept).
    let generation = [0xaa; 32];
    for version in [1, 7, MAX_SMALL_STATE_NUMBER] {
        let accept = InvitationDecision {
            group_id_hex: "0101".to_owned(),
            generation,
            version,
            declined: false,
        };
        let decline = InvitationDecision {
            declined: true,
            ..accept.clone()
        };
        assert!(decline.wins_over(&accept));
        assert!(!accept.wins_over(&decline));
    }
    for _ in 0..500 {
        let a = gen_invitation_decision(&mut rng, "0101", generation);
        let b = gen_invitation_decision(&mut rng, "0101", generation);
        let c = gen_invitation_decision(&mut rng, "0101", generation);
        assert_order_and_semilattice_laws(&a, &b, &c, |inc, held| inc.wins_over(held));
    }

    // 4. Multi-key DeviceState map semilattice laws (300 seeded 3-way device states).
    for _ in 0..300 {
        let a = gen_device_state(&mut rng);
        let b = gen_device_state(&mut rng);
        let c = gen_device_state(&mut rng);
        assert_eq!(merge_device_states(&rule, &a, &a), a);
        let ab = merge_device_states(&rule, &a, &b);
        assert_eq!(ab, merge_device_states(&rule, &b, &a));
        let ab_c = merge_device_states(&rule, &ab, &c);
        assert_eq!(
            ab_c,
            merge_device_states(&rule, &a, &merge_device_states(&rule, &b, &c))
        );
        assert_eq!(merge_device_states(&rule, &ab_c, &a), ab_c);
        assert_eq!(merge_device_states(&rule, &ab_c, &b), ab_c);
        assert_eq!(merge_device_states(&rule, &ab_c, &c), ab_c);
    }
}

#[test]
fn crdt_small_state_multi_device_permutations_and_duplicates_converge() {
    let rule = SmallStateMergeRule;
    let mut rng = SplitMix64::new(0x5a11_57a7_e000_0002);

    // 250 deterministic multi-device scenarios across 4 devices and 4 chats.
    for trial in 0..250 {
        let mut device_views: [DeviceState; 4] = std::array::from_fn(|_| DeviceState::new());
        let mut emitted = Vec::new();

        for _ in 0..32 {
            let dev = rng.gen_range(4);
            let chat = CRDT_CHATS[rng.gen_range(CRDT_CHATS.len())];
            let name = SmallStateItemName::ALL[rng.gen_range(SmallStateItemName::ALL.len())];
            let key = (chat.to_owned(), name);

            let update = if rng.gen_range(3) == 0 {
                gen_item_for(&mut rng, chat, name)
            } else if let Some(current) = device_views[dev].get(&key) {
                match (&current.value, current.version) {
                    (SmallStateValue::Read(pos), None) => {
                        let next_epoch = pos
                            .epoch
                            .saturating_add(u64::from(rng.gen_bool()))
                            .min(MAX_SMALL_STATE_NUMBER);
                        let next_at = if next_epoch > pos.epoch {
                            rng.next_u64() % 1_000
                        } else {
                            pos.at.saturating_add(1).min(MAX_SMALL_STATE_NUMBER)
                        };
                        SmallStateItem {
                            group_id_hex: chat.to_owned(),
                            value: SmallStateValue::Read(ReadPosition {
                                epoch: next_epoch,
                                at: next_at,
                                message_id_hex: gen_read_position(&mut rng).message_id_hex,
                            }),
                            version: None,
                        }
                    }
                    (_, Some(ver)) => {
                        let next_version =
                            if ver.version < MAX_SMALL_STATE_NUMBER && rng.gen_range(4) != 0 {
                                ver.version + 1
                            } else {
                                ver.version
                            };
                        let mut next = gen_item_for(&mut rng, chat, name);
                        next.version = Some(SmallStateVersion {
                            version: next_version,
                            change_id: gen_change_id(&mut rng),
                        });
                        next
                    }
                    _ => gen_item_for(&mut rng, chat, name),
                }
            } else {
                gen_item_for(&mut rng, chat, name)
            };

            apply_item(&rule, &mut device_views[dev], &update);
            emitted.push(update);
        }

        // Inject duplicates and stale predecessors into the broadcast stream.
        let mut base_stream = emitted.clone();
        for item in &emitted {
            if rng.gen_bool() {
                base_stream.push(item.clone());
            }
            if let Some(stale) = stale_predecessor(item)
                && rng.gen_range(3) == 0
            {
                base_stream.push(stale);
            }
        }

        // Deliver 4 distinct random permutations + 1 reversed stream to 5 replicas.
        let mut converged: Vec<DeviceState> = Vec::with_capacity(5);
        for replica in 0..5 {
            let mut stream = base_stream.clone();
            if replica == 4 {
                stream.reverse();
            } else {
                rng.shuffle(&mut stream);
            }
            let mut state = DeviceState::new();
            for item in &stream {
                apply_item(&rule, &mut state, item);
            }
            // Idempotent duplicate broadcast replay of the entire stream.
            let before_replay = state.clone();
            for item in &stream {
                apply_item(&rule, &mut state, item);
            }
            assert_eq!(
                state, before_replay,
                "trial {trial} replica {replica}: duplicate broadcast replay changed state"
            );
            converged.push(state);
        }

        for (replica, state) in converged.iter().enumerate().skip(1) {
            assert_eq!(
                &converged[0], state,
                "trial {trial}: replica {replica} diverged from replica 0"
            );
        }
        for item in &base_stream {
            let winner = &converged[0][&(item.group_id_hex.clone(), item.name())];
            assert!(
                !rule.wins(item, winner),
                "trial {trial}: update {item:?} beat converged winner {winner:?}"
            );
        }
    }
}

fn wire_roundtrip_items(items: &[SmallStateItem]) -> Vec<SmallStateItem> {
    let mut out = Vec::new();
    for (content, carried) in encode_small_state_update(items) {
        assert!(content.len() <= MAX_SMALL_STATE_CONTENT_BYTES);
        let decoded = decode_small_state_update(&content).unwrap();
        assert_eq!(decoded, carried);
        out.extend(decoded);
    }
    assert_eq!(out, items, "wire encoding must not drop valid items");
    out
}

fn wire_roundtrip_decisions(decisions: &[InvitationDecision]) -> Vec<InvitationDecision> {
    let mut out = Vec::new();
    for (content, carried) in encode_invitation_decision_updates(decisions) {
        assert!(content.len() <= MAX_SMALL_STATE_CONTENT_BYTES);
        let decoded = decode_invitation_decisions(&content).unwrap();
        assert_eq!(decoded, carried);
        out.extend(decoded);
    }
    assert_eq!(
        out, decisions,
        "wire encoding must not drop valid invitation decisions"
    );
    out
}

fn started_memory_device() -> SqliteAccountStorage {
    let store = SqliteAccountStorage::in_memory_for_test().unwrap();
    assert!(store.app_storage().start_small_state().unwrap());
    store
}

fn seed_held_chats(store: &SqliteAccountStorage, chats: &[&str]) {
    let app = store.app_storage();
    let groups = chats
        .iter()
        .map(|&chat| StoredAccountGroup {
            group_id_hex: chat.to_owned(),
            endpoint: "wss://relay.example".to_owned(),
            profile_name: format!("Chat {chat}"),
            profile_description: String::new(),
            image_hash_hex: String::new(),
            image_key_hex: String::new(),
            image_nonce_hex: String::new(),
            image_upload_key_hex: String::new(),
            image_media_type: None,
            admin_keys_hex: String::new(),
            archived: false,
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
        })
        .collect();
    app.save_account_projection_state(
        &StoredAccountState {
            groups,
            ..Default::default()
        },
        16,
        300,
    )
    .unwrap();
    app.refresh_chat_list_rows("aa", &|_, _| false).unwrap();
}

/// Deliver item batches through real wire framing and `SqliteAppStorage::sync_small_state`,
/// splitting chunks whenever a batch repeats a `(chat, item)` key (which wire framing forbids).
fn sync_wire_batches(store: &SqliteAccountStorage, batches: &[Vec<SmallStateItem>]) {
    let app = store.app_storage();
    let rule = SmallStateMergeRule;
    for batch in batches {
        let mut chunk = Vec::new();
        let mut seen = BTreeSet::new();
        for item in batch {
            let key = (item.group_id_hex.clone(), item.name());
            if !seen.insert(key.clone()) {
                let decoded = wire_roundtrip_items(&chunk);
                app.sync_small_state("aa", &decoded, &rule, &|_, _| false)
                    .unwrap();
                chunk.clear();
                seen.clear();
                seen.insert(key);
            }
            chunk.push(item.clone());
        }
        if !chunk.is_empty() {
            let decoded = wire_roundtrip_items(&chunk);
            app.sync_small_state("aa", &decoded, &rule, &|_, _| false)
                .unwrap();
        }
    }
}

fn sync_wire_decisions(store: &SqliteAccountStorage, decisions: &[InvitationDecision]) {
    let app = store.app_storage();
    let mut all_decoded = Vec::new();
    for (content, carried) in encode_invitation_decision_updates(decisions) {
        assert!(content.len() <= MAX_SMALL_STATE_CONTENT_BYTES);
        let decoded = decode_invitation_decisions(&content).unwrap();
        assert_eq!(decoded, carried);
        app.merge_invitation_decisions(&decoded, false).unwrap();
        all_decoded.extend(decoded);
    }
    assert_eq!(
        all_decoded, decisions,
        "wire encoding must not drop valid invitation decisions"
    );
}

fn fold_items_by_key(rule: &SmallStateMergeRule, items: &[SmallStateItem]) -> DeviceState {
    let mut state = DeviceState::new();
    for item in items {
        apply_item(rule, &mut state, item);
    }
    state
}

fn items_as_map(items: Vec<SmallStateItem>) -> DeviceState {
    let mut map = DeviceState::new();
    for item in items {
        let prev = map.insert((item.group_id_hex.clone(), item.name()), item);
        assert!(
            prev.is_none(),
            "storage returned duplicate (chat, item) row"
        );
    }
    map
}

fn fold_decisions(decisions: &[InvitationDecision]) -> Vec<InvitationDecision> {
    let mut winners: BTreeMap<(String, [u8; 32]), InvitationDecision> = BTreeMap::new();
    for decision in decisions {
        let key = (decision.group_id_hex.clone(), decision.generation);
        if winners
            .get(&key)
            .is_none_or(|held| decision.wins_over(held))
        {
            winners.insert(key, decision.clone());
        }
    }
    winners.into_values().collect()
}

fn read_device_decisions(
    store: &SqliteAccountStorage,
    generations: &[[u8; 32]],
) -> Vec<InvitationDecision> {
    let mut out = Vec::new();
    for &chat in &CRDT_CHATS {
        for &generation in generations {
            if let Some(decision) = store
                .app_storage()
                .invitation_decision(chat, &generation)
                .unwrap()
            {
                out.push(decision);
            }
        }
    }
    out
}

#[test]
fn crdt_small_state_sqlite_and_wire_multi_device_convergence_and_idempotence() {
    let mut rng = SplitMix64::new(0x5a11_57a7_e000_0003);
    let generations = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]];

    let rule = SmallStateMergeRule;

    // Part A: 2-way commutativity and 3-way associativity through real wire framing + SQLite.
    for trial in 0..8 {
        let state_a: Vec<_> = gen_device_state(&mut rng).into_values().collect();
        let state_b: Vec<_> = gen_device_state(&mut rng).into_values().collect();
        let state_c: Vec<_> = gen_device_state(&mut rng).into_values().collect();
        let dec_a = gen_device_decisions(&mut rng, &generations);
        let dec_b = gen_device_decisions(&mut rng, &generations);
        let dec_c = gen_device_decisions(&mut rng, &generations);

        let ab_ref_items =
            fold_items_by_key(&rule, &[state_a.as_slice(), state_b.as_slice()].concat());
        let ab_ref_decs = fold_decisions(&[dec_a.as_slice(), dec_b.as_slice()].concat());
        let abc_ref_items = fold_items_by_key(
            &rule,
            &[state_a.as_slice(), state_b.as_slice(), state_c.as_slice()].concat(),
        );
        let abc_ref_decs =
            fold_decisions(&[dec_a.as_slice(), dec_b.as_slice(), dec_c.as_slice()].concat());
        assert!(!ab_ref_items.is_empty() && !abc_ref_items.is_empty());

        let ab = started_memory_device();
        sync_wire_batches(&ab, &[state_a.clone(), state_b.clone()]);
        sync_wire_decisions(&ab, &dec_a);
        sync_wire_decisions(&ab, &dec_b);

        let ba = started_memory_device();
        sync_wire_batches(&ba, &[state_b.clone(), state_a.clone()]);
        sync_wire_decisions(&ba, &dec_b);
        sync_wire_decisions(&ba, &dec_a);

        assert_eq!(
            ab.app_storage().small_state_items().unwrap(),
            ba.app_storage().small_state_items().unwrap(),
            "trial {trial}: SQLite commutativity failed for small_state_items"
        );
        assert_eq!(
            items_as_map(ab.app_storage().small_state_items().unwrap()),
            ab_ref_items,
            "trial {trial}: SQLite merge(A, B) diverged from pure CRDT winner"
        );
        assert_eq!(
            read_device_decisions(&ab, &generations),
            ab_ref_decs,
            "trial {trial}: SQLite invitation merge(A, B) diverged from pure CRDT winner"
        );
        assert_eq!(
            read_device_decisions(&ba, &generations),
            ab_ref_decs,
            "trial {trial}: SQLite commutativity failed for invitation_decisions"
        );

        let ab_c = started_memory_device();
        sync_wire_batches(
            &ab_c,
            &[
                ab.app_storage().small_state_items().unwrap(),
                state_c.clone(),
            ],
        );
        sync_wire_decisions(&ab_c, &read_device_decisions(&ab, &generations));
        sync_wire_decisions(&ab_c, &dec_c);

        let bc = started_memory_device();
        sync_wire_batches(&bc, &[state_b, state_c]);
        sync_wire_decisions(&bc, &dec_b);
        sync_wire_decisions(&bc, &dec_c);

        let a_bc = started_memory_device();
        sync_wire_batches(
            &a_bc,
            &[state_a, bc.app_storage().small_state_items().unwrap()],
        );
        sync_wire_decisions(&a_bc, &dec_a);
        sync_wire_decisions(&a_bc, &read_device_decisions(&bc, &generations));

        assert_eq!(
            ab_c.app_storage().small_state_items().unwrap(),
            a_bc.app_storage().small_state_items().unwrap(),
            "trial {trial}: SQLite associativity failed for small_state_items"
        );
        assert_eq!(
            items_as_map(ab_c.app_storage().small_state_items().unwrap()),
            abc_ref_items,
            "trial {trial}: SQLite 3-way merge diverged from pure CRDT winner"
        );
        assert_eq!(
            read_device_decisions(&ab_c, &generations),
            abc_ref_decs,
            "trial {trial}: SQLite 3-way invitation merge diverged from pure CRDT winner"
        );
        assert_eq!(
            read_device_decisions(&a_bc, &generations),
            abc_ref_decs,
            "trial {trial}: SQLite associativity failed for invitation_decisions"
        );
    }

    // Part B: 4-device out-of-order + duplicate convergence, broadcast replay idempotence,
    // and stale-update rejection through real wire framing + SQLite (unheld + held chats).
    for trial in 0..8 {
        let hold_chats = trial % 2 == 1;
        // Held-chat trials verify applied Read/Pin/Mute SQLite tables directly; Archive is
        // caller-owned (returned in `archive_to_apply` and intentionally unpins pinned chats)
        // and is covered across all unheld trials and Part A.
        let allowed_names: &[SmallStateItemName] = if hold_chats {
            &[
                SmallStateItemName::Read,
                SmallStateItemName::Pin,
                SmallStateItemName::Mute,
            ]
        } else {
            &SmallStateItemName::ALL
        };

        let mut updates = Vec::new();
        for _ in 0..48 {
            let chat = CRDT_CHATS[rng.gen_range(CRDT_CHATS.len())];
            let name = allowed_names[rng.gen_range(allowed_names.len())];
            let item = gen_item_for(&mut rng, chat, name);
            updates.push(item.clone());
            if rng.gen_bool() {
                updates.push(item.clone());
            }
            if let Some(stale) = stale_predecessor(&item)
                && rng.gen_range(3) == 0
            {
                updates.push(stale);
            }
        }

        let mut decisions = Vec::new();
        for _ in 0..24 {
            let chat = CRDT_CHATS[rng.gen_range(CRDT_CHATS.len())];
            let generation = generations[rng.gen_range(generations.len())];
            let decision = gen_invitation_decision(&mut rng, chat, generation);
            decisions.push(decision.clone());
            if rng.gen_bool() {
                decisions.push(decision);
            }
        }

        let devices: [_; 4] = std::array::from_fn(|_| {
            let store = started_memory_device();
            if hold_chats {
                seed_held_chats(&store, &CRDT_CHATS);
            }
            store
        });

        for (dev_idx, device) in devices.iter().enumerate() {
            let mut perm_items = updates.clone();
            let mut perm_decs = decisions.clone();
            if dev_idx == 3 {
                perm_items.reverse();
                perm_decs.reverse();
            } else {
                rng.shuffle(&mut perm_items);
                rng.shuffle(&mut perm_decs);
            }
            let mut batches = Vec::new();
            let mut cursor = 0;
            while cursor < perm_items.len() {
                let len = (1 + rng.gen_range(6)).min(perm_items.len() - cursor);
                batches.push(perm_items[cursor..cursor + len].to_vec());
                cursor += len;
            }
            sync_wire_batches(device, &batches);
            sync_wire_decisions(device, &perm_decs);
        }

        let expected_state = fold_items_by_key(&rule, &updates);
        let expected_decs = fold_decisions(&decisions);
        assert!(
            !expected_state.is_empty(),
            "trial {trial}: expected non-empty items"
        );
        assert!(
            !expected_decs.is_empty(),
            "trial {trial}: expected non-empty decisions"
        );

        let expected_items = devices[0].app_storage().small_state_items().unwrap();
        for (dev_idx, device) in devices.iter().enumerate() {
            let stored_items = device.app_storage().small_state_items().unwrap();
            assert_eq!(
                stored_items, expected_items,
                "trial {trial}: device {dev_idx} diverged on small_state_items"
            );
            assert_eq!(
                items_as_map(stored_items),
                expected_state,
                "trial {trial}: device {dev_idx} diverged from pure CRDT winner"
            );
            assert_eq!(
                read_device_decisions(device, &generations),
                expected_decs,
                "trial {trial}: device {dev_idx} diverged on invitation_decisions"
            );
            if hold_chats {
                for &chat in &CRDT_CHATS {
                    let row = device.app_storage().chat_list_row(chat).unwrap().unwrap();
                    let expected_pinned = matches!(
                        expected_state.get(&(chat.to_owned(), SmallStateItemName::Pin)),
                        Some(SmallStateItem {
                            value: SmallStateValue::Pin(true),
                            ..
                        })
                    );
                    assert_eq!(row.pinned, expected_pinned);
                    let expected_read =
                        match expected_state.get(&(chat.to_owned(), SmallStateItemName::Read)) {
                            Some(SmallStateItem {
                                value: SmallStateValue::Read(pos),
                                ..
                            }) => Some(pos.message_id_hex.as_str()),
                            _ => None,
                        };
                    assert_eq!(row.last_read_message_id_hex.as_deref(), expected_read);
                    // Use deterministic `now_ms = -1` so `MutedUntil(0)` stays distinguishable
                    // from an absent row (unmuted) regardless of wall clock.
                    let mute = device
                        .app_storage()
                        .chat_notification_settings_at(chat, -1)
                        .unwrap();
                    let (expected_muted, expected_until_ms) =
                        match expected_state.get(&(chat.to_owned(), SmallStateItemName::Mute)) {
                            Some(SmallStateItem {
                                value: SmallStateValue::Mute(MuteSetting::Muted),
                                ..
                            }) => (true, None),
                            Some(SmallStateItem {
                                value: SmallStateValue::Mute(MuteSetting::MutedUntil(until)),
                                ..
                            }) => (true, Some((until * 1000) as i64)),
                            _ => (false, Some(0)),
                        };
                    assert_eq!(mute.muted, expected_muted);
                    assert_eq!(mute.muted_until_ms, expected_until_ms);
                }
            }
        }

        // Duplicate broadcast replay idempotence.
        let roster = BTreeMap::from([([1; 32], 10), ([2; 32], 20), ([3; 32], 30), ([4; 32], 40)]);
        devices[0]
            .app_storage()
            .begin_small_state_broadcast(1_700_000_000, 10, &roster)
            .unwrap();
        let broadcast_items =
            wire_roundtrip_items(&devices[0].app_storage().unsent_small_state_items().unwrap());
        let broadcast_decs = wire_roundtrip_decisions(
            &devices[0]
                .app_storage()
                .unsent_invitation_decisions()
                .unwrap(),
        );
        assert_eq!(
            broadcast_items, expected_items,
            "trial {trial}: broadcast omitted small-state items"
        );
        assert_eq!(
            broadcast_decs, expected_decs,
            "trial {trial}: broadcast omitted invitation decisions"
        );
        for _ in 0..2 {
            for (dev_idx, device) in devices.iter().enumerate() {
                let outcome = device
                    .app_storage()
                    .sync_small_state("aa", &broadcast_items, &rule, &|_, _| false)
                    .unwrap();
                assert_eq!(
                    outcome,
                    SmallStateSync::default(),
                    "trial {trial} device {dev_idx}: duplicate broadcast modified state"
                );
                assert!(
                    !device
                        .app_storage()
                        .merge_invitation_decisions(&broadcast_decs, false)
                        .unwrap(),
                    "trial {trial} device {dev_idx}: duplicate invitation broadcast won"
                );
                assert_eq!(
                    device.app_storage().small_state_items().unwrap(),
                    expected_items
                );
                assert_eq!(read_device_decisions(device, &generations), expected_decs);
                if dev_idx > 0 {
                    assert!(
                        device
                            .app_storage()
                            .unsent_small_state_items()
                            .unwrap()
                            .is_empty()
                    );
                }
            }
        }

        // Stale-update rejection: strictly superseded updates never regress converged state.
        let stale_items = wire_roundtrip_items(
            &expected_items
                .iter()
                .filter_map(stale_predecessor)
                .collect::<Vec<_>>(),
        );
        let stale_decs = wire_roundtrip_decisions(
            &broadcast_decs
                .iter()
                .filter_map(|d| {
                    if d.version > 1 {
                        Some(InvitationDecision {
                            version: d.version - 1,
                            declined: !d.declined,
                            ..d.clone()
                        })
                    } else if d.declined {
                        Some(InvitationDecision {
                            declined: false,
                            ..d.clone()
                        })
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>(),
        );
        assert!(
            !stale_items.is_empty(),
            "trial {trial}: expected non-empty stale items"
        );
        assert!(
            !stale_decs.is_empty(),
            "trial {trial}: expected non-empty stale decisions"
        );
        for (dev_idx, device) in devices.iter().enumerate() {
            let outcome = device
                .app_storage()
                .sync_small_state("aa", &stale_items, &rule, &|_, _| false)
                .unwrap();
            assert_eq!(
                outcome,
                SmallStateSync::default(),
                "trial {trial} device {dev_idx}: stale small-state update regressed state"
            );
            assert!(
                !device
                    .app_storage()
                    .merge_invitation_decisions(&stale_decs, false)
                    .unwrap(),
                "trial {trial} device {dev_idx}: stale invitation decision regressed state"
            );
            assert_eq!(
                device.app_storage().small_state_items().unwrap(),
                expected_items
            );
            assert_eq!(read_device_decisions(device, &generations), expected_decs);
        }
    }
}
