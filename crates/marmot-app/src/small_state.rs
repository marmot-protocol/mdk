//! Small state between this account's devices (mdk#2628 item 4.3): the wire
//! form of updates and broadcast requests, the rule that picks a winner
//! between two values of one item, and when this device broadcasts every item
//! it holds.
//!
//! Storage keeps the items and applies winners (`storage_sqlite`'s small-state
//! module); `client::small_state` drives a pass and talks to the siblings.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use cgka_traits::app_components::{DeviceRosterV1, DeviceSlotId};

use rand::{RngCore, rngs::OsRng};
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use storage_sqlite::{
    MAX_SMALL_STATE_NUMBER, MuteSetting, ReadPosition, SmallStateItem, SmallStateItemName,
    SmallStateRule, SmallStateSchedule, SmallStateValue, SmallStateVersion,
};

use crate::AppError;

/// An update: items whose value this device's user changed, or part of a
/// broadcast of every item it holds.
pub(crate) const KIND_SMALL_STATE_UPDATE: u64 = 475;
/// A broadcast request: asks every sibling to broadcast.
pub(crate) const KIND_SMALL_STATE_BROADCAST_REQUEST: u64 = 476;
/// The longest content either carries, in bytes.
pub(crate) const MAX_SMALL_STATE_CONTENT_BYTES: usize = 32_768;
/// A broadcast request's content.
pub(crate) const BROADCAST_REQUEST: &str = "{\"v\":1}";

/// The longest a device goes between broadcasts, in seconds.
const BROADCAST_PERIOD_SECS: u64 = 24 * 60 * 60;
/// The shortest a device waits after a broadcast before answering a request,
/// in seconds.
const ANSWER_INTERVAL_SECS: u64 = 60 * 60;

const UPDATE_START: &str = "{\"v\":1,\"items\":[";
const UPDATE_END: &str = "]}";

/// The rule every device applies, so every device picks the same winner.
pub(crate) struct SmallStateMergeRule;

impl SmallStateRule for SmallStateMergeRule {
    fn wins(&self, incoming: &SmallStateItem, held: &SmallStateItem) -> bool {
        match (&incoming.value, &held.value, incoming.version, held.version) {
            (SmallStateValue::Read(incoming), SmallStateValue::Read(held), _, _) => incoming > held,
            (_, _, Some(incoming_version), Some(held_version)) => {
                incoming_version.version > held_version.version
                    || (incoming_version.version == held_version.version
                        && tie_break(
                            (&incoming_version.change_id, &incoming.value),
                            (&held_version.change_id, &held.value),
                        ))
            }
            _ => false,
        }
    }

    fn new_change_id(&self) -> [u8; 16] {
        random_id()
    }

    fn pin_index(&self, pinned: &[String]) -> usize {
        new_pin_index(pinned)
    }
}

/// At an equal version, whether `incoming`'s change and value beat `held`'s:
/// the lower change id wins, then the lower value encoding, which only a
/// device that breaks the rules makes matter. The only place the tie-break is
/// decided.
fn tie_break(
    (incoming_change, incoming_value): (&[u8; 16], &SmallStateValue),
    (held_change, held_value): (&[u8; 16], &SmallStateValue),
) -> bool {
    (incoming_change, encode_value(incoming_value)) < (held_change, encode_value(held_value))
}

/// Where a chat pinned through small state goes among this device's pinned
/// chats: first, where this device's own pin command puts it. The only place
/// that placement is decided.
fn new_pin_index(_pinned: &[String]) -> usize {
    0
}

/// 16 bytes from the operating system's secure random source: a change id.
pub(crate) fn random_id() -> [u8; 16] {
    let mut id = [0; 16];
    OsRng.fill_bytes(&mut id);
    id
}

/// `items` as update contents, as few as fit in
/// [`MAX_SMALL_STATE_CONTENT_BYTES`] each, with each content's items. An item
/// too long to fit alone is left out.
pub(crate) fn encode_small_state_update(
    items: &[SmallStateItem],
) -> Vec<(String, Vec<SmallStateItem>)> {
    let room = MAX_SMALL_STATE_CONTENT_BYTES - UPDATE_START.len() - UPDATE_END.len();
    let mut pages = Vec::new();
    let mut body = String::new();
    let mut carried = Vec::new();
    for item in items.iter().filter(|item| item.is_valid()) {
        let encoded = encode_item(item);
        if encoded.len() > room {
            continue;
        }
        let separator = usize::from(!body.is_empty());
        if body.len() + separator + encoded.len() > room {
            pages.push((std::mem::take(&mut body), std::mem::take(&mut carried)));
        }
        if !body.is_empty() {
            body.push(',');
        }
        body.push_str(&encoded);
        carried.push(item.clone());
    }
    if !body.is_empty() {
        pages.push((body, carried));
    }
    pages
        .into_iter()
        .map(|(body, carried)| (format!("{UPDATE_START}{body}{UPDATE_END}"), carried))
        .collect()
}

/// Invitation generations use the same bounded update envelope, with no
/// duplicate (chat,item) even when two generations belong to one chat.
pub(crate) fn encode_invitation_decision_updates(
    items: &[storage_sqlite::InvitationDecision],
) -> Vec<(String, Vec<storage_sqlite::InvitationDecision>)> {
    let room = MAX_SMALL_STATE_CONTENT_BYTES - UPDATE_START.len() - UPDATE_END.len();
    let mut pages = Vec::new();
    let mut body = String::new();
    let mut carried = Vec::new();
    let mut chats = BTreeSet::new();
    for item in items.iter().filter(|item| item.is_valid()) {
        let encoded = encode_invitation_decision(item);
        if !body.is_empty()
            && (chats.contains(&item.group_id_hex) || body.len() + 1 + encoded.len() > room)
        {
            pages.push((
                format!("{UPDATE_START}{body}{UPDATE_END}"),
                std::mem::take(&mut carried),
            ));
            body.clear();
            chats.clear();
        }
        if !body.is_empty() {
            body.push(',');
        }
        body.push_str(&encoded);
        chats.insert(item.group_id_hex.clone());
        carried.push(item.clone());
    }
    if !body.is_empty() {
        pages.push((format!("{UPDATE_START}{body}{UPDATE_END}"), carried));
    }
    pages
}

fn encode_invitation_decision(item: &storage_sqlite::InvitationDecision) -> String {
    format!(
        "{{\"chat\":\"{}\",\"item\":\"invite\",\"generation\":\"{}\",\"value\":\"{}\",\"version\":{}}}",
        item.group_id_hex,
        hex::encode(item.generation),
        if item.declined { "decline" } else { "accept" },
        item.version
    )
}

pub(crate) fn decode_invitation_decisions(
    content: &str,
) -> Result<Vec<storage_sqlite::InvitationDecision>, AppError> {
    let object = small_state_object(content, &["v", "items"])?;
    let items = decode_items(&object)?;
    if items.is_empty() {
        return Err(malformed());
    }
    Ok(items
        .iter()
        .filter_map(|item| {
            let item = item.as_object()?;
            if item.get("item")?.as_str()? != "invite"
                || item.len() != 5
                || !["chat", "item", "generation", "value", "version"]
                    .iter()
                    .all(|field| item.contains_key(*field))
            {
                return None;
            }
            let generation = item.get("generation")?.as_str()?;
            if generation.len() != 64
                || !generation
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return None;
            }
            let decision = storage_sqlite::InvitationDecision {
                group_id_hex: item.get("chat")?.as_str()?.to_owned(),
                generation: hex::decode(generation).ok()?.try_into().ok()?,
                version: number(item.get("version")?)?,
                declined: match item.get("value")?.as_str()? {
                    "accept" => false,
                    "decline" => true,
                    _ => return None,
                },
            };
            decision.is_valid().then_some(decision)
        })
        .collect())
}

/// Every item in `items` in an update's form, without the update's size
/// limit: a backup's small-state blob (`backup_archive.rs`). An item that
/// breaks the item rules is left out.
pub(crate) fn encode_small_state_items(items: &[SmallStateItem]) -> String {
    let body = items
        .iter()
        .filter(|item| item.is_valid())
        .map(encode_item)
        .collect::<Vec<_>>()
        .join(",");
    format!("{UPDATE_START}{body}{UPDATE_END}")
}

/// The items [`encode_small_state_items`] wrote, read as an update's are,
/// from content of at most `limit` bytes. Unlike an update, it may hold none.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "restoring backups (mdk#2628 4.4c) opens them; only tests do so far"
    )
)]
pub(crate) fn decode_small_state_items(
    content: &str,
    limit: usize,
) -> Result<Vec<SmallStateItem>, AppError> {
    let object = small_state_object_within(content, &["v", "items"], limit)?;
    Ok(decode_items(&object)?
        .iter()
        .filter_map(decode_item)
        .collect())
}

/// One item, members in the order the wire form gives them.
fn encode_item(item: &SmallStateItem) -> String {
    let mut encoded = format!(
        "{{\"chat\":\"{}\",\"item\":\"{}\",\"value\":{}",
        item.group_id_hex,
        item.name().as_str(),
        encode_value(&item.value)
    );
    if let Some(version) = item.version {
        encoded.push_str(&format!(
            ",\"version\":{},\"change\":\"{}\"",
            version.version,
            hex::encode(version.change_id)
        ));
    }
    encoded.push('}');
    encoded
}

fn encode_value(value: &SmallStateValue) -> String {
    match value {
        SmallStateValue::Read(position) => format!(
            "{{\"epoch\":{},\"at\":{},\"id\":\"{}\"}}",
            position.epoch, position.at, position.message_id_hex
        ),
        SmallStateValue::Pin(flag) | SmallStateValue::Archive(flag) => flag.to_string(),
        SmallStateValue::Mute(MuteSetting::Unmuted) => "false".to_owned(),
        SmallStateValue::Mute(MuteSetting::Muted) => "true".to_owned(),
        SmallStateValue::Mute(MuteSetting::MutedUntil(until)) => until.to_string(),
    }
}

/// An update's items. Refuses content that is not an update; skips an item
/// whose name it does not know or that breaks the item rules.
pub(crate) fn decode_small_state_update(content: &str) -> Result<Vec<SmallStateItem>, AppError> {
    let object = small_state_object(content, &["v", "items"])?;
    let items = decode_items(&object)?;
    if items.is_empty() {
        return Err(malformed());
    }
    Ok(items.iter().filter_map(decode_item).collect())
}

/// The raw items, refusing two with the same chat and item.
fn decode_items(object: &Map<String, Value>) -> Result<&Vec<Value>, AppError> {
    let items = object
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(malformed)?;
    let mut seen = BTreeSet::new();
    for item in items {
        let key = item
            .get("chat")
            .and_then(Value::as_str)
            .zip(item.get("item").and_then(Value::as_str));
        if key.is_some_and(|key| !seen.insert(key)) {
            return Err(malformed());
        }
    }
    Ok(items)
}

fn decode_item(item: &Value) -> Option<SmallStateItem> {
    let item = item.as_object()?;
    let name = SmallStateItemName::parse(item.get("item")?.as_str()?)?;
    let members: &[&str] = match name {
        SmallStateItemName::Read => &["chat", "item", "value"],
        _ => &["chat", "item", "value", "version", "change"],
    };
    if item.len() != members.len() || !members.iter().all(|member| item.contains_key(*member)) {
        return None;
    }
    let group_id_hex = item.get("chat")?.as_str()?.to_owned();
    let value = item.get("value")?;
    let value = match name {
        SmallStateItemName::Read => {
            let position = value.as_object()?;
            if position.len() != 3 {
                return None;
            }
            SmallStateValue::Read(ReadPosition {
                epoch: number(position.get("epoch")?)?,
                at: number(position.get("at")?)?,
                message_id_hex: position.get("id")?.as_str()?.to_owned(),
            })
        }
        SmallStateItemName::Pin => SmallStateValue::Pin(value.as_bool()?),
        SmallStateItemName::Archive => SmallStateValue::Archive(value.as_bool()?),
        SmallStateItemName::Mute => SmallStateValue::Mute(match value {
            Value::Bool(false) => MuteSetting::Unmuted,
            Value::Bool(true) => MuteSetting::Muted,
            until => MuteSetting::MutedUntil(number(until)?),
        }),
    };
    let version = match name {
        SmallStateItemName::Read => None,
        _ => Some(SmallStateVersion {
            version: number(item.get("version")?)?,
            change_id: sixteen_bytes(item.get("change")?.as_str()?)?,
        }),
    };
    let decoded = SmallStateItem {
        group_id_hex,
        value,
        version,
    };
    decoded.is_valid().then_some(decoded)
}

fn number(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .filter(|number| *number <= MAX_SMALL_STATE_NUMBER)
}

/// 16 bytes written as 32 lowercase hexadecimal characters.
fn sixteen_bytes(text: &str) -> Option<[u8; 16]> {
    if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(text).ok()?.try_into().ok()
}

/// Refuse content that is not a broadcast request.
pub(crate) fn decode_broadcast_request(content: &str) -> Result<(), AppError> {
    small_state_object(content, &["v"]).map(drop)
}

/// Whether this device owes a broadcast at `now`, by its own clock, with the
/// device group's tip epoch at `tip` and its roster `roster`: none has been
/// made yet, the roster lists a device the last was not made for, a day has
/// passed since the last, the tip has moved more than `window` epochs past
/// the last one's, or a sibling asked and an hour has passed. A clock that
/// went back before the last broadcast owes one too, so a wrong clock never
/// holds broadcasts back. A new device is owed one at once: it holds
/// nothing, and an Add of it to a chat waits for that chat's decision
/// (mdk#3556). The only place that schedule is decided.
pub(crate) fn broadcast_due(
    schedule: &SmallStateSchedule,
    now: u64,
    tip: u64,
    window: u64,
    roster: &DeviceRosterV1,
) -> bool {
    let Some(last) = &schedule.last_broadcast else {
        return true;
    };
    let Some(elapsed) = now.checked_sub(last.at) else {
        return true;
    };
    roster
        .devices
        .keys()
        .any(|slot| !broadcast_reached(schedule, roster, slot))
        || elapsed >= BROADCAST_PERIOD_SECS
        || tip > last.tip.saturating_add(window)
        || (schedule.answer_owed && elapsed >= ANSWER_INTERVAL_SECS)
}

/// Whether this device's last broadcast was made for the device in `slot`
/// as `roster` lists it: the roster then listed that slot, linked at the
/// same time, so a slot linked again is a new device.
pub(crate) fn broadcast_reached(
    schedule: &SmallStateSchedule,
    roster: &DeviceRosterV1,
    slot: &DeviceSlotId,
) -> bool {
    let (Some(last), Some(device)) = (&schedule.last_broadcast, roster.devices.get(slot)) else {
        return false;
    };
    last.devices.get(slot) == Some(&device.linked_at)
}

/// The devices `roster` lists, each slot with its `linked_at`: what a
/// broadcast begun now is made for.
pub(crate) fn broadcast_devices(roster: &DeviceRosterV1) -> BTreeMap<DeviceSlotId, u64> {
    roster
        .devices
        .iter()
        .map(|(slot, device)| (*slot, device.linked_at))
        .collect()
}

/// The second [`broadcast_due`] next owes a broadcast by time alone: at
/// once before the first, a day after the last, or an hour after it while a
/// sibling's request waits. The tip moving past the window and a new device
/// are each a device-group commit, which wakes maintenance itself (mdk#3265).
pub(crate) fn broadcast_next_at(schedule: &SmallStateSchedule) -> u64 {
    let Some(last) = &schedule.last_broadcast else {
        return 0;
    };
    let period = if schedule.answer_owed {
        ANSWER_INTERVAL_SECS
    } else {
        BROADCAST_PERIOD_SECS
    };
    last.at.saturating_add(period)
}

/// The content's object, when it is one with exactly `members`, no object in
/// it repeating a member name, no longer than the limit, at version 1.
fn small_state_object(content: &str, members: &[&str]) -> Result<Map<String, Value>, AppError> {
    small_state_object_within(content, members, MAX_SMALL_STATE_CONTENT_BYTES)
}

fn small_state_object_within(
    content: &str,
    members: &[&str],
    limit: usize,
) -> Result<Map<String, Value>, AppError> {
    if content.len() > limit {
        return Err(malformed());
    }
    match serde_json::from_str::<Distinct>(content) {
        Ok(Distinct(Value::Object(object)))
            if object.get("v").and_then(Value::as_u64) == Some(1)
                && object.len() == members.len()
                && members.iter().all(|member| object.contains_key(*member)) =>
        {
            Ok(object)
        }
        _ => Err(malformed()),
    }
}

fn malformed() -> AppError {
    AppError::DeviceGroupRefused("malformed_small_state")
}

/// JSON read with every object's member names distinct.
struct Distinct(Value);

impl<'de> Deserialize<'de> for Distinct {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(DistinctVisitor).map(Distinct)
    }
}

struct DistinctVisitor;

impl<'de> Visitor<'de> for DistinctVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(Distinct(value)) = seq.next_element()? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(member) = map.next_key::<String>()? {
            if object.contains_key(&member) {
                return Err(A::Error::custom("repeated member name"));
            }
            let Distinct(value) = map.next_value()?;
            object.insert(member, value);
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests;
