//! Per-member last-writer-wins state over internal app-message kind 491
//! (mdk#3892). A member writes only its own slot; the slot owner is always the
//! authenticated MLS sender and never a field of the content. The kind stays
//! out of the timeline, unread counts, notifications, previews and retention
//! sweeps. The one key MDK stores is `session_title`, an agent's current
//! session title for the chat list; a write under any other key is valid
//! content that receivers ignore without storing anything, so the state a
//! member leaves in a peer's database is one slot per group.
use crate::{AppError, MarmotApp};
use serde::{Deserialize, Serialize};

/// Internal app-message kind carrying one member-state write.
pub use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_MEMBER_STATE;
/// Well-known key for the session title an agent shows in its chat.
pub const MEMBER_STATE_SESSION_TITLE_KEY: &str = "session_title";
/// Longest wire key, in bytes.
const KEY_MAX_BYTES: usize = 64;
/// Longest title, in bytes. An empty title or one with a NUL is refused;
/// `None` clears it.
pub const MEMBER_STATE_VALUE_MAX_BYTES: usize = 1024;
/// Content larger than this is refused before it is parsed.
const CONTENT_MAX_BYTES: usize = 2048;
/// The largest `updated_at` on the wire. Storage keeps stamps as SQLite
/// integers, so a larger stamp is malformed rather than a storage failure.
const UPDATED_AT_MAX: u64 = i64::MAX.unsigned_abs();
const WIRE_VERSION: u8 = 1;

/// Wire content: `{"v":1,"key":"...","value":"..."|null,"updated_at":<secs>}`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    v: u8,
    key: String,
    /// `null` clears the slot. The field must be present: a write that omits
    /// it is malformed, so it cannot clear a slot by accident.
    #[serde(deserialize_with = "present_or_null")]
    value: Option<String>,
    updated_at: u64,
}

/// Deserializes a field that must be present and may be `null`. Serde treats a
/// missing `Option` field as `None` unless the field has its own deserializer.
fn present_or_null<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)
}

/// A validated write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MemberStateWrite {
    pub(crate) key: String,
    pub(crate) value: Option<String>,
    pub(crate) updated_at: u64,
}

fn invalid(reason: &str) -> AppError {
    AppError::InvalidAppMessagePayload(format!("member state: {reason}"))
}

/// Keys are `[a-z0-9_.-]`, 1 to 64 bytes.
pub(crate) fn validate_key(key: &str) -> Result<(), AppError> {
    if key.is_empty() || key.len() > KEY_MAX_BYTES {
        return Err(invalid("key length"));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(invalid("key charset"));
    }
    Ok(())
}

/// A value is 1 to 1024 bytes with no NUL. The C binding hands strings over as
/// NUL-terminated and would silently truncate an interior NUL, so none is
/// accepted anywhere.
pub(crate) fn validate_value(value: Option<&str>) -> Result<(), AppError> {
    match value {
        Some(value) if value.is_empty() || value.len() > MEMBER_STATE_VALUE_MAX_BYTES => {
            Err(invalid("value length"))
        }
        Some(value) if value.contains('\0') => Err(invalid("value contains NUL")),
        _ => Ok(()),
    }
}

fn validate_updated_at(updated_at: u64) -> Result<(), AppError> {
    if updated_at > UPDATED_AT_MAX {
        return Err(invalid("updated_at"));
    }
    Ok(())
}

pub(crate) fn encode(write: &MemberStateWrite) -> Result<String, AppError> {
    validate_updated_at(write.updated_at)?;
    validate_key(&write.key)?;
    validate_value(write.value.as_deref())?;
    let content = serde_json::to_string(&Wire {
        v: WIRE_VERSION,
        key: write.key.clone(),
        value: write.value.clone(),
        updated_at: write.updated_at,
    })
    .map_err(|_| invalid("encode"))?;
    // JSON escaping can push a value within its own limit past the content
    // limit; refuse it here so nothing is sent that receivers would drop.
    if content.len() > CONTENT_MAX_BYTES {
        return Err(invalid("content size"));
    }
    Ok(content)
}

pub(crate) fn decode(content: &str) -> Result<MemberStateWrite, AppError> {
    if content.len() > CONTENT_MAX_BYTES {
        return Err(invalid("content size"));
    }
    let wire: Wire = serde_json::from_str(content).map_err(|_| invalid("malformed content"))?;
    if wire.v != WIRE_VERSION {
        return Err(invalid("version"));
    }
    validate_updated_at(wire.updated_at)?;
    validate_key(&wire.key)?;
    validate_value(wire.value.as_deref())?;
    Ok(MemberStateWrite {
        key: wire.key,
        value: wire.value,
        updated_at: wire.updated_at,
    })
}

impl MarmotApp {
    /// Apply a write from the authenticated sender `member_id_hex`, delivered
    /// as `source_message_id_hex`. A write the slot already supersedes leaves
    /// it unchanged, and a key other than the session title is not stored.
    pub(crate) fn apply_member_state_message(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        member_id_hex: &str,
        source_message_id_hex: &str,
        write: &MemberStateWrite,
    ) -> Result<(), AppError> {
        if write.key != MEMBER_STATE_SESSION_TITLE_KEY {
            return Ok(());
        }
        let account = self.account_home().account(account_ref)?;
        self.ensure_account_state(&account.label)?;
        self.account_storage(&account.label)?
            .app_storage()
            .apply_member_state(
                group_id_hex,
                member_id_hex,
                &write.key,
                source_message_id_hex,
                write.value.as_deref(),
                write.updated_at,
            )?;
        Ok(())
    }

    /// Withdraw the write delivered as `source_message_id_hex` and restore the
    /// sender's best surviving write. True when the slot changed.
    pub(crate) fn retract_member_state_source(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        source_message_id_hex: &str,
    ) -> Result<bool, AppError> {
        let account = self.account_home().account(account_ref)?;
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .retract_member_state_source(group_id_hex, source_message_id_hex)?)
    }

    /// Hold this account's own write until its publication settles. False
    /// when the group holds as many writes as it can queue sends.
    pub(crate) fn queue_member_state_write(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        app_event_id: &str,
        member_id_hex: &str,
        write: &MemberStateWrite,
    ) -> Result<bool, AppError> {
        let account = self.account_home().account(account_ref)?;
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .queue_member_state(
                group_id_hex,
                app_event_id,
                member_id_hex,
                &write.key,
                write.value.as_deref(),
                write.updated_at,
            )?)
    }

    /// Drop every write a group holds, once none of their sends can publish.
    pub(crate) fn retire_member_state_writes(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<usize, AppError> {
        let account = self.account_home().account(account_ref)?;
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .retire_member_state_pending(group_id_hex)?)
    }

    /// Drop a held write whose send failed. True when one was held.
    pub(crate) fn discard_member_state_write(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        app_event_id: &str,
    ) -> Result<bool, AppError> {
        let account = self.account_home().account(account_ref)?;
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .discard_member_state_pending(group_id_hex, app_event_id)?)
    }

    /// Apply the held write `app_event_id` now that it published as
    /// `source_message_id_hex`. True when a held write was applied.
    pub(crate) fn settle_member_state_write(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        app_event_id: &str,
        source_message_id_hex: &str,
    ) -> Result<bool, AppError> {
        let account = self.account_home().account(account_ref)?;
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .settle_member_state_pending(group_id_hex, app_event_id, source_message_id_hex)?
            .is_some())
    }

    /// The timestamp for this account's next write to `key`. A slot already
    /// stamped at the largest wire stamp cannot be superseded, so the write
    /// is refused here, before anything is published, instead of being sent
    /// with a stamp every receiver would drop.
    pub(crate) fn next_member_state_updated_at(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        member_id_hex: &str,
        key: &str,
    ) -> Result<u64, AppError> {
        let account = self.account_home().account(account_ref)?;
        let next = self
            .account_storage(&account.label)?
            .app_storage()
            .next_member_state_updated_at(
                group_id_hex,
                member_id_hex,
                key,
                crate::unix_now_seconds(),
            )?;
        validate_updated_at(next).map_err(|_| invalid("slot timestamp exhausted"))?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_clears() {
        let set = MemberStateWrite {
            key: "session_title".into(),
            value: Some("Plan".into()),
            updated_at: 7,
        };
        assert_eq!(decode(&encode(&set).unwrap()).unwrap(), set);
        let clear = MemberStateWrite { value: None, ..set };
        assert_eq!(decode(&encode(&clear).unwrap()).unwrap(), clear);
    }

    #[test]
    fn rejects_malformed_oversized_and_unknown_content() {
        let ok = r#"{"v":1,"key":"session_title","value":"x","updated_at":1}"#;
        assert!(decode(ok).is_ok());
        let long_key = "k".repeat(65);
        let long_value = "v".repeat(1025);
        for bad in [
            "not json".to_owned(),
            r#"{"v":2,"key":"a","value":"x","updated_at":1}"#.into(),
            r#"{"v":1,"key":"A","value":"x","updated_at":1}"#.into(),
            r#"{"v":1,"key":"","value":"x","updated_at":1}"#.into(),
            r#"{"v":1,"key":"a","value":"","updated_at":1}"#.into(),
            r#"{"v":1,"key":"a","value":"x"}"#.into(),
            // An omitted value is malformed, never a clear.
            r#"{"v":1,"key":"a","updated_at":1}"#.into(),
            format!(
                r#"{{"v":1,"key":"a","value":"x","updated_at":{}}}"#,
                u64::MAX
            ),
            // A NUL cannot be shown or stored as text.
            r#"{"v":1,"key":"session_title","value":"a\u0000b","updated_at":1}"#.into(),
            // The slot owner is never content.
            r#"{"v":1,"key":"a","value":"x","updated_at":1,"member":"aa"}"#.into(),
            format!(r#"{{"v":1,"key":"{long_key}","value":"x","updated_at":1}}"#),
            format!(r#"{{"v":1,"key":"a","value":"{long_value}","updated_at":1}}"#),
        ] {
            assert!(decode(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn refuses_to_encode_content_receivers_would_drop() {
        // 1024 bytes of quotes is a valid value that escapes to 2048 bytes.
        let write = MemberStateWrite {
            key: "session_title".into(),
            value: Some("\"".repeat(MEMBER_STATE_VALUE_MAX_BYTES)),
            updated_at: 1,
        };
        assert!(encode(&write).is_err());
        let fits = MemberStateWrite {
            value: Some("t".repeat(MEMBER_STATE_VALUE_MAX_BYTES)),
            ..write
        };
        assert_eq!(decode(&encode(&fits).unwrap()).unwrap(), fits);
    }

    #[test]
    fn refuses_to_encode_a_value_with_a_nul() {
        let write = MemberStateWrite {
            key: "session_title".into(),
            value: Some("a\0b".into()),
            updated_at: 1,
        };
        assert!(encode(&write).is_err());
    }

    #[test]
    fn stamps_round_trip_up_to_the_largest_and_no_further() {
        let last = MemberStateWrite {
            key: "session_title".into(),
            value: None,
            updated_at: UPDATED_AT_MAX,
        };
        assert_eq!(decode(&encode(&last).unwrap()).unwrap(), last);
        let past = MemberStateWrite {
            updated_at: UPDATED_AT_MAX + 1,
            ..last
        };
        assert!(encode(&past).is_err());
    }
}
