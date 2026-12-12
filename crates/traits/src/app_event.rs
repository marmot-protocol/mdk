//! Inner Marmot app event — the unsigned Nostr-shaped payload carried inside an
//! MLS application message.
//!
//! Per `spec/foundation/application-messages.md`, the plaintext of an MLS
//! application message decodes to a Nostr event minus `sig`:
//! `{ id, pubkey, created_at, kind, tags, content }`. `id` is the canonical
//! NIP-01 event id computed over `[0, pubkey, created_at, kind, tags, content]`.
//! MLS authenticates the sender; `pubkey` identifies the authoring Marmot
//! account (its Nostr/MLS-leaf identity). Decoders MUST reject a payload whose
//! `id` does not match, and callers MUST verify `pubkey` equals the
//! MLS-authenticated sender.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::engine::GroupStateChange;
use crate::types::{GroupId, MemberId};

/// The normalized disappearing-message decision pinned when an MLS
/// application message is accepted.
///
/// `retention_seconds == 0` means retention was disabled at the message's
/// authenticated source epoch. A non-zero duration whose timestamp addition
/// overflows is still a known decision, but has no finite `expires_at` and must
/// never be pruned by a timestamp sweep.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppMessageRetentionDecision {
    pub retention_seconds: u64,
    pub expires_at: Option<u64>,
}

impl AppMessageRetentionDecision {
    pub fn new(recorded_at: u64, retention_seconds: u64) -> Self {
        Self {
            retention_seconds,
            expires_at: (retention_seconds != 0)
                .then(|| recorded_at.checked_add(retention_seconds))
                .flatten(),
        }
    }
}

/// Nostr `kind` values used as Marmot inner app events.
pub const MARMOT_APP_EVENT_KIND_DELETE: u64 = 5;
pub const MARMOT_APP_EVENT_KIND_REPORT: u64 = 1984;
/// NIP-32 labels dismissing content reports in the Marmot review namespace.
pub const MARMOT_APP_EVENT_KIND_REVIEW: u64 = 1985;
/// Admin removal; 1984 (reporting) with its digits reversed.
pub const MARMOT_APP_EVENT_KIND_REMOVE: u64 = 4891;

/// Locally derived evidence, never accepted from inner event tags. The digest
/// binds this verdict to an authenticated MLS state, not just an epoch number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppMessageAuthority {
    pub source_context: [u8; 32],
    pub moderation_grant: bool,
}
/// Minimal durable retry evidence: no report explanation or target plaintext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAppMessageAuthority {
    pub group_id: crate::GroupId,
    pub message_id: crate::MessageId,
    pub epoch: crate::EpochId,
    pub sender: crate::MemberId,
    pub payload_digest: [u8; 32],
    pub retention: Option<AppMessageRetentionDecision>,
}
pub const MARMOT_APP_EVENT_KIND_REACTION: u64 = 7;
pub const MARMOT_APP_EVENT_KIND_CHAT: u64 = 9;
/// An edit of a prior message. Carries a single `e` tag referencing the edited
/// event id; `content` is the replacement plaintext. Only honored when the
/// edit's authenticated author matches the target event's author.
pub const MARMOT_APP_EVENT_KIND_EDIT: u64 = 1009;
/// The retired agent text stream start. MDK sends none and shows none, but
/// keeps the kind reserved so an app cannot send one.
pub const MARMOT_APP_EVENT_KIND_AGENT_STREAM_START: u64 = 1200;
pub use crate::agent_events::{
    MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_AGENT_REQUEST,
};
pub const MARMOT_APP_EVENT_KIND_GROUP_SYSTEM: u64 = 1210;
/// Per-member last-writer-wins state, such as a member's session title. Only
/// sent into an epoch whose every leaf advertises
/// [`MEMBER_STATE_COMPONENT_ID`](crate::app_components::MEMBER_STATE_COMPONENT_ID):
/// a client without it would show the write as a chat row.
pub const MARMOT_APP_EVENT_KIND_MEMBER_STATE: u64 = 491;

/// Tag names. `e`/`q` are standard Nostr reference tags.
pub const EVENT_REF_TAG: &str = "e";
pub const QUOTE_REF_TAG: &str = "q";
pub const GROUP_SYSTEM_TYPE_TAG: &str = "system";

/// Current schema version for kind-1210 group system event content.
pub const GROUP_SYSTEM_EVENT_VERSION: u8 = 1;

/// `system_type` values for kind-1210 group system rows. Each names one
/// authenticated group-state change a client renders as a durable system row,
/// separate from chat. See `spec/foundation/application-messages.md`.
pub const GROUP_SYSTEM_TYPE_MEMBER_ADDED: &str = "member_added";
pub const GROUP_SYSTEM_TYPE_MEMBER_REMOVED: &str = "member_removed";
pub const GROUP_SYSTEM_TYPE_MEMBER_LEFT: &str = "member_left";
pub const GROUP_SYSTEM_TYPE_ADMIN_ADDED: &str = "admin_added";
pub const GROUP_SYSTEM_TYPE_ADMIN_REMOVED: &str = "admin_removed";
pub const GROUP_SYSTEM_TYPE_GROUP_RENAMED: &str = "group_renamed";
pub const GROUP_SYSTEM_TYPE_GROUP_AVATAR_CHANGED: &str = "group_avatar_changed";
/// Product-facing system row for the `marmot.group.message-retention.v1` app
/// component changing (the app calls this the disappearing-message timer).
pub const GROUP_SYSTEM_TYPE_DISAPPEARING_TIMER_CHANGED: &str = "disappearing_timer_changed";
pub const GROUP_SYSTEM_TYPE_GROUP_DISBANDED: &str = "group_disbanded";
pub const GROUP_SYSTEM_TYPE_GROUP_REINITIALIZED: &str = "group_reinitialized";

/// Human-readable fallback `text` for kind-1210 group system rows. These strings
/// feed `content` → `id_preimage` → `canonical_event_id`, so they must stay in
/// lockstep across every caller that synthesizes or dedups group-system rows.
pub const GROUP_SYSTEM_TEXT_MEMBER_ADDED: &str = "Member added";
pub const GROUP_SYSTEM_TEXT_MEMBER_REMOVED: &str = "Member removed";
pub const GROUP_SYSTEM_TEXT_MEMBER_LEFT: &str = "Member left";
pub const GROUP_SYSTEM_TEXT_ADMIN_ADDED: &str = "Admin added";
pub const GROUP_SYSTEM_TEXT_ADMIN_REMOVED: &str = "Admin removed";
pub const GROUP_SYSTEM_TEXT_GROUP_RENAMED: &str = "Group renamed";
pub const GROUP_SYSTEM_TEXT_GROUP_AVATAR_CHANGED: &str = "Group avatar changed";
pub const GROUP_SYSTEM_TEXT_DISAPPEARING_TIMER_CHANGED: &str = "Disappearing timer changed";
pub const GROUP_SYSTEM_TEXT_GROUP_DISBANDED: &str = "Group disbanded";
pub const GROUP_SYSTEM_TEXT_GROUP_REINITIALIZED: &str = "Group reinitialized";

/// Keys inside the kind-1210 `data` object. `actor`/`subject` are lowercase-hex
/// pubkeys, `name` is UTF-8, and retention values are seconds where `0` means
/// disabled. Renderers can resolve display names locally and localize the row.
pub const GROUP_SYSTEM_DATA_ACTOR: &str = "actor";
pub const GROUP_SYSTEM_DATA_SUBJECT: &str = "subject";
pub const GROUP_SYSTEM_DATA_NAME: &str = "name";
pub const GROUP_SYSTEM_DATA_OLD_NAME: &str = "old_name";
pub const GROUP_SYSTEM_DATA_OLD_RETENTION_SECONDS: &str = "old_retention_seconds";
pub const GROUP_SYSTEM_DATA_NEW_RETENTION_SECONDS: &str = "new_retention_seconds";
pub const GROUP_SYSTEM_DATA_NEW_GROUP_ID: &str = "new_group_id";
pub const GROUP_SYSTEM_DATA_NEW_CIPHERSUITE: &str = "new_ciphersuite";

/// An unsigned Nostr event carried as the plaintext of an MLS application
/// message. Same fields as a Nostr event except `sig`.
///
/// `deny_unknown_fields` enforces the foundation decoder rule
/// (spec/foundation/application-messages.md, "Encoding"): a payload is exactly
/// the six members below, so a decoder MUST reject a `sig` member or any other
/// unknown top-level member. serde additionally rejects a duplicate of any of
/// these known fields, and `deny_unknown_fields` rejects a duplicate unknown
/// key, covering the "duplicate object keys" rule. Without this, serde silently
/// drops a forbidden `sig` / unknown members and keeps the last of duplicate
/// unknown keys, so a spec-conformant peer would reject what this client accepts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarmotAppEvent {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u64,
    pub tags: Vec<Vec<String>>,
    pub content: String,
}

/// Coarse JSON serialization or deserialization failure category for
/// [`MarmotAppEvent`] and [`GroupSystemEvent`].
///
/// Carries no plaintext tokens, unknown field names, or raw `serde_json`
/// error strings so [`MarmotAppEventError`] display output stays privacy-safe
/// when it reaches engine errors or audit logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarmotAppEventJsonError {
    Io,
    Syntax,
    Eof,
    UnknownField,
    MissingField,
    DuplicateField,
    TypeMismatch,
    Data,
}

impl MarmotAppEventJsonError {
    /// Classify a `serde_json::Error` into a closed privacy-safe category,
    /// discarding any quoted plaintext or field names from the underlying
    /// message.
    #[must_use]
    pub fn from_serde_json(err: &serde_json::Error) -> Self {
        match err.classify() {
            serde_json::error::Category::Io => Self::Io,
            serde_json::error::Category::Syntax => Self::Syntax,
            serde_json::error::Category::Eof => Self::Eof,
            serde_json::error::Category::Data => {
                let message = err.to_string();
                if message.starts_with("unknown field ") {
                    Self::UnknownField
                } else if message.starts_with("missing field ") {
                    Self::MissingField
                } else if message.starts_with("duplicate field ") {
                    Self::DuplicateField
                } else if message.starts_with("invalid type:") {
                    Self::TypeMismatch
                } else {
                    Self::Data
                }
            }
        }
    }

    /// Stable low-cardinality name suitable for diagnostics and audit logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::Syntax => "syntax",
            Self::Eof => "eof",
            Self::UnknownField => "unknown_field",
            Self::MissingField => "missing_field",
            Self::DuplicateField => "duplicate_field",
            Self::TypeMismatch => "type_mismatch",
            Self::Data => "data",
        }
    }
}

impl std::fmt::Display for MarmotAppEventJsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MarmotAppEventError {
    #[error("marmot app event JSON: {0}")]
    Json(MarmotAppEventJsonError),
    #[error("marmot app event id mismatch")]
    IdMismatch { expected: String, found: String },
    #[error("marmot app event pubkey mismatch")]
    PubkeyMismatch { expected: String, found: String },
    #[error("group-system event requires an authenticated actor")]
    MissingAuthenticatedActor,
}

impl MarmotAppEvent {
    /// Build an unsigned inner app event, computing the canonical NIP-01 id.
    pub fn new(
        pubkey: impl Into<String>,
        created_at: u64,
        kind: u64,
        tags: Vec<Vec<String>>,
        content: impl Into<String>,
    ) -> Self {
        let pubkey = pubkey.into();
        let content = content.into();
        let id = canonical_event_id(&pubkey, created_at, kind, &tags, &content);
        Self {
            id,
            pubkey,
            created_at,
            kind,
            tags,
            content,
        }
    }

    /// Serde struct-order JSON bytes for the MLS application-message plaintext.
    ///
    /// This is not NIP-01 canonical JSON: it serializes the struct fields in
    /// declaration order rather than the canonical `[0,pubkey,...]` array form.
    /// The `id` is the canonical NIP-01 id and is validated separately on
    /// decode via [`Self::validate_id`].
    pub fn encode(&self) -> Result<Vec<u8>, MarmotAppEventError> {
        serde_json::to_vec(self).map_err(|err| {
            MarmotAppEventError::Json(MarmotAppEventJsonError::from_serde_json(&err))
        })
    }

    /// Decode MLS plaintext bytes and strictly validate the canonical id.
    pub fn decode(bytes: &[u8]) -> Result<Self, MarmotAppEventError> {
        let event: Self = serde_json::from_slice(bytes).map_err(|err| {
            MarmotAppEventError::Json(MarmotAppEventJsonError::from_serde_json(&err))
        })?;
        event.validate_id()?;
        Ok(event)
    }

    /// Recompute the canonical id and reject a mismatch.
    pub fn validate_id(&self) -> Result<(), MarmotAppEventError> {
        let expected = canonical_event_id(
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        );
        if expected != self.id {
            return Err(MarmotAppEventError::IdMismatch {
                expected,
                found: self.id.clone(),
            });
        }
        Ok(())
    }

    /// Verify the inner author equals the MLS-authenticated sender pubkey.
    pub fn validate_sender(&self, mls_sender_pubkey_hex: &str) -> Result<(), MarmotAppEventError> {
        if self.pubkey != mls_sender_pubkey_hex {
            return Err(MarmotAppEventError::PubkeyMismatch {
                expected: mls_sender_pubkey_hex.to_owned(),
                found: self.pubkey.clone(),
            });
        }
        Ok(())
    }

    /// First value of the named tag (`tag[0] == name` → `tag[1]`).
    pub fn first_tag_value(&self, name: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|tag| tag.first().is_some_and(|tag_name| tag_name == name))
            .and_then(|tag| tag.get(1))
            .map(String::as_str)
    }
}

/// Canonical NIP-01 event id: lowercase hex `sha256` of the compact JSON array
/// `[0, pubkey, created_at, kind, tags, content]`.
pub fn canonical_event_id(
    pubkey: &str,
    created_at: u64,
    kind: u64,
    tags: &[Vec<String>],
    content: &str,
) -> String {
    // serde_json writes a tuple as a JSON array, so this streams the same
    // compact bytes `serde_json::to_vec` of the array value would, straight
    // into the hash.
    let mut hasher = HashWriter(Sha256::new());
    serde_json::to_writer(&mut hasher, &(0u8, pubkey, created_at, kind, tags, content))
        .expect("event id preimage serialization cannot fail");
    hex::encode(hasher.0.finalize())
}

/// An [`std::io::Write`] that feeds everything written into a SHA-256.
struct HashWriter(Sha256);

impl std::io::Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Decoded body of a kind-1210 group system event (`content` JSON).
///
/// `text` is a human-readable fallback only; clients SHOULD render from
/// `system_type` plus the structured `data` (hex pubkeys, names) so the row can
/// be localized and re-resolved as display names change. Group system rows are
/// durable UI/history facts, not chat bodies, and MUST NOT be rendered as a
/// kind-9 chat message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSystemEvent {
    pub v: u8,
    pub system_type: String,
    #[serde(default)]
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl GroupSystemEvent {
    /// Build a group system event at the current schema version.
    pub fn new(
        system_type: impl Into<String>,
        text: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        Self {
            v: GROUP_SYSTEM_EVENT_VERSION,
            system_type: system_type.into(),
            text: text.into(),
            data,
        }
    }

    /// Serialize to the kind-1210 `content` JSON string. Returns an error rather
    /// than swallowing a serialization failure into empty content.
    pub fn to_content(&self) -> Result<String, MarmotAppEventError> {
        serde_json::to_string(self).map_err(|err| {
            MarmotAppEventError::Json(MarmotAppEventJsonError::from_serde_json(&err))
        })
    }

    /// Parse a kind-1210 `content` JSON string.
    pub fn parse(content: &str) -> Result<Self, MarmotAppEventError> {
        serde_json::from_str(content).map_err(|err| {
            MarmotAppEventError::Json(MarmotAppEventJsonError::from_serde_json(&err))
        })
    }

    /// Read a hex/string field out of `data`.
    pub fn data_str(&self, key: &str) -> Option<&str> {
        self.data.as_ref()?.get(key).and_then(Value::as_str)
    }

    /// Read an unsigned integer field out of `data`.
    pub fn data_u64(&self, key: &str) -> Option<u64> {
        self.data.as_ref()?.get(key).and_then(Value::as_u64)
    }
}

/// Material for a locally synthesized kind-1210 group system row: deterministic
/// storage id plus the encoded row body and Nostr-shaped metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSystemEventMaterial {
    pub message_id_hex: String,
    pub group_id_hex: String,
    pub sender: String,
    pub content: String,
    pub tags: Vec<Vec<String>>,
}

struct GroupSystemProjectionParts<'a> {
    system_type: &'static str,
    subject: Option<&'a MemberId>,
    name: Option<&'a str>,
    old_name: Option<&'a str>,
    old_retention_seconds: Option<u64>,
    new_retention_seconds: Option<u64>,
    new_group_id: Option<&'a GroupId>,
    new_ciphersuite: Option<u16>,
    text: &'static str,
}

fn group_system_projection_parts(change: &GroupStateChange) -> GroupSystemProjectionParts<'_> {
    match change {
        GroupStateChange::MemberAdded { member } => GroupSystemProjectionParts {
            system_type: GROUP_SYSTEM_TYPE_MEMBER_ADDED,
            subject: Some(member),
            name: None,
            old_name: None,
            old_retention_seconds: None,
            new_retention_seconds: None,
            new_group_id: None,
            new_ciphersuite: None,
            text: GROUP_SYSTEM_TEXT_MEMBER_ADDED,
        },
        GroupStateChange::MemberRemoved { member } => GroupSystemProjectionParts {
            system_type: GROUP_SYSTEM_TYPE_MEMBER_REMOVED,
            subject: Some(member),
            name: None,
            old_name: None,
            old_retention_seconds: None,
            new_retention_seconds: None,
            new_group_id: None,
            new_ciphersuite: None,
            text: GROUP_SYSTEM_TEXT_MEMBER_REMOVED,
        },
        GroupStateChange::MemberLeft { member } => GroupSystemProjectionParts {
            system_type: GROUP_SYSTEM_TYPE_MEMBER_LEFT,
            subject: Some(member),
            name: None,
            old_name: None,
            old_retention_seconds: None,
            new_retention_seconds: None,
            new_group_id: None,
            new_ciphersuite: None,
            text: GROUP_SYSTEM_TEXT_MEMBER_LEFT,
        },
        GroupStateChange::AdminAdded { member } => GroupSystemProjectionParts {
            system_type: GROUP_SYSTEM_TYPE_ADMIN_ADDED,
            subject: Some(member),
            name: None,
            old_name: None,
            old_retention_seconds: None,
            new_retention_seconds: None,
            new_group_id: None,
            new_ciphersuite: None,
            text: GROUP_SYSTEM_TEXT_ADMIN_ADDED,
        },
        GroupStateChange::AdminRemoved { member } => GroupSystemProjectionParts {
            system_type: GROUP_SYSTEM_TYPE_ADMIN_REMOVED,
            subject: Some(member),
            name: None,
            old_name: None,
            old_retention_seconds: None,
            new_retention_seconds: None,
            new_group_id: None,
            new_ciphersuite: None,
            text: GROUP_SYSTEM_TEXT_ADMIN_REMOVED,
        },
        GroupStateChange::GroupRenamed {
            name,
            previous_name,
        } => GroupSystemProjectionParts {
            system_type: GROUP_SYSTEM_TYPE_GROUP_RENAMED,
            subject: None,
            name: Some(name.as_str()),
            old_name: previous_name.as_deref(),
            old_retention_seconds: None,
            new_retention_seconds: None,
            new_group_id: None,
            new_ciphersuite: None,
            text: GROUP_SYSTEM_TEXT_GROUP_RENAMED,
        },
        GroupStateChange::GroupAvatarChanged => GroupSystemProjectionParts {
            system_type: GROUP_SYSTEM_TYPE_GROUP_AVATAR_CHANGED,
            subject: None,
            name: None,
            old_name: None,
            old_retention_seconds: None,
            new_retention_seconds: None,
            new_group_id: None,
            new_ciphersuite: None,
            text: GROUP_SYSTEM_TEXT_GROUP_AVATAR_CHANGED,
        },
        GroupStateChange::MessageRetentionChanged {
            old_seconds,
            new_seconds,
        } => GroupSystemProjectionParts {
            system_type: GROUP_SYSTEM_TYPE_DISAPPEARING_TIMER_CHANGED,
            subject: None,
            name: None,
            old_name: None,
            old_retention_seconds: Some(*old_seconds),
            new_retention_seconds: Some(*new_seconds),
            new_group_id: None,
            new_ciphersuite: None,
            text: GROUP_SYSTEM_TEXT_DISAPPEARING_TIMER_CHANGED,
        },
        GroupStateChange::GroupDisbanded => GroupSystemProjectionParts {
            system_type: GROUP_SYSTEM_TYPE_GROUP_DISBANDED,
            subject: None,
            name: None,
            old_name: None,
            old_retention_seconds: None,
            new_retention_seconds: None,
            new_group_id: None,
            new_ciphersuite: None,
            text: GROUP_SYSTEM_TEXT_GROUP_DISBANDED,
        },
        GroupStateChange::GroupReinitialized {
            new_group_id,
            new_ciphersuite,
        } => GroupSystemProjectionParts {
            system_type: GROUP_SYSTEM_TYPE_GROUP_REINITIALIZED,
            subject: None,
            name: None,
            old_name: None,
            old_retention_seconds: None,
            new_retention_seconds: None,
            new_group_id: Some(new_group_id),
            new_ciphersuite: Some(*new_ciphersuite),
            text: GROUP_SYSTEM_TEXT_GROUP_REINITIALIZED,
        },
    }
}

/// Build the canonical storage row id and encoded kind-1210 body for one
/// authenticated [`GroupStateChange`]. The id is deterministic over
/// `(group_id, epoch, actor, change)` so re-processing the same change upserts
/// instead of duplicating.
pub fn group_system_event_material(
    group_id: &GroupId,
    epoch: u64,
    actor: Option<&MemberId>,
    change: &GroupStateChange,
) -> Result<GroupSystemEventMaterial, MarmotAppEventError> {
    if matches!(
        change,
        GroupStateChange::GroupDisbanded | GroupStateChange::GroupReinitialized { .. }
    ) && actor.is_none()
    {
        return Err(MarmotAppEventError::MissingAuthenticatedActor);
    }
    let parts = group_system_projection_parts(change);
    let system_type = parts.system_type;
    let actor_hex = actor.map(|id| hex::encode(id.as_slice()));
    let mut data = serde_json::Map::new();
    if let Some(actor_hex) = actor_hex.as_ref() {
        data.insert(
            GROUP_SYSTEM_DATA_ACTOR.to_owned(),
            Value::String(actor_hex.clone()),
        );
    }
    if let Some(subject) = parts.subject {
        data.insert(
            GROUP_SYSTEM_DATA_SUBJECT.to_owned(),
            Value::String(hex::encode(subject.as_slice())),
        );
    }
    if let Some(name) = parts.name {
        data.insert(
            GROUP_SYSTEM_DATA_NAME.to_owned(),
            Value::String(name.to_owned()),
        );
    }
    if let Some(old_name) = parts.old_name {
        data.insert(
            GROUP_SYSTEM_DATA_OLD_NAME.to_owned(),
            Value::String(old_name.to_owned()),
        );
    }
    if let Some(old_seconds) = parts.old_retention_seconds {
        data.insert(
            GROUP_SYSTEM_DATA_OLD_RETENTION_SECONDS.to_owned(),
            Value::from(old_seconds),
        );
    }
    if let Some(new_seconds) = parts.new_retention_seconds {
        data.insert(
            GROUP_SYSTEM_DATA_NEW_RETENTION_SECONDS.to_owned(),
            Value::from(new_seconds),
        );
    }
    if let Some(new_group_id) = parts.new_group_id {
        data.insert(
            GROUP_SYSTEM_DATA_NEW_GROUP_ID.to_owned(),
            Value::String(hex::encode(new_group_id.as_slice())),
        );
    }
    if let Some(new_ciphersuite) = parts.new_ciphersuite {
        data.insert(
            GROUP_SYSTEM_DATA_NEW_CIPHERSUITE.to_owned(),
            Value::from(new_ciphersuite),
        );
    }
    let data = (!data.is_empty()).then_some(Value::Object(data));
    let content = GroupSystemEvent::new(system_type, parts.text, data).to_content()?;
    let group_id_hex = hex::encode(group_id.as_slice());
    let tags = vec![vec![
        GROUP_SYSTEM_TYPE_TAG.to_owned(),
        system_type.to_owned(),
    ]];
    let sender = actor_hex.unwrap_or_default();
    // The encoded content is part of the row-id preimage. For a rename this
    // includes `old_name` when known, so live events and storage replay must
    // pass the same snapshot-derived `previous_name` to deduplicate.
    let id_preimage = format!("{group_id_hex}\u{1f}{content}");
    let message_id_hex = canonical_event_id(
        &sender,
        epoch,
        MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
        &tags,
        &id_preimage,
    );
    Ok(GroupSystemEventMaterial {
        message_id_hex,
        group_id_hex,
        sender,
        content,
        tags,
    })
}

/// Canonical storage row id for one authenticated [`GroupStateChange`].
pub fn group_system_canonical_id(
    group_id: &GroupId,
    epoch: u64,
    actor: Option<&MemberId>,
    change: &GroupStateChange,
) -> Result<String, MarmotAppEventError> {
    Ok(group_system_event_material(group_id, epoch, actor, change)?.message_id_hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_system_event_round_trips() {
        let event = GroupSystemEvent::new(
            GROUP_SYSTEM_TYPE_MEMBER_ADDED,
            GROUP_SYSTEM_TEXT_MEMBER_ADDED,
            Some(serde_json::json!({
                GROUP_SYSTEM_DATA_ACTOR: "aa".repeat(32),
                GROUP_SYSTEM_DATA_SUBJECT: "bb".repeat(32),
            })),
        );
        let parsed = GroupSystemEvent::parse(&event.to_content().unwrap()).unwrap();
        assert_eq!(parsed, event);
        assert_eq!(parsed.v, GROUP_SYSTEM_EVENT_VERSION);
        assert_eq!(
            parsed.data_str(GROUP_SYSTEM_DATA_SUBJECT),
            Some("bb".repeat(32).as_str())
        );
    }

    #[test]
    fn chat_event_round_trips_and_validates() {
        let event = MarmotAppEvent::new(
            "aa".repeat(32),
            1_700_000_000,
            MARMOT_APP_EVENT_KIND_CHAT,
            vec![],
            "hello",
        );
        let decoded = MarmotAppEvent::decode(&event.encode().unwrap()).unwrap();
        assert_eq!(decoded, event);
        decoded.validate_sender(&"aa".repeat(32)).unwrap();
    }

    #[test]
    fn tampered_content_fails_id_check() {
        let mut event =
            MarmotAppEvent::new("bb".repeat(32), 1, MARMOT_APP_EVENT_KIND_CHAT, vec![], "hi");
        event.content = "tampered".into();
        let bytes = serde_json::to_vec(&event).unwrap();
        assert!(matches!(
            MarmotAppEvent::decode(&bytes),
            Err(MarmotAppEventError::IdMismatch { .. })
        ));
    }

    #[test]
    fn wrong_sender_is_rejected() {
        let event =
            MarmotAppEvent::new("cc".repeat(32), 1, MARMOT_APP_EVENT_KIND_CHAT, vec![], "hi");
        assert!(matches!(
            event.validate_sender(&"dd".repeat(32)),
            Err(MarmotAppEventError::PubkeyMismatch { .. })
        ));
    }

    /// The streamed id hashes exactly the bytes `serde_json::to_vec` writes
    /// for the preimage array value, across every JSON escape class, non-ASCII
    /// text, empty and ragged tags, and the integer extremes.
    #[test]
    fn streamed_canonical_id_hashes_the_array_value_bytes() {
        fn reference(
            pubkey: &str,
            created_at: u64,
            kind: u64,
            tags: &[Vec<String>],
            content: &str,
        ) -> String {
            let preimage = Value::Array(vec![
                Value::from(0u8),
                Value::from(pubkey),
                Value::from(created_at),
                Value::from(kind),
                Value::Array(
                    tags.iter()
                        .map(|tag| {
                            Value::Array(tag.iter().map(|v| Value::from(v.as_str())).collect())
                        })
                        .collect(),
                ),
                Value::from(content),
            ]);
            hex::encode(Sha256::digest(serde_json::to_vec(&preimage).unwrap()))
        }

        let controls = (0u32..0x20)
            .chain([0x7f])
            .map(|c| char::from_u32(c).unwrap())
            .collect::<String>();
        let strings = [
            String::new(),
            "plain".to_owned(),
            "\"quoted\" and \\back\\slash/".to_owned(),
            controls.clone(),
            "é 日本 🦀 e\u{301} \u{2028}\u{2029} \u{feff} \u{10ffff}".to_owned(),
            "</script> & <tag> '".to_owned(),
        ];
        let tag_sets: [Vec<Vec<String>>; 4] = [
            vec![],
            vec![vec![]],
            vec![
                vec![],
                vec![String::new()],
                vec!["e".into(), controls.clone()],
            ],
            strings
                .iter()
                .map(|value| vec!["t".to_owned(), value.clone(), value.clone()])
                .collect(),
        ];
        for value in &strings {
            for tags in &tag_sets {
                for (created_at, kind) in [(0, 0), (1, 9), (u64::MAX, u64::MAX)] {
                    assert_eq!(
                        canonical_event_id(value, created_at, kind, tags, value),
                        reference(value, created_at, kind, tags, value),
                        "pubkey/content {value:?}, tags {tags:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn canonical_id_matches_nip01() {
        let id = canonical_event_id(&"00".repeat(32), 0, MARMOT_APP_EVENT_KIND_CHAT, &[], "");
        // sha256sum of the literal NIP-01 preimage (no trailing newline):
        // [0,"0000000000000000000000000000000000000000000000000000000000000000",0,9,[],""]
        assert_eq!(
            id,
            "da824251ccc2eb3ce8a9e9994e9b0683d520a9729c3611992f8b143cc806ba19"
        );
    }

    #[test]
    fn decode_rejects_sig_unknown_and_duplicate_members() {
        let event =
            MarmotAppEvent::new("aa".repeat(32), 1, MARMOT_APP_EVENT_KIND_CHAT, vec![], "hi");
        let valid = String::from_utf8(event.encode().unwrap()).unwrap();
        assert!(valid.starts_with('{'));
        // Baseline valid event decodes.
        assert!(MarmotAppEvent::decode(valid.as_bytes()).is_ok());

        // A forbidden inner `sig` member MUST be rejected (not silently dropped).
        let with_sig = valid.replacen('{', "{\"sig\":\"deadbeef\",", 1);
        assert!(MarmotAppEvent::decode(with_sig.as_bytes()).is_err());

        // An unknown top-level member MUST be rejected.
        let with_unknown = valid.replacen('{', "{\"evil\":1,", 1);
        assert!(MarmotAppEvent::decode(with_unknown.as_bytes()).is_err());

        // A duplicate object key MUST be rejected (here a second `content`).
        let with_dup = valid.replacen('{', "{\"content\":\"x\",", 1);
        assert!(MarmotAppEvent::decode(with_dup.as_bytes()).is_err());
    }

    #[test]
    fn group_system_canonical_id_pins_every_state_change_variant() {
        let group_id = GroupId::new(vec![0x22; 32]);
        let member = MemberId::new(vec![0xbb; 32]);
        let actor = MemberId::new(vec![0xaa; 32]);
        let epoch = 3;

        let cases: [(&str, GroupStateChange, Option<&MemberId>); 8] = [
            (
                "member_added",
                GroupStateChange::MemberAdded {
                    member: member.clone(),
                },
                Some(&actor),
            ),
            (
                "member_removed",
                GroupStateChange::MemberRemoved {
                    member: member.clone(),
                },
                Some(&actor),
            ),
            (
                "member_left",
                GroupStateChange::MemberLeft {
                    member: member.clone(),
                },
                Some(&member),
            ),
            (
                "admin_added",
                GroupStateChange::AdminAdded {
                    member: member.clone(),
                },
                Some(&actor),
            ),
            (
                "admin_removed",
                GroupStateChange::AdminRemoved {
                    member: member.clone(),
                },
                Some(&actor),
            ),
            (
                "group_renamed",
                GroupStateChange::GroupRenamed {
                    name: "Team".to_owned(),
                    previous_name: None,
                },
                Some(&actor),
            ),
            (
                "group_avatar_changed",
                GroupStateChange::GroupAvatarChanged,
                Some(&actor),
            ),
            (
                "disappearing_timer_changed",
                GroupStateChange::MessageRetentionChanged {
                    old_seconds: 0,
                    new_seconds: 60,
                },
                Some(&actor),
            ),
        ];

        let expected = [
            (
                "member_added",
                "71b369c949fcb272ef975b2969b2efb426143bc70fe8e1c9c56f6c7f6cde4495",
            ),
            (
                "member_removed",
                "ec9c74bcfc1d543c9498c385c102dea2ebe55c7eaa6fc00f7f3ba6e97324b8eb",
            ),
            (
                "member_left",
                "dcc38e2561ad0a495aa40e9486d2babe7db08d1aa7d4dd45a2ffc9d9dfef6cd6",
            ),
            (
                "admin_added",
                "54cb4ff424fea5a914d07ad0df99493709cb384834631f5f0c61cf047fddf306",
            ),
            (
                "admin_removed",
                "5ce9dbac3ea01eeefd8d735ac691595f8f772e9f882fb9857c3fa28f296b2c5b",
            ),
            (
                "group_renamed",
                "f6015ee8d6088f23d679bbc3e85ce02d43af85fed350cecca3d11adf5077b883",
            ),
            (
                "group_avatar_changed",
                "db1158ef961902a3f979dc2d8cdf2aba51b1d2568b83e12820490b853188dc40",
            ),
            (
                "disappearing_timer_changed",
                "94c4a1dfc205b1cb52ec17e29d5a33a007a0769046356aaab47edc49bb909b66",
            ),
        ];

        for ((label, change, actor), (expected_label, expected_id)) in
            cases.iter().zip(expected.iter())
        {
            assert_eq!(label, expected_label);
            let id = group_system_canonical_id(&group_id, epoch, *actor, change).unwrap();
            assert_eq!(id, *expected_id, "{label}: pinned canonical id drifted");
            assert_eq!(
                group_system_canonical_id(&group_id, epoch, *actor, change).unwrap(),
                id,
                "{label}: id must be stable across calls"
            );
            let material = group_system_event_material(&group_id, epoch, *actor, change).unwrap();
            assert_eq!(
                material.message_id_hex, id,
                "{label}: material id must match"
            );
        }
    }

    #[test]
    fn group_system_event_material_carries_retention_seconds() {
        let group_id = GroupId::new(vec![0x22; 32]);
        let actor = MemberId::new(vec![0xaa; 32]);
        let material = group_system_event_material(
            &group_id,
            3,
            Some(&actor),
            &GroupStateChange::MessageRetentionChanged {
                old_seconds: 3600,
                new_seconds: 0,
            },
        )
        .unwrap();

        let event = GroupSystemEvent::parse(&material.content).unwrap();
        assert_eq!(
            event.system_type,
            GROUP_SYSTEM_TYPE_DISAPPEARING_TIMER_CHANGED
        );
        assert_eq!(
            event.data_u64(GROUP_SYSTEM_DATA_OLD_RETENTION_SECONDS),
            Some(3600)
        );
        assert_eq!(
            event.data_u64(GROUP_SYSTEM_DATA_NEW_RETENTION_SECONDS),
            Some(0)
        );
        assert_eq!(
            material.tags,
            vec![vec![
                GROUP_SYSTEM_TYPE_TAG.to_owned(),
                GROUP_SYSTEM_TYPE_DISAPPEARING_TIMER_CHANGED.to_owned(),
            ]]
        );
    }

    #[test]
    fn group_disbanded_material_requires_authenticated_actor() {
        let error = group_system_event_material(
            &GroupId::new(vec![0x22; 32]),
            3,
            None,
            &GroupStateChange::GroupDisbanded,
        )
        .unwrap_err();
        assert_eq!(error, MarmotAppEventError::MissingAuthenticatedActor);
    }

    #[test]
    fn group_system_event_material_carries_rename_old_name() {
        let group_id = GroupId::new(vec![0x22; 32]);
        let actor = MemberId::new(vec![0xaa; 32]);
        let material = group_system_event_material(
            &group_id,
            3,
            Some(&actor),
            &GroupStateChange::GroupRenamed {
                name: "Team Two".to_owned(),
                previous_name: Some("Team One".to_owned()),
            },
        )
        .unwrap();

        let event = GroupSystemEvent::parse(&material.content).unwrap();
        assert_eq!(event.system_type, GROUP_SYSTEM_TYPE_GROUP_RENAMED);
        assert_eq!(event.data_str(GROUP_SYSTEM_DATA_NAME), Some("Team Two"));
        assert_eq!(event.data_str(GROUP_SYSTEM_DATA_OLD_NAME), Some("Team One"));
    }

    #[test]
    fn group_system_event_material_projects_group_reinitialized() {
        let group_id = GroupId::new(vec![0x22; 16]);
        let new_group_id = GroupId::new(vec![0x44; 16]);
        let actor = MemberId::new(vec![0xaa; 32]);
        let missing_actor = group_system_event_material(
            &group_id,
            4,
            None,
            &GroupStateChange::GroupReinitialized {
                new_group_id: new_group_id.clone(),
                new_ciphersuite: 0x0020,
            },
        )
        .unwrap_err();
        assert_eq!(
            missing_actor,
            MarmotAppEventError::MissingAuthenticatedActor
        );

        let material = group_system_event_material(
            &group_id,
            4,
            Some(&actor),
            &GroupStateChange::GroupReinitialized {
                new_group_id: new_group_id.clone(),
                new_ciphersuite: 0x0020,
            },
        )
        .unwrap();
        let event = GroupSystemEvent::parse(&material.content).unwrap();
        assert_eq!(event.system_type, GROUP_SYSTEM_TYPE_GROUP_REINITIALIZED);
        assert_eq!(
            event.data_str(GROUP_SYSTEM_DATA_NEW_GROUP_ID),
            Some("44".repeat(16).as_str())
        );
        assert_eq!(
            event.data_u64(GROUP_SYSTEM_DATA_NEW_CIPHERSUITE),
            Some(0x0020)
        );
    }

    #[test]
    fn decode_error_display_omits_plaintext_tokens() {
        let sentinel_unknown = "sentinel_unknown_field_secret_9371";
        let sentinel_type = "sentinel_type_mismatch_secret_4821";
        let sentinel_syntax = "sentinel_syntax_secret_6192";
        let sentinel_eof = "sentinel_eof_secret_7743";
        let valid = String::from_utf8(
            MarmotAppEvent::new("aa".repeat(32), 1, MARMOT_APP_EVENT_KIND_CHAT, vec![], "hi")
                .encode()
                .unwrap(),
        )
        .unwrap();

        let unknown_field = valid.replacen('{', &format!("{{\"{sentinel_unknown}\":1,"), 1);
        let type_mismatch =
            valid.replacen("\"kind\":9", &format!("\"kind\":\"{sentinel_type}\""), 1);
        let duplicate_field = valid.replacen('{', "{\"content\":\"sentinel_dup_secret\",", 1);
        let missing_field = "{\"id\":\"00\"}";
        let syntax = format!("{{{sentinel_syntax}");
        let eof = format!("{{\"content\":\"{sentinel_eof}");

        for (payload, sentinel, expected) in [
            (
                unknown_field.as_bytes(),
                sentinel_unknown,
                MarmotAppEventJsonError::UnknownField,
            ),
            (
                type_mismatch.as_bytes(),
                sentinel_type,
                MarmotAppEventJsonError::TypeMismatch,
            ),
            (
                duplicate_field.as_bytes(),
                "sentinel_dup_secret",
                MarmotAppEventJsonError::DuplicateField,
            ),
            (
                missing_field.as_bytes(),
                "pubkey",
                MarmotAppEventJsonError::MissingField,
            ),
            (
                syntax.as_bytes(),
                sentinel_syntax,
                MarmotAppEventJsonError::Syntax,
            ),
            (eof.as_bytes(), sentinel_eof, MarmotAppEventJsonError::Eof),
        ] {
            let err = MarmotAppEvent::decode(payload).unwrap_err();
            assert_eq!(err, MarmotAppEventError::Json(expected));
            let rendered = err.to_string();
            assert_eq!(rendered, format!("marmot app event JSON: {expected}"));
            assert!(
                !rendered.contains(sentinel),
                "MarmotAppEventError::Display leaked plaintext token: {rendered}"
            );
        }

        let sys_err =
            GroupSystemEvent::parse(&format!("{{\"v\":\"{sentinel_type}\"}}")).unwrap_err();
        assert_eq!(
            sys_err,
            MarmotAppEventError::Json(MarmotAppEventJsonError::TypeMismatch)
        );
        assert!(!sys_err.to_string().contains(sentinel_type));
    }
}
