use crate::{
    EXPIRATION_TAG, GROUP_TAG, KIND_MARMOT_GROUP_MESSAGE, KIND_NIP59_GIFT_WRAP, NOSTR_SOURCE,
    NostrPeelerError, RECIPIENT_TAG,
};
use cgka_traits::WallClock;
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
use cgka_traits::types::{MemberId, MessageId};
use nostr::prelude::Event;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Nostr event shape consumed and produced at the peeler boundary.
///
/// This is intentionally a small DTO instead of a relay client type. A Nostr
/// adapter can map real SDK events into this value after subscription, and map
/// locally wrapped events back into SDK builders before signing/publishing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NostrTransportEvent {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u64,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

impl NostrTransportEvent {
    /// Convert a Nostr event into the raw transport message the engine ingests.
    ///
    /// This checks the event hash and routing shape, not the signature. Inbound
    /// callers must authenticate the event before engine admission; constructing
    /// this public DTO does not establish that trust.
    pub fn to_transport_message(&self) -> Result<TransportMessage, NostrPeelerError> {
        // #709/#351 — the resulting `TransportMessage.id` keys routing metrics,
        // telemetry, and the forensic `wire_id`, so bind it to the event hash
        // here rather than trusting the self-reported id. Signature
        // verification belongs to the ingest boundary, not group peeling.
        if !self.id.eq_ignore_ascii_case(&self.computed_id()) {
            return Err(NostrPeelerError::InvalidSignature);
        }
        let id = MessageId::new(decode_hex_exact("event id", &self.id, 32)?);
        let envelope = match self.kind {
            KIND_MARMOT_GROUP_MESSAGE => TransportEnvelope::GroupMessage {
                transport_group_id: self.kind_445_transport_group_id()?,
            },
            KIND_NIP59_GIFT_WRAP => {
                let recipient = self.single_tag_value(RECIPIENT_TAG)?;
                let recipient = MemberId::new(decode_hex_exact("recipient p tag", recipient, 32)?);
                TransportEnvelope::Welcome { recipient }
            }
            other => return Err(NostrPeelerError::UnsupportedKind(other)),
        };

        let payload =
            serde_json::to_vec(self).map_err(|e| NostrPeelerError::Malformed(e.to_string()))?;
        Ok(TransportMessage {
            id,
            payload,
            timestamp: Timestamp(self.created_at),
            // Kind 445 MUST NOT carry any tag other than h/expiration
            // (transports/nostr.md). The peeler no longer extracts `e` causal
            // dependencies — the feature was unused — so this is always empty.
            causal_deps: Vec::new(),
            source: TransportSource(NOSTR_SOURCE.into()),
            envelope,
        })
    }

    /// Validate the adopted exact kind-445 tag shape and return its Nostr
    /// routing id.
    ///
    /// A Marmot group event carries exactly one `["h", <lowercase 32-byte
    /// hex>]` tag and optionally one NIP-40
    /// `["expiration", <unsigned Unix timestamp>]` tag. No other tags or
    /// additional tag elements are permitted. Tag order is not significant.
    ///
    /// Expiration is relay-facing deletion metadata only. This validates its
    /// syntax but deliberately does not compare it to the local wall clock.
    pub(crate) fn kind_445_transport_group_id(&self) -> Result<Vec<u8>, NostrPeelerError> {
        let mut transport_group_id = None;
        let mut saw_expiration = false;

        for tag in &self.tags {
            let Some(name) = tag.first().map(String::as_str) else {
                return Err(NostrPeelerError::Malformed(
                    "kind-445 tag must contain exactly a name and value".into(),
                ));
            };
            match name {
                GROUP_TAG => {
                    if transport_group_id.is_some() {
                        return Err(NostrPeelerError::Malformed(
                            "kind-445 event must contain exactly one h tag".into(),
                        ));
                    }
                    let [_, value] = tag.as_slice() else {
                        return Err(NostrPeelerError::Malformed(
                            "kind-445 h tag must contain exactly a name and value".into(),
                        ));
                    };
                    if value.len() != 64
                        || !value
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                    {
                        return Err(NostrPeelerError::Malformed(
                            "kind-445 h tag must be 32 bytes of lowercase hex".into(),
                        ));
                    }
                    transport_group_id = Some(decode_hex_exact("kind-445 h tag", value, 32)?);
                }
                EXPIRATION_TAG => {
                    if saw_expiration {
                        return Err(NostrPeelerError::Malformed(
                            "kind-445 event must contain at most one expiration tag".into(),
                        ));
                    }
                    saw_expiration = true;
                    let [_, value] = tag.as_slice() else {
                        return Err(NostrPeelerError::Malformed(
                            "kind-445 expiration tag must contain exactly a name and value".into(),
                        ));
                    };
                    value.parse::<u64>().map_err(|_| {
                        NostrPeelerError::Malformed(
                            "kind-445 expiration tag must contain an unsigned Unix timestamp"
                                .into(),
                        )
                    })?;
                }
                _ => {
                    return Err(NostrPeelerError::Malformed(
                        "kind-445 event contains a tag other than h or expiration".into(),
                    ));
                }
            }
        }

        transport_group_id.ok_or_else(|| NostrPeelerError::MissingTag(GROUP_TAG.to_owned()))
    }

    /// Parse the Nostr DTO carried as a [`TransportMessage`] payload.
    pub fn from_transport_message(msg: &TransportMessage) -> Result<Self, NostrPeelerError> {
        serde_json::from_slice(&msg.payload).map_err(|e| NostrPeelerError::Malformed(e.to_string()))
    }

    /// Convert a signed Nostr SDK event into the boundary DTO.
    pub fn from_nostr_event(event: &Event) -> Result<Self, NostrPeelerError> {
        Ok(Self {
            id: event.id.to_hex(),
            pubkey: event.pubkey.to_hex(),
            created_at: event.created_at.as_secs(),
            kind: u64::from(event.kind.as_u16()),
            tags: event
                .tags
                .clone()
                .into_iter()
                .map(|tag| tag.to_vec())
                .collect(),
            content: event.content.clone(),
            sig: Some(event.sig.to_string()),
        })
    }

    /// Convert this DTO into a signed, verified Nostr SDK event.
    pub fn to_verified_nostr_event(&self) -> Result<Event, NostrPeelerError> {
        let Some(signature) = self.sig.as_deref() else {
            return Err(NostrPeelerError::InvalidSignature);
        };
        if decode_hex_exact("event signature", signature, 64).is_err() {
            return Err(NostrPeelerError::InvalidSignature);
        }
        let event = Event::from_json(
            serde_json::to_vec(self)
                .map_err(|e| NostrPeelerError::Malformed(format!("event JSON: {e}")))?,
        )
        .map_err(|e| NostrPeelerError::Malformed(format!("Nostr event parse: {e}")))?;
        event
            .verify()
            .map_err(|_| NostrPeelerError::InvalidSignature)?;
        Ok(event)
    }

    /// Return the first value for a Nostr tag name.
    pub fn tag_value(&self, name: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|tag| tag.first().is_some_and(|tag_name| tag_name == name))
            .and_then(|tag| tag.get(1))
            .map(String::as_str)
    }

    /// Return every value for a Nostr tag name.
    pub fn tag_values(&self, name: &str) -> Vec<&str> {
        self.tags
            .iter()
            .filter(|tag| tag.first().is_some_and(|tag_name| tag_name == name))
            .filter_map(|tag| tag.get(1))
            .map(String::as_str)
            .collect()
    }

    /// Return the value of exactly one Nostr tag.
    ///
    /// Counts tag *occurrences* (any tag whose name matches), not extracted
    /// values, so a valueless duplicate like `["p"]` next to `["p", <value>]`
    /// is still rejected instead of collapsing to a single first-match value.
    pub fn single_tag_value(&self, name: &str) -> Result<&str, NostrPeelerError> {
        let mut matches = self
            .tags
            .iter()
            .filter(|tag| tag.first().is_some_and(|tag_name| tag_name == name));
        let first = matches
            .next()
            .ok_or_else(|| NostrPeelerError::MissingTag(name.into()))?;
        if matches.next().is_some() {
            return Err(NostrPeelerError::Malformed(format!(
                "Nostr event must contain exactly one {name} tag"
            )));
        }
        first.get(1).map(String::as_str).ok_or_else(|| {
            NostrPeelerError::Malformed(format!("Nostr event {name} tag has no value"))
        })
    }

    /// NIP-01 event id (lowercase hex sha256 of the canonical serialization)
    /// computed from this event's own fields, independent of the self-reported
    /// `id` field.
    pub fn computed_id(&self) -> String {
        pre_signing_id(
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        )
    }

    /// Build an unsigned local Nostr DTO and compute its id using the clock's timestamp.
    pub fn new_unsigned(
        pubkey: String,
        kind: u64,
        tags: Vec<Vec<String>>,
        content: String,
        clock: &dyn WallClock,
    ) -> Self {
        Self::new_unsigned_at(pubkey, kind, tags, content, clock.now().0)
    }

    /// Build an unsigned DTO at an explicitly selected wall-clock timestamp.
    /// Replaceable-event lifecycle code uses this to persist and retry one
    /// exact signed event while maintaining monotonic `created_at` ordering.
    pub fn new_unsigned_at(
        pubkey: String,
        kind: u64,
        tags: Vec<Vec<String>>,
        content: String,
        created_at: u64,
    ) -> Self {
        let id = pre_signing_id(&pubkey, created_at, kind, &tags, &content);
        Self {
            id,
            pubkey,
            created_at,
            kind,
            tags,
            content,
            sig: None,
        }
    }
}

fn pre_signing_id(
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
                .map(|tag| Value::Array(tag.iter().map(|v| Value::from(v.as_str())).collect()))
                .collect(),
        ),
        Value::from(content),
    ]);
    let bytes = serde_json::to_vec(&preimage).expect("serializing Nostr event id should not fail");
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn decode_hex(label: &str, value: &str) -> Result<Vec<u8>, NostrPeelerError> {
    hex::decode(value).map_err(|e| NostrPeelerError::Malformed(format!("invalid hex {label}: {e}")))
}

pub(crate) fn decode_hex_exact(
    label: &str,
    value: &str,
    expected_len: usize,
) -> Result<Vec<u8>, NostrPeelerError> {
    let bytes = decode_hex(label, value)?;
    if bytes.len() != expected_len {
        return Err(NostrPeelerError::Malformed(format!(
            "{label} must be {expected_len} bytes, got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::nips::nip59::GiftWrapBuilder;
    use nostr::prelude::{
        EventBuilder, FinalizeEvent, FinalizeUnsignedEvent, Keys, Kind, PublicKey, Tag,
        Timestamp as NostrTimestamp,
    };

    #[test]
    fn unsigned_event_uses_clock() {
        struct FixedClock;

        impl WallClock for FixedClock {
            fn now(&self) -> Timestamp {
                Timestamp(1_700_001_234)
            }

            fn now_ms(&self) -> u64 {
                1_700_001_234_000
            }
        }

        // X-only public key for secret scalar 1.
        let pubkey =
            PublicKey::from_hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap();
        let event = NostrTransportEvent::new_unsigned(
            pubkey.to_hex(),
            0,
            vec![],
            "profile".into(),
            &FixedClock,
        );
        let expected = EventBuilder::new(Kind::Metadata, "profile")
            .custom_created_at(NostrTimestamp::from_secs(1_700_001_234))
            .finalize_unsigned(pubkey);
        assert_eq!(event.created_at, 1_700_001_234);
        assert_eq!(event.id, expected.compute_id().to_hex());
    }

    #[test]
    fn kind_445_event_maps_to_group_transport_message() {
        let mut event = NostrTransportEvent {
            id: String::new(),
            pubkey: "22".repeat(32),
            created_at: 1_700_000_000,
            kind: KIND_MARMOT_GROUP_MESSAGE,
            tags: vec![vec!["h".into(), "aa".repeat(32)]],
            content: "encrypted body".into(),
            sig: None,
        };
        event.id = event.computed_id();

        let msg = event.to_transport_message().expect("event maps");

        assert_eq!(
            msg.id.as_slice(),
            hex::decode(&event.id).unwrap().as_slice()
        );
        assert_eq!(msg.timestamp.0, 1_700_000_000);
        assert_eq!(msg.source.0, NOSTR_SOURCE);
        // The peeler does not extract `e` causal-dependency tags (kind 445 carries
        // none per transports/nostr.md).
        assert!(msg.causal_deps.is_empty());
        assert_eq!(
            msg.envelope,
            TransportEnvelope::GroupMessage {
                transport_group_id: vec![0xaa; 32],
            }
        );
        assert_eq!(
            NostrTransportEvent::from_transport_message(&msg).expect("payload parses"),
            event
        );
    }

    #[test]
    fn kind_445_exact_tag_shape_table() {
        let route = "aa".repeat(32);
        let valid = |tags: Vec<Vec<String>>| {
            let mut event = NostrTransportEvent {
                id: String::new(),
                pubkey: "22".repeat(32),
                created_at: 1_700_000_000,
                kind: KIND_MARMOT_GROUP_MESSAGE,
                tags,
                content: "encrypted body".into(),
                sig: None,
            };
            event.id = event.computed_id();
            event
        };

        for tags in [
            vec![vec!["h".into(), route.clone()]],
            vec![
                vec!["h".into(), route.clone()],
                vec!["expiration".into(), "1700000060".into()],
            ],
            // Tag order is not significant for the adopted kind-445 shape.
            vec![
                vec!["expiration".into(), "1".into()],
                vec!["h".into(), route.clone()],
            ],
        ] {
            valid(tags)
                .to_transport_message()
                .expect("valid exact kind-445 tag shape");
        }

        let malformed = [
            ("missing h", vec![]),
            (
                "duplicate h",
                vec![
                    vec!["h".into(), route.clone()],
                    vec!["h".into(), route.clone()],
                ],
            ),
            (
                "unknown tag",
                vec![
                    vec!["h".into(), route.clone()],
                    vec!["e".into(), "11".repeat(32)],
                ],
            ),
            ("empty tag", vec![vec![], vec!["h".into(), route.clone()]]),
            ("h missing value", vec![vec!["h".into()]]),
            (
                "h marker or extra value",
                vec![vec!["h".into(), route.clone(), "root".into()]],
            ),
            (
                "uppercase h encoding",
                vec![vec!["h".into(), "AA".repeat(32)]],
            ),
            ("short h encoding", vec![vec!["h".into(), "aa".repeat(31)]]),
            (
                "non-hex h encoding",
                vec![vec!["h".into(), "gg".repeat(32)]],
            ),
            (
                "duplicate expiration",
                vec![
                    vec!["h".into(), route.clone()],
                    vec!["expiration".into(), "1".into()],
                    vec!["expiration".into(), "2".into()],
                ],
            ),
            (
                "expiration missing value",
                vec![vec!["h".into(), route.clone()], vec!["expiration".into()]],
            ),
            (
                "expiration marker or extra value",
                vec![
                    vec!["h".into(), route.clone()],
                    vec!["expiration".into(), "1".into(), "relay".into()],
                ],
            ),
            (
                "invalid expiration",
                vec![
                    vec!["h".into(), route],
                    vec!["expiration".into(), "-1".into()],
                ],
            ),
            (
                "overflowing expiration",
                vec![
                    vec!["h".into(), "aa".repeat(32)],
                    vec!["expiration".into(), "18446744073709551616".into()],
                ],
            ),
        ];

        for (name, tags) in malformed {
            assert!(
                matches!(
                    valid(tags).to_transport_message(),
                    Err(NostrPeelerError::Malformed(_) | NostrPeelerError::MissingTag(_))
                ),
                "{name} should be rejected"
            );
        }
    }

    #[tokio::test]
    async fn signed_kind_1059_event_maps_to_welcome_transport_message() {
        let sender =
            Keys::parse("6b911fd37cdf5c81d4c0adb1ab7fa822ed253ab0ad9aa18d77257c88b29b718e")
                .unwrap();
        let receiver =
            Keys::parse("7b911fd37cdf5c81d4c0adb1ab7fa822ed253ab0ad9aa18d77257c88b29b718e")
                .unwrap();
        let rumor = EventBuilder::new(Kind::TextNote, "not a Marmot welcome")
            .finalize_unsigned(sender.public_key());
        let gift_wrap = GiftWrapBuilder::new(receiver.public_key(), rumor)
            .finalize(&sender)
            .unwrap();
        let event = NostrTransportEvent::from_nostr_event(&gift_wrap).unwrap();

        let msg = event.to_transport_message().expect("event maps");

        assert_eq!(
            msg.envelope,
            TransportEnvelope::Welcome {
                recipient: MemberId::new(receiver.public_key().to_bytes().to_vec()),
            }
        );
        assert_eq!(
            NostrTransportEvent::from_transport_message(&msg).expect("payload parses"),
            event
        );
    }

    #[test]
    fn kind_1059_route_mapping_defers_signature_verification_to_peeling() {
        let mut event = NostrTransportEvent {
            id: String::new(),
            pubkey: "44".repeat(32),
            created_at: 1_700_000_001,
            kind: KIND_NIP59_GIFT_WRAP,
            tags: vec![vec!["p".into(), "55".repeat(32)]],
            content: "gift wrap body".into(),
            sig: None,
        };
        event.id = event.computed_id();

        let msg = event
            .to_transport_message()
            .expect("route mapping should not verify gift-wrap signatures");

        assert_eq!(
            msg.envelope,
            TransportEnvelope::Welcome {
                recipient: MemberId::new(vec![0x55; 32]),
            }
        );
    }

    #[test]
    fn route_mapping_rejects_forged_event_id() {
        // #351 — `TransportMessage.id` keys routing/telemetry/forensics, so a
        // self-reported id that does not match the event hash fails closed.
        let event = NostrTransportEvent {
            id: "33".repeat(32),
            pubkey: "22".repeat(32),
            created_at: 1_700_000_000,
            kind: KIND_MARMOT_GROUP_MESSAGE,
            tags: vec![vec!["h".into(), "aa".repeat(32)]],
            content: "encrypted body".into(),
            sig: None,
        };
        assert_ne!(event.id, event.computed_id());

        assert!(matches!(
            event.to_transport_message(),
            Err(NostrPeelerError::InvalidSignature)
        ));
    }

    #[test]
    fn route_mapping_rejects_duplicate_recipient_tags() {
        // #336 — gift-wrap `p` extraction is strict single-tag, matching the
        // kind-445 `h` path; a multi-`p` wrap is rejected, not first-matched.
        let mut event = NostrTransportEvent {
            id: String::new(),
            pubkey: "44".repeat(32),
            created_at: 1_700_000_001,
            kind: KIND_NIP59_GIFT_WRAP,
            tags: vec![
                vec!["p".into(), "55".repeat(32)],
                vec!["p".into(), "66".repeat(32)],
            ],
            content: "gift wrap body".into(),
            sig: None,
        };
        event.id = event.computed_id();

        assert!(matches!(
            event.to_transport_message(),
            Err(NostrPeelerError::Malformed(_))
        ));
    }

    #[test]
    fn route_mapping_rejects_non_32_byte_group_route_id() {
        // The `h` tag is the hex of the 32-byte nostr_group_id
        // (spec/transports/nostr.md); a short route id must be rejected at the
        // boundary, not passed through into the transport envelope.
        let mut event = NostrTransportEvent {
            id: String::new(),
            pubkey: "22".repeat(32),
            created_at: 1_700_000_000,
            kind: KIND_MARMOT_GROUP_MESSAGE,
            tags: vec![vec!["h".into(), "aa55".into()]],
            content: "encrypted body".into(),
            sig: None,
        };
        event.id = event.computed_id();

        assert!(matches!(
            event.to_transport_message(),
            Err(NostrPeelerError::Malformed(_))
        ));
    }

    #[test]
    fn single_tag_enforcement_counts_valueless_duplicate_tags() {
        // A valueless `["p"]` next to `["p", <valid>]` must not collapse into
        // "exactly one value" — duplicate occurrences are rejected regardless
        // of whether each carries a value. Same contract for `h`.
        let mut gift_wrap = NostrTransportEvent {
            id: String::new(),
            pubkey: "44".repeat(32),
            created_at: 1_700_000_001,
            kind: KIND_NIP59_GIFT_WRAP,
            tags: vec![vec!["p".into()], vec!["p".into(), "55".repeat(32)]],
            content: "gift wrap body".into(),
            sig: None,
        };
        gift_wrap.id = gift_wrap.computed_id();
        assert!(matches!(
            gift_wrap.to_transport_message(),
            Err(NostrPeelerError::Malformed(_))
        ));

        let mut group = NostrTransportEvent {
            id: String::new(),
            pubkey: "22".repeat(32),
            created_at: 1_700_000_000,
            kind: KIND_MARMOT_GROUP_MESSAGE,
            tags: vec![vec!["h".into()], vec!["h".into(), "aa".repeat(32)]],
            content: "encrypted body".into(),
            sig: None,
        };
        group.id = group.computed_id();
        assert!(matches!(
            group.to_transport_message(),
            Err(NostrPeelerError::Malformed(_))
        ));

        // A single matching tag with no value is malformed, not missing.
        let mut valueless = NostrTransportEvent {
            id: String::new(),
            pubkey: "44".repeat(32),
            created_at: 1_700_000_001,
            kind: KIND_NIP59_GIFT_WRAP,
            tags: vec![vec!["p".into()]],
            content: "gift wrap body".into(),
            sig: None,
        };
        valueless.id = valueless.computed_id();
        assert!(matches!(
            valueless.to_transport_message(),
            Err(NostrPeelerError::Malformed(_))
        ));
    }

    #[test]
    fn computed_id_matches_sdk_signed_event_id() {
        // `to_transport_message` verifies self-reported ids against
        // `computed_id`, so the local NIP-01 id computation must agree with the
        // Nostr SDK's — including for content that needs JSON escaping.
        let content = "line\nbreak \"quote\" back\\slash tab\t unicode ✨ control \u{1}";
        let signed = EventBuilder::new(Kind::Custom(KIND_MARMOT_GROUP_MESSAGE as u16), content)
            .tags([Tag::custom("h", [hex::encode([0x99; 32])])])
            .finalize(&Keys::generate())
            .expect("sign kind-445");

        let dto = NostrTransportEvent::from_nostr_event(&signed).unwrap();

        assert_eq!(dto.id, dto.computed_id());
        assert!(dto.to_transport_message().is_ok());
    }

    #[test]
    fn kind_30443_accepts_96_hex_sha384_i_tag_while_ids_pubkeys_and_h_stay_32_bytes() {
        let sha384_ref_hex = "ab".repeat(48);
        let signed = EventBuilder::new(Kind::Custom(30443), "AQID")
            .tags([
                Tag::custom("mls_protocol_version", ["1.0"]),
                Tag::custom("d", ["slot-pq"]),
                Tag::custom("i", [sha384_ref_hex.clone()]),
                Tag::custom("mls_ciphersuite", ["0x0052"]),
            ])
            .finalize(&Keys::generate())
            .expect("sign kind-30443");
        let kp_dto = NostrTransportEvent::from_nostr_event(&signed).unwrap();
        assert_eq!(kp_dto.single_tag_value("i").unwrap(), sha384_ref_hex);
        assert!(kp_dto.to_verified_nostr_event().is_ok());

        // Event IDs, pubkeys, NIP-59 `p` tags, and kind-445 `h` tags remain exact 32-byte values.
        let mut group = NostrTransportEvent {
            id: String::new(),
            pubkey: "22".repeat(32),
            created_at: 1_700_000_002,
            kind: KIND_MARMOT_GROUP_MESSAGE,
            tags: vec![vec!["h".into(), "aa".repeat(32)]],
            content: "encrypted body".into(),
            sig: None,
        };
        group.id = group.computed_id();
        assert!(group.to_transport_message().is_ok());

        let bad_id_event = NostrTransportEvent {
            id: "11".repeat(48),
            ..group
        };
        assert!(matches!(
            bad_id_event.to_transport_message(),
            Err(NostrPeelerError::InvalidSignature)
        ));

        let mut bad_p = NostrTransportEvent {
            id: String::new(),
            pubkey: "44".repeat(32),
            created_at: 1_700_000_001,
            kind: KIND_NIP59_GIFT_WRAP,
            tags: vec![vec!["p".into(), "55".repeat(48)]],
            content: "gift wrap".into(),
            sig: None,
        };
        bad_p.id = bad_p.computed_id();
        assert!(matches!(
            bad_p.to_transport_message(),
            Err(NostrPeelerError::Malformed(_))
        ));

        let mut bad_h = NostrTransportEvent {
            id: String::new(),
            pubkey: "22".repeat(32),
            created_at: 1_700_000_002,
            kind: KIND_MARMOT_GROUP_MESSAGE,
            tags: vec![vec!["h".into(), "aa".repeat(48)]],
            content: "encrypted body".into(),
            sig: None,
        };
        bad_h.id = bad_h.computed_id();
        assert!(matches!(
            bad_h.to_transport_message(),
            Err(NostrPeelerError::Malformed(_))
        ));
    }
}
