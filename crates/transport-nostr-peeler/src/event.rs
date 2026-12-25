use crate::{
    EXPIRATION_TAG, GROUP_TAG, KIND_MARMOT_GROUP_MESSAGE, KIND_NIP59_GIFT_WRAP, NOSTR_SOURCE,
    NostrPeelerError, RECIPIENT_TAG,
};
use cgka_traits::WallClock;
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
use cgka_traits::types::{MemberId, MessageId};
use nostr::prelude::{Event, EventId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::io::Write as _;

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

/// One version of a replaceable event. Of several, the greatest is the one
/// relays keep (NIP-01): the latest and, among equally late ones, the one with
/// the lowest id.
///
/// `Id` is an [`EventId`] or its lowercase hex, which sort alike.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EventVersion<Id>(u64, Reverse<Id>);

impl<Id> EventVersion<Id> {
    pub fn new(created_at: u64, id: Id) -> Self {
        Self(created_at, Reverse(id))
    }
}

impl From<&Event> for EventVersion<EventId> {
    fn from(event: &Event) -> Self {
        Self::new(event.created_at.as_secs(), event.id)
    }
}

impl NostrTransportEvent {
    /// Where this event stands among the versions of a replaceable event.
    pub fn version(&self) -> EventVersion<&str> {
        EventVersion::new(self.created_at, &self.id)
    }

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
        let id_bytes =
            decode_hex_array::<32>(&self.id).map_err(|_| NostrPeelerError::InvalidSignature)?;
        if id_bytes != self.computed_id_bytes() {
            return Err(NostrPeelerError::InvalidSignature);
        }
        let id = MessageId::new(id_bytes.to_vec());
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
                .iter()
                .map(|tag| tag.as_slice().to_vec())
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
        if decode_hex_array::<64>(signature).is_err() {
            return Err(NostrPeelerError::InvalidSignature);
        }
        // The SDK can discard extra hex digits when decoding into a 32-byte field.
        for (name, value) in [("id", &self.id), ("pubkey", &self.pubkey)] {
            if value.len() != 64 {
                return Err(NostrPeelerError::Malformed(format!(
                    "event {name} must be 64 hex digits"
                )));
            }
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
        hex::encode(self.computed_id_bytes())
    }

    /// Raw 32-byte NIP-01 event id computed by streaming the canonical JSON
    /// preimage directly into SHA-256 without intermediate DOM or buffer
    /// allocations.
    pub(crate) fn computed_id_bytes(&self) -> [u8; 32] {
        pre_signing_id_bytes(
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
        let id = hex::encode(pre_signing_id_bytes(
            &pubkey, created_at, kind, &tags, &content,
        ));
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

struct Sha256Writer(Sha256);

impl std::io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn pre_signing_id_bytes(
    pubkey: &str,
    created_at: u64,
    kind: u64,
    tags: &[Vec<String>],
    content: &str,
) -> [u8; 32] {
    let mut writer = Sha256Writer(Sha256::new());
    serde_json::to_writer(&mut writer, &(0u8, pubkey, created_at, kind, tags, content))
        .expect("serializing Nostr event id should not fail");
    let _ = writer.flush();
    writer.0.finalize().into()
}

pub(crate) fn decode_hex_array<const N: usize>(value: &str) -> Result<[u8; N], hex::FromHexError> {
    let mut bytes = [0u8; N];
    hex::decode_to_slice(value, &mut bytes)?;
    Ok(bytes)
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
    fn the_greatest_event_version_is_the_one_relays_keep() {
        let keys = Keys::generate();
        let event = |created_at, content| {
            EventBuilder::new(Kind::Metadata, content)
                .custom_created_at(NostrTimestamp::from_secs(created_at))
                .finalize(&keys)
                .unwrap()
        };
        let mut tied = [event(2, "a"), event(2, "b")];
        tied.sort_by_key(|event| event.id.to_hex());
        let [kept, higher_id] = tied;
        for replaced in [higher_id, event(1, "earlier")] {
            assert!(EventVersion::from(&kept) > EventVersion::from(&replaced));
            let [kept, replaced] = [&kept, &replaced]
                .map(|event| NostrTransportEvent::from_nostr_event(event).unwrap());
            assert!(kept.version() > replaced.version());
        }
    }

    fn group_event(created_at: u64, tags: Vec<Vec<String>>) -> NostrTransportEvent {
        NostrTransportEvent::new_unsigned_at(
            "22".repeat(32),
            KIND_MARMOT_GROUP_MESSAGE,
            tags,
            "encrypted body".into(),
            created_at,
        )
    }

    fn gift_wrap_event(tags: Vec<Vec<String>>) -> NostrTransportEvent {
        NostrTransportEvent::new_unsigned_at(
            "44".repeat(32),
            KIND_NIP59_GIFT_WRAP,
            tags,
            "gift wrap body".into(),
            1_700_000_001,
        )
    }

    #[test]
    fn kind_445_event_maps_to_group_transport_message() {
        let event = group_event(1_700_000_000, vec![vec!["h".into(), "aa".repeat(32)]]);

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
        let valid = |tags| group_event(1_700_000_000, tags);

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
        let event = gift_wrap_event(vec![vec!["p".into(), "55".repeat(32)]]);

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
        let mut event = group_event(1_700_000_000, vec![vec!["h".into(), "aa".repeat(32)]]);
        event.id = "33".repeat(32);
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
        let event = gift_wrap_event(vec![
            vec!["p".into(), "55".repeat(32)],
            vec!["p".into(), "66".repeat(32)],
        ]);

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
        let event = group_event(1_700_000_000, vec![vec!["h".into(), "aa55".into()]]);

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
        let gift_wrap = gift_wrap_event(vec![vec!["p".into()], vec!["p".into(), "55".repeat(32)]]);
        assert!(matches!(
            gift_wrap.to_transport_message(),
            Err(NostrPeelerError::Malformed(_))
        ));

        let group = group_event(
            1_700_000_000,
            vec![vec!["h".into()], vec!["h".into(), "aa".repeat(32)]],
        );
        assert!(matches!(
            group.to_transport_message(),
            Err(NostrPeelerError::Malformed(_))
        ));

        // A single matching tag with no value is malformed, not missing.
        let valueless = gift_wrap_event(vec![vec!["p".into()]]);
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
        assert_eq!(dto.computed_id_bytes(), *signed.id.as_bytes());
        assert!(dto.to_transport_message().is_ok());

        // Uppercase hex id still matches case-insensitively without allocating a
        // computed hex string.
        let mut upper = dto;
        upper.id = upper.id.to_ascii_uppercase();
        assert!(upper.to_transport_message().is_ok());
    }

    #[test]
    fn kind_30443_accepts_96_hex_sha384_i_tag_while_ids_pubkeys_and_h_stay_32_bytes() {
        let sha384_ref_hex = "ab".repeat(48);
        let signed = EventBuilder::new(Kind::Custom(30443), "AQID")
            .tags([
                Tag::custom("mls_protocol_version", ["1.0"]),
                Tag::custom("d", ["slot-pq"]),
                Tag::custom("i", [sha384_ref_hex.clone()]),
                Tag::custom("mls_ciphersuite", ["0x0020"]),
            ])
            .finalize(&Keys::generate())
            .expect("sign kind-30443");
        let kp_dto = NostrTransportEvent::from_nostr_event(&signed).unwrap();
        assert_eq!(kp_dto.single_tag_value("i").unwrap(), sha384_ref_hex);
        assert_eq!(kp_dto.to_verified_nostr_event().unwrap(), signed);
        assert_eq!(kp_dto.pubkey.len(), 64);
        assert_eq!(kp_dto.id.len(), 64);
        for bytes in [48, 31, 33] {
            let mut bad_key = kp_dto.clone();
            bad_key.pubkey = "44".repeat(bytes);
            let mut bad_id = kp_dto.clone();
            bad_id.id = "11".repeat(bytes);
            let errors = [bad_key, bad_id].map(|dto| dto.to_verified_nostr_event().unwrap_err());
            assert!(
                matches!(&errors,
                    [NostrPeelerError::Malformed(key), NostrPeelerError::Malformed(id)]
                    if key == "event pubkey must be 64 hex digits" && id == "event id must be 64 hex digits"
                ),
                "{bytes}-byte fields: {errors:?}"
            );
        }

        let group = group_event(1_700_000_002, vec![vec!["h".into(), "aa".repeat(32)]]);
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
            Err(NostrPeelerError::Malformed(reason)) if reason == "recipient p tag must be 32 bytes, got 48"
        ));

        let bad_h = group_event(1_700_000_002, vec![vec!["h".into(), "aa".repeat(48)]]);
        assert!(matches!(
            bad_h.to_transport_message(),
            Err(NostrPeelerError::Malformed(reason)) if reason == "kind-445 h tag must be 32 bytes of lowercase hex"
        ));
    }
}
