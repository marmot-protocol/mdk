//! FFI surface for the shared Nostr reference decoder (mdk#2362).
//!
//! The decoder lives in `nostr-directory` and reaches this crate through
//! `marmot-app`'s re-exports; its bounded error surfaces as the typed
//! [`ReferenceDecodeErrorFfi`] the export returns directly.

use marmot_app::{DecodedReference, ReferenceContext, ReferenceDecodeError, ReferenceTarget};

/// The surface a reference arrives on. Gates which families decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ReferenceContextFfi {
    /// Account-id resolution: bare hex keys, plus `npub` and `nprofile`,
    /// each of those bare or `nostr:`-wrapped. A `nostr:`-wrapped hex token
    /// is `Malformed` — hex crosses bare only here — as is every other
    /// family.
    Identity,
    /// Public-event preview resolution: bare or `nostr:`-wrapped hex event
    /// ids, `note`, `nevent` and `naddr`. Identity families are
    /// `UnsupportedFamily`.
    Event,
    /// Message-prose resolution: an explicit reference only — `npub`,
    /// `nprofile`, `note`, `nevent` or `naddr`, optionally `nostr:`-wrapped.
    /// Hex is ambiguous in prose (a bare 32 bytes is both an event id
    /// and a public key), so bare or wrapped it stays `Malformed`.
    Prose,
}

// A new FFI context variant fails this build until mirrored here, by design
// (exhaustive match). Domain-side `ReferenceContext` variants are additive in
// the shared decoder and stay unreachable through this binding until an FFI
// mirror is added — this direction is the only context conversion.
impl From<ReferenceContextFfi> for ReferenceContext {
    fn from(value: ReferenceContextFfi) -> Self {
        match value {
            ReferenceContextFfi::Identity => Self::Identity,
            ReferenceContextFfi::Event => Self::Event,
            ReferenceContextFfi::Prose => Self::Prose,
        }
    }
}

/// The target a reference resolves to. Keys and event ids cross the boundary
/// as lowercase hex; a coordinate carries the kind as its integer value.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ReferenceTargetFfi {
    /// The public key an `npub`/`nprofile` names, lowercase hex.
    Identity { public_key_hex: String },
    /// The event id a bare hex id, `note` or `nevent` names, lowercase hex.
    Event { event_id_hex: String },
    /// The `(kind, author, d)` coordinate an `naddr` names.
    Coordinate {
        kind: u16,
        author_hex: String,
        d: String,
    },
}

impl From<ReferenceTarget> for ReferenceTargetFfi {
    fn from(value: ReferenceTarget) -> Self {
        match value {
            ReferenceTarget::Identity(key) => Self::Identity {
                public_key_hex: key.to_hex(),
            },
            ReferenceTarget::Event(id) => Self::Event {
                event_id_hex: id.to_hex(),
            },
            ReferenceTarget::Coordinate(coordinate) => Self::Coordinate {
                kind: coordinate.kind.as_u16(),
                author_hex: coordinate.public_key.to_hex(),
                d: coordinate.identifier,
            },
        }
    }
}

/// A decoded reference: its target plus the untrusted hints that traveled
/// with it — the relay URLs, and for an `nevent` also its author and kind.
/// Hints are query inputs only; they never decide identity.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DecodedReferenceFfi {
    /// What the reference resolves to.
    pub target: ReferenceTargetFfi,
    /// Relay URLs carried by the reference, in encoded order.
    pub relay_hints: Vec<String>,
    /// The `nevent` author, lowercase hex, when the reference carried one.
    /// Query input only: never part of the canonical target.
    pub author_hint: Option<String>,
    /// The `nevent` kind, when the reference carried one. Query input only:
    /// never part of the canonical target.
    pub kind_hint: Option<u16>,
}

impl From<DecodedReference> for DecodedReferenceFfi {
    fn from(value: DecodedReference) -> Self {
        Self {
            target: value.target.into(),
            relay_hints: value
                .relay_hints
                .iter()
                .map(|relay| relay.to_string())
                .collect(),
            author_hint: value.author_hint.map(|author| author.to_hex()),
            kind_hint: value.kind_hint.map(|kind| kind.as_u16()),
        }
    }
}

/// Bounded decode failure, mirroring the shared decoder. Carries no input
/// echo and no position data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum ReferenceDecodeErrorFfi {
    /// Empty input, a length over the context's budget, or a token that does
    /// not parse as any reference shape the context could accept.
    #[error("malformed reference")]
    Malformed,
    /// A well-formed reference whose family this context does not accept.
    #[error("unsupported reference family for this context")]
    UnsupportedFamily,
    /// A secret-key reference (`nsec`). Never resolved on any context.
    #[error("secret-key references are never resolved")]
    SecretRejected,
}

// A new domain reason fails this build until mirrored here, by design.
impl From<ReferenceDecodeError> for ReferenceDecodeErrorFfi {
    fn from(value: ReferenceDecodeError) -> Self {
        match value {
            ReferenceDecodeError::Malformed => Self::Malformed,
            ReferenceDecodeError::UnsupportedFamily => Self::UnsupportedFamily,
            ReferenceDecodeError::SecretRejected => Self::SecretRejected,
        }
    }
}

#[cfg(test)]
mod tests {
    use nostr::nips::nip01::Coordinate;
    use nostr::prelude::{EventId, Kind, PublicKey, RelayUrl};

    use super::*;

    const ACCOUNT_ID_HEX: &str = "3bf0c63fcb93463435af6a2e9c8d6b7d8f3f3f3c8e7e7e7e7e7e7e7e7e7e7e7e";
    // One valid hex event id distinct from the account id above.
    const EVENT_ID_HEX: &str = "0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f";

    #[test]
    fn decoded_reference_targets_carry_lowercase_hex() {
        let key = PublicKey::from_hex(ACCOUNT_ID_HEX).unwrap();
        let event_id = EventId::from_hex(EVENT_ID_HEX).unwrap();
        let coordinate = Coordinate {
            kind: Kind::Custom(30078),
            public_key: key,
            identifier: "pack-1".to_owned(),
        };

        for (domain, expected) in [
            (
                ReferenceTarget::Identity(key),
                ReferenceTargetFfi::Identity {
                    public_key_hex: ACCOUNT_ID_HEX.to_owned(),
                },
            ),
            (
                ReferenceTarget::Event(event_id),
                ReferenceTargetFfi::Event {
                    event_id_hex: EVENT_ID_HEX.to_owned(),
                },
            ),
            (
                ReferenceTarget::Coordinate(coordinate),
                ReferenceTargetFfi::Coordinate {
                    kind: 30078,
                    author_hex: ACCOUNT_ID_HEX.to_owned(),
                    d: "pack-1".to_owned(),
                },
            ),
        ] {
            let decoded = DecodedReferenceFfi::from(DecodedReference {
                target: domain,
                relay_hints: Vec::new(),
                author_hint: None,
                kind_hint: None,
            });
            assert_eq!(decoded.target, expected);
            assert!(
                decoded.relay_hints.is_empty()
                    && decoded.author_hint.is_none()
                    && decoded.kind_hint.is_none(),
            );
        }
    }

    #[test]
    fn decoded_reference_hints_survive_the_conversion() {
        let key = PublicKey::from_hex(ACCOUNT_ID_HEX).unwrap();
        let relays = vec![
            RelayUrl::parse("wss://relay.a.example").unwrap(),
            RelayUrl::parse("wss://relay.b.example").unwrap(),
        ];

        let decoded = DecodedReferenceFfi::from(DecodedReference {
            target: ReferenceTarget::Event(EventId::from_hex(EVENT_ID_HEX).unwrap()),
            relay_hints: relays.clone(),
            author_hint: Some(key),
            kind_hint: Some(Kind::TextNote),
        });
        assert_eq!(
            decoded.relay_hints,
            relays.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "relay URLs cross the boundary in encoded order"
        );
        assert_eq!(
            decoded.author_hint.as_deref(),
            Some(ACCOUNT_ID_HEX),
            "the nevent author crosses the boundary as lowercase hex"
        );
        assert_eq!(decoded.kind_hint, Some(Kind::TextNote.as_u16()));
    }
}
