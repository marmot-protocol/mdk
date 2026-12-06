//! Decoding Nostr reference tokens into typed targets (mdk#2362).
use crate::conversions::{DecodedReferenceFfi, ReferenceContextFfi, ReferenceDecodeErrorFfi};

/// Decode one Nostr reference token for one context. `ReferenceContextFfi`
/// documents the accepted families and the bounded failure per context.
#[uniffi::export]
pub fn decode_reference(
    reference: String,
    context: ReferenceContextFfi,
) -> Result<DecodedReferenceFfi, ReferenceDecodeErrorFfi> {
    Ok(marmot_app::decode_reference(&reference, context.into())?.into())
}

#[cfg(test)]
mod tests {
    use nostr::nips::nip01::Coordinate;
    use nostr::nips::nip19::{Nip19Event, Nip19Profile, ToBech32};
    use nostr::prelude::{EventId, Keys, Kind, PublicKey, RelayUrl};

    use super::*;
    use crate::conversions::ReferenceTargetFfi;

    const ACCOUNT_ID_HEX: &str = "3bf0c63fcb93463435af6a2e9c8d6b7d8f3f3f3c8e7e7e7e7e7e7e7e7e7e7e7e";
    // A distinct 32-byte hex id: bare, it is both a public key and an event
    // id, which is exactly the ambiguity the prose context must reject.
    const EVENT_ID_HEX: &str = "0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f";
    const PACK_KIND: u16 = 30078;

    fn account_key() -> PublicKey {
        PublicKey::from_hex(ACCOUNT_ID_HEX).unwrap()
    }

    fn npub() -> String {
        account_key().to_bech32().unwrap()
    }

    fn nprofile(relays: &[RelayUrl]) -> String {
        Nip19Profile::new(account_key(), relays.iter().cloned())
            .to_bech32()
            .unwrap()
    }

    fn note() -> String {
        EventId::from_hex(EVENT_ID_HEX)
            .unwrap()
            .to_bech32()
            .unwrap()
    }

    fn nevent() -> String {
        Nip19Event::new(EventId::from_hex(EVENT_ID_HEX).unwrap())
            .author(account_key())
            .kind(Kind::TextNote)
            .relays([RelayUrl::parse("wss://relay.example").unwrap()])
            .to_bech32()
            .unwrap()
    }

    fn naddr() -> String {
        Coordinate {
            kind: Kind::Custom(PACK_KIND),
            public_key: account_key(),
            identifier: "pack-1".to_owned(),
        }
        .to_bech32()
        .unwrap()
    }

    fn nsec() -> String {
        Keys::generate().secret_key().to_bech32().unwrap()
    }

    fn expected_coordinate() -> ReferenceTargetFfi {
        ReferenceTargetFfi::Coordinate {
            kind: PACK_KIND,
            author_hex: ACCOUNT_ID_HEX.to_owned(),
            d: "pack-1".to_owned(),
        }
    }

    fn decode_failure_reason(
        reference: &str,
        context: ReferenceContextFfi,
    ) -> ReferenceDecodeErrorFfi {
        decode_reference(reference.to_owned(), context)
            .expect_err("bounded reference-decode reason expected")
    }

    #[test]
    fn identity_context_decodes_hex_npub_and_nprofile_with_hints() {
        // Bare hex is an identity family: the same 32 bytes an event context
        // reads as an event id, the identity context reads as a public key.
        let decoded =
            decode_reference(ACCOUNT_ID_HEX.to_owned(), ReferenceContextFfi::Identity).unwrap();
        assert_eq!(
            decoded.target,
            ReferenceTargetFfi::Identity {
                public_key_hex: ACCOUNT_ID_HEX.to_owned()
            }
        );
        assert!(
            decoded.relay_hints.is_empty()
                && decoded.author_hint.is_none()
                && decoded.kind_hint.is_none()
        );

        let npub = npub();
        for reference in [npub.clone(), format!("nostr:{npub}")] {
            let decoded = decode_reference(reference.clone(), ReferenceContextFfi::Identity)
                .unwrap_or_else(|_| panic!("{reference} should decode"));
            assert_eq!(
                decoded.target,
                ReferenceTargetFfi::Identity {
                    public_key_hex: ACCOUNT_ID_HEX.to_owned()
                },
                "{reference}"
            );
        }

        // The #2980 review rounds pinned nprofile relay-hint preservation and
        // case-insensitive nprofile handling: every spelling keeps the hints.
        let relays = vec![
            RelayUrl::parse("wss://relay.a.example").unwrap(),
            RelayUrl::parse("wss://relay.b.example").unwrap(),
        ];
        let expected_hints: Vec<String> = relays.iter().map(|relay| relay.to_string()).collect();
        let profile = nprofile(&relays);
        for reference in [
            profile.clone(),
            format!("nostr:{profile}"),
            profile.to_ascii_uppercase(),
            format!("nostr:{}", profile.to_ascii_uppercase()),
        ] {
            let decoded = decode_reference(reference.clone(), ReferenceContextFfi::Identity)
                .unwrap_or_else(|_| panic!("{reference} should decode"));
            assert_eq!(
                decoded.target,
                ReferenceTargetFfi::Identity {
                    public_key_hex: ACCOUNT_ID_HEX.to_owned()
                },
                "{reference}"
            );
            assert_eq!(decoded.relay_hints, expected_hints, "{reference}");
            assert!(
                decoded.author_hint.is_none() && decoded.kind_hint.is_none(),
                "{reference}"
            );
        }

        // Non-identity families fold into Malformed for identity.
        assert_eq!(
            decode_failure_reason(&note(), ReferenceContextFfi::Identity),
            ReferenceDecodeErrorFfi::Malformed
        );

        // A `nostr:`-wrapped hex token is not an identity spelling: the key
        // parser reads bare hex only, and the nprofile fallback behind it
        // requires bech32 after stripping the prefix. Pinned because the
        // docs promise it (the account parser itself is out of scope here).
        assert_eq!(
            decode_failure_reason(
                &format!("nostr:{EVENT_ID_HEX}"),
                ReferenceContextFfi::Identity
            ),
            ReferenceDecodeErrorFfi::Malformed
        );
    }

    #[test]
    fn event_context_decodes_hex_note_nevent_and_naddr() {
        for reference in [EVENT_ID_HEX.to_owned(), note(), format!("nostr:{}", note())] {
            let decoded = decode_reference(reference.clone(), ReferenceContextFfi::Event)
                .unwrap_or_else(|_| panic!("{reference} should decode"));
            assert_eq!(
                decoded.target,
                ReferenceTargetFfi::Event {
                    event_id_hex: EVENT_ID_HEX.to_owned()
                },
                "{reference}"
            );
            assert!(
                decoded.relay_hints.is_empty()
                    && decoded.author_hint.is_none()
                    && decoded.kind_hint.is_none(),
                "{reference}"
            );
        }

        // An nevent's author, kind and relay TLVs travel into the decoded
        // record in every form; downstream adapters may ignore the hints,
        // the binding may not drop them.
        let relay = RelayUrl::parse("wss://relay.example").unwrap();
        let nevent_ref = nevent();
        for reference in [nevent_ref.clone(), format!("nostr:{nevent_ref}")] {
            let decoded = decode_reference(reference.clone(), ReferenceContextFfi::Event)
                .unwrap_or_else(|_| panic!("{reference} should decode"));
            assert_eq!(
                decoded.target,
                ReferenceTargetFfi::Event {
                    event_id_hex: EVENT_ID_HEX.to_owned()
                },
                "{reference}"
            );
            assert_eq!(decoded.relay_hints, vec![relay.to_string()], "{reference}");
            assert_eq!(
                decoded.author_hint.as_deref(),
                Some(ACCOUNT_ID_HEX),
                "{reference}"
            );
            assert_eq!(
                decoded.kind_hint,
                Some(Kind::TextNote.as_u16()),
                "{reference}"
            );
        }

        let naddr_ref = naddr();
        for reference in [naddr_ref.clone(), format!("nostr:{naddr_ref}")] {
            let decoded = decode_reference(reference.clone(), ReferenceContextFfi::Event)
                .unwrap_or_else(|_| panic!("{reference} should decode"));
            assert_eq!(decoded.target, expected_coordinate(), "{reference}");
        }

        // Identity families are unsupported for events.
        assert_eq!(
            decode_failure_reason(&npub(), ReferenceContextFfi::Event),
            ReferenceDecodeErrorFfi::UnsupportedFamily
        );
        assert_eq!(
            decode_failure_reason(&nprofile(&[]), ReferenceContextFfi::Event),
            ReferenceDecodeErrorFfi::UnsupportedFamily
        );
    }

    #[test]
    fn prose_context_accepts_explicit_families_and_rejects_bare_hex() {
        let profile = nprofile(&[]);
        for reference in [npub(), profile, note(), nevent(), naddr()] {
            for token in [reference.clone(), format!("nostr:{reference}")] {
                assert!(
                    decode_reference(token.clone(), ReferenceContextFfi::Prose).is_ok(),
                    "{token} should decode"
                );
            }
        }
        // Bare hex is ambiguous in prose: a bare 32 bytes is both an event id
        // and a public key, so every spelling stays malformed.
        for hex in [ACCOUNT_ID_HEX, EVENT_ID_HEX] {
            assert_eq!(
                decode_failure_reason(hex, ReferenceContextFfi::Prose),
                ReferenceDecodeErrorFfi::Malformed
            );
            assert_eq!(
                decode_failure_reason(&format!("nostr:{hex}"), ReferenceContextFfi::Prose),
                ReferenceDecodeErrorFfi::Malformed
            );
        }
    }

    #[test]
    fn secret_references_are_never_resolved_on_any_context() {
        let nsec = nsec();
        // The identity context speaks only hex/npub/nprofile, so an nsec is
        // malformed there; the event and prose contexts decode far enough to
        // name the secret under its own reason.
        assert_eq!(
            decode_failure_reason(&nsec, ReferenceContextFfi::Identity),
            ReferenceDecodeErrorFfi::Malformed
        );
        for context in [ReferenceContextFfi::Event, ReferenceContextFfi::Prose] {
            assert_eq!(
                decode_failure_reason(&nsec, context),
                ReferenceDecodeErrorFfi::SecretRejected
            );
        }
    }

    #[test]
    fn bounded_failures_stay_reasons_and_never_echo_the_input() {
        let nsec = nsec();
        for (reference, context, expected) in [
            (
                "not-a-reference".to_owned(),
                ReferenceContextFfi::Identity,
                ReferenceDecodeErrorFfi::Malformed,
            ),
            (
                String::new(),
                ReferenceContextFfi::Event,
                ReferenceDecodeErrorFfi::Malformed,
            ),
            (
                String::new(),
                ReferenceContextFfi::Prose,
                ReferenceDecodeErrorFfi::Malformed,
            ),
            (
                ACCOUNT_ID_HEX.to_owned(),
                ReferenceContextFfi::Prose,
                ReferenceDecodeErrorFfi::Malformed,
            ),
            (
                npub(),
                ReferenceContextFfi::Event,
                ReferenceDecodeErrorFfi::UnsupportedFamily,
            ),
            (
                nsec.clone(),
                ReferenceContextFfi::Event,
                ReferenceDecodeErrorFfi::SecretRejected,
            ),
        ] {
            let failure = decode_reference(reference.clone(), context)
                .expect_err("every row above must fail");
            assert_eq!(failure, expected, "{reference} under {context:?}");
            // The failure is a fixed bounded label per reason: the message
            // cannot name the reference material it rejected, so even an
            // `nsec` never re-enters an error.
            if !reference.is_empty() {
                assert!(
                    !failure.to_string().contains(reference.as_str()),
                    "bounded errors never echo input: {failure}"
                );
            }
        }
    }
}
