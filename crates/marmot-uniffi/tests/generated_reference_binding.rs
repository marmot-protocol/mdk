//! The `decode_reference` export through the generated binding path.
//!
//! The parser-matrix tests call the Rust fn directly, so they cannot catch
//! broken target or error conversion in the generated binding. This smoke
//! drives the export the way the scaffolding (and through it the generated
//! Swift/Kotlin bindings) does: it calls the
//! `uniffi_marmot_uniffi_fn_func_decode_reference` C-ABI symbol with lowered
//! arguments, reads the `RustCallStatus`, and lifts the record or the typed
//! error with the same `Lift`/`Lower` impls the binding generator relies on.
//! The call is pure, so the test is offline: no relay, account, client or
//! host toolchain.

use marmot_uniffi::conversions::{
    DecodedReferenceFfi, ReferenceContextFfi, ReferenceDecodeErrorFfi, ReferenceTargetFfi,
};
use uniffi::{Lift, Lower, RustBuffer, RustCallStatus, RustCallStatusCode};

const ACCOUNT_ID_HEX: &str = "3bf0c63fcb93463435af6a2e9c8d6b7d8f3f3f3c8e7e7e7e7e7e7e7e7e7e7e7e";
const EVENT_ID_HEX: &str = "0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f";

// The C-ABI scaffolding symbol for the free export (`uniffi_meta` names it
// from the crate's module path). The test binary links `marmot-uniffi`, so
// the declaration resolves against the same code the shared library ships.
// (A `///` here is an unused doc comment: rustdoc does not render extern
// blocks.)
unsafe extern "C" {
    fn uniffi_marmot_uniffi_fn_func_decode_reference(
        reference: RustBuffer,
        context: RustBuffer,
        call_status: *mut RustCallStatus,
    ) -> RustBuffer;
}

/// Lower the arguments, make the call, lift the result or the typed error —
/// exactly the round trip the generated host-language bindings perform.
fn decode(
    reference: &str,
    context: ReferenceContextFfi,
) -> Result<DecodedReferenceFfi, ReferenceDecodeErrorFfi> {
    let reference = <String as Lower<marmot_uniffi::UniFfiTag>>::lower(reference.to_owned());
    let context =
        <ReferenceContextFfi as Lower<marmot_uniffi::UniFfiTag>>::lower_into_rust_buffer(context);
    let mut status = RustCallStatus::default();
    let returned =
        unsafe { uniffi_marmot_uniffi_fn_func_decode_reference(reference, context, &mut status) };
    match status.code {
        RustCallStatusCode::Success => Ok(<DecodedReferenceFfi as Lift<
            marmot_uniffi::UniFfiTag,
        >>::try_lift(returned)
        .expect("the success buffer always lifts for these test rows")),
        RustCallStatusCode::Error => {
            // The error buffer is ours to free; try_lift consumes it.
            let error = unsafe { std::mem::ManuallyDrop::take(&mut status.error_buf) };
            Err(
                <ReferenceDecodeErrorFfi as Lift<marmot_uniffi::UniFfiTag>>::try_lift(error)
                    .expect("the bounded-reason buffer always lifts"),
            )
        }
        code => panic!("unexpected scaffolding status: {code:?}"),
    }
}

#[test]
fn generated_binding_decodes_prose_references_and_reports_typed_failures() {
    use nostr::nips::nip19::{Nip19Event, ToBech32};
    use nostr::prelude::{EventId, Kind, PublicKey, RelayUrl};

    let author = PublicKey::from_hex(ACCOUNT_ID_HEX).unwrap();
    let event_id = EventId::from_hex(EVENT_ID_HEX).unwrap();
    let relay = RelayUrl::parse("wss://relay.example").unwrap();
    let note = event_id.to_bech32().unwrap();
    let nevent = Nip19Event::new(event_id)
        .author(author)
        .kind(Kind::TextNote)
        .relays([relay.clone()])
        .to_bech32()
        .unwrap();

    // A `note` and an `nevent` for the same event id decode to the same
    // target through the generated binding.
    let from_note = decode(&note, ReferenceContextFfi::Prose).expect("note should decode");
    let from_nevent = decode(&nevent, ReferenceContextFfi::Prose).expect("nevent should decode");
    assert_eq!(
        from_note.target, from_nevent.target,
        "same event id, same lifted target"
    );
    assert_eq!(
        from_note.target,
        ReferenceTargetFfi::Event {
            event_id_hex: EVENT_ID_HEX.to_owned(),
        },
        "the target crosses as lowercase hex"
    );

    // The `nevent` keeps its relay, author and kind hints through the
    // conversion: the binding may not drop them.
    assert_eq!(from_nevent.relay_hints, vec![relay.to_string()]);
    assert_eq!(from_nevent.author_hint.as_deref(), Some(ACCOUNT_ID_HEX));
    assert_eq!(from_nevent.kind_hint, Some(Kind::TextNote.as_u16()));
    assert!(
        from_note.author_hint.is_none()
            && from_note.kind_hint.is_none()
            && from_note.relay_hints.is_empty(),
        "a bare note carries no hints"
    );

    // Bare hex is ambiguous in prose and fails as the typed Malformed
    // reason — the error conversion crosses the same boundary.
    for hex in [ACCOUNT_ID_HEX, EVENT_ID_HEX] {
        assert_eq!(
            decode(hex, ReferenceContextFfi::Prose),
            Err(ReferenceDecodeErrorFfi::Malformed),
            "{hex} must fail as a typed Malformed through the binding"
        );
    }
}

/// The uniffi surface is lossless where the C ABI refuses: an `naddr`
/// whose identifier carries a U+0000 decodes with those bytes intact, so
/// a host language sees the coordinate the encoder named. (The C mirror
/// rejects the same token as `MARMOT_STATUS_REFERENCE_UNREPRESENTABLE`
/// instead of stripping bytes — see marmot-c.)
#[test]
fn generated_binding_keeps_nul_bytes_in_coordinate_identifiers() {
    use nostr::nips::nip01::Coordinate;
    use nostr::nips::nip19::{Nip19Coordinate, ToBech32};
    use nostr::prelude::{Kind, PublicKey, RelayUrl};

    let author = PublicKey::from_hex(ACCOUNT_ID_HEX).unwrap();
    let coordinate = Coordinate {
        kind: Kind::Custom(30078),
        public_key: author,
        identifier: "pack\u{0}-1".to_owned(),
    };
    let relay = RelayUrl::parse("wss://relay.example").unwrap();
    let naddr = Nip19Coordinate::new(coordinate, [relay])
        .to_bech32()
        .expect("the naddr encodes");

    let decoded = decode(&naddr, ReferenceContextFfi::Prose).expect("the naddr decodes");
    assert_eq!(
        decoded.target,
        ReferenceTargetFfi::Coordinate {
            kind: 30078,
            author_hex: ACCOUNT_ID_HEX.to_owned(),
            d: "pack\u{0}-1".to_owned(),
        },
        "the identifier crosses the generated binding byte-for-byte"
    );
}
