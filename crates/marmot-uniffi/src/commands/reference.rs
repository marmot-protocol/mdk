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
    use super::decode_reference;
    use crate::conversions::{ReferenceContextFfi, ReferenceDecodeErrorFfi, ReferenceTargetFfi};

    /// Wiring coverage through the exported command: one context per family,
    /// plus the NUL-carrying coordinate the C boundary refuses and this
    /// surface carries losslessly. The full parser matrix lives in
    /// `nostr-directory/src/reference.rs`; the conversion layer is tested in
    /// `conversions/reference.rs`.
    #[test]
    fn decode_reference_wiring_covers_every_context() {
        // Identity: an npub decodes to the identity target.
        let identity = decode_reference(
            "npub14f8usejl26twx0dhuxjh9cas7keav9vr0v8nvtwtrjqx3vycc76qqh9nsy".into(),
            ReferenceContextFfi::Identity,
        )
        .expect("an npub decodes under the identity context");
        assert!(
            matches!(identity.target, ReferenceTargetFfi::Identity { .. }),
            "the identity target crosses the binding"
        );

        // Event: a bare hex id decodes to the event target.
        let event = decode_reference(
            "0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f".into(),
            ReferenceContextFfi::Event,
        )
        .expect("bare hex decodes under the event context");
        assert!(
            matches!(event.target, ReferenceTargetFfi::Event { .. }),
            "the event target crosses the binding"
        );

        // Prose: an `naddr` whose identifier carries a U+0000 crosses the
        // uniffi boundary byte-for-byte — the C boundary refuses this input
        // (marmot-c command test), the uniffi surface carries it losslessly.
        let nul = decode_reference(
            "naddr1qqrhqctrdvqz6vgzyqalp33lewf5vdp44a4za8yddd7c70el8j88uln70el8uln70el8uqcyqqq82lsfgwmhf"
                .into(),
            ReferenceContextFfi::Prose,
        )
        .expect("the shared decoder admits the NUL-carrying coordinate");
        let ReferenceTargetFfi::Coordinate { d, .. } = nul.target else {
            panic!("coordinate target expected, got {:?}", nul.target);
        };
        assert_eq!(d, "pack\u{0}-1", "the identifier crosses unaltered");

        // Bounded failure: bare hex under Prose is ambiguous, and the reason
        // crosses as the typed FFI discriminant.
        let err = decode_reference(
            "0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f".into(),
            ReferenceContextFfi::Prose,
        )
        .expect_err("bare hex under prose is a bounded failure");
        assert!(
            matches!(err, ReferenceDecodeErrorFfi::Malformed),
            "the bounded reason crosses as its own discriminant"
        );
    }
}
