//! C mirrors of the shared Nostr reference decoder conversions (mdk#2362).
//!
//! `decode_reference` is a free export with no client, account or runtime
//! access, so its mirror crosses as a plain owned record.

use std::ffi::c_char;

use marmot_uniffi::conversions::{
    DecodedReferenceFfi, ReferenceContextFfi, ReferenceDecodeErrorFfi, ReferenceTargetFfi,
};

use crate::macros::{c_enum, c_mirror};
use crate::memory::{CFree, free_c_string, owned_c_string};

c_enum! {
    /// The surface a reference arrives on; gates which families decode.
    /// Pass a discriminant as `uint32_t` to `marmot_decode_reference`.
    MarmotReferenceContext from ReferenceContextFfi {
        Identity,
        Event,
        Prose,
    }
}

impl MarmotReferenceContext {
    pub(crate) fn to_ffi(self) -> ReferenceContextFfi {
        match self {
            Self::Identity => ReferenceContextFfi::Identity,
            Self::Event => ReferenceContextFfi::Event,
            Self::Prose => ReferenceContextFfi::Prose,
        }
    }
}

c_enum! {
    /// Bounded decode failure carried by `marmot_decode_reference`'s
    /// `out_reason`. Carries no input echo and no position data.
    MarmotReferenceDecodeError from ReferenceDecodeErrorFfi {
        Malformed,
        UnsupportedFamily,
        SecretRejected,
    }
}

/// The target a reference resolves to. Keys and event ids cross the
/// boundary as lowercase hex; a coordinate carries the kind as its integer
/// value.
#[repr(C)]
pub enum MarmotReferenceTarget {
    /// The public key an `npub`/`nprofile` names, lowercase hex.
    Identity { public_key_hex: *mut c_char },
    /// The event id a bare hex id, `note` or `nevent` names, lowercase hex.
    Event { event_id_hex: *mut c_char },
    /// The `(kind, author, d)` coordinate an `naddr` names.
    Coordinate {
        kind: u16,
        author_hex: *mut c_char,
        d: *mut c_char,
    },
}

impl From<ReferenceTargetFfi> for MarmotReferenceTarget {
    /// The string fields here must already be free of interior NUL bytes:
    /// production conversion goes through
    /// [`MarmotDecodedReference::try_from_ffi`], which rejects what a
    /// NUL-terminated C string cannot carry unaltered instead of letting
    /// `owned_c_string` strip bytes from untrusted input.
    fn from(value: ReferenceTargetFfi) -> Self {
        match value {
            ReferenceTargetFfi::Identity { public_key_hex } => Self::Identity {
                public_key_hex: owned_c_string(public_key_hex),
            },
            ReferenceTargetFfi::Event { event_id_hex } => Self::Event {
                event_id_hex: owned_c_string(event_id_hex),
            },
            ReferenceTargetFfi::Coordinate {
                kind,
                author_hex,
                d,
            } => Self::Coordinate {
                kind,
                author_hex: owned_c_string(author_hex),
                d: owned_c_string(d),
            },
        }
    }
}

impl CFree for MarmotReferenceTarget {
    unsafe fn free_in_place(&mut self) {
        unsafe {
            match self {
                Self::Identity { public_key_hex } => free_c_string(*public_key_hex),
                Self::Event { event_id_hex } => free_c_string(*event_id_hex),
                Self::Coordinate { author_hex, d, .. } => {
                    free_c_string(*author_hex);
                    free_c_string(*d);
                }
            }
        }
    }
}

c_mirror! {
    /// One decoded reference: its target plus the untrusted hints that
    /// traveled with it — the relay URLs, and for an `nevent` also its
    /// author and kind. Hints are query inputs only; they never decide
    /// identity. Free the root with `marmot_decoded_reference_free`.
    MarmotDecodedReference from DecodedReferenceFfi,
    free marmot_decoded_reference_free
    {
        rec target: MarmotReferenceTarget,
        str_vec relay_hints/relay_hints_len,
        opt_str author_hint,
        opt_copy has_kind_hint/kind_hint: u16,
    }
}

impl MarmotDecodedReference {
    /// The single production conversion for this mirror: the target's
    /// strings are validated first, so a target field that could not cross
    /// as a NUL-terminated C string unaltered is refused (`Err` names the
    /// field) instead of silently reporting different bytes on the C side.
    /// Keys and event ids cross as lowercase hex, so a coordinate's `d` is
    /// the target field that can actually carry a U+0000; every target
    /// string is checked because this mirror owns the boundary rather than
    /// trusting the conversion's current shapes. The hints need no check:
    /// relay hints are WHATWG-serialized relay URLs (C0 controls
    /// percent-encode in the path, NUL hosts are refused at parse) and the
    /// author hint is lowercase hex. Validation reads before any
    /// allocation, so a refusal frees nothing.
    ///
    /// The generated `From` impl is the raw field conversion; `try_from_ffi`
    /// runs it after validation. Call `try_from_ffi` — never `From` directly —
    /// so the NUL check cannot be bypassed.
    pub(crate) fn try_from_ffi(value: DecodedReferenceFfi) -> Result<Self, &'static str> {
        ensure_crossable(&value)?;
        Ok(Self::from(value))
    }
}

/// Reject a decoded reference whose target strings cannot cross the C ABI
/// as NUL-terminated strings without altering bytes. The uniffi surface
/// carries the whole record losslessly; this boundary refuses a U+0000
/// target rather than letting `owned_c_string` strip one and hand back a
/// different coordinate. The hints are structurally NUL-free — relay
/// hints are WHATWG-serialized relay URLs (C0 controls percent-encode in
/// the path, NUL hosts are refused at parse) and the author hint is
/// lowercase hex — so only the target fields need the check.
fn ensure_crossable(value: &DecodedReferenceFfi) -> Result<(), &'static str> {
    match &value.target {
        ReferenceTargetFfi::Identity { public_key_hex } => {
            ensure_nul_free(public_key_hex, "public_key_hex")?;
        }
        ReferenceTargetFfi::Event { event_id_hex } => {
            ensure_nul_free(event_id_hex, "event_id_hex")?;
        }
        ReferenceTargetFfi::Coordinate { author_hex, d, .. } => {
            ensure_nul_free(author_hex, "author_hex")?;
            ensure_nul_free(d, "d")?;
        }
    }
    Ok(())
}

fn ensure_nul_free(value: &str, field: &'static str) -> Result<(), &'static str> {
    if value.contains('\0') {
        Err(field)
    } else {
        Ok(())
    }
}

#[cfg(all(test, feature = "alloc-audit"))]
mod tests {
    use marmot_uniffi::conversions::ReferenceTargetFfi;

    use super::*;
    use crate::macros::CEnum;
    use crate::memory::{audit, boxed};

    const ACCOUNT_ID_HEX: &str = "3bf0c63fcb93463435af6a2e9c8d6b7d8f3f3f3c8e7e7e7e7e7e7e7e7e7e7e7e";
    const EVENT_ID_HEX: &str = "0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f";

    fn c_text(value: *mut c_char) -> String {
        unsafe { std::ffi::CStr::from_ptr(value) }
            .to_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn context_and_reason_discriminants_mirror_the_ffi_order() {
        assert_eq!(
            MarmotReferenceContext::from(ReferenceContextFfi::Identity),
            MarmotReferenceContext::Identity
        );
        assert_eq!(
            MarmotReferenceContext::from(ReferenceContextFfi::Event),
            MarmotReferenceContext::Event
        );
        for (ffi, discriminant) in [
            (ReferenceContextFfi::Identity, 0u32),
            (ReferenceContextFfi::Event, 1),
            (ReferenceContextFfi::Prose, 2),
        ] {
            assert_eq!(
                MarmotReferenceContext::from(ffi) as u32,
                discriminant,
                "context discriminants are stable ABI"
            );
        }
        for context in [
            MarmotReferenceContext::Identity,
            MarmotReferenceContext::Event,
            MarmotReferenceContext::Prose,
        ] {
            let ffi = context.to_ffi();
            assert_eq!(MarmotReferenceContext::from(ffi), context);
        }
        assert_eq!(
            MarmotReferenceContext::from_c(3),
            Err(crate::MarmotStatus::InvalidArgument),
            "out-of-range context discriminants never become a Rust enum"
        );
        for (reason, discriminant) in [
            (ReferenceDecodeErrorFfi::Malformed, 0u32),
            (ReferenceDecodeErrorFfi::UnsupportedFamily, 1),
            (ReferenceDecodeErrorFfi::SecretRejected, 2),
        ] {
            assert_eq!(
                MarmotReferenceDecodeError::from(reason) as u32,
                discriminant,
                "reason discriminants are stable ABI"
            );
        }
        assert_eq!(
            MarmotReferenceDecodeError::from_c(3),
            Err(crate::MarmotStatus::InvalidArgument)
        );
    }

    /// Every tag must carry its own literal payload, and a row for one tag
    /// must not read as another (test ownership: tagged DTO tables). Each
    /// source row is paired with its expected tag: a mismatched tag fails
    /// before any payload assertion or free.
    #[test]
    fn targets_carry_their_tag_and_literal_payload_and_free_deeply() {
        type ExpectedTag = fn(&MarmotReferenceTarget) -> bool;
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let rows: [(ReferenceTargetFfi, &'static str, ExpectedTag); 3] = [
            (
                ReferenceTargetFfi::Identity {
                    public_key_hex: ACCOUNT_ID_HEX.to_owned(),
                },
                "an identity row",
                |target| matches!(target, MarmotReferenceTarget::Identity { .. }),
            ),
            (
                ReferenceTargetFfi::Event {
                    event_id_hex: EVENT_ID_HEX.to_owned(),
                },
                "an event row",
                |target| matches!(target, MarmotReferenceTarget::Event { .. }),
            ),
            (
                ReferenceTargetFfi::Coordinate {
                    kind: 30078,
                    author_hex: ACCOUNT_ID_HEX.to_owned(),
                    d: "pack-1".to_owned(),
                },
                "a coordinate row",
                |target| matches!(target, MarmotReferenceTarget::Coordinate { .. }),
            ),
        ];
        for (source, row, is_expected_tag) in rows {
            let mut target = MarmotReferenceTarget::from(source);
            unsafe {
                assert!(
                    is_expected_tag(&target),
                    "{row} must not read as another tag"
                );
                match &target {
                    MarmotReferenceTarget::Identity { public_key_hex } => {
                        assert_eq!(c_text(*public_key_hex), ACCOUNT_ID_HEX);
                    }
                    MarmotReferenceTarget::Event { event_id_hex } => {
                        assert_eq!(c_text(*event_id_hex), EVENT_ID_HEX);
                    }
                    MarmotReferenceTarget::Coordinate {
                        kind,
                        author_hex,
                        d,
                    } => {
                        assert_eq!(*kind, 30078);
                        assert_eq!(c_text(*author_hex), ACCOUNT_ID_HEX);
                        assert_eq!(c_text(*d), "pack-1");
                    }
                }
                target.free_in_place();
            }
        }
        assert_eq!(audit::live_allocations(), before);
    }

    /// An untrusted string that cannot cross as a NUL-terminated C string
    /// is refused, not silently altered: a crafted `naddr` identifier with
    /// a U+0000 must not reach a C host as a different coordinate
    /// (test ownership: untrusted reference surface).
    #[test]
    fn unrepresentable_strings_are_refused_before_any_allocation() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let coordinate = |d: &str| DecodedReferenceFfi {
            target: ReferenceTargetFfi::Coordinate {
                kind: 30078,
                author_hex: ACCOUNT_ID_HEX.to_owned(),
                d: d.to_owned(),
            },
            relay_hints: Vec::new(),
            author_hint: None,
            kind_hint: None,
        };
        let Err(field) = MarmotDecodedReference::try_from_ffi(coordinate("pack\u{0}-1")) else {
            panic!("a NUL in the coordinate identifier must be refused");
        };
        assert_eq!(
            field, "d",
            "the refusal names the field it cannot represent"
        );
        // The same coordinate without the NUL crosses intact, and the
        // refusal above allocated nothing to free.
        let mut decoded = MarmotDecodedReference::try_from_ffi(coordinate("pack-1"))
            .expect("a NUL-free coordinate crosses");
        unsafe {
            assert!(matches!(
                decoded.target,
                MarmotReferenceTarget::Coordinate { kind: 30078, .. }
            ));
            decoded.free_in_place();
        }
        assert_eq!(audit::live_allocations(), before);
    }

    #[test]
    fn decoded_reference_hints_survive_the_mirror_and_free_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let relays = vec![
            "wss://relay.a.example".to_owned(),
            "wss://relay.b.example".to_owned(),
        ];
        let decoded = boxed(MarmotDecodedReference::from(DecodedReferenceFfi {
            target: ReferenceTargetFfi::Event {
                event_id_hex: EVENT_ID_HEX.to_owned(),
            },
            relay_hints: relays.clone(),
            author_hint: Some(ACCOUNT_ID_HEX.to_owned()),
            kind_hint: Some(1),
        }));
        unsafe {
            assert!(matches!(
                (*decoded).target,
                MarmotReferenceTarget::Event { .. }
            ));
            assert_eq!((*decoded).relay_hints_len, 2);
            assert_eq!(c_text(*(*decoded).relay_hints.add(0)), relays[0]);
            assert_eq!(c_text(*(*decoded).relay_hints.add(1)), relays[1]);
            assert_eq!(c_text((*decoded).author_hint), ACCOUNT_ID_HEX);
            assert!((*decoded).has_kind_hint);
            assert_eq!((*decoded).kind_hint, 1);
            marmot_decoded_reference_free(decoded);
        }
        assert_eq!(audit::live_allocations(), before);

        // An empty hints set is (NULL, 0) with no allocation, and unset
        // optionals are NULL/false.
        let bare = boxed(MarmotDecodedReference::from(DecodedReferenceFfi {
            target: ReferenceTargetFfi::Identity {
                public_key_hex: ACCOUNT_ID_HEX.to_owned(),
            },
            relay_hints: Vec::new(),
            author_hint: None,
            kind_hint: None,
        }));
        unsafe {
            assert!((*bare).relay_hints.is_null() && (*bare).relay_hints_len == 0);
            assert!((*bare).author_hint.is_null());
            assert!(!(*bare).has_kind_hint && (*bare).kind_hint == 0);
            marmot_decoded_reference_free(bare);
        }
        assert_eq!(audit::live_allocations(), before);
    }
}
