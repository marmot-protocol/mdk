use std::ffi::CString;

use crate::MarmotStatus;
use crate::commands::marmot_decode_reference;
use crate::types::reference::*;

const ACCOUNT_ID_HEX: &str = "3bf0c63fcb93463435af6a2e9c8d6b7d8f3f3f3c8e7e7e7e7e7e7e7e7e7e7e7e";

fn assert_prose_rejects_hex(
    hex: &std::ffi::CStr,
    out: &mut *mut MarmotDecodedReference,
    reason: &mut MarmotReferenceDecodeError,
) {
    assert_eq!(
        unsafe {
            marmot_decode_reference(
                hex.as_ptr(),
                MarmotReferenceContext::Prose as u32,
                out,
                reason,
            )
        },
        MarmotStatus::Ok
    );
    assert!((*out).is_null());
    assert_eq!(*reason, MarmotReferenceDecodeError::Malformed);
}

#[test]
fn decode_rejects_bad_inputs_and_reports_bounded_reasons() {
    // Handles count against the process-wide allocation audit.
    let _lock = crate::memory::audit::test_lock();
    let mut out: *mut MarmotDecodedReference = std::ptr::null_mut();
    let mut reason = MarmotReferenceDecodeError::SecretRejected;
    unsafe {
        // A NULL out-pointer is caught before the call does any work,
        // and a NULL reason pointer too.
        let reference = CString::new("hello").unwrap();
        assert_eq!(
            marmot_decode_reference(
                reference.as_ptr(),
                MarmotReferenceContext::Prose as u32,
                std::ptr::null_mut(),
                &mut reason
            ),
            MarmotStatus::NullPointer
        );
        assert_eq!(
            marmot_decode_reference(
                reference.as_ptr(),
                MarmotReferenceContext::Prose as u32,
                &mut out,
                std::ptr::null_mut()
            ),
            MarmotStatus::NullPointer
        );
        // Out-of-range context discriminants never become a Rust enum.
        assert_eq!(
            marmot_decode_reference(reference.as_ptr(), 3, &mut out, &mut reason),
            MarmotStatus::InvalidArgument
        );
        // A NULL reference string is a NULL_POINTER.
        assert_eq!(
            marmot_decode_reference(
                std::ptr::null(),
                MarmotReferenceContext::Prose as u32,
                &mut out,
                &mut reason
            ),
            MarmotStatus::NullPointer
        );
        // Prose refuses every bare hex token; the bounded reason crosses
        // as the out discriminant and the last-error slot stays
        // untouched (see the preservation test below).
        let hex = CString::new(ACCOUNT_ID_HEX).unwrap();
        assert_prose_rejects_hex(&hex, &mut out, &mut reason);
        assert_eq!(
            marmot_decode_reference(
                hex.as_ptr(),
                MarmotReferenceContext::Event as u32,
                &mut out,
                &mut reason
            ),
            MarmotStatus::Ok
        );
        assert!(!out.is_null(), "bare hex decodes under the event context");
        let MarmotReferenceTarget::Event { event_id_hex } = &(*out).target else {
            panic!("event target expected");
        };
        assert_eq!(
            std::ffi::CStr::from_ptr(*event_id_hex).to_str().unwrap(),
            hex.to_str().unwrap(),
            "the event id echoes the bare hex input as lowercase hex"
        );

        // A family the context does not accept keeps its own reason: an
        // npub under the event context is a bounded `UnsupportedFamily`,
        // not a status error and not a bare `Malformed`.
        let npub = CString::new("npub14f8usejl26twx0dhuxjh9cas7keav9vr0v8nvtwtrjqx3vycc76qqh9nsy")
            .unwrap();
        let mut family_out: *mut MarmotDecodedReference = std::ptr::null_mut();
        let mut family_reason = MarmotReferenceDecodeError::Malformed;
        assert_eq!(
            marmot_decode_reference(
                npub.as_ptr(),
                MarmotReferenceContext::Event as u32,
                &mut family_out,
                &mut family_reason
            ),
            MarmotStatus::Ok,
            "a bounded family gap is not a status error"
        );
        assert!(family_out.is_null(), "no result on a bounded failure");
        assert_eq!(
            family_reason,
            MarmotReferenceDecodeError::UnsupportedFamily,
            "the reason crosses as its own discriminant"
        );
        marmot_decoded_reference_free(out);
    }
}

#[test]
fn bounded_rejection_preserves_the_earlier_failure_diagnostic() {
    // Handles count against the process-wide allocation audit.
    let _lock = crate::memory::audit::test_lock();
    let mut out: *mut MarmotDecodedReference = std::ptr::null_mut();
    let mut reason = MarmotReferenceDecodeError::SecretRejected;
    unsafe {
        // A failed call records its diagnostic: an out-of-range context.
        let reference = CString::new("hello").unwrap();
        assert_eq!(
            marmot_decode_reference(reference.as_ptr(), 3, &mut out, &mut reason),
            MarmotStatus::InvalidArgument
        );
        // A later bounded rejection returns OK with its typed reason and
        // must not clobber the earlier diagnostic: a host that hits
        // `MARMOT_STATUS_INVALID_ARGUMENT` and then checks a prose token
        // still reads the first call's detail.
        let hex = CString::new(ACCOUNT_ID_HEX).unwrap();
        assert_prose_rejects_hex(&hex, &mut out, &mut reason);
        let raw = crate::marmot_last_error_message();
        assert!(
            !raw.is_null(),
            "the earlier failure's diagnostic survives the bounded rejection"
        );
        let detail = std::ffi::CStr::from_ptr(raw).to_string_lossy().into_owned();
        crate::marmot_string_free(raw);
        assert!(
            detail.contains("out of range"),
            "the surviving diagnostic names the earlier failure: {detail}"
        );
        // The read cleared the slot; a further bounded rejection keeps it
        // empty — direct evidence that the bounded path never writes it.
        assert_eq!(
            marmot_decode_reference(
                hex.as_ptr(),
                MarmotReferenceContext::Prose as u32,
                &mut out,
                &mut reason
            ),
            MarmotStatus::Ok
        );
        assert_eq!(reason, MarmotReferenceDecodeError::Malformed);
        assert!(
            crate::marmot_last_error_message().is_null(),
            "a bounded rejection writes no last-error diagnostic"
        );
    }
}

#[test]
fn decode_refuses_nul_carrying_untrusted_strings() {
    // Handles count against the process-wide allocation audit.
    let _lock = crate::memory::audit::test_lock();
    // An `naddr` for (30078, 3bf0c6…, d="pack\0-1") — TLV order per the
    // nostr SDK's Nip19Coordinate (0 identifier, 2 author, 3 kind),
    // bech32-encoded and pasted here so the command test needs no nostr
    // dev-dependency.
    let naddr = CString::new(
        "naddr1qqrhqctrdvqz6vgzyqalp33lewf5vdp44a4za8yddd7c70el8j88uln70el8uln70el8uqcyqqq82lsfgwmhf",
    )
    .unwrap();
    let mut out: *mut MarmotDecodedReference = std::ptr::null_mut();
    let mut reason = MarmotReferenceDecodeError::SecretRejected;
    unsafe {
        assert_eq!(
            marmot_decode_reference(
                naddr.as_ptr(),
                MarmotReferenceContext::Prose as u32,
                &mut out,
                &mut reason
            ),
            MarmotStatus::ReferenceUnrepresentable,
            "an identifier a C string cannot carry unaltered is a status error, \
             not a bounded decode failure and never a silent byte strip"
        );
        assert!(out.is_null(), "nothing was written on refusal");
        assert_eq!(
            reason,
            MarmotReferenceDecodeError::SecretRejected,
            "out_reason is only for bounded decode failures and stays untouched"
        );
        assert!(
            crate::status::take_last_error()
                .is_some_and(|detail| detail.contains("`d` value carries a U+0000")),
            "the detail names the refused field"
        );
    }
}

#[cfg(feature = "alloc-audit")]
mod ownership {
    use crate::CEnum;
    use crate::memory::{CFree, audit, boxed};
    use crate::types::reference::*;
    use marmot_uniffi::conversions::{
        DecodedReferenceFfi, ReferenceContextFfi, ReferenceDecodeErrorFfi, ReferenceTargetFfi,
    };
    use std::ffi::c_char;

    use super::ACCOUNT_ID_HEX;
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
            let ffi = ReferenceContextFfi::from(context);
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
    fn unrepresentable_coordinates_are_refused_without_leaking() {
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
        assert_eq!(audit::live_allocations(), before);
        let mut decoded = MarmotDecodedReference::try_from_ffi(coordinate("pack-1"))
            .expect("a NUL-free coordinate crosses");
        let MarmotReferenceTarget::Coordinate {
            kind,
            author_hex,
            d,
        } = &decoded.target
        else {
            panic!("expected a coordinate");
        };
        assert_eq!(*kind, 30078);
        assert!(!author_hex.is_null() && !d.is_null());
        assert_eq!(c_text(*author_hex), ACCOUNT_ID_HEX);
        assert_eq!(c_text(*d), "pack-1");
        unsafe {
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
