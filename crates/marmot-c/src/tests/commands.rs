use crate::commands::{
    marmot_account_id_hex, marmot_default_profile_pseudonym, marmot_random_profile_pseudonym,
};
use crate::types::common::MarmotStringList;
use crate::{Abi, MarmotStatus};
use std::ffi::CString;
use std::ptr;

#[test]
fn identity_wrappers_clear_out_when_client_or_input_is_null() {
    let account =
        CString::new("aa4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4").unwrap();
    let mut out = 0x10 as *mut std::ffi::c_char;
    assert_eq!(
        unsafe { marmot_account_id_hex(ptr::null(), account.as_ptr(), &raw mut out) },
        MarmotStatus::NullPointer
    );
    assert!(out.is_null());

    out = 0x10 as *mut std::ffi::c_char;
    assert_eq!(
        unsafe { marmot_default_profile_pseudonym(ptr::null(), account.as_ptr(), &raw mut out) },
        MarmotStatus::NullPointer
    );
    assert!(out.is_null());

    out = 0x10 as *mut std::ffi::c_char;
    assert_eq!(
        unsafe { marmot_random_profile_pseudonym(ptr::null(), &raw mut out) },
        MarmotStatus::NullPointer
    );
    assert!(out.is_null());
}

#[test]
fn shared_delivery_and_borrowed_shapes_preserve_values_and_ownership() {
    use marmot_uniffi::MarmotKitError;
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    unsafe {
        let bytes = [0u8, 255, 7];
        assert_eq!(
            Abi::byte_array(bytes.as_ptr(), bytes.len()),
            Ok(bytes.to_vec())
        );
        assert_eq!(Abi::byte_array(bytes.as_ptr(), 0), Ok(vec![]));
        assert_eq!(Abi::byte_array(std::ptr::null(), 0), Ok(vec![]));
        assert_eq!(
            Abi::byte_array(std::ptr::null(), 1),
            Err(MarmotStatus::NullPointer)
        );
        let numbers = [1u64, u64::MAX];
        assert_eq!(
            Abi::struct_array(numbers.as_ptr(), numbers.len(), |value| Ok(*value)),
            Ok(numbers.to_vec())
        );
        assert_eq!(
            Abi::struct_array::<u64, _, u64>(std::ptr::null(), 0, |value| Ok(*value)),
            Ok(vec![])
        );
        assert_eq!(
            Abi::struct_array::<u64, _, u64>(std::ptr::null(), 1, |value| Ok(*value)),
            Err(MarmotStatus::NullPointer)
        );
        assert_eq!(
            Abi::struct_array(numbers.as_ptr(), numbers.len(), |_| Err::<u64, _>(
                MarmotStatus::InvalidArgument
            )),
            Err(MarmotStatus::InvalidArgument)
        );
        let mut root: *mut MarmotStringList = std::ptr::null_mut();
        assert_eq!(
            Abi::deliver_record(Ok(Some(vec!["nested 🦀".to_owned()])), &mut root),
            MarmotStatus::Ok
        );
        assert!(!root.is_null());
        assert_eq!((*root).len, 1);
        assert_eq!(
            std::ffi::CStr::from_ptr(*(*root).items).to_str().unwrap(),
            "nested 🦀"
        );
        crate::types::common::marmot_string_list_free(root);
        root = std::ptr::dangling_mut();
        assert_eq!(
            Abi::deliver_record::<Vec<String>, _>(Ok(None), &mut root),
            MarmotStatus::Ok
        );
        assert!(root.is_null());
        assert_eq!(
            Abi::deliver_record(Ok(Some(vec!["present".to_owned()])), &mut root),
            MarmotStatus::Ok
        );
        assert_eq!((*root).len, 1);
        assert_eq!(
            std::ffi::CStr::from_ptr(*(*root).items).to_bytes(),
            b"present"
        );
        crate::types::common::marmot_string_list_free(root);
        assert_eq!(
            Abi::deliver_record::<_, MarmotStringList>(
                Ok(Some(vec!["discarded".to_owned()])),
                std::ptr::null_mut()
            ),
            MarmotStatus::NullPointer
        );
        let mut text = std::ptr::null_mut();
        assert_eq!(
            Abi::deliver_string(Ok(Some("owned 🦀".into())), &mut text),
            MarmotStatus::Ok
        );
        assert_eq!(std::ffi::CStr::from_ptr(text).to_str().unwrap(), "owned 🦀");
        crate::memory::free_c_string(text);
        for value in [None, Some(""), Some("optional")] {
            text = std::ptr::dangling_mut();
            assert_eq!(
                Abi::deliver_string(Ok(value.map(str::to_owned)), &mut text),
                MarmotStatus::Ok
            );
            if let Some(expected) = value {
                assert!(!text.is_null());
                assert_eq!(std::ffi::CStr::from_ptr(text).to_str().unwrap(), expected);
            } else {
                assert!(text.is_null());
            }
            crate::memory::free_c_string(text);
        }
        assert_eq!(
            Abi::deliver_string(Ok(Some("discarded".into())), std::ptr::null_mut()),
            MarmotStatus::NullPointer
        );
        let mut data = std::ptr::null_mut();
        let mut len = usize::MAX;
        assert_eq!(
            Abi::deliver_bytes(Ok(Some(bytes.to_vec())), None, &mut data, &mut len),
            MarmotStatus::Ok
        );
        assert_eq!(std::slice::from_raw_parts(data, len), bytes);
        crate::marmot_bytes_free(data, len);
        assert_eq!(
            Abi::deliver_bytes(Ok(Some(vec![])), None, &mut data, &mut len),
            MarmotStatus::Ok
        );
        assert!(data.is_null());
        assert_eq!(len, 0);
        assert_eq!(
            Abi::deliver_bytes(
                Ok(Some(bytes.to_vec())),
                None,
                std::ptr::null_mut(),
                &mut len
            ),
            MarmotStatus::NullPointer
        );
        assert_eq!(
            Abi::deliver_bytes(
                Ok(Some(bytes.to_vec())),
                None,
                &mut data,
                std::ptr::null_mut()
            ),
            MarmotStatus::NullPointer
        );
        let mut scalar = 0u64;
        assert_eq!(
            Abi::deliver(Ok(u64::MAX), &mut scalar, std::convert::identity),
            MarmotStatus::Ok
        );
        assert_eq!(scalar, u64::MAX);
        assert_eq!(
            Abi::deliver(Ok(7u64), std::ptr::null_mut(), std::convert::identity),
            MarmotStatus::NullPointer
        );
        let mut state = crate::types::account::MarmotSendAcceptDisposition::Published;
        assert_eq!(
            Abi::deliver(
                Ok(marmot_uniffi::conversions::SendAcceptDispositionFfi::CompletionUnknown),
                &mut state,
                Into::into
            ),
            MarmotStatus::Ok
        );
        assert_eq!(
            state,
            crate::types::account::MarmotSendAcceptDisposition::CompletionUnknown
        );
        assert_eq!(Abi::finish(Ok(())), MarmotStatus::Ok);
        let error = || MarmotKitError::GroupInviteNotPending;
        assert_eq!(
            Abi::deliver_record::<Vec<String>, MarmotStringList>(
                Err(error()),
                std::ptr::null_mut()
            ),
            MarmotStatus::GroupInviteNotPending
        );
        assert_eq!(
            Abi::deliver::<u64, _>(Err(error()), std::ptr::null_mut(), std::convert::identity),
            MarmotStatus::GroupInviteNotPending
        );
        assert_eq!(
            Abi::deliver_string(Err(error()), std::ptr::null_mut()),
            MarmotStatus::GroupInviteNotPending
        );
        assert_eq!(
            Abi::deliver_bytes(
                Err(error()),
                None,
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            MarmotStatus::GroupInviteNotPending
        );
        assert_eq!(
            Abi::finish(Err(error())),
            MarmotStatus::GroupInviteNotPending
        );
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}

#[test]
fn deliver_opt_string_balances_owned_output() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();

    let mut out = std::ptr::null_mut();
    assert_eq!(
        unsafe { Abi::deliver_string(Ok(Some("Loyal Crane".to_owned())), &raw mut out) },
        MarmotStatus::Ok
    );
    assert!(!out.is_null());
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(out) }.to_bytes(),
        b"Loyal Crane"
    );
    unsafe { crate::memory::free_c_string(out) };
    out = std::ptr::dangling_mut();
    assert_eq!(
        unsafe { Abi::deliver_string(Ok(None), &raw mut out) },
        MarmotStatus::Ok
    );
    assert!(out.is_null(), "absence is a NULL output");
    assert_eq!(
        unsafe { Abi::deliver_string(Ok(Some(String::new())), &raw mut out) },
        MarmotStatus::Ok
    );
    assert!(
        !out.is_null(),
        "an empty present value still owns a C string"
    );
    assert_eq!(unsafe { std::ffi::CStr::from_ptr(out) }.to_bytes(), b"");
    unsafe { crate::memory::free_c_string(out) };
    assert_eq!(
        unsafe { Abi::deliver_string(Ok(Some("discarded".into())), std::ptr::null_mut()) },
        MarmotStatus::NullPointer
    );

    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

use crate::commands::marmot_verify_public_nostr_event_json;
use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind};

#[test]
fn public_event_verifier_clears_outputs_and_fails_closed() {
    let signed_event = EventBuilder::new(Kind::TextNote, "public C event")
        .finalize(&Keys::generate())
        .unwrap();
    let event_json = CString::new(signed_event.as_json()).unwrap();
    let mut event_verified = 0u8;
    assert_eq!(
        unsafe {
            marmot_verify_public_nostr_event_json(event_json.as_ptr(), &raw mut event_verified)
        },
        MarmotStatus::Ok
    );
    assert_eq!(event_verified, 1);

    let malformed = CString::new("{}").unwrap();
    let mut out = 1u8;
    assert_eq!(
        unsafe { marmot_verify_public_nostr_event_json(malformed.as_ptr(), &raw mut out) },
        MarmotStatus::Ok
    );
    assert_eq!(out, 0);

    out = 1;
    assert_eq!(
        unsafe { marmot_verify_public_nostr_event_json(ptr::null(), &raw mut out) },
        MarmotStatus::NullPointer
    );
    assert_eq!(out, 0);
    assert_eq!(
        unsafe { marmot_verify_public_nostr_event_json(malformed.as_ptr(), ptr::null_mut()) },
        MarmotStatus::NullPointer
    );

    out = 1;
    let invalid_utf8 = [0xffu8, 0];
    assert_eq!(
        unsafe {
            marmot_verify_public_nostr_event_json(invalid_utf8.as_ptr().cast(), &raw mut out)
        },
        MarmotStatus::InvalidUtf8
    );
    assert_eq!(out, 0);
}
#[test]
fn optional_byte_buffers_distinguish_absence_and_empty() {
    unsafe {
        let empty = [0u8];
        assert_eq!(Abi::optional_byte_array(ptr::null(), 0), Ok(None));
        assert_eq!(
            Abi::optional_byte_array(empty.as_ptr(), 0),
            Ok(Some(vec![]))
        );
        assert_eq!(
            Abi::optional_byte_array(ptr::null(), 1),
            Err(MarmotStatus::NullPointer)
        );
        assert_eq!(
            crate::status::take_last_error().as_deref(),
            Some("byte buffer was NULL with nonzero length")
        );
        for (value, expected) in [(None, 0), (Some(vec![]), 1)] {
            let mut found = 9;
            let mut data = ptr::dangling_mut();
            let mut len = usize::MAX;
            assert_eq!(
                Abi::deliver_bytes(Ok(value), Some(&mut found), &mut data, &mut len),
                MarmotStatus::Ok
            );
            assert_eq!((found, data, len), (expected, ptr::null_mut(), 0));
        }
    }
}
