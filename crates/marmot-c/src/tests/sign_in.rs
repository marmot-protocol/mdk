use crate::CEnum;
use crate::memory::{audit, boxed};
use crate::types::sign_in::*;
use marmot_uniffi::conversions::{
    SignInResponseFfi, UnrecognizedSignInFfi, UnrecognizedSignInStateFfi,
};

#[test]
fn unrecognized_sign_in_list_deep_free_preserves_every_field() {
    let _lock = audit::test_lock();
    let before = audit::live_allocations();
    let list = boxed(MarmotUnrecognizedSignInList::from(vec![
        marmot_app::UnrecognizedSignIn {
            slot_id_hex: "ab".repeat(32),
            client: "White Noise".to_owned(),
            appeared_at: 7,
            last_seen_at: 9,
            before_this_device: true,
            signed_in: true,
            state: marmot_app::UnrecognizedSignInState::Prompt,
            previously_linked_here: true,
            leaf_signature_key: Some(vec![0xAB; 32]),
            other_pq_key: true,
        }
        .into(),
        UnrecognizedSignInFfi {
            slot_id_hex: "cd".repeat(32),
            client: String::new(),
            appeared_at: 11,
            last_seen_at: 13,
            before_this_device: false,
            signed_in: false,
            state: UnrecognizedSignInStateFfi::LinkedElsewhere,
            linked_by_slot_id_hex: Some("ef".repeat(32)),
            previously_linked_here: false,
            signature_key_hex: None,
            other_pq_key: false,
        },
    ]));
    unsafe {
        assert_eq!((*list).len, 2);
        let first = &*(*list).items;
        assert_eq!(
            std::ffi::CStr::from_ptr(first.client).to_str().unwrap(),
            "White Noise"
        );
        assert_eq!((first.appeared_at, first.last_seen_at), (7, 9));
        assert!(
            first.before_this_device
                && first.signed_in
                && first.previously_linked_here
                && first.other_pq_key
        );
        assert_eq!(first.state, MarmotUnrecognizedSignInState::Prompt);
        assert!(first.linked_by_slot_id_hex.is_null());
        assert_eq!(
            std::ffi::CStr::from_ptr(first.signature_key_hex)
                .to_str()
                .unwrap(),
            "ab".repeat(32)
        );
        let second = &*(*list).items.add(1);
        assert!(
            !second.before_this_device
                && !second.signed_in
                && !second.previously_linked_here
                && !second.other_pq_key
        );
        assert!(second.signature_key_hex.is_null());
        assert_eq!(second.state, MarmotUnrecognizedSignInState::LinkedElsewhere);
        assert_eq!(
            std::ffi::CStr::from_ptr(second.linked_by_slot_id_hex)
                .to_str()
                .unwrap(),
            "ef".repeat(32)
        );
        marmot_unrecognized_sign_in_list_free(list);
        marmot_unrecognized_sign_in_list_free(std::ptr::null_mut());
    }
    assert_eq!(audit::live_allocations(), before);
}

#[test]
fn sign_in_responses_come_only_from_their_discriminants() {
    assert_eq!(
        SignInResponseFfi::from(MarmotSignInResponse::from_c(0).unwrap()),
        SignInResponseFfi::NotNow
    );
    assert_eq!(
        SignInResponseFfi::from(MarmotSignInResponse::from_c(2).unwrap()),
        SignInResponseFfi::Dismiss
    );
    assert_eq!(
        SignInResponseFfi::from(MarmotSignInResponse::from_c(1).unwrap()),
        SignInResponseFfi::Reject
    );
    assert_eq!(
        MarmotSignInResponse::from_c(3),
        Err(crate::MarmotStatus::InvalidArgument)
    );
}
