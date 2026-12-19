use crate::MarmotStatus;
use crate::attachment_access::*;
use crate::commands::marmot_read_attachment_asset;
use crate::memory::{audit, boxed};
use marmot_uniffi::conversions::*;
use std::ptr;

fn verification() -> AttachmentVerificationFfi {
    AttachmentVerificationFfi {
        kind: AttachmentKindFfi::Apk,
        declared_media_type: "image/jpeg".into(),
        declared_match: AttachmentDeclaredMatchFfi::Differs,
        open_class: AttachmentOpenClassFfi::RunsCode,
        file_name: "file.apk".into(),
    }
}
/// With a real client: NULL inputs are refused before any work, an
/// unknown account is an error rather than a lease, and release is
/// idempotent for unknown leases but rejects malformed ones.
#[test]
fn attachment_handoff_c_forwards_and_validates_with_a_client() {
    let _guard = audit::test_lock();
    // No platform keystore on CI runners.
    keyring_core::set_default_store(keyring_core::mock::Store::new().unwrap());
    let home = tempfile::tempdir().unwrap();
    let root = std::ffi::CString::new(home.path().to_str().unwrap()).unwrap();
    let relay = c"wss://relay.example";
    let relays = [relay.as_ptr()];
    unsafe {
        let mut client = ptr::null_mut();
        assert_eq!(
            crate::marmot_client_new(
                root.as_ptr(),
                relays.as_ptr(),
                1,
                crate::deployment::OwnedDeployment::white_noise().as_ptr(),
                &mut client
            ),
            MarmotStatus::Ok
        );
        let invalid_utf8 = [0xffu8, 0];
        assert_eq!(
            marmot_read_attachment_asset(
                client,
                invalid_utf8.as_ptr().cast(),
                c"opaque".as_ptr(),
                0,
                1,
                ptr::null_mut()
            ),
            MarmotStatus::NullPointer
        );

        let message = std::ffi::CString::new("aa".repeat(32)).unwrap();
        let source = std::ffi::CString::new("bb".repeat(32)).unwrap();
        let group = std::ffi::CString::new("ab".repeat(16)).unwrap();
        let target = MarmotAttachmentLocalTarget {
            message_id_hex: message.as_ptr(),
            source_message_id_hex: source.as_ptr(),
            attachment_index: 0,
        };
        let mut control = ptr::null_mut();
        assert_eq!(
            crate::file_media::marmot_media_file_transfer_control_new(&mut control),
            MarmotStatus::Ok
        );
        let mut out = ptr::dangling_mut();
        assert_eq!(
            marmot_open_attachment_handoff(
                client,
                c"alice".as_ptr(),
                group.as_ptr(),
                ptr::null(),
                control,
                &mut out
            ),
            MarmotStatus::NullPointer
        );
        assert!(out.is_null());
        assert_eq!(
            marmot_open_attachment_handoff(
                client,
                c"alice".as_ptr(),
                group.as_ptr(),
                &target,
                ptr::null(),
                &mut out
            ),
            MarmotStatus::NullPointer
        );
        assert_eq!(
            marmot_open_attachment_handoff(
                client,
                c"alice".as_ptr(),
                group.as_ptr(),
                &target,
                control,
                ptr::null_mut()
            ),
            MarmotStatus::NullPointer
        );
        let status = marmot_open_attachment_handoff(
            client,
            c"absent-account".as_ptr(),
            group.as_ptr(),
            &target,
            control,
            &mut out,
        );
        assert_eq!(status, MarmotStatus::UnknownAccount, "no account, no lease");
        assert!(out.is_null());
        let unknown = std::ffi::CString::new("cd".repeat(16)).unwrap();
        assert_eq!(
            marmot_release_attachment_handoff(client, unknown.as_ptr()),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_release_attachment_handoff(client, unknown.as_ptr()),
            MarmotStatus::Ok,
            "release is idempotent"
        );
        assert_eq!(
            marmot_release_attachment_handoff(client, c"not-a-lease".as_ptr()),
            MarmotStatus::InvalidMediaReference
        );
        crate::file_media::marmot_media_file_transfer_control_free(control);
        assert_eq!(crate::marmot_client_shutdown(client), MarmotStatus::Ok);
        crate::marmot_client_free(client);
    }
}

#[test]
fn attachment_local_c_preflight_bounds_and_deep_free() {
    let _guard = audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = audit::live_allocations();
    unsafe {
        crate::status::set_last_error("earlier unrelated failure");
        let mut out = ptr::dangling_mut();
        assert_eq!(
            marmot_attachment_local_assets(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                65,
                &mut out
            ),
            MarmotStatus::InvalidArgument
        );
        assert!(out.is_null());
        assert_eq!(
            crate::status::take_last_error().as_deref(),
            Some("too many attachment asset lookups")
        );
        crate::status::set_last_error("earlier unrelated failure");
        assert_eq!(
            marmot_attachment_local_assets(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                1,
                &mut out
            ),
            MarmotStatus::NullPointer
        );
        assert!(out.is_null());
        assert_eq!(
            crate::status::take_last_error().as_deref(),
            Some("attachment targets were NULL with nonzero length")
        );
        let mut bytes_out = ptr::dangling_mut();
        assert_eq!(
            marmot_read_attachment_asset(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                1,
                &mut bytes_out
            ),
            MarmotStatus::NullPointer
        );
        assert!(bytes_out.is_null());
        let list: MarmotAttachmentLocalAssetList = vec![
            AttachmentLocalAssetFfi {
                reference: Some("opaque".into()),
                byte_count: 0,
                verification: Some(verification()),
            },
            AttachmentLocalAssetFfi {
                reference: None,
                byte_count: 0,
                verification: None,
            },
        ]
        .into();
        assert!(!(*list.items).reference.is_null());
        let verified = &*(*list.items).verification;
        assert_eq!(verified.kind, MarmotAttachmentKind::Apk);
        assert_eq!(
            verified.declared_match,
            MarmotAttachmentDeclaredMatch::Differs
        );
        assert_eq!(verified.open_class, MarmotAttachmentOpenClass::RunsCode);
        assert!((*list.items.add(1)).reference.is_null());
        assert!((*list.items.add(1)).verification.is_null());
        marmot_attachment_local_asset_list_free(boxed(list));
        let bytes: MarmotAttachmentLocalBytes = AttachmentLocalBytesFfi {
            available: true,
            bytes: vec![0, 255, 0, 42],
        }
        .into();
        assert!(bytes.available);
        assert_eq!(
            std::slice::from_raw_parts(bytes.bytes, bytes.bytes_len),
            &[0, 255, 0, 42]
        );
        marmot_attachment_local_bytes_free(boxed(bytes));
        marmot_attachment_local_asset_list_free(ptr::null_mut());
        marmot_attachment_local_bytes_free(ptr::null_mut());
        let mut handoff_out = ptr::dangling_mut();
        assert_eq!(
            marmot_open_attachment_handoff(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                &mut handoff_out
            ),
            MarmotStatus::NullPointer
        );
        assert!(handoff_out.is_null());
        assert_eq!(
            marmot_release_attachment_handoff(ptr::null(), ptr::null()),
            MarmotStatus::NullPointer
        );
        let handoff: MarmotAttachmentHandoff = AttachmentHandoffFfi {
            lease: "ab".repeat(16),
            path: "/private/handoff/file.apk".into(),
            byte_count: 9,
            media_type: "application/vnd.android.package-archive".into(),
            file_name: "file.apk".into(),
            verification: verification(),
        }
        .into();
        assert_eq!(handoff.byte_count, 9);
        assert_eq!(handoff.verification.kind, MarmotAttachmentKind::Apk);
        assert!(!handoff.verification.file_name.is_null());
        assert!(!handoff.path.is_null());
        marmot_attachment_handoff_free(boxed(handoff));
        marmot_attachment_handoff_free(ptr::null_mut());
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(before, audit::live_allocations());
}
