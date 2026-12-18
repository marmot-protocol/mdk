use crate::CEnum;
use crate::MarmotStatus;
use crate::attachment_controls::*;
use crate::memory::{audit, boxed};
use marmot_uniffi::conversions::*;
#[test]
fn attachment_controls_c_preflight_enums_bounds_and_owned_snapshot() {
    let _guard = audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = audit::live_allocations();
    unsafe {
        let mut changed = true;
        assert_eq!(
            marmot_control_attachment(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                99,
                &raw mut changed
            ),
            MarmotStatus::InvalidArgument
        );
        assert!(!changed);
        let mut out = std::ptr::dangling_mut();
        assert_eq!(
            marmot_attachment_transfer_snapshot(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                65,
                &raw mut out
            ),
            MarmotStatus::InvalidArgument
        );
        assert!(out.is_null());
        let snapshot = MarmotAttachmentTransferSnapshot::from(AttachmentTransferSnapshotFfi {
            items: vec![AttachmentTransferStatusFfi {
                reference: Some("opaque".into()),
                state: AttachmentTransferStateFfi::Downloading,
                policy_block_reason: None,
                attempt: 2,
                received: 9,
                total: Some(10),
                retry_at: None,
            }],
        });
        let item = &*snapshot.items;
        assert_eq!(item.received, 9);
        assert!(!item.has_policy_block_reason);
        assert!(item.has_total);
        assert!(!item.has_retry_at);
        marmot_attachment_transfer_snapshot_free(boxed(snapshot));
        marmot_attachment_transfer_snapshot_free(std::ptr::null_mut());
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(before, audit::live_allocations());
}
#[test]
fn automatic_attachment_c_preflights_outputs_and_deep_frees_status() {
    let _guard = audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = audit::live_allocations();
    unsafe {
        assert_eq!(
            marmot_request_automatic_attachment(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut()
            ),
            MarmotStatus::NullPointer
        );
        let mut applied = true;
        assert_eq!(
            marmot_set_attachment_automatic_permission(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                &mut applied
            ),
            MarmotStatus::NullPointer
        );
        assert!(!applied);
        let result = MarmotAutomaticAttachmentRequest::from(AutomaticAttachmentRequestFfi {
            newly_queued: false,
            status: AttachmentTransferStatusFfi {
                reference: Some("opaque reference".to_owned()),
                state: AttachmentTransferStateFfi::PolicyBlocked,
                policy_block_reason: Some(PolicyBlockReasonFfi::UntrustedHost),
                attempt: 1,
                received: 0,
                total: None,
                retry_at: None,
            },
        });
        assert_eq!(
            result.status.state as u32,
            MarmotAttachmentTransferState::PolicyBlocked as u32
        );
        assert!(result.status.has_policy_block_reason);
        assert_eq!(
            result.status.policy_block_reason,
            MarmotPolicyBlockReason::UntrustedHost
        );
        marmot_automatic_attachment_request_free(boxed(result));
        marmot_automatic_attachment_request_free(std::ptr::null_mut());
        let policy_c = MarmotAutomaticFetchPolicy::from(AutomaticFetchPolicyFfi {
            images: AutoFetchNetworkRuleFfi::Always,
            videos: AutoFetchNetworkRuleFfi::UnmeteredOnly,
            audio: AutoFetchNetworkRuleFfi::Always,
            files: AutoFetchNetworkRuleFfi::Never,
            remote_avatars: AutoFetchNetworkRuleFfi::Always,
            sender_audience: AutoFetchSenderAudienceFfi::TrustedOnly,
            host_policy: AutoFetchHostPolicyFfi::TrustedServersOnly,
        });
        assert_eq!(
            policy_c.files as u32,
            MarmotAutoFetchNetworkRule::Never as u32
        );
        assert_eq!(
            policy_c.sender_audience as u32,
            MarmotAutoFetchSenderAudience::TrustedOnly as u32
        );
        marmot_automatic_fetch_policy_free(boxed(policy_c));
        marmot_automatic_fetch_policy_free(std::ptr::null_mut());
        // Invalid discriminant rejected cleanly before async dispatch.
        let mut applied_net = true;
        assert_eq!(
            marmot_set_runtime_network_class(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                99,
                &mut applied_net
            ),
            MarmotStatus::InvalidArgument
        );
        assert!(!applied_net);
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(audit::live_allocations(), before);
}
/// `StorageBlocked` is appended, so every earlier discriminant keeps its value.
#[test]
fn storage_blocked_transfer_state_is_appended_to_the_abi() {
    assert_eq!(
        MarmotAttachmentTransferState::from(AttachmentTransferStateFfi::StorageBlocked) as u32,
        17
    );
    assert_eq!(
        MarmotAttachmentTransferState::from(AttachmentTransferStateFfi::RetryExhausted) as u32,
        16
    );
    assert_eq!(
        MarmotAttachmentTransferState::from_c(17).unwrap(),
        MarmotAttachmentTransferState::StorageBlocked
    );
    assert_eq!(
        MarmotAttachmentTransferState::from_c(19),
        Err(MarmotStatus::InvalidArgument)
    );
}
/// `CleanedBySetting` is appended after `StorageBlocked`.
#[test]
fn cleaned_by_setting_transfer_state_is_appended_to_the_abi() {
    assert_eq!(
        MarmotAttachmentTransferState::from(AttachmentTransferStateFfi::CleanedBySetting) as u32,
        18
    );
    assert_eq!(
        MarmotAttachmentTransferState::from_c(18).unwrap(),
        MarmotAttachmentTransferState::CleanedBySetting
    );
}

#[test]
fn transfer_targets_validate_strings_before_the_client_but_asset_lookups_do_not() {
    use crate::attachment_access::{MarmotAttachmentLocalTarget, marmot_attachment_local_assets};
    use crate::subscriptions::attachment_controls::marmot_subscribe_attachment_transfers;
    use std::ptr::{dangling_mut, null};

    let target = MarmotAttachmentLocalTarget {
        message_id_hex: c"\xff".as_ptr(),
        source_message_id_hex: c"source".as_ptr(),
        attachment_index: 0,
    };
    unsafe {
        let mut assets = dangling_mut();
        assert_eq!(
            marmot_attachment_local_assets(null(), null(), null(), &target, 1, &mut assets),
            MarmotStatus::NullPointer
        );
        assert_eq!(
            crate::status::take_last_error().as_deref(),
            Some("client handle was NULL")
        );
        assert!(assets.is_null());
        let mut snapshot = dangling_mut();
        assert_eq!(
            marmot_attachment_transfer_snapshot(null(), null(), null(), &target, 1, &mut snapshot),
            MarmotStatus::InvalidUtf8
        );
        assert!(snapshot.is_null());
        let mut stream = dangling_mut();
        assert_eq!(
            marmot_subscribe_attachment_transfers(null(), null(), null(), &target, 1, &mut stream),
            MarmotStatus::InvalidUtf8
        );
        assert!(stream.is_null());
    }
}
