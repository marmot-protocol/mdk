//! Attachment controls and source-bound transfer snapshots. Calls block: use off the UI thread.
use crate::attachment_access::MarmotAttachmentLocalTarget;
use crate::commands::{
    deliver, deliver_opt_string, deliver_scalar, deliver_string, deliver_unit, try_arg,
};
use crate::macros::{CEnum, c_enum, c_mirror};
use crate::memory::required_str;
use crate::types::common::MarmotStringList;
use crate::{MarmotClient, MarmotStatus, client_ref, ffi_guard, preflight_out, preflight_out_ptr};
use marmot_uniffi::conversions::*;
use std::ffi::c_char;
c_enum! {MarmotAttachmentAcquisitionMode from AttachmentAcquisitionModeFfi {NativeAutomatic,HostManaged,}}
impl From<MarmotAttachmentAcquisitionMode> for AttachmentAcquisitionModeFfi {
    fn from(mode: MarmotAttachmentAcquisitionMode) -> Self {
        match mode {
            MarmotAttachmentAcquisitionMode::NativeAutomatic => Self::NativeAutomatic,
            MarmotAttachmentAcquisitionMode::HostManaged => Self::HostManaged,
        }
    }
}
c_enum! {MarmotAttachmentControl from AttachmentControlFfi {Cancel,Retry,Remove,}}
c_enum! {MarmotAttachmentTransferState from AttachmentTransferStateFfi {Unavailable,NotRequested,Queued,Downloading,VerifyingCiphertext,Decrypting,VerifyingPlaintext,Ready,RetryScheduled,Failed,Cancelled,Paused,Removed,PolicyBlocked,PreviouslyAcquiredUnavailable,CompletedUnretained,RetryExhausted,StorageBlocked,CleanedBySetting,}}
c_enum! { #[derive(Default)] MarmotPolicyBlockReason from PolicyBlockReasonFfi { #[default] NetworkOrCategory, UntrustedSender, UntrustedHost, SizeLimit, Disabled, } }
c_enum! { MarmotAutoFetchNetworkRule from AutoFetchNetworkRuleFfi { Never, UnmeteredOnly, Always, } }
impl From<MarmotAutoFetchNetworkRule> for AutoFetchNetworkRuleFfi {
    fn from(rule: MarmotAutoFetchNetworkRule) -> Self {
        match rule {
            MarmotAutoFetchNetworkRule::Never => Self::Never,
            MarmotAutoFetchNetworkRule::UnmeteredOnly => Self::UnmeteredOnly,
            MarmotAutoFetchNetworkRule::Always => Self::Always,
        }
    }
}
c_enum! { MarmotAutoFetchSenderAudience from AutoFetchSenderAudienceFfi { AllMembers, TrustedOnly, } }
impl From<MarmotAutoFetchSenderAudience> for AutoFetchSenderAudienceFfi {
    fn from(audience: MarmotAutoFetchSenderAudience) -> Self {
        match audience {
            MarmotAutoFetchSenderAudience::AllMembers => Self::AllMembers,
            MarmotAutoFetchSenderAudience::TrustedOnly => Self::TrustedOnly,
        }
    }
}
c_enum! { MarmotAutoFetchHostPolicy from AutoFetchHostPolicyFfi { TrustedServersOnly, AllowSenderLocators, } }
impl From<MarmotAutoFetchHostPolicy> for AutoFetchHostPolicyFfi {
    fn from(policy: MarmotAutoFetchHostPolicy) -> Self {
        match policy {
            MarmotAutoFetchHostPolicy::TrustedServersOnly => Self::TrustedServersOnly,
            MarmotAutoFetchHostPolicy::AllowSenderLocators => Self::AllowSenderLocators,
        }
    }
}
c_enum! { MarmotRuntimeNetworkClass from RuntimeNetworkClassFfi { Unknown, Offline, Metered, Unmetered, Restricted, } }
impl From<MarmotRuntimeNetworkClass> for RuntimeNetworkClassFfi {
    fn from(class: MarmotRuntimeNetworkClass) -> Self {
        match class {
            MarmotRuntimeNetworkClass::Unknown => Self::Unknown,
            MarmotRuntimeNetworkClass::Offline => Self::Offline,
            MarmotRuntimeNetworkClass::Metered => Self::Metered,
            MarmotRuntimeNetworkClass::Unmetered => Self::Unmetered,
            MarmotRuntimeNetworkClass::Restricted => Self::Restricted,
        }
    }
}
c_mirror! { MarmotAutomaticFetchPolicy from AutomaticFetchPolicyFfi, free marmot_automatic_fetch_policy_free {
    copy images: MarmotAutoFetchNetworkRule,
    copy videos: MarmotAutoFetchNetworkRule,
    copy audio: MarmotAutoFetchNetworkRule,
    copy files: MarmotAutoFetchNetworkRule,
    copy remote_avatars: MarmotAutoFetchNetworkRule,
    copy sender_audience: MarmotAutoFetchSenderAudience,
    copy host_policy: MarmotAutoFetchHostPolicy,
}}
/// Borrowed automatic fetch policy input. Each field is the `u32` discriminant
/// of the corresponding `MarmotAutoFetch*` enum.
#[repr(C)]
pub struct MarmotAutomaticFetchPolicyInput {
    pub images: u32,
    pub videos: u32,
    pub audio: u32,
    pub files: u32,
    pub remote_avatars: u32,
    pub sender_audience: u32,
    pub host_policy: u32,
}
c_mirror! {MarmotAttachmentDownloadPolicy from AttachmentDownloadPolicyFfi, free marmot_attachment_download_policy_free {
 copy automatic: bool, copy retained_bytes: u64, copy disk_reserve: u64, copy transfer_limit: u64,
}}
/// Borrowed policy input. Nonzero automatic enables acquisition.
#[repr(C)]
pub struct MarmotAttachmentDownloadPolicyInput {
    pub automatic: u8,
    pub retained_bytes: u64,
    pub disk_reserve: u64,
    pub transfer_limit: u64,
}
c_mirror! {MarmotAttachmentTransferStatus from AttachmentTransferStatusFfi {
 opt_str reference,copy state: MarmotAttachmentTransferState,
 opt_copy has_policy_block_reason/policy_block_reason: MarmotPolicyBlockReason,
 copy attempt: u64,copy received: u64,
 opt_copy has_total/total: u64,opt_copy has_retry_at/retry_at: u64,
}}
c_mirror! {MarmotAttachmentTransferSnapshot from AttachmentTransferSnapshotFfi, free marmot_attachment_transfer_snapshot_free {
 vec items/items_len: MarmotAttachmentTransferStatus,
}}
pub(crate) unsafe fn read_targets(
    targets: *const MarmotAttachmentLocalTarget,
    len: usize,
) -> Result<Vec<AttachmentLocalTargetFfi>, MarmotStatus> {
    if len > marmot_uniffi::MAX_ATTACHMENT_ASSET_LOOKUPS {
        crate::status::set_last_error("too many attachment targets");
        return Err(MarmotStatus::InvalidArgument);
    }
    let slice = if len == 0 {
        &[]
    } else {
        if targets.is_null() {
            return Err(MarmotStatus::NullPointer);
        }
        unsafe { std::slice::from_raw_parts(targets, len) }
    };
    slice
        .iter()
        .map(|t| {
            Ok(AttachmentLocalTargetFfi {
                message_id_hex: unsafe { required_str(t.message_id_hex) }?,
                source_message_id_hex: unsafe { required_str(t.source_message_id_hex) }?,
                attachment_index: t.attachment_index,
            })
        })
        .collect()
}
/// Read the effective durable policy.
/// # Safety
/// Client and strings must be live, out writable. Free the returned record.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_attachment_download_policy(
    client: *const MarmotClient,
    account_ref: *const c_char,
    out: *mut *mut MarmotAttachmentDownloadPolicy,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out_ptr(out) });
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        unsafe {
            deliver(
                client.block_on(client.marmot.attachment_download_policy(account)),
                out,
            )
        }
    })
}
/// Persist policy. Disable pauses automatic work but preserves explicit transfers and cached bytes.
/// # Safety
/// Client, strings and policy must be live throughout this call. Inputs are borrowed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_set_attachment_download_policy(
    client: *const MarmotClient,
    account_ref: *const c_char,
    policy: *const MarmotAttachmentDownloadPolicyInput,
) -> MarmotStatus {
    ffi_guard(|| {
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        let Some(p) = (unsafe { policy.as_ref() }) else {
            return MarmotStatus::NullPointer;
        };
        deliver_unit(
            client.block_on(client.marmot.set_attachment_download_policy(
                account,
                AttachmentDownloadPolicyFfi {
                    automatic: p.automatic != 0,
                    retained_bytes: p.retained_bytes,
                    disk_reserve: p.disk_reserve,
                    transfer_limit: p.transfer_limit,
                },
            )),
        )
    })
}
/// Apply a MarmotAttachmentControl discriminant to an opaque reference.
/// # Safety
/// Client/strings must be live and out writable. No inputs are retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_control_attachment(
    client: *const MarmotClient,
    account_ref: *const c_char,
    reference: *const c_char,
    control: u32,
    out: *mut bool,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out(out) });
        let control = try_arg!(MarmotAttachmentControl::from_c(control));
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        let reference = try_arg!(unsafe { required_str(reference) });
        unsafe {
            deliver_scalar(
                client.block_on(client.marmot.control_attachment(
                    account,
                    reference,
                    match control {
                        MarmotAttachmentControl::Cancel => AttachmentControlFfi::Cancel,
                        MarmotAttachmentControl::Retry => AttachmentControlFfi::Retry,
                        MarmotAttachmentControl::Remove => AttachmentControlFfi::Remove,
                    },
                )),
                out,
            )
        }
    })
}
/// Join/promote the current slot without resetting retry budgets or backoff.
/// Cancellation/removal require separate recovery; NULL result is unavailable.
/// # Safety
/// Client, strings and target must be live; out writable. Free returned string with marmot_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_request_explicit_attachment(
    client: *const MarmotClient,
    account_ref: *const c_char,
    group_id_hex: *const c_char,
    target: *const MarmotAttachmentLocalTarget,
    out: *mut *mut c_char,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out_ptr(out) });
        let target = try_arg!(unsafe { read_targets(target, 1) }).remove(0);
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        let group = try_arg!(unsafe { required_str(group_id_hex) });
        unsafe {
            deliver_opt_string(
                client.block_on(
                    client
                        .marmot
                        .request_explicit_attachment(account, group, target),
                ),
                out,
            )
        }
    })
}
/// Explicitly request the current slot, including after cancellation/removal. NULL result is unavailable.
/// # Safety
/// Client, strings and target must be live; out writable. Free returned string with marmot_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_download_attachment_again(
    client: *const MarmotClient,
    account_ref: *const c_char,
    group_id_hex: *const c_char,
    target: *const MarmotAttachmentLocalTarget,
    out: *mut *mut c_char,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out_ptr(out) });
        let target = try_arg!(unsafe { read_targets(target, 1) }).remove(0);
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        let group = try_arg!(unsafe { required_str(group_id_hex) });
        unsafe {
            deliver_opt_string(
                client.block_on(
                    client
                        .marmot
                        .download_attachment_again(account, group, target),
                ),
                out,
            )
        }
    })
}
/// Read up to 64 progress entries in input order. No network demand is created.
/// # Safety
/// Inputs must be live; targets may be NULL only for zero length; out writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_attachment_transfer_snapshot(
    client: *const MarmotClient,
    account_ref: *const c_char,
    group_id_hex: *const c_char,
    targets: *const MarmotAttachmentLocalTarget,
    targets_len: usize,
    out: *mut *mut MarmotAttachmentTransferSnapshot,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out_ptr(out) });
        let targets = try_arg!(unsafe { read_targets(targets, targets_len) });
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        let group = try_arg!(unsafe { required_str(group_id_hex) });
        unsafe {
            deliver(
                client.block_on(
                    client
                        .marmot
                        .attachment_transfer_snapshot(account, group, targets),
                ),
                out,
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{audit, boxed};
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
                result.status.policy_block_reason as u32,
                MarmotPolicyBlockReason::UntrustedHost as u32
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
            MarmotAttachmentTransferState::from(AttachmentTransferStateFfi::CleanedBySetting)
                as u32,
            18
        );
        assert_eq!(
            MarmotAttachmentTransferState::from_c(18).unwrap(),
            MarmotAttachmentTransferState::CleanedBySetting
        );
    }
}

c_mirror! {MarmotAutomaticAttachmentRequest from AutomaticAttachmentRequestFfi, free marmot_automatic_attachment_request_free {
 rec status: MarmotAttachmentTransferStatus,
 copy newly_queued: bool,
}}
/// Borrowed runtime permission. All fields are boolean integers (nonzero = true).
#[repr(C)]
pub struct MarmotAttachmentAutomaticPermissionInput {
    pub images: u8,
    pub videos: u8,
    pub audio: u8,
    pub files: u8,
}
/// Revoke automatic permission and return a single-use generation.
/// # Safety
/// Client and account must be live, out writable. Free with marmot_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_begin_attachment_permission_update(
    client: *const MarmotClient,
    account_ref: *const c_char,
    out: *mut *mut c_char,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out_ptr(out) });
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        unsafe {
            deliver_string(
                client.block_on(client.marmot.begin_attachment_permission_update(account)),
                out,
            )
        }
    })
}
/// Apply permission only for the current unused generation.
/// # Safety
/// Inputs must be live and permission nonnull, out writable. Inputs are borrowed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_set_attachment_automatic_permission(
    client: *const MarmotClient,
    account_ref: *const c_char,
    generation: *const c_char,
    permission: *const MarmotAttachmentAutomaticPermissionInput,
    out: *mut bool,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out(out) });
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        let generation = try_arg!(unsafe { required_str(generation) });
        let Some(p) = (unsafe { permission.as_ref() }) else {
            return MarmotStatus::NullPointer;
        };
        let permission = AttachmentAutomaticPermissionFfi {
            images: p.images != 0,
            videos: p.videos != 0,
            audio: p.audio != 0,
            files: p.files != 0,
        };
        unsafe {
            deliver_scalar(
                client.block_on(
                    client
                        .marmot
                        .set_attachment_automatic_permission(account, generation, permission),
                ),
                out,
            )
        }
    })
}
/// Read the account's durable automatic fetch policy.
/// # Safety
/// Client and strings must be live, out writable. Free the returned record with
/// `marmot_automatic_fetch_policy_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_automatic_fetch_policy(
    client: *const MarmotClient,
    account_ref: *const c_char,
    out: *mut *mut MarmotAutomaticFetchPolicy,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out_ptr(out) });
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        unsafe {
            deliver(
                client.block_on(client.marmot.automatic_fetch_policy(account)),
                out,
            )
        }
    })
}

/// Persist the account's durable automatic fetch policy.
/// # Safety
/// Client, strings and policy must be live throughout this call. Inputs are borrowed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_set_automatic_fetch_policy(
    client: *const MarmotClient,
    account_ref: *const c_char,
    policy: *const MarmotAutomaticFetchPolicyInput,
) -> MarmotStatus {
    ffi_guard(|| {
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        let Some(p) = (unsafe { policy.as_ref() }) else {
            return MarmotStatus::NullPointer;
        };
        let policy = AutomaticFetchPolicyFfi {
            images: try_arg!(MarmotAutoFetchNetworkRule::from_c(p.images)).into(),
            videos: try_arg!(MarmotAutoFetchNetworkRule::from_c(p.videos)).into(),
            audio: try_arg!(MarmotAutoFetchNetworkRule::from_c(p.audio)).into(),
            files: try_arg!(MarmotAutoFetchNetworkRule::from_c(p.files)).into(),
            remote_avatars: try_arg!(MarmotAutoFetchNetworkRule::from_c(p.remote_avatars)).into(),
            sender_audience: try_arg!(MarmotAutoFetchSenderAudience::from_c(p.sender_audience))
                .into(),
            host_policy: try_arg!(MarmotAutoFetchHostPolicy::from_c(p.host_policy)).into(),
        };
        deliver_unit(client.block_on(client.marmot.set_automatic_fetch_policy(account, policy)))
    })
}

/// Revoke current runtime network approval and issue a single-use generation token.
/// # Safety
/// Client and strings must be live, out writable. Free returned string with `marmot_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_begin_network_class_update(
    client: *const MarmotClient,
    account_ref: *const c_char,
    out: *mut *mut c_char,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out_ptr(out) });
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        unsafe {
            deliver_string(
                client.block_on(client.marmot.begin_network_class_update(account)),
                out,
            )
        }
    })
}

/// Apply a runtime-only OS network classification (`MarmotRuntimeNetworkClass` discriminant)
/// for the current unused generation.
/// # Safety
/// Client and strings must be live, out writable. Inputs are borrowed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_set_runtime_network_class(
    client: *const MarmotClient,
    account_ref: *const c_char,
    generation: *const c_char,
    network_class: u32,
    out: *mut bool,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out(out) });
        let network_class: RuntimeNetworkClassFfi =
            try_arg!(MarmotRuntimeNetworkClass::from_c(network_class)).into();
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        let generation = try_arg!(unsafe { required_str(generation) });
        unsafe {
            deliver_scalar(
                client.block_on(client.marmot.set_runtime_network_class(
                    account,
                    generation,
                    network_class,
                )),
                out,
            )
        }
    })
}

/// List explicitly trusted sender public keys (lowercase 64-char hex) for this account.
/// # Safety
/// Client and strings must be live, out writable. Free returned list with `marmot_string_list_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_trusted_fetch_senders(
    client: *const MarmotClient,
    account_ref: *const c_char,
    out: *mut *mut MarmotStringList,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out_ptr(out) });
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        unsafe {
            deliver(
                client.block_on(client.marmot.trusted_fetch_senders(account)),
                out,
            )
        }
    })
}

/// Add (nonzero `trusted`) or remove (`trusted == 0`) a sender pubkey in this account's allowlist.
/// # Safety
/// Client and strings must be live, out writable. Inputs are borrowed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_set_trusted_fetch_sender(
    client: *const MarmotClient,
    account_ref: *const c_char,
    public_key_hex: *const c_char,
    trusted: u8,
    out: *mut bool,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out(out) });
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        let pubkey = try_arg!(unsafe { required_str(public_key_hex) });
        unsafe {
            deliver_scalar(
                client.block_on(client.marmot.set_trusted_fetch_sender(
                    account,
                    pubkey,
                    trusted != 0,
                )),
                out,
            )
        }
    })
}

/// Clear all explicitly trusted sender public keys for this account.
/// # Safety
/// Client and strings must be live, out writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_clear_trusted_fetch_senders(
    client: *const MarmotClient,
    account_ref: *const c_char,
    out: *mut bool,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out(out) });
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        unsafe {
            deliver_scalar(
                client.block_on(client.marmot.clear_trusted_fetch_senders(account)),
                out,
            )
        }
    })
}

/// Idempotent automatic demand, preserving suppression, history and retry budget.
/// # Safety
/// Inputs must be live, target nonnull, out writable. Free the returned record.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_request_automatic_attachment(
    client: *const MarmotClient,
    account_ref: *const c_char,
    group_id_hex: *const c_char,
    target: *const MarmotAttachmentLocalTarget,
    out: *mut *mut MarmotAutomaticAttachmentRequest,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out_ptr(out) });
        let target = try_arg!(unsafe { read_targets(target, 1) }).remove(0);
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        let group = try_arg!(unsafe { required_str(group_id_hex) });
        unsafe {
            deliver(
                client.block_on(
                    client
                        .marmot
                        .request_automatic_attachment(account, group, target),
                ),
                out,
            )
        }
    })
}
