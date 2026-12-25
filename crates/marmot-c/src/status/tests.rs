use crate::status::*;
use marmot_uniffi::MarmotKitError;

#[test]
fn attachment_configuration_errors_have_distinct_status_codes() {
    assert_eq!(
        status_from_error(&MarmotKitError::AttachmentModeRequired),
        MarmotStatus::AttachmentModeRequired
    );
    assert_eq!(
        status_from_error(&MarmotKitError::AttachmentAccountSignedOut),
        MarmotStatus::AttachmentAccountSignedOut
    );
}

#[test]
fn onboarding_status_codes_preserve_the_master_group_removed_value() {
    assert_eq!(MarmotStatus::GroupRemoved as i32, 63);
    assert_eq!(MarmotStatus::OnboardingActionUnavailable as i32, 64);
    assert_eq!(MarmotStatus::OnboardingRequired as i32, 65);
}

#[test]
fn reference_unrepresentable_status_value_is_pinned_for_the_c_abi() {
    assert_eq!(MarmotStatus::ReferenceUnrepresentable as i32, 140);
}

#[test]
fn every_runtime_error_variant_maps_to_a_distinct_status() {
    let _guard = crate::memory::audit::test_lock();
    // Every `MarmotKitError` variant, in declaration order. `status_from_error`'s
    // exhaustive match forces a new arm for a new variant; add the variant
    // here too so a duplicated or renumbered stable status cannot pass.
    let variants: Vec<MarmotKitError> = vec![
        MarmotKitError::EventTooLarge {
            artifact: marmot_uniffi::OversizedArtifactFfi::Other,
            size_class: marmot_uniffi::EventSizeClassFfi::Under64Kib,
        },
        MarmotKitError::AttachmentModeRequired,
        MarmotKitError::AttachmentAccountSignedOut,
        MarmotKitError::ConversationWindowMessageNotRetained,
        MarmotKitError::ConversationWindowInvalidLimit,
        MarmotKitError::ConversationWindowStale,
        MarmotKitError::ConversationWindowWrongGeneration,
        MarmotKitError::ConversationWindowAnchorOutside,
        MarmotKitError::ConversationWindowClosed,
        MarmotKitError::ConversationWindowNotReady,
        MarmotKitError::ConversationWindowTimedOut,
        MarmotKitError::InvalidAppComponent {
            details: "reserved id".into(),
        },
        MarmotKitError::ConversationWindowInvalidTarget,
        MarmotKitError::ConversationWindowQuery {
            details: "test".into(),
        },
        MarmotKitError::ConversationWindowPresentation {
            details: "test".into(),
        },
        MarmotKitError::MessageDraftRevisionConflict,
        MarmotKitError::UserBlocked,
        MarmotKitError::BlockListUnavailable,
        MarmotKitError::BlockPublicationUncertain,
        MarmotKitError::ModerationReportingNotConfigured,
        MarmotKitError::InvalidModerationReportConfig {
            details: "relay 0 is unsafe".into(),
        },
        MarmotKitError::InvalidReportedPublicKey,
        MarmotKitError::CannotReportSelf,
        MarmotKitError::ModerationReportRateLimited,
        MarmotKitError::InvalidEditTarget,
        MarmotKitError::ChatWindowInvalidLimit,
        MarmotKitError::ChatWindowStale,
        MarmotKitError::ChatWindowAnchorOutside,
        MarmotKitError::ChatWindowClosed,
        MarmotKitError::ChatWindowQuery {
            details: "query".into(),
        },
        MarmotKitError::InvalidChatListQuery {
            reason: marmot_uniffi::conversions::ChatListQueryErrorFfi::SharedChild,
        },
        MarmotKitError::ConsentRequired,
        MarmotKitError::InvalidProductAnalyticsConfiguration,
        MarmotKitError::InvalidProductObservation,
        MarmotKitError::DuplicateIdentity {
            account: "a".into(),
        },
        MarmotKitError::UnknownAccount {
            account_ref: "a".into(),
        },
        MarmotKitError::UnknownGroup {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::GroupInviteNotPending,
        MarmotKitError::PeerPqKeyUnconfirmed,
        MarmotKitError::CreatedGroupProjectionUnavailable {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::CreatedGroupMemberReportUnavailable {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::InvalidGroupMembershipPage { max_groups: 1 },
        MarmotKitError::InvalidCachedIdentityPage { max_accounts: 1 },
        MarmotKitError::InvalidPublicEventReferences { max_references: 1 },
        MarmotKitError::GroupHydrationPending {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::DirectConversationIndexNotReady,
        MarmotKitError::ChatPresentationNotReady,
        MarmotKitError::InvalidChatPin {
            details: "d".into(),
        },
        MarmotKitError::InvalidMessageDraft {
            details: "d".into(),
        },
        MarmotKitError::InvalidMediaReference {
            details: "d".into(),
        },
        MarmotKitError::MediaReferenceStaleEpoch {
            source_epoch: 2,
            current_epoch: 3,
        },
        MarmotKitError::MediaReferenceEpochUnsettled { source_epoch: 2 },
        MarmotKitError::MediaAttachmentRejected {
            kind: marmot_uniffi::conversions::MediaAttachmentRejectionKindFfi::MissingField,
            details: "d".into(),
        },
        MarmotKitError::MediaUnfetchable {
            details: "d".into(),
        },
        MarmotKitError::MediaDownloadFailed {
            details: "d".into(),
        },
        MarmotKitError::HeldForBlockedAccount,
        MarmotKitError::InvalidHex {
            details: "d".into(),
        },
        MarmotKitError::InvalidIdentity {
            details: "d".into(),
        },
        MarmotKitError::InvalidKeyPackageEvent {
            details: "d".into(),
        },
        MarmotKitError::MissingKeyPackage {
            account: "a".into(),
            reason: marmot_uniffi::MissingKeyPackageReasonFfi::NotFound,
        },
        MarmotKitError::MissingMemberInboxRoute {
            account: "a".into(),
        },
        MarmotKitError::DirectoryLookupIncomplete {
            account: "a".into(),
        },
        MarmotKitError::Publish {
            details: "d".into(),
        },
        MarmotKitError::FollowListUnavailable,
        MarmotKitError::FollowListTooLarge,
        MarmotKitError::TransportClosed,
        MarmotKitError::RuntimeBusy,
        MarmotKitError::AccountSessionBusy,
        MarmotKitError::AccountSetupRecoveryRequired,
        MarmotKitError::AccountSetupRetryRequired,
        MarmotKitError::OnboardingActionUnavailable,
        MarmotKitError::OnboardingRequired,
        MarmotKitError::AccountSetupResetNotApplicable,
        MarmotKitError::AccountSetupKeyPackageRecoveryAvailable,
        MarmotKitError::RuntimeStopping,
        MarmotKitError::AccountCatchUp {
            details: "d".into(),
        },
        MarmotKitError::NotGroupAdmin {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::AdminCannotSelfRemove {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::LeaveAlreadyRequested {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::LeaveNotBlocked {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::WouldRemoveLastAdmin {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::DisbandingUnsupportedMembers {
            group_id_hex: "aa".into(),
            member_ids_hex: vec!["bb".into()],
        },
        MarmotKitError::DisbandingNotEnabled {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::AccountDevicesActivationRefused {
            group_id_hex: "aa".into(),
            reason: marmot_uniffi::AccountDevicesActivationFfi::MembersNeedUpdate,
        },
        MarmotKitError::GroupDisbanding {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::GroupRemoved {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::GroupCatchingUp {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::GroupCommitUndelivered {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::GroupCommitPending {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::ReactionNotFound,
        MarmotKitError::NoUsableRelay,
        MarmotKitError::IncompatibleKeyPackage,
        MarmotKitError::RelayCheckRunning,
        MarmotKitError::RelayWarningNotDismissible,
        MarmotKitError::StaleRelayRepairProposal,
        MarmotKitError::RatchetTreeBlobUploadFailed,
        MarmotKitError::MemberNotInGroup {
            group_id_hex: "aa".into(),
            member_id_hex: "bb".into(),
        },
        MarmotKitError::AlreadyAdmin {
            group_id_hex: "aa".into(),
            member_id_hex: "bb".into(),
        },
        MarmotKitError::NotAdmin {
            group_id_hex: "aa".into(),
            member_id_hex: "bb".into(),
        },
        MarmotKitError::StorageBusy {
            details: "d".into(),
        },
        MarmotKitError::StorageClosed {
            details: "d".into(),
        },
        MarmotKitError::StorageFull {
            details: "d".into(),
        },
        MarmotKitError::SecretNotFound {
            details: "d".into(),
        },
        MarmotKitError::KeystoreUnavailable {
            details: "d".into(),
        },
        MarmotKitError::EmptyPassphrase,
        MarmotKitError::EncryptionFailed {
            details: "d".into(),
        },
        MarmotKitError::Io {
            details: "d".into(),
        },
        MarmotKitError::ExternalSignerUnavailable {
            account: "a".into(),
        },
        MarmotKitError::ExternalSignerUnanswered {
            account: "a".into(),
        },
        MarmotKitError::ExternalSignerMismatch,
        MarmotKitError::ExternalSignerRejected,
        MarmotKitError::GroupSendQueueFull {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::GroupUnrecoverableRepairRequired {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::InvalidSticker {
            details: "d".into(),
        },
        MarmotKitError::StickerNotFound,
        MarmotKitError::StickerNetwork {
            details: "d".into(),
        },
        MarmotKitError::StickerImport {
            details: "d".into(),
        },
        MarmotKitError::StickerImportUnsupported,
        MarmotKitError::InvalidEmojiSet {
            details: "d".into(),
        },
        MarmotKitError::EmojiSetNotFound,
        MarmotKitError::EmojiSetNetwork {
            details: "d".into(),
        },
        MarmotKitError::EmojiImageTooLarge {
            details: "d".into(),
        },
        MarmotKitError::EmojiImageUnsupported {
            details: "d".into(),
        },
        MarmotKitError::EmojiSetLimit {
            details: "d".into(),
        },
        MarmotKitError::EmojiSetChanged {
            current_event_id_hex: "d".into(),
        },
        MarmotKitError::EmojiSetInstallCancelled,
        MarmotKitError::AccountUnlinked {
            account_ref: "a".into(),
        },
        MarmotKitError::GroupRecoveryUnsettled {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::GroupRecoverySourceMismatch {
            group_id_hex: "aa".into(),
        },
        MarmotKitError::Runtime {
            details: "d".into(),
        },
        MarmotKitError::AccountWorkerBusy,
        MarmotKitError::AccountWorkerResponseTimedOut,
        MarmotKitError::Refused {
            code: "device_group_busy".into(),
        },
        MarmotKitError::NetworkPolicyUnavailable {
            details: "d".into(),
        },
        MarmotKitError::InvalidNetworkPolicy {
            details: "d".into(),
        },
    ];
    assert_eq!(MarmotStatus::GroupInviteNotPending as i32, 61);
    assert_eq!(MarmotStatus::MissingMemberInboxRoute as i32, 62);
    assert_eq!(
        status_from_error(&MarmotKitError::GroupInviteNotPending),
        MarmotStatus::GroupInviteNotPending
    );
    assert_eq!(
        status_from_error(&MarmotKitError::MissingMemberInboxRoute {
            account: "a".into()
        }),
        MarmotStatus::MissingMemberInboxRoute
    );
    assert_eq!(status_from_error(&MarmotKitError::UserBlocked) as i32, 78);
    assert_eq!(
        status_from_error(&MarmotKitError::ModerationReportingNotConfigured) as i32,
        96
    );
    assert_eq!(
        status_from_error(&MarmotKitError::ModerationReportRateLimited) as i32,
        100
    );
    let account = "33".repeat(32);
    assert_eq!(
        status_from_error(&MarmotKitError::DirectoryLookupIncomplete {
            account: account.clone()
        }) as i32,
        104
    );
    assert!(!take_last_error().unwrap().contains(&account));
    assert_eq!(
        status_from_error(&MarmotKitError::InvalidEditTarget) as i32,
        105
    );
    assert_eq!(
        status_from_error(&MarmotKitError::StorageFull {
            details: "d".into()
        }) as i32,
        106
    );
    assert_eq!(
        status_from_error(&MarmotKitError::FollowListTooLarge) as i32,
        107
    );
    assert_eq!(
        status_from_error(&MarmotKitError::MediaReferenceStaleEpoch {
            source_epoch: 2,
            current_epoch: 3,
        }) as i32,
        108
    );
    assert_eq!(
        status_from_error(&MarmotKitError::MediaReferenceEpochUnsettled { source_epoch: 2 }) as i32,
        109
    );
    assert_eq!(
        status_from_error(&MarmotKitError::AccountDevicesActivationRefused {
            group_id_hex: "aa".into(),
            reason: marmot_uniffi::AccountDevicesActivationFfi::NotAdmin,
        }) as i32,
        110
    );
    assert_eq!(
        status_from_error(&MarmotKitError::GroupRecoveryUnsettled {
            group_id_hex: "aa".into(),
        }) as i32,
        117
    );
    assert_eq!(
        status_from_error(&MarmotKitError::LeaveNotBlocked {
            group_id_hex: "aa".into(),
        }) as i32,
        129
    );
    assert_eq!(
        status_from_error(&MarmotKitError::CreatedGroupMemberReportUnavailable {
            group_id_hex: "aa".into(),
        }) as i32,
        130
    );
    assert_eq!(
        status_from_error(&MarmotKitError::GroupCommitPending {
            group_id_hex: "aa".into(),
        }) as i32,
        131
    );
    assert_eq!(
        status_from_error(&MarmotKitError::ReactionNotFound) as i32,
        132
    );
    assert_eq!(
        take_last_error().as_deref(),
        Some("no matching reaction to remove")
    );
    assert_eq!(
        status_from_error(&MarmotKitError::NoUsableRelay) as i32,
        133
    );
    assert_eq!(take_last_error().as_deref(), Some("no usable relay"));
    assert_eq!(
        status_from_error(&MarmotKitError::IncompatibleKeyPackage) as i32,
        134
    );
    assert_eq!(
        status_from_error(&MarmotKitError::RelayCheckRunning) as i32,
        135
    );
    assert_eq!(
        take_last_error().as_deref(),
        Some("a relay check of this account is already running")
    );
    assert_eq!(
        status_from_error(&MarmotKitError::RatchetTreeBlobUploadFailed) as i32,
        136
    );
    assert_eq!(
        take_last_error().as_deref(),
        Some("ratchet tree blob upload failed")
    );
    assert_eq!(
        status_from_error(&MarmotKitError::ExternalSignerUnanswered {
            account: "aa".repeat(32),
        }) as i32,
        137
    );
    assert_eq!(
        status_from_error(&MarmotKitError::PeerPqKeyUnconfirmed) as i32,
        138
    );
    assert_eq!(
        take_last_error().as_deref(),
        Some("a peer's quantum-safe key changed and is not yet confirmed")
    );
    assert_eq!(
        status_from_error(&MarmotKitError::HeldForBlockedAccount) as i32,
        139
    );
    assert_eq!(
        status_from_error(&MarmotKitError::RelayWarningNotDismissible) as i32,
        141
    );
    assert_eq!(
        take_last_error().as_deref(),
        Some("critical relay warnings cannot be dismissed")
    );
    assert_eq!(
        status_from_error(&MarmotKitError::StaleRelayRepairProposal) as i32,
        142
    );
    assert_eq!(
        take_last_error().as_deref(),
        Some("relay repair proposal is stale; refresh and confirm again")
    );
    assert_eq!(
        status_from_error(&MarmotKitError::Refused {
            code: "device_group_busy".into(),
        }) as i32,
        145
    );
    assert_eq!(take_last_error().as_deref(), Some("device_group_busy"));
    assert_eq!(
        status_from_error(&MarmotKitError::NetworkPolicyUnavailable {
            details: "keyring unavailable".into(),
        }) as i32,
        146
    );
    assert_eq!(
        take_last_error().as_deref(),
        Some("network policy is unavailable: keyring unavailable")
    );
    assert_eq!(
        status_from_error(&MarmotKitError::InvalidNetworkPolicy {
            details: "invalid endpoint".into(),
        }) as i32,
        147
    );
    assert_eq!(
        take_last_error().as_deref(),
        Some("invalid network policy: invalid endpoint")
    );
    assert_eq!(
        status_from_error(&MarmotKitError::GroupRecoverySourceMismatch {
            group_id_hex: "aa".into(),
        }) as i32,
        118
    );
    assert_eq!(
        status_from_error(&MarmotKitError::BlockListUnavailable) as i32,
        79
    );
    assert_eq!(
        status_from_error(&MarmotKitError::StickerImportUnsupported) as i32,
        115
    );
    assert_eq!(
        status_from_error(&MarmotKitError::AccountUnlinked {
            account_ref: "a".into()
        }) as i32,
        116
    );
    assert_eq!(
        status_from_error(&MarmotKitError::BlockPublicationUncertain) as i32,
        80
    );
    assert_eq!(
        status_from_error(&MarmotKitError::EventTooLarge {
            artifact: marmot_uniffi::OversizedArtifactFfi::Other,
            size_class: marmot_uniffi::EventSizeClassFfi::Under64Kib,
        }) as i32,
        119
    );
    assert_eq!(
        status_from_error(&MarmotKitError::InvalidEmojiSet {
            details: "d".into()
        }) as i32,
        121
    );
    assert_eq!(
        status_from_error(&MarmotKitError::EmojiSetLimit {
            details: "d".into()
        }) as i32,
        126
    );
    assert_eq!(
        status_from_error(&MarmotKitError::EmojiSetInstallCancelled) as i32,
        128
    );
    let mut seen = std::collections::BTreeSet::new();
    for err in &variants {
        let status = status_from_error(err);
        let error = format!("{err:?}");
        let variant = error.split([' ', '{', '(']).next().unwrap();
        assert_eq!(format!("{status:?}"), variant, "wrong status for {err:?}");
        assert!(
            seen.insert(status as i32),
            "duplicate status code for {err:?}"
        );
    }
    // Detail string was recorded for the last variant.
    assert!(take_last_error().is_some());
    assert!(take_last_error().is_none());
}

/// The C status column of `marmot-app`'s lower-stack error table: the
/// status follows what the error is, however the lower stack wrapped it.
#[test]
fn lower_stack_errors_get_a_status_by_kind_not_by_wrapping() {
    let mismatches: Vec<String> = marmot_app::error_kind_table::lower_stack_rows()
        .into_iter()
        .filter_map(|row| {
            let status = format!("{:?}", status_from_error(&MarmotKitError::from(&row.error)));
            (status != row.expected.c_status)
                .then(|| format!("{}: {status}, expected {}", row.name, row.expected.c_status))
        })
        .collect();
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn last_error_details_are_consumed_only_on_the_calling_thread() {
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
    set_last_error("host-thread-detail");
    let threads: Vec<_> = ["worker-one-detail", "worker-two-detail"]
        .into_iter()
        .map(|detail| {
            let barrier = std::sync::Arc::clone(&barrier);
            std::thread::spawn(move || {
                set_last_error(detail);
                barrier.wait();
                let own = take_last_error();
                let consumed = take_last_error();
                (detail, own, consumed)
            })
        })
        .collect();
    barrier.wait();
    let host = take_last_error();
    let host_consumed = take_last_error();
    for thread in threads {
        let (expected, own, consumed) = thread.join().unwrap();
        assert_eq!(own.as_deref(), Some(expected));
        assert!(consumed.is_none());
    }
    assert_eq!(host.as_deref(), Some("host-thread-detail"));
    assert!(host_consumed.is_none());
}
