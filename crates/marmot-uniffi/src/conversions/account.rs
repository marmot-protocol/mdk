//! Account summary, send summary, key-package, and user-profile FFI conversions.

use marmot_app::{
    AccountKeyPackageInventoryEntry, AccountKeyPackageLocalState, AccountKeyPackageRecord,
    AccountKeyPackageRelayEvent, AccountSetupReadiness, AccountUnread, GroupLeaveFailure,
    LocalCleanupReport, RelayFailure, SendSummary, SignOutOutcome, UserProfileMetadata,
    WipeOutcome,
};

#[derive(Clone, Debug, uniffi::Record)]
pub struct AccountSummaryFfi {
    pub label: String,
    pub account_id_hex: String,
    pub local_signing: bool,
    pub external_signing: bool,
    pub signed_out: bool,
    pub running: bool,
    /// The account's device group removed this device after its link was
    /// made; the account stays signed out here. Show that this device was
    /// unlinked and offer `sign_out_and_wipe` (mdk#2628 D67).
    pub unlinked: bool,
}

impl AccountSummaryFfi {
    pub(crate) fn from_managed(account: marmot_app::ManagedAccount) -> Self {
        Self {
            label: account.label,
            account_id_hex: account.account_id_hex,
            local_signing: account.local_signing,
            external_signing: account.external_signing,
            signed_out: account.signed_out,
            running: account.running,
            unlinked: account.unlinked,
        }
    }

    pub(crate) fn from_setup(account: marmot_account::AccountSummary) -> Self {
        Self {
            label: account.label,
            account_id_hex: account.account_id_hex,
            local_signing: account.local_signing,
            external_signing: account.external_signing,
            signed_out: account.signed_out,
            running: true,
            unlinked: account.unlinked,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AccountSetupReadinessFfi {
    Initializing,
    LocalReady,
    Publishing,
    NetworkReady,
    RecoveryRequired,
}

impl From<AccountSetupReadiness> for AccountSetupReadinessFfi {
    fn from(value: AccountSetupReadiness) -> Self {
        match value {
            AccountSetupReadiness::Initializing => Self::Initializing,
            AccountSetupReadiness::LocalReady => Self::LocalReady,
            AccountSetupReadiness::Publishing => Self::Publishing,
            AccountSetupReadiness::NetworkReady => Self::NetworkReady,
            AccountSetupReadiness::RecoveryRequired => Self::RecoveryRequired,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct IdentityCreationResultFfi {
    pub account: AccountSummaryFfi,
    pub profile: UserProfileMetadataFfi,
    pub readiness: AccountSetupReadinessFfi,
}

/// Per-account unread aggregate for the account-switcher and application
/// badge (mdk#461, mdk#1460). Computed from each account's materialized
/// chat-list projection without loading a full session/timeline, so accounts
/// that are not the active/running one are reported too.
#[derive(Clone, Debug, uniffi::Record)]
pub struct AccountUnreadFfi {
    pub account_id_hex: String,
    /// Unread messages in eligible active, accepted, unarchived conversations.
    pub unread_count: u64,
    /// Active unarchived conversations with unread messages, a manual reminder,
    /// or a pending invitation. Departed/departing groups are excluded.
    pub unread_conversations: u64,
    /// Active unarchived pending invitations (one each) and accepted manual
    /// reminders with no unread messages. Invite message counts stay suppressed.
    /// `unread_count + attention_only_conversations` is the application badge.
    pub attention_only_conversations: u64,
    /// Whether the account has any badge-worthy conversation, including a
    /// pending invitation or manual-only reminder with no unread messages.
    pub has_unread: bool,
}

impl From<AccountUnread> for AccountUnreadFfi {
    fn from(value: AccountUnread) -> Self {
        Self {
            account_id_hex: value.account_id_hex,
            unread_count: value.unread_count,
            unread_conversations: value.unread_conversations,
            attention_only_conversations: value.attention_only_conversations,
            has_unread: value.has_unread,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct SendSummaryFfi {
    pub published: u32,
    pub message_ids: Vec<String>,
    pub accept_disposition: SendAcceptDispositionFfi,
    pub maintenance_disposition: SendMaintenanceDispositionFfi,
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum SendMaintenanceDispositionFfi {
    Ready,
    PostJoinRotationPendingRetryable,
}

/// Whether an accepted send published, is retained pending convergence, or
/// has a frozen transport event whose acknowledgement is still unknown.
///
/// Neither retained state is an error. Hosts should show it as still sending
/// or unresolved rather than failed, and must not create a new semantic send
/// for `CompletionUnknown`.
#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum SendAcceptDispositionFfi {
    Published,
    AcceptedPending,
    CompletionUnknown,
}

impl From<SendSummary> for SendSummaryFfi {
    fn from(value: SendSummary) -> Self {
        Self {
            published: super::saturating_u32(value.published),
            message_ids: value.message_ids,
            accept_disposition: match value.accept_disposition {
                cgka_traits::SendAcceptDisposition::Published => {
                    SendAcceptDispositionFfi::Published
                }
                cgka_traits::SendAcceptDisposition::AcceptedPending => {
                    SendAcceptDispositionFfi::AcceptedPending
                }
                cgka_traits::SendAcceptDisposition::CompletionUnknown => {
                    SendAcceptDispositionFfi::CompletionUnknown
                }
            },
            maintenance_disposition: match value.maintenance_disposition {
                cgka_traits::SendMaintenanceDisposition::Ready => {
                    SendMaintenanceDispositionFfi::Ready
                }
                cgka_traits::SendMaintenanceDisposition::PostJoinRotationPendingRetryable => {
                    SendMaintenanceDispositionFfi::PostJoinRotationPendingRetryable
                }
            },
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AccountKeyPackageFfi {
    pub account_ref: Option<String>,
    pub account_id_hex: String,
    pub key_package_id: String,
    pub key_package_ref_hex: String,
    pub event_id_hex: String,
    pub published_at: u64,
    pub key_package_bytes: u64,
    pub source_relays: Vec<String>,
    pub local: bool,
    pub relay: bool,
}

impl From<AccountKeyPackageRecord> for AccountKeyPackageFfi {
    fn from(value: AccountKeyPackageRecord) -> Self {
        Self {
            account_ref: value.account_label,
            account_id_hex: value.account_id_hex,
            key_package_id: value.key_package_id,
            key_package_ref_hex: value.key_package_ref_hex,
            event_id_hex: value.key_package_event_id,
            published_at: value.published_at,
            key_package_bytes: value.key_package_bytes as u64,
            source_relays: value.source_relays,
            local: value.local,
            relay: value.relay,
        }
    }
}

/// Durable ownership classification for one inventory row.
///
/// Hosts should render `local_state` and `record.relay` rather than inferring
/// lifecycle from empty event IDs or `published_at`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AccountKeyPackageLocalStateFfi {
    NotLocal,
    Current,
    PendingReplacement,
    RetainedPrivateMaterial,
    OtherOwned,
}

impl From<AccountKeyPackageLocalState> for AccountKeyPackageLocalStateFfi {
    fn from(value: AccountKeyPackageLocalState) -> Self {
        match value {
            AccountKeyPackageLocalState::NotLocal => Self::NotLocal,
            AccountKeyPackageLocalState::Current => Self::Current,
            AccountKeyPackageLocalState::PendingReplacement => Self::PendingReplacement,
            AccountKeyPackageLocalState::RetainedPrivateMaterial => Self::RetainedPrivateMaterial,
            AccountKeyPackageLocalState::OtherOwned => Self::OtherOwned,
        }
    }
}

/// One KeyPackage inventory row plus its typed local provenance.
#[derive(Clone, Debug, uniffi::Record)]
pub struct AccountKeyPackageInventoryEntryFfi {
    pub record: AccountKeyPackageFfi,
    pub local_state: AccountKeyPackageLocalStateFfi,
}

impl From<AccountKeyPackageInventoryEntry> for AccountKeyPackageInventoryEntryFfi {
    fn from(value: AccountKeyPackageInventoryEntry) -> Self {
        Self {
            record: value.record.into(),
            local_state: value.local_state.into(),
        }
    }
}

/// Observed relay history for an account's kind-30443 KeyPackage events.
///
/// This is not another Published inventory: it includes current and
/// superseded events from one validated fetch window. `is_current` is the
/// winner only among those observed valid events.
#[derive(Clone, Debug, uniffi::Record)]
pub struct AccountKeyPackageRelayEventFfi {
    pub account_id_hex: String,
    pub key_package_id: String,
    pub key_package_ref_hex: String,
    pub event_id_hex: String,
    pub created_at: u64,
    pub key_package_bytes: u64,
    pub source_relays: Vec<String>,
    pub is_current: bool,
}

impl From<AccountKeyPackageRelayEvent> for AccountKeyPackageRelayEventFfi {
    fn from(value: AccountKeyPackageRelayEvent) -> Self {
        Self {
            account_id_hex: value.account_id_hex,
            key_package_id: value.key_package_id,
            key_package_ref_hex: value.key_package_ref_hex,
            event_id_hex: value.key_package_event_id,
            created_at: value.created_at,
            key_package_bytes: value.key_package_bytes as u64,
            source_relays: value.source_relays,
            is_current: value.is_current,
        }
    }
}

#[derive(Clone, Debug, Default, uniffi::Record)]
pub struct UserProfileMetadataFfi {
    pub name: Option<String>,
    pub display_name: Option<String>,
    pub about: Option<String>,
    pub picture: Option<String>,
    #[uniffi(default = None)]
    pub banner: Option<String>,
    pub nip05: Option<String>,
    pub lud16: Option<String>,
}

impl From<UserProfileMetadata> for UserProfileMetadataFfi {
    fn from(value: UserProfileMetadata) -> Self {
        Self {
            name: value.name,
            display_name: value.display_name,
            about: value.about,
            picture: value.picture,
            banner: value.banner,
            nip05: value.nip05,
            lud16: value.lud16,
        }
    }
}

/// One row of [`crate::Marmot::cached_identity_projections`].
///
/// `profile` is the only signal that remotely cached kind:0 metadata is
/// available. `resolved_name` may come from a local account label and must not
/// be treated as remote identity.
#[derive(Clone, Debug, Default, uniffi::Record)]
pub struct CachedIdentityProjectionFfi {
    pub requested_id: String,
    pub account_id_hex: Option<String>,
    pub profile: Option<UserProfileMetadataFfi>,
    pub local_label: Option<String>,
    pub resolved_name: Option<String>,
}

impl From<marmot_app::CachedIdentityProjection> for CachedIdentityProjectionFfi {
    fn from(value: marmot_app::CachedIdentityProjection) -> Self {
        Self {
            requested_id: value.requested_id,
            account_id_hex: value.account_id_hex,
            profile: value.profile.map(Into::into),
            local_label: value.local_label,
            resolved_name: value.resolved_name,
        }
    }
}

impl From<UserProfileMetadataFfi> for UserProfileMetadata {
    fn from(value: UserProfileMetadataFfi) -> Self {
        Self {
            name: value.name,
            display_name: value.display_name,
            about: value.about,
            picture: value.picture,
            banner: value.banner,
            nip05: value.nip05,
            lud16: value.lud16,
            created_at: 0,
            source_relays: vec![],
            extra: Default::default(),
        }
    }
}

/// Structured result of `signOutAndWipe`. Every stage of the destructive
/// sign-out is reported independently so the app can render progress and a
/// partial-failure sheet.
#[derive(Clone, Debug, Default, uniffi::Record)]
pub struct WipeOutcomeFfi {
    /// Active MLS groups whose member Leave completed its submission.
    /// Queued member Leaves appear in group_leave_failures.
    /// An admin Leave or an already pending Leave counts once the device
    /// sees its removal. A peer must commit a member's SelfRemove to remove it.
    /// Chats already removed from this device or disbanded are skipped.
    /// Local cleanup still runs when a group leave is unfinished.
    pub groups_left: u32,
    /// Per-group leave failures. Best-effort: the wipe does not abort on these.
    pub group_leave_failures: Vec<GroupLeaveFailureFfi>,
    /// `1` when a relay accepted the deletion of this device's KeyPackage
    /// slot, otherwise `0`.
    pub key_packages_deleted: u32,
    /// KeyPackage slot deletion failures.
    pub key_package_failures: Vec<RelayFailureFfi>,
    /// Local cleanup (MLS DB, media cache, SQL row, secret-store nsec) result.
    pub local_cleanup: LocalCleanupReportFfi,
    /// Chats this device did not leave itself because another of the
    /// account's devices takes it out of them: it signed out through its
    /// siblings.
    pub groups_left_to_siblings: u32,
    /// This device could not ask its siblings to take it out within about 30
    /// seconds, so it tried to leave every chat itself; one it could not
    /// leave is in `group_leave_failures`. Tell the user its other devices
    /// could not be asked: they may still list it until the user removes it
    /// from one of them.
    pub siblings_not_reached: bool,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupLeaveFailureFfi {
    pub group_id_hex: String,
    pub reason: String,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct RelayFailureFfi {
    pub event_id_hex: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, uniffi::Record)]
pub struct LocalCleanupReportFfi {
    pub completed: bool,
    pub reason: Option<String>,
}

/// Structured result of the non-destructive `signOut`. The account's local
/// state is kept on device; only this device's relay-published KeyPackage
/// slot is deleted (when requested), so the app can render the same
/// partial-failure sheet as a wipe. Failures are not durably queued for retry.
#[derive(Clone, Debug, Default, uniffi::Record)]
pub struct SignOutOutcomeFfi {
    /// `1` when a relay accepted the deletion of this device's KeyPackage
    /// slot, otherwise `0` (always `0` when `deleteKeyPackages` was `false`).
    pub key_packages_deleted: u32,
    /// KeyPackage slot deletion failures. Best-effort.
    pub key_package_failures: Vec<RelayFailureFfi>,
    /// Local teardown (worker shutdown, subscription deactivation, in-memory
    /// cache eviction) result. Never removes on-disk state.
    pub local_cleanup: LocalCleanupReportFfi,
}

impl From<WipeOutcome> for WipeOutcomeFfi {
    fn from(value: WipeOutcome) -> Self {
        Self {
            groups_left: value.groups_left,
            group_leave_failures: super::convert_vec(value.group_leave_failures),
            key_packages_deleted: value.key_packages_deleted,
            key_package_failures: super::convert_vec(value.key_package_failures),
            local_cleanup: value.local_cleanup.into(),
            groups_left_to_siblings: value.groups_left_to_siblings,
            siblings_not_reached: value.siblings_not_reached,
        }
    }
}

impl From<GroupLeaveFailure> for GroupLeaveFailureFfi {
    fn from(value: GroupLeaveFailure) -> Self {
        Self {
            group_id_hex: value.group_id_hex,
            reason: value.reason,
        }
    }
}

impl From<RelayFailure> for RelayFailureFfi {
    fn from(value: RelayFailure) -> Self {
        Self {
            event_id_hex: value.event_id_hex,
            reason: value.reason,
        }
    }
}

impl From<LocalCleanupReport> for LocalCleanupReportFfi {
    fn from(value: LocalCleanupReport) -> Self {
        Self {
            completed: value.completed,
            reason: value.reason,
        }
    }
}

impl From<SignOutOutcome> for SignOutOutcomeFfi {
    fn from(value: SignOutOutcome) -> Self {
        Self {
            key_packages_deleted: value.key_packages_deleted,
            key_package_failures: super::convert_vec(value.key_package_failures),
            local_cleanup: value.local_cleanup.into(),
        }
    }
}

#[cfg(test)]
mod account_state_tests {
    use super::*;

    #[test]
    fn account_readiness_ffi_preserves_non_local_ready_answers() {
        // The create/import command owners already cover LocalReady. These
        // other answers come from onboarding admission and durable setup phases.
        for (native, expected) in [
            (
                AccountSetupReadiness::Initializing,
                AccountSetupReadinessFfi::Initializing,
            ),
            (
                AccountSetupReadiness::Publishing,
                AccountSetupReadinessFfi::Publishing,
            ),
            (
                AccountSetupReadiness::NetworkReady,
                AccountSetupReadinessFfi::NetworkReady,
            ),
            (
                AccountSetupReadiness::RecoveryRequired,
                AccountSetupReadinessFfi::RecoveryRequired,
            ),
        ] {
            assert_eq!(AccountSetupReadinessFfi::from(native), expected);
        }
    }

    #[test]
    fn key_package_ffi_preserves_non_current_ownership_states() {
        // The inventory command owner already covers Current. Runtime inventory
        // also contains relay-only, pending, retained and legacy-owned packages.
        for (native, expected) in [
            (
                AccountKeyPackageLocalState::NotLocal,
                AccountKeyPackageLocalStateFfi::NotLocal,
            ),
            (
                AccountKeyPackageLocalState::PendingReplacement,
                AccountKeyPackageLocalStateFfi::PendingReplacement,
            ),
            (
                AccountKeyPackageLocalState::RetainedPrivateMaterial,
                AccountKeyPackageLocalStateFfi::RetainedPrivateMaterial,
            ),
            (
                AccountKeyPackageLocalState::OtherOwned,
                AccountKeyPackageLocalStateFfi::OtherOwned,
            ),
        ] {
            assert_eq!(AccountKeyPackageLocalStateFfi::from(native), expected);
        }
    }

    fn native_send_summary(
        accept_disposition: cgka_traits::SendAcceptDisposition,
        maintenance_disposition: cgka_traits::SendMaintenanceDisposition,
    ) -> SendSummary {
        SendSummary {
            published: 0,
            message_ids: vec![],
            accept_disposition,
            maintenance_disposition,
        }
    }

    #[test]
    fn send_summary_ffi_preserves_accepted_pending_and_unknown_completion() {
        use cgka_traits::{SendAcceptDisposition as Native, SendMaintenanceDisposition};
        for (native, expected) in [
            (Native::Published, SendAcceptDispositionFfi::Published),
            (
                Native::AcceptedPending,
                SendAcceptDispositionFfi::AcceptedPending,
            ),
            (
                Native::CompletionUnknown,
                SendAcceptDispositionFfi::CompletionUnknown,
            ),
        ] {
            let ffi = SendSummaryFfi::from(native_send_summary(
                native,
                SendMaintenanceDisposition::Ready,
            ));
            assert_eq!(
                std::mem::discriminant(&ffi.accept_disposition),
                std::mem::discriminant(&expected)
            );
        }
    }

    #[test]
    fn send_summary_ffi_preserves_post_join_maintenance_retry() {
        use cgka_traits::{SendAcceptDisposition, SendMaintenanceDisposition as Native};
        for (native, expected) in [
            (Native::Ready, SendMaintenanceDispositionFfi::Ready),
            (
                Native::PostJoinRotationPendingRetryable,
                SendMaintenanceDispositionFfi::PostJoinRotationPendingRetryable,
            ),
        ] {
            let ffi = SendSummaryFfi::from(native_send_summary(
                SendAcceptDisposition::Published,
                native,
            ));
            assert_eq!(
                std::mem::discriminant(&ffi.maintenance_disposition),
                std::mem::discriminant(&expected)
            );
        }
    }
}
