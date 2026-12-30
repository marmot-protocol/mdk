//! Encoded avatar metadata and bounded local byte results; hosts own decoding.
use marmot_app as app;
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AvatarAvailabilityFfi {
    Missing,
    Ready,
    Stale,
    Invalidated,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AvatarAcquisitionStateFfi {
    Idle,
    Queued,
    Fetching,
    RetryScheduled,
    Blocked,
    /// A blocked account's picture (mdk#4230): a blocked member's own, or a
    /// direct chat's whose peer is blocked. MDK neither fetches nor refreshes
    /// it, whatever `requestAvatarAssets` asks, until the account is
    /// unblocked. Show a placeholder; bytes MDK already holds still read.
    HeldForBlockedAccount,
    /// Held by the account's automatic fetch policy (mdk#4225, mdk#2512):
    /// blocked by the current network/category rule (such as Lockdown Mode or
    /// `remote_avatars = Never`), `TrustedOnly` sender audience,
    /// `disablePublicAvatarAcquisition`, or a pending/ended chat from an
    /// unfollowed stranger outside deployment-trusted origins. Call
    /// `requestExplicitAvatarAssets` on user tap to load and persist approval;
    /// bytes already held still read.
    HeldForPolicy,
}
#[derive(Clone, uniffi::Record)]
pub struct AvatarAssetFfi {
    pub target: String,
    pub reference: Option<String>,
    pub availability: AvatarAvailabilityFfi,
    pub acquisition: Option<AvatarAcquisitionStateFfi>,
    pub content_revision: u64,
    pub byte_count: u64,
}
#[derive(Clone, uniffi::Record)]
pub struct AvatarBytesFfi {
    pub reference: String,
    pub availability: AvatarAvailabilityFfi,
    pub content_revision: u64,
    pub byte_count: u64,
    pub deferred: bool,
    /// Empty unless a complete validated cache entry fit the batch budget.
    pub bytes: Vec<u8>,
    pub media_type: Option<String>,
    pub width: u32,
    pub height: u32,
}
redact!(AvatarAssetFfi);
redact!(AvatarBytesFfi);
impl From<app::AvatarAvailability> for AvatarAvailabilityFfi {
    fn from(v: app::AvatarAvailability) -> Self {
        match v {
            app::AvatarAvailability::Missing => Self::Missing,
            app::AvatarAvailability::Ready => Self::Ready,
            app::AvatarAvailability::Stale => Self::Stale,
            app::AvatarAvailability::Invalidated => Self::Invalidated,
        }
    }
}
impl From<app::AvatarAcquisitionState> for AvatarAcquisitionStateFfi {
    fn from(v: app::AvatarAcquisitionState) -> Self {
        match v {
            app::AvatarAcquisitionState::Idle => Self::Idle,
            app::AvatarAcquisitionState::Queued => Self::Queued,
            app::AvatarAcquisitionState::Fetching => Self::Fetching,
            app::AvatarAcquisitionState::RetryScheduled => Self::RetryScheduled,
            app::AvatarAcquisitionState::Blocked => Self::Blocked,
            app::AvatarAcquisitionState::HeldForBlockedAccount => Self::HeldForBlockedAccount,
            app::AvatarAcquisitionState::HeldForPolicy => Self::HeldForPolicy,
        }
    }
}
impl From<app::AvatarAssetPresentation> for AvatarAssetFfi {
    fn from(v: app::AvatarAssetPresentation) -> Self {
        Self {
            target: v.target.to_opaque(),
            reference: v.reference.map(|r| r.to_opaque()),
            availability: v.status.availability.into(),
            acquisition: v.acquisition.map(Into::into),
            content_revision: v.status.content_revision,
            byte_count: v.status.byte_count,
        }
    }
}
impl From<app::LocalAvatarRead> for AvatarBytesFfi {
    fn from(v: app::LocalAvatarRead) -> Self {
        let image = v.result.image;
        Self {
            reference: v.reference.to_opaque(),
            availability: v.result.status.availability.into(),
            content_revision: v.result.status.content_revision,
            byte_count: v.result.status.byte_count,
            deferred: v.deferred,
            bytes: image
                .as_ref()
                .map(|i| i.bytes().to_vec())
                .unwrap_or_default(),
            media_type: image.as_ref().map(|i| i.format().media_type().to_owned()),
            width: image.as_ref().map(|i| i.width()).unwrap_or_default(),
            height: image.as_ref().map(|i| i.height()).unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avatar_availability_and_acquisition_keep_independent_meanings() {
        for (native, expected) in [
            (
                app::AvatarAvailability::Missing,
                AvatarAvailabilityFfi::Missing,
            ),
            (app::AvatarAvailability::Ready, AvatarAvailabilityFfi::Ready),
            (app::AvatarAvailability::Stale, AvatarAvailabilityFfi::Stale),
            (
                app::AvatarAvailability::Invalidated,
                AvatarAvailabilityFfi::Invalidated,
            ),
        ] {
            assert_eq!(AvatarAvailabilityFfi::from(native), expected);
        }
        for (native, expected) in [
            (
                app::AvatarAcquisitionState::Idle,
                AvatarAcquisitionStateFfi::Idle,
            ),
            (
                app::AvatarAcquisitionState::Queued,
                AvatarAcquisitionStateFfi::Queued,
            ),
            (
                app::AvatarAcquisitionState::Fetching,
                AvatarAcquisitionStateFfi::Fetching,
            ),
            (
                app::AvatarAcquisitionState::RetryScheduled,
                AvatarAcquisitionStateFfi::RetryScheduled,
            ),
            (
                app::AvatarAcquisitionState::Blocked,
                AvatarAcquisitionStateFfi::Blocked,
            ),
        ] {
            assert_eq!(AvatarAcquisitionStateFfi::from(native), expected);
        }
    }
}
