### Breaking changes

- Extended `AppInvitePlanSourceFfi` with `FoundingCreate`, `AppInviteTreeModeFfi` with `Reference`, `AppInvitePlanMemberFailureFfi` with `MissingRequiredCapabilities` / `BlobUploadFailed`, and `MarmotKitError` with `RatchetTreeBlobUploadFailed` (`#3516`).

### Added

- Added `AppExpiredInvitationFfi` and `Marmot::expired_invitations` / `Marmot::dismiss_expired_invitation` (`#3516`).
