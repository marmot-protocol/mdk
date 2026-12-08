### Breaking changes

- Extended `AppInvitePlanSource` (`FoundingCreate`), `AppInviteTreeMode` (`Reference`), `AppInvitePlanMemberFailure` (`MissingRequiredCapabilities`, `BlobUploadFailed`), and `AppError` (`RatchetTreeBlobUploadFailed`) (`#3516`).

### Added

- Added `MarmotApp` send-by-reference upload/fallback orchestration, mixed-capability sequential invite splitting and Decision 9 Option A founding creation, `SiblingWelcomeV4` device-group Adds, off-worker `Job::RatchetTreeCustody` 30-day repair/deletion sweeps, and `expired_invitations` / `dismiss_expired_invitation` accessors returning `AppExpiredInvitation` (`#3516`).
