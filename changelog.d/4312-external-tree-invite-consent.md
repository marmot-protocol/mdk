### Added

- Added opt-in pre-join consent for external ratchet-tree invites whose usable locators lie outside `MarmotDeployment::new_group_media_endpoints` (`#4312`):
  - `storage-sqlite`: migration `0259_external_tree_invite_consent` adds `awaiting_consent` to `held_ratchet_tree_welcomes` so consent-pending invites survive restart without entering automatic background fetches.
  - `cgka-engine`: `RatchetTreeFetchInspection::Ready` now surfaces unverified group name and description from `GroupContext` before the ratchet tree is fetched.
  - `marmot-app`: added `PendingExternalTreeInvite`, `ExternalTreeInviteHost`, `ExternalTreeInviteAcceptOutcome`, `MarmotAppEvent::PendingExternalTreeInvitesChanged`, and `MarmotAppRuntime::{pending_external_tree_invites, accept_external_tree_invite, decline_external_tree_invite}`.
  - `marmot-uniffi` and `marmot-c`: exported full Swift/Kotlin and C ABI parity (`pending_external_tree_invites`, `accept_external_tree_invite`, `decline_external_tree_invite`, `MarmotEventFfi::PendingExternalTreeInvitesChanged`, and matching `marmot_*` C wrappers and deep-free functions).
