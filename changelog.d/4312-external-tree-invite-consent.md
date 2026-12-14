### Breaking changes

- `MarmotAppEvent`, `MarmotEventFfi`, and `MarmotEvent` (`MarmotEvent_Tag`) gain `PendingExternalTreeInvitesChanged` (`#4312`). Exhaustive matches in Rust, Swift, and Kotlin must handle the new variant; in C, `MARMOT_EVENT_PENDING_EXTERNAL_TREE_INVITES_CHANGED` is appended at the end of `MarmotEvent_Tag` so existing tag values do not shift, and consumers must regenerate `marmot.h` and use the matching library.
- `storage-sqlite`: migration `0259_external_tree_invite_consent` adds `awaiting_consent` to `held_ratchet_tree_welcomes` and bumps the account database schema version to 259 (older binaries refuse upgraded databases; schema downgrade is not supported), and `HeldRatchetTreeWelcome` gains `pub awaiting_consent: bool`.
- `cgka-engine`: `RatchetTreeFetchInspection::Ready` gains `unverified_group_name` and `unverified_group_description`.

### Added

- Added opt-in pre-join consent for external ratchet-tree invites whose usable locators lie outside `MarmotDeployment::new_group_media_endpoints` (`#4312`):
  - `marmot-app`: added `PendingExternalTreeInvite`, `ExternalTreeInviteHost`, `ExternalTreeInviteAcceptOutcome`, `MarmotAppEvent::PendingExternalTreeInvitesChanged`, and `MarmotAppRuntime::{pending_external_tree_invites, accept_external_tree_invite, decline_external_tree_invite}`.
  - `marmot-uniffi` and `marmot-c`: exported full Swift/Kotlin and C ABI parity (`pending_external_tree_invites`, `accept_external_tree_invite`, `decline_external_tree_invite`, `MarmotEventFfi::PendingExternalTreeInvitesChanged`, and matching `marmot_*` C wrappers and deep-free functions).
