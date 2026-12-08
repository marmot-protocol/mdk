### Added

- `MarmotAppRuntime::group_member_activity` reads one page of a group's current members with each account's latest visible message on this device, sorted latest or oldest first, optionally limited to members inactive since a time, with a history-availability signal (`GroupLocalCopyStart::{Founded, Joined, Unknown}`, `catching_up`, `may_be_incomplete`). New `AppError::InvalidGroupMemberActivityQuery` reports a bad limit, or a cursor that is malformed or from another order or `inactive_since` (`#4089`).
