### Breaking changes

- `MarmotKitError` adds `InvalidGroupMemberActivityQuery { details }` (Swift `.InvalidGroupMemberActivityQuery`, Kotlin `MarmotKitException.InvalidGroupMemberActivityQuery`); exhaustive `switch` / `when` matches must handle it (`#4089`).

### Added

- `Marmot::group_member_activity` returns `GroupMemberActivityPageFfi`: a page of the group's current members with each one's latest visible message, for sorting a members page by last message or listing inactive members, with `GroupMemberActivityHistoryFfi` saying how far this device's history reaches, including `GroupLocalCopyStartFfi` (`Founded`, `Joined`, `Unknown`) (`#4089`).
