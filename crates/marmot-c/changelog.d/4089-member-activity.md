### Breaking changes

- `MarmotStatus` adds `MARMOT_STATUS_INVALID_GROUP_MEMBER_ACTIVITY_QUERY` (136); exhaustive C switches must handle it (`#4089`).

### Added

- `marmot_group_member_activity` returns a `MarmotGroupMemberActivityPage` of the group's current members with each one's latest visible message, freed with `marmot_group_member_activity_page_free`, with the `MarmotGroupMemberActivityOrder` and tagged `MarmotGroupLocalCopyStart` types (`#4089`).
