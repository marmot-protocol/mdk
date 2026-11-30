### Breaking changes

- `marmot_forensics::v5::Event` adds `GroupAddedLeaves` (with `AddedLeafMember`) for the new `group_added_leaves` row.
  The enum is not `#[non_exhaustive]`, so exhaustive matches add an arm.

### Added

- A v5 audit row, `group_added_leaves`, follows each `group_baseline`: the group's accounts that hold a leaf no commit
  or Update has replaced since its Add, each with the earliest lifetime end of the KeyPackages those leaves were built
  from, in Unix seconds, and an empty list when there are none. A joiner that judges those lifetimes refuses every
  Welcome into the group once one has passed, so the row names the dormant member holding invites back. The White
  Noise audit receiver must accept the new kind before a build that writes it ships.
