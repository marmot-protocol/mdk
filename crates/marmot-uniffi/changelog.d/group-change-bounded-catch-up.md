### Changed

- While a group is still catching up, group change calls block for up to 5 seconds and retry if the group's state
  allows the change, before returning `MarmotKitError::GroupCatchingUp`. Show progress while a group change runs. An
  admin's leave and an invite decline can still return `GroupCatchingUp` at once
  ([#2283](https://github.com/marmot-protocol/mdk/issues/2283)).
