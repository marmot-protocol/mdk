### Changed

- When a group is still catching up, most group change calls block for up to 5 seconds while waiting
  and retry if the group's state allows the change. Admin leave and invite decline can return
  `MARMOT_STATUS_GROUP_CATCHING_UP` immediately
  ([#2283](https://github.com/marmot-protocol/mdk/issues/2283)).
