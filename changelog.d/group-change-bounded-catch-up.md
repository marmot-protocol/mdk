### Changed

- When a group is still catching up, most group changes wait up to 5 seconds and retry if the group's state allows the change. Admin leave and invite decline can return `GroupCatchingUp` immediately ([#2283](https://github.com/marmot-protocol/mdk/issues/2283)).
