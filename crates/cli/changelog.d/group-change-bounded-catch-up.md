### Changed

- While a group is still catching up, group changes wait up to 5 seconds and retry if the group catches up, before
  failing with `group_catching_up`. `--accept-stale` acknowledges only after that wait runs out, so it can add up to 5
  seconds. Leaving as an admin and declining an invite still fail at once
  ([#2283](https://github.com/marmot-protocol/mdk/issues/2283)).
