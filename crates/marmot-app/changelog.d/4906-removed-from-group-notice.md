### Fixed

- **Removal notices now reach users in `DirectMentionsOnly` chats (`marmot-app`)**: a `RemovedFromGroup` group-state notice is no longer dropped by the per-chat direct-mentions filter, so being removed from a group still alerts the account's owner. `MadeAdmin`/`RemovedAsAdmin` notices stay filtered there, and timed mutes still silence everything (`#4906`).
