### Fixed

- **Removal notices now reach users in `DirectMentionsOnly` chats (`marmot-app`)**: a `RemovedFromGroup` group-state notice is no longer dropped by the per-chat direct-mentions filter, so being removed from a group still alerts the account's owner (it arrives with `is_mention = false`). `MadeAdmin`/`RemovedAsAdmin` notices stay filtered there, and any mute, timed or indefinite, still silences everything (`#4906`).
- **Members can no longer fake group-state notices (`marmot-app`)**: after a notification subscriber fell behind, a group-system message sent by a member could produce a false `RemovedFromGroup`, `MadeAdmin` or `RemovedAsAdmin` notice. Recovery now builds these notices only from rows MDK wrote (`#4989`).
