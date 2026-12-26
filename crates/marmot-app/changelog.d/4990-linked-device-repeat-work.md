### Fixed

- Unlinking a recently linked device or turning off its "add to all chats" setting no longer leaves the approving device running account maintenance every 15 seconds until a week has passed since linking or the app restarts (`#4990`).
- When every relay refuses a chat inventory or chat history sent to a linked device, it is retried after 60 seconds, with the delay doubling up to one hour, instead of every 15 seconds. A refused history no longer holds back the histories of other chats (`#4990`).
- A held large-group invite that cannot be read or whose join fails is retried after 60 seconds, not in a loop without a pause, and it no longer blocks other held invites (`#4990`).
- When a device group is held for up to 24 hours after a missed epoch, due times for chat inventory repeats, account seed repeats and private KeyPackage requests wait until the hold ends, as the device heartbeat already does. Account maintenance no longer reruns every 15 seconds doing nothing while the group is held (`#4990`).
