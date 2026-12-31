### Fixed

- Unlinking a recently linked device or turning off its "add to all chats" setting no longer leaves the approving device running account maintenance every 15 seconds until a week has passed since linking or the app restarts (`#4990`).
- When every relay refuses a chat inventory or chat history sent to a linked device, it is retried after 60 seconds, with the delay doubling up to one hour, instead of every 15 seconds. A refused history no longer holds back the histories of other chats (`#4990`).
- A held large-group invite that the app cannot read or join retries in 60 seconds during a live hold, without incrementing attempts or blocking later invites. An unreadable expired invite is removed without an expiry notice (`#4990`).
- When a device group is held for up to 24 hours after a missed epoch, future repeat deadlines for chat inventory, account seed and private KeyPackage requests wait until the hold ends, as the device heartbeat already does (`#4990`).
