### Fixed

- `NotificationUpdate.is_from_self` is now true for a message from any account signed in on this device, not only the receiving one. When two of a user's accounts share a chat, a message sent as one no longer alerts the other. After the sending account signs out here, its messages alert again (`#4866`).
