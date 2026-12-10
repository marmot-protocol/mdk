### Fixed

- Live timeline subscriptions keep updates when a receive call times out during a storage read, so new messages can appear without reopening the conversation.
- Live timeline receives and pagination no longer return cached messages after those messages have been securely pruned.
