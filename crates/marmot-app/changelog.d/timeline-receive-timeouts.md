### Fixed

- Live timeline subscriptions keep updates when a receive call times out during a storage read, so new messages can appear without reopening the conversation.
- Live timelines refresh when retention removes messages, including while a receive call is waiting. Pending updates and pagination no longer bring those messages back.
