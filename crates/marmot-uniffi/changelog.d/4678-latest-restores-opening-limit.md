### Fixed

- `ConversationWindowSubscription::return_to_latest` returns to the newest messages with as many rows as the window opened with, instead of keeping the size it reached while paging (`#4678`).
