### Added

- `ConversationPresentationPage::original_plaintext` captures retained `app_events.plaintext` for edited chat rows in the same bounded read transaction so prepared conversation mention classification stays aligned with `unread_mention_count` across edits (#3866).
