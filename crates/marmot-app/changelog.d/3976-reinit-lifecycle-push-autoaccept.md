### Breaking changes

- Added `AppGroupRecord.reinitialized: bool` and `AppGroupLifecycleState::Reinitialized`, replacing the temporary `AppGroupLifecycleState::Disbanded` fallback for `cgka_traits::GroupLifecycleState::Reinitialized` (`Part of #3976`).

### Added

- Mapped `AppGroupLifecycleState::Reinitialized` to `ConversationParticipation::Unavailable`, added terminal composer/capability gating and offline `ConversationAccountSnapshot` handling, retired push state on `G_old` while scheduling `SignedRecord` shares for verified `G_new`, and auto-accepted verified `ReInit` Welcomes whose predecessor chat was already accepted and not declined/deleted (`Part of #3976`).
