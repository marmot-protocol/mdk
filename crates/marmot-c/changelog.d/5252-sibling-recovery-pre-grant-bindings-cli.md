### Breaking changes

- `MarmotSiblingChatRecoveryState` appends `MARMOT_SIBLING_CHAT_RECOVERY_STATE_AWAITING_GRANT_CONFIRMATION` (9) and `MARMOT_SIBLING_CHAT_RECOVERY_STATE_CANCELLED` (10) while preserving discriminants `0..=8` for all existing variants. Rebuild against the regenerated `marmot.h` and matching library (`#5252`).

### Added

- Exported `marmot_confirm_sibling_chat_resync` and `marmot_cancel_sibling_chat_resync` for `marmot#574` pre-grant sibling chat recovery confirmation and cancellation (`#5252`).
