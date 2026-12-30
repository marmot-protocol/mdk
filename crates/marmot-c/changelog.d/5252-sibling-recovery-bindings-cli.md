### Breaking changes

- `MarmotGroupRecoveryStatus` appends `struct MarmotSiblingChatRecoveryStatus *sibling_recovery` (NULL when absent, released by `marmot_group_recovery_status_free`). Rebuild against the regenerated `marmot.h` and matching library (`#5252`).

### Added

- Exported `marmot_request_sibling_chat_resync` along with `MarmotSiblingChatRecoveryStatus`, `MarmotSiblingChatRecoveryState`, and `MarmotSiblingChatRecoveryTrigger` for trusted device-group sibling chat healing (`#5252`).
