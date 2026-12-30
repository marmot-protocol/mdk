### Breaking changes

- `marmot-uniffi` and `marmot-c`: `GroupRecoveryStatusFfi` appends `sibling_recovery: Option<SiblingChatRecoveryStatusFfi>` (defaulting to `None` in UniFFI), and the C ABI layout of `MarmotGroupRecoveryStatus` appends `struct MarmotSiblingChatRecoveryStatus *sibling_recovery` (released by `marmot_group_recovery_status_free`). Regenerate bindings/headers and use matching libraries (`#5252`).

### Added

- `marmot-uniffi`, `marmot-c`, and `wn-cli`: exposed trusted device-group sibling chat healing across the bindings and CLI (`Marmot::request_sibling_chat_resync`, `SiblingChatRecoveryStatusFfi`, `SiblingChatRecoveryStateFfi`, `SiblingChatRecoveryTriggerFfi`; `marmot_request_sibling_chat_resync`, `MarmotSiblingChatRecoveryStatus`, `MarmotSiblingChatRecoveryState`, `MarmotSiblingChatRecoveryTrigger`; and `wn groups resync-from-device <group-hex>` plus `sibling_recovery` output in `wn groups recovery-status`) (`#5252`).
