### Breaking changes

- `GroupRecoveryStatusFfi` appends `sibling_recovery: Option<SiblingChatRecoveryStatusFfi>` (`#[uniffi(default = None)]`). Regenerate bindings and pair them with the matching native library (`#5252`).

### Added

- Exported `Marmot::request_sibling_chat_resync(account_ref, group_id_hex)` along with `SiblingChatRecoveryStatusFfi`, `SiblingChatRecoveryStateFfi`, and `SiblingChatRecoveryTriggerFfi` for trusted device-group sibling chat healing (`#5252`).
