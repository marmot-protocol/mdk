### Breaking changes

- `SiblingChatRecoveryStateFfi` appends `AwaitingGrantConfirmation` and `Cancelled` after the existing variants and maps them 1:1 from `marmot_app::SiblingChatRecoveryState`. Regenerate bindings, pair them with the matching native library, and update exhaustive matches (`#5252`).

### Added

- Exported `Marmot::confirm_sibling_chat_resync(account_ref, group_id_hex)` and `Marmot::cancel_sibling_chat_resync(account_ref, group_id_hex)` for `marmot#574` pre-grant consent and episode cancellation (`#5252`).
