### Breaking changes

- `marmot-uniffi` and `marmot-c`: `SiblingChatRecoveryStateFfi` and `MarmotSiblingChatRecoveryState` append `AwaitingGrantConfirmation` and `Cancelled` after the existing variants (preserving C ABI discriminants `0..=8`). Regenerate bindings/headers, pair them with matching libraries, and update exhaustive matches (`#5252`).

### Added

- `marmot-uniffi`, `marmot-c`, and `wn-cli`: exposed `marmot#574` pre-grant sibling chat recovery confirmation and cancellation across the bindings and CLI (`Marmot::confirm_sibling_chat_resync`, `Marmot::cancel_sibling_chat_resync`; `marmot_confirm_sibling_chat_resync`, `marmot_cancel_sibling_chat_resync`; `wn groups confirm-resync <group-hex> --confirm`, `wn groups cancel-resync <group-hex>`, and distinct pre-grant vs post-grant confirmation and `delivery_unverified` output in `wn groups recovery-status`) (`#5252`).
