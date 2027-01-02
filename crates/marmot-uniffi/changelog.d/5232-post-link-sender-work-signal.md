### Breaking changes

- `MarmotEventFfi` gains `PendingPostLinkSenderWorkChanged { account_id_hex, account_label }`; update exhaustive event switches and regenerate bindings alongside the native library (`#5232`).

### Added

- Exported `Marmot::pending_post_link_sender_work(account_ref) -> Result<bool, MarmotKitError>` to expose whether outbound sibling Welcomes or chat history deliveries are still pending or in flight after `LinkChatProgressFfi.remaining` reaches `0`, emitting `PendingPostLinkSenderWorkChanged` on active/idle transitions (`#5232`).
