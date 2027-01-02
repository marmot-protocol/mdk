### Breaking changes

- `MarmotAppEvent` gains `PendingPostLinkSenderWorkChanged { account_id_hex, account_label }`; update exhaustive matches on `MarmotAppEvent` (`#5232`).

### Added

- Added `MarmotAppRuntime::pending_post_link_sender_work(account_ref) -> Result<bool, AppError>` so host apps can observe whether outbound post-link sibling Welcomes (`kind:461`) or chat history deliveries (`history_deliveries_owed` / `kind:473` / Blossom uploads) are still pending or in flight after `LinkChatProgress.remaining` drops to `0` before pausing maintenance, emitting `PendingPostLinkSenderWorkChanged` on active/idle transitions (`#5232`).
