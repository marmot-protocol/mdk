### Breaking changes

- `MarmotEvent` / `MarmotEvent_Tag` gain `MARMOT_EVENT_PENDING_POST_LINK_SENDER_WORK_CHANGED` (`PENDING_POST_LINK_SENDER_WORK_CHANGED`); update exhaustive event switches and regenerate headers alongside the native library (`#5232`).

### Added

- Exported `marmot_pending_post_link_sender_work` (`bool *out`) to expose whether outbound sibling Welcomes or chat history deliveries are still pending or in flight after `MarmotLinkChatProgress.remaining` reaches `0`, emitting `MARMOT_EVENT_PENDING_POST_LINK_SENDER_WORK_CHANGED` on active/idle transitions (`#5232`).
