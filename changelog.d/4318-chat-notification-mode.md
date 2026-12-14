### Breaking changes

- `ChatNotificationSettings`, `ChatNotificationSettingsFfi`, and the C `MarmotChatNotificationSettings` gain a `mode` field (changing the C struct layout). Rebuild C callers against the regenerated `marmot.h` and matching library; regenerate the UniFFI Swift and Kotlin bindings and pair them with the matching native library.

### Added

- Durable per-chat notification mode (`ChatNotificationMode`: `All`, `DirectMentionsOnly`) stored on this device, independent of the mute, with UniFFI and C ABI parity (`set_chat_notification_mode`, `marmot_set_chat_notification_mode`). An explicit `All` is stored as well, so a later ReInit cannot bring back an earlier chat's mode; the mode is removed with the chat and follows it across a ReInit. MDK does not filter notifications by mode; hosts post only `is_mention` updates for `DirectMentionsOnly` chats. `wn chats mute`/`unmute` JSON reports `mode`.
