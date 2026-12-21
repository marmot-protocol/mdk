### Breaking changes

- `ChatNotificationSettings`, `ChatNotificationSettingsFfi`, and the C `MarmotChatNotificationSettings` gain a `mode` field (changing the C struct layout). Rebuild C callers against the regenerated `marmot.h` and matching library; regenerate the UniFFI Swift and Kotlin bindings and pair them with the matching native library.

### Added

- Durable per-chat notification mode (`ChatNotificationMode`) stored on this device and set through UniFFI or the C ABI. An unmuted chat can notify on all messages or only direct mentions, both live and during background wake collection. The mode follows the chat across a ReInit and is removed with the chat. `wn chats mute` and `unmute` include the mode in their JSON output.

### Changed

- Muted chats now suppress direct mention notifications as well. Mutes sync across linked devices. Clearing a mute or letting it expire restores each device's own mode. Pending group invites still notify.

### Fixed

- Reading or changing chat notification settings during account removal can no longer reopen the account's database after the runtime evicts it.
