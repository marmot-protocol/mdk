### Fixed

- `MarmotAppRuntime::set_group_archived` runs its commit and notifications in a runtime-owned task, so a caller that stops waiting cannot leave a committed archive unannounced, and `set_chat_muted` / `clear_chat_muted` name the chat's head in their `MuteChanged` update (#4181).
