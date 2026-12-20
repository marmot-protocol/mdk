### Breaking changes

- Added `GroupEncryptionStatusFfi` (`Unavailable`, `Classical`, `PostQuantum`) and `AppGroupMlsStateFfi.encryption_status` to expose MDK's derived encryption status for active groups (returning `PostQuantum` for newly created post-quantum chats and active post-quantum successors, `Classical` for active classical chats, and `Unavailable` for terminal records or missing live MLS state) (`#4504`). Regenerate Swift/Kotlin bindings and pair them with the matching native library.
