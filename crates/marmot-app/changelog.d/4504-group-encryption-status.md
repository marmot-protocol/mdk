### Breaking changes

- Added `AppGroupEncryptionStatus` (`Unavailable`, `Classical`, `PostQuantum`; default `Unavailable`) and `AppGroupMlsState.encryption_status` (defaulting to `Unavailable` when omitted in JSON) to expose MDK's engine-derived encryption classification for active groups, returning `Unavailable` for terminal records (removed, disbanded, or reinitialized) or missing/unrecognized live MLS ciphersuites (`#4504`).
