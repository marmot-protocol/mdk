### Breaking changes

- Added `MarmotGroupEncryptionStatus` (`Unavailable`, `Classical`, `PostQuantum`) and appended `encryption_status` to `MarmotAppGroupMlsState`, changing its C struct layout and that of the types that embed it (`#4504`). Regenerate `marmot.h` and use the matching library.
