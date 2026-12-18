### Breaking changes

- `UnrecognizedSignIn`, `UnrecognizedSignInFfi` and C `MarmotUnrecognizedSignIn` gain `other_pq_key` (appended; rebuild C hosts against the matching header and library) (#4241).
- Added account database migration `0255_sign_in_pq_key` (`account_sign_ins.pq_key_hash`), advancing the SQLite schema version to 255; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`).

### Added

- An unrecognized sign-in whose KeyPackage carries another post-quantum key than the account's, or none, is flagged `other_pq_key` (closes #4241): contacts who pinned the account's key will see a security warning until it is linked from this device, which hands it the key. The flag is set only on a device that holds the account's key in a post-quantum device group, so it stays off with classical device groups (today's default), where linking would not hand the key over.
