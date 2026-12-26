### Added

- `MarmotAppRuntime::update_user_profile` changes some fields of the account's profile: the caller edits the newest version this device knows. `wn profile update` uses it (#4936).

### Fixed

- Saving a profile no longer brings back an older banner or custom field when a newer version from another device or app arrives while the save waits for a relay.
