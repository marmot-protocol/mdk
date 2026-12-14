### Breaking changes

- Added account database migration `0258_peer_pq_key_pin_sets` (`peer_pq_key_pins` keyed by account and key, with `superseded`), advancing the SQLite schema version to 258; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`). Each existing pin becomes its account's only pinned key.
- `storage_sqlite::SqliteAppStorage::peer_pq_key_pin` is replaced by `peer_pq_key_pins`, which returns every key pinned for the account.

### Changed

- Peer post-quantum key pins are now a set of keys per account (marmot#562). First contact pins every key that one KeyPackage selection or one group's leaves show, since a contact's devices each show their own key until they share the account's key. `confirm_peer_pq_key` adds the confirmed key to the set instead of replacing the pin, and a key the contact's devices all moved off to another pinned key is unpinned by itself. A key outside the set still raises an alert and holds invites until the user confirms it. `pinned_pq_key_hash_hex` on an alert is the key most recently pinned.

### Fixed

- A contact of an account signed in on several devices can accept its invites again: confirming each device's key once releases them, where confirming one key used to flag the others, so an invite whose leaves carried two or more keys could never be accepted (marmot#562).
- Peer key alerts for a group this device left, was removed from, or that was disbanded or replaced by a ReInit are dropped, including those left by earlier builds. An account's KeyPackage alerts are dropped once a later selection of its KeyPackages conflicts no more (marmot#562).
