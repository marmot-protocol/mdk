### Breaking changes

- Added public field `ciphersuite: u16` to `SignInRecord` and `ObservedSignIn` (backed by migration `0244_sign_in_ciphersuite`).

### Added

- `SqliteAccountStorage::list_key_package_lifecycles` returning all persisted ciphersuite KeyPackage lifecycle rows, `SqliteAppStorage::sign_in_removals` listing recorded sign-in removal timestamps, and `SqliteAppStorage::dismiss_paired_secondary_sign_ins`.
