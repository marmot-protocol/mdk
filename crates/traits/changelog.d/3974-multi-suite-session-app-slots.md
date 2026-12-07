### Breaking changes

- Added public field `slot_withdrawal_pending_at: Option<Timestamp>` to `KeyPackageLifecycleState`.

### Added

- `KNOWN_SECONDARY_CIPHERSUITE_IDS` constant and `MaintenanceStorage::list_key_package_lifecycles` with a default fallback returning the `DEFAULT_CIPHERSUITE_ID` row.
