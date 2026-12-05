### Breaking changes

- Added migration `0239_multi_suite_lifecycle_and_history_keys` re-keying `cgka_key_package_lifecycle` by `ciphersuite` and `cgka_account_device_history_keys` by `(marmot_identity, ciphersuite)`, and updated `MaintenanceStorage` and `AccountDeviceHistoryKeyStorage` implementations to take `ciphersuite: u16` (#3974).
