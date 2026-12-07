### Breaking changes

- `marmot_app::MarmotAppConfig`: added public `supported_ciphersuites: Vec<u16>` field (struct literal callers should use `..Default::default()` or builder methods).
- `nostr_directory`: added public fields `all_valid_key_packages`, `own_secondary_slots`, `observed_own_derived_slots`, and `observed_slot_ciphersuites` to `AccountKeyPackageSlots`, `ciphersuite` to `SlotPublicationKeyPackage`, and `ciphersuite`, `advertised_ciphersuites`, `leaf_signature_key`, and `fresh` to `SlotKeyPackage`.

### Added

- Multi-suite KeyPackage slot publication, per-ciphersuite lifecycle maintenance, disabled secondary slot withdrawal with backoff, and expired material sweep across `marmot-session` and `marmot-app` (default runtime configuration remains `[0x0001]`).
- `nostr_directory::account_key_package_slots_from_records_with_secondary` to inspect declared and observed derived secondary KeyPackage slots.
- Sign-in classification Conditions 1–3, logical-device secondary pairing preserving primary `KeyPackageRef`, own derived-slot compromise checks, and removed-device secondary slot withdrawal in `marmot-app`.
