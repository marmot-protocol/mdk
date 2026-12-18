### Breaking changes

- Removed `KNOWN_SECONDARY_CIPHERSUITE_IDS`; use `cgka_engine::known_secondary_ciphersuite_ids` (re-exported by `marmot-session`), which follows the suites the build operates plus retired ids (#4234).
