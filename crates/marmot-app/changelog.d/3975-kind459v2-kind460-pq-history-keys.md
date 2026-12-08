### Added

- Added `kind 459` v2 (`want_private_key_packages_for_ciphersuite`) and `28 KiB` single-ciphersuite `kind 460` batching so siblings maintain, request, hand over, and admit private KeyPackages independently per ciphersuite without falling back to other suites or public KeyPackages (`#3975`).

### Changed

- Wired device-group history keys and `kind 473` deliveries to the active device group's ciphersuite, enforcing the `22 KiB` (`22,528`-byte) inline plaintext ceiling for `MLKEM768-X25519` and dynamically falling back to Blossom when oversized (`#3975`).
