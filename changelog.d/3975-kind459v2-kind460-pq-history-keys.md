### Breaking changes

- Added `ciphersuite: u16` to `PrivateKeyPackageRequest` to support `kind 459` v2 ciphersuite-scoped private KeyPackage requests while keeping canonical `kind 459` v1 encoding for `0x0001` (`#3975`).

### Added

- Added `kind 459` v2 (`"ciphersuite"`-scoped private KeyPackage requests) and `28 KiB` (`28,672`-byte) single-ciphersuite `kind 460` hand-off batching across `cgka-engine`, `storage-sqlite`, `marmot-session`, and `marmot-app`, scoping sibling stock, requests, responses, hand-offs, and Add admission to the target ciphersuite (`#3975`).
- Exposed `history_public_key_for_ciphersuite`, `seal_history_for_ciphersuite`, and `open_history_for_ciphersuite` on `AccountDeviceSession` and `AccountDeviceRuntime` (`#3975`).

### Changed

- Wired device-group history keys and `kind 473` sealed history deliveries to use the device group's active ciphersuite, handling `1,216`-byte `MLKEM768-X25519` history keys and `1,204`-byte `sealed` envelopes with a `22 KiB` (`22,528`-byte) inline plaintext ceiling and dynamic Blossom fallback while leaving `0x0001` behavior unchanged (`#3975`).
