### Added

- NIP-46 session JSON reports login progress, signer activity, KeyPackage publication, and completed NIP-44 decryptions in Rust, UniFFI, and C.

### Fixed

- A signer that ignores `switch_relays` no longer holds a verified connection open until the request times out.
- External-signer setup publishes the initial KeyPackage before the worker opens older inbox messages.
