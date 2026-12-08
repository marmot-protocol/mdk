### Added

- Wired creator ciphersuite selection into group creation, direct-conversation creation, own-account linked-sibling founding, and ordered multi-suite device pairing fallback while keeping default `supported_ciphersuites` strictly on `[0x0001]` under `#3973` Option A (`#3975`).

### Fixed

- Triggered external ratchet-tree Welcomes during founding group creation whenever inline Welcomes exceed a recipient relay's `max_event_bytes`, even when total size stays under the 64 KiB threshold (`#3975`).
