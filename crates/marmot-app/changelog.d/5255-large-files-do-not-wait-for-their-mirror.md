### Breaking changes

- Added `pub background_large_file_mirror: bool` (default `false`) to the exhaustive `MarmotAppConfig` struct; struct
  literals must set it or use `..Default::default()` (`#5255`).

### Added

- Added `MarmotAppConfig::background_large_file_mirror` (default `false`) and
  `MarmotAppConfig::with_background_large_file_mirror(bool)`. Keeping it `false` by default preserves foreground
  mirroring during rollout for older `TrustedServersOnly` receivers; opting in (`true`) lets file uploads with more
  than 8 MiB of ciphertext to mirror return, and send their message, as soon as the primary server has everything while
  the best-effort mirror runs in the background with the same ciphertext, upload key and 30-second budget. Smaller
  uploads, payloads handed over as bytes, and a further large upload while two are being mirrored still wait for their
  mirror (`#5255`).
