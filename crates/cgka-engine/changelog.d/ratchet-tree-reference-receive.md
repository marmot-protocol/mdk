### Breaking changes

- Added `ratchet_tree: Option<RatchetTreeReference>` to `private_key_packages::SiblingWelcome`; downstream constructors for v1–v3 sibling Welcomes must set `ratchet_tree: None` (`#3516`).

### Added

- Added `SiblingWelcomeV4` wire encoding/decoding, `ratchet_tree_blob` encryption/verification (`MLS-Exporter("marmot", "ratchet-tree-v1", 32)` + ChaCha20-Poly1305 + NIP-44 padding), non-consuming pre-fetch inspection (`inspect_welcome_for_ratchet_tree_fetch`, `inspect_sibling_welcome_for_ratchet_tree_fetch`, `inspect_rejoin_welcome_for_ratchet_tree_fetch`), external-tree join/ingest/rejoin helpers, and `0xF2E1` leaf capability advertisement excluded from group `RequiredCapabilities` (`#3516`).
