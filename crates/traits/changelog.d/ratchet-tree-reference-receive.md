### Breaking changes

- Added `ratchet_tree_reference: Option<RatchetTreeReference>` to `ingest::PeeledContent::Welcome` (`#[serde(default, skip_serializing_if = "Option::is_none")]`); struct literals and exhaustive match arms matching inline Welcomes must set or match `ratchet_tree_reference: None` (`#3516`).

### Added

- Added `ratchet_tree_reference` module (`RatchetTreeReference`, `RatchetTreeLocator`, `RATCHET_TREE_REFERENCE_FEATURE`, `RATCHET_TREE_REFERENCE_EXTENSION_TYPE` / `0xF2E1`, `RATCHET_TREE_REFERENCE_CAPABILITY`, exporter/AEAD constants, and canonical `blossom-v1` URL validation) (`#3516`).
