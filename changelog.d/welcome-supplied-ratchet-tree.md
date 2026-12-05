### Breaking changes

- Added `EngineError::WelcomeRatchetTreeUnavailable` to non-`#[non_exhaustive]` `cgka_traits::error::EngineError` (`privacy_safe_kind() == "welcome_ratchet_tree_unavailable"`, `is_transient() == false`) so callers can keep unavailable tree-less Welcome deliveries and rejoin offers pending until their deadline without marking delivery or content deduplication state.

### Added

- Added `*_with_ratchet_tree` Welcome join, ingest, rejoin-consent, trusted-removal retry, and sibling-join methods on `cgka_engine::Engine` and `PreparedRejoin` to join tree-less MLS Welcomes using a caller-supplied TLS `RatchetTreeIn`, enforcing single tree source (`inline` xor supplied) and full OpenMLS verification while leaving outbound inline Welcomes unchanged.
