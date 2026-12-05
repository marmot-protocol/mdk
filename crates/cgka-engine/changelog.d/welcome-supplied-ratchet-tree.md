### Added

- Added `Engine::join_welcome_with_ratchet_tree`, `Engine::ingest_unsealed_with_ratchet_tree`, `Engine::ingest_unsealed_with_ratchet_tree_and_audit_context`, `Engine::confirm_group_rejoin_with_ratchet_tree`, `Engine::join_sibling_welcome_with_ratchet_tree`, and `PreparedRejoin::apply_with_ratchet_tree` to join tree-less Welcomes from a caller-supplied TLS `RatchetTreeIn`, enforcing strict single tree source (`inline` xor supplied), OpenMLS GroupInfo/tree integrity checks, delivery-only refusal isolation, and non-terminal handling of `EngineError::WelcomeRatchetTreeUnavailable`.
