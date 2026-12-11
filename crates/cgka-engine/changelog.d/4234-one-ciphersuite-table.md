### Breaking changes

- Removed `engine::ciphersuite_preference_rank`; creators now order suites by `ciphersuite_security_rank`, which moved from `reinit::` to the crate root (#4234).
- Builds with `pq-ciphersuites-experimental` no longer accept `0x0021` or `0x0022` as configured ciphersuites: `validate_configured_ciphersuite` and `EngineBuilder` reject them with `UnsupportedCiphersuite` until they are supported end to end. Only `0x0001` and `0x0020` can be configured (#4234).

### Added

- `is_post_quantum_ciphersuite`, `is_post_quantum_ciphersuite_id` and `known_secondary_ciphersuite_ids`, read from the one table of suites this build operates, which names suites by OpenMLS variant so a codepoint move follows the OpenMLS pin (#4234).
