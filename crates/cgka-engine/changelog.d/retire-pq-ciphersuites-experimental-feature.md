### Breaking changes

- Removed the `pq-ciphersuites-experimental` Cargo feature; OpenMLS `draft-ietf-mls-pq-ciphersuites` support is now enabled unconditionally while runtime ciphersuite selection continues via `EngineBuilder::supported_ciphersuites`.
