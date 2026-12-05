### Changed

- Refactored `Identity` to hold per-`SignatureScheme` `SignatureKeyPair` signers and per-`Ciphersuite` durable `0x8009` proofs with strict lazy generation (`load_or_generate_for_ciphersuites`, `ensure_ciphersuite`, and per-scheme/per-suite accessors) while retaining single-ciphersuite compatibility methods for `0x0001` callers, updated history-key storage lookups to be keyed per `(marmot_identity, ciphersuite)`, and added 48-byte `SHA-384` `KeyPackageRef` regression coverage (#3974).
