### Breaking changes

- Add public field `account_identity_proofs_v3: BTreeMap<u16, Vec<u8>>` to `cgka_traits::storage::AccountDeviceSignerBinding` (`crates/traits/src/storage.rs`) to persist per-ciphersuite hybrid PQ (`0x8011`) proofs. Existing serialized records remain backward-compatible via `#[serde(default)]`, while Rust callers constructing `AccountDeviceSignerBinding` with struct literals must include the new field or switch to `AccountDeviceSignerBinding::new(marmot_identity)`.

### Added

- Add core protocol and engine support for `account-identity-proof-v3` (`0x8011`, `marmot.member.account-identity-proof.v3`) in `cgka-traits` and `cgka-engine`: canonical `AccountIdentityProofV3` / `AccountIdentityProofV3TBS` wire codecs, local `kind 490` NIP-01 proof event construction/verification, Pure FIPS 204 ML-DSA-44 signing/verification, additive `EngineBuilder` / `Engine::enable_account_identity_proof_v3` APIs, `{0x8009, 0x8011}` capability negotiation and anti-downgrade validation, and `ReInit` `0x8011` preservation and offer verification against `ReInit.extensions` (`default_group_components()` and default `EngineBuilder` remain on `{0x8009}` until PR 3.1b; Part of #4157).
