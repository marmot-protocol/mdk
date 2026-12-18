### Breaking changes

- `EngineBuilder::account_identity_proof_v3_only` no longer issues KeyPackages: every current-profile KeyPackage must carry a `0x8009` proof, so building one on such an engine fails with `EngineError::InvalidAccountIdentityProof`. Its v3-only leaves are unchanged. Keep a `0x8009` signer (`account_identity_proof_signer`) on any engine that publishes or offers KeyPackages (#4291).

### Fixed

- A KeyPackage without a valid `0x8009` (v2) account identity proof is now rejected everywhere a KeyPackage is used, including invites, private and ReInit offers, and Adds into groups that require only `0x8011`, as the Marmot spec requires. Update and UpdatePath leaves, and a creator's initial leaf, may still omit `0x8009` in such groups (#4291).
