### Breaking changes

- `AppGroupHydrationQuarantineReasonFfi` adds `UnsupportedCiphersuite` (Swift `.unsupportedCiphersuite`, Kotlin `UNSUPPORTED_CIPHERSUITE`); exhaustive `switch` / `when` matches must handle it (`#3974`).
