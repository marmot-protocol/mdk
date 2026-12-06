### Changed

- Reopening an engine without a stored group's MLS ciphersuite configured now quarantines the group with `GroupHydrationQuarantineReason::UnsupportedCiphersuite` (`"unsupported_ciphersuite"`) instead of `OpenMlsLoadFailed` (`#3974`).
- Incoming Welcome admission avoids duplicate Welcome deserialization on the normal join path while keeping unconfigured-suite refusal strictly before KeyPackage lookup or consumption (`#3974`).
