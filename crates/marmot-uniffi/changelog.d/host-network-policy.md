### Added

- `setNetworkPolicy`, `networkStatus` and `validateNetworkPolicy` set and read the process network policy (`NetworkPolicyFfi`: mode, proxy endpoint, credentials, circuit isolation) before or after any `Marmot` exists. `NetworkChecker.check` tests a policy through its proxy against `check.torproject.org` before it is applied.
- `MarmotKitError.InvalidNetworkPolicy`.

### Breaking changes

- `MarmotKitError` gains `InvalidNetworkPolicy`; exhaustive matches need a new arm. Regenerate bindings alongside the native library.
