### Breaking changes

- Added `MarmotKitError::InvalidNetworkPolicy` and `MarmotKitError::NetworkPolicyUnavailable`; exhaustive Swift `switch` and Kotlin `when` over `MarmotKitError` must handle them. To keep the enum's UniFFI metadata under its size limit, `GroupUnrecoverableRepairRequired` now carries its explanation as a plain source comment, so generated Swift and Kotlin no longer show its doc comment; its behavior is unchanged.

### Added

- Installation-wide Off/Required SOCKS5 network policy: free `set_network_policy`, `load_network_policy`, `network_status` and `check_network_policy`, with `NetworkPolicyFfi`, `NetworkStatusFfi`, `NetworkModeFfi`, `NetworkPolicySaveFfi` and `NetworkCheckOutcomeFfi`. The free save and load refuse while a client is open on the root; with a client open, use `Marmot::set_network_policy` and `Marmot::load_network_policy`, which `shutdown_and_close` waits for. Credentials are sealed in the root's shared store under one per-root key kept in the platform keychain, and are never returned.
