### Breaking changes

- `transport_nostr_adapter::network_proxy::nostr_builder` now installs and follows the process network policy instead of accepting a proxy snapshot. Use `set_network_policy` before constructing clients. `ProxyConfig` gains `tor_egress`, and `NetworkPolicy::Required` wraps a `ProxyConfig`. `WN_SOCKS5_TOR` values other than empty, `0` or `1` are now a configuration error instead of silently disabling Tor resolution.
- Externally coordinated Rust hosts using `MarmotApp::with_relays_and_account_home` or `with_relays_and_account_home_and_config` must handle an error if MDK cannot prepare the installation root at construction. The root for shared storage is no longer resolved at first use.

### Added

- Hosts can install an Off/Required network policy before opening a runtime. MDK persists the policy in the installation's shared store with a durable commit, seals proxy credentials there under one per-root key kept in the platform keyring, and every process loads it before constructing clients. An unreadable policy, a missing key or credentials that fail to open fail closed with `AppError::NetworkPolicyUnavailable`; an invalid policy is `AppError::InvalidNetworkPolicy`. With no saved policy, startup still latches `WN_SOCKS5_*` and fails on invalid values.
- Explicit Tor egress enables Tor RESOLVE for HTTP destinations; MDK validates and pins the returned address. Generic SOCKS5 retains local resolve/vet/pin behavior.
- A bounded, candidate-only Tor connectivity check with typed outcomes.

### Changed

- Relay and HTTP clients follow the installed policy without falling back to direct under Required. A process uses one policy: a different valid save returns `SavedForRestart` and takes effect at the next launch. The free save and load refuse while a client holds the root; the corresponding `MarmotApp` methods are coordinated with `close_storage`. Credentials use a single wrapping key; if the key is missing, loads fail closed and re-entering the credentials can replace it.
- `reset_local_root` deletes the network policy key and wipes local data under one exclusive lease, keeping the directory and stable lock file. An unreadable shared store is reported so callers can warn that a key might remain.
