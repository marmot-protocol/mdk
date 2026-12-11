### Breaking changes

- `transport_nostr_adapter::network_proxy::nostr_builder` now installs and follows the process network policy instead of accepting a proxy snapshot. Use `set_network_policy` before constructing clients. `ProxyConfig` gains `tor_egress`, and `NetworkPolicy::Required` wraps a `ProxyConfig`. `WN_SOCKS5_TOR` values other than empty, `0` or `1` are now a configuration error instead of silently disabling Tor resolution.

### Added

- Hosts can install an Off/Required network policy before opening a runtime. MDK persists the policy in the installation's shared store with a durable commit, seals proxy credentials there under one per-root key kept in the platform keyring, and every process loads it before constructing clients. An unreadable policy, a missing key or credentials that fail to open fail closed with `AppError::NetworkPolicyUnavailable`; an invalid policy is `AppError::InvalidNetworkPolicy`. With no saved policy, startup still latches `WN_SOCKS5_*` and fails on invalid values.
- Explicit Tor egress enables Tor RESOLVE for HTTP destinations; MDK validates and pins the returned address. Generic SOCKS5 retains local resolve/vet/pin behavior.
- A bounded, candidate-only Tor connectivity check with typed outcomes.

### Changed

- Relay and HTTP clients follow the installed policy without falling back to direct under Required. A process routes by one policy: `set_network_policy` installs it when nothing is installed yet and otherwise saves it for the next launch, returning `NetworkPolicySave::Installed` or `SavedForRestart`. `SavedForRestart` also covers a process whose latched `WN_SOCKS5_*` environment was invalid: it has no usable policy until restart. Saves never write or delete keyring entries once the root's key exists, so the policy and its credentials stay consistent across process kills, system crashes and Android's per-process keyring caches. `load_network_policy` and `install_network_policy` take only the root, reading the key from the service that created it. The free `set_network_policy` and `load_network_policy` refuse while a client holds the root; `MarmotApp::set_network_policy` and `MarmotApp::load_network_policy` serve an open client and are ordered with `close_storage`. A lost key fails loads closed and is replaced by the next authenticated save. `forget_network_policy_key` reports `NetworkPolicyKeyForget` and treats an unreadable shared store as `StoreUnreadable` rather than an error; it refuses while a client holds the root.
