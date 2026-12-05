### Added

- A host-set, live-switchable process network policy replaces the environment-only SOCKS5 snapshot: Off, Preferred (proxy while it answers, direct fallback for clearnet only) or Required (proxy or nothing), a numeric proxy endpoint, optional credentials, and per-account Tor circuit isolation. Changes apply to the next connection without a restart; open relay sockets and cached media clients from the old route are retired.
- While a proxy is in use, `.onion` relays (`ws://` or `wss://`) and `.onion` Blossom servers (`http://` or `https://`) are admitted and dialed through it; without one they stay refused and are never resolved.

### Changed

- Under a proxy, MDK makes no DNS query of its own: HTTP (media, Open Ranking, collectors, NIP-11) hands hostnames to the proxy instead of resolving and pinning locally.
- Relay connect timeouts scale with the route, so cold Tor circuits are not reported as dead relays.
- Network modes and circuit isolation can also come from `WN_NETWORK_MODE` and `WN_SOCKS5_ISOLATE` until a host sets a policy.
