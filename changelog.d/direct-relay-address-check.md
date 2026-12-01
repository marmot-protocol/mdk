### Changed

- Direct Nostr relay connections reject hostnames that resolve to private, link-local, or other non-public addresses. The loopback opt-in remains available. SOCKS5 connections still resolve relay names at the proxy.
