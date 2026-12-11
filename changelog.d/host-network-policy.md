### Added

- Hosts can route every relay and HTTP connection through an Off/Required SOCKS5 policy (Tor or another proxy, with optional credentials), saved per installation and installed before any client connects. Required never falls back to direct. See the `marmot-app`, `marmot-uniffi`, `marmot-c` and `storage-sqlite` changelogs for the API and schema changes.
