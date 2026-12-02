### Breaking changes

- **`wn-agent` / `AgentConnector` dev and debug modes fail closed outside literal loopback or offline setups:** Passing `--dev-allow-any-invites` (`MARMOT_AGENT_DEV_ALLOW_ANY_INVITES=1`) or `--debug-controls` (`MARMOT_AGENT_DEBUG_CONTROLS=1`) now rejects non-loopback configured/persisted relays, non-loopback group/retained routes, and discovered public relay lists unless running offline (`--no-default-relays`) or with literal loopback relays and `--allow-loopback-relays`. Container deployments and phone-test harnesses should migrate to normal fail-closed allowlists via `MARMOT_WELCOMER_ALLOWLIST` and `MARMOT_ALLOWED_USERS`.
- **`MarmotAppConfig` adds `pub loopback_only_relay_endpoints: bool`:** Because `MarmotAppConfig` is not `#[non_exhaustive]`, Rust callers constructing it via exhaustive struct literals without `..Default::default()` must add this field (defaults to `false`).

### Security

- Removed baked-in `MARMOT_AGENT_DEV_ALLOW_ANY_INVITES=1` and `MARMOT_AGENT_DEBUG_CONTROLS=1` defaults from `Dockerfile.openclaw-marmot`, `docker-compose.yml` phone-test services, and the Hermes container entrypoint; container entrypoints now seed `MARMOT_WELCOMER_ALLOWLIST` and enforce fail-closed allowlists by default.
- Enforced `loopback_only_relay_endpoints` across transport, discovery, publish, NIP-11, and NIP-46 remote-signer relay-safety checks when `AgentConnector` runs with `--dev-allow-any-invites` or `--debug-controls`, and blocked adding non-loopback account relays or creating groups with non-loopback relays while those modes are active.
