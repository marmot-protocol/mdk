---
title: "Dial Safety"
created: 2026-07-04
updated: 2026-11-21
tags: [marmot, overview, security, network, ssrf, transport]
status: overview
---

# Dial Safety

Every outbound network connection Marmot opens must clear one host-safety discipline before a socket is opened. A dial
target is often attacker-influenced — a signed routing component, a welcome-rumor relay list, an imeta media locator —
so a name or address that points at a loopback / private / link-local / CGNAT / metadata endpoint is an SSRF vector,
and a trust decision made from a *resolved* address is a resolution-dependent downgrade. This is the network twin of
[Local Artifact Safety](local-artifact-safety.md).

## The rules

- **Validate every resolved address.** Resolve once, then run **each** resolved address through the shared classifier
  `cgka_traits::app_components::reject_non_public_ip` (or `reject_non_public_socket_addr`). It rejects the canonical
  unsafe-host set: `0.0.0.0/8`, RFC1918 private, `100.64.0.0/10` CGNAT, `127.0.0.0/8` loopback, `169.254.0.0/16`
  link-local (including `169.254.169.254`), multicast/reserved, and the IPv6 equivalents (loopback, ULA `fc00::/7`,
  link-local `fe80::/10`, IPv4-mapped, and the 6to4/Teredo/documentation transition ranges).
- **Pin the validated address.** Connect to the address that was validated, so the check and the connection cannot
  diverge (no DNS-rebind window). reqwest pins with `resolve_to_addrs`. Where a transport owns its own resolution (see
  the Nostr residual below) this degrades to a literal-host check.
- **Trust comes from configuration, not from a resolved IP.** TLS trust and SNI follow the configured host. Any
  local-only exception is reachable only via an explicit dev/config flag **and** a *literal* loopback host parsed
  before resolution — never because a name happened to resolve to loopback.
- **Default verification uses the bundled roots.** Relay WebSockets and HTTP verify against the same bundled Mozilla
  root set (`webpki-roots`), never the OS trust store, so verification behaves the same on every platform and needs no
  host-side initialization (the OS verifier panics on Android without JNI setup). MDK's explicit `rustls::ClientConfig`
  builders (`transport_nostr_adapter::tls`) prepend `X25519MLKEM768` (`0x11EC`, RFC 10024) ahead of `X25519` with 1-RTT
  classical fallback.
- **Loopback is opt-in, never inferred.** A local/loopback endpoint is reachable only when an explicit dev/test flag is
  set (`MarmotAppConfig::allow_loopback_relay_endpoints` / `allow_loopback_blob_endpoints`, `WN_ALLOW_LOOPBACK_RELAYS` /
  `WN_ALLOW_LOOPBACK_BLOB_ENDPOINTS`). The flag opens
  loopback only; private/link-local/CGNAT ranges stay rejected even in dev mode. Production leaves every flag unset.
  Relay telemetry preserves its separate local-test contract: explicitly configuring `localhost` (exact name) or a
  loopback IP literal permits a local collector, and every resolved address must then be loopback. No separate flag
  is added to that existing opt-in exporter contract.
- **Public Nostr relays require TLS.** Runtime relay connections use `wss://`. Plaintext `ws://` remains structurally
  valid signed routing data, but local policy admits it only for a literal loopback/`localhost` endpoint behind
  `allow_loopback_relay_endpoints`; the flag never admits public or private-network plaintext relays.
- **A connect timeout on every dial.** A hung handshake to a black-holed target must not park indefinitely (media 5s,
  Nostr relay 5s, relay telemetry 10s with a 30s overall attempt deadline).

## The chokepoints

| Transport | Where the discipline lives |
| --- | --- |
| Blossom media (reqwest, download + upload) | `crates/marmot-app/src/media/blossom.rs`: `BlossomHttpTransport::client_for_url` → `validate_blossom_fetch_url` + `resolve_media_host_with` (per-address `reject_non_public_ip`, IP literals vetted before dial) → the transport's shared clients, which dial only through `VettedMediaResolver` (serves the vetted, port-free pin set and re-vets every address it answers), with connect/read/total timeouts and per-redirect re-validation. Account transports never share connections; the account-less profile-image fetch pools no connection and resumes no TLS session. |
| OTLP and product analytics (reqwest, push) | `crates/marmot-observability/src/collector_host_safety.rs`: structural URL gate → resolve once per attempt → validate every address → `resolve_to_addrs` pin; redirects and system proxies disabled, TLS trust/SNI from the configured URL, 10s connect and 30s request limits. The 30s enclosing resolve+send deadline is OTLP-only; product analytics resolves then sends and uses a separate 2s explicit-flush wrapper. |
| Audit OTLP delivery (reqwest, POST) | Same `collector_host_safety.rs` helper from `crates/marmot-observability/src/audit_otlp_sender.rs`: structural URL gate plus retired-host rejection → resolve/validate/pin per attempt → no redirects, system proxies, or pooling. TLS verification stays on; loopback only under the host's `allow_loopback_dev` flag. A 30s enclosing deadline covers resolve plus send. |
| Relay NIP-11 documents (reqwest, GET) | `crates/marmot-app/src/relay_caps.rs`: the relay gate (`RelaySafetyPolicy`: retired, unsafe and, without the dev flag, loopback relays refused before DNS) → `collector_host_safety::pin_with` (resolve once, validate every address, pin; loopback only for a literal loopback host under `allow_loopback_relay_endpoints`) → GET over HTTPS, plain HTTP only for an admitted loopback `ws://` relay. No redirects or system proxies, bundled-root TLS for the configured host, 5s connect and 10s request limits, 64 KiB body cap. Cached per relay for the history sweep's caps. |
| Nostr relays | `RelaySafetyPolicy::sanitize_endpoints` gates activation, group sync, publish, and directory routes. On direct dials, `crates/transport-nostr-adapter/src/network_proxy.rs` resolves once, validates each address, and connects to the validated set. The original host supplies TLS SNI and verification. |

Collector and forensic-audit HTTP details — structural URL gates, per-attempt resolve/validate/pin, disabled
redirects and system proxies, timeout budgets, retired-host rejection, and context-free errors — live in
[Dial Safety Collector Inventory](../further-context/dial-safety-collector-inventory.md).

The explicit [network policy](../../../crates/marmot-app/README.md#network-policy-and-socks5-routing) sends validated
HTTP IP pins through the proxy. Generic SOCKS5 resolves locally; explicit Tor egress may use Tor RESOLVE, after which
MDK validates and pins the returned address. Relay hostnames use proxy-side DNS and retain the Nostr residual below.
Crate-local `clippy.toml` files reject direct client constructors so new clients cannot skip the policy: `marmot-app`
and `nostr-directory` reject `nostr_sdk` and `reqwest` ones; `marmot-observability`, which has no `nostr_sdk` dependency, rejects `reqwest` ones; `marmot-c`,
`transport-nostr`, and `transport-nostr-adapter`, which have no `reqwest` dependency, reject `nostr_sdk` ones. `Client::default()` and `ClientBuilder::default()` are trait impls clippy cannot target, so
review still covers them.

## The shared classifier

`cgka_traits::app_components::host_safety` owns the canonical unsafe-host set: `is_public_ip`, `is_loopback_ip`,
`is_loopback_host`, and the dial gate `reject_non_public_ip` / `reject_non_public_socket_addr`. Every outbound path
calls the same functions so SSRF hardening cannot drift between transports. Adding a new outbound connection without
routing through this discipline is a contract violation — the transport crates' `AGENTS.md` files point here.

## Accepted residual

This table documents the listed chokepoints; it is not an assurance that every other reqwest client in the workspace
has been audited or hardened.

SOCKS5 relay dials keep DNS at the configured proxy. MDK validates the URL and any IP literal before handing it to the
proxy, but cannot validate the addresses the proxy resolves. The proxy must enforce its own address policy. Explicit
Tor egress is a host assertion, not something a numeric endpoint or successful connectivity check can prove.
