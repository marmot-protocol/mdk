//! Public-IP / loopback host classifiers shared by app-component validators and
//! app fetch/upload code.
//!
//! This module owns the canonical unsafe-host set from
//! `spec/foundation/host-safety.md`. Callers keep their own URL/scheme policy and
//! error wording, but share these low-level host and IP classifiers so SSRF
//! hardening cannot drift across crates.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use url::Host;

/// Whether `host` is `localhost`, a subdomain of `.localhost`, or an IP
/// loopback literal. A rooted (fully-qualified) name keeps a trailing dot
/// (`localhost.`, `dev.localhost.`), which system resolution still maps to
/// loopback, so a single trailing dot is stripped before matching.
pub fn is_loopback_host(host: Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => is_loopback_domain(domain),
        Host::Ipv4(addr) => addr.is_loopback(),
        Host::Ipv6(addr) => addr.is_loopback(),
    }
}

fn is_loopback_domain(domain: &str) -> bool {
    let lowered = domain.to_ascii_lowercase();
    let unrooted = lowered.strip_suffix('.').unwrap_or(&lowered);
    unrooted == "localhost" || unrooted.ends_with(".localhost")
}

/// Whether `addr` is an IPv4 or IPv6 loopback address.
pub fn is_loopback_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(addr) => addr.is_loopback(),
        IpAddr::V6(addr) => addr.is_loopback(),
    }
}

/// Whether `addr` is public/global-routable under Marmot's canonical
/// unsafe-host set.
pub fn is_public_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(addr) => is_public_ipv4(addr),
        IpAddr::V6(addr) => is_public_ipv6(addr),
    }
}

/// Whether an IPv4 address is public/global-routable under Marmot's canonical
/// unsafe-host set.
pub fn is_public_ipv4(addr: Ipv4Addr) -> bool {
    let [a, b, c, d] = addr.octets();
    !matches!(
        (a, b, c, d),
        (0, _, _, _)
            | (10, _, _, _)
            | (100, 64..=127, _, _)
            | (127, _, _, _)
            | (169, 254, _, _)
            | (172, 16..=31, _, _)
            | (192, 0, 0, _)
            | (192, 0, 2, _)
            | (192, 88, 99, _)
            | (192, 168, _, _)
            | (198, 18..=19, _, _)
            | (198, 51, 100, _)
            | (203, 0, 113, _)
            | (224..=255, _, _, _)
    )
}

/// Whether an IPv6 address is public/global-routable under Marmot's canonical
/// unsafe-host set. IPv4-mapped IPv6 addresses are classified by their embedded
/// IPv4 address.
pub fn is_public_ipv6(addr: Ipv6Addr) -> bool {
    if let Some(mapped) = addr.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let [first, second, ..] = addr.segments();
    // IANA IPv6 Global Unicast Address Space (2025-10-10):
    // https://www.iana.org/assignments/ipv6-unicast-address-assignments
    // Adjacent RIR allocations are combined. Unlisted ranges are reserved,
    // as are returned allocations such as 3ffe::/16. IETF protocol assignments
    // (2001::/23) and 6to4 (2002::/16) remain outside the dial policy. Some
    // special-purpose assignments are globally reachable but are not general
    // public dial targets.
    match (first, second) {
        (0x2001, 0x0db8) => false, // RFC 3849 documentation within an APNIC allocation
        (0x2001, 0x0200..=0x0fff | 0x1200..=0x4dff | 0x5000..=0x5fff | 0x8000..=0xbfff)
        | (0x2003, 0x0000..=0x3fff)
        | (0x2400..=0x241f, _)
        | (0x2600..=0x260f | 0x2630..=0x263f, _)
        | (0x2610 | 0x2620, 0x0000..=0x01ff)
        | (0x2800..=0x280f | 0x2a00..=0x2a1f | 0x2c00..=0x2c0f, _) => true,
        _ => false,
    }
}

/// Reject `addr` unless it is public/global-routable. When `allow_loopback`
/// is set (an explicit dev/test opt-in, never inferred from resolution), an IP
/// loopback literal is also accepted. Every other non-public address (private,
/// link-local, CGNAT, ULA, multicast, unspecified, reserved, documentation, IPv6
/// transition) is always rejected. This is the shared dial-policy gate every
/// outbound connector runs each resolved address through; see
/// `docs/marmot-architecture/overview/dial-safety.md`.
pub fn reject_non_public_ip(addr: IpAddr, allow_loopback: bool) -> Result<(), String> {
    if (allow_loopback && is_loopback_ip(addr)) || is_public_ip(addr) {
        return Ok(());
    }
    Err("address is not a public unicast address".into())
}

/// [`reject_non_public_ip`] for an already-resolved socket address.
pub fn reject_non_public_socket_addr(addr: SocketAddr, allow_loopback: bool) -> Result<(), String> {
    reject_non_public_ip(addr.ip(), allow_loopback)
}

pub(crate) fn reject_non_routable_ipv4(addr: Ipv4Addr) -> Result<(), String> {
    if !is_public_ipv4(addr) {
        return Err("group avatar URL must not point at a non-routable address".into());
    }
    Ok(())
}

pub(crate) fn reject_non_routable_ipv6(addr: Ipv6Addr) -> Result<(), String> {
    if !is_public_ipv6(addr) {
        return Err("group avatar URL must not point at a non-routable address".into());
    }
    Ok(())
}
