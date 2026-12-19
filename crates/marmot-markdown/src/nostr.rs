//! Nostr bech32 entity recognition, BIP-173 checksum validation, and
//! untrusted destination classification.

use crate::ast::{AutolinkKind, LinkDestinationKind, NostrHrp};
use crate::tables::{BECH32_VALUES, is_alpha, is_boundary_byte, is_scheme_cont};

const BECH32_CHECKSUM_BYTES: usize = 6;
const MAX_BECH32_BYTES: usize = 1024;

#[inline(always)]
fn bech32_polymod(check: u32, value: u8) -> u32 {
    const GENERATORS: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let top = check >> 25;
    let mut result = ((check & 0x1ff_ffff) << 5) ^ u32::from(value);
    for (i, &generator) in GENERATORS.iter().enumerate() {
        if (top & (1u32 << i)) != 0 {
            result ^= generator;
        }
    }
    result
}

/// BIP-173 checksum over a token whose lowercase NIP-19 shape was already checked.
pub(crate) fn bech32_checksum_ok(token: &[u8]) -> bool {
    let Some(separator) = token.iter().position(|&b| b == b'1') else {
        return false;
    };
    let mut check = 1u32;
    for &b in &token[..separator] {
        check = bech32_polymod(check, b >> 5);
    }
    check = bech32_polymod(check, 0);
    for &b in &token[..separator] {
        check = bech32_polymod(check, b & 31);
    }
    for &b in &token[separator + 1..] {
        let val = BECH32_VALUES[b as usize];
        if val == 0xff {
            return false;
        }
        check = bech32_polymod(check, val);
    }
    check == 1
}

/// Recognize a public Nostr bech32 entity starting at `s[i]`.
#[inline]
pub(crate) fn classify_bech32(s: &[u8], i: usize) -> Option<(NostrHrp, usize)> {
    let rest = s.get(i..)?;
    if rest.len() < 5 + BECH32_CHECKSUM_BYTES || rest[0] != b'n' {
        return None;
    }
    let (hrp, prefix_len) = match rest[1] {
        b'p' if rest.starts_with(b"npub1") => (NostrHrp::Npub, 5),
        b'p' if rest.starts_with(b"nprofile1") => (NostrHrp::Nprofile, 9),
        b'o' if rest.starts_with(b"note1") => (NostrHrp::Note, 5),
        b'e' if rest.starts_with(b"nevent1") => (NostrHrp::Nevent, 7),
        b'a' if rest.starts_with(b"naddr1") => (NostrHrp::Naddr, 6),
        b'r' if rest.starts_with(b"nrelay1") => (NostrHrp::Nrelay, 7),
        _ => return None,
    };

    let start = i + prefix_len;
    let limit = i + (s.len() - i).min(MAX_BECH32_BYTES + 1);
    let mut j = start;
    while j < limit && BECH32_VALUES[s[j] as usize] != 0xff {
        j += 1;
    }
    if j - start < BECH32_CHECKSUM_BYTES
        || j - i > MAX_BECH32_BYTES
        || (j < s.len() && !is_boundary_byte(s[j]))
    {
        return None;
    }
    Some((hrp, j))
}

#[inline]
fn is_sensitive(s: &[u8]) -> bool {
    (s.len() >= 5 && s[..5].eq_ignore_ascii_case(b"nsec1"))
        || (s.len() >= 10 && s[..10].eq_ignore_ascii_case(b"ncryptsec1"))
}

#[inline]
fn is_public_bech32(s: &[u8]) -> bool {
    matches!(classify_bech32(s, 0), Some((_, end)) if end == s.len())
}

#[inline]
fn fast_trim_bytes(destination: &str) -> &[u8] {
    let b = destination.as_bytes();
    let mut lo = 0;
    let mut hi = b.len();
    while lo < hi && matches!(b[lo], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        lo += 1;
    }
    while hi > lo && matches!(b[hi - 1], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        hi -= 1;
    }
    if lo < hi && (b[lo] >= 0x80 || b[hi - 1] >= 0x80) {
        destination[lo..hi].trim().as_bytes()
    } else {
        &b[lo..hi]
    }
}

/// Classify an untrusted link/image/autolink destination.
pub(crate) fn classify_link_destination(destination: &str) -> LinkDestinationKind {
    let s = fast_trim_bytes(destination);
    let Some(&first) = s.first() else {
        return LinkDestinationKind::Relative;
    };
    if first == b'n' || first == b'N' {
        if is_sensitive(s) {
            return LinkDestinationKind::Sensitive;
        }
        if first == b'n' && is_public_bech32(s) {
            return LinkDestinationKind::Nostr;
        }
    }
    if !is_alpha(first) {
        return LinkDestinationKind::Relative;
    }
    let mut colon = 1usize;
    while colon < s.len() {
        let b = s[colon];
        if b == b':' {
            break;
        }
        if !is_scheme_cont(b) {
            return LinkDestinationKind::Relative;
        }
        colon += 1;
    }
    if colon >= s.len() {
        return LinkDestinationKind::Relative;
    }
    let scheme = &s[..colon];
    if scheme.len() >= 6 && scheme[scheme.len() - 6..].eq_ignore_ascii_case(b"+nostr") {
        return classify_nostr_scheme_body(&s[colon + 1..]);
    }
    match first.to_ascii_lowercase() {
        b'h' if scheme.eq_ignore_ascii_case(b"https") || scheme.eq_ignore_ascii_case(b"http") => {
            LinkDestinationKind::Web
        }
        b'm' if scheme.eq_ignore_ascii_case(b"mailto") => LinkDestinationKind::Contact,
        b'm' if scheme.eq_ignore_ascii_case(b"marmot") => LinkDestinationKind::App,
        b't' if scheme.eq_ignore_ascii_case(b"tel") => LinkDestinationKind::Contact,
        b'w' if scheme.eq_ignore_ascii_case(b"ws") || scheme.eq_ignore_ascii_case(b"wss") => {
            LinkDestinationKind::Web
        }
        b'w' if scheme.eq_ignore_ascii_case(b"whitenoise")
            || scheme.eq_ignore_ascii_case(b"whitenoise-staging") =>
        {
            LinkDestinationKind::App
        }
        b'n' if scheme.eq_ignore_ascii_case(b"nostr") => {
            classify_nostr_scheme_body(&s[colon + 1..])
        }
        b'j' if scheme.eq_ignore_ascii_case(b"javascript") => LinkDestinationKind::Dangerous,
        b'd' if scheme.eq_ignore_ascii_case(b"data") => LinkDestinationKind::Dangerous,
        b'v' if scheme.eq_ignore_ascii_case(b"vbscript") => LinkDestinationKind::Dangerous,
        b'f' if scheme.eq_ignore_ascii_case(b"file") => LinkDestinationKind::Dangerous,
        _ => LinkDestinationKind::Unknown,
    }
}

#[inline]
fn classify_nostr_scheme_body(mut body: &[u8]) -> LinkDestinationKind {
    while let Some(rest) = body.strip_prefix(b"/") {
        body = rest;
    }
    if is_sensitive(body) {
        return LinkDestinationKind::Sensitive;
    }
    if is_public_bech32(body) {
        return LinkDestinationKind::Nostr;
    }
    LinkDestinationKind::Unknown
}

#[inline]
pub(crate) fn classify_autolink_destination(s: &str, kind: AutolinkKind) -> LinkDestinationKind {
    match kind {
        AutolinkKind::Email => LinkDestinationKind::Contact,
        AutolinkKind::Www => LinkDestinationKind::Web,
        AutolinkKind::Uri => classify_link_destination(s),
    }
}
