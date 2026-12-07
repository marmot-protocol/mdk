//! URL rule layer: removes known tracking query components from one URL.
//!
//! Pure string work with no Markdown knowledge. The URL is never parsed into a
//! structured form and serialised again: the result is the input with whole
//! query components cut out, so the scheme, authority, path, kept components
//! (order, case and percent-encoding) and fragment stay byte-for-byte.

/// How a candidate URL was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UrlForm {
    /// `http://` or `https://` (ASCII case-insensitive) followed by the authority.
    Scheme,
    /// A `www.` autolink whose text starts directly with the authority.
    Www,
}

/// A URL with its tracking components removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CleanedUrl {
    pub(super) url: String,
    /// The removed query components, exactly as written.
    pub(super) removed: Vec<String>,
}

/// Keys removed on every host. `utm_` is matched as a prefix.
const GLOBAL_KEYS: &[&str] = &[
    "fbclid",
    "gclid",
    "gclsrc",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "twclid",
    "ttclid",
    "li_fat_id",
    "igshid",
    "mc_cid",
    "mc_eid",
    "yclid",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
];
const GLOBAL_KEY_PREFIX: &str = "utm_";

/// Keys that mark a signed or token-bearing URL. A URL holding any of them is
/// left unchanged, because editing its query could invalidate the signature.
const SIGNATURE_KEYS: &[&str] = &[
    "signature",
    "sig",
    "hmac",
    "token",
    "__token__",
    "hdnts",
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
    "x-goog-signature",
    "x-goog-credential",
];

struct HostRule {
    hosts: &'static [&'static str],
    keys: &'static [&'static str],
    /// When set, the rule applies only if the path is literal and contains this text.
    path_contains: Option<&'static str>,
}

const X_HOSTS: &[&str] = &[
    "x.com",
    "www.x.com",
    "mobile.x.com",
    "twitter.com",
    "www.twitter.com",
    "mobile.twitter.com",
];

/// Site-specific share-tracking keys. Hosts are matched exactly (after ASCII
/// lowercasing), never by suffix, so developer, API and studio subdomains keep
/// their parameters.
const HOST_RULES: &[HostRule] = &[
    HostRule {
        hosts: &[
            "youtube.com",
            "www.youtube.com",
            "m.youtube.com",
            "music.youtube.com",
            "youtu.be",
        ],
        // `t` (start time) is deliberately absent.
        keys: &["si", "feature"],
        path_contains: None,
    },
    HostRule {
        hosts: X_HOSTS,
        keys: &["ref_src", "ref_url"],
        path_contains: None,
    },
    HostRule {
        hosts: X_HOSTS,
        keys: &["s", "t"],
        path_contains: Some("/status/"),
    },
    HostRule {
        hosts: &["instagram.com", "www.instagram.com"],
        keys: &["igsh"],
        path_contains: None,
    },
    HostRule {
        hosts: &[
            "facebook.com",
            "www.facebook.com",
            "m.facebook.com",
            "web.facebook.com",
            "fb.watch",
        ],
        keys: &["mibextid", "rdid"],
        path_contains: None,
    },
    HostRule {
        hosts: &[
            "tiktok.com",
            "www.tiktok.com",
            "m.tiktok.com",
            "vm.tiktok.com",
            "vt.tiktok.com",
        ],
        keys: &["_t", "_r", "is_from_webapp", "sender_device"],
        path_contains: None,
    },
    HostRule {
        hosts: &["open.spotify.com"],
        keys: &["si"],
        path_contains: None,
    },
    HostRule {
        hosts: &["linkedin.com", "www.linkedin.com", "m.linkedin.com"],
        keys: &["trk", "trackingid", "lipi", "rcm"],
        path_contains: None,
    },
    HostRule {
        hosts: &[
            "reddit.com",
            "www.reddit.com",
            "old.reddit.com",
            "new.reddit.com",
            "np.reddit.com",
            "sh.reddit.com",
            "m.reddit.com",
        ],
        keys: &["share_id", "rdt"],
        path_contains: None,
    },
];

/// Remove known tracking components from `url`.
///
/// Returns `None` when nothing would be removed, and whenever the URL is not
/// a plain, safely understood HTTP(S) URL: unexpected authority characters,
/// a malformed host or port, a `;` in the query, an invalid percent escape in
/// a key, a signature key, or a removed component holding characters outside
/// `[A-Za-z0-9._~%+=-]` (typically text typed straight after the link that a
/// parser absorbed into it).
pub(super) fn clean_url(url: &str, form: UrlForm) -> Option<CleanedUrl> {
    if url
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    let authority_start = match form {
        UrlForm::Scheme => scheme_len(url)?,
        UrlForm::Www => {
            if !url.starts_with("www.") {
                return None;
            }
            0
        }
    };
    let rest = &url[authority_start..];
    let authority_len = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let host = host_of(&rest[..authority_len])?;

    let after_authority = authority_start + authority_len;
    let fragment_start = url[after_authority..]
        .find('#')
        .map_or(url.len(), |i| after_authority + i);
    let query_mark = after_authority + url[after_authority..fragment_start].find('?')?;
    let rule_path = path_for_site_rules(&url[after_authority..query_mark]);
    let query = &url[query_mark + 1..fragment_start];
    if query.contains(';') {
        return None;
    }

    let mut kept = Vec::new();
    let mut removed = Vec::new();
    for component in query.split('&') {
        let raw_key = component.split_once('=').map_or(component, |(key, _)| key);
        let key = decode_key(raw_key)?;
        if SIGNATURE_KEYS
            .iter()
            .any(|k| k.as_bytes() == key.as_slice())
        {
            return None;
        }
        if is_tracking_key(&key, &host, rule_path) {
            if !component.bytes().all(is_removable_byte) {
                return None;
            }
            removed.push(component.to_owned());
        } else {
            kept.push(component);
        }
    }
    if removed.is_empty() {
        return None;
    }

    let mut cleaned = String::with_capacity(url.len());
    cleaned.push_str(&url[..query_mark]);
    // Drop the `?` only when no component survives. A single surviving empty
    // component (`?utm_source=x&`) keeps it, as `?&&utm_source=x` keeps `?&`.
    if !kept.is_empty() {
        cleaned.push('?');
        cleaned.push_str(&kept.join("&"));
    }
    cleaned.push_str(&url[fragment_start..]);
    Some(CleanedUrl {
        url: cleaned,
        removed,
    })
}

fn scheme_len(url: &str) -> Option<usize> {
    let bytes = url.as_bytes();
    for scheme in ["https://", "http://"] {
        if bytes.len() >= scheme.len()
            && bytes[..scheme.len()].eq_ignore_ascii_case(scheme.as_bytes())
        {
            return Some(scheme.len());
        }
    }
    None
}

/// Validate `authority` and return its lowercased host. Refuses user info,
/// percent-encoding, IP literals in brackets, non-ASCII, an empty host, a
/// trailing dot, labels that are not letters/digits/hyphens, and a port
/// outside 1..=65535.
fn host_of(authority: &str) -> Option<String> {
    if !authority.is_ascii() || authority.contains(['@', '%', '[', ']']) {
        return None;
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if let Some(port) = port {
        if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if !matches!(port.parse::<u32>(), Ok(1..=65_535)) {
            return None;
        }
    }
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let labels_ok = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    labels_ok.then(|| host.to_ascii_lowercase())
}

/// Percent-decode a query key byte-wise and ASCII-lowercase it. `None` on an
/// invalid escape.
fn decode_key(raw: &str) -> Option<Vec<u8>> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            let hi = (hex[0] as char).to_digit(16)?;
            let lo = (hex[1] as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out.make_ascii_lowercase();
    Some(out)
}

/// Browsers resolve backslashes and dot segments in HTTP(S) paths.
/// A path containing either does not qualify for path-specific cleanup.
fn path_for_site_rules(path: &str) -> Option<&str> {
    let has_dot_segment = path.split('/').any(|segment| {
        matches!(segment, "." | "..")
            || ["%2e", ".%2e", "%2e.", "%2e%2e"]
                .iter()
                .any(|encoded| segment.eq_ignore_ascii_case(encoded))
    });
    (!has_dot_segment && !path.contains('\\')).then_some(path)
}

fn is_tracking_key(key: &[u8], host: &str, rule_path: Option<&str>) -> bool {
    if key.starts_with(GLOBAL_KEY_PREFIX.as_bytes())
        || GLOBAL_KEYS.iter().any(|k| k.as_bytes() == key)
    {
        return true;
    }
    HOST_RULES.iter().any(|rule| {
        rule.hosts.contains(&host)
            && rule.keys.iter().any(|k| k.as_bytes() == key)
            && rule
                .path_contains
                .is_none_or(|needle| rule_path.is_some_and(|path| path.contains(needle)))
    })
}

fn is_removable_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'%' | b'+' | b'=' | b'-')
}
