//! One safety verdict for every rendered message link (mdk#4222).
//!
//! Links are untrusted: a group member chooses both the visible label and the
//! destination. Every client renders the same verdict, derived here from the
//! destination and label that `marmot-markdown` returns:
//!
//! - **Openable or inert.** Only `http`, `https` and `mailto` open outside the
//!   app, and only the app's own routes (`marmot:`, `whitenoise:`,
//!   `whitenoise-staging:`, `nostr:` and bare public Nostr entities) open
//!   inside it. Everything else, including `tel:`, `intent:`, `file:`,
//!   `javascript:`, `data:` and custom schemes, is inert text. The verdict
//!   starts from the parser's [`LinkDestinationKind`], so it never opens what
//!   that classification calls dangerous, sensitive, relative or unknown.
//! - **Canonical URL.** An external verdict carries the destination as the
//!   WHATWG URL parser serializes it. Hosts open that string, never the source
//!   destination, so the host they display is the host they open.
//! - **Confirmation.** An external link opens only after the user confirms
//!   the destination when any [`LinkConfirmationReason`] applies. In-app routes
//!   only navigate and never need confirmation.
//!
//! The visible text is the URL itself when it parses to exactly the
//! destination, either as written or with the destination's scheme in front
//! (`example.com` for `https://example.com/`). A bare host therefore counts only
//! for that host's root: `[github.com](https://github.com/someone/repo)` asks.
//! Autolinks show their own destination by construction.

use cgka_traits::app_components::is_public_ip;
use marmot_markdown::{AutolinkKind, Inline, LinkDestinationKind};
use url::{Host, Url};

/// The app's own URL schemes; links with them navigate inside the app.
const APP_SCHEMES: [&str; 4] = ["marmot", "whitenoise", "whitenoise-staging", "nostr"];

/// Labels nested deeper than this are not compared with their destination
/// (the link asks for confirmation), which keeps label inspection bounded.
const MAX_LABEL_DEPTH: usize = 32;

/// What a host does with a rendered link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkVerdict {
    /// Render the label as plain text; never open it.
    Inert,
    /// One of the app's own routes. Navigate inside the app without
    /// confirmation; the route's own screen guards any state change.
    InApp { url: String },
    /// An `http`, `https` or `mailto` destination, opened outside the app.
    External {
        /// The canonical URL to open, in place of the source destination.
        url: String,
        /// The host to name in a confirmation: the URL's host, or for `mailto`
        /// the first recipient's domain. Absent for a `mailto` without one.
        display_host: Option<LinkDisplayHost>,
        /// Why the destination must be shown and confirmed before opening, in
        /// declaration order. Empty: open on tap.
        confirmation_reasons: Vec<LinkConfirmationReason>,
    },
}

/// A destination host prepared for display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkDisplayHost {
    /// The host as it is opened: lowercase ASCII with punycode labels, or an
    /// IP literal (IPv6 in brackets).
    pub ascii: String,
    /// The same host with punycode labels decoded, bidirectional and
    /// invisible characters removed. Equal to `ascii` for an ASCII host.
    pub unicode: String,
}

/// Why an external link asks before opening. Host reasons cover every
/// recipient domain of a `mailto` link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LinkConfirmationReason {
    /// The visible text is not the destination URL.
    LabelNotUrl,
    /// The visible text contains bidirectional controls or invisible
    /// characters, which can make it read differently than it is.
    LabelHiddenCharacters,
    /// The host has internationalized (punycode) labels, which can imitate
    /// another host in a different script.
    InternationalizedHost,
    /// The host is an IP address literal.
    IpAddressHost,
    /// The host is not on the public internet: a private, loopback or other
    /// special-purpose address, a single-label name, or a local-only name
    /// (`localhost`, `.local`, `.internal`, `home.arpa`).
    NonPublicHost,
    /// The URL carries a user name or password before the host.
    Userinfo,
    /// The URL names a port other than the scheme's default.
    NonDefaultPort,
}

/// The verdict for an explicit Markdown link `[children](destination)`.
pub fn markdown_link_verdict(
    destination: &str,
    classification: LinkDestinationKind,
    children: &[Inline],
) -> LinkVerdict {
    let mut label = Label {
        text: String::new(),
        plain: true,
    };
    label.collect(children, 0);
    verdict(destination, classification, &label)
}

/// The verdict for an autolink, whose visible text is its destination.
pub fn markdown_autolink_verdict(
    url: &str,
    kind: AutolinkKind,
    classification: LinkDestinationKind,
) -> LinkVerdict {
    let destination = match kind {
        AutolinkKind::Uri => url.to_owned(),
        AutolinkKind::Email => format!("mailto:{url}"),
        AutolinkKind::Www => format!("https://{url}"),
    };
    let label = Label {
        text: destination.clone(),
        plain: true,
    };
    verdict(&destination, classification, &label)
}

/// The text a link label renders, and whether it renders only that text.
struct Label {
    text: String,
    /// False when the label also renders something that is not literal text
    /// (an image, a mention, a timestamp, math or a line break).
    plain: bool,
}

impl Label {
    fn collect(&mut self, inlines: &[Inline], depth: usize) {
        if depth > MAX_LABEL_DEPTH {
            self.plain = false;
            return;
        }
        for inline in inlines {
            match inline {
                Inline::Text(text) | Inline::Code(text) => self.text.push_str(text),
                Inline::Autolink { url, .. } => self.text.push_str(url),
                Inline::Emph(children)
                | Inline::Strong(children)
                | Inline::Strikethrough(children) => self.collect(children, depth + 1),
                _ => self.plain = false,
            }
        }
    }
}

fn verdict(destination: &str, classification: LinkDestinationKind, label: &Label) -> LinkVerdict {
    let destination = destination.trim();
    match classification {
        // The parser also calls `<anything>+nostr:` references Nostr.
        LinkDestinationKind::App | LinkDestinationKind::Nostr if is_app_route(destination) => {
            LinkVerdict::InApp {
                url: destination.to_owned(),
            }
        }
        LinkDestinationKind::Web | LinkDestinationKind::Contact => external(destination, label),
        LinkDestinationKind::App
        | LinkDestinationKind::Nostr
        | LinkDestinationKind::Relative
        | LinkDestinationKind::Unknown
        | LinkDestinationKind::Dangerous
        | LinkDestinationKind::Sensitive => LinkVerdict::Inert,
    }
}

/// Whether `destination` uses one of [`APP_SCHEMES`], or no scheme at all (a
/// bare public Nostr entity).
fn is_app_route(destination: &str) -> bool {
    destination.split_once(':').is_none_or(|(scheme, _)| {
        APP_SCHEMES
            .iter()
            .any(|app| scheme.eq_ignore_ascii_case(app))
    })
}

fn external(destination: &str, label: &Label) -> LinkVerdict {
    let Ok(url) = Url::parse(destination) else {
        return LinkVerdict::Inert;
    };
    // `Contact` also covers `tel:`, which stays inert.
    if !matches!(url.scheme(), "http" | "https" | "mailto") {
        return LinkVerdict::Inert;
    }
    let mut reasons = Vec::new();
    if !(label.plain && label_is_url(&label.text, &url)) {
        reasons.push(LinkConfirmationReason::LabelNotUrl);
    }
    if has_hidden_characters(&label.text) {
        reasons.push(LinkConfirmationReason::LabelHiddenCharacters);
    }
    let Some(hosts) = destination_hosts(&url) else {
        return LinkVerdict::Inert;
    };
    for host in &hosts {
        host_reasons(host, &mut reasons);
    }
    if !url.username().is_empty() || url.password().is_some() {
        reasons.push(LinkConfirmationReason::Userinfo);
    }
    if url.port().is_some() {
        reasons.push(LinkConfirmationReason::NonDefaultPort);
    }
    reasons.sort();
    reasons.dedup();
    let display_host = hosts.first().map(display_host);
    LinkVerdict::External {
        url: url.into(),
        display_host,
        confirmation_reasons: reasons,
    }
}

/// Whether `label` parses to exactly `url`, as written or with `url`'s scheme
/// in front. Text with whitespace never names a URL.
fn label_is_url(label: &str, url: &Url) -> bool {
    let label = label.trim();
    if label.is_empty() || label.contains(char::is_whitespace) {
        return false;
    }
    let separator = if url.has_authority() { "://" } else { ":" };
    [
        label.to_owned(),
        format!("{}{separator}{label}", url.scheme()),
    ]
    .iter()
    .any(|candidate| Url::parse(candidate).is_ok_and(|parsed| parsed == *url))
}

/// The hosts a URL reaches: its own host, or for `mailto` the domain of each
/// recipient in its address list and `to`, `cc` and `bcc` fields. `None` when
/// a recipient has no domain that parses, or for a `mailto` with an authority
/// (`mailto://host`), which RFC 6068 has no form for and mail clients read
/// differently; either way the link stays inert.
fn destination_hosts(url: &Url) -> Option<Vec<Host<String>>> {
    if url.scheme() != "mailto" {
        return Some(url.host().map(|host| host.to_owned()).into_iter().collect());
    }
    if url.has_authority() {
        return None;
    }
    let mut recipients = percent_decode(url.path())?;
    for (field, value) in url.query_pairs() {
        if ["to", "cc", "bcc"]
            .iter()
            .any(|name| field.eq_ignore_ascii_case(name))
        {
            recipients.push(',');
            recipients.push_str(&value);
        }
    }
    recipients
        .split(',')
        .map(str::trim)
        .filter(|recipient| !recipient.is_empty())
        .map(|recipient| {
            let (_, domain) = recipient.rsplit_once('@')?;
            Host::parse(domain).ok()
        })
        .collect()
}

/// Decodes `%XX` escapes as UTF-8; `None` for a malformed escape or text.
fn percent_decode(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'%' {
            let hex = tail
                .get(..2)
                .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))?;
            bytes.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            rest = &tail[2..];
        } else {
            bytes.push(byte);
            rest = tail;
        }
    }
    String::from_utf8(bytes).ok()
}

fn host_reasons(host: &Host<String>, reasons: &mut Vec<LinkConfirmationReason>) {
    match host {
        Host::Domain(domain) => {
            if domain.split('.').any(|label| label.starts_with("xn--")) {
                reasons.push(LinkConfirmationReason::InternationalizedHost);
            }
            if !is_public_domain(domain) {
                reasons.push(LinkConfirmationReason::NonPublicHost);
            }
        }
        Host::Ipv4(address) => {
            reasons.push(LinkConfirmationReason::IpAddressHost);
            if !is_public_ip((*address).into()) {
                reasons.push(LinkConfirmationReason::NonPublicHost);
            }
        }
        Host::Ipv6(address) => {
            reasons.push(LinkConfirmationReason::IpAddressHost);
            if !is_public_ip((*address).into()) {
                reasons.push(LinkConfirmationReason::NonPublicHost);
            }
        }
    }
}

/// Whether a parsed (lowercase ASCII) domain can name a public host: it has
/// more than one label and is not a special-use local name.
fn is_public_domain(domain: &str) -> bool {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    let Some((_, top)) = domain.rsplit_once('.') else {
        return false;
    };
    !matches!(top, "localhost" | "local" | "internal")
        && domain != "home.arpa"
        && !domain.ends_with(".home.arpa")
}

fn display_host(host: &Host<String>) -> LinkDisplayHost {
    let ascii = host.to_string();
    let unicode = match host {
        Host::Domain(domain) => url::quirks::domain_to_unicode(domain)
            .chars()
            .filter(|&c| !is_hidden_character(c))
            .collect(),
        Host::Ipv4(_) | Host::Ipv6(_) => ascii.clone(),
    };
    LinkDisplayHost { ascii, unicode }
}

fn has_hidden_characters(text: &str) -> bool {
    text.chars().any(is_hidden_character)
}

/// Control characters other than ASCII whitespace, Unicode
/// `Default_Ignorable_Code_Point` (which includes every bidirectional
/// formatting character, zero-width joiners and spaces, and variation
/// selectors), and the interlinear annotation characters.
fn is_hidden_character(c: char) -> bool {
    (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFB}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

#[cfg(test)]
mod tests {
    use marmot_markdown::{Block, parse};

    use super::LinkConfirmationReason::*;
    use super::*;

    /// The verdict of the only link or autolink in `markdown`, exactly as the
    /// bindings compute it from the parsed document.
    fn verdict_of(markdown: &str) -> LinkVerdict {
        let document = parse(markdown);
        let [Block::Paragraph { inlines }] = document.blocks.as_slice() else {
            panic!("{markdown:?} is not one paragraph: {document:?}");
        };
        let mut verdicts = inlines.iter().filter_map(|inline| match inline {
            Inline::Link {
                dest,
                children,
                classification,
                ..
            } => Some(markdown_link_verdict(dest, *classification, children)),
            Inline::Autolink {
                url,
                kind,
                classification,
            } => Some(markdown_autolink_verdict(url, *kind, *classification)),
            _ => None,
        });
        let verdict = verdicts
            .next()
            .unwrap_or_else(|| panic!("{markdown:?} has no link: {inlines:?}"));
        assert!(verdicts.next().is_none(), "{markdown:?} has several links");
        verdict
    }

    fn reasons(markdown: &str) -> Vec<LinkConfirmationReason> {
        match verdict_of(markdown) {
            LinkVerdict::External {
                confirmation_reasons,
                ..
            } => confirmation_reasons,
            other => panic!("{markdown:?} is not external: {other:?}"),
        }
    }

    fn url_of(markdown: &str) -> String {
        match verdict_of(markdown) {
            LinkVerdict::External { url, .. } | LinkVerdict::InApp { url } => url,
            LinkVerdict::Inert => panic!("{markdown:?} is inert"),
        }
    }

    fn display_host_of(markdown: &str) -> Option<LinkDisplayHost> {
        match verdict_of(markdown) {
            LinkVerdict::External { display_host, .. } => display_host,
            other => panic!("{markdown:?} is not external: {other:?}"),
        }
    }

    #[test]
    fn only_web_mail_and_app_routes_open() {
        for markdown in [
            "[x](intent://scan/#Intent;scheme=zxing;end)",
            "[x](file:///etc/passwd)",
            "[x](smb://server/share)",
            "[x](afp://server/share)",
            "[x](javascript:alert(1))",
            "[x](data:text/html,hi)",
            "[x](tel:+15550100)",
            "[x](custom-app:open)",
            "[x](/relative/path)",
            "[x](web+nostr:npub1qqqqqq)",
            "[x](mailto:alice)",
            "[x](mailto:a@b%zz.com)",
            "mailto://127.0.0.1",
            "<mailto://127.0.0.1/a@example.com>",
            "[x](mailto://xn--pple-43d.com)",
            "[x](nostr:nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq)",
            "<javascript:alert(1)>",
            "[x](https://)",
            "[x](http://[::1)",
        ] {
            assert_eq!(verdict_of(markdown), LinkVerdict::Inert, "{markdown}");
        }
        for (markdown, url) in [
            (
                "[x](marmot://profile/npub1abc)",
                "marmot://profile/npub1abc",
            ),
            ("[x](whitenoise://chat/ab)", "whitenoise://chat/ab"),
            (
                "open marmot://profile/npub1abc",
                "marmot://profile/npub1abc",
            ),
        ] {
            assert_eq!(
                verdict_of(markdown),
                LinkVerdict::InApp { url: url.into() },
                "{markdown}"
            );
        }
        assert_eq!(url_of("[x](https://example.com)"), "https://example.com/");
        assert_eq!(url_of("[x](mailto:a@example.com)"), "mailto:a@example.com");
        assert_eq!(url_of("www.example.com/a"), "https://www.example.com/a");
        assert_eq!(url_of("[x](npub1qqqqqq)"), "npub1qqqqqq");
    }

    /// The verdict for `[label](destination)` with a plain-text label. The
    /// parser turns a label that starts with a bare URL into an autolink that
    /// runs on through `](` (a separate parser bug), so URL-shaped labels are
    /// built directly.
    fn labelled(label: &str, destination: &str) -> LinkVerdict {
        markdown_link_verdict(
            destination,
            marmot_markdown::classify_link_destination(destination),
            &[Inline::Text(label.into())],
        )
    }

    fn labelled_reasons(label: &str, destination: &str) -> Vec<LinkConfirmationReason> {
        match labelled(label, destination) {
            LinkVerdict::External {
                confirmation_reasons,
                ..
            } => confirmation_reasons,
            other => panic!("[{label}]({destination}) is not external: {other:?}"),
        }
    }

    /// The worm that spread through Primal hid a script behind a `//https://`
    /// comment so the link read as a web address.
    #[test]
    fn javascript_with_an_embedded_https_url_stays_inert() {
        assert_eq!(
            labelled(
                "https://primal.net",
                "javascript:fetch(1)//https://primal.net"
            ),
            LinkVerdict::Inert
        );
        for markdown in [
            "<javascript:fetch(1)//https://primal.net>",
            "[x]( JavaScript:fetch(1)//https://primal.net)",
        ] {
            assert_eq!(verdict_of(markdown), LinkVerdict::Inert, "{markdown}");
        }
    }

    #[test]
    fn visible_text_that_is_the_url_opens_on_tap() {
        for markdown in [
            "https://example.com/a?b=c#d",
            "www.example.com/path",
            "<https://example.com>",
            "[example.com](https://example.com)",
            "[example.com/](https://example.com/)",
            "[*example.com*](https://example.com)",
            "[`example.com`](https://example.com)",
            "[example.com](http://example.com)",
            "[alice@example.com](mailto:alice@example.com)",
        ] {
            assert_eq!(reasons(markdown), [], "{markdown}");
        }
        for (label, destination) in [
            ("https://example.com/a", "https://example.com/a"),
            ("HTTPS://Example.COM", "https://example.com/"),
            (" https://example.com/a?b ", "https://example.com/a?b"),
            ("mailto:alice@example.com", "mailto:alice@example.com"),
        ] {
            assert_eq!(labelled_reasons(label, destination), [], "{label}");
        }
    }

    #[test]
    fn visible_text_that_is_not_the_url_asks() {
        for markdown in [
            "[Verify your device](https://phish.example)",
            "[example.com](https://phish.example)",
            "[github.com](https://github.com/someone/repo)",
            "[`www.example.com`](https://example.com)",
            "[example.com.](https://example.com)",
            "[example.com/a](https://example.com/b)",
            "[example.com/a b](<https://example.com/a b>)",
            "[![logo](https://example.com/a.png)](https://example.com)",
            "[<t:1791280800>](https://example.com)",
            "[Contact us](mailto:alice@example.com)",
            "[](https://example.com)",
        ] {
            assert_eq!(reasons(markdown), [LabelNotUrl], "{markdown}");
        }
        for (label, destination) in [
            ("http://example.com", "https://example.com"),
            ("https://good.example", "https://evil.example"),
            ("https://example.com/a", "https://example.com/a?b"),
            ("https://exa\tmple.com", "https://example.com"),
        ] {
            assert_eq!(
                labelled_reasons(label, destination),
                [LabelNotUrl],
                "{label}"
            );
        }
    }

    #[test]
    fn hidden_characters_in_the_visible_text_ask() {
        // URL parsing drops the zero-width space, so this text is the URL, and
        // it reads that way; the hidden character alone still asks.
        assert_eq!(
            reasons("[exa\u{200B}mple.com](https://example.com)"),
            [LabelHiddenCharacters]
        );
        assert_eq!(
            reasons("[moc.elpmaxe\u{202E}](https://example.com)"),
            [LabelNotUrl, LabelHiddenCharacters]
        );
        assert_eq!(
            reasons("<https://example.com/\u{2066}a>"),
            [LabelHiddenCharacters]
        );
        assert_eq!(
            reasons("[exa\u{FFF9}mple.com](https://example.com)"),
            [LabelNotUrl, LabelHiddenCharacters]
        );
    }

    #[test]
    fn misleading_hosts_ask_even_when_the_text_is_the_url() {
        assert_eq!(reasons("<https://аpple.com>"), [InternationalizedHost]);
        assert_eq!(
            reasons("<https://xn--pple-43d.com>"),
            [InternationalizedHost]
        );
        assert_eq!(reasons("<https://93.184.215.14/>"), [IpAddressHost]);
        assert_eq!(reasons("<https://[2606:4700::1111]/>"), [IpAddressHost]);
        for markdown in [
            "<http://127.0.0.1/>",
            "<http://0x7f.1/>",
            "<http://2130706433/>",
            "<http://192.168.1.1/>",
            "<http://[::1]/>",
            "<http://[::ffff:10.0.0.1]/>",
        ] {
            assert_eq!(
                reasons(markdown),
                [IpAddressHost, NonPublicHost],
                "{markdown}"
            );
        }
        for markdown in [
            "<http://localhost/>",
            "<http://router/>",
            "<http://printer.local/>",
            "<http://db.internal/>",
            "<http://nas.home.arpa/>",
            "<http://app.localhost./>",
        ] {
            assert_eq!(reasons(markdown), [NonPublicHost], "{markdown}");
        }
        assert_eq!(reasons("<https://relay.example@evil.example/>"), [Userinfo]);
        assert_eq!(reasons("<https://user:pw@example.com/>"), [Userinfo]);
        assert_eq!(reasons("<https://example.com:8443/>"), [NonDefaultPort]);
        // Mail goes to each recipient's domain.
        assert_eq!(reasons("<mailto:alice@аpple.com>"), [InternationalizedHost]);
        assert_eq!(
            reasons("<mailto:a@example.com?cc=b@xn--pple-43d.com&body=hi>"),
            [InternationalizedHost]
        );
        assert_eq!(
            reasons("<mailto:a@example.com,admin@127.0.0.1>"),
            [IpAddressHost, NonPublicHost]
        );
        assert_eq!(reasons("<mailto:it@printer.local>"), [NonPublicHost]);
        assert_eq!(
            reasons("[x](mailto:a%40b@xn--pple-43d.com)"),
            [LabelNotUrl, InternationalizedHost]
        );
        // A default port is dropped from the canonical URL and is no reason.
        assert_eq!(reasons("<https://example.com:443/>"), []);
        assert_eq!(url_of("<https://example.com:443/>"), "https://example.com/");
    }

    /// Hosts open the canonical URL, so a URL parser that reads the source
    /// destination differently cannot open a host the user did not see.
    #[test]
    fn the_canonical_url_names_the_displayed_host() {
        let markdown = "<https://good.example\\@evil.example/>";
        assert_eq!(url_of(markdown), "https://good.example/@evil.example/");
        assert_eq!(display_host_of(markdown).unwrap().ascii, "good.example");
    }

    #[test]
    fn display_host_has_both_forms_without_hidden_characters() {
        assert_eq!(
            display_host_of("<https://аpple.com/x>"),
            Some(LinkDisplayHost {
                ascii: "xn--pple-43d.com".into(),
                unicode: "аpple.com".into(),
            })
        );
        assert_eq!(
            display_host_of("<https://Example.COM/>"),
            Some(LinkDisplayHost {
                ascii: "example.com".into(),
                unicode: "example.com".into(),
            })
        );
        assert_eq!(
            display_host_of("<http://[::1]:8080/>"),
            Some(LinkDisplayHost {
                ascii: "[::1]".into(),
                unicode: "[::1]".into(),
            })
        );
        assert_eq!(
            display_host_of("<mailto:alice@аpple.com>"),
            Some(LinkDisplayHost {
                ascii: "xn--pple-43d.com".into(),
                unicode: "аpple.com".into(),
            })
        );
        assert_eq!(display_host_of("[x](mailto:?subject=hi)"), None);
        // IDNA drops a zero-width space from a host before it is shown.
        assert_eq!(
            display_host_of("[x](https://exa\u{200B}mple.com)").map(|host| host.ascii),
            Some("example.com".into())
        );
    }
}
