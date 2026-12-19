use marmot_markdown::{AutolinkKind, Inline, LinkDestinationKind, NostrHrp};

use crate::common::{assert_inlines, assert_literal, parse_inlines, t};

fn uri(url: &str) -> Inline {
    Inline::Autolink {
        url: url.to_string(),
        kind: AutolinkKind::Uri,
        classification: marmot_markdown::classify_link_destination(url),
    }
}
fn email(addr: &str) -> Inline {
    Inline::Autolink {
        url: addr.to_string(),
        kind: AutolinkKind::Email,
        classification: LinkDestinationKind::Contact,
    }
}
fn www(url: &str) -> Inline {
    Inline::Autolink {
        url: url.to_string(),
        kind: AutolinkKind::Www,
        classification: LinkDestinationKind::Web,
    }
}

#[track_caller]
fn assert_bare_uri(before: &str, url: &str, after: &str) {
    let mut expected = Vec::new();
    if !before.is_empty() {
        expected.push(t(before));
    }
    expected.push(uri(url));
    if !after.is_empty() {
        expected.push(t(after));
    }
    assert_eq!(parse_inlines(&format!("{before}{url}{after}")), expected);
}

// HTML is NOT parsed: tag-like sequences are literal text in both the
// block pass (no HTML blocks) and the inline pass (no raw-HTML inline).
// Only autolinks — `<scheme:body>` and `<email@host>` — get structured
// treatment.

// ----- URI autolinks ----------------------------------------------------

#[test]
fn autolink_https() {
    assert_inlines(
        "x <https://example.com/path?q=1>",
        &[t("x "), uri("https://example.com/path?q=1")],
    );
}

#[test]
fn autolink_http() {
    assert_inlines("x <http://x>", &[t("x "), uri("http://x")]);
}

#[test]
fn autolink_with_surrounding_text() {
    assert_inlines(
        "see <http://x> please",
        &[t("see "), uri("http://x"), t(" please")],
    );
}

#[test]
fn autolink_scheme_too_short_rejected() {
    // Single-letter scheme is invalid; falls through to literal text.
    assert_literal("x <a:b>");
}

#[test]
fn autolink_with_space_rejected() {
    assert_literal("x <http://x y>");
}

// ----- Email autolinks --------------------------------------------------

#[test]
fn email_simple() {
    assert_inlines("x <a@b.com>", &[t("x "), email("a@b.com")]);
}

#[test]
fn email_complex_local() {
    assert_inlines(
        "x <foo.bar+baz@example.co.uk>",
        &[t("x "), email("foo.bar+baz@example.co.uk")],
    );
}

// ----- HTML-as-text -----------------------------------------------------

#[test]
fn html_open_tag_is_text() {
    assert_literal("x <span>");
}

#[test]
fn html_close_tag_is_text() {
    assert_literal("x </span>");
}

#[test]
fn html_self_closing_is_text() {
    assert_literal("x <br/>");
}

#[test]
fn html_with_attributes_is_text() {
    assert_literal("x <a href=\"y\">");
}

#[test]
fn html_comment_is_text() {
    assert_literal("x <!-- hi -->");
}

#[test]
fn lt_with_no_following_match_is_text() {
    assert_literal("a < b");
}

// ----- Priority --------------------------------------------------------

#[test]
fn nostr_inside_uri_autolink_stays_text() {
    // The autolink wins; nostr scheme bytes inside `<...>` are part of the
    // URL, not a separate NostrUri token.
    let s = "x <nostr:nevent1qzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqz>";
    assert_inlines(s, &[t("x "), uri(&s[3..s.len() - 1])]);
}

#[test]
fn sensitive_uri_autolinks_are_preserved_and_classified() {
    for input in ["x <nostr:nsec1qqqqqq>", "x <web+nostr:nsec1qqqqqq>"] {
        let url = &input[3..input.len() - 1];
        assert_inlines(
            input,
            &[
                t("x "),
                Inline::Autolink {
                    url: url.to_owned(),
                    kind: AutolinkKind::Uri,
                    classification: LinkDestinationKind::Sensitive,
                },
            ],
        );
    }
}

#[test]
fn dangerous_uri_autolinks_are_preserved_and_classified() {
    for input in [
        "<javascript:alert(1)>",
        "<data:text/plain,payload>",
        "<vbscript:msgbox(1)>",
        "<file:///etc/passwd>",
    ] {
        let parsed = parse_inlines(input);
        let [
            Inline::Autolink {
                url,
                classification,
                ..
            },
        ] = parsed.as_slice()
        else {
            panic!("expected a classified autolink for {input}");
        };
        assert_eq!(url, &input[1..input.len() - 1]);
        assert_eq!(*classification, LinkDestinationKind::Dangerous);
    }
}

// ----- Bare URLs (GFM-style extended autolinks) ------------------------

#[test]
fn bare_www() {
    assert_inlines("www.example.com/path", &[www("www.example.com/path")]);
}

#[test]
fn bare_www_strips_trailing_period() {
    assert_inlines(
        "See www.example.com/path.",
        &[t("See "), www("www.example.com/path"), t(".")],
    );
}

#[test]
fn bare_https() {
    assert_bare_uri("see ", "https://example.com/path?q=1", " ok");
}

#[test]
fn bare_http() {
    assert_bare_uri("", "http://example.com", "");
}

#[test]
fn bare_mailto() {
    assert_bare_uri("ping ", "mailto:foo@bar.com", " please");
}

#[test]
fn bare_tel() {
    assert_bare_uri("call ", "tel:+15551234567", " now");
}

#[test]
fn bare_marmot() {
    assert_bare_uri("open ", "marmot://profile/npub1abc", "");
}

#[test]
fn bare_whitenoise() {
    assert_bare_uri("open ", "whitenoise://group/abc", "");
}

#[test]
fn bare_whitenoise_staging() {
    assert_bare_uri("open ", "whitenoise-staging://group/abc", "");
}

#[test]
fn bare_wss() {
    assert_bare_uri("relay ", "wss://relay.example.com", " ok");
}

#[test]
fn bare_ws() {
    assert_bare_uri("relay ", "ws://relay.example.com", " ok");
}

#[test]
fn bare_wss_strips_trailing_period() {
    assert_bare_uri("Visit ", "wss://relay.example.com", ".");
}

#[test]
fn bare_ws_strips_trailing_period() {
    assert_bare_uri("Visit ", "ws://relay.example.com", ".");
}

#[test]
fn bare_websocket_urls_preserve_paths_and_queries() {
    assert_bare_uri(
        "",
        "wss://relay.example.com/path/to/relay?token=abc123&mode=fast",
        "",
    );
    assert_bare_uri("See ", "ws://relay.example.com/path?relay=one", ".");
}

#[test]
fn websocket_angle_autolinks_preserve_paths_and_queries() {
    assert_inlines(
        "<wss://relay.example.com/path?relay=one>",
        &[uri("wss://relay.example.com/path?relay=one")],
    );
    assert_inlines(
        "<ws://relay.example.com/path?relay=one>",
        &[uri("ws://relay.example.com/path?relay=one")],
    );
}

#[test]
fn word_internal_wss_rejected() {
    // "xwss://" must not become a URL; the `w` is mid-word.
    assert_literal("xwss://relay.example.com");
}

#[test]
fn whitenoise_opaque_form_stays_text() {
    // Only the authority form (`whitenoise://`) is recognized as a URL.
    // Opaque `whitenoise:foo` (no `//`) is not a known shape and stays literal.
    assert_literal("whitenoise:foo");
}

#[test]
fn marmot_opaque_form_stays_text() {
    assert_literal("marmot:foo");
}

#[test]
fn bare_url_strips_trailing_period() {
    assert_bare_uri("Visit ", "https://example.com", ".");
}

#[test]
fn bare_url_strips_trailing_punct_cluster() {
    assert_bare_uri("really?! ", "https://example.com", "?!");
}

#[test]
fn bare_url_paren_balanced_kept() {
    // Wikipedia-style: the URL contains `(` so the trailing `)` is part of it.
    assert_bare_uri("see ", "https://en.wikipedia.org/wiki/Foo_(bar)", " ok");
}

#[test]
fn bare_url_paren_unbalanced_stripped() {
    // Parenthesized prose: trailing `)` belongs to the sentence, not the URL.
    assert_bare_uri("(see ", "https://example.com", ")");
}

#[test]
fn bare_url_inside_emphasis() {
    // The closing `*` must not be absorbed into the URL.
    assert_inlines(
        "*https://example.com*",
        &[Inline::Emph(vec![uri("https://example.com")])],
    );
}

#[test]
fn word_internal_https_rejected() {
    // "xhttps://" must not become a URL; the `h` is mid-word.
    assert_literal("xhttps://example.com");
}

#[test]
fn bare_url_at_start_of_line() {
    assert_bare_uri("", "https://example.com", " is the site");
}

#[test]
fn multiple_bare_urls() {
    assert_inlines(
        "a https://x.com b mailto:y@z.io c",
        &[
            t("a "),
            uri("https://x.com"),
            t(" b "),
            uri("mailto:y@z.io"),
            t(" c"),
        ],
    );
}

#[test]
fn non_url_h_t_m_w_bytes_stay_text() {
    // Stress the bulk-scan tripwire: lots of h/m/t/w in prose with no URL.
    let s = "the warmth of his methods matters with whitespace";
    assert_literal(s);
}

#[test]
fn malformed_scheme_falls_through_to_text() {
    // "http:/x" — single slash, not a recognized prefix; stays literal.
    assert_literal("http:/x");
    assert_literal("ws:/relay.example.com");
    assert_literal("wss:relay.example.com");
    assert_literal("wss://");
}

#[test]
fn bare_nostr_uri_still_structured() {
    // Bare `nostr:` URIs go through the existing NostrUri path, not the new
    // generic bare-URL autolink — `nostr:` is NOT in the bare-URL scheme list.
    let s = "x nostr:nevent1qzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqz";
    let inlines = parse_inlines(s);
    assert_eq!(inlines.len(), 2);
    assert_eq!(inlines[0], t("x "));
    match &inlines[1] {
        Inline::NostrUri(e) => assert_eq!(e.hrp, NostrHrp::Nevent),
        other => panic!("expected NostrUri, got {other:?}"),
    }
}

#[test]
fn malformed_bare_nostr_stays_text() {
    // Per the documented design: `nostr:` without valid bech32 does NOT fall
    // back to a generic bare-URL autolink — it stays literal.
    assert_literal("nostr:foo");
}

#[test]
fn bare_url_stops_at_unmatched_closing_bracket_but_keeps_balanced_brackets() {
    assert_bare_uri("[", "https://example.com", "]");
    assert_bare_uri("", "https://[::1]:8080/path", "");
    assert_bare_uri("", "https://example.com/search?a[0]=1", "]");
}
