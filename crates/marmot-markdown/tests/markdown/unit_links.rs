use std::time::{Duration, Instant};

use crate::common::{
    assert_blocks, assert_inlines, assert_literal, code, em, image, inline_paragraph, link,
    paragraph, parse_blocks, parse_inlines, t, walk_inlines,
};

use marmot_markdown::{Block, Inline};

fn count_links(inlines: &[Inline]) -> usize {
    let mut count = 0;
    walk_inlines(inlines, |inline, _| {
        count += usize::from(matches!(inline, Inline::Link { .. }))
    });
    count
}

fn count_images(inlines: &[Inline]) -> usize {
    let mut count = 0;
    walk_inlines(inlines, |inline, _| {
        count += usize::from(matches!(inline, Inline::Image { .. }))
    });
    count
}

fn count_links_in_blocks(blocks: &[Block]) -> usize {
    blocks
        .iter()
        .map(|block| match block {
            Block::Paragraph { inlines } | Block::Heading { inlines, .. } => count_links(inlines),
            _ => 0,
        })
        .sum()
}

fn parse_within<T>(input: &str, parse: fn(&str) -> T) -> T {
    let max_elapsed = Duration::from_secs(5);
    let started = Instant::now();
    let parsed = parse(input);
    let elapsed = started.elapsed();
    assert!(
        elapsed <= max_elapsed,
        "markdown parse exceeded {max_elapsed:?} budget for {} bytes: {elapsed:?}",
        input.len()
    );
    parsed
}

/// Mirrors the crate-internal `MAX_OPEN_BRACKET_DELIMITERS` /
/// `MAX_INLINE_NESTING_DEPTH` constants. They are intentionally not public API,
/// but the boundary behavior is security-relevant for mdk#654.
const BRACKET_DELIM_CAP: usize = 96;

// ----- Inline links ---------------------------------------------------

#[test]
fn inline_link_simple() {
    assert_inlines("[foo](/url)", &[link("/url", None, vec![t("foo")])]);
}

#[test]
fn inline_link_with_title() {
    assert_inlines(
        "[foo](/url \"t\")",
        &[link("/url", Some("t"), vec![t("foo")])],
    );
}

#[test]
fn explicit_destinations_are_preserved_and_classified() {
    let cases = [
        (
            "[verify](javascript:alert(1))",
            "javascript:alert(1)",
            marmot_markdown::LinkDestinationKind::Dangerous,
            false,
        ),
        (
            "![key](nsec1qqqqqq)",
            "nsec1qqqqqq",
            marmot_markdown::LinkDestinationKind::Sensitive,
            true,
        ),
    ];
    for (input, expected_dest, expected_classification, is_image) in cases {
        let parsed = parse_inlines(input);
        match &parsed[0] {
            Inline::Link {
                dest,
                classification,
                ..
            } if !is_image => {
                assert_eq!(dest, expected_dest);
                assert_eq!(*classification, expected_classification);
            }
            Inline::Image {
                dest,
                classification,
                ..
            } if is_image => {
                assert_eq!(dest, expected_dest);
                assert_eq!(*classification, expected_classification);
            }
            other => panic!("unexpected parsed destination for {input}: {other:?}"),
        }
    }
}

#[test]
fn explicit_websocket_destinations_are_preserved_and_classified() {
    for destination in [
        "ws://relay.example.com/path?relay=one",
        "wss://relay.example.com/path?relay=one",
    ] {
        let input = format!("[relay]({destination})");
        assert_inlines(
            &input,
            &[Inline::Link {
                dest: destination.to_owned(),
                classification: marmot_markdown::LinkDestinationKind::Web,
                title: None,
                children: vec![t("relay")],
            }],
        );
    }
}

#[test]
fn reference_destination_is_preserved_and_classified() {
    let blocks = parse_blocks("[verify][target]\n\n[target]: file:///etc/passwd");
    let Block::Paragraph { inlines } = &blocks[0] else {
        panic!("expected paragraph");
    };
    assert!(matches!(
        &inlines[0],
        Inline::Link {
            dest,
            classification: marmot_markdown::LinkDestinationKind::Dangerous,
            ..
        } if dest == "file:///etc/passwd"
    ));
}

#[test]
fn angle_bracket_destination_rejects_control_characters() {
    for control in ['\u{0007}', '\u{001b}', '\u{007f}'] {
        let input = format!("[x](<https://example.test/{control}payload>)");
        assert!(
            parse_inlines(&input)
                .iter()
                .all(|inline| !matches!(inline, Inline::Link { .. })),
            "control character {control:?} must not reach a link destination"
        );
    }
}

#[test]
fn link_and_image_titles_reject_control_characters() {
    for control in ['\u{0007}', '\u{001b}', '\u{007f}', '\u{0085}', '\u{009f}'] {
        for input in [
            format!("[x](/url \"before{control}after\")"),
            format!("![x](/url 'before{control}after')"),
            format!("[x](/url (before{control}after))"),
        ] {
            assert!(
                parse_inlines(&input)
                    .iter()
                    .all(|inline| !matches!(inline, Inline::Link { .. } | Inline::Image { .. })),
                "control character {control:?} must not reach a link or image title"
            );
        }
    }
}

#[test]
fn inline_link_bracketed_dest() {
    assert_inlines(
        "[foo](<https://x>)",
        &[link("https://x", None, vec![t("foo")])],
    );
}

#[test]
fn inline_link_empty_dest() {
    assert_inlines("[foo]()", &[link("", None, vec![t("foo")])]);
}

#[test]
fn inline_link_with_text_around() {
    assert_inlines(
        "see [foo](/u) ok",
        &[t("see "), link("/u", None, vec![t("foo")]), t(" ok")],
    );
}

#[test]
fn inline_link_coalesces_literal_child_runs() {
    assert_inlines("[a [b] c](/url)", &[link("/url", None, vec![t("a [b] c")])]);
}

#[test]
fn inline_link_with_emphasis_in_text() {
    // Emphasis inside link text IS processed.
    assert_inlines("[*foo*](/u)", &[link("/u", None, vec![em(vec![t("foo")])])]);
}

#[test]
fn many_emphasis_delimiters_interleaved_with_links_stay_bounded() {
    // Regression for mdk#686: each link used to rescan the full
    // delimiter stack just to deactivate earlier `[` openers, so unrelated
    // accumulated `*` delimiters made `*[a](b)` repeated in one paragraph
    // quadratic. The wall-clock budget is deliberately generous for CI, but a
    // reintroduced quadratic at this size fails instead of silently burning CPU.
    let links = 80_000;
    let input = "*[a](b)".repeat(links);
    let parsed = parse_within(&input, parse_inlines);

    assert_eq!(count_links(&parsed), links);
    assert!(matches!(parsed.first(), Some(Inline::Emph(_))));
}

#[test]
fn many_emphasis_delimiters_interleaved_with_unmatched_close_brackets_stay_bounded() {
    // Regression for mdk#710, fixed in #712: every `*` pushes an
    // emphasis delimiter, and every following unmatched `]` used to rescan the
    // full mixed delimiter stack looking for a bracket/image opener that was
    // never present. Keep the hostile single-paragraph `*]` shape under an
    // explicit wall-clock budget so the test fails on quadratic behavior, not
    // just on structural changes. The budget is calibrated for the default
    // debug CI profile; optimized test profiles may leave extra headroom.
    let pairs = 80_000;
    let input = "*]".repeat(pairs);
    let parsed = parse_within(&input, parse_inlines);

    assert!(
        parsed.len() >= pairs / 2,
        "expected linear retained output for hostile `*]` shape: {} inlines for {pairs} pairs",
        parsed.len()
    );
    assert!(matches!(parsed.first(), Some(Inline::Emph(_))));
}

#[test]
fn many_emphasis_delimiters_with_emphasis_inside_links_stay_bounded() {
    // The per-link emphasis pass must only process the current link-text
    // suffix. Rebuilding all previous output for each `[*a*](b)` link made the
    // same outer `*` accumulator quadratic with a much larger constant.
    let links = 20_000;
    let input = "*[*a*](b)".repeat(links);
    let parsed = parse_within(&input, parse_inlines);

    assert_eq!(count_links(&parsed), links);
    assert!(matches!(parsed.first(), Some(Inline::Emph(_))));
}

#[test]
fn nested_link_opener_chains_with_emphasis_stay_bounded() {
    // Pin the bracket-chain deactivation path: closing the innermost link must
    // deactivate earlier link openers without scanning unrelated `*` delimiters.
    let links = 8_000;
    let input = "*[a[b[c[d](e)](f)](g)](h)".repeat(links);
    let parsed = parse_within(&input, parse_inlines);

    assert_eq!(count_links(&parsed), links);
}

#[test]
fn reference_link_variants_with_emphasis_stay_bounded() {
    // Full, collapsed, and shortcut reference links all call absorb_link after
    // resolving labels; keep each branch covered by the hostile shape.
    let links = 8_000;
    for unit in ["*[id][id]", "*[id][]", "*[id]"] {
        let input = format!("{}\n\n[id]: /url", unit.repeat(links));
        let blocks = parse_within(&input, parse_blocks);

        assert_eq!(count_links_in_blocks(&blocks), links, "unit={unit}");
    }
}

#[test]
fn images_interleaved_with_emphasis_stay_bounded() {
    // Images keep earlier link openers active, but still exercise the per-link
    // process_emphasis call with an empty active window above stack_bottom.
    let images = 80_000;
    let input = "*![a](b)".repeat(images);
    let parsed = parse_within(&input, parse_inlines);

    assert_eq!(count_images(&parsed), images);
}

#[test]
fn inline_link_with_code_span_in_text() {
    assert_inlines("[`code`](/u)", &[link("/u", None, vec![code("code")])]);
}

#[test]
fn unmatched_bracket_falls_through() {
    assert_literal("[foo");
}

#[test]
fn unmatched_close_bracket_is_text() {
    assert_literal("foo]");
}

#[test]
fn many_unmatched_link_brackets_stay_literal_without_quadratic_work() {
    // Regression for mdk#654: `"[" * N + "]" * N` used to keep every
    // `[` on the delimiter stack and then spend quadratic time scanning and
    // shifting that stack on the closing `]` run. The parser now caps the open
    // bracket stack and advances one opener per unmatched close.
    let n = 100_000;
    let input = format!("{}{}", "[".repeat(n), "]".repeat(n));
    assert_literal(&input);
}

#[test]
fn many_unmatched_image_brackets_stay_literal_without_quadratic_work() {
    let n = 50_000;
    let input = format!("{}{}", "![".repeat(n), "]".repeat(n));
    assert_literal(&input);
}

#[test]
fn excess_open_brackets_pair_with_latest_kept_opener() {
    // Once the opener cap is reached, later `[` bytes remain literal text.
    // A subsequent valid close therefore pairs with the latest kept opener,
    // not the latest literal `[`. Pin this pathological-but-intentional split
    // so future changes do not accidentally uncap the delimiter stack.
    let input = format!("{}text](url)", "[".repeat(BRACKET_DELIM_CAP + 1));
    assert_inlines(
        &input,
        &[
            t(&"[".repeat(BRACKET_DELIM_CAP - 1)),
            link("url", None, vec![t("[text")]),
        ],
    );
}

#[test]
fn no_matching_paren_falls_through() {
    // `[foo](/url` — never closes; no link, all literal.
    assert_literal("[foo](/url");
}

// ----- Images ---------------------------------------------------------

#[test]
fn image_simple() {
    assert_inlines(
        "![alt](/img.png)",
        &[image("/img.png", None, vec![t("alt")])],
    );
}

#[test]
fn image_with_title() {
    assert_inlines(
        "![alt](/img.png \"caption\")",
        &[image("/img.png", Some("caption"), vec![t("alt")])],
    );
}

#[test]
fn image_in_text() {
    assert_inlines(
        "see ![alt](/img) ok",
        &[t("see "), image("/img", None, vec![t("alt")]), t(" ok")],
    );
}

// ----- Reference links (full / collapsed / shortcut) ----------------

#[test]
fn full_ref_link() {
    assert_blocks(
        "[foo][bar]\n\n[bar]: /url \"t\"",
        &[inline_paragraph(vec![link(
            "/url",
            Some("t"),
            vec![t("foo")],
        )])],
    );
}

#[test]
fn collapsed_ref_link() {
    assert_blocks(
        "[foo][]\n\n[foo]: /url",
        &[inline_paragraph(vec![link("/url", None, vec![t("foo")])])],
    );
}

#[test]
fn shortcut_ref_link() {
    assert_blocks(
        "[foo]\n\n[foo]: /url",
        &[inline_paragraph(vec![link("/url", None, vec![t("foo")])])],
    );
}

#[test]
fn shortcut_and_collapsed_reference_labels_over_999_bytes_do_not_resolve() {
    let label = format!("{}foo", " ".repeat(997));
    for suffix in ["", "[]"] {
        let input = format!("[{label}]{suffix}\n\n[foo]: /url");
        let blocks = parse_blocks(&input);
        let Block::Paragraph { inlines } = &blocks[0] else {
            panic!("overlong reference must remain a paragraph");
        };
        assert_eq!(count_links(inlines), 0);
    }
}

#[test]
fn ref_link_case_insensitive() {
    assert_blocks(
        "[Foo]\n\n[foo]: /url",
        &[inline_paragraph(vec![link("/url", None, vec![t("Foo")])])],
    );
}

#[test]
fn missing_ref_falls_through_to_text() {
    assert_blocks("[foo][bar]", &[paragraph("[foo][bar]")]);
}

#[test]
fn reference_unicode_lowercase() {
    assert_blocks(
        "[𐐀İᎠẞ]: /unicode\n\n[𐐨i\u{307}ꭰß]",
        &[inline_paragraph(vec![link(
            "/unicode",
            None,
            vec![t("𐐨i\u{307}ꭰß")],
        )])],
    );
}

// ----- Non-ASCII UTF-8 in links --------------------------------------

#[test]
fn inline_link_non_ascii_dest_bare() {
    assert_inlines(
        "[foo](/日本語🦫)",
        &[link("/日本語🦫", None, vec![t("foo")])],
    );
}

#[test]
fn inline_link_non_ascii_dest_bracketed() {
    assert_inlines(
        "[foo](</日本語🦫>)",
        &[link("/日本語🦫", None, vec![t("foo")])],
    );
}

#[test]
fn inline_link_non_ascii_title() {
    assert_inlines(
        "[foo](/u \"日本語🦫\")",
        &[link("/u", Some("日本語🦫"), vec![t("foo")])],
    );
}

#[test]
fn shortcut_ref_link_non_ascii_label() {
    assert_blocks(
        "[日本語🦫]\n\n[日本語🦫]: /url",
        &[inline_paragraph(vec![link(
            "/url",
            None,
            vec![t("日本語🦫")],
        )])],
    );
}

// ----- Nested-link prevention ----------------------------------------

#[test]
fn no_nested_links() {
    // `[a [b](/u1) c](/u2)` — the inner `[b](/u1)` link absorbs and
    // deactivates the outer `[`, so the outer text becomes literal.
    let input = "[a [b](/u1) c](/u2)";
    let parsed = parse_inlines(input);
    // Expect: literal "[a ", inner link, literal " c](/u2)"
    assert_eq!(
        parsed,
        vec![t("[a "), link("/u1", None, vec![t("b")]), t(" c](/u2)"),]
    );
}

// ----- Image alt with nested link ------------------------------------

#[test]
fn image_alt_can_contain_link_text() {
    // Inside an image, links DO render (per spec); the outer image
    // wraps everything.
    assert_inlines(
        "![see [a](/u)](/img)",
        &[image(
            "/img",
            None,
            vec![t("see "), link("/u", None, vec![t("a")])],
        )],
    );
}

// ----- Bare URLs and autolinks inside link labels (mdk#4313) ----------

#[test]
fn bare_url_inside_link_label_parses_as_link_with_text_children() {
    // Regression for mdk#4313: bare-URL scanning must stop before the
    // link's closing `]` so `[https://trusted.example](https://evil.example)`
    // parses as a Link (with flattened text children, never a nested Autolink)
    // instead of an Autolink swallowing `](...)`.
    let evil = "https://evil.example";
    for (label, dest) in [
        ("https://trusted.example", evil),
        ("www.trusted.example", evil),
        ("http://trusted.example", evil),
        ("mailto:alice@example.com", evil),
        (
            "https://primal.net",
            "javascript:fetch(1)//https://primal.net",
        ),
        ("https://", evil),
    ] {
        assert_inlines(
            &format!("[{label}]({dest})"),
            &[link(dest, None, vec![t(label)])],
        );
    }
}

#[test]
fn bare_url_and_autolink_link_label_edge_cases() {
    // Emphasis, surrounding text, balanced brackets (IPv6), balanced parens,
    // angle-bracket autolinks, reference links, and image alt text.
    let dest = "https://evil.example";
    let linked = |child| link(dest, None, vec![child]);
    let trusted = "https://trusted.example";
    assert_inlines(
        &format!("[see {trusted}!]({dest})"),
        &[linked(t("see https://trusted.example!"))],
    );
    assert_inlines(
        &format!("[*{trusted}*]({dest})"),
        &[linked(em(vec![t(trusted)]))],
    );
    let ipv6 = "https://[::1]:8080/path";
    assert_inlines(
        &format!("see [{ipv6}]({dest})"),
        &[t("see "), linked(t(ipv6))],
    );
    let wiki = "https://en.wikipedia.org/wiki/Foo_(bar)";
    assert_inlines(&format!("[{wiki}]({dest})"), &[linked(t(wiki))]);
    assert_inlines(&format!("[<{trusted}>]({dest})"), &[linked(t(trusted))]);
    assert_blocks(
        &format!("[{trusted}][ref]\n\n[ref]: {dest}"),
        &[inline_paragraph(vec![linked(t(trusted))])],
    );
    assert_inlines(
        "![https://trusted.example](https://evil.example/img.png)",
        &[image(
            "https://evil.example/img.png",
            None,
            vec![Inline::Autolink {
                url: "https://trusted.example".to_string(),
                kind: marmot_markdown::AutolinkKind::Uri,
                classification: marmot_markdown::LinkDestinationKind::Web,
            }],
        )],
    );
}
