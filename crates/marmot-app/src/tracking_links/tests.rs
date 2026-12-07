use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::Value;

use super::url::{UrlForm, clean_url};
use super::*;

fn url(input: &str) -> Option<String> {
    clean_url(input, UrlForm::Scheme).map(|cleaned| cleaned.url)
}

fn cleaned(input: &str) -> String {
    clean_tracking_links(input).text
}

fn link(original: &str, cleaned: &str) -> CleanedTrackingLink {
    CleanedTrackingLink {
        original: original.to_owned(),
        cleaned: cleaned.to_owned(),
    }
}

#[test]
fn removes_global_keys_and_keeps_everything_else_byte_for_byte() {
    assert_eq!(
        url("https://example.com/a?id=7&utm_source=news&fbclid=X1&b=%2F#top").as_deref(),
        Some("https://example.com/a?id=7&b=%2F#top")
    );
    assert_eq!(
        url("http://example.com?utm_medium=a&utm_campaign=b").as_deref(),
        Some("http://example.com")
    );
    assert_eq!(
        url("https://example.com/?a=1&&a=1&utm_source=x&B=2").as_deref(),
        Some("https://example.com/?a=1&&a=1&B=2")
    );
    assert_eq!(
        url("https://example.com/?&&utm_source=x").as_deref(),
        Some("https://example.com/?&")
    );
    assert_eq!(
        url("https://example.com/?utm_source=x&").as_deref(),
        Some("https://example.com/?")
    );
    assert_eq!(
        url("https://example.com/?&utm_source=x").as_deref(),
        Some("https://example.com/?")
    );
    assert_eq!(
        url("https://example.com/?utm_source=x&&").as_deref(),
        Some("https://example.com/?&")
    );
    assert_eq!(
        url("HTTPS://Example.COM/P?UTM_Source=a&utm%5Fmedium=b&FBCLID=c&q=1").as_deref(),
        Some("HTTPS://Example.COM/P?q=1")
    );
    assert_eq!(
        url("https://example.com/?utm_source").as_deref(),
        Some("https://example.com/")
    );
    assert_eq!(
        url("https://example.com:8443/?gclid=1").as_deref(),
        Some("https://example.com:8443/")
    );
    assert_eq!(
        clean_url("www.example.com/x?msclkid=1&q=a", UrlForm::Www)
            .map(|c| c.url)
            .as_deref(),
        Some("www.example.com/x?q=a")
    );
}

#[test]
fn site_rules_match_exact_hosts_and_paths() {
    assert_eq!(
        url("https://www.youtube.com/watch?v=abc&si=xyz&feature=shared").as_deref(),
        Some("https://www.youtube.com/watch?v=abc")
    );
    // The start time is not tracking.
    assert_eq!(
        url("https://youtu.be/dQw4w9WgXcQ?si=abc&t=42").as_deref(),
        Some("https://youtu.be/dQw4w9WgXcQ?t=42")
    );
    assert_eq!(
        url("https://x.com/user/status/1?s=46&t=AbC").as_deref(),
        Some("https://x.com/user/status/1")
    );
    assert_eq!(
        url("https://mobile.twitter.com/user/status/1?s=20").as_deref(),
        Some("https://mobile.twitter.com/user/status/1")
    );
    assert_eq!(url("https://x.com/search?q=a&s=1&t=2"), None);
    for path in [
        "/user/status/../../search",
        "/user/status/.%2E/%2E./search",
        "/user/status/%2E%2e/../search",
        r"/user/status/..\..\search",
    ] {
        let kept = format!("https://x.com{path}?q=a&s=1&t=2");
        assert_eq!(url(&kept), None, "{path}");
        assert_eq!(
            url(&format!("{kept}&utm_source=share&ref_src=twsrc")).as_deref(),
            Some(kept.as_str()),
            "{path}"
        );
    }
    assert_eq!(
        cleaned("[Post](https://x.com/user/status/.%2E/%2E./search?q=a&s=1&t=2&utm_source=share)"),
        "[Post](https://x.com/user/status/.%2E/%2E./search?q=a&s=1&t=2)"
    );
    assert_eq!(
        url("https://x.com/home?ref_src=twsrc").as_deref(),
        Some("https://x.com/home")
    );
    assert_eq!(url("https://developer.x.com/en/docs/status/x?s=1"), None);
    assert_eq!(
        url("https://studio.youtube.com/video/1?feature=shared"),
        None
    );
    assert_eq!(url("https://youtube.com.evil.example/?si=1"), None);
    assert_eq!(url("https://notyoutube.com/?si=1"), None);
    assert_eq!(url("https://example.com/?si=1&s=2&t=3"), None);
    assert_eq!(
        url("https://open.spotify.com/track/1?si=abc").as_deref(),
        Some("https://open.spotify.com/track/1")
    );
    assert_eq!(
        url("https://www.tiktok.com/@user/video/1?_t=8kXyZ&_r=1").as_deref(),
        Some("https://www.tiktok.com/@user/video/1")
    );
    assert_eq!(
        url("https://www.instagram.com/p/x/?igsh=abc").as_deref(),
        Some("https://www.instagram.com/p/x/")
    );
    assert_eq!(
        url("https://m.facebook.com/story?id=1&mibextid=Z").as_deref(),
        Some("https://m.facebook.com/story?id=1")
    );
    assert_eq!(
        url("https://www.linkedin.com/posts/a?trackingId=1&trk=public&lipi=x&rcm=y").as_deref(),
        Some("https://www.linkedin.com/posts/a")
    );
    assert_eq!(
        url("https://old.reddit.com/r/a?share_id=1&rdt=2").as_deref(),
        Some("https://old.reddit.com/r/a")
    );
    assert_eq!(
        url("https://np.reddit.com/r/a?share_id=1").as_deref(),
        Some("https://np.reddit.com/r/a")
    );
}

#[test]
fn refuses_urls_it_cannot_edit_safely() {
    for input in [
        "https://example.com/",
        "https://example.com/?q=1",
        "https://example.com/#?utm_source=a",
        "https://example.com/?utm_source=a&sig=abc",
        "https://example.com/?utm_source=a&TOKEN=abc",
        "https://bucket.s3.amazonaws.com/f?utm_source=a&X-Amz-Signature=abc",
        "https://example.com/?utm_source=a&x-goog-credential=abc",
        "https://example.com/?a=1&utm_source=x&b=c;d",
        "https://example.com/?utm_source=a&%zz=1",
        "https://example.com/?utm_source=cafe\u{301}",
        "https://example.com/v?utm_source=x감사합니다",
        "https://example.com/?utm_source=a)b",
        "https://example.com/?utm_source=a,thanks",
        "https://user@example.com/?fbclid=1",
        "https://ex%61mple.com/?utm_source=x",
        "https://[::1]:8080/a?utm_source=x",
        "https://[]/?utm_source=x",
        "https:///path?utm_source=1",
        "https://example.com./?utm_source=1",
        "https://-bad.example/?utm_source=1",
        "https://example.com:0/?utm_source=1",
        "https://example.com:65536/?utm_source=1",
        "https://example.com:8o/?utm_source=x",
        "https://भारत.example/?fbclid=1",
        "https://example.com/a b?utm_source=1",
        "ftp://example.com/?utm_source=1",
        "mailto:a@example.org?utm_source=1",
        "www.example.com/?utm_source=1",
    ] {
        assert_eq!(url(input), None, "{input}");
    }
    assert_eq!(
        clean_url("https://example.com/?utm_source=1", UrlForm::Www),
        None
    );
}

#[test]
fn url_cleanup_is_idempotent_and_reports_removed_components() {
    let first = clean_url(
        "https://youtu.be/v?si=abc&t=3&utm_source=x",
        UrlForm::Scheme,
    )
    .expect("tracking removed");
    assert_eq!(first.url, "https://youtu.be/v?t=3");
    assert_eq!(first.removed, ["si=abc", "utm_source=x"]);
    assert_eq!(clean_url(&first.url, UrlForm::Scheme), None);
}

#[test]
fn cleans_links_the_parser_renders() {
    let out = clean_tracking_links(
        "see https://youtu.be/x?si=a&t=3 and [y](https://example.com/?utm_id=1&q=2#f)",
    );
    assert_eq!(
        out.text,
        "see https://youtu.be/x?t=3 and [y](https://example.com/?q=2#f)"
    );
    assert_eq!(
        out.links,
        [
            link("https://youtu.be/x?si=a&t=3", "https://youtu.be/x?t=3"),
            link(
                "https://example.com/?utm_id=1&q=2#f",
                "https://example.com/?q=2#f"
            ),
        ]
    );
    assert_eq!(cleaned("www.example.com?gclid=2 ok"), "www.example.com ok");
    assert_eq!(
        cleaned("<https://example.com/?fbclid=1>"),
        "<https://example.com/>"
    );
    assert_eq!(
        cleaned("Look: https://example.com/?utm_source=a. Nice!"),
        "Look: https://example.com/. Nice!"
    );
    assert_eq!(
        cleaned("> - **[a](https://youtu.be/v?si=1 \"T\")**"),
        "> - **[a](https://youtu.be/v \"T\")**"
    );
    assert_eq!(
        cleaned("| a | b |\n| - | - |\n| https://youtu.be/v?si=1 | x |"),
        "| a | b |\n| - | - |\n| https://youtu.be/v | x |"
    );
    assert_eq!(
        cleaned("<details>\n<summary>s</summary>\n\nhttps://youtu.be/v?si=1\n</details>"),
        "<details>\n<summary>s</summary>\n\nhttps://youtu.be/v\n</details>"
    );
    assert_eq!(cleaned("# https://youtu.be/v?si=1"), "# https://youtu.be/v");
}

#[test]
fn url_in_its_own_label_is_cleaned_in_both_places_and_counted_once() {
    let out = clean_tracking_links("[watch https://youtu.be/v?si=1 now](https://youtu.be/v?si=1)");
    assert_eq!(
        out.text,
        "[watch https://youtu.be/v now](https://youtu.be/v)"
    );
    assert_eq!(
        out.links,
        [link("https://youtu.be/v?si=1", "https://youtu.be/v")]
    );

    let mixed = "Compare `https://x.com/u/status/1?s=20` with \
                 [post https://x.com/u/status/1?s=20 here](https://x.com/u/status/1?s=20)";
    assert_eq!(
        cleaned(mixed),
        "Compare `https://x.com/u/status/1?s=20` with \
         [post https://x.com/u/status/1 here](https://x.com/u/status/1)"
    );
}

#[test]
fn follows_the_parser_where_a_bare_url_runs_into_link_syntax() {
    // `parse_markdown` reads a label that ends in a bare URL as text plus one
    // bare link running through `](...)`, so no link targets the URL alone and
    // the text is left as typed.
    for input in [
        "[https://youtu.be/v?si=1](https://youtu.be/v?si=1)",
        "[https://youtu.be/v?si=1][r]\n\n[r]: https://youtu.be/v?si=1",
    ] {
        assert_eq!(cleaned(input), input, "{input:?}");
        assert_invariants(input);
    }
}

#[test]
fn leaves_text_that_renders_no_link_untouched() {
    for input in [
        "`https://youtu.be/v?si=1`",
        "```\nhttps://youtu.be/v?si=1\n```",
        "    https://youtu.be/v?si=1",
        "![img](https://youtu.be/v?si=1)",
        "[Docs](/docs \"from https://example.org/?utm_source=chat\")",
        "[unused]: https://x.com/u/status/1?s=20",
        "xhttps://example.com/?utm_source=a",
        "[file](https://example.com/file?utm_source=a&amp;b=1)",
    ] {
        let out = clean_tracking_links(input);
        assert_eq!(out.text, input, "{input:?}");
        assert!(out.links.is_empty(), "{input:?}");
    }
}

#[test]
fn edits_only_the_occurrences_that_render_links() {
    // `parse_markdown` renders a link after a backslash.
    assert_eq!(cleaned("\\https://youtu.be/v?si=1"), "\\https://youtu.be/v");
    assert_eq!(
        cleaned("`https://youtu.be/v?si=1` vs https://youtu.be/v?si=1"),
        "`https://youtu.be/v?si=1` vs https://youtu.be/v"
    );
    assert_eq!(
        cleaned("https://x.com/u/status/1?s=20\n\n[unused]: https://x.com/u/status/1?s=20"),
        "https://x.com/u/status/1\n\n[unused]: https://x.com/u/status/1?s=20"
    );
    assert_eq!(
        cleaned(
            "[post][1]\n\n[1]: https://x.com/u/status/1?s=20\n[1]: https://x.com/u/status/1?s=20"
        ),
        "[post][1]\n\n[1]: https://x.com/u/status/1\n[1]: https://x.com/u/status/1?s=20"
    );
    let shared = cleaned("[a][1] and [b][1]\n\n[1]: https://youtu.be/v?si=1");
    assert_eq!(shared, "[a][1] and [b][1]\n\n[1]: https://youtu.be/v");
    let title = "[a](https://youtu.be/v?si=1 \"https://youtu.be/v?si=1\")";
    assert_eq!(
        cleaned(title),
        "[a](https://youtu.be/v \"https://youtu.be/v?si=1\")"
    );
}

#[test]
fn cleans_reference_destinations_without_switching_reference_keys() {
    let original = "https://example.com/p?utm_source=x";
    let replacement = "https://example.com/p";
    for second_key in [replacement, original] {
        let input = format!(
            "[docs][{original}]\n\n[{original}]: {original}\n[{second_key}]: {replacement}"
        );
        let result = clean_tracking_links(&input);
        assert_eq!(
            result.text,
            format!(
                "[docs][{original}]\n\n[{original}]: {replacement}\n[{second_key}]: {replacement}"
            )
        );
        assert_eq!(result.links, [link(original, replacement)]);
        assert_invariants(&input);
    }
}

#[test]
fn never_rewrites_an_occurrence_that_could_be_left_alone() {
    // An unused definition next to the link it matches stays as typed.
    assert_eq!(
        cleaned("[u]: https://youtu.be/x?si=abc\n\nhttps://youtu.be/x?si=abc"),
        "[u]: https://youtu.be/x?si=abc\n\nhttps://youtu.be/x"
    );
    assert_eq!(
        cleaned("`https://youtu.be/x?si=abc` then https://youtu.be/x?si=abc"),
        "`https://youtu.be/x?si=abc` then https://youtu.be/x"
    );
}

#[test]
fn settles_in_one_call_when_one_edit_enables_another() {
    let o = "https://youtu.be/x?si=abc";
    // The first link can change only after the definition it uses, which
    // comes later in the text.
    let input = format!("[see {o} now][r] [see {o} now]({o})\n\n[r]: {o}");
    let out = clean_tracking_links(&input);
    let c = "https://youtu.be/x";
    assert_eq!(
        out.text,
        format!("[see {c} now][r] [see {c} now]({c})\n\n[r]: {c}")
    );
    assert_eq!(out.links, [link(o, c)]);
    assert_invariants(&input);
}

#[test]
fn cleans_bare_www_links() {
    assert_eq!(
        cleaned("watch www.youtube.com/watch?v=1&si=x now"),
        "watch www.youtube.com/watch?v=1 now"
    );
}

#[test]
fn keeps_links_whose_label_shows_the_tracking() {
    for input in [
        "[youtu.be/v?si=1](https://youtu.be/v?si=1)",
        "[youtu.be/v?SI=1](https://youtu.be/v?si=1)",
        "[youtu.be/v?%73i=1](https://youtu.be/v?si=1)",
        "[youtu.be/v?si=…](https://youtu.be/v?si=1234567890)",
        "[Query key `?si`](https://youtu.be/v?si)",
        "[Query key `?%73I=1`](https://youtu.be/v?si)",
        "[Query key `&si` explained](https://youtu.be/v?si)",
        "[Query key `?si&q=1`](https://youtu.be/v?si)",
        "[Why I strip ?si.](https://youtu.be/v?si)",
        "[Why I strip ?si...](https://youtu.be/v?si)",
        "[Keep `?si`.](https://youtu.be/v?si)",
        "[Links with `?si`s](https://youtu.be/v?si)",
        "[带有?si参数的链接](https://youtu.be/v?si)",
        "[このリンクは?si付き](https://youtu.be/v?si=1)",
        "[这条链接有`?si`参数](https://youtu.be/v?si)",
        "[With `?q=1&si`](https://youtu.be/v?si)",
        "[youtu.be/v?t=30&si](https://youtu.be/v?t=30&si=1)",
        "[youtu.be/v?t=30&si&x=1](https://youtu.be/v?t=30&si=1)",
        "[youtu.be/v?t=30&SI#frag](https://youtu.be/v?t=30&si=1)",
        "[youtube.com/results?q=lofi%20beats&si](https://www.youtube.com/results?q=lofi%20beats&si=1)",
    ] {
        assert_eq!(cleaned(input), input, "{input:?}");
    }
    assert_eq!(
        cleaned("[see https://youtu.be/v?si=1 now](https://youtu.be/v?si=1)"),
        "[see https://youtu.be/v now](https://youtu.be/v)"
    );
}

#[test]
fn bare_links_ending_in_an_empty_query_component_stay_as_typed() {
    // The parser drops a trailing `?` from a bare link, so the cleaned URL
    // would no longer be the link and the edit is refused.
    for input in [
        "https://example.com/?utm_source=x&",
        "https://example.com/?&utm_source=x",
    ] {
        assert_eq!(cleaned(input), input, "{input:?}");
    }
    assert_eq!(
        cleaned("<https://example.com/?utm_source=x&>"),
        "<https://example.com/?>"
    );
}

#[test]
fn cleans_links_whose_label_shows_a_longer_key() {
    for label in [
        "?since=2024",
        "&since=2024",
        "?si_extra=1",
        "?si-variant",
        "?si.foo=1",
        "?si.=1",
    ] {
        assert_eq!(
            cleaned(&format!("[Query key `{label}`](https://youtu.be/v?si)")),
            format!("[Query key `{label}`](https://youtu.be/v)"),
            "{label}"
        );
    }
}

#[test]
fn ordinary_ampersands_do_not_display_valued_tracking_keys() {
    for label in ["AT&T", "AT&T outage", "Why? AT&T", "M&S"] {
        assert_eq!(
            cleaned(&format!(
                "[{label}](https://x.com/user/status/1?s=20&t=abc)"
            )),
            format!("[{label}](https://x.com/user/status/1)")
        );
    }
}

#[test]
fn a_url_inside_a_label_is_label_text_not_a_link() {
    for input in [
        // The label URL is part of the outer link, which still shows `si=1`.
        "[see https://youtu.be/v?si=1 now](https://youtu.be/v?si=1&t=1)",
        // Only the label spells the destination literally; editing it alone
        // would hide tracking the link still carries.
        "[https://x.com/a?b=1&utm_source=2](https://x.com/a?b=1&amp;utm_source=2)",
        // The label points nowhere near the destination.
        "[https://example.com/?utm_source=1](https://other.example/)",
        "![https://youtu.be/v?si=1](https://example.com/i.png)",
        // The label shows a longer URL that merely starts with the destination.
        "[https://a.com/?utm_source=x&utm_medium=y docs](https://a.com/?utm_source=x)",
        "[https://youtu.be/abc?si=XYZ&t=30 clip](https://youtu.be/abc?si=XYZ)",
        "[watch https://www.youtube.com/watch?v=abc&si=123 here](https://www.youtube.com/watch?v=abc&si=1)",
        "[archived https://web.archive.org/web/https://example.com/?utm_source=x copy](https://example.com/?utm_source=x)",
        // The label shows the URL as plain text, not as a link.
        "[xhttps://youtu.be/v?si=1](https://youtu.be/v?si=1)",
    ] {
        assert_eq!(cleaned(input), input, "{input:?}");
        assert_invariants(input);
    }
}

#[test]
fn never_rewrites_the_label_of_a_link_already_clean() {
    let input = "[ahttps://example.com/a?utm_source=1](https://example.com/a) and https://example.com/a?utm_source=1";
    assert_eq!(
        cleaned(input),
        "[ahttps://example.com/a?utm_source=1](https://example.com/a) and https://example.com/a"
    );
    assert_invariants(input);
    // A link already clean whose label mentions a parameter does not stop
    // another link from being cleaned.
    assert_eq!(
        cleaned("[about ?utm_source=1](https://example.com/) https://example.com/?utm_source=1"),
        "[about ?utm_source=1](https://example.com/) https://example.com/"
    );
}

#[test]
fn a_www_url_is_cleaned_only_where_it_renders_as_a_www_link() {
    // In a link destination a `www.` URL is relative, not a web address.
    assert_eq!(
        cleaned("[file](www.example.com/?utm_source=1) www.example.com/?utm_source=1"),
        "[file](www.example.com/?utm_source=1) www.example.com/"
    );
}

#[test]
fn run_on_text_after_a_link_is_never_deleted() {
    for input in [
        "看https://youtu.be/v?si=abc谢谢",
        "https://x.com/u/status/1?s=20… 🔥",
        "https://youtu.be/v?si=x❤\u{fe0f}",
        "请看https://example.com/v?utm_source=x谢谢",
    ] {
        assert_eq!(cleaned(input), input, "{input:?}");
    }
}

#[test]
fn skips_unmarked_or_oversized_or_crowded_drafts() {
    assert_eq!(cleaned("Are you free tonight?"), "Are you free tonight?");
    let big = format!(
        "https://youtu.be/v?si=1 {}",
        "a".repeat(MAX_TRACKING_LINK_CLEANUP_INPUT_BYTES)
    );
    assert_eq!(cleaned(&big), big);

    let at_limit: String = (0..MAX_CANDIDATE_OCCURRENCES)
        .map(|i| format!("https://youtu.be/v{i}?si=1\n"))
        .collect();
    assert_eq!(
        clean_tracking_links(&at_limit).links.len(),
        MAX_CANDIDATE_OCCURRENCES
    );
    let over = format!("{at_limit}https://youtu.be/w?si=1");
    let out = clean_tracking_links(&over);
    assert_eq!(out.text, over);
    assert!(out.links.is_empty());
}

#[test]
fn respects_expanded_link_budget_threshold() {
    let input = "https://youtu.be/v?si=1 [Guide](/guide)";
    let bytes = "https://youtu.be/v?si=1".len() + "/guide".len();
    assert_eq!(
        clean_with_link_budget(input, bytes).text,
        "https://youtu.be/v [Guide](/guide)"
    );
    let denied = clean_with_link_budget(input, bytes - 1);
    assert_eq!(denied.text, input);
    assert!(denied.links.is_empty());
}

#[test]
fn input_cap_matches_the_ffi_markdown_cap() {
    // Kept in step with `MAX_FFI_MARKDOWN_INPUT_BYTES` in marmot-uniffi, which
    // pins the same value from its side.
    assert_eq!(MAX_TRACKING_LINK_CLEANUP_INPUT_BYTES, 65_519);
}

/// Inputs collected while reviewing an earlier text-scanning design. Each is
/// checked against the invariants below rather than a fixed output.
const CORPUS: &[&str] = &[
    "<1x:[a> b](https://youtu.be/v)",
    "<1x:[a> b](https://youtu.be/v?si=1.)",
    "[a](https://e.com/?utm_source=[x) **see ](https://youtu.be/v?si=abc**!)",
    "[a](https://example.com/)[b](https://example.org/)",
    "``a ` https://example.com/?utm_source=test``",
    "[a](https://example.com/?utm_source=x)[b](https://example.org/)",
    "[a](https://example.com/?utm_source=x \"T\") ](https://youtu.be/v?si=1).",
    "a https://x.com/u/status/1 b https://example.com/?q=1 c www.example.com",
    "a https://x.com/u/status/1?s=20 b https://example.com/?q=1 c www.example.com?gclid=2",
    "[a\nb](https://youtu.be/v?si=1)",
    "[a\nb](https://youtu.be/v?si=1) and https://youtu.be/w.",
    "[a\nb](https://youtu.be/v?si=1) and https://youtu.be/w?si=2.",
    "```a`\nhttps://youtu.be/v",
    "```a`\nhttps://youtu.be/v?si=1",
    "[API](https://example.org/download&quest;sig=abc&token=?utm_source=chat)",
    "**Check this out https://youtu.be/v**",
    "**Check this out https://youtu.be/v?si=abc**",
    "[Compare https://example.org/?utm_source=chat with the docs](https://docs.example.org/)",
    "[Docs](/docs) and (https://youtu.be/v) or \"https://youtu.be/w here\"",
    "[Docs](/docs) and (https://youtu.be/v?si=1) or \"https://youtu.be/w?si=2 here\"",
    "[Docs]( /docs \"Archived (2025) https://example.org/?utm_source=chat copy\")",
    "[Docs](/docs \"Archived (2025) https://example.org/?utm_source=chat copy\")",
    "[Docs](/docs \"Copied from https://example.org/?utm_source=chat on Friday\")",
    "[Docs](/docs \"See [v1](/old) at https://example.org/?utm_source=chat for context\")",
    "[Docs](</docs>\"See [v1](/old) at https://example.org/?utm_source=chat for context\")",
    "[docs](https://example.com/p?utm_source=a&x=1) and (https://youtu.be/v?si=q)",
    "[docs](https://example.com/p?x=1) and (https://youtu.be/v)",
    "[Docs](https://example.org/?a=1&&utm_source=chat#47;)",
    "[Docs](<https://example.org/#see [v1](/old) at https://example.net/?utm_source=chat copy>)",
    "[Docs](https://example.org/ \"Use ` for code\") `curl https://youtu.be/v?si=1 --verbose`",
    "[Docs](/mirror/(v1)?next=https://example.org/?utm_source=chat)",
    "[Docs](</my docs> \"Archived (2025) https://example.org/?utm_source=chat copy\")",
    "[Docs](</my\\> docs> \"Archived (2025) https://example.org/?utm_source=chat copy\")",
    "[Docs](\n<https://example.org/#see [v1](/old) at https://example.net/?utm_source=chat copy>)",
    "[Download]( https://example.org/file?utm_source=chat!)",
    "[Download](<https://example.org/file?utm_source=chat draft>)",
    "é 👋 https://example.com/ä?q=ö 漢字",
    "é 👋 https://example.com/ä?utm_source=u&q=ö 漢字",
    "[file](https://example.com/file \"Download\")",
    "[file](https://example.com/file) ok.",
    "[file](https://example.com/file?q=(b&utm_source=x))",
    "[file](https://example.com/file?utm_source=a&amp;sig=abc)",
    "[file](https://example.com/file?utm_source=a\"b&amp;sig=abc)",
    "[file](https://example.com/file?utm_source=a\\)b&sig=abc)",
    "[file](https://example.com/file?utm_source=(a&q=b))",
    "[file](https://example.com/file?utm_source=x \"Download\")",
    "[file](https://example.com/file?utm_source=x. \"Download\")",
    "[file](https://example.com/file?utm_source=x.) ok.",
    "_FTP://files.example/?next=https://example.org/?utm_source=chat_",
    "FTP://files.example/?next=https://example.org/?utm_source=chat",
    "ftp://files.example/?sig=abc&next=https://example.org/?utm_source=chat",
    "http://example.com",
    "http://example.com?utm_medium=a&utm_campaign=b",
    "https://[::1]:8080/a",
    "https://[::1]:8080/a?utm_source=x",
    "https://[::1]x/?utm_source=x",
    "https://a.com/?utm_source=1)https://b.com/?utm_source=x?sig=1",
    "https://a.example/?sig=z&next=foo)https://youtu.be/v?si=1",
    "https://a.example/?sig=z&next=foo>https://youtu.be/v?si=1",
    "<https://a.example/?utm_content=docs](> https://b.example/?utm_source=chat",
    "https://a.example/?utm_source=1)https://b.example/?fbclid=2)",
    "https://a.example/?utm_source=1)https://b.example/?fbclid=2)&sig=3",
    "(https://a.example/?utm_source=1)<https://b.example/?utm_source=x?sig=abc>",
    "https://[bad]/?utm_source=x",
    "https://[broken/?utm_source=x",
    "https://bucket.s3.amazonaws.com/f?utm_source=a&X-Amz-Signature=abc",
    "https://e.com/?q=[ **see ](https://youtu.be/v?si=abc**!)",
    "<https://e.example/?q=`> [file `name`](https://example.com/file)",
    "<https://e.example/?q=`> [file `name`](https://example.com/file?utm_source=x.)",
    "<https://e.example/?utm_source=`> `x` https://youtu.be/v?si=1",
    "https://en.wikipedia.org/wiki/A_(b)",
    "https://en.wikipedia.org/wiki/A_(b)?utm_source=x",
    "https://ex%61mple.com/?utm_source=x",
    "((https://example.com/))).",
    "<https://example.com/>",
    "`https://example.com/",
    "https://example.com/",
    "https://example.com:8o/?utm_source=x",
    "https://example.com/?a=1&&a=1&b",
    "https://example.com/?a=1&b=c;d",
    "https://example.com/?a=1.&fbclid=x.",
    "https://example.com/?a=1&utm_source=b.",
    "https://example.com/?a=1&&utm_source=x&a=1&b",
    "https://example.com/?a=1&utm_source=x&b=c;d",
    "https://example.com/a?id=7&b=%2F#top",
    "https://example.com/a?id=7&utm_source=news&fbclid=X1&b=%2F#top",
    "*https://example.com/* and _https://example.com/_",
    "(https://example.com/(a?utm_source=b)&q=1)&fbclid=2",
    "[https://example.com/[a?utm_source=b]&q=1]&fbclid=2",
    "'https://example.com/a?utm_source=x'",
    "\"https://example.com/a?utm_source=x\"",
    "https://example.com/a?utm_source=x;",
    "[https://example.com/a?utm_source=x] here",
    "((https://example.com/?fbclid=1))).",
    "<https://example.com/?fbclid=1.>",
    "<https://example.com/?fbclid=1>",
    "*https://example.com/?fbclid=1* and _https://example.com/?gclid=2_",
    "（https://example.com/?fbclid=IwAR0）",
    "https://example.com/?fbclid.&utm_source=x.",
    "https://example.com/?fbclid_&utm_source=x",
    "<https://example.com/file>",
    "https://example.com/file",
    "https://example.com/file_ ok",
    "https://example.com/file?utm_source=a)b&sig=abc",
    "https://example.com/file?utm_source=a\"b&X-Amz-Signature=abc",
    "<https://example.com/file?utm_source=x_>",
    "https://example.com/file?utm_source=x.",
    "https://example.com/file?utm_source=x_ ok",
    "https://example.com/f?utm_source=a&sig=abc",
    "https://example.com/?gclid=1",
    "https://example.com/go/https://youtu.be/abc?si=1",
    "(https://example.com/) https://example.com/?sig=1",
    "<https://example.com/p?fbclid=1/=![a](,>  https://youtu.be/w?si=2",
    "https://example.com/?q=1",
    "https://example.com/?q=1.",
    "<https://example.com/?q=[1)> ok",
    "<https://example.com/?q=[1)&utm_source=ab> ok",
    "<https://example.com/?q=[1]&utm_source=a(b> ok",
    "https://example.com/?q=` Copy `curl https://youtu.be/v?si=abc now`.",
    "https://example.com/?si=1&s=2&t=3",
    "https://example.com/?utm.",
    "https://example.com/?utm_=1",
    "https://example.com/?utm&fbclid=x.",
    "https://example.com/?utm_&fbclid=x.",
    "https://example.com/?utm_source",
    "https://example.com/?utmsource=1",
    "`https://example.com/?utm_source=a",
    "https://example.com/#?utm_source=a",
    "https://example.com/?utm_source=a&#38;x=1",
    "<https://example.com/?utm_source=a)b>",
    "https://example.com/?utm_source=a)b&next=https://other.example/&sig=abc",
    "(https://example.com/?utm_source=a) https://example.com/?sig=1",
    "https://example.com/?utm_source=a&q=1.",
    "https://example.com/?UTM_Source=a&utm%5Fmedium=b&FBCLID=c&q=1",
    "\"https://example.com/?utm_source=a&utm_medium=b&\"",
    "`https://example.com/?utm_source=a` vs https://example.com/",
    "`https://example.com/?utm_source=a` vs https://example.com/?utm_source=a",
    "https://example.com/?utm_source=cafe\u{301}",
    "<https://example.com/?utm_source=[> ](https://youtu.be/v?si=abc. \"T\")",
    "\\<https://example.com/?utm_source=[> ](https://youtu.be/v?si=abc. \"T\")",
    "<https://example.com/?utm_source=[> ](https://youtu.be/v. \"T\")",
    "`https://example.com/?utm_source=test`",
    "https://example.com/?utm_source=ü&q=1",
    "|https://example.com/?utm_source=x|",
    "https://example.com/?utm_source=x&",
    "https://example.com/v?id=1谢谢",
    "https://example.com/v?utm_source=x감사합니다",
    "https://example.com/v?utm_source=x&id=1谢谢",
    "https://example.org/_",
    "<https://example.org/a\u{80}`> `curl https://youtu.be/v?si=1 --verbose`",
    "https://example.org/invite/abc_?utm_source=chat",
    "<https://example.org/p?si=1*http://_b&_hsenc=_x",
    "https://example.org/users/o'?utm_source=chat",
    "_https://example.org/?utm_source=._x_",
    "https://example.org/?utm_source=._x_",
    "_https://example.org/?utm_source=_x and more_",
    "https://example.org/?v=abc.&utm_source=chat",
    "https://mobile.twitter.com/user/status/1",
    "https://mobile.twitter.com/user/status/1?s=20",
    "https://notyoutube.com/?si=1",
    "https://open.spotify.com/track/1",
    "https://open.spotify.com/track/1?si=abc",
    "https://user@example.com:8443/",
    "https://user@example.com:8443/?fbclid=1",
    "https://[]/?utm_source=x",
    "https://www.instagram.com/p/x/",
    "https://www.instagram.com/p/x/?igsh=abc",
    "https://www.youtube.com/watch?v=abc",
    "https://www.youtube.com/watch?v=abc&si=xyz&feature=shared",
    "https://x.com/user/status/1",
    "https://x.com/user/status/1?s=46&t=AbC",
    "https://x.com/u/status/1",
    "https://x.com/u/status/1?s=20",
    "https://x.com/u/status/1?s=20… 🔥",
    "https://x.com/u/status/1?s=46&t=abc😂",
    "“https://youtu.be/abc?si=xyz”",
    "“https://youtu.be/abc?si=xyz”。",
    "https://youtube.com.evil.example/?si=1",
    "https://youtu.be/dQw4w9WgXcQ?si=abc&t=42",
    "https://youtu.be/dQw4w9WgXcQ?t=42",
    "**_https://youtu.be/v_**",
    "**https://youtu.be/v**.",
    "**https://youtu.be/v?si=1**.",
    "\\` https://youtu.be/v?si=1 `",
    "\\``https://youtu.be/v?si=1`",
    "[https://youtu.be/v?si=1](https://youtu.be/v?si=1)",
    "https://youtu.be/v?si=1\x01https://youtu.be/w?si=2",
    "https://youtu.be/v?si=1\x7fhttps://youtu.be/w?si=2",
    "**_https://youtu.be/v?si=abc_**",
    "<https://youtu.be/v?si=](> https://youtu.be/w?si=2",
    "https://youtu.be/v?si=x❤\u{fe0f}",
    "https://भारत.example/",
    "https://भारत.example/?fbclid=1",
    "https://हिन्दी.example/",
    "https://हिन्दी.example/?fbclid=1",
    "<ipfs://gateway.example/?next=https://example.org/?utm_source=chat>",
    "<ipfs://gateway.example/?note=[mirror](https://example.org/?utm_source=chat)>",
    "I said <https://example.com/file?utm_source=a)b&sig=abc",
    "I said <https://youtu.be/v, nice",
    "I said <https://youtu.be/v?si=abc, nice",
    "Look: https://example.com/. Nice!",
    "Look: https://example.com/?utm_source=a. Nice!",
    "Look https://www.tiktok.com/@user/video/7234567890 lol",
    "Look https://www.tiktok.com/@user/video/7234567890?_t=8kXyZ&_r=1 lol",
    "mailto:a@example.org?body=https://youtu.be/v?si=1",
    "marmot://invite?note=[x ](https://example.org/?utm_source=chat!)",
    "marmot://invite?sig=abc&next=https://example.org/?utm_source=chat",
    "| Name | URL |\n| --- | --- |\n| [Old | Docs](https://example.org/?utm_source=chat!) |",
    "```\ncurl 'https://example.com/?utm_source=test'\n```",
    "~~~\nhttps://youtu.be/v?si=1\n~~~",
    "```\nhttps://youtu.be/v?si=1\n```\nhttps://youtu.be/v",
    "```\nhttps://youtu.be/v?si=1\n```\nhttps://youtu.be/v?si=1",
    "[\n\n**See ](https://youtu.be/v?si=1**!)",
    "[note\n```\necho test\n```\n**See ](https://youtu.be/v?si=1**!)",
    "[note\\\n# **See ](https://youtu.be/v?si=1**!)",
    "[\n \t\n**See ](https://youtu.be/v?si=1**!)",
    "~~old https://example.com/~~",
    "~~old https://example.com/?utm_source=x~~",
    "[Open <www.example.org/?utm_source=chat](https://docs.example.org/)>",
    "[Paste https://e.example/?q=`curl https://youtu.be/v?si=abc now`](https://docs.example/)",
    "Paste `<https://e.example/?q=`>.\n```<https://e.example/?utm_source=x`>\n`\n```\ncurl https://e.example/?utm_source=keep\n```",
    "Paste `<https://example.com/?utm_source=x`>.",
    "[Read [docs](/docs)](https://example.org/?utm_source=chat!)",
    "[Read [docs]](https://example.org/?utm_source=chat!)",
    "[Read [docs][ref]](https://example.org/?utm_source=chat!)\n\n[ref]: /docs",
    "*See [draft <https://a.org/]> https://example.org/?utm_source=feed*now",
    "*See [draft `]` https://example.org/?utm_source=feed*now",
    "*See [draft: https://example.org/?utm_source=feed*now",
    "*See ![draft [x](<a)b]c>) https://example.org/?utm_source=feed*now",
    "*See [draft [x](a(b)c]) https://example.org/?utm_source=feed*now",
    "*See [draft [x](a]) https://example.org/?utm_source=feed*now",
    "> *See ![draft [x](\n> <a)b]c>) https://example.org/?utm_source=feed*now",
    "*See [draft [x](\n <a)]>) https://example.org/?utm_source=feed*now",
    "> *See ![draft [x](\r> <a)b]c>) https://example.org/?utm_source=feed*now",
    "*See ![draft [x](\x0b<a)b]c>) https://example.org/?utm_source=feed*now",
    "see.https://a.example/[b](https://youtu.be/v?si=1)",
    "*See https://-alice@example.org/?utm_source=feed*now",
    "*See https://alice_name@example.org/?utm_source=feed*now",
    "(see <https://example.com/)",
    "(see <https://example.com/?fbclid=1)",
    "see https://example.org/.",
    "**See https://example.org/**",
    "**See https://example.org/?utm_source=chat&**",
    "*See https://example.org/?utm_source=chat**.",
    "see https://example.org/?utm_source=x&.",
    "**see ](https://youtu.be/v**!)",
    "`[` **see ](https://youtu.be/v**!)",
    "see ](https://youtu.be/v).",
    "(see https://youtu.be/v)!? Next",
    "[see https://youtu.be/v?si=1]",
    "(see https://youtu.be/v?si=1)!? Next",
    "**see ](https://youtu.be/v?si=abc**!)",
    "`[` **see ](https://youtu.be/v?si=abc**!)",
    "see ](https://youtu.be/v?si=abc).",
    "see https://youtu.be/x?si=a&t=3 and [y](https://example.com/?utm_id=1&q=2#f)",
    "see.marmot://invite?next=https://example.org/?utm_source=chat ok",
    "*See www.demo_site.example/?utm_source=feed*now",
    "*See [x](a [b) https://example.org/?utm_source=feed*now",
    "*See [x](a\n\n*Read [draft https://example.org/?utm_source=feed*now) ok",
    "   ```sh\r\nhttps://youtu.be/v?si=1",
    "*Source=www.example.org/?utm_source=chat*thanks",
    "Type \\` for a backtick. Copy ``<https://e.example/?q=`> https://youtu.be/v?si=1``.",
    "Type ` for a backtick.\n# `curl https://youtu.be/v?si=1 --verbose`",
    "Type ` for a backtick.\n\n`curl https://example.org/?utm_source=chat --verbose`",
    "\\url{https://example.com/?utm_source=x} done",
    "| URL | Query |\n| --- | --- |\n| https://example.org/?id=1|&utm_source=chat |",
    "URL:www.example.org/?next=https://shop.example/item&utm_source=feed",
    "URL:www.example.org/?utm_source=alice@example.net",
    "URL:www.example.org/?utm_source=https://example.net/docs",
    "Visit https://example.org?utm_source=chat_ now",
    "Webinar: https://example.com/event?_hsenc=p2ANqtz-8abc&_hsmi=12345 see you",
    "Webinar: https://example.com/event see you",
    "[Wiki](https://en.wikipedia.org/wiki/Foo_(bar) 'from https://example.org/?utm_source=chat')",
    "www.example.com",
    "www.example.com?gclid=2",
    "www.example.com/go/https://youtu.be/abc?si=1",
    "www.example.com/x?msclkid=1&q=a",
    "www.example.com/x?q=a",
    "\x7f\x7fhttps://youtu.be/v?si=1\x7f",
    "| x | [a `|` b](https://example.org/?utm_source=chat!) |",
    "xhttps://example.com/?utm_source=a",
    "[x](/p(c)<https://youtu.be/u?si=4>)",
    "`[x](< [y](<` [Docs](/docs \"See [v1](/old) at https://example.org/?utm_source=chat > 'copy'\")",
    "看https://youtu.be/v?si=abc谢谢",
    "見てhttps://example.com/v?id=1&fbclid=abcありがとう",
    "「見て https://example.com/watch?utm_source=share&v=1。」",
    "「見て https://example.com/watch?v=1&utm_source=share。」",
    "見て https://youtu.be/abc?si=xyz&\u{3000}すごい",
    "请看https://a.com/v?utm_source=x，还有https://b.com/i?id=1&color=red",
    "请看https://example.com/v?utm_source=x 谢谢",
    "请看https://example.com/v?utm_source=x谢谢",
    "请看https://example.com/v?utm_source=x谢谢#话题#",
    "请看https://example.com/v 谢谢",
    "链接：https://youtu.be/v",
    "链接：https://youtu.be/v?si=1",
];

/// Checks the guarantees of [`clean_tracking_links`] on `input` without
/// reusing its comparison: bytes are only deleted, a second call changes
/// nothing, and the parsed documents differ only in link destinations and
/// link text, where each change is one reported URL replacement.
fn assert_invariants(input: &str) {
    let out = clean_tracking_links(input);
    if out.links.is_empty() {
        assert_eq!(out.text, input, "{input:?}");
        return;
    }
    assert!(
        is_subsequence(&out.text, input),
        "{input:?} -> {:?}",
        out.text
    );
    let again = clean_tracking_links(&out.text);
    assert_eq!(again.text, out.text, "not idempotent: {input:?}");
    assert!(again.links.is_empty(), "not idempotent: {input:?}");
    let before = serde_json::to_value(marmot_markdown::parse(input)).expect("serialize");
    let after = serde_json::to_value(marmot_markdown::parse(&out.text)).expect("serialize");
    assert!(
        same_except_links(&before, &after, false, &out.links),
        "{input:?} -> {:?}",
        out.text
    );
}

fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut rest = haystack.bytes();
    needle.bytes().all(|b| rest.any(|h| h == b))
}

fn same_except_links(
    before: &Value,
    after: &Value,
    in_link: bool,
    links: &[CleanedTrackingLink],
) -> bool {
    match (before, after) {
        (Value::Object(before), Value::Object(after)) => {
            before.len() == after.len()
                && before.iter().all(|(key, value)| {
                    let in_link = match key.as_str() {
                        "Link" | "Autolink" => true,
                        "title" | "Code" | "Image" | "classification" | "kind" => false,
                        _ => in_link,
                    };
                    after.get(key).is_some_and(|other| {
                        // A link whose destination stayed keeps its label.
                        let label_only = key == "Link"
                            && value.get("dest") == other.get("dest")
                            && value != other;
                        !label_only && same_except_links(value, other, in_link, links)
                    })
                })
        }
        (Value::Array(before), Value::Array(after)) => {
            before.len() == after.len()
                && before
                    .iter()
                    .zip(after)
                    .all(|(before, after)| same_except_links(before, after, in_link, links))
        }
        (Value::String(before), Value::String(after)) => {
            before == after
                || in_link
                    && links
                        .iter()
                        .any(|link| *before == link.original && *after == link.cleaned)
        }
        (before, after) => before == after,
    }
}

#[test]
fn corpus_holds_the_invariants() {
    for input in CORPUS {
        assert_invariants(input);
    }
}

#[test]
fn generated_drafts_hold_the_invariants() {
    const PIECES: &[&str] = &[
        "https://youtu.be/v?si=abc",
        "https://youtu.be/v?si=abc&t=3",
        "https://x.com/u/status/1?s=20&t=x",
        "www.example.com/?utm_source=a",
        "https://example.com/?a=1&fbclid=2#f",
        "https://example.com/?utm_source=a&sig=1",
        "*",
        "_",
        "**",
        "~~",
        "`",
        "``",
        "[",
        "]",
        "](",
        ")",
        "(",
        "<",
        ">",
        "\\",
        "&amp;",
        "|",
        "!",
        "\"",
        "'",
        " ",
        " ",
        "\n",
        "\n\n",
        "> ",
        "- ",
        "1. ",
        "```\n",
        "    ",
        "# ",
        "[r]: ",
        "[r]",
        "\"t\"",
        "谢谢",
        "שלום",
        ".",
        ",",
        "?",
        "a",
        "word",
    ];
    let mut rng = StdRng::seed_from_u64(2790);
    for _ in 0..3_000 {
        let len = rng.gen_range(1..14);
        let draft: String = (0..len)
            .map(|_| PIECES[rng.gen_range(0..PIECES.len())])
            .collect();
        assert_invariants(&draft);
    }
}

/// Worst-case cost: a 64 KB draft at the occurrence limit, every occurrence
/// needing the paired retry. Run with
/// `cargo test --release -p marmot-app tracking_links::tests::worst_case_cost -- --ignored --nocapture`.
#[test]
#[ignore = "timing measurement; run in release mode"]
fn worst_case_cost() {
    let unit = "[youtu.be/v?si=1](https://youtu.be/v?si=1) ";
    let mut draft = unit.repeat(MAX_CANDIDATE_OCCURRENCES);
    while draft.len() + 10 < MAX_TRACKING_LINK_CLEANUP_INPUT_BYTES {
        draft.push_str("word *em* ");
    }
    let mut distinct = String::new();
    for i in 0.. {
        let link = format!("www.a.co/?utm_{i} ");
        if distinct.len() + link.len() > MAX_TRACKING_LINK_CLEANUP_INPUT_BYTES {
            break;
        }
        distinct.push_str(&link);
    }
    for draft in [draft, distinct] {
        let started = std::time::Instant::now();
        let out = clean_tracking_links(&draft);
        println!(
            "{} bytes, {} links cleaned, {:?}",
            draft.len(),
            out.links.len(),
            started.elapsed()
        );
    }
}
