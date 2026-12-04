use marmot_markdown::{Block, Inline, TimestampStyle, parse};

use crate::common;
use common::{code, em, parse_inlines, t};

fn math(s: &str) -> Inline {
    Inline::Math(s.to_string())
}

#[test]
fn code_after_escaped_backtick() {
    assert_eq!(parse_inlines(r"\``x`"), vec![t("`"), code("x")]);
}

#[test]
fn timestamp_styles() {
    for (suffix, style) in [
        ("", TimestampStyle::ShortDateTime),
        (":t", TimestampStyle::ShortTime),
        (":T", TimestampStyle::LongTime),
        (":d", TimestampStyle::ShortDate),
        (":D", TimestampStyle::LongDate),
        (":f", TimestampStyle::ShortDateTime),
        (":F", TimestampStyle::LongDateTime),
        (":s", TimestampStyle::CompactDateTime),
        (":S", TimestampStyle::CompactDateTimeSeconds),
        (":R", TimestampStyle::Relative),
    ] {
        assert_eq!(
            parse_inlines(&format!("<t:1791280800{suffix}>")),
            vec![Inline::Timestamp {
                unix_seconds: 1791280800,
                style
            }],
            "style {suffix}"
        );
    }
}

#[test]
fn timestamp_signed_seconds() {
    for seconds in [i64::MIN, -1, 0, 1791280800, i64::MAX] {
        assert_eq!(
            parse_inlines(&format!("<t:{seconds}:R>")),
            vec![Inline::Timestamp {
                unix_seconds: seconds,
                style: TimestampStyle::Relative,
            }]
        );
    }
    assert_eq!(
        parse_inlines("<t:0001:t>"),
        vec![Inline::Timestamp {
            unix_seconds: 1,
            style: TimestampStyle::ShortTime,
        }]
    );
}

#[test]
fn invalid_timestamp_text() {
    for source in [
        "<t:>",
        "<t::R>",
        "<t:-:R>",
        "<t:+1:R>",
        "<t:1.5:R>",
        "<t:1:r>",
        "<t:1:x>",
        "<t:1:>",
        "<t:1:RR>",
        "<t:1:R:>",
        "<t: 1:R>",
        "<t:1 :R>",
        "<t:1: R>",
        "<t:1:R >",
        "<t:1:R",
        "<T:1:R>",
        "<t:١:R>",
        "<t:9223372036854775808:R>",
        "<t:-9223372036854775809:R>",
    ] {
        assert_eq!(parse_inlines(source), vec![t(source)], "{source}");
    }
}

#[test]
fn timestamp_source_only() {
    for source in [r"\<t:1:R>", "&lt;t:1:R&gt;", "<t:&#49;:R>", "<t:1:&#82;>"] {
        assert!(
            !parse_inlines(source)
                .iter()
                .any(|inline| matches!(inline, Inline::Timestamp { .. })),
            "{source}"
        );
    }
    assert_eq!(parse_inlines("`<t:1:R>`"), vec![code("<t:1:R>")]);
    assert_eq!(parse_inlines("$<t:1:R>$"), vec![math("<t:1:R>")]);
    for source in ["```\n<t:1:R>\n```", "    <t:1:R>"] {
        assert!(
            matches!(parse(source).blocks.as_slice(), [Block::CodeBlock { content, .. }] if content == "<t:1:R>\n")
        );
    }
}

#[test]
fn timestamp_inline_composition() {
    let timestamp = Inline::Timestamp {
        unix_seconds: 1,
        style: TimestampStyle::Relative,
    };
    assert_eq!(
        parse_inlines("é<t:1:R><t:2:F>!"),
        vec![
            t("é"),
            timestamp.clone(),
            Inline::Timestamp {
                unix_seconds: 2,
                style: TimestampStyle::LongDateTime
            },
            t("!")
        ]
    );
    assert_eq!(
        parse_inlines("**<t:1:R>**"),
        vec![Inline::Strong(vec![timestamp.clone()])]
    );
    assert!(
        matches!(parse_inlines("[<t:1:R>](https://example.com)").as_slice(), [Inline::Link { children, .. }] if children == std::slice::from_ref(&timestamp))
    );
    assert!(
        matches!(parse("<details>\n<summary><t:1:R></summary>\n<t:1:R>\n</details>").blocks.as_slice(), [Block::Details { summary, body, .. }]
        if summary == std::slice::from_ref(&timestamp) && matches!(body.as_slice(), [Block::Paragraph { inlines }] if inlines == &[timestamp]))
    );
}

// ----- Plain text + breaks --------------------------------------------

#[test]
fn plain_text() {
    assert_eq!(parse_inlines("hello world"), vec![t("hello world")]);
}

#[test]
fn soft_break_between_lines() {
    assert_eq!(
        parse_inlines("foo\nbar"),
        vec![t("foo"), Inline::SoftBreak, t("bar")]
    );
}

#[test]
fn hard_break_two_trailing_spaces() {
    assert_eq!(
        parse_inlines("foo  \nbar"),
        vec![t("foo"), Inline::HardBreak, t("bar")]
    );
}

#[test]
fn hard_break_backslash() {
    assert_eq!(
        parse_inlines("foo\\\nbar"),
        vec![t("foo"), Inline::HardBreak, t("bar")]
    );
}

// ----- Backslash escapes ----------------------------------------------

#[test]
fn escape_punct() {
    assert_eq!(parse_inlines("\\*foo\\*"), vec![t("*foo*")]);
}

#[test]
fn escape_letter_keeps_backslash() {
    // `\a` is NOT an escape; the backslash is literal.
    assert_eq!(parse_inlines("\\a"), vec![t("\\a")]);
}

#[test]
fn escape_at_end_of_input_literal() {
    assert_eq!(parse_inlines("foo\\"), vec![t("foo\\")]);
}

#[test]
fn escape_full_punctuation_set_sample() {
    // A few punctuation marks from the CommonMark escape table.
    assert_eq!(parse_inlines("\\!\\\"\\#\\$\\%"), vec![t("!\"#$%")]);
}

// ----- Code spans -----------------------------------------------------

#[test]
fn code_span_simple() {
    assert_eq!(parse_inlines("`foo`"), vec![code("foo")]);
}

#[test]
fn code_span_double_backticks() {
    assert_eq!(parse_inlines("``foo``"), vec![code("foo")]);
}

#[test]
fn code_span_keeps_inner_backtick() {
    assert_eq!(parse_inlines("``a`b``"), vec![code("a`b")]);
}

#[test]
fn code_span_strips_balanced_outer_spaces() {
    // Per CommonMark: leading + trailing space are stripped if both present
    // and the content isn't all spaces.
    assert_eq!(parse_inlines("` foo `"), vec![code("foo")]);
}

#[test]
fn code_span_keeps_unbalanced_outer_space() {
    assert_eq!(parse_inlines("` foo`"), vec![code(" foo")]);
}

#[test]
fn code_span_unmatched_run_falls_through() {
    // No matching run of length 3; the full opening run stays literal and
    // is not rescanned as a shorter code span opener.
    assert_eq!(parse_inlines("```foo`"), vec![t("```foo`")]);
}

#[test]
fn code_span_unmatched_opening_run_is_not_rescanned() {
    assert_eq!(parse_inlines("``a`"), vec![t("``a`")]);
    assert_eq!(parse_inlines("a``b`c"), vec![t("a``b`c")]);
}

#[test]
fn distinct_unclosed_code_span_runs_do_not_rescan_the_suffix() {
    let mut input = String::new();
    for run_len in (1..=512).rev() {
        input.push_str(&"`".repeat(run_len));
        input.push('x');
    }
    assert_eq!(parse_inlines(&input), vec![t(&input)]);
}

#[test]
fn code_span_no_escapes_inside() {
    assert_eq!(parse_inlines("`\\n`"), vec![code("\\n")]);
}

#[test]
fn code_span_preserves_non_ascii_utf8() {
    assert_eq!(parse_inlines("`日本語🦫`"), vec![code("日本語🦫")]);
}

#[test]
fn code_span_normalizes_newline_with_non_ascii() {
    assert_eq!(parse_inlines("`日本\n語🦫`"), vec![code("日本 語🦫")]);
}

// ----- Inline math ----------------------------------------------------

#[test]
fn inline_math_simple() {
    assert_eq!(parse_inlines("$x+1$"), vec![math("x+1")]);
}

#[test]
fn inline_math_money_not_matched() {
    // `$5 to $10` — opening `$` is followed by a digit (OK), but the
    // closing `$` is preceded by a space → no match.
    assert_eq!(parse_inlines("$5 to $10"), vec![t("$5 to $10")]);
}

#[test]
fn inline_math_shell_var_not_matched() {
    // No closing `$` at all.
    assert_eq!(parse_inlines("echo $PATH"), vec![t("echo $PATH")]);
}

#[test]
fn inline_math_opaque_content() {
    // Backslash is NOT an escape inside math; content is verbatim.
    assert_eq!(parse_inlines("$\\frac{1}{2}$"), vec![math("\\frac{1}{2}")]);
}

#[test]
fn inline_math_open_followed_by_space_rejected() {
    assert_eq!(parse_inlines("$ x$"), vec![t("$ x$")]);
}

#[test]
fn inline_math_skips_double_dollar_runs_while_scanning() {
    assert_eq!(parse_inlines("$a$$"), vec![t("$a$$")]);
}

#[test]
fn inline_math_open_followed_by_space_does_not_disable_later_span() {
    assert_eq!(parse_inlines("$ $x$"), vec![t("$ "), math("x")]);
}

#[test]
fn many_unclosed_inline_math_candidates_stay_literal() {
    // Regression for mdk#590: a valid-looking `$` opener with no valid
    // closer used to rescan the full remaining suffix. Repeating `$x ` made
    // parse time quadratic in the number of dollars.
    let input = "$x ".repeat(16_000);
    assert_eq!(parse_inlines(&input), vec![t(&input)]);
}

#[test]
fn many_emphasis_pairs_stay_bounded_and_preserve_structure() {
    // Regression guard for the second mdk#590 DoS path. This keeps a
    // frame-sized run of short emphasis pairs in the normal unit suite so a
    // future `process_emphasis` change that reintroduces repeated Vec shifting
    // or delimiter rescans is caught by the test timeout rather than the UI.
    let pairs = 16_000;
    let input = "*a* ".repeat(pairs);
    let inlines = parse_inlines(&input);

    assert_eq!(
        inlines
            .iter()
            .filter(|inline| matches!(inline, Inline::Emph(_)))
            .count(),
        pairs
    );
    assert_eq!(inlines.first(), Some(&em(vec![t("a")])));
}

// ----- Entities -------------------------------------------------------

#[test]
fn entity_named_amp() {
    assert_eq!(parse_inlines("&amp;"), vec![t("&")]);
}

#[test]
fn entity_named_unknown_passthrough() {
    assert_eq!(parse_inlines("&zzz;"), vec![t("&zzz;")]);
}

#[test]
fn entity_decimal_numeric() {
    assert_eq!(parse_inlines("&#65;"), vec![t("A")]);
}

#[test]
fn entity_decimal_numeric_allows_leading_zeroes() {
    assert_eq!(parse_inlines("&#0000065;"), vec![t("A")]);
}

#[test]
fn entity_hex_numeric_lower() {
    assert_eq!(parse_inlines("&#x41;"), vec![t("A")]);
}

#[test]
fn entity_hex_numeric_allows_leading_zeroes() {
    assert_eq!(parse_inlines("&#x000041;"), vec![t("A")]);
}

#[test]
fn entity_numeric_rejects_overlong_digit_runs() {
    assert_eq!(parse_inlines("&#00000065;"), vec![t("&#00000065;")]);
    assert_eq!(parse_inlines("&#x0000041;"), vec![t("&#x0000041;")]);
}

#[test]
fn entity_hex_numeric_upper() {
    assert_eq!(parse_inlines("&#X41;"), vec![t("A")]);
}

#[test]
fn entity_zero_becomes_replacement_char() {
    assert_eq!(parse_inlines("&#0;"), vec![t("\u{FFFD}")]);
}

#[test]
fn entity_numeric_control_characters_become_replacement_chars() {
    for entity in ["&#7;", "&#27;", "&#127;", "&#x80;", "&#x9f;"] {
        assert_eq!(parse_inlines(entity), vec![t("\u{FFFD}")], "{entity}");
    }
}

#[test]
fn entity_numeric_text_whitespace_remains_allowed() {
    assert_eq!(parse_inlines("a&#9;b"), vec![t("a\tb")]);
    assert_eq!(parse_inlines("a&#10;b"), vec![t("a\nb")]);
}

#[test]
fn entity_no_terminator_passthrough() {
    assert_eq!(parse_inlines("&amp"), vec![t("&amp")]);
}

#[test]
fn entity_inside_text() {
    assert_eq!(parse_inlines("a &amp; b"), vec![t("a & b")]);
}

// ----- Interactions ----------------------------------------------------

#[test]
fn code_span_takes_priority_over_emphasis() {
    // (Phase 9 will add emphasis; for now the `*`s are just text.)
    assert_eq!(parse_inlines("`*foo*`"), vec![code("*foo*")]);
}

#[test]
fn entity_inside_code_span_not_decoded() {
    assert_eq!(parse_inlines("`&amp;`"), vec![code("&amp;")]);
}
