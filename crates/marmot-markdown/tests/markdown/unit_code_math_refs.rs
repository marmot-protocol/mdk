use marmot_markdown::{Block, Inline};

use crate::common::{assert_blocks, fenced, indented, paragraph, parse_blocks};

fn math(content: &str) -> Block {
    Block::MathBlock {
        content: content.to_string(),
    }
}

// ----- Indented code blocks -------------------------------------------

#[test]
fn indented_simple() {
    assert_blocks("    foo", &[indented("foo\n")]);
}

#[test]
fn indented_multiline() {
    assert_blocks("    foo\n    bar", &[indented("foo\nbar\n")]);
}

#[test]
fn indented_internal_blank_preserved() {
    assert_blocks("    foo\n\n    bar", &[indented("foo\n\nbar\n")]);
}

#[test]
fn indented_trailing_blanks_dropped() {
    assert_blocks("    foo\n\n\n", &[indented("foo\n")]);
}

#[test]
fn indented_does_not_interrupt_paragraph() {
    assert_blocks("foo\n    bar", &[paragraph("foo\nbar")]);
}

#[test]
fn indented_starts_after_blank_after_paragraph() {
    assert_blocks("foo\n\n    bar", &[paragraph("foo"), indented("bar\n")]);
}

// ----- Fenced code blocks ---------------------------------------------

#[test]
fn fenced_backticks_simple() {
    assert_blocks("```\nfoo\n```", &[fenced("", "foo\n")]);
}

#[test]
fn fenced_tildes() {
    assert_blocks("~~~\nfoo\n~~~", &[fenced("", "foo\n")]);
}

#[test]
fn fenced_with_info_string() {
    assert_blocks(
        "```rust\nfn main(){}\n```",
        &[fenced("rust", "fn main(){}\n")],
    );
}

#[test]
fn fenced_info_string_trimmed() {
    assert_blocks("```   rust  \nx\n```", &[fenced("rust", "x\n")]);
}

#[test]
fn fenced_info_string_strips_control_characters() {
    for control in ['\u{0007}', '\u{001b}', '\u{007f}', '\u{0085}', '\u{009f}'] {
        let input = format!("```rust{control}payload\ncode\n```");
        assert_eq!(
            parse_blocks(&input),
            vec![fenced("rustpayload", "code\n")],
            "control character {control:?} must not reach code-block metadata"
        );
    }
}

#[test]
fn fenced_close_must_be_at_least_as_long() {
    assert_blocks("~~~~\n~~~\nfoo\n~~~~", &[fenced("", "~~~\nfoo\n")]);
    assert_blocks(
        "~~~~\n~~~\nfoo\n~~~~~\nbar",
        &[fenced("", "~~~\nfoo\n"), paragraph("bar")],
    );
}

#[test]
fn fenced_backtick_in_info_rejected() {
    // A backtick in the info string disqualifies the would-be opener; the
    // line falls through to a paragraph. The unmatched opening code-span run
    // stays literal and is not rescanned as a shorter opener.
    assert_blocks("```foo`bar", &[paragraph("```foo`bar")]);
}

#[test]
fn fenced_unterminated_runs_to_eof() {
    assert_blocks("```\nfoo\nbar", &[fenced("", "foo\nbar\n")]);
}

#[test]
fn fenced_strips_open_indent() {
    assert_blocks("  ```\n  foo\n  ```", &[fenced("", "foo\n")]);
}

#[test]
fn fenced_internal_blank_lines() {
    assert_blocks("```\nfoo\n\nbar\n```", &[fenced("", "foo\n\nbar\n")]);
}

// ----- Math blocks ----------------------------------------------------

#[test]
fn math_simple() {
    assert_blocks("$$\nx + y\n$$", &[math("x + y\n")]);
}

#[test]
fn math_opaque_content() {
    // Math content is preserved verbatim — no inline parsing.
    assert_blocks("$$\n*not emphasis*\n$$", &[math("*not emphasis*\n")]);
}

#[test]
fn math_unterminated_runs_to_eof() {
    assert_blocks("$$\nx\n", &[math("x\n")]);
}

#[test]
fn math_inline_dollars_not_opener() {
    // `$5` on its own line is not `$$`.
    assert_blocks("$5", &[paragraph("$5")]);
}

// ----- Link reference definitions -------------------------------------

#[test]
fn refdef_alone_produces_no_block() {
    // The paragraph contained only a ref-def, so no Paragraph is emitted.
    assert_blocks("[foo]: /url", &[]);
}

#[test]
fn refdef_with_title_alone() {
    assert_blocks("[foo]: /url \"title\"", &[]);
}

#[test]
fn refdef_followed_by_paragraph_text() {
    // After consuming the ref-def, "rest" becomes the paragraph.
    assert_blocks("[foo]: /url\nrest", &[paragraph("rest")]);
}

#[test]
fn refdef_two_at_top() {
    assert_blocks("[a]: /a\n[b]: /b\nbody", &[paragraph("body")]);
}

#[test]
fn refdef_bracketed_destination() {
    assert_blocks("[foo]: <http://example.com/path>", &[]);
}

#[test]
fn refdef_first_label_wins_on_duplicate() {
    // Both definitions are parsed and emit no blocks; the first is retained.
    assert_blocks("[a]: /1\n[a]: /2", &[]);

    let blocks = parse_blocks("[a]: /1\n[a]: /2\n\n[a]");
    assert_eq!(blocks.len(), 1);
    let Block::Paragraph { inlines } = &blocks[0] else {
        panic!("expected reference link paragraph");
    };
    assert!(matches!(inlines.as_slice(), [Inline::Link { dest, .. }] if dest == "/1"));
}

#[test]
fn refdef_invalid_destination_falls_through_to_paragraph() {
    // No destination after `]:` — not a valid ref-def, becomes paragraph.
    assert_blocks("[foo]:", &[paragraph("[foo]:")]);
}

#[test]
fn refdef_label_over_999_bytes_falls_through_to_paragraph() {
    let input = format!("[{}]: /url", "x".repeat(1000));
    assert_blocks(&input, &[paragraph(&input)]);
}
