use marmot_markdown::{Block, Inline};

use crate::common::{assert_blocks, heading, indented, paragraph, parse_blocks};

// ----- ATX headings ------------------------------------------------------

#[test]
fn atx_all_levels() {
    assert_blocks(
        "# 1\n## 2\n### 3\n#### 4\n##### 5\n###### 6\n",
        &[
            heading(1, "1"),
            heading(2, "2"),
            heading(3, "3"),
            heading(4, "4"),
            heading(5, "5"),
            heading(6, "6"),
        ],
    );
}

#[test]
fn atx_seven_hashes_is_paragraph() {
    assert_blocks("####### foo", &[paragraph("####### foo")]);
}

#[test]
fn atx_requires_space_after_hashes() {
    assert_blocks("#foo", &[paragraph("#foo")]);
}

#[test]
fn atx_empty_heading() {
    assert_blocks("#", &[heading(1, "")]);
    assert_blocks("## ", &[heading(2, "")]);
}

#[test]
fn atx_strips_trailing_hashes() {
    assert_blocks("# foo ##", &[heading(1, "foo")]);
    assert_blocks("### bar ###", &[heading(3, "bar")]);
}

#[test]
fn atx_keeps_internal_hash_when_followed_by_more() {
    assert_blocks("# foo # bar #", &[heading(1, "foo # bar")]);
}

#[test]
fn atx_trailing_hashes_must_be_preceded_by_space() {
    assert_blocks("# foo#", &[heading(1, "foo#")]);
}

#[test]
fn atx_only_hashes_collapses_to_empty() {
    assert_blocks("## ##", &[heading(2, "")]);
}

#[test]
fn atx_allows_up_to_three_leading_spaces() {
    assert_blocks("   # foo", &[heading(1, "foo")]);
}

#[test]
fn atx_four_leading_spaces_is_indented_code() {
    assert_blocks("    # foo", &[indented("# foo\n")]);
}

#[test]
fn atx_interrupts_paragraph() {
    assert_blocks(
        "Foo\n# bar\nBaz",
        &[paragraph("Foo"), heading(1, "bar"), paragraph("Baz")],
    );
}

#[test]
fn atx_trims_inner_whitespace() {
    assert_blocks("#   foo  ", &[heading(1, "foo")]);
}

// ----- Setext headings ---------------------------------------------------

#[test]
fn setext_h1_equals() {
    assert_blocks("foo\n===", &[heading(1, "foo")]);
}

#[test]
fn setext_promotes_multiline_paragraph() {
    assert_blocks("foo\nbar\n===", &[heading(1, "foo\nbar")]);
}

#[test]
fn setext_underline_can_be_indented_up_to_three() {
    assert_blocks("foo\n   ===", &[heading(1, "foo")]);
}

#[test]
fn setext_underline_indented_four_is_paragraph_continuation() {
    // Per CommonMark §4.8, leading whitespace is stripped from paragraph
    // continuation lines; a 4-indent `===` is NOT a setext underline (which
    // requires ≤3 indent) but is allowed to lazy-continue.
    assert_blocks("foo\n    ===", &[paragraph("foo\n===")]);
}

#[test]
fn setext_underline_with_trailing_whitespace_ok() {
    assert_blocks("foo\n===   ", &[heading(1, "foo")]);
}

#[test]
fn setext_underline_after_blank_does_not_apply() {
    assert_blocks("foo\n\n===", &[paragraph("foo"), paragraph("===")]);
}

#[test]
fn setext_after_ref_def_paragraph_is_reclassified_as_text() {
    assert_blocks("[a]: /url\n===", &[paragraph("===")]);
}

#[test]
fn setext_underline_dashes_take_priority_over_thematic_break() {
    // "foo\n---" must be a setext heading, not paragraph + thematic break.
    assert_blocks("foo\n---", &[heading(2, "foo")]);
}

// ----- Thematic break ----------------------------------------------------

#[test]
fn tb_dashes_stars_underscores() {
    assert_blocks("---", &[Block::ThematicBreak]);
    assert_blocks("***", &[Block::ThematicBreak]);
    assert_blocks("___", &[Block::ThematicBreak]);
}

#[test]
fn tb_with_spaces_between() {
    assert_blocks(" - - -", &[Block::ThematicBreak]);
    assert_blocks("* * *", &[Block::ThematicBreak]);
}

#[test]
fn tb_more_than_three_chars() {
    assert_blocks("--------", &[Block::ThematicBreak]);
}

#[test]
fn tb_mixed_chars_not_a_break() {
    assert_blocks("-*-", &[paragraph("-*-")]);
}

#[test]
fn tb_only_two_chars_is_paragraph() {
    assert_blocks("--", &[paragraph("--")]);
}

#[test]
fn tb_indented_four_is_code_block() {
    assert_blocks("    ---", &[indented("---\n")]);
}

#[test]
fn tb_after_paragraph_closes_paragraph() {
    let expected = [paragraph("foo"), Block::ThematicBreak, paragraph("bar")];
    assert_blocks("foo\n\n***\nbar", &expected);
    assert_blocks("foo\n***\nbar", &expected);
}

// ----- Paragraph behaviour ----------------------------------------------

#[test]
fn paragraph_joins_consecutive_lines() {
    assert_blocks("foo\nbar", &[paragraph("foo\nbar")]);
}

#[test]
fn paragraph_split_by_blank_line() {
    assert_blocks("foo\n\nbar", &[paragraph("foo"), paragraph("bar")]);
}

#[test]
fn paragraph_strips_up_to_three_leading_spaces_per_continuation() {
    assert_blocks("foo\n   bar", &[paragraph("foo\nbar")]);
}

#[test]
fn paragraph_trailing_spaces_become_hard_break() {
    // Two or more trailing spaces before a newline → HardBreak.
    assert_blocks(
        "foo   \nbar",
        &[Block::Paragraph {
            inlines: vec![
                Inline::Text("foo".into()),
                Inline::HardBreak,
                Inline::Text("bar".into()),
            ],
        }],
    );
}

#[test]
fn empty_input_is_empty_doc() {
    assert!(parse_blocks("").is_empty());
}

#[test]
fn only_blank_lines_is_empty_doc() {
    assert!(parse_blocks("\n\n\n").is_empty());
}

#[test]
fn line_endings_normalized() {
    assert_blocks("foo\r\nbar\rbaz", &[paragraph("foo\nbar\nbaz")]);
}
