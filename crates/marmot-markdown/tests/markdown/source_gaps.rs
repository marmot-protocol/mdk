use crate::common::{list_items, paragraph_inlines, quote_parts};
use marmot_markdown::{Block, Inline, MAX_SOURCE_BLANK_LINES, parse};

#[test]
fn document_blank_line_counts_distinguish_source_gaps() {
    assert_eq!(parse("first\n\nsecond").blank_lines_before, vec![0, 1]);
    assert_eq!(parse("first\n\n\nsecond").blank_lines_before, vec![0, 2]);
}

#[test]
fn trailing_indented_code_blanks_become_the_next_document_gap() {
    assert_eq!(
        parse("    code\n\nparagraph").blank_lines_before,
        vec![0, 1]
    );
    assert_eq!(
        parse("    code\n\n\nparagraph").blank_lines_before,
        vec![0, 2]
    );
}

#[test]
fn trailing_indented_code_blank_becomes_the_next_list_item_gap() {
    let document = parse("- text\n\n      code\n\n  continuation");
    let items = list_items(&document.blocks[0]);

    assert_eq!(items[0].blank_lines_before, [0, 1, 1]);
}

#[test]
fn document_blank_line_counts_clamp_at_documented_maximum() {
    let input = format!("first\n{}second", "\n".repeat(300));

    assert_eq!(
        parse(&input).blank_lines_before,
        vec![0, MAX_SOURCE_BLANK_LINES]
    );
}

#[test]
fn block_quote_retains_blank_line_counts_for_its_blocks() {
    let document = parse("> first\n>\n>\n> second");
    let (_, blank_lines_before) = quote_parts(&document.blocks[0]);

    assert_eq!(blank_lines_before, &[0, 2]);
}

#[test]
fn marker_only_block_quote_opener_becomes_a_child_gap() {
    let document = parse(">\n> foo");
    let (blocks, blank_lines_before) = quote_parts(&document.blocks[0]);

    assert_eq!(blank_lines_before, &[1]);
    assert!(matches!(
        blocks,
        [Block::Paragraph { inlines }]
            if inlines == &[Inline::Text("foo".to_owned())]
    ));
}

#[test]
fn marker_only_nested_block_quote_opener_becomes_an_inner_child_gap() {
    let document = parse("> >\n> > foo");
    let (outer_blocks, outer_gaps) = quote_parts(&document.blocks[0]);
    let (inner_blocks, inner_gaps) = quote_parts(&outer_blocks[0]);

    assert_eq!(outer_gaps, &[0]);
    assert_eq!(inner_gaps, &[1]);
    assert!(matches!(
        inner_blocks,
        [Block::Paragraph { inlines }]
            if inlines == &[Inline::Text("foo".to_owned())]
    ));
}

#[test]
fn list_item_retains_blank_line_counts_for_its_blocks() {
    let document = parse("- first\n\n  second");
    let items = list_items(&document.blocks[0]);

    assert_eq!(items[0].blank_lines_before, [0, 1]);
}

#[test]
fn blank_line_between_list_items_does_not_become_an_item_gap() {
    let document = parse("- first\n\n- second");
    let items = list_items(&document.blocks[0]);

    assert_eq!(document.blank_lines_before, [0]);
    assert_eq!(items[0].blank_lines_before, [0]);
    assert_eq!(items[1].blank_lines_before, [0]);
}

#[test]
fn blank_line_before_atx_heading_keeps_preceding_list_loose() {
    let document = parse("- item\n\n# heading");

    assert_eq!(document.blank_lines_before, [0, 1]);
    assert!(matches!(
        document.blocks.as_slice(),
        [Block::List { tight: false, .. }, Block::Heading { .. }]
    ));
}

#[test]
fn blank_line_before_fenced_code_keeps_preceding_list_loose() {
    let document = parse("- item\n\n```\ncode\n```");

    assert_eq!(document.blank_lines_before, [0, 1]);
    assert!(matches!(
        document.blocks.as_slice(),
        [Block::List { tight: false, .. }, Block::CodeBlock { .. }]
    ));
}

#[test]
fn blank_line_before_block_quote_keeps_preceding_list_loose() {
    let document = parse("- item\n\n> quote");

    assert_eq!(document.blank_lines_before, [0, 1]);
    assert!(matches!(
        document.blocks.as_slice(),
        [Block::List { tight: false, .. }, Block::BlockQuote { .. }]
    ));
}

#[test]
fn blank_line_before_paragraph_keeps_preceding_list_loose() {
    let document = parse("- item\n\nparagraph");

    assert_eq!(document.blank_lines_before, [0, 1]);
    assert!(matches!(
        document.blocks.as_slice(),
        [Block::List { tight: false, .. }, Block::Paragraph { .. }]
    ));
}

#[test]
fn fenced_code_content_blank_lines_do_not_become_document_gaps() {
    let document = parse("```\nfirst\n\nsecond\n```\nafter");

    assert_eq!(document.blank_lines_before, [0, 0]);
    assert!(matches!(
        &document.blocks[0],
        Block::CodeBlock { content, .. } if content == "first\n\nsecond\n"
    ));
}

#[test]
fn trailing_blank_quote_marker_does_not_become_a_document_gap() {
    let document = parse("> quoted\n>\noutside");
    let (_, blank_lines_before) = quote_parts(&document.blocks[0]);

    assert_eq!(blank_lines_before, &[0]);
    assert_eq!(document.blank_lines_before, [0, 0]);
}

#[test]
fn trailing_nested_quote_marker_does_not_become_an_outer_quote_gap() {
    let document = parse("> outer\n> > inner\n> >\n> after");
    let (_, blank_lines_before) = quote_parts(&document.blocks[0]);

    assert_eq!(blank_lines_before, &[0, 0, 0]);
}

#[test]
fn blank_quote_marker_after_list_becomes_an_outer_quote_gap() {
    let document = parse("> - item\n>\n> after");
    let (blocks, blank_lines_before) = quote_parts(&document.blocks[0]);

    assert_eq!(blocks.len(), 2);
    assert_eq!(blank_lines_before, &[0, 1]);
}

#[test]
fn filtered_quote_markers_do_not_consume_the_root_gap_cap() {
    let input = format!(
        "> quoted\n{}\noutside",
        ">\n".repeat(MAX_SOURCE_BLANK_LINES as usize)
    );
    let document = parse(&input);

    assert_eq!(document.blank_lines_before, [0, 1]);
}

#[test]
fn adjacent_table_and_paragraph_do_not_gain_a_gap() {
    let document = parse("| h |\n| - |\n| a |\nafter");

    assert!(matches!(document.blocks[0], Block::Table { .. }));
    assert_eq!(document.blank_lines_before, [0, 0]);
}

#[test]
fn inline_parsing_is_unchanged_by_source_gap_metadata() {
    let document = parse("before\n\n`code` and *emphasis*");
    let inlines = paragraph_inlines(&document.blocks[1]);

    assert!(matches!(
        inlines,
        [
            Inline::Code(code),
            Inline::Text(space),
            Inline::Emph(_),
        ] if code == "code" && space == " and "
    ));
}

#[test]
fn details_and_code_spans_keep_their_existing_ast_shape() {
    let document = parse("<details>\n<summary>More</summary>\n\n`code`\n\n</details>");

    assert_eq!(document.blank_lines_before, vec![0]);
    let Block::Details {
        summary,
        open,
        body,
        blank_lines_before,
    } = &document.blocks[0]
    else {
        panic!("recognized disclosure");
    };
    assert!(!open);
    assert_eq!(summary, &[Inline::Text("More".to_owned())]);
    assert_eq!(blank_lines_before, &vec![1]);
    assert_eq!(body.len(), 1);
    let inlines = paragraph_inlines(&body[0]);
    assert_eq!(inlines, &[Inline::Code("code".to_owned())]);
}

#[test]
fn literal_details_tags_remain_when_unclosed() {
    let document = parse("<details>\n<summary>More</summary>\n\n`code`");
    assert!(
        !document
            .blocks
            .iter()
            .any(|block| matches!(block, Block::Details { .. }))
    );
    assert!(
        document.blocks.iter().any(|block| match block {
            Block::Paragraph { inlines } => inlines.iter().any(|inline| matches!(
                inline,
                Inline::Text(text) if text.contains("<summary>More</summary>")
            )),
            _ => false,
        }),
        "completed summary must be restored on unclosed fallback: {document:?}"
    );
    let inlines = paragraph_inlines(document.blocks.last().unwrap());
    assert_eq!(inlines, &[Inline::Code("code".to_owned())]);
}
