use marmot_markdown::{Block, Inline, MAX_CONTAINER_DEPTH};

use crate::common::{
    assert_blocks, bullet, fenced, heading, item, list_items, ordered, paragraph,
    paragraph_inlines, parse_blocks, plain_item, quote, quote_parts, task,
};

fn paragraph_text(block: &Block) -> String {
    paragraph_inlines(block)
        .iter()
        .filter_map(|inline| match inline {
            Inline::Text(text) => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

// ----- Block quotes -----------------------------------------------------

#[test]
fn blockquote_simple() {
    assert_blocks("> foo", &[quote(paragraph("foo"))]);
}

#[test]
fn blockquote_multiline_continuation() {
    assert_blocks("> foo\n> bar", &[quote(paragraph("foo\nbar"))]);
}

#[test]
fn blockquote_lazy_continuation() {
    assert_blocks("> foo\nbar", &[quote(paragraph("foo\nbar"))]);
}

#[test]
fn blockquote_blank_line_ends() {
    assert_blocks("> foo\n\nbar", &[quote(paragraph("foo")), paragraph("bar")]);
}

#[test]
fn blockquote_nested() {
    assert_blocks("> > foo", &[quote(quote(paragraph("foo")))]);
}

#[test]
fn nested_blockquote_list_then_trailing_paragraph() {
    // Regression: a list inside a nested blockquote followed by another
    // paragraph in the same nested quote — the trailing paragraph used to
    // misroute to root because the now-itemless list was left on the
    // container stack.
    let input = "> Outer quote\n\
                 >\n\
                 > > Inner quote with **bold**.\n\
                 > >\n\
                 > > - inner list item one\n\
                 > > - inner list item two\n\
                 > >   - deeply nested\n\
                 > >\n\
                 > > Trailing paragraph in inner quote.\n\
                 >\n\
                 > Back to outer.\n";

    let parsed = parse_blocks(input);
    assert_eq!(parsed.len(), 1, "exactly one outer block expected");
    let (outer, _) = quote_parts(&parsed[0]);
    assert_eq!(outer.len(), 3, "outer should contain 3 children");

    // Outer[0]: paragraph "Outer quote"
    assert!(matches!(&outer[0], Block::Paragraph { .. }));

    // Outer[1]: inner BlockQuote with 3 children (intro paragraph, list,
    // trailing paragraph).
    let (inner, _) = quote_parts(&outer[1]);
    assert_eq!(inner.len(), 3, "inner should contain 3 children");
    assert!(matches!(&inner[0], Block::Paragraph { .. }));
    let list_items = list_items(&inner[1]);
    assert_eq!(list_items.len(), 2);
    // Item 2 carries a nested list.
    assert!(
        list_items[1]
            .blocks
            .iter()
            .any(|b| matches!(b, Block::List { .. })),
        "item 2 should embed a nested list"
    );
    assert_eq!(
        paragraph_text(&inner[2]),
        "Trailing paragraph in inner quote."
    );

    // Outer[2]: paragraph "Back to outer."
    assert_eq!(paragraph_text(&outer[2]), "Back to outer.");
}

#[test]
fn blockquote_with_atx_inside() {
    assert_blocks("> # foo", &[quote(heading(1, "foo"))]);
}

#[test]
fn blockquote_indent_three_ok() {
    assert_blocks("   > foo", &[quote(paragraph("foo"))]);
}

// ----- Bullet lists -----------------------------------------------------

#[test]
fn bullet_simple_dash() {
    assert_blocks("- foo", &[bullet(b'-', true, vec![plain_item("foo")])]);
}

#[test]
fn bullet_simple_plus_and_star() {
    assert_blocks("+ foo", &[bullet(b'+', true, vec![plain_item("foo")])]);
    assert_blocks("* foo", &[bullet(b'*', true, vec![plain_item("foo")])]);
}

#[test]
fn bullet_two_items_tight() {
    assert_blocks(
        "- foo\n- bar",
        &[bullet(
            b'-',
            true,
            vec![plain_item("foo"), plain_item("bar")],
        )],
    );
}

#[test]
fn bullet_two_items_loose_blank_between() {
    assert_blocks(
        "- foo\n\n- bar",
        &[bullet(
            b'-',
            false,
            vec![plain_item("foo"), plain_item("bar")],
        )],
    );
}

#[test]
fn bullet_different_markers_are_separate_lists() {
    assert_blocks(
        "- foo\n+ bar",
        &[
            bullet(b'-', true, vec![plain_item("foo")]),
            bullet(b'+', true, vec![plain_item("bar")]),
        ],
    );
}

#[test]
fn bullet_paragraph_continuation_inside_item() {
    // Continuation lines indented to the item content column.
    assert_blocks(
        "- foo\n  bar",
        &[bullet(b'-', true, vec![plain_item("foo\nbar")])],
    );
}

#[test]
fn bullet_lazy_continuation_inside_item() {
    assert_blocks(
        "- foo\nbar",
        &[bullet(b'-', true, vec![plain_item("foo\nbar")])],
    );
}

// ----- Ordered lists ----------------------------------------------------

#[test]
fn ordered_dot() {
    assert_blocks("1. foo", &[ordered(1, b'.', true, vec![plain_item("foo")])]);
}

#[test]
fn ordered_paren() {
    assert_blocks("3) foo", &[ordered(3, b')', true, vec![plain_item("foo")])]);
}

#[test]
fn ordered_two_items_keeps_first_start() {
    assert_blocks(
        "5. foo\n6. bar",
        &[ordered(
            5,
            b'.',
            true,
            vec![plain_item("foo"), plain_item("bar")],
        )],
    );
}

#[test]
fn ordered_does_not_interrupt_paragraph_unless_one() {
    // "Foo\n2. bar" — a `2.` cannot interrupt a paragraph; line continues
    // the paragraph instead.
    assert_blocks("Foo\n2. bar", &[paragraph("Foo\n2. bar")]);
}

#[test]
fn ordered_one_can_interrupt_paragraph() {
    assert_blocks(
        "Foo\n1. bar",
        &[
            paragraph("Foo"),
            ordered(1, b'.', true, vec![plain_item("bar")]),
        ],
    );
}

// ----- Task list checkboxes --------------------------------------------

#[test]
fn task_unchecked() {
    assert_blocks("- [ ] foo", &[bullet(b'-', true, vec![task(false, "foo")])]);
}

#[test]
fn task_checked_lower() {
    assert_blocks("- [x] foo", &[bullet(b'-', true, vec![task(true, "foo")])]);
}

#[test]
fn task_checked_upper() {
    assert_blocks("- [X] foo", &[bullet(b'-', true, vec![task(true, "foo")])]);
}

#[test]
fn task_marker_inside_word_is_not_a_task() {
    assert_blocks(
        "- [no] foo\n- [x]word\n- [q] foo\n- [x] word",
        &[bullet(
            b'-',
            true,
            vec![
                plain_item("[no] foo"),
                plain_item("[x]word"),
                plain_item("[q] foo"),
                task(true, "word"),
            ],
        )],
    );
}

#[test]
fn task_in_ordered_list() {
    assert_blocks(
        "1. [ ] foo\n1. [x] bar",
        &[ordered(
            1,
            b'.',
            true,
            vec![task(false, "foo"), task(true, "bar")],
        )],
    );
}

// ----- Mixed nesting ---------------------------------------------------

#[test]
fn list_inside_blockquote() {
    assert_blocks(
        "> - foo\n> - bar",
        &[quote(bullet(
            b'-',
            true,
            vec![plain_item("foo"), plain_item("bar")],
        ))],
    );
}

#[test]
fn nested_bullet_list() {
    assert_blocks(
        "- a\n  - b",
        &[bullet(
            b'-',
            true,
            vec![item(
                None,
                vec![paragraph("a"), bullet(b'-', true, vec![plain_item("b")])],
            )],
        )],
    );
}

#[test]
fn nested_task_lists() {
    assert_blocks(
        "- [ ] a\n  - [x] b",
        &[bullet(
            b'-',
            true,
            vec![item(
                Some(false),
                vec![paragraph("a"), bullet(b'-', true, vec![task(true, "b")])],
            )],
        )],
    );
}

#[test]
fn nested_sibling_lists_do_not_lazy_continue_deeper_paragraphs() {
    let input = concat!(
        "1. Ordered outer\n",
        "   1. Ordered inner\n",
        "      - bullet leaf\n",
        "      - [ ] task leaf\n",
        "   2. Another inner\n",
        "      > Quote inside a list item.\n",
        "2. Outer second",
    );

    assert_blocks(
        input,
        &[ordered(
            1,
            b'.',
            true,
            vec![
                item(
                    None,
                    vec![
                        paragraph("Ordered outer"),
                        ordered(
                            1,
                            b'.',
                            true,
                            vec![
                                item(
                                    None,
                                    vec![
                                        paragraph("Ordered inner"),
                                        bullet(
                                            b'-',
                                            true,
                                            vec![
                                                plain_item("bullet leaf"),
                                                task(false, "task leaf"),
                                            ],
                                        ),
                                    ],
                                ),
                                item(
                                    None,
                                    vec![
                                        paragraph("Another inner"),
                                        quote(paragraph("Quote inside a list item.")),
                                    ],
                                ),
                            ],
                        ),
                    ],
                ),
                plain_item("Outer second"),
            ],
        )],
    );
}

#[test]
fn lazy_continuation_strips_matched_blockquote_marker() {
    assert_blocks(
        "> - item\n> still item",
        &[quote(bullet(
            b'-',
            true,
            vec![plain_item("item\nstill item")],
        ))],
    );
}

#[test]
fn empty_list_marker_does_not_seed_softbreak() {
    assert_blocks("-\n  text", &[bullet(b'-', true, vec![plain_item("text")])]);
    assert_blocks(
        "1.\n   text",
        &[ordered(1, b'.', true, vec![plain_item("text")])],
    );
}

#[test]
fn blank_inside_fenced_code_does_not_loosen_list() {
    assert_blocks(
        "- ```\n  a\n\n  b\n  ```",
        &[bullet(
            b'-',
            true,
            vec![item(None, vec![fenced("", "a\n\nb\n")])],
        )],
    );
}

#[test]
fn blank_after_nested_list_only_loosens_outer_list() {
    let parsed = parse_blocks("- a\n  - b\n\n  c");
    let [Block::List { tight, items, .. }] = parsed.as_slice() else {
        panic!("expected one outer list, got {parsed:?}");
    };
    assert!(!tight);
    let [outer_item] = items.as_slice() else {
        panic!("expected one outer item, got {items:?}");
    };
    let tight = outer_item.blocks.iter().find_map(|block| match block {
        Block::List { tight, .. } => Some(*tight),
        _ => None,
    });
    assert!(tight.expect("expected nested list in outer item"));
}

#[test]
fn excessive_blockquote_depth_is_capped() {
    let input = ">".repeat(2_000);
    let parsed = parse_blocks(&input);
    assert!(max_container_depth(&parsed) <= MAX_CONTAINER_DEPTH);
}

fn max_container_depth(blocks: &[Block]) -> usize {
    blocks
        .iter()
        .map(max_single_block_container_depth)
        .max()
        .unwrap_or(0)
}

fn max_single_block_container_depth(block: &Block) -> usize {
    match block {
        Block::BlockQuote { blocks, .. } | Block::Details { body: blocks, .. } => {
            1 + max_container_depth(blocks)
        }
        Block::List { items, .. } => {
            1 + items
                .iter()
                .map(|item| max_container_depth(&item.blocks))
                .max()
                .unwrap_or(0)
        }
        _ => 0,
    }
}
