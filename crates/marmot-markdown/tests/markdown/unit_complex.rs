//! Structural AST tests for multi-construct interactions.
//!
//! The existing `unit_*.rs` files exercise each construct in isolation.
//! This file targets the seams *between* constructs — nested containers,
//! leaf blocks inside list items, hard breaks crossing emphasis, inline
//! math next to nostr mentions, link refs reused across paragraphs, etc.
//! Every expected value is derived from the rules already pinned by
//! sibling unit tests; nothing here introduces new spec interpretations.

use crate::common::{
    NEVENT, NPUB, NPUB_BODY, assert_blocks, assert_inlines, bullet, code, em, fenced, heading,
    image, indented, inline_paragraph, item, link, math, npub, nuri, ordered, paragraph,
    parse_blocks, plain_item, quote, simple_table, strong, t, task,
};

use marmot_markdown::{AutolinkKind, Block, Inline, LinkDestinationKind, ListItem, NostrHrp};

fn item_with_gaps(
    checked: Option<bool>,
    blocks: Vec<Block>,
    blank_lines_before: Vec<u8>,
) -> ListItem {
    ListItem {
        blocks,
        blank_lines_before,
        checked,
    }
}

// =========================================================================
// Deeply nested containers
// =========================================================================

#[test]
fn list_inside_blockquote_inside_list() {
    // Outer bullet item contains a blockquote which contains another
    // bullet list. Each level's continuation markers must be honoured.
    assert_blocks(
        "- > - inner",
        &[bullet(
            b'-',
            true,
            vec![item(
                None,
                vec![quote(bullet(b'-', true, vec![plain_item("inner")]))],
            )],
        )],
    );
}

#[test]
fn blockquote_inside_list_with_lazy_continuation() {
    // `> foo` opens a blockquote inside the bullet item; the next line is
    // a lazy continuation of the inner paragraph.
    assert_blocks(
        "- > foo\n  bar",
        &[bullet(
            b'-',
            true,
            vec![item(None, vec![quote(paragraph("foo\nbar"))])],
        )],
    );
}

#[test]
fn three_levels_of_blockquote() {
    assert_blocks("> > > deep", &[quote(quote(quote(paragraph("deep"))))]);
}

#[test]
fn nested_ordered_inside_bullet() {
    assert_blocks(
        "- a\n  1. one\n  2. two",
        &[bullet(
            b'-',
            true,
            vec![item(
                None,
                vec![
                    paragraph("a"),
                    ordered(1, b'.', true, vec![plain_item("one"), plain_item("two")]),
                ],
            )],
        )],
    );
}

// =========================================================================
// Leaf blocks living inside list items
// =========================================================================

#[test]
fn fenced_code_inside_list_item() {
    assert_blocks(
        "- before\n\n  ```rust\n  fn x(){}\n  ```\n\n  after",
        &[bullet(
            b'-',
            false,
            vec![item_with_gaps(
                None,
                vec![
                    paragraph("before"),
                    fenced("rust", "fn x(){}\n"),
                    paragraph("after"),
                ],
                vec![0, 1, 1],
            )],
        )],
    );
}

#[test]
fn indented_code_inside_list_item() {
    // 2 spaces for the item, 4 more for the indented code (= 6 total).
    assert_blocks(
        "- text\n\n      x = 1",
        &[bullet(
            b'-',
            false,
            vec![item_with_gaps(
                None,
                vec![paragraph("text"), indented("x = 1\n")],
                vec![0, 1],
            )],
        )],
    );
}

#[test]
fn heading_inside_list_item() {
    assert_blocks(
        "- # title\n- body",
        &[bullet(
            b'-',
            true,
            vec![item(None, vec![heading(1, "title")]), plain_item("body")],
        )],
    );
}

// =========================================================================
// Tight / loose interactions across nesting
// =========================================================================

#[test]
fn outer_loose_inner_tight() {
    // Blank line separates the two outer items → outer loose. The inner
    // bullet list has no internal blanks → tight.
    assert_blocks(
        "- a\n  - x\n  - y\n\n- b",
        &[bullet(
            b'-',
            false,
            vec![
                item(
                    None,
                    vec![
                        paragraph("a"),
                        bullet(b'-', true, vec![plain_item("x"), plain_item("y")]),
                    ],
                ),
                plain_item("b"),
            ],
        )],
    );
}

// =========================================================================
// Hard / soft breaks across inline constructs
// =========================================================================

#[test]
fn hard_break_inside_emphasis_in_list_item() {
    // Trailing two spaces produce a HardBreak; the emphasis spans the break.
    assert_blocks(
        "- *a  \n  b*",
        &[bullet(
            b'-',
            true,
            vec![item(
                None,
                vec![inline_paragraph(vec![em(vec![
                    t("a"),
                    Inline::HardBreak,
                    t("b"),
                ])])],
            )],
        )],
    );
}

#[test]
fn backslash_hardbreak_inside_blockquote() {
    assert_blocks(
        "> foo\\\n> bar",
        &[quote(inline_paragraph(vec![
            t("foo"),
            Inline::HardBreak,
            t("bar"),
        ]))],
    );
}

// =========================================================================
// Inline-pass combinations on a single paragraph
// =========================================================================

#[test]
fn link_with_emphasis_code_and_nostr_in_label() {
    // Code spans, emphasis, and nostr mentions all parse inside link text.
    assert_inlines(
        &format!("[*x* `y` @{NPUB}](/u)"),
        &[link(
            "/u",
            None,
            vec![em(vec![t("x")]), t(" "), code("y"), t(" "), npub(NPUB)],
        )],
    );
}

#[test]
fn inline_math_then_nostr_uri_then_emphasis() {
    assert_inlines(
        &format!("$E=mc^2$ see nostr:{NEVENT} for *more*"),
        &[
            math("E=mc^2"),
            t(" see "),
            nuri(NostrHrp::Nevent, NEVENT),
            t(" for "),
            em(vec![t("more")]),
        ],
    );
}

#[test]
fn autolink_and_nostr_uri_share_paragraph() {
    assert_inlines(
        &format!("<https://example.com> and nostr:{NPUB}"),
        &[
            Inline::Autolink {
                url: "https://example.com".into(),
                kind: AutolinkKind::Uri,
                classification: LinkDestinationKind::Web,
            },
            t(" and "),
            nuri(NostrHrp::Npub, NPUB),
        ],
    );
}

#[test]
fn entity_inside_emphasis_decoded() {
    // Entities decode normally inside emphasis content (not inside code).
    assert_inlines("*a &amp; b*", &[em(vec![t("a & b")])]);
}

#[test]
fn strong_wrapping_emphasis_wrapping_strikethrough() {
    assert_inlines(
        "**a *b ~~c~~ d* e**",
        &[strong(vec![
            t("a "),
            em(vec![t("b "), Inline::Strikethrough(vec![t("c")]), t(" d")]),
            t(" e"),
        ])],
    );
}

// =========================================================================
// Image alt + nested inline content
// =========================================================================

#[test]
fn image_alt_with_code_and_emphasis() {
    // Inline constructs inside image alt parse normally; only the *rendered*
    // alt text flattens them — that's a renderer concern, not the AST.
    assert_inlines(
        "![*alt* `code`](/i.png)",
        &[image(
            "/i.png",
            None,
            vec![em(vec![t("alt")]), t(" "), code("code")],
        )],
    );
}

// =========================================================================
// Reference links across the document
// =========================================================================

#[test]
fn ref_link_used_in_two_paragraphs() {
    assert_blocks(
        "see [foo]\n\nalso [foo]\n\n[foo]: /u \"t\"",
        &[
            inline_paragraph(vec![t("see "), link("/u", Some("t"), vec![t("foo")])]),
            inline_paragraph(vec![t("also "), link("/u", Some("t"), vec![t("foo")])]),
        ],
    );
}

// =========================================================================
// Setext + table interactions
// =========================================================================

#[test]
fn setext_heading_then_table() {
    assert_blocks(
        "Title\n=====\n\n| a |\n| - |\n| 1 |",
        &[heading(1, "Title"), simple_table(["a"], ["1"])],
    );
}

#[test]
fn table_cells_have_mixed_inline_content() {
    let body = NPUB_BODY;
    let input = format!(
        "| name | math | code | who |\n| - | - | - | - |\n| **bold** | $x$ | `c` | @npub1{body} |"
    );
    let blocks = parse_blocks(&input);
    let Block::Table { rows, .. } = &blocks[0] else {
        panic!("expected table");
    };
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row[0].inlines, vec![strong(vec![t("bold")])]);
    assert_eq!(row[1].inlines, vec![math("x")]);
    assert_eq!(row[2].inlines, vec![code("c")]);
    assert_eq!(row[3].inlines, vec![npub(&format!("npub1{body}"))]);
}

// =========================================================================
// Heading interrupting paragraph (incl. inside blockquote)
// =========================================================================

#[test]
fn heading_interrupts_paragraph_inside_blockquote() {
    assert_blocks(
        "> foo\n> # bar",
        &[Block::BlockQuote {
            blocks: vec![paragraph("foo"), heading(1, "bar")],
            blank_lines_before: vec![0, 0],
        }],
    );
}

// =========================================================================
// Multi-item list with task checkboxes interleaved with regular items
// =========================================================================

#[test]
fn task_and_regular_items_in_one_list() {
    assert_blocks(
        "- [ ] todo\n- regular\n- [x] done",
        &[bullet(
            b'-',
            true,
            vec![
                task(false, "todo"),
                plain_item("regular"),
                task(true, "done"),
            ],
        )],
    );
}
