//! Shared helpers for the integration test suite.
//!
//! `markdown/main.rs` declares this module once for every test module.

pub mod render;

use marmot_markdown::{
    Alignment, Block, CodeBlockKind, Inline, ListItem, ListKind, NostrEntity, NostrHrp, TableCell,
    classify_link_destination, parse,
};

pub fn t(s: &str) -> Inline {
    Inline::Text(s.to_string())
}
pub fn em(children: Vec<Inline>) -> Inline {
    Inline::Emph(children)
}
pub fn strong(children: Vec<Inline>) -> Inline {
    Inline::Strong(children)
}
pub fn strike(children: Vec<Inline>) -> Inline {
    Inline::Strikethrough(children)
}
pub fn code(s: &str) -> Inline {
    Inline::Code(s.to_string())
}

/// Convert a raw multi-line string into the inline-token form the inline
/// pass would emit for a paragraph or heading whose only content is plain
/// text. Newlines become `Inline::SoftBreak`; the empty string becomes an
/// empty `Vec`.
pub fn text_inlines(s: &str) -> Vec<Inline> {
    let mut out = Vec::new();
    for (index, line) in s.split('\n').enumerate() {
        if index != 0 {
            out.push(Inline::SoftBreak);
        }
        if !line.is_empty() {
            out.push(Inline::Text(line.to_string()));
        }
    }
    out
}

pub fn paragraph(text: &str) -> Block {
    inline_paragraph(text_inlines(text))
}

pub fn heading(level: u8, text: &str) -> Block {
    Block::Heading {
        level,
        inlines: text_inlines(text),
    }
}

pub fn parse_blocks(s: &str) -> Vec<Block> {
    parse(s).blocks
}

/// Parse `s` and return the inlines of the first block, which must be a
/// `Paragraph` or `Heading`.
pub fn parse_inlines(s: &str) -> Vec<Inline> {
    match parse_blocks(s).into_iter().next() {
        Some(Block::Paragraph { inlines } | Block::Heading { inlines, .. }) => inlines,
        _ => panic!("expected paragraph/heading block"),
    }
}

#[track_caller]
pub fn assert_blocks(input: &str, expected: &[Block]) {
    assert_eq!(parse_blocks(input), expected, "input: {input:?}");
}

#[track_caller]
pub fn assert_inlines(input: &str, expected: &[Inline]) {
    assert_eq!(parse_inlines(input), expected, "input: {input:?}");
}

#[track_caller]
pub fn assert_literal(input: &str) {
    assert_inlines(input, &[t(input)]);
}

pub fn inline_paragraph(inlines: Vec<Inline>) -> Block {
    Block::Paragraph { inlines }
}

pub fn quote(block: Block) -> Block {
    Block::BlockQuote {
        blocks: vec![block],
        blank_lines_before: vec![0],
    }
}

pub fn plain_item(text: &str) -> ListItem {
    item(None, vec![paragraph(text)])
}

pub fn task(checked: bool, text: &str) -> ListItem {
    item(Some(checked), vec![paragraph(text)])
}

#[track_caller]
pub fn quote_parts(block: &Block) -> (&[Block], &[u8]) {
    let Block::BlockQuote {
        blocks,
        blank_lines_before,
    } = block
    else {
        panic!("expected block quote, got {block:?}");
    };
    (blocks, blank_lines_before)
}

#[track_caller]
pub fn list_items(block: &Block) -> &[ListItem] {
    let Block::List { items, .. } = block else {
        panic!("expected list, got {block:?}");
    };
    items
}

#[track_caller]
pub fn paragraph_inlines(block: &Block) -> &[Inline] {
    let Block::Paragraph { inlines } = block else {
        panic!("expected paragraph, got {block:?}");
    };
    inlines
}

pub fn link(dest: &str, title: Option<&str>, children: Vec<Inline>) -> Inline {
    Inline::Link {
        dest: dest.to_string(),
        title: title.map(|t| t.to_string()),
        children,
        classification: classify_link_destination(dest),
    }
}

pub fn image(dest: &str, title: Option<&str>, alt: Vec<Inline>) -> Inline {
    Inline::Image {
        dest: dest.to_string(),
        title: title.map(|t| t.to_string()),
        alt,
        classification: classify_link_destination(dest),
    }
}

pub fn math(s: &str) -> Inline {
    Inline::Math(s.to_string())
}

pub fn npub(b32: &str) -> Inline {
    Inline::NostrMention(NostrEntity {
        hrp: NostrHrp::Npub,
        bech32: b32.to_string(),
    })
}

pub fn nuri(hrp: NostrHrp, b32: &str) -> Inline {
    Inline::NostrUri(NostrEntity {
        hrp,
        bech32: b32.to_string(),
    })
}

pub fn item(checked: Option<bool>, blocks: Vec<Block>) -> ListItem {
    let blank_lines_before = vec![0; blocks.len()];
    ListItem {
        blocks,
        blank_lines_before,
        checked,
    }
}

pub fn bullet(marker: u8, tight: bool, items: Vec<ListItem>) -> Block {
    Block::List {
        kind: ListKind::Bullet { marker },
        tight,
        items,
    }
}

pub fn ordered(start: u32, delim: u8, tight: bool, items: Vec<ListItem>) -> Block {
    Block::List {
        kind: ListKind::Ordered {
            start,
            delimiter: delim,
        },
        tight,
        items,
    }
}

pub fn fenced(info: &str, content: &str) -> Block {
    Block::CodeBlock {
        kind: CodeBlockKind::Fenced,
        info: info.to_string(),
        content: content.to_string(),
    }
}

pub fn indented(content: &str) -> Block {
    Block::CodeBlock {
        kind: CodeBlockKind::Indented,
        info: String::new(),
        content: content.to_string(),
    }
}

// A long-enough fake bech32 body (38 alphabet chars) so total length
// (`<hrp>1<body>`) lands inside the BIP-173 window.
pub const NPUB: &str = "npub1xyq6ag2g4cd2y6h4r4ag2y3xeak0v6gxq46v9";
pub const NPUB_BODY: &str = NPUB.split_at(5).1;
pub const NEVENT: &str = "nevent1qzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqzqz";

pub fn cell(text: &str) -> TableCell {
    TableCell {
        inlines: text_inlines(text),
    }
}

pub fn table<const N: usize>(
    alignments: [Alignment; N],
    header: [&str; N],
    row: [TableCell; N],
) -> Block {
    Block::Table {
        alignments: alignments.into(),
        header: header.map(cell).into(),
        rows: vec![row.into()],
    }
}

pub fn simple_table<const N: usize>(header: [&str; N], row: [&str; N]) -> Block {
    table([Alignment::None; N], header, row.map(cell))
}

pub fn walk_inlines(inlines: &[Inline], mut visit: impl FnMut(&Inline, usize)) {
    let mut stack = vec![inlines.iter()];
    while let Some(iter) = stack.last_mut() {
        let Some(inline) = iter.next() else {
            stack.pop();
            continue;
        };
        visit(inline, stack.len());
        match inline {
            Inline::Emph(c)
            | Inline::Strong(c)
            | Inline::Strikethrough(c)
            | Inline::Link { children: c, .. }
            | Inline::Image { alt: c, .. } => stack.push(c.iter()),
            Inline::Text(_)
            | Inline::Code(_)
            | Inline::Math(_)
            | Inline::SoftBreak
            | Inline::HardBreak
            | Inline::Autolink { .. }
            | Inline::Timestamp { .. }
            | Inline::NostrMention(_)
            | Inline::NostrUri(_) => {}
        }
    }
}

pub fn walk_block_inlines(blocks: &[Block], mut visit: impl FnMut(&Inline, usize)) {
    let mut stack = vec![blocks.iter()];
    while let Some(iter) = stack.last_mut() {
        let Some(block) = iter.next() else {
            stack.pop();
            continue;
        };
        match block {
            Block::Paragraph { inlines } | Block::Heading { inlines, .. } => {
                walk_inlines(inlines, &mut visit)
            }
            Block::BlockQuote { blocks, .. } => stack.push(blocks.iter()),
            Block::Details { summary, body, .. } => {
                walk_inlines(summary, &mut visit);
                stack.push(body.iter());
            }
            Block::List { items, .. } => {
                stack.extend(items.iter().rev().map(|item| item.blocks.iter()))
            }
            Block::Table { header, rows, .. } => {
                for cell in header.iter().chain(rows.iter().flatten()) {
                    walk_inlines(&cell.inlines, &mut visit);
                }
            }
            Block::ThematicBreak | Block::CodeBlock { .. } | Block::MathBlock { .. } => {}
        }
    }
}
