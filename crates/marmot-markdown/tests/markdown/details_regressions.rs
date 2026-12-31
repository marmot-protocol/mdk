//! Reviewer-required disclosure regressions (fallback, multiline, bounds).

use marmot_markdown::{Block, Inline, TimestampStyle, parse};

use crate::common;
use common::{code, list_items, paragraph, quote_parts, t};

fn collect_text(inlines: &[Inline], out: &mut String) {
    for inline in inlines {
        match inline {
            Inline::Text(s) | Inline::Code(s) | Inline::Math(s) => out.push_str(s),
            Inline::Emph(c)
            | Inline::Strong(c)
            | Inline::Strikethrough(c)
            | Inline::Link { children: c, .. }
            | Inline::Image { alt: c, .. } => collect_text(c, out),
            Inline::SoftBreak | Inline::HardBreak => out.push('\n'),
            Inline::Autolink { url, .. } => out.push_str(url),
            Inline::NostrMention(e) | Inline::NostrUri(e) => out.push_str(&e.bech32),
            Inline::Timestamp {
                unix_seconds,
                style,
            } => {
                let suffix = match style {
                    TimestampStyle::ShortTime => 't',
                    TimestampStyle::LongTime => 'T',
                    TimestampStyle::ShortDate => 'd',
                    TimestampStyle::LongDate => 'D',
                    TimestampStyle::ShortDateTime => 'f',
                    TimestampStyle::LongDateTime => 'F',
                    TimestampStyle::CompactDateTime => 's',
                    TimestampStyle::CompactDateTimeSeconds => 'S',
                    TimestampStyle::Relative => 'R',
                };
                out.push_str(&format!("<t:{unix_seconds}:{suffix}>"));
            }
        }
    }
}

fn texts(doc: &marmot_markdown::Document) -> String {
    fn walk_blocks(blocks: &[Block], out: &mut String) {
        for block in blocks {
            match block {
                Block::Paragraph { inlines } | Block::Heading { inlines, .. } => {
                    collect_text(inlines, out);
                }
                Block::BlockQuote { blocks, .. } => walk_blocks(blocks, out),
                Block::List { items, .. } => {
                    for item in items {
                        walk_blocks(&item.blocks, out);
                    }
                }
                Block::Details { summary, body, .. } => {
                    collect_text(summary, out);
                    walk_blocks(body, out);
                }
                Block::CodeBlock { content, .. } | Block::MathBlock { content } => {
                    out.push_str(content);
                }
                Block::Table { header, rows, .. } => {
                    for cell in header.iter().chain(rows.iter().flatten()) {
                        collect_text(&cell.inlines, out);
                    }
                }
                Block::ThematicBreak => {}
            }
            out.push('\n');
        }
    }
    let mut out = String::new();
    walk_blocks(&doc.blocks, &mut out);
    out
}

#[track_caller]
fn details(block: &Block) -> (&[Inline], &[Block]) {
    let Block::Details { summary, body, .. } = block else {
        panic!("expected Details, got {block:?}");
    };
    (summary, body)
}

fn has_details(doc: &marmot_markdown::Document) -> bool {
    fn walk(blocks: &[Block]) -> bool {
        blocks.iter().any(|block| match block {
            Block::Details { .. } => true,
            Block::BlockQuote { blocks, .. } => walk(blocks),
            Block::List { items, .. } => items.iter().any(|item| walk(&item.blocks)),
            _ => false,
        })
    }
    walk(&doc.blocks)
}

#[test]
fn eof_fallback_preserves_completed_summary() {
    let doc = parse("<details>\n<summary>KEEP_THIS_SUMMARY</summary>\nbody");
    assert!(!has_details(&doc));
    assert_eq!(doc.blocks[0], paragraph("<details>"));
    assert!(
        texts(&doc).contains("KEEP_THIS_SUMMARY"),
        "completed summary must survive EOF fallback: {doc:?}"
    );
    assert!(texts(&doc).contains("<summary>"));
    assert!(texts(&doc).contains("</summary>"));
    assert_eq!(doc.blocks.last(), Some(&paragraph("body")));
}

#[test]
fn container_loss_preserves_completed_summary() {
    let doc = parse("> <details>\n> <summary>KEEP **THIS**</summary>\n> body\n</details>\n# After");
    assert!(!has_details(&doc));
    let (blocks, _) = quote_parts(&doc.blocks[0]);
    assert!(
        texts(&doc).contains("KEEP"),
        "quoted fallback must keep the completed summary: {doc:?}"
    );
    assert!(
        blocks.iter().any(|block| match block {
            Block::Paragraph { inlines } => inlines.iter().any(|inline| matches!(
                inline,
                Inline::Text(s) if s.contains("<summary>")
            )),
            _ => false,
        }),
        "summary delimiters must remain literal: {blocks:?}"
    );
    assert!(blocks.iter().any(|block| {
        match block {
            Block::Paragraph { inlines } => inlines
                .iter()
                .any(|inline| matches!(inline, Inline::Strong(_))),
            _ => false,
        }
    }));
    assert_eq!(doc.blocks.last(), Some(&common::heading(1, "After")));
}

fn scan_boundary(header: &str, suffix: &str) -> marmot_markdown::Document {
    let closer = "\n</details>";
    let pad = 65_536 - header.len() - closer.len();
    let input = |n| format!("{header}{}{closer}{suffix}", "y".repeat(n));
    let inside = parse(&input(pad));
    let (summary, body) = details(&inside.blocks[0]);
    assert!(!summary.is_empty());
    assert!(matches!(body, [Block::Paragraph { .. }]));

    let outside = parse(&input(pad + 1));
    assert!(
        !has_details(&outside),
        "closer past the window must not commit"
    );
    assert_eq!(outside.blocks[0], paragraph("<details>"));
    assert_eq!(outside.blocks[3], paragraph("</details>"));
    outside
}

#[test]
fn scan_refusal_preserves_completed_summary() {
    let doc = scan_boundary(
        "<details>\n<summary>KEEP_THIS_SUMMARY</summary>\n",
        "\n# After",
    );
    assert_eq!(
        doc.blocks[1],
        paragraph("<summary>KEEP_THIS_SUMMARY</summary>")
    );
    assert_eq!(doc.blocks.last(), Some(&common::heading(1, "After")));
}

#[test]
fn summary_accepts_three_consecutive_lines() {
    let doc = parse("<details>\n<summary>\nMore **information**\n</summary>\nbody\n</details>");
    let (summary, body) = details(&doc.blocks[0]);
    assert!(
        summary
            .iter()
            .any(|inline| matches!(inline, Inline::Strong(_)))
    );
    let mut text = String::new();
    collect_text(summary, &mut text);
    assert!(text.contains("More"));
    assert_eq!(body, &[paragraph("body")]);
}

#[test]
fn summary_code_spans_can_cross_a_line() {
    let doc =
        parse("<details>\n<summary>use `literal\n</summary>` here</summary>\nbody\n</details>");
    let (summary, _) = details(&doc.blocks[0]);
    assert_eq!(
        summary,
        &[t("use "), code("literal </summary>"), t(" here"),]
    );
}

#[test]
fn indented_code_before_summary_prevents_extraction() {
    let doc =
        parse("<details>\n    code\n<summary>ordinary later text</summary>\nbody\n</details>");
    let (summary, body) = details(&doc.blocks[0]);
    assert!(
        summary.is_empty(),
        "later summary must not be promoted: {summary:?}"
    );
    assert!(
        body.iter().any(|block| match block {
            Block::CodeBlock { content, .. } => content.contains("code"),
            _ => false,
        }),
        "indented code must start the body: {body:?}"
    );
    assert!(
        body.iter().any(|block| match block {
            Block::Paragraph { inlines } => inlines.iter().any(|inline| matches!(
                inline,
                Inline::Text(s) if s.contains("<summary>ordinary later text</summary>")
            )),
            _ => false,
        }),
        "later summary stays literal body text: {body:?}"
    );
}

#[test]
fn fallback_preserves_summary_mention_and_gaps() {
    let npub = format!("npub1{}", "q".repeat(52));
    let doc = parse(&format!(
        "<details>\n<summary>see @{npub} **now**</summary>\n\nbody\n"
    ));
    assert!(!has_details(&doc));
    assert_eq!(doc.blank_lines_before, [0, 0, 1]);
    assert_eq!(doc.blocks[0], paragraph("<details>"));
    assert_eq!(
        common::paragraph_inlines(&doc.blocks[1]),
        &[
            t("<summary>see "),
            common::npub(&npub),
            t(" "),
            common::strong(vec![t("now")]),
            t("</summary>")
        ]
    );
    assert_eq!(doc.blocks.last(), Some(&paragraph("body")));
}

#[test]
fn summary_crossing_scan_boundary_stays_literal() {
    let header = "<details>\n<summary>";
    let pad = 65_536_usize.saturating_sub(header.len()) + 8;
    let md = format!(
        "{header}{}KEEP</summary>\nbody\n</details>",
        "z".repeat(pad)
    );
    let doc = parse(&md);
    assert!(!has_details(&doc));
    assert!(texts(&doc).contains("KEEP"));
    assert!(texts(&doc).contains("<summary>"));
    assert!(texts(&doc).contains("body"));
}

#[test]
fn blank_interrupted_summary_falls_back() {
    let doc = parse("<details>\n<summary>\n\nMore\n</summary>\nbody\n</details>");
    assert!(!has_details(&doc));
    assert!(texts(&doc).contains("<summary>"));
    assert!(texts(&doc).contains("More"));
}

#[test]
fn fallback_restores_markdown_heading() {
    let doc = parse("<details>\n<summary>one\n# heading\n\nbody\n</details>");
    assert!(!has_details(&doc));
    assert_eq!(doc.blocks[0], paragraph("<details>"));
    assert!(
        doc.blocks
            .iter()
            .any(|block| matches!(block, Block::Heading { level: 1, .. })),
        "fallback must restore heading structure: {doc:?}"
    );
    assert_eq!(doc.blocks.last(), Some(&paragraph("</details>")));
    assert!(texts(&doc).contains("one"));
    assert!(texts(&doc).contains("heading"));
    assert!(texts(&doc).contains("body"));
}

#[test]
fn fallback_retains_blank_before_summary() {
    let doc = parse("<details>\n\n<summary>sum</summary>\n\nbody");
    assert!(!has_details(&doc));
    assert_eq!(
        doc.blank_lines_before,
        vec![0, 1, 1],
        "gap before a completed summary must survive fallback: {doc:?}"
    );
    assert_eq!(doc.blocks[0], paragraph("<details>"));
    assert!(texts(&doc).contains("sum"));
    assert_eq!(doc.blocks.last(), Some(&paragraph("body")));
}

#[test]
fn fallback_multiline_keeps_lists_code_refs_and_siblings() {
    let doc = parse(
        "<details>\n<summary>one\n- item\n\n    code\n\n[lab]: /url\n\nsee [lab]\n# After\n</details>\n\nsibling",
    );
    assert!(!has_details(&doc));
    assert!(
        doc.blocks
            .iter()
            .any(|block| matches!(block, Block::List { .. })),
        "list structure must survive fallback: {doc:?}"
    );
    assert!(
        doc.blocks
            .iter()
            .any(|block| matches!(block, Block::CodeBlock { .. })),
        "indented code must survive fallback: {doc:?}"
    );
    assert!(
        doc.blocks
            .iter()
            .any(|block| matches!(block, Block::Heading { .. })),
        "following heading must survive: {doc:?}"
    );
    assert!(doc.blocks.contains(&common::inline_paragraph(vec![
        t("see "),
        common::link("/url", None, vec![t("lab")]),
    ])));
    assert_eq!(doc.blocks.last(), Some(&paragraph("sibling")));
}

#[test]
fn fallback_blank_before_summary_on_container_loss_and_scan_refusal() {
    let listed = parse("- <details>\n\n  <summary>sum</summary>\n  body\n# After");
    assert!(!has_details(&listed));
    let items = list_items(&listed.blocks[0]);
    assert!(
        items[0].blank_lines_before.get(1) == Some(&1),
        "container-loss fallback must keep the blank before summary: {listed:?}"
    );
    assert_eq!(listed.blocks.last(), Some(&common::heading(1, "After")));

    let doc = scan_boundary("<details>\n\n<summary>sum</summary>\n", "");
    assert_eq!(doc.blocks[1], paragraph("<summary>sum</summary>"));
    assert_eq!(doc.blank_lines_before, [0, 1, 0, 0]);
}

#[test]
fn summary_code_protects_details_delimiter() {
    let doc = parse("<details>\n<summary>`one\n</details>\ntwo`\n</summary>\nbody\n</details>");
    let (summary, body) = details(&doc.blocks[0]);
    assert!(
        summary
            .iter()
            .any(|inline| matches!(inline, Inline::Code(s) if s.contains("</details>"))),
        "code span must protect the details delimiter: {summary:?}"
    );
    assert_eq!(body, &[paragraph("body")]);
}

#[test]
fn code_span_can_protect_earlier_line_summary_closer() {
    let doc = parse("<details>\n<summary>`one\n</summary>\ntwo`</summary>\nbody\n</details>");
    let (summary, _) = details(&doc.blocks[0]);
    assert_eq!(
        summary,
        &[code("one </summary> two")],
        "later matching ticks must protect the earlier closer: {summary:?}"
    );
}

#[test]
fn summary_retains_hard_break() {
    let doc = parse("<details>\n<summary>one  \ntwo</summary>\nbody\n</details>");
    let (summary, _) = details(&doc.blocks[0]);
    assert!(
        summary
            .iter()
            .any(|inline| matches!(inline, Inline::HardBreak)),
        "two trailing spaces must remain a hard break: {summary:?}"
    );
}

#[test]
fn summary_code_span_protects_delimiter_only_interior_lines() {
    let doc = parse(
        "<details>\n<summary>`one\n</summary>\n</details>\ntwo`\n</summary>\nbody\n</details>",
    );
    let (summary, body) = details(&doc.blocks[0]);
    assert!(
        summary.iter().any(|inline| matches!(
            inline,
            Inline::Code(s) if s.contains("</summary>") && s.contains("</details>")
        )),
        "delimiter-only interior lines must stay inside the code span: {summary:?}"
    );
    assert_eq!(body, &[paragraph("body")]);
    assert_eq!(doc.blocks.len(), 1);

    let crlf = parse(
        "<details>\r\n<summary>`one\r\n</summary>\r\n</details>\r\ntwo`\r\n</summary>\r\nbody\r\n</details>\r\n",
    );
    let (summary, body) = details(&crlf.blocks[0]);
    assert!(
        summary.iter().any(|inline| matches!(
            inline,
            Inline::Code(s) if s.contains("</summary>") && s.contains("</details>")
        )),
        "CRLF delimiter-only lines must stay inside the code span: {summary:?}"
    );
    assert_eq!(body, &[paragraph("body")]);
}

#[test]
fn summary_code_span_can_span_three_lines_and_crlf() {
    let crlf = parse(
        "<details>\r\n<summary>`one\r\n</summary>\r\ntwo`</summary>\r\nbody\r\n</details>\r\n",
    );
    let (summary, body) = details(&crlf.blocks[0]);
    assert_eq!(
        summary,
        &[code("one </summary> two")],
        "three-line CRLF code span must protect the earlier closer and normalize newlines: {summary:?}"
    );
    assert_eq!(body, &[paragraph("body")]);
}

#[test]
fn indented_code_then_summary_in_quote() {
    let doc = parse("> <details>\n>     code\n>\n> <summary>later</summary>\n> body\n> </details>");
    let (blocks, _) = quote_parts(&doc.blocks[0]);
    let (summary, body) = details(&blocks[0]);
    assert!(summary.is_empty());
    assert!(
        body.iter()
            .any(|block| matches!(block, Block::CodeBlock { .. }))
    );
    assert!(body.iter().any(|block| match block {
        Block::Paragraph { inlines } => inlines.iter().any(|inline| matches!(
            inline,
            Inline::Text(s) if s.contains("<summary>later</summary>")
        )),
        _ => false,
    }));
}

#[test]
fn failed_summary_replays_ordinary_block_semantics() {
    for summary in [
        "<summary>\nTitle\n---",
        "<summary>\nTitle\n===",
        "<summary>\n~~~rust\n# literal heading\n~~~",
        "<summary>\n$$\nx + y\n$$",
        "<summary>\n- first\n- second",
        "<summary>\n> first\n> second",
        "<summary>\nheader | value\n--- | ---\na | b",
    ] {
        let expected = parse(summary);
        for ending in ["", "\n\n# After", "\n</details>\n# After"] {
            let doc = parse(&format!("<details>\n{summary}{ending}"));
            assert_eq!(doc.blocks[0], paragraph("<details>"));
            assert_eq!(
                &doc.blocks[1..1 + expected.blocks.len()],
                expected.blocks.as_slice(),
                "fallback changed ordinary Markdown: {summary:?}, ending={ending:?}: {doc:?}"
            );
            if !ending.is_empty() {
                assert_eq!(doc.blocks.last(), Some(&common::heading(1, "After")));
            }
        }
    }
}

#[test]
fn failed_summary_replay_respects_remaining_container_depth() {
    let prefix = "> ".repeat(90);
    let held = format!("<summary>\n{}content", "> ".repeat(200));
    let input = held
        .lines()
        .map(|line| format!("{prefix}{line}\n"))
        .collect::<String>();
    let doc = parse(&format!("{prefix}<details>\n{input}"));
    let mut blocks = doc.blocks.as_slice();
    let mut depth = 0;
    loop {
        let quote = blocks.iter().find_map(|block| match block {
            Block::BlockQuote { blocks, .. } => Some(blocks.as_slice()),
            _ => None,
        });
        let Some(children) = quote else { break };
        depth += 1;
        assert!(depth <= 96, "fallback exceeded container depth: {depth}");
        blocks = children;
    }
    assert!(texts(&doc).contains("content"));
}
