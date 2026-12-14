use std::path::Path;

use marmot_markdown::{Block, Inline, NostrHrp, for_each_inline_nostr_entity, parse};

const SAMPLE_NPUB: &str = "npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsut42";
const SAMPLE_NPROFILE: &str = "nprofile1qqsrhuxx8l9ex335q7he0f09aej04zpazpl0ne2cgukyawd24mayt8gpp4mhxue69uhhytnc9e3k7mgpz4mhxue69uhkg6nzv9ejuumpv34kytnrdaksjlyr9p";
const SAMPLE_NOTE: &str = "note1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq96m56s";
const SAMPLE_NSEC: &str = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5";

fn collect_inlines(inlines: &[Inline], out: &mut Vec<(NostrHrp, String)>) {
    for inline in inlines {
        match inline {
            Inline::NostrMention(entity) | Inline::NostrUri(entity) => {
                out.push((entity.hrp, entity.bech32.clone()));
            }
            Inline::Emph(children)
            | Inline::Strong(children)
            | Inline::Strikethrough(children)
            | Inline::Link { children, .. }
            | Inline::Image { alt: children, .. } => collect_inlines(children, out),
            Inline::Text(_)
            | Inline::Code(_)
            | Inline::Math(_)
            | Inline::SoftBreak
            | Inline::HardBreak
            | Inline::Autolink { .. }
            | Inline::Timestamp { .. } => {}
        }
    }
}

fn collect_blocks(blocks: &[Block], out: &mut Vec<(NostrHrp, String)>) {
    for block in blocks {
        match block {
            Block::Paragraph { inlines } | Block::Heading { inlines, .. } => {
                collect_inlines(inlines, out);
            }
            Block::BlockQuote { blocks, .. } => collect_blocks(blocks, out),
            Block::List { items, .. } => {
                for item in items {
                    collect_blocks(&item.blocks, out);
                }
            }
            Block::Table { header, rows, .. } => {
                for cell in header {
                    collect_inlines(&cell.inlines, out);
                }
                for row in rows {
                    for cell in row {
                        collect_inlines(&cell.inlines, out);
                    }
                }
            }
            Block::Details { summary, body, .. } => {
                collect_inlines(summary, out);
                collect_blocks(body, out);
            }
            Block::ThematicBreak | Block::CodeBlock { .. } | Block::MathBlock { .. } => {}
        }
    }
}

fn assert_visitor_matches_parse(input: &str) {
    let doc = parse(input);
    let mut expected = Vec::new();
    collect_blocks(&doc.blocks, &mut expected);

    let mut actual = Vec::new();
    for_each_inline_nostr_entity(input, |hrp, bech32| {
        actual.push((hrp, bech32.to_owned()));
    });

    assert_eq!(
        actual, expected,
        "visitor diverged from parse on input:\n{input}"
    );
}

#[test]
fn visitor_matches_parse_on_all_golden_fixtures() {
    let golden_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let mut count = 0usize;
    for entry in std::fs::read_dir(&golden_dir).expect("read golden dir") {
        let path = entry.expect("golden entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("md") {
            let input = std::fs::read_to_string(&path).expect("read golden md");
            assert_visitor_matches_parse(&input);
            count += 1;
        }
    }
    assert!(
        count >= 6,
        "expected at least 6 golden fixtures, saw {count}"
    );
}

#[test]
fn visitor_matches_parse_when_deep_emphasis_rejects_link_wrapping_nostr_dest() {
    // Regression: two long delimiter runs can exceed MAX_INLINE_NESTING_DEPTH
    // with only 3 delimiter entries (`[`, run, run). `parse` rejects the link
    // so the destination `nostr:...` is parsed as ordinary inline text; the
    // zero-AST visitor must resolve emphasis inside link labels identically.
    for delim in ['*', '_', '~'] {
        for count in [188usize, 190, 192, 200] {
            let run = std::iter::repeat_n(delim, count).collect::<String>();
            let input = format!("[{run}x{run}](nostr:{SAMPLE_NPUB})");
            assert_visitor_matches_parse(&input);

            let with_inner_mention = format!("[{run}@{SAMPLE_NPUB}{run}](nostr:{SAMPLE_NPROFILE})");
            assert_visitor_matches_parse(&with_inner_mention);
        }
    }

    // Check explicit nesting depth transitions around 94/95/96 with nested images/links.
    for depth in [93usize, 94, 95, 96, 98] {
        let open = "*".repeat(depth * 2);
        let close = "*".repeat(depth * 2);
        let input = format!("[{open}x{close}](nostr:{SAMPLE_NPUB})");
        assert_visitor_matches_parse(&input);

        let img_open = "![".repeat(depth);
        let img_close = "](https://example.com)".repeat(depth);
        let nested_img = format!("[{img_open}x{img_close}](nostr:{SAMPLE_NPUB})");
        assert_visitor_matches_parse(&nested_img);
    }
}

#[test]
fn visitor_matches_parse_across_blocks_links_details_tables_and_code() {
    let cases = [
        // Headings, lists (tight/loose/task), block quotes
        format!(
            "# Heading @{SAMPLE_NPUB}\n\n\
             > quote nostr:{SAMPLE_NPROFILE}\n\
             > - [x] task {SAMPLE_NOTE}\n\
             > - [ ] nested ![alt @{SAMPLE_NPUB}](nostr:{SAMPLE_NPROFILE})\n\n\
             1. loose item @{SAMPLE_NPUB}\n\n\
             2. second item {SAMPLE_NPUB}\n"
        ),
        // Tables (header + body cells, pipes, code spans)
        format!(
            "| Who | Ref | Ignored |\n\
             | --- | --- | --- |\n\
             | @{SAMPLE_NPUB} | nostr:{SAMPLE_NPROFILE} | `@{SAMPLE_NPUB}` |\n\
             | [{SAMPLE_NPUB}](https://example.com) | {SAMPLE_NOTE} | ${SAMPLE_NPUB}$ |\n"
        ),
        // Bounded <details> / <summary> (valid, multiline, and failed fallbacks)
        format!(
            "<details open>\n\
             <summary>Ping @{SAMPLE_NPUB}</summary>\n\n\
             Body mentions nostr:{SAMPLE_NPROFILE} and {SAMPLE_NOTE}.\n\
             </details>\n\n\
             <details>\n\
             <summary>Unclosed details @{SAMPLE_NPUB}</summary>\n\
             Fallback paragraph nostr:{SAMPLE_NPROFILE}\n"
        ),
        // Reference links (full, collapsed, shortcut) and bare URLs inside link labels
        format!(
            "[@{SAMPLE_NPUB}][r1] and [nostr:{SAMPLE_NPROFILE}][] and [{SAMPLE_NPUB}]\n\
             [https://trusted.example @{SAMPLE_NPUB}](https://evil.example)\n\
             [https://trusted.example](nostr:{SAMPLE_NPROFILE})\n\
             <https://example.com/{SAMPLE_NPUB}>\n\n\
             [r1]: nostr:{SAMPLE_NPROFILE}\n\
             [nostr:{SAMPLE_NPROFILE}]: https://example.com\n\
             [{SAMPLE_NPUB}]: https://example.com\n"
        ),
        // Code blocks, math blocks, escapes, entities, sensitive keys
        format!(
            "```\n@{SAMPLE_NPUB}\nnostr:{SAMPLE_NPROFILE}\n```\n\n\
             $$\n@{SAMPLE_NPUB}\n$$\n\n\
                 @{SAMPLE_NPUB}\n\n\
             \\@{SAMPLE_NPUB} &#64;{SAMPLE_NPUB} {SAMPLE_NSEC} nostr:{SAMPLE_NSEC} @{SAMPLE_NPUB}\n"
        ),
        // Top-level emphasis around mentions + unmatched brackets
        format!(
            "**bold @{SAMPLE_NPUB} *and* ~~nostr:{SAMPLE_NPROFILE}~~** [unclosed @{SAMPLE_NPUB}\n"
        ),
    ];

    for case in &cases {
        assert_visitor_matches_parse(case);
    }
}
