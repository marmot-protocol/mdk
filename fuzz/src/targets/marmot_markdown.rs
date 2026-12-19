//! Seam 5 fuzz target: the Markdown parse every received chat message gets.
//!
//! The input bytes are the message plaintext. They go through
//! `TimelineMessageRecordFfi::from` for a received kind-9 record, the
//! conversion the bindings run for every timeline row: the FFI input cap, the
//! pure-Rust `marmot-markdown` parse, and both AST conversions, plus parity
//! verification between `marmot_markdown::for_each_inline_nostr_entity` and
//! walking `marmot_markdown::parse`.

use marmot_app::{TimelineMessageRecord, TimelineReactionSummary};
use marmot_markdown::{Block, Inline, NostrHrp};
use marmot_uniffi::conversions::TimelineMessageRecordFfi;

use crate::MAX_INPUT_BYTES;

/// Mirrors `marmot-uniffi`'s private FFI Markdown cap, so the target can tell
/// when the conversion should have truncated.
const FFI_MARKDOWN_INPUT_CAP: usize = 65_519;

/// Stack size for the parsing thread. Hosts call the synchronous
/// `parse_markdown` export on their own threads, and Apple's secondary and
/// Swift-concurrency threads default to 512 KiB. The deepest document the
/// parser emits (96 block levels holding 96 inline levels) needs about 83 KiB
/// optimized but about 535 KiB unoptimized, so debug builds, which the nightly
/// runs, get four times the host stack.
const HOST_THREAD_STACK_BYTES: usize = if cfg!(debug_assertions) {
    2 * 1024 * 1024
} else {
    512 * 1024
};

/// Programmatic synthetic seeds for deeply nested containers and long
/// delimiter runs, kept out of git to avoid checking in 2,500+ lines of
/// synthetic repetition while replaying and fuzzing the exact same bytes.
#[must_use]
pub fn synthetic_seeds() -> Vec<Vec<u8>> {
    vec![deep_nesting_seed(), delimiter_runs_seed()]
}

fn deep_nesting_seed() -> Vec<u8> {
    let mut out = String::with_capacity(62_000);
    out.push_str(&">".repeat(200));
    out.push_str(" quoted\n\n");
    for i in 0..150 {
        out.push_str(&" ".repeat(i * 2));
        out.push_str("- level\n");
    }
    out.push('\n');
    for i in 0..120 {
        out.push_str(&" ".repeat(i * 3));
        out.push_str("1. item\n");
    }
    out.push('\n');
    out.push_str(&"*".repeat(150));
    out.push_str("emph");
    out.push_str(&"*".repeat(150));
    out.push_str("\n\n");
    out.push_str(&"[".repeat(300));
    out.push_str("link");
    out.push_str(&"](https://deep.example/)".repeat(300));
    out.push_str("\n\n");
    out.push_str(&"![".repeat(120));
    out.push_str("img");
    out.push_str(&"](https://deep.example/i)".repeat(120));
    out.push_str("\n\n");
    out.push_str(&"<details>\n<summary>s</summary>\n".repeat(80));
    out.push_str("body\n");
    out.push_str(&"</details>\n".repeat(80));
    out.push('\n');
    out.push_str(&"> - > 1. > * ".repeat(60));
    out.push_str("mixed\n\n");
    out.push_str(&"**_~~`".repeat(100));
    out.push_str("x\n");
    out.into_bytes()
}

fn delimiter_runs_seed() -> Vec<u8> {
    let mut out = String::with_capacity(45_000);
    out.push_str(&"*".repeat(4_000));
    out.push_str("\n\n");
    out.push_str(&"_".repeat(3_000));
    out.push_str("\n\n");
    out.push_str(&"`".repeat(2_000));
    out.push_str("\n\n");
    out.push_str(&"~".repeat(2_000));
    out.push_str("\n\n");
    out.push_str(&"[".repeat(2_000));
    out.push_str(&"]".repeat(2_000));
    out.push_str("\n\n");
    out.push_str(&"](".repeat(1_500));
    out.push_str("\n\n");
    out.push_str(&"<".repeat(1_500));
    out.push_str(&">".repeat(1_500));
    out.push_str("\n\n");
    out.push_str(&"\\".repeat(2_000));
    out.push_str("\n\n");
    out.push_str(&"*a ".repeat(1_500));
    out.push_str("\n\n");
    out.push_str(&"a_".repeat(1_500));
    out.push_str("\n\n");
    out.push_str(&"**a*".repeat(1_000));
    out.push_str("\n\n");
    out.push_str(&"$".repeat(1_000));
    out.push_str("\n\n");
    out.push_str(&"|".repeat(1_000));
    out.push('\n');
    out.push_str(&"|-".repeat(500));
    out.push_str("|\n\n");
    out.push_str(&"&amp;".repeat(500));
    out.push_str(&"&#".repeat(500));
    out.push('\n');
    out.push_str(&"\n".repeat(2_001));
    out.push_str(&"#".repeat(1_000));
    out.push_str(" heading\n");
    out.into_bytes()
}

/// Bounded entrypoint for Seam 5 (`marmot-markdown` through the bindings).
pub fn fuzz_marmot_markdown(raw: &[u8]) {
    let plaintext = String::from_utf8_lossy(&raw[..raw.len().min(MAX_INPUT_BYTES)]).into_owned();
    std::thread::scope(|scope| {
        let parse = std::thread::Builder::new()
            .stack_size(HOST_THREAD_STACK_BYTES)
            .spawn_scoped(scope, || parse_received_chat_message(plaintext))
            .expect("spawn Markdown parse thread");
        if let Err(payload) = parse.join() {
            std::panic::resume_unwind(payload);
        }
    });
}

fn parse_received_chat_message(plaintext: String) {
    assert_nostr_visitor_matches_parse(&plaintext);
    let over_cap = plaintext.len() > FFI_MARKDOWN_INPUT_CAP;
    let document = TimelineMessageRecordFfi::from(received_chat_record(plaintext)).content_tokens;
    assert_eq!(
        document.truncated, over_cap,
        "truncated must flag exactly the inputs over the FFI cap"
    );
    assert_eq!(
        document.blocks.len(),
        document.blank_lines_before.len(),
        "every block carries its blank-line gap"
    );
}

fn assert_nostr_visitor_matches_parse(plaintext: &str) {
    let doc = marmot_markdown::parse(plaintext);
    let mut expected = Vec::new();
    collect_nostr_blocks(&doc.blocks, &mut expected);
    let mut actual = Vec::new();
    marmot_markdown::for_each_inline_nostr_entity(plaintext, |hrp, bech32| {
        actual.push((hrp, bech32.to_owned()));
    });
    assert_eq!(
        actual, expected,
        "for_each_inline_nostr_entity must match parse AST walk"
    );
}

fn collect_nostr_blocks(blocks: &[Block], out: &mut Vec<(NostrHrp, String)>) {
    for block in blocks {
        match block {
            Block::Paragraph { inlines } | Block::Heading { inlines, .. } => {
                collect_nostr_inlines(inlines, out);
            }
            Block::BlockQuote { blocks, .. } => collect_nostr_blocks(blocks, out),
            Block::List { items, .. } => {
                for item in items {
                    collect_nostr_blocks(&item.blocks, out);
                }
            }
            Block::Table { header, rows, .. } => {
                for cell in header {
                    collect_nostr_inlines(&cell.inlines, out);
                }
                for row in rows {
                    for cell in row {
                        collect_nostr_inlines(&cell.inlines, out);
                    }
                }
            }
            Block::Details { summary, body, .. } => {
                collect_nostr_inlines(summary, out);
                collect_nostr_blocks(body, out);
            }
            Block::ThematicBreak | Block::CodeBlock { .. } | Block::MathBlock { .. } => {}
        }
    }
}

fn collect_nostr_inlines(inlines: &[Inline], out: &mut Vec<(NostrHrp, String)>) {
    for inline in inlines {
        match inline {
            Inline::NostrMention(entity) | Inline::NostrUri(entity) => {
                out.push((entity.hrp, entity.bech32.clone()));
            }
            Inline::Emph(children)
            | Inline::Strong(children)
            | Inline::Strikethrough(children)
            | Inline::Link { children, .. }
            | Inline::Image { alt: children, .. } => collect_nostr_inlines(children, out),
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

fn received_chat_record(plaintext: String) -> TimelineMessageRecord {
    TimelineMessageRecord {
        client_token: None,
        has_reports: false,
        group_system: None,
        poll: None,
        message_id_hex: "cc".repeat(32),
        source_message_id_hex: None,
        source_epoch: Some(1),
        retention_seconds: None,
        retention_expires_at: None,
        direction: "received".to_owned(),
        group_id_hex: "dd".repeat(16),
        sender: "ee".repeat(32),
        plaintext,
        kind: 9,
        tags: Vec::new(),
        timeline_at: 1_700_000_000,
        received_at: 1_700_000_001,
        reply_to_message_id_hex: None,
        reply_preview: None,
        thread: None,
        media: None,
        reactions: TimelineReactionSummary::default(),
        edit: None,
        deleted: false,
        deletion_source: Default::default(),
        deleted_by_message_id_hex: None,
        invalidation_status: None,
        recipient_confirmed: false,
        imported_from: None,
        history_import_provenance: None,
        agent_item: None,
        agent_item_first_event_missing: false,
        timeline_order_seq: 0,
        lineage_hop_index: 0,
    }
}
