//! Seam 5 fuzz target: the Markdown parse every received chat message gets.
//!
//! The input bytes are the message plaintext. They go through
//! `TimelineMessageRecordFfi::from` for a received kind-9 record, the
//! conversion the bindings run for every timeline row: the FFI input cap, the
//! native `marmot-markdown` parse, and both AST conversions.
//!
//! The native parser reports a failed bounds check or assertion with a
//! hardware trap, not a Rust panic, so a parser crash ends the worker process
//! and the runner records the in-flight input as `worker_aborted`.

use marmot_app::{TimelineMessageRecord, TimelineReactionSummary};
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
