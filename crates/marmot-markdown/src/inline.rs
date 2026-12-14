//! Pass 2: byte-oriented inline tokenizer, emphasis/link resolver, and zero-AST
//! Nostr entity scanner.
//!
//! Uses compact `u32`/`i32` indexed `Copy` structs (`WorkItem`: 12 bytes,
//! `ArenaNode`: 24 bytes, `Delim`: 24 bytes) with reusable `InlineScratch`
//! buffers, O(1) bracket depth tracking, 4x unrolled literal scanning, and a
//! `b'1'` + `b'n'` per-block prefilter for zero-AST Nostr entity extraction.

use std::borrow::Cow;

use crate::ast::{
    AutolinkKind, Block, Document, Inline, ListItem, NostrEntity, NostrHrp, TableCell,
    TimestampStyle,
};
use crate::block::{LinkRef, RawBlock, RawDoc, RefMap, parse_link_destination, parse_link_title};
use crate::details::RunLenMap;
use crate::entities::decode_entity;
use crate::nostr::{
    bech32_checksum_ok, classify_autolink_destination, classify_bech32, classify_link_destination,
};
use crate::tables::{
    INLINE_SPECIAL, SP_ALWAYS, SP_BANG, SP_BARE_START, SP_NONE, SP_NOSTR_N, is_alnum, is_alpha,
    is_ascii_punct, is_bare_trail_punct, is_email_local, is_inline_ws, left_boundary_ok,
    skip_ws_and_one_newline, with_normalized_label,
};

const MAX_INLINE_NESTING_DEPTH: usize = 96;

/// Compact 12-byte `Copy` working item.
#[derive(Clone, Copy)]
enum WorkItem {
    Empty,
    Source(u32, u32),
    Decoded(u32, u32),
    Ready(u32, u8),
    NostrSpan(NostrHrp, u32, u32),
    NostrGroup(u32, u8),
}

impl WorkItem {
    #[inline(always)]
    fn is_text_span(self) -> bool {
        matches!(self, Self::Source(_, _) | Self::Decoded(_, _))
    }

    #[inline(always)]
    fn text_len(self) -> usize {
        match self {
            Self::Source(s, e) | Self::Decoded(s, e) => (e - s) as usize,
            _ => 0,
        }
    }

    #[inline(always)]
    fn as_text<'a>(self, raw: &'a str, decoded: &'a [u8]) -> &'a str {
        match self {
            Self::Source(s, e) => &raw[s as usize..e as usize],
            Self::Decoded(s, e) => {
                std::str::from_utf8(&decoded[s as usize..e as usize]).unwrap_or("")
            }
            _ => "",
        }
    }

    #[inline(always)]
    fn trim_end(self, n: u32) -> Self {
        match self {
            Self::Source(s, e) => Self::Source(s, e - n),
            Self::Decoded(s, e) => Self::Decoded(s, e - n),
            other => other,
        }
    }

    #[inline(always)]
    fn trim_start(self, n: u32) -> Self {
        match self {
            Self::Source(s, e) => Self::Source(s + n, e),
            Self::Decoded(s, e) => Self::Decoded(s + n, e),
            other => other,
        }
    }

    #[inline(always)]
    fn nested_depth(self) -> u8 {
        match self {
            Self::Ready(_, d) | Self::NostrGroup(_, d) => d,
            _ => 0,
        }
    }
}

/// Compact 24-byte `Copy` delimiter entry.
#[derive(Clone, Copy)]
struct Delim {
    out_pos: u32,
    input_pos: u32,
    orig_len: u32,
    len: u32,
    prev_bracket: i32,
    kind: u8,
    active: bool,
    can_open: bool,
    can_close: bool,
}

/// Compact 24-byte `Copy` doubly-linked arena node.
#[derive(Clone, Copy)]
struct ArenaNode {
    item: WorkItem,
    prev: i32,
    next: i32,
    alive: bool,
}

struct PendingText {
    start: usize,
    mark: usize,
    decoding: bool,
}

/// Reusable scratch buffers shared across all blocks, table cells, and
/// summaries within a single parse call.
#[derive(Default)]
pub(crate) struct InlineScratch {
    out: Vec<WorkItem>,
    ready: Vec<Option<Inline>>,
    nostr_groups: Vec<Vec<WorkItem>>,
    nodes: Vec<ArenaNode>,
    decoded: Vec<u8>,
    delims: Vec<Delim>,
    prev: Vec<i32>,
    next: Vec<i32>,
    positions: Vec<i32>,
    bt_pairs: Vec<(u32, u32)>,
}

impl InlineScratch {
    #[inline]
    fn push_ready(&mut self, inline: Inline, depth: u8) -> WorkItem {
        let idx = self.ready.len() as u32;
        self.ready.push(Some(inline));
        WorkItem::Ready(idx, depth)
    }

    fn build_backtick_index(&mut self, bytes: &[u8], first_bt: usize) {
        self.bt_pairs.clear();
        let mut next_code = RunLenMap::default();
        let mut k = bytes.len();
        while k > first_bt {
            k -= 1;
            if bytes[k] != b'`' {
                continue;
            }
            let end = k + 1;
            while k > first_bt && bytes[k - 1] == b'`' {
                k -= 1;
            }
            let start = k;
            let n = end - start;
            if n > 1
                && let Some(next) = next_code.get(n - 1)
            {
                self.bt_pairs.push(((start + 1) as u32, next as u32));
            }
            if let Some(next) = next_code.get(n) {
                self.bt_pairs.push((start as u32, next as u32));
            }
            next_code.set(n, start);
        }
        self.bt_pairs.reverse();
    }
}

pub(crate) fn materialize_doc(raw: RawDoc<'_>, refs: &RefMap) -> Document {
    let mut scratch = InlineScratch::default();
    let blocks = materialize_blocks(raw.blocks, &raw.text_buf, refs, &mut scratch);
    Document {
        blocks,
        blank_lines_before: raw.blank_lines_before,
    }
}

fn materialize_blocks(
    raw_blocks: Vec<RawBlock<'_>>,
    text_buf: &str,
    refs: &RefMap,
    scratch: &mut InlineScratch,
) -> Vec<Block> {
    let mut out = Vec::with_capacity(raw_blocks.len());
    for block in raw_blocks {
        out.push(match block {
            RawBlock::Paragraph(text) => Block::Paragraph {
                inlines: tokenize_to_inlines(text.as_str(text_buf), refs, scratch),
            },
            RawBlock::Heading { level, text } => Block::Heading {
                level,
                inlines: tokenize_to_inlines(text.as_str(text_buf), refs, scratch),
            },
            RawBlock::ThematicBreak => Block::ThematicBreak,
            RawBlock::CodeBlock {
                kind,
                info,
                content,
            } => Block::CodeBlock {
                kind,
                info: info.as_str(text_buf).to_owned(),
                content,
            },
            RawBlock::BlockQuote {
                blocks,
                blank_lines_before,
            } => Block::BlockQuote {
                blocks: materialize_blocks(blocks, text_buf, refs, scratch),
                blank_lines_before,
            },
            RawBlock::List { kind, tight, items } => Block::List {
                kind,
                tight,
                items: items
                    .into_iter()
                    .map(|item| ListItem {
                        blocks: materialize_blocks(item.blocks, text_buf, refs, scratch),
                        blank_lines_before: item.blank_lines_before,
                        checked: item.checked,
                    })
                    .collect(),
            },
            RawBlock::Table {
                alignments,
                header,
                cells,
            } => {
                let cols = header.len();
                let header = header
                    .into_iter()
                    .map(|cell| TableCell {
                        inlines: tokenize_to_inlines(cell.as_str(text_buf), refs, scratch),
                    })
                    .collect();
                let num_rows = cells.len().checked_div(cols).unwrap_or(0);
                let mut rows = Vec::with_capacity(num_rows);
                if cols > 0 {
                    for chunk in cells.chunks_exact(cols) {
                        let mut row = Vec::with_capacity(cols);
                        for &cell in chunk {
                            row.push(TableCell {
                                inlines: tokenize_to_inlines(cell.as_str(text_buf), refs, scratch),
                            });
                        }
                        rows.push(row);
                    }
                }
                Block::Table {
                    alignments,
                    header,
                    rows,
                }
            }
            RawBlock::MathBlock(content) => Block::MathBlock { content },
            RawBlock::Details {
                summary,
                open,
                body,
                blank_lines_before,
            } => Block::Details {
                summary: match summary {
                    Some(s) if !s.is_empty() => {
                        tokenize_to_inlines(s.as_str(text_buf), refs, scratch)
                    }
                    _ => Vec::new(),
                },
                open,
                body: materialize_blocks(body, text_buf, refs, scratch),
                blank_lines_before,
            },
        });
    }
    out
}

/// Visit every inline `NostrMention` / `NostrUri` in exact AST traversal order
/// without allocating `Block` or `Inline` trees.
pub(crate) fn visit_doc_nostr_entities<F: FnMut(NostrHrp, &str)>(
    raw: &RawDoc<'_>,
    refs: &RefMap,
    visitor: &mut F,
) {
    let mut scratch = InlineScratch::default();
    visit_blocks_nostr_entities(&raw.blocks, &raw.text_buf, refs, &mut scratch, visitor);
}

fn visit_blocks_nostr_entities<F: FnMut(NostrHrp, &str)>(
    blocks: &[RawBlock<'_>],
    text_buf: &str,
    refs: &RefMap,
    scratch: &mut InlineScratch,
    visitor: &mut F,
) {
    for block in blocks {
        match block {
            RawBlock::Paragraph(text) | RawBlock::Heading { text, .. } => {
                scan_inlines_nostr_entities(text.as_str(text_buf), refs, scratch, visitor);
            }
            RawBlock::BlockQuote { blocks, .. } => {
                visit_blocks_nostr_entities(blocks, text_buf, refs, scratch, visitor);
            }
            RawBlock::List { items, .. } => {
                for item in items {
                    visit_blocks_nostr_entities(&item.blocks, text_buf, refs, scratch, visitor);
                }
            }
            RawBlock::Table { header, cells, .. } => {
                for &cell in header {
                    scan_inlines_nostr_entities(cell.as_str(text_buf), refs, scratch, visitor);
                }
                for &cell in cells {
                    scan_inlines_nostr_entities(cell.as_str(text_buf), refs, scratch, visitor);
                }
            }
            RawBlock::Details { summary, body, .. } => {
                if let Some(s) = summary
                    && !s.is_empty()
                {
                    scan_inlines_nostr_entities(s.as_str(text_buf), refs, scratch, visitor);
                }
                visit_blocks_nostr_entities(body, text_buf, refs, scratch, visitor);
            }
            RawBlock::ThematicBreak | RawBlock::CodeBlock { .. } | RawBlock::MathBlock(_) => {}
        }
    }
}

fn scan_inlines_nostr_entities<F: FnMut(NostrHrp, &str)>(
    raw: &str,
    refs: &RefMap,
    scratch: &mut InlineScratch,
    visitor: &mut F,
) {
    let bytes = raw.as_bytes();
    // Every valid NIP-19 entity is >= 11 bytes (`npub1` + 6 checksum bytes) and
    // must contain literal `'1'` and `'n'` in raw source (entities/escapes do not
    // re-tokenize into Nostr references).
    if bytes.len() < 11 || !bytes.contains(&b'1') || !bytes.contains(&b'n') {
        return;
    }
    let literal_end = inline_literal_end(bytes, 0);
    if literal_end == bytes.len() {
        return;
    }
    tokenize_core::<true>(raw, literal_end, refs, scratch);
    emit_work_nostr_entities(&scratch.out, &scratch.nostr_groups, raw, visitor);
    scratch.out.clear();
    scratch.nostr_groups.clear();
}

fn emit_work_nostr_entities<F: FnMut(NostrHrp, &str)>(
    items: &[WorkItem],
    groups: &[Vec<WorkItem>],
    raw: &str,
    visitor: &mut F,
) {
    for &item in items {
        match item {
            WorkItem::NostrSpan(hrp, s, e) => visitor(hrp, &raw[s as usize..e as usize]),
            WorkItem::NostrGroup(idx, _) => {
                emit_work_nostr_entities(&groups[idx as usize], groups, raw, visitor);
            }
            _ => {}
        }
    }
}

fn tokenize_to_inlines(raw: &str, refs: &RefMap, scratch: &mut InlineScratch) -> Vec<Inline> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return Vec::new();
    }
    let literal_end = inline_literal_end(bytes, 0);
    if literal_end == bytes.len() {
        return vec![Inline::Text(raw.to_owned())];
    }
    tokenize_core::<false>(raw, literal_end, refs, scratch);
    let result = materialize_slice(&scratch.out, &mut scratch.ready, raw, &scratch.decoded);
    scratch.out.clear();
    scratch.ready.clear();
    result
}

/// Materialize a flat slice of `WorkItem`s into a coalesced `Vec<Inline>`,
/// pre-sizing merged text runs in one exact allocation.
fn materialize_slice(
    items: &[WorkItem],
    ready: &mut [Option<Inline>],
    raw: &str,
    decoded: &[u8],
) -> Vec<Inline> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(items.len());
    let mut i = 0usize;
    while i < items.len() {
        let item = items[i];
        if item.is_text_span() {
            let mut j = i + 1;
            if j < items.len() && items[j].is_text_span() {
                let mut total = item.text_len();
                while j < items.len() && items[j].is_text_span() {
                    total += items[j].text_len();
                    j += 1;
                }
                let mut buf = String::with_capacity(total);
                for &span in &items[i..j] {
                    buf.push_str(span.as_text(raw, decoded));
                }
                out.push(Inline::Text(buf));
            } else {
                out.push(Inline::Text(item.as_text(raw, decoded).to_owned()));
            }
            i = j;
        } else {
            if let WorkItem::Ready(idx, _) = item
                && let Some(inline) = ready[idx as usize].take()
            {
                out.push(inline);
            }
            i += 1;
        }
    }
    out
}

#[inline]
fn decode_append(
    raw: &[u8],
    decoded: &mut Vec<u8>,
    pending: &mut PendingText,
    at: usize,
    end: usize,
    value: &[u8],
) {
    if !pending.decoding {
        pending.mark = decoded.len();
        pending.decoding = true;
    }
    decoded.extend_from_slice(&raw[pending.start..at]);
    decoded.extend_from_slice(value);
    pending.start = end;
}

#[inline]
fn flush_text<const NOSTR_ONLY: bool>(
    raw: &[u8],
    decoded: &mut Vec<u8>,
    out: &mut Vec<WorkItem>,
    pending: &mut PendingText,
    end: usize,
) {
    if NOSTR_ONLY {
        pending.decoding = false;
        pending.start = end;
        return;
    }
    if pending.decoding {
        decoded.extend_from_slice(&raw[pending.start..end]);
        if decoded.len() > pending.mark {
            out.push(WorkItem::Decoded(pending.mark as u32, decoded.len() as u32));
        }
        pending.decoding = false;
    } else if pending.start < end {
        out.push(WorkItem::Source(pending.start as u32, end as u32));
    }
    pending.start = end;
}

fn tokenize_core<const NOSTR_ONLY: bool>(
    raw: &str,
    literal_end: usize,
    refs: &RefMap,
    scratch: &mut InlineScratch,
) {
    let bytes = raw.as_bytes();
    assert!(
        bytes.len() <= i32::MAX as usize,
        "marmot-markdown inline input exceeds i32::MAX bytes"
    );
    scratch.out.clear();
    scratch.ready.clear();
    scratch.nostr_groups.clear();
    scratch.decoded.clear();
    scratch.delims.clear();

    let mut pending = PendingText {
        start: 0,
        mark: 0,
        decoding: false,
    };
    let mut last_bracket: i32 = -1;
    let mut brackets: usize = 0;

    let mut bt_indexed = false;
    let mut bt_cursor = 0usize;
    let mut math_exhausted = false;

    let mut i = literal_end;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b'\\' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    flush_text::<NOSTR_ONLY>(
                        bytes,
                        &mut scratch.decoded,
                        &mut scratch.out,
                        &mut pending,
                        i,
                    );
                    if !NOSTR_ONLY {
                        let w = scratch.push_ready(Inline::HardBreak, 0);
                        scratch.out.push(w);
                    }
                    i += 2;
                    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                        i += 1;
                    }
                    pending.start = i;
                    continue;
                }
                if i + 1 < bytes.len() && is_ascii_punct(bytes[i + 1]) {
                    if !NOSTR_ONLY {
                        decode_append(
                            bytes,
                            &mut scratch.decoded,
                            &mut pending,
                            i,
                            i + 2,
                            &bytes[i + 1..i + 2],
                        );
                    } else {
                        pending.start = i + 2;
                    }
                    i += 2;
                    continue;
                }
                i += 1;
            }
            b'`' => {
                if !bt_indexed {
                    scratch.build_backtick_index(bytes, i);
                    bt_indexed = true;
                    bt_cursor = 0;
                }
                let end = run_end(bytes, i, b'`');
                let target = i as u32;
                while bt_cursor < scratch.bt_pairs.len() && scratch.bt_pairs[bt_cursor].0 < target {
                    bt_cursor += 1;
                }
                if bt_cursor < scratch.bt_pairs.len() && scratch.bt_pairs[bt_cursor].0 == target {
                    let close = scratch.bt_pairs[bt_cursor].1 as usize;
                    flush_text::<NOSTR_ONLY>(
                        bytes,
                        &mut scratch.decoded,
                        &mut scratch.out,
                        &mut pending,
                        i,
                    );
                    if !NOSTR_ONLY {
                        let code = inline_code_norm(&raw[end..close]).into_owned();
                        let w = scratch.push_ready(Inline::Code(code), 0);
                        scratch.out.push(w);
                    }
                    i = close + (end - i);
                    pending.start = i;
                } else {
                    i = end;
                }
            }
            b'$' => {
                if !math_exhausted {
                    match inline_math(raw, i) {
                        MathScan::Found(text, end) => {
                            flush_text::<NOSTR_ONLY>(
                                bytes,
                                &mut scratch.decoded,
                                &mut scratch.out,
                                &mut pending,
                                i,
                            );
                            if !NOSTR_ONLY {
                                let w = scratch.push_ready(Inline::Math(text.to_owned()), 0);
                                scratch.out.push(w);
                            }
                            i = end;
                            pending.start = i;
                            continue;
                        }
                        MathScan::Exhausted => math_exhausted = true,
                        MathScan::None => {}
                    }
                }
                i += 1;
            }
            b'&' => {
                if let Some((decoded_ent, end)) = decode_entity(bytes, i) {
                    if !NOSTR_ONLY {
                        decode_append(
                            bytes,
                            &mut scratch.decoded,
                            &mut pending,
                            i,
                            end,
                            decoded_ent.as_bytes(),
                        );
                    } else {
                        pending.start = end;
                    }
                    i = end;
                } else {
                    i += 1;
                }
            }
            b'[' | b'!' => {
                let image = c == b'!' && i + 1 < bytes.len() && bytes[i + 1] == b'[';
                if c == b'!' && !image {
                    i += 1;
                    continue;
                }
                let width = if image { 2 } else { 1 };
                if brackets < MAX_INLINE_NESTING_DEPTH {
                    flush_text::<NOSTR_ONLY>(
                        bytes,
                        &mut scratch.decoded,
                        &mut scratch.out,
                        &mut pending,
                        i,
                    );
                    let pos = scratch.out.len() as u32;
                    scratch
                        .out
                        .push(WorkItem::Source(i as u32, (i + width) as u32));
                    scratch.delims.push(Delim {
                        out_pos: pos,
                        input_pos: (i + width - 1) as u32,
                        orig_len: 0,
                        len: 0,
                        prev_bracket: last_bracket,
                        kind: c,
                        active: true,
                        can_open: false,
                        can_close: false,
                    });
                    last_bracket = (scratch.delims.len() - 1) as i32;
                    brackets += 1;
                    pending.start = i + width;
                }
                i += width;
            }
            b'*' | b'_' | b'~' => {
                let end = run_end(bytes, i, c);
                if NOSTR_ONLY && brackets == 0 {
                    i = end;
                    continue;
                }
                flush_text::<NOSTR_ONLY>(
                    bytes,
                    &mut scratch.decoded,
                    &mut scratch.out,
                    &mut pending,
                    i,
                );
                let (can_open, can_close) = inline_flank(bytes, i, end, c);
                let run_len = (end - i) as u32;
                scratch.delims.push(Delim {
                    out_pos: scratch.out.len() as u32,
                    input_pos: i as u32,
                    orig_len: run_len,
                    len: run_len,
                    prev_bracket: -1,
                    kind: c,
                    active: true,
                    can_open,
                    can_close,
                });
                scratch.out.push(WorkItem::Source(i as u32, end as u32));
                i = end;
                pending.start = i;
            }
            b']' => {
                flush_text::<NOSTR_ONLY>(
                    bytes,
                    &mut scratch.decoded,
                    &mut scratch.out,
                    &mut pending,
                    i,
                );
                if let Some(end) = inline_close::<NOSTR_ONLY>(
                    raw,
                    i,
                    scratch,
                    &mut last_bracket,
                    &mut brackets,
                    refs,
                ) {
                    i = end;
                    pending.start = i;
                } else {
                    i += 1;
                }
            }
            b'<' => {
                if let Some((inline_opt, end)) = inline_angle::<NOSTR_ONLY>(raw, i) {
                    flush_text::<NOSTR_ONLY>(
                        bytes,
                        &mut scratch.decoded,
                        &mut scratch.out,
                        &mut pending,
                        i,
                    );
                    if let Some(inline) = inline_opt {
                        let w = scratch.push_ready(inline, 0);
                        scratch.out.push(w);
                    }
                    i = end;
                    pending.start = i;
                } else {
                    i += 1;
                }
            }
            b'@' | b'n' => {
                if let Some((hrp, start, end, is_uri)) = inline_nostr(bytes, i) {
                    flush_text::<NOSTR_ONLY>(
                        bytes,
                        &mut scratch.decoded,
                        &mut scratch.out,
                        &mut pending,
                        i,
                    );
                    if NOSTR_ONLY {
                        scratch
                            .out
                            .push(WorkItem::NostrSpan(hrp, start as u32, end as u32));
                    } else {
                        let entity = NostrEntity {
                            hrp,
                            bech32: raw[start..end].to_owned(),
                        };
                        let inline = if is_uri {
                            Inline::NostrUri(entity)
                        } else {
                            Inline::NostrMention(entity)
                        };
                        let w = scratch.push_ready(inline, 0);
                        scratch.out.push(w);
                    }
                    i = end;
                    pending.start = i;
                } else {
                    i += 1;
                }
            }
            b'h' | b'm' | b't' | b'w' => {
                if let Some((url, kind, end)) = inline_bare(raw, i) {
                    flush_text::<NOSTR_ONLY>(
                        bytes,
                        &mut scratch.decoded,
                        &mut scratch.out,
                        &mut pending,
                        i,
                    );
                    if !NOSTR_ONLY {
                        let classification = classify_autolink_destination(url, kind);
                        let w = scratch.push_ready(
                            Inline::Autolink {
                                url: url.to_owned(),
                                kind,
                                classification,
                            },
                            0,
                        );
                        scratch.out.push(w);
                    }
                    i = end;
                    pending.start = i;
                } else {
                    i += 1;
                }
            }
            b'\n' => {
                if NOSTR_ONLY {
                    i += 1;
                    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                        i += 1;
                    }
                    pending.start = i;
                    continue;
                }
                let mut trailing = 0usize;
                let mut end = i;
                if pending.decoding {
                    scratch.decoded.extend_from_slice(&bytes[pending.start..i]);
                    pending.start = i;
                    let mut p = scratch.decoded.len();
                    while p > pending.mark && scratch.decoded[p - 1] == b' ' {
                        trailing += 1;
                        p -= 1;
                    }
                    while scratch.decoded.len() > pending.mark
                        && matches!(scratch.decoded.last(), Some(b' ' | b'\t'))
                    {
                        scratch.decoded.pop();
                    }
                } else {
                    let mut p = i;
                    while p > pending.start && bytes[p - 1] == b' ' {
                        trailing += 1;
                        p -= 1;
                    }
                    while end > pending.start && (bytes[end - 1] == b' ' || bytes[end - 1] == b'\t')
                    {
                        end -= 1;
                    }
                }
                flush_text::<NOSTR_ONLY>(
                    bytes,
                    &mut scratch.decoded,
                    &mut scratch.out,
                    &mut pending,
                    end,
                );
                let w = scratch.push_ready(
                    if trailing >= 2 {
                        Inline::HardBreak
                    } else {
                        Inline::SoftBreak
                    },
                    0,
                );
                scratch.out.push(w);
                i += 1;
                while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                    i += 1;
                }
                pending.start = i;
            }
            _ => {
                i = inline_literal_end(bytes, i + 1);
            }
        }
    }

    flush_text::<NOSTR_ONLY>(
        bytes,
        &mut scratch.decoded,
        &mut scratch.out,
        &mut pending,
        bytes.len(),
    );
    if !NOSTR_ONLY {
        inline_emphasis::<false>(raw, scratch, 0);
    }
}

#[inline(always)]
fn run_end(bytes: &[u8], mut i: usize, ch: u8) -> usize {
    while i < bytes.len() && bytes[i] == ch {
        i += 1;
    }
    i
}

#[inline]
fn inline_flank(s: &[u8], i: usize, end: usize, ch: u8) -> (bool, bool) {
    let (pw, pp) = if i == 0 {
        (true, false)
    } else {
        let prev = s[i - 1];
        (is_inline_ws(prev), is_ascii_punct(prev))
    };
    let (nw, np) = if end == s.len() {
        (true, false)
    } else {
        let next = s[end];
        (is_inline_ws(next), is_ascii_punct(next))
    };
    let left = !nw && (!np || pw || pp);
    let right = !pw && (!pp || nw || np);
    if ch == b'_' {
        (left && (!right || pp), right && (!left || np))
    } else {
        (left, right)
    }
}

fn inline_code_norm(s: &str) -> Cow<'_, str> {
    let b = s.as_bytes();
    let r: Cow<'_, str> = if b.contains(&b'\n') {
        let mut buf = Vec::with_capacity(b.len());
        let mut nl = false;
        for &c in b {
            if c == b'\n' {
                if !nl {
                    buf.push(b' ');
                }
                nl = true;
            } else {
                buf.push(c);
                nl = false;
            }
        }
        Cow::Owned(String::from_utf8(buf).unwrap_or_else(|_| s.to_owned()))
    } else {
        Cow::Borrowed(s)
    };
    let rb = r.as_bytes();
    if rb.len() >= 2 && rb[0] == b' ' && rb[rb.len() - 1] == b' ' && rb.iter().any(|&c| c != b' ') {
        match r {
            Cow::Borrowed(slice) => Cow::Borrowed(&slice[1..slice.len() - 1]),
            Cow::Owned(mut owned) => {
                owned.pop();
                owned.remove(0);
                Cow::Owned(owned)
            }
        }
    } else {
        r
    }
}

enum MathScan<'a> {
    Found(&'a str, usize),
    None,
    Exhausted,
}

fn inline_math(s: &str, i: usize) -> MathScan<'_> {
    let b = s.as_bytes();
    if i + 1 >= b.len() || matches!(b[i + 1], b'$' | b' ' | b'\t' | b'\n') {
        return MathScan::None;
    }
    let mut k = i + 1;
    while k < b.len() {
        if b[k] == b'\\' && k + 1 < b.len() {
            k += 2;
            continue;
        }
        if b[k] == b'$' {
            if k + 1 < b.len() && b[k + 1] == b'$' {
                k += 2;
                continue;
            }
            let p = b[k - 1];
            if p != b' ' && p != b'\t' && p != b'\n' {
                return MathScan::Found(&s[i + 1..k], k + 1);
            }
        }
        k += 1;
    }
    MathScan::Exhausted
}

/// 4x unrolled byte scan for the next inline special token.
#[inline]
fn inline_literal_end(bytes: &[u8], from: usize) -> usize {
    let mut i = from;
    let len = bytes.len();
    while i + 4 <= len {
        let c0 = INLINE_SPECIAL[usize::from(bytes[i])];
        let c1 = INLINE_SPECIAL[usize::from(bytes[i + 1])];
        let c2 = INLINE_SPECIAL[usize::from(bytes[i + 2])];
        let c3 = INLINE_SPECIAL[usize::from(bytes[i + 3])];
        if (c0 | c1 | c2 | c3) == SP_NONE {
            i += 4;
            continue;
        }
        for (off, cls) in [(0, c0), (1, c1), (2, c2), (3, c3)] {
            if cls != SP_NONE && special_triggers(bytes, i + off, cls) {
                return i + off;
            }
        }
        i += 4;
    }
    while i < len {
        let cls = INLINE_SPECIAL[usize::from(bytes[i])];
        if cls != SP_NONE && special_triggers(bytes, i, cls) {
            return i;
        }
        i += 1;
    }
    len
}

#[inline(always)]
fn special_triggers(bytes: &[u8], i: usize, cls: u8) -> bool {
    match cls {
        SP_ALWAYS => true,
        SP_BANG => bytes.get(i + 1) == Some(&b'['),
        SP_NOSTR_N if left_boundary_ok(bytes, i) => {
            let rest = &bytes[i..];
            if rest.len() >= 5 {
                match rest[1] {
                    b'o' => rest.starts_with(b"nostr:") || rest.starts_with(b"note1"),
                    b'p' => rest.starts_with(b"npub1"),
                    b'e' => rest.starts_with(b"nevent1"),
                    b'a' => rest.starts_with(b"naddr1"),
                    _ => false,
                }
            } else {
                false
            }
        }
        SP_BARE_START
            if left_boundary_ok(bytes, i) && inline_bare_prefix(&bytes[i..]).is_some() =>
        {
            true
        }
        _ => false,
    }
}

#[inline]
fn prev_bracket(ds: &[Delim], mut cursor: i32) -> i32 {
    while cursor >= 0 && (cursor as usize) < ds.len() {
        let d = ds[cursor as usize];
        if d.active && (d.kind == b'[' || d.kind == b'!') {
            return cursor;
        }
        cursor = d.prev_bracket;
    }
    -1
}

fn inline_label(s: &str) -> Cow<'_, str> {
    if s.len() > 999 {
        return Cow::Borrowed("");
    }
    let b = s.as_bytes();
    if !b.contains(&b'\\') {
        return Cow::Borrowed(s);
    }
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            i += 1;
        }
        out.push(b[i]);
        i += 1;
    }
    Cow::Owned(String::from_utf8(out).unwrap_or_else(|_| s.to_owned()))
}

struct InlineLinkDef<'a> {
    dest: Cow<'a, str>,
    title: Option<Cow<'a, str>>,
}

impl<'a> InlineLinkDef<'a> {
    fn from_ref(r: &'a LinkRef) -> Self {
        Self {
            dest: Cow::Borrowed(r.dest.as_str()),
            title: r.title.as_deref().map(Cow::Borrowed),
        }
    }
}

fn inline_suffix(s: &str, i: usize) -> Option<(InlineLinkDef<'_>, usize)> {
    let b = s.as_bytes();
    let mut j = skip_ws_and_one_newline(b, i + 1);
    let dest = if let Some((d, end)) = parse_link_destination(s, j) {
        j = end;
        d
    } else {
        Cow::Borrowed("")
    };
    j = skip_ws_and_one_newline(b, j);
    let mut title = None;
    if j < b.len()
        && matches!(b[j], b'"' | b'\'' | b'(')
        && let Some((t, te)) = parse_link_title(s, j)
    {
        title = Some(t);
        j = skip_ws_and_one_newline(b, te);
    }
    if j >= b.len() || b[j] != b')' {
        return None;
    }
    Some((InlineLinkDef { dest, title }, j + 1))
}

fn inline_ref_label(s: &str, i: usize) -> Option<(&str, usize)> {
    let b = s.as_bytes();
    let start = i + 1;
    let mut j = start;
    while j < b.len() && b[j] != b']' {
        if b[j] == b'\\' && j + 1 < b.len() {
            j += 2;
            continue;
        }
        if b[j] == b'[' {
            return None;
        }
        j += 1;
        if j - start > 999 {
            return None;
        }
    }
    if j >= b.len() {
        return None;
    }
    Some((&s[start..j], j + 1))
}

fn inline_close<const NOSTR_ONLY: bool>(
    s: &str,
    i: usize,
    scratch: &mut InlineScratch,
    last: &mut i32,
    count: &mut usize,
    refs: &RefMap,
) -> Option<usize> {
    let op = prev_bracket(&scratch.delims, *last);
    if op < 0 {
        return None;
    }
    *last = op;
    let op_idx = op as usize;
    let d = scratch.delims[op_idx];
    let bytes = s.as_bytes();

    let mut found: Option<(InlineLinkDef<'_>, usize)> = None;
    if i + 1 < bytes.len() && bytes[i + 1] == b'(' {
        found = inline_suffix(s, i + 1);
    }
    if found.is_none()
        && !refs.is_empty()
        && i + 1 < bytes.len()
        && bytes[i + 1] == b'['
        && let Some((label, re)) = inline_ref_label(s, i + 1)
    {
        let resolved = if !label.trim().is_empty() {
            with_normalized_label(label, |norm| refs.get(norm))
        } else if label.is_empty() {
            let inner = inline_label(&s[d.input_pos as usize + 1..i]);
            with_normalized_label(&inner, |norm| refs.get(norm))
        } else {
            None
        };
        if let Some(r) = resolved {
            found = Some((InlineLinkDef::from_ref(r), re));
        }
    }
    if found.is_none() && !refs.is_empty() {
        let label = inline_label(&s[d.input_pos as usize + 1..i]);
        if !label.is_empty()
            && let Some(r) = with_normalized_label(&label, |norm| refs.get(norm))
        {
            found = Some((InlineLinkDef::from_ref(r), i + 1));
        }
    }

    if let Some((def, end)) = found
        && inline_absorb::<NOSTR_ONLY>(s, scratch, op_idx, def, last, count)
    {
        return Some(end);
    }
    // O(1) deactivation of the single unmatched opener.
    scratch.delims[op_idx].active = false;
    *last = prev_bracket(&scratch.delims, d.prev_bracket);
    *count = count.saturating_sub(1);
    None
}

fn flatten_autolinks(items: &mut Vec<Inline>) {
    let mut flattened_here = false;
    for item in items.iter_mut() {
        match item {
            Inline::Autolink { url, .. } => {
                let text = std::mem::take(url);
                *item = Inline::Text(text);
                flattened_here = true;
            }
            Inline::Emph(inner) | Inline::Strong(inner) | Inline::Strikethrough(inner) => {
                flatten_autolinks(inner);
            }
            _ => {}
        }
    }
    if !flattened_here {
        return;
    }
    let mut write = 0usize;
    for read in 0..items.len() {
        if write > 0
            && matches!(&items[write - 1], Inline::Text(_))
            && matches!(&items[read], Inline::Text(_))
        {
            let tail = match std::mem::replace(&mut items[read], Inline::SoftBreak) {
                Inline::Text(s) => s,
                _ => unreachable!(),
            };
            if let Inline::Text(head) = &mut items[write - 1] {
                head.push_str(&tail);
            }
        } else {
            if write != read {
                items.swap(write, read);
            }
            write += 1;
        }
    }
    items.truncate(write);
}

fn inline_absorb<const NOSTR_ONLY: bool>(
    raw: &str,
    scratch: &mut InlineScratch,
    op: usize,
    def: InlineLinkDef<'_>,
    last: &mut i32,
    count: &mut usize,
) -> bool {
    inline_emphasis::<NOSTR_ONLY>(raw, scratch, op + 1);
    let d = scratch.delims[op];
    let out_pos = d.out_pos as usize;

    let max_child_depth = scratch.out[out_pos + 1..]
        .iter()
        .map(|w| w.nested_depth())
        .max()
        .unwrap_or(0);
    if usize::from(max_child_depth) + 1 >= MAX_INLINE_NESTING_DEPTH {
        return false;
    }

    let depth = max_child_depth + 1;
    let is_image = d.kind == b'!';
    if NOSTR_ONLY {
        let children: Vec<WorkItem> = scratch.out.drain(out_pos + 1..).collect();
        scratch.out.truncate(out_pos);
        let idx = scratch.nostr_groups.len() as u32;
        scratch.nostr_groups.push(children);
        scratch.out.push(WorkItem::NostrGroup(idx, depth));
    } else {
        let children = materialize_slice(
            &scratch.out[out_pos + 1..],
            &mut scratch.ready,
            raw,
            &scratch.decoded,
        );
        scratch.out.truncate(out_pos);
        let classification = classify_link_destination(&def.dest);
        let inline = if is_image {
            Inline::Image {
                dest: def.dest.into_owned(),
                title: def.title.map(Cow::into_owned),
                alt: children,
                classification,
            }
        } else {
            let mut children = children;
            flatten_autolinks(&mut children);
            Inline::Link {
                dest: def.dest.into_owned(),
                title: def.title.map(Cow::into_owned),
                children,
                classification,
            }
        };
        let w = scratch.push_ready(inline, depth);
        scratch.out.push(w);
    }

    // `op` was the topmost active bracket; truncating removes exactly 1 active bracket.
    scratch.delims.truncate(op);
    *count = count.saturating_sub(1);
    if !is_image {
        let mut c = prev_bracket(&scratch.delims, d.prev_bracket);
        while c >= 0 {
            let prev = scratch.delims[c as usize].prev_bracket;
            if scratch.delims[c as usize].kind == b'[' {
                scratch.delims[c as usize].active = false;
                *count = count.saturating_sub(1);
            }
            c = prev_bracket(&scratch.delims, prev);
        }
    }
    *last = prev_bracket(&scratch.delims, d.prev_bracket);
    true
}

fn inline_angle<const NOSTR_ONLY: bool>(s: &str, i: usize) -> Option<(Option<Inline>, usize)> {
    let b = s.as_bytes();
    if b[i..].starts_with(b"<t:") {
        let mut j = i + 3;
        let neg = if j < b.len() && b[j] == b'-' {
            j += 1;
            true
        } else {
            false
        };
        let start = j;
        let mut value = 0u64;
        let mut valid = true;
        let limit = if neg {
            0x8000_0000_0000_0000u64
        } else {
            0x7fff_ffff_ffff_ffffu64
        };
        while j < b.len() && b[j].is_ascii_digit() {
            let digit = u64::from(b[j] - b'0');
            if value > (limit - digit) / 10 {
                valid = false;
            } else {
                value = value * 10 + digit;
            }
            j += 1;
        }
        let mut style = TimestampStyle::ShortDateTime;
        if j < b.len() && b[j] == b':' {
            j += 1;
            if j >= b.len() {
                valid = false;
            } else {
                match b[j] {
                    b't' => style = TimestampStyle::ShortTime,
                    b'T' => style = TimestampStyle::LongTime,
                    b'd' => style = TimestampStyle::ShortDate,
                    b'D' => style = TimestampStyle::LongDate,
                    b'f' => style = TimestampStyle::ShortDateTime,
                    b'F' => style = TimestampStyle::LongDateTime,
                    b's' => style = TimestampStyle::CompactDateTime,
                    b'S' => style = TimestampStyle::CompactDateTimeSeconds,
                    b'R' => style = TimestampStyle::Relative,
                    _ => valid = false,
                }
                j += 1;
            }
        }
        if valid
            && j > start
            && start < b.len()
            && b[start].is_ascii_digit()
            && j < b.len()
            && b[j] == b'>'
        {
            if NOSTR_ONLY {
                return Some((None, j + 1));
            }
            let unix_seconds = if neg {
                0u64.wrapping_sub(value) as i64
            } else {
                value as i64
            };
            return Some((
                Some(Inline::Timestamp {
                    unix_seconds,
                    style,
                }),
                j + 1,
            ));
        }
    }

    let start = i + 1;
    let mut j = start;
    if j < b.len() && is_alpha(b[j]) {
        j += 1;
        while j < b.len()
            && j - start < 32
            && (is_alnum(b[j]) || matches!(b[j], b'+' | b'.' | b'-'))
        {
            j += 1;
        }
        if j - start >= 2 && j < b.len() && b[j] == b':' {
            j += 1;
            while j < b.len() && b[j] != b'>' {
                if b[j] == b'<' || b[j] <= 32 || b[j] == 127 {
                    break;
                }
                j += 1;
            }
            if j < b.len() && b[j] == b'>' {
                if NOSTR_ONLY {
                    return Some((None, j + 1));
                }
                let url = &s[start..j];
                let classification = classify_autolink_destination(url, AutolinkKind::Uri);
                return Some((
                    Some(Inline::Autolink {
                        url: url.to_owned(),
                        kind: AutolinkKind::Uri,
                        classification,
                    }),
                    j + 1,
                ));
            }
        }
    }

    j = start;
    while j < b.len() && is_email_local(b[j]) {
        j += 1;
    }
    if j == start || j >= b.len() || b[j] != b'@' {
        return None;
    }
    j += 1;
    loop {
        let label = j;
        if j >= b.len() || !is_alnum(b[j]) {
            return None;
        }
        j += 1;
        while j < b.len() && j - label < 63 && (is_alnum(b[j]) || b[j] == b'-') {
            j += 1;
        }
        if b[j - 1] == b'-' {
            return None;
        }
        if j < b.len() && b[j] == b'.' {
            j += 1;
            continue;
        }
        break;
    }
    if j < b.len() && b[j] == b'>' {
        if NOSTR_ONLY {
            return Some((None, j + 1));
        }
        let url = &s[start..j];
        let classification = classify_autolink_destination(url, AutolinkKind::Email);
        return Some((
            Some(Inline::Autolink {
                url: url.to_owned(),
                kind: AutolinkKind::Email,
                classification,
            }),
            j + 1,
        ));
    }
    None
}

#[inline]
fn inline_bare_prefix(s: &[u8]) -> Option<(usize, AutolinkKind)> {
    let first = *s.first()?;
    match first {
        b'h' => {
            if s.starts_with(b"https://") {
                Some((8, AutolinkKind::Uri))
            } else if s.starts_with(b"http://") {
                Some((7, AutolinkKind::Uri))
            } else {
                None
            }
        }
        b'm' => {
            if s.starts_with(b"mailto:") {
                Some((7, AutolinkKind::Uri))
            } else if s.starts_with(b"marmot://") {
                Some((9, AutolinkKind::Uri))
            } else {
                None
            }
        }
        b't' => {
            if s.starts_with(b"tel:") {
                Some((4, AutolinkKind::Uri))
            } else {
                None
            }
        }
        b'w' => {
            if s.starts_with(b"wss://") {
                Some((6, AutolinkKind::Uri))
            } else if s.starts_with(b"ws://") {
                Some((5, AutolinkKind::Uri))
            } else if s.starts_with(b"www.") {
                Some((4, AutolinkKind::Www))
            } else if s.starts_with(b"whitenoise-staging://") {
                Some((21, AutolinkKind::Uri))
            } else if s.starts_with(b"whitenoise://") {
                Some((13, AutolinkKind::Uri))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn inline_bare(s: &str, i: usize) -> Option<(&str, AutolinkKind, usize)> {
    let b = s.as_bytes();
    if !left_boundary_ok(b, i) || (i > 0 && b[i - 1] == b'<') {
        return None;
    }
    let (n, kind) = inline_bare_prefix(&b[i..])?;
    let start = i + n;
    let mut j = start;
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut sq_depth = 0usize;
    while j < b.len() && b[j] > 32 && b[j] != 127 && b[j] != b'<' && b[j] != b'>' {
        match b[j] {
            b'[' => sq_depth += 1,
            b']' => {
                if sq_depth == 0 {
                    break;
                }
                sq_depth -= 1;
            }
            b'(' => opens += 1,
            b')' => closes += 1,
            _ => {}
        }
        j += 1;
    }
    while j > start {
        let c = b[j - 1];
        if is_bare_trail_punct(c) {
            j -= 1;
            continue;
        }
        if c == b')' && closes > opens {
            j -= 1;
            closes -= 1;
            continue;
        }
        break;
    }
    if j == start {
        return None;
    }
    Some((&s[i..j], kind, j))
}

fn inline_nostr(b: &[u8], i: usize) -> Option<(NostrHrp, usize, usize, bool)> {
    if !left_boundary_ok(b, i) {
        return None;
    }
    let mut start = i;
    let mut is_uri = false;
    if b[i] == b'@' {
        start += 1;
    } else if b[i..].starts_with(b"nostr:") {
        start += 6;
        is_uri = true;
    } else if (i > 0 && b[i - 1] == b'@') || (i >= 6 && &b[i - 6..i] == b"nostr:") {
        return None;
    }
    let (hrp, end) = classify_bech32(b, start)?;
    if !is_uri && hrp != NostrHrp::Npub {
        if b[i] == b'@' || !matches!(hrp, NostrHrp::Note | NostrHrp::Nevent | NostrHrp::Naddr) {
            return None;
        }
        if !bech32_checksum_ok(&b[start..end]) {
            return None;
        }
        is_uri = true;
    }
    Some((hrp, start, end, is_uri))
}

#[inline]
fn arena_unlink(nodes: &mut [ArenaNode], head: &mut i32, tail: &mut i32, idx: usize) {
    if !nodes[idx].alive {
        return;
    }
    let p = nodes[idx].prev;
    let n = nodes[idx].next;
    if p >= 0 {
        nodes[p as usize].next = n;
    } else {
        *head = n;
    }
    if n >= 0 {
        nodes[n as usize].prev = p;
    } else {
        *tail = p;
    }
    nodes[idx].prev = -1;
    nodes[idx].next = -1;
    nodes[idx].alive = false;
}

#[inline]
fn arena_insert(
    nodes: &mut Vec<ArenaNode>,
    head: &mut i32,
    tail: &mut i32,
    p: i32,
    n: i32,
    item: WorkItem,
) {
    let idx = nodes.len() as i32;
    nodes.push(ArenaNode {
        item,
        prev: p,
        next: n,
        alive: true,
    });
    if p >= 0 {
        nodes[p as usize].next = idx;
    } else {
        *head = idx;
    }
    if n >= 0 {
        nodes[n as usize].prev = idx;
    } else {
        *tail = idx;
    }
}

#[inline]
fn delim_unlink(ds: &mut [Delim], prev: &mut [i32], next: &mut [i32], idx: usize) {
    if !ds[idx].active {
        return;
    }
    let p = prev[idx];
    let n = next[idx];
    if p >= 0 {
        next[p as usize] = n;
    }
    if n >= 0 {
        prev[n as usize] = p;
    }
    prev[idx] = -1;
    next[idx] = -1;
    ds[idx].active = false;
}

fn inline_emphasis<const NOSTR_ONLY: bool>(raw: &str, scratch: &mut InlineScratch, bottom: usize) {
    if scratch.out.is_empty() || bottom >= scratch.delims.len() {
        return;
    }
    let ds = &mut scratch.delims[bottom..];
    let mut first: i32 = -1;
    let mut arena_start = scratch.out.len();
    let mut has_closer = false;
    for (idx, d) in ds.iter().enumerate() {
        if d.active {
            if first < 0 {
                first = idx as i32;
            }
            let pos = d.out_pos as usize;
            if pos < arena_start {
                arena_start = pos;
            }
            if d.can_close && matches!(d.kind, b'*' | b'_' | b'~') {
                has_closer = true;
            }
        }
    }
    if first < 0 || !has_closer {
        return;
    }

    let dlen = ds.len();
    scratch.prev.clear();
    scratch.prev.resize(dlen, -1);
    scratch.next.clear();
    scratch.next.resize(dlen, -1);
    let prev = &mut scratch.prev[..dlen];
    let next = &mut scratch.next[..dlen];

    let arena_start_u32 = arena_start as u32;
    let mut last: i32 = -1;
    for (idx, d) in ds.iter_mut().enumerate() {
        if !d.active {
            continue;
        }
        prev[idx] = last;
        if last >= 0 {
            next[last as usize] = idx as i32;
        }
        last = idx as i32;
        d.out_pos -= arena_start_u32;
    }

    let tail_len = scratch.out.len() - arena_start;
    scratch.nodes.clear();
    scratch.nodes.reserve(tail_len + 8);
    let mut head: i32 = 0;
    let mut tail: i32 = (tail_len as i32) - 1;
    for (idx, &item) in scratch.out[arena_start..].iter().enumerate() {
        let n = if idx + 1 == tail_len {
            -1
        } else {
            (idx + 1) as i32
        };
        scratch.nodes.push(ArenaNode {
            item,
            prev: (idx as i32) - 1,
            next: n,
            alive: true,
        });
    }
    scratch.out.truncate(arena_start);

    let nodes = &mut scratch.nodes;
    let ready = &mut scratch.ready;
    let nostr_groups = &mut scratch.nostr_groups;
    let decoded = &scratch.decoded;
    let mut bottoms = [[[0i32; 3]; 2]; 3];
    let mut cursor = first;
    while cursor >= 0 {
        let ci = cursor as usize;
        let cl = ds[ci];
        if !matches!(cl.kind, b'*' | b'_' | b'~') || !cl.can_close || !cl.active {
            cursor = next[ci];
            continue;
        }
        let bucket = match cl.kind {
            b'*' => 0usize,
            b'_' => 1usize,
            _ => 2usize,
        };
        let can = usize::from(cl.can_open);
        let low = bottoms[bucket][can][(cl.orig_len % 3) as usize];
        let mut oi: i32 = -1;
        let mut k = prev[ci];
        while k >= 0 && k >= low {
            let op = ds[k as usize];
            if op.kind == b'[' || op.kind == b'!' {
                break;
            }
            let mut compatible = op.active && op.kind == cl.kind && op.can_open;
            if compatible && op.kind == b'~' && (op.len < 2 || cl.len < 2) {
                compatible = false;
            }
            if compatible
                && op.kind != b'~'
                && (op.can_close || cl.can_open)
                && (op.orig_len + cl.orig_len).is_multiple_of(3)
                && !(op.orig_len.is_multiple_of(3) && cl.orig_len.is_multiple_of(3))
            {
                compatible = false;
            }
            if compatible {
                oi = k;
                break;
            }
            k = prev[k as usize];
        }
        if oi < 0 {
            bottoms[bucket][can][(cl.orig_len % 3) as usize] = ci as i32;
            cursor = next[ci];
            if !cl.can_open {
                delim_unlink(ds, prev, next, ci);
            }
            continue;
        }

        let oi_idx = oi as usize;
        let op = ds[oi_idx];
        let op_pos = op.out_pos as usize;
        let cl_pos = cl.out_pos as usize;
        let strong = op.len >= 2 && cl.len >= 2;
        let n: u32 = if cl.kind == b'~' || strong { 2 } else { 1 };

        let mut too_deep = false;
        let mut max_child_depth = 0u8;
        let mut child_count = 0usize;
        let mut node = nodes[op_pos].next;
        while node >= 0 && (node as usize) != cl_pos {
            let d = nodes[node as usize].item.nested_depth();
            if usize::from(d) + 1 >= MAX_INLINE_NESTING_DEPTH {
                too_deep = true;
                break;
            }
            if d > max_child_depth {
                max_child_depth = d;
            }
            child_count += 1;
            node = nodes[node as usize].next;
        }
        if too_deep {
            bottoms[bucket][can][(cl.orig_len % 3) as usize] = ci as i32;
            cursor = next[ci];
            if !cl.can_open {
                delim_unlink(ds, prev, next, ci);
            }
            continue;
        }

        let depth = max_child_depth + 1;
        let wrapped = if NOSTR_ONLY {
            let mut children = Vec::with_capacity(child_count);
            let mut node = nodes[op_pos].next;
            while node >= 0 && (node as usize) != cl_pos {
                let nn = nodes[node as usize].next;
                children.push(nodes[node as usize].item);
                nodes[node as usize].item = WorkItem::Empty;
                arena_unlink(nodes, &mut head, &mut tail, node as usize);
                node = nn;
            }
            let idx = nostr_groups.len() as u32;
            nostr_groups.push(children);
            WorkItem::NostrGroup(idx, depth)
        } else {
            let mut children = Vec::with_capacity(child_count);
            let mut node = nodes[op_pos].next;
            while node >= 0 && (node as usize) != cl_pos {
                let nn = nodes[node as usize].next;
                let item = nodes[node as usize].item;
                nodes[node as usize].item = WorkItem::Empty;
                if item.is_text_span() {
                    if let Some(Inline::Text(prev_text)) = children.last_mut() {
                        prev_text.push_str(item.as_text(raw, decoded));
                    } else {
                        children.push(Inline::Text(item.as_text(raw, decoded).to_owned()));
                    }
                } else if let WorkItem::Ready(ridx, _) = item
                    && let Some(inline) = ready[ridx as usize].take()
                {
                    children.push(inline);
                }
                arena_unlink(nodes, &mut head, &mut tail, node as usize);
                node = nn;
            }
            let inline = if cl.kind == b'~' {
                Inline::Strikethrough(children)
            } else if strong {
                Inline::Strong(children)
            } else {
                Inline::Emph(children)
            };
            let ridx = ready.len() as u32;
            ready.push(Some(inline));
            WorkItem::Ready(ridx, depth)
        };

        nodes[op_pos].item = nodes[op_pos].item.trim_end(n);
        nodes[cl_pos].item = nodes[cl_pos].item.trim_start(n);

        let mut p = op_pos as i32;
        let nn = nodes[op_pos].next;
        if op.len == n {
            p = nodes[op_pos].prev;
            arena_unlink(nodes, &mut head, &mut tail, op_pos);
        }
        arena_insert(nodes, &mut head, &mut tail, p, nn, wrapped);
        if cl.len == n {
            arena_unlink(nodes, &mut head, &mut tail, cl_pos);
        }

        ds[oi_idx].len -= n;
        ds[ci].len -= n;
        let after = next[ci];
        let mut mid = next[oi_idx];
        while mid >= 0 && (mid as usize) != ci {
            let nk = next[mid as usize];
            delim_unlink(ds, prev, next, mid as usize);
            mid = nk;
        }
        cursor = if ds[oi_idx].len > 0 {
            oi
        } else if ds[ci].len > 0 {
            ci as i32
        } else {
            after
        };
        if ds[oi_idx].len == 0 {
            delim_unlink(ds, prev, next, oi_idx);
        }
        if ds[ci].len == 0 {
            delim_unlink(ds, prev, next, ci);
        }
    }

    scratch.positions.clear();
    scratch.positions.resize(nodes.len(), -1);
    let mut node = head;
    while node >= 0 {
        let idx = node as usize;
        if nodes[idx].alive {
            scratch.positions[idx] = (scratch.out.len() - arena_start) as i32;
            scratch.out.push(nodes[idx].item);
        }
        node = nodes[idx].next;
    }
    for d in ds.iter_mut() {
        if !d.active {
            continue;
        }
        let pos = d.out_pos as usize;
        if pos < scratch.positions.len() && scratch.positions[pos] >= 0 {
            d.out_pos = arena_start_u32 + (scratch.positions[pos] as u32);
        } else {
            d.active = false;
        }
    }
}
