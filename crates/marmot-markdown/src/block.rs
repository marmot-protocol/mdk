//! Pass 1: CommonMark + GFM tables + math + bounded `<details>` block parser.
//!
//! Uses a single contiguous `text_buf` slab (`RawText<'a>`), flattened table
//! cell storage, LIFO `details_stack` pooling, and `u128` bitmasks for blank /
//! list / gap tracking to minimize Pass-1 heap allocations while keeping
//! Pass 1 and Pass 2 cleanly unfused.

use std::borrow::Cow;
use std::collections::HashMap;

use crate::ast::{Alignment, CodeBlockKind, ListKind};
use crate::details::{
    SummaryCollector, SummaryContinue, SummaryLine, details_window, details_work_reset,
    parse_details_closer_line, parse_details_opener_line, parse_summary_line_bounded,
    summary_inner_is_empty,
};
use crate::tables::{
    is_ascii_punct, is_blank, is_control_char, measure_indent, skip_inline_ws,
    skip_ws_and_one_newline, trim_ascii_ws, with_normalized_label,
};
use crate::{MAX_CONTAINER_DEPTH, MAX_SOURCE_BLANK_LINES};

const MAX_TABLE_COLUMNS: usize = 128;

#[derive(Debug, Clone)]
pub(crate) struct LinkRef {
    pub(crate) dest: String,
    pub(crate) title: Option<String>,
}

/// Lazily allocated reference-definition map. Zero allocation for documents
/// without link reference definitions.
#[derive(Debug, Default)]
pub(crate) struct RefMap {
    inner: Option<HashMap<String, LinkRef>>,
}

impl RefMap {
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.inner.as_ref().is_none_or(HashMap::is_empty)
    }

    #[inline]
    pub(crate) fn get(&self, key: &str) -> Option<&LinkRef> {
        self.inner.as_ref()?.get(key)
    }

    #[inline]
    pub(crate) fn contains_key(&self, key: &str) -> bool {
        self.inner.as_ref().is_some_and(|m| m.contains_key(key))
    }

    #[inline]
    pub(crate) fn insert_if_absent(&mut self, key: String, value: LinkRef) {
        self.inner
            .get_or_insert_with(HashMap::new)
            .entry(key)
            .or_insert(value);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner.as_ref().map_or(0, HashMap::len)
    }

    #[cfg(test)]
    pub(crate) fn set(&mut self, key: String, value: LinkRef) {
        self.inner
            .get_or_insert_with(HashMap::new)
            .insert(key, value);
    }
}

/// Zero-allocation raw inline text handle: either a direct slice of `input` or
/// a range inside `RawDoc.text_buf`.
#[derive(Clone, Copy)]
pub(crate) enum RawText<'a> {
    Borrowed(&'a str),
    Buf(usize, usize),
}

impl<'a> RawText<'a> {
    #[inline(always)]
    pub(crate) fn as_str<'b>(self, text_buf: &'b str) -> &'b str
    where
        'a: 'b,
    {
        match self {
            Self::Borrowed(s) => s,
            Self::Buf(s, e) => &text_buf[s..e],
        }
    }

    #[inline(always)]
    pub(crate) fn is_empty(self) -> bool {
        match self {
            Self::Borrowed(s) => s.is_empty(),
            Self::Buf(s, e) => s == e,
        }
    }

    #[inline(always)]
    fn advance(self, n: usize) -> Self {
        match self {
            Self::Borrowed(s) => Self::Borrowed(&s[n..]),
            Self::Buf(s, e) => Self::Buf(s + n, e),
        }
    }
}

pub(crate) struct RawDoc<'a> {
    pub(crate) blocks: Vec<RawBlock<'a>>,
    pub(crate) blank_lines_before: Vec<u8>,
    pub(crate) text_buf: String,
}

pub(crate) struct RawListItem<'a> {
    pub(crate) blocks: Vec<RawBlock<'a>>,
    pub(crate) blank_lines_before: Vec<u8>,
    pub(crate) checked: Option<bool>,
}

pub(crate) enum RawBlock<'a> {
    Paragraph(RawText<'a>),
    Heading {
        level: u8,
        text: RawText<'a>,
    },
    ThematicBreak,
    CodeBlock {
        kind: CodeBlockKind,
        info: RawText<'a>,
        content: String,
    },
    BlockQuote {
        blocks: Vec<RawBlock<'a>>,
        blank_lines_before: Vec<u8>,
    },
    List {
        kind: ListKind,
        tight: bool,
        items: Vec<RawListItem<'a>>,
    },
    Table {
        alignments: Vec<Alignment>,
        header: Vec<RawText<'a>>,
        /// Flattened body cells: `num_rows * header.len()`.
        cells: Vec<RawText<'a>>,
    },
    MathBlock(String),
    Details {
        summary: Option<RawText<'a>>,
        open: bool,
        body: Vec<RawBlock<'a>>,
        blank_lines_before: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SummaryState {
    Awaiting,
    Collecting,
    Done,
}

enum SummaryRaw<'a> {
    Empty,
    One(&'a str),
    Many(Vec<&'a str>),
}

impl<'a> SummaryRaw<'a> {
    #[inline]
    fn as_slice(&self) -> &[&'a str] {
        match self {
            Self::Empty => &[],
            Self::One(s) => std::slice::from_ref(s),
            Self::Many(v) => v.as_slice(),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::One(_) => false,
            Self::Many(v) => v.is_empty(),
        }
    }
}

struct DetailsContainer<'a> {
    open: bool,
    opener_raw: &'a str,
    summary_inner: RawText<'a>,
    summary_raw: SummaryRaw<'a>,
    summary_replayed: bool,
    pre_summary_gap: u8,
    summary_state: SummaryState,
    collector: Option<Box<SummaryCollector>>,
    collecting_raw: Vec<&'a str>,
    failed: bool,
    children: Vec<RawBlock<'a>>,
    gaps: Vec<u8>,
    leading: u8,
}

enum ContainerKind<'a> {
    Quote {
        children: Vec<RawBlock<'a>>,
        gaps: Vec<u8>,
        leading: u8,
    },
    List {
        kind: ListKind,
        tight: bool,
        last_blank: bool,
        items: Vec<RawListItem<'a>>,
        leading: u8,
    },
    Item {
        indent: usize,
        children: Vec<RawBlock<'a>>,
        gaps: Vec<u8>,
    },
    /// Payload lives at the top of `BlockParser.details_stack` (strict LIFO).
    Details,
}

impl ContainerKind<'_> {
    #[inline]
    fn is_list(&self) -> bool {
        matches!(self, Self::List { .. })
    }

    #[inline]
    fn is_details(&self) -> bool {
        matches!(self, Self::Details)
    }
}

struct IndentedPending {
    pending_blanks: usize,
    pending_gaps: [u8; MAX_CONTAINER_DEPTH + 1],
    pending_gaps_mask: u128,
    pending_lists: u128,
}

impl IndentedPending {
    fn new() -> Self {
        Self {
            pending_blanks: 0,
            pending_gaps: [0; MAX_CONTAINER_DEPTH + 1],
            pending_gaps_mask: 0,
            pending_lists: 0,
        }
    }

    fn reset(&mut self) {
        self.pending_blanks = 0;
        let mut m = self.pending_gaps_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            self.pending_gaps[idx] = 0;
            m &= m - 1;
        }
        self.pending_gaps_mask = 0;
        self.pending_lists = 0;
    }
}

enum Leaf<'a> {
    Paragraph {
        text: RawText<'a>,
    },
    Indented {
        content: String,
        pending: Box<IndentedPending>,
    },
    Fenced {
        fence: u8,
        fence_len: usize,
        indent: usize,
        info: RawText<'a>,
        content: String,
    },
    Math {
        indent: usize,
        content: String,
    },
    Table {
        alignments: Vec<Alignment>,
        header: Vec<RawText<'a>>,
        cells: Vec<RawText<'a>>,
    },
}

impl Leaf<'_> {
    #[inline]
    fn is_paragraph(&self) -> bool {
        matches!(self, Self::Paragraph { .. })
    }

    #[inline]
    fn is_indented(&self) -> bool {
        matches!(self, Self::Indented { .. })
    }

    #[inline]
    fn is_verbatim(&self) -> bool {
        matches!(self, Self::Fenced { .. } | Self::Math { .. })
    }

    #[inline]
    fn is_table(&self) -> bool {
        matches!(self, Self::Table { .. })
    }
}

#[derive(Clone, Copy)]
struct Cursor {
    col: usize,
    off: usize,
}

struct MatchResult {
    cursor: Cursor,
    depth: usize,
    blank_owners: u128,
}

struct ListMarker {
    kind: ListKind,
    indent: usize,
    col_after: usize,
    off_after: usize,
}

struct BlockParser<'a, const NOSTR_ONLY: bool> {
    refs: RefMap,
    text_buf: String,
    root: Vec<RawBlock<'a>>,
    root_gaps: Vec<u8>,
    containers: Vec<ContainerKind<'a>>,
    details_stack: Vec<DetailsContainer<'a>>,
    leaf: Option<Leaf<'a>>,
    leaf_gap: u8,
    pending_gaps: [u8; MAX_CONTAINER_DEPTH + 1],
    pending_gaps_mask: u128,
    details_window: usize,
    depth_limit: usize,
    line_start: usize,
}

pub(crate) fn parse_blocks<const NOSTR_ONLY: bool>(input: &str) -> (RawDoc<'_>, RefMap) {
    details_work_reset();
    let mut p = BlockParser::<NOSTR_ONLY>::new(details_window(input), MAX_CONTAINER_DEPTH);
    let bytes = input.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() {
        let Some(rel) = bytes[start..]
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
        else {
            p.feed(&input[start..], start);
            break;
        };
        let end = start + rel;
        let b = bytes[end];
        p.feed(&input[start..end], start);
        start = end + 1;
        if b == b'\r' && start < bytes.len() && bytes[start] == b'\n' {
            start += 1;
        }
    }
    p.close_to(0);
    (
        RawDoc {
            blocks: p.root,
            blank_lines_before: p.root_gaps,
            text_buf: p.text_buf,
        },
        p.refs,
    )
}

impl<'a, const NOSTR_ONLY: bool> BlockParser<'a, NOSTR_ONLY> {
    fn new(window: usize, depth_limit: usize) -> Self {
        Self {
            refs: RefMap::default(),
            text_buf: String::new(),
            root: Vec::new(),
            root_gaps: Vec::new(),
            containers: Vec::new(),
            details_stack: Vec::new(),
            leaf: None,
            leaf_gap: 0,
            pending_gaps: [0; MAX_CONTAINER_DEPTH + 1],
            pending_gaps_mask: 0,
            details_window: window,
            depth_limit,
            line_start: 0,
        }
    }

    #[inline]
    fn leaf_is_paragraph(&self) -> bool {
        self.leaf.as_ref().is_some_and(Leaf::is_paragraph)
    }

    #[inline]
    fn leaf_is_indented(&self) -> bool {
        self.leaf.as_ref().is_some_and(Leaf::is_indented)
    }

    #[inline]
    fn leaf_is_verbatim(&self) -> bool {
        self.leaf.as_ref().is_some_and(Leaf::is_verbatim)
    }

    #[inline]
    fn leaf_is_table(&self) -> bool {
        self.leaf.as_ref().is_some_and(Leaf::is_table)
    }

    #[inline]
    fn inc_gap(&mut self, idx: usize) {
        self.pending_gaps[idx] = self.pending_gaps[idx]
            .saturating_add(1)
            .min(MAX_SOURCE_BLANK_LINES);
        self.pending_gaps_mask |= 1u128 << idx;
    }

    #[inline]
    fn clear_all_pending_gaps(&mut self) {
        let mut m = self.pending_gaps_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            self.pending_gaps[idx] = 0;
            m &= m - 1;
        }
        self.pending_gaps_mask = 0;
    }

    #[inline]
    fn push_buf_str(&mut self, s: &str) -> RawText<'a> {
        let start = self.text_buf.len();
        self.text_buf.push_str(s);
        RawText::Buf(start, self.text_buf.len())
    }

    fn feed(&mut self, line: &'a str, line_start: usize) {
        self.line_start = line_start;

        let (cursor, matched_depth, blank_owners) = if self.containers.is_empty() {
            (Cursor { col: 0, off: 0 }, 0usize, 0u128)
        } else {
            let m = self.match_containers(line);
            (m.cursor, m.depth, m.blank_owners)
        };

        let blank = is_blank(&line.as_bytes()[cursor.off..]);
        let verbatim = self.leaf_is_verbatim();

        if blank {
            let mut mark_blank = true;
            if let Some(Leaf::Indented { pending, .. }) = self.leaf.as_mut() {
                pending.pending_blanks += 1;
                if self.containers.is_empty() {
                    pending.pending_gaps[0] = pending.pending_gaps[0]
                        .saturating_add(1)
                        .min(MAX_SOURCE_BLANK_LINES);
                    pending.pending_gaps_mask |= 1u128;
                } else {
                    record_blank(
                        &mut pending.pending_gaps,
                        &mut pending.pending_gaps_mask,
                        &self.containers,
                        is_blank(line.as_bytes()),
                        blank_owners,
                    );
                    record_list(&mut pending.pending_lists, &self.containers, matched_depth);
                }
                mark_blank = false;
            } else if verbatim {
                if !NOSTR_ONLY
                    && let Some(Leaf::Fenced { content, .. } | Leaf::Math { content, .. }) =
                        self.leaf.as_mut()
                {
                    content.push('\n');
                }
                mark_blank = false;
            } else {
                self.close_leaf();
            }
            if mark_blank {
                self.flush_summary();
                if self.containers.is_empty() {
                    self.inc_gap(0);
                } else {
                    record_blank(
                        &mut self.pending_gaps,
                        &mut self.pending_gaps_mask,
                        &self.containers,
                        is_blank(line.as_bytes()),
                        blank_owners,
                    );
                    self.mark_list_blank(matched_depth);
                }
            }
            return;
        }

        if matched_depth < self.containers.len() {
            if self.leaf_is_paragraph() && self.is_lazy(line, cursor, matched_depth) {
                self.append_from(line, cursor.off);
                return;
            }
            self.close_to(matched_depth);
        }

        if verbatim && self.leaf.is_some() {
            self.feed_verbatim(line, cursor);
            return;
        }

        if self.leaf_is_table() {
            let rest = &line[cursor.off..];
            if rest.as_bytes().contains(&b'|') {
                if let Some(Leaf::Table { header, cells, .. }) = self.leaf.as_mut() {
                    let cols = header.len();
                    split_table_row_fixed(rest, cols, &mut self.text_buf, cells);
                }
                return;
            }
            self.close_leaf();
        }

        let mut col = cursor.col;
        let mut off = cursor.off;
        loop {
            let (sub_col, sub_off) = measure_indent(&line.as_bytes()[off..]);
            let probe_col = col + sub_col;
            let probe_off = off + sub_off;
            if sub_col < 4 {
                let rest = &line[probe_off..];
                if !rest.is_empty() {
                    let first = rest.as_bytes()[0];
                    if first == b'<' {
                        if self.try_close_details(rest, probe_off) {
                            return;
                        }
                        if self.try_accept_summary(rest, probe_off) {
                            return;
                        }
                        if self.try_open_details(rest, probe_off) {
                            return;
                        }
                    } else if self.collecting_summary() && self.try_accept_summary(rest, probe_off)
                    {
                        return;
                    } else {
                        self.end_summary_awaiting();
                    }

                    if first == b'#'
                        && let Some((level, text)) = parse_atx_heading(rest)
                    {
                        self.close_leaf();
                        self.push_new(RawBlock::Heading {
                            level,
                            text: RawText::Borrowed(text),
                        });
                        return;
                    }
                    if (first == b'`' || first == b'~')
                        && let Some((fence, count, info)) =
                            parse_fence_open(rest, &mut self.text_buf)
                    {
                        self.close_leaf();
                        self.leaf_gap = self.take_gap();
                        self.leaf = Some(Leaf::Fenced {
                            fence,
                            fence_len: count,
                            indent: sub_col,
                            info,
                            content: String::new(),
                        });
                        return;
                    }
                    if first == b'$' && is_math_fence(rest) {
                        self.close_leaf();
                        self.leaf_gap = self.take_gap();
                        self.leaf = Some(Leaf::Math {
                            indent: sub_col,
                            content: String::new(),
                        });
                        return;
                    }
                    if self.leaf_is_paragraph()
                        && (first == b'=' || first == b'-')
                        && let Some(level) = parse_setext_underline(rest)
                    {
                        let leaf = self.leaf.take();
                        if let Some(Leaf::Paragraph { text }) = leaf {
                            let raw = self.harvest_refs(text);
                            if raw.is_empty() {
                                self.leaf_gap = 0;
                            } else {
                                let gap = self.leaf_gap;
                                self.leaf_gap = 0;
                                self.push(RawBlock::Heading { level, text: raw }, gap);
                                return;
                            }
                        }
                    }
                    if (first == b'-' || first == b'*' || first == b'_') && is_thematic_break(rest)
                    {
                        self.close_leaf();
                        self.push_new(RawBlock::ThematicBreak);
                        return;
                    }
                    if self.try_promote_table(rest) {
                        return;
                    }
                    if first == b'>'
                        && let Some((nc, no)) = try_open_blockquote(line, probe_col, probe_off)
                    {
                        if self.containers.len() >= self.depth_limit {
                            self.append_from(line, probe_off);
                            return;
                        }
                        self.close_leaf();
                        let leading = self.take_gap();
                        self.containers.push(ContainerKind::Quote {
                            children: Vec::new(),
                            gaps: Vec::new(),
                            leading,
                        });
                        col = nc;
                        off = no;
                        if is_blank(&line.as_bytes()[off..]) {
                            let idx = self.containers.len();
                            self.inc_gap(idx);
                            return;
                        }
                        continue;
                    }
                    if (matches!(first, b'-' | b'+' | b'*') || first.is_ascii_digit())
                        && let Some(marker) = try_open_list_marker(
                            line,
                            probe_col,
                            probe_off,
                            self.leaf_is_paragraph(),
                        )
                    {
                        if self.containers.len() + 2 > self.depth_limit {
                            self.append_from(line, probe_off);
                            return;
                        }
                        self.close_leaf();
                        if !self.ensure_list(marker.kind) {
                            self.clear_all_pending_gaps();
                        }
                        self.containers.push(ContainerKind::Item {
                            indent: marker.indent,
                            children: Vec::new(),
                            gaps: Vec::new(),
                        });
                        col = marker.col_after;
                        off = marker.off_after;
                        if off >= line.len() {
                            return;
                        }
                        continue;
                    }
                }
            }
            if sub_col >= 4 && !self.leaf_is_paragraph() {
                if self.collecting_summary() && self.try_accept_summary(&line[off..], off) {
                    return;
                }
                self.end_summary_awaiting();
                let stripped = indented_strip(line, off);
                if self.leaf_is_indented() {
                    if let Some(Leaf::Indented { content, pending }) = self.leaf.as_mut() {
                        if !NOSTR_ONLY {
                            for _ in 0..pending.pending_blanks {
                                content.push('\n');
                            }
                            content.push_str(stripped);
                            content.push('\n');
                        }
                        pending.reset();
                    }
                } else {
                    self.close_leaf();
                    self.leaf_gap = self.take_gap();
                    let mut content = String::new();
                    if !NOSTR_ONLY {
                        content.reserve(stripped.len() + 1);
                        content.push_str(stripped);
                        content.push('\n');
                    }
                    self.leaf = Some(Leaf::Indented {
                        content,
                        pending: Box::new(IndentedPending::new()),
                    });
                }
                return;
            }
            self.append_from(line, off);
            return;
        }
    }

    fn match_containers(&self, line: &str) -> MatchResult {
        let mut blank_owners = 0u128;
        let bytes = line.as_bytes();
        let mut content_end = bytes.len();
        while content_end > 0 && (bytes[content_end - 1] == b' ' || bytes[content_end - 1] == b'\t')
        {
            content_end -= 1;
        }
        let mut col = 0usize;
        let mut off = 0usize;
        for (i, c) in self.containers.iter().enumerate() {
            match c {
                ContainerKind::Quote { .. } => {
                    let (sub_col, sub_off) = measure_indent(&bytes[off..]);
                    let probe = off + sub_off;
                    if sub_col >= 4 || probe >= bytes.len() || bytes[probe] != b'>' {
                        return MatchResult {
                            cursor: Cursor { col, off },
                            depth: i,
                            blank_owners,
                        };
                    }
                    col += sub_col + 1;
                    off = probe + 1;
                    if off < bytes.len() {
                        if bytes[off] == b' ' {
                            col += 1;
                            off += 1;
                        } else if bytes[off] == b'\t' {
                            col += 4 - (col & 3);
                            off += 1;
                        }
                    }
                    if off >= content_end {
                        blank_owners |= 1u128 << (i + 1);
                    }
                }
                ContainerKind::List { .. } | ContainerKind::Details => {}
                ContainerKind::Item { indent, .. } => {
                    let indent = *indent;
                    if col >= indent {
                        if off >= content_end {
                            blank_owners |= 1u128 << (i + 1);
                        }
                        continue;
                    }
                    if off >= content_end {
                        blank_owners |= 1u128 << (i + 1);
                        return MatchResult {
                            cursor: Cursor { col, off },
                            depth: i + 1,
                            blank_owners,
                        };
                    }
                    let (nc, consumed) = consume_cols(&bytes[off..], col, indent);
                    if nc < indent {
                        return MatchResult {
                            cursor: Cursor { col, off },
                            depth: i,
                            blank_owners,
                        };
                    }
                    col = nc;
                    off += consumed;
                    if off >= content_end {
                        blank_owners |= 1u128 << (i + 1);
                    }
                }
            }
        }
        MatchResult {
            cursor: Cursor { col, off },
            depth: self.containers.len(),
            blank_owners,
        }
    }

    fn feed_verbatim(&mut self, line: &str, cursor: Cursor) {
        let rest = &line[cursor.off..];
        let close = match self.leaf.as_ref() {
            Some(Leaf::Fenced {
                fence, fence_len, ..
            }) => is_close_fence(rest, *fence, *fence_len),
            Some(Leaf::Math { .. }) => is_math_close(rest),
            _ => false,
        };
        if close {
            self.close_leaf();
            return;
        }
        if !NOSTR_ONLY {
            match self.leaf.as_mut() {
                Some(Leaf::Fenced {
                    indent, content, ..
                })
                | Some(Leaf::Math { indent, content }) => {
                    let stripped = strip_n_leading_spaces(rest, *indent);
                    content.push_str(stripped);
                    content.push('\n');
                }
                _ => {}
            }
        }
    }

    fn append_from(&mut self, line: &'a str, off: usize) {
        let rest = if off <= line.len() { &line[off..] } else { "" };
        let i = skip_inline_ws(rest.as_bytes(), 0);
        self.append_para(&rest[i..]);
    }

    fn try_promote_table(&mut self, line: &str) -> bool {
        let prev = match self.leaf.as_ref() {
            Some(Leaf::Paragraph {
                text: RawText::Borrowed(s),
            }) => *s,
            _ => return false,
        };
        if prev.as_bytes().contains(&b'\n') {
            return false;
        }
        let Some(alignments) = parse_table_delim_row(line) else {
            return false;
        };
        let mut header = Vec::with_capacity(alignments.len());
        split_table_row_into(prev, &mut self.text_buf, &mut header);
        if header.len() != alignments.len() {
            return false;
        }
        self.leaf = Some(Leaf::Table {
            alignments,
            header,
            cells: Vec::new(),
        });
        true
    }

    fn append_para(&mut self, text: &'a str) {
        self.consume_blank();
        if self.try_promote_table(text) {
            return;
        }
        if !self.leaf_is_paragraph() {
            self.close_leaf();
            self.leaf_gap = self.take_gap();
            self.leaf = Some(Leaf::Paragraph {
                text: RawText::Borrowed(text),
            });
            return;
        }
        if let Some(Leaf::Paragraph { text: cur }) = self.leaf.as_mut() {
            match *cur {
                RawText::Borrowed(initial) => {
                    let start = self.text_buf.len();
                    self.text_buf.reserve(initial.len() + 1 + text.len());
                    self.text_buf.push_str(initial);
                    self.text_buf.push('\n');
                    self.text_buf.push_str(text);
                    *cur = RawText::Buf(start, self.text_buf.len());
                }
                RawText::Buf(start, end) => {
                    debug_assert_eq!(end, self.text_buf.len());
                    self.text_buf.push('\n');
                    self.text_buf.push_str(text);
                    *cur = RawText::Buf(start, self.text_buf.len());
                }
            }
        }
    }

    fn close_leaf(&mut self) {
        let Some(leaf) = self.leaf.take() else {
            return;
        };
        let gap = self.leaf_gap;
        self.leaf_gap = 0;
        match leaf {
            Leaf::Paragraph { text } => {
                let raw = self.harvest_refs(text);
                if !raw.is_empty() {
                    self.push(RawBlock::Paragraph(raw), gap);
                }
            }
            Leaf::Indented { content, pending } => {
                self.push(
                    RawBlock::CodeBlock {
                        kind: CodeBlockKind::Indented,
                        info: RawText::Borrowed(""),
                        content,
                    },
                    gap,
                );
                let mut m = pending.pending_gaps_mask;
                while m != 0 {
                    let i = m.trailing_zeros() as usize;
                    let pg = pending.pending_gaps[i];
                    self.pending_gaps[i] = self.pending_gaps[i]
                        .saturating_add(pg)
                        .min(MAX_SOURCE_BLANK_LINES);
                    self.pending_gaps_mask |= 1u128 << i;
                    m &= m - 1;
                }
                let mut lm = pending.pending_lists;
                while lm != 0 {
                    let i = lm.trailing_zeros() as usize;
                    if let Some(ContainerKind::List { last_blank, .. }) = self.containers.get_mut(i)
                    {
                        *last_blank = true;
                    }
                    lm &= lm - 1;
                }
            }
            Leaf::Fenced { info, content, .. } => {
                self.push(
                    RawBlock::CodeBlock {
                        kind: CodeBlockKind::Fenced,
                        info,
                        content,
                    },
                    gap,
                );
            }
            Leaf::Math { content, .. } => {
                self.push(RawBlock::MathBlock(content), gap);
            }
            Leaf::Table {
                alignments,
                header,
                cells,
            } => {
                self.push(
                    RawBlock::Table {
                        alignments,
                        header,
                        cells,
                    },
                    gap,
                );
            }
        }
    }

    fn mark_list_blank(&mut self, depth: usize) {
        let limit = depth.min(self.containers.len());
        for i in (0..limit).rev() {
            if let ContainerKind::List { last_blank, .. } = &mut self.containers[i] {
                *last_blank = true;
                return;
            }
        }
    }

    fn consume_blank(&mut self) {
        if self.containers.is_empty() {
            return;
        }
        for c in &mut self.containers {
            if let ContainerKind::List {
                tight, last_blank, ..
            } = c
                && *last_blank
            {
                *tight = false;
                *last_blank = false;
            }
        }
    }

    #[inline]
    fn take_gap(&mut self) -> u8 {
        self.consume_blank();
        self.close_lists();
        if self.pending_gaps_mask == 0 {
            return 0;
        }
        let gap = self.pending_gaps[self.containers.len()];
        self.clear_all_pending_gaps();
        gap
    }

    #[inline]
    fn close_lists(&mut self) {
        while self.containers.last().is_some_and(ContainerKind::is_list) {
            if let Some(closed) = self.containers.pop() {
                self.close_container(closed);
            }
        }
    }

    #[inline]
    fn push_new(&mut self, block: RawBlock<'a>) {
        let gap = self.take_gap();
        self.push(block, gap);
    }

    fn push(&mut self, block: RawBlock<'a>, gap: u8) {
        self.consume_blank();
        self.close_lists();
        match self.containers.last_mut() {
            Some(
                ContainerKind::Quote { children, gaps, .. }
                | ContainerKind::Item { children, gaps, .. },
            ) => {
                children.push(block);
                gaps.push(gap);
            }
            Some(ContainerKind::Details) => {
                if let Some(d) = self.details_stack.last_mut() {
                    d.children.push(block);
                    d.gaps.push(gap);
                }
            }
            Some(ContainerKind::List { .. }) => {}
            None => {
                self.root.push(block);
                self.root_gaps.push(gap);
            }
        }
    }

    fn close_to(&mut self, depth: usize) {
        self.close_leaf();
        while self.containers.len() > depth {
            if let Some(closed) = self.containers.pop() {
                self.close_container(closed);
            }
        }
    }

    fn close_container(&mut self, c: ContainerKind<'a>) {
        match c {
            ContainerKind::Quote {
                children,
                gaps,
                leading,
            } => {
                self.push(
                    RawBlock::BlockQuote {
                        blocks: children,
                        blank_lines_before: gaps,
                    },
                    leading,
                );
            }
            ContainerKind::Item {
                mut children, gaps, ..
            } => {
                let checked = detect_task_marker(&mut children, &self.text_buf);
                if let Some(ContainerKind::List { items, .. }) = self.containers.last_mut() {
                    items.push(RawListItem {
                        blocks: children,
                        blank_lines_before: gaps,
                        checked,
                    });
                }
            }
            ContainerKind::List {
                kind,
                tight,
                items,
                leading,
                ..
            } => {
                self.push(RawBlock::List { kind, tight, items }, leading);
            }
            ContainerKind::Details => {
                if let Some(d) = self.details_stack.pop() {
                    self.finish_details(d, "", 0, false);
                }
            }
        }
    }

    fn ensure_list(&mut self, kind: ListKind) -> bool {
        if let Some(ContainerKind::List { kind: cur, .. }) = self.containers.last() {
            if lists_compatible(*cur, kind) {
                return false;
            }
            let target = self.containers.len() - 1;
            self.close_to(target);
        }
        let leading = self.take_gap();
        self.containers.push(ContainerKind::List {
            kind,
            tight: true,
            last_blank: false,
            items: Vec::new(),
            leading,
        });
        true
    }

    // --- Details handling ---

    fn details_parent(&self) -> bool {
        let n = self.containers.len();
        if n == 0 {
            return false;
        }
        if self.containers[n - 1].is_details() {
            return true;
        }
        self.containers[n - 1].is_list() && n > 1 && self.containers[n - 2].is_details()
    }

    #[inline]
    fn top_details(&self) -> Option<&DetailsContainer<'a>> {
        if self
            .containers
            .last()
            .is_some_and(ContainerKind::is_details)
        {
            self.details_stack.last()
        } else {
            None
        }
    }

    #[inline]
    fn top_details_mut(&mut self) -> Option<&mut DetailsContainer<'a>> {
        if self
            .containers
            .last()
            .is_some_and(ContainerKind::is_details)
        {
            self.details_stack.last_mut()
        } else {
            None
        }
    }

    #[inline]
    fn collecting_summary(&self) -> bool {
        self.top_details()
            .is_some_and(|d| d.summary_state == SummaryState::Collecting)
    }

    #[inline]
    fn end_summary_awaiting(&mut self) {
        if let Some(d) = self.top_details_mut()
            && d.summary_state == SummaryState::Awaiting
        {
            d.summary_state = SummaryState::Done;
        }
    }

    fn details_gap(&self) -> u8 {
        if self
            .containers
            .last()
            .is_some_and(ContainerKind::is_details)
        {
            self.pending_gaps[self.containers.len()]
        } else {
            0
        }
    }

    fn details_pre_gap(&self) -> u8 {
        if let Some(d) = self.top_details() {
            if d.pre_summary_gap > 0 {
                d.pre_summary_gap
            } else {
                self.details_gap()
            }
        } else {
            0
        }
    }

    fn clear_details_gap(&mut self) {
        if self
            .containers
            .last()
            .is_some_and(ContainerKind::is_details)
        {
            let idx = self.containers.len();
            self.pending_gaps[idx] = 0;
            self.pending_gaps_mask &= !(1u128 << idx);
        }
    }

    fn take_summary_raw(&mut self) -> Vec<&'a str> {
        if let Some(d) = self.top_details_mut()
            && d.summary_state == SummaryState::Collecting
        {
            std::mem::take(&mut d.collecting_raw)
        } else {
            Vec::new()
        }
    }

    fn summary_complete_one(&mut self, inner: Cow<'a, str>, raw_line: &'a str) {
        let gap = self.details_gap();
        let summary_text = if summary_inner_is_empty(&inner) {
            RawText::Borrowed("")
        } else {
            match inner {
                Cow::Borrowed(s) => RawText::Borrowed(s),
                Cow::Owned(s) => self.push_buf_str(&s),
            }
        };
        if let Some(d) = self.top_details_mut() {
            d.summary_inner = summary_text;
            d.summary_raw = SummaryRaw::One(raw_line);
            d.pre_summary_gap = gap;
            d.summary_state = SummaryState::Done;
        }
        self.clear_details_gap();
    }

    fn summary_complete(&mut self, inner: String, raw: Vec<&'a str>, leftover_count: usize) {
        let (summary_lines, leftover_raw) = if leftover_count > 0 && leftover_count <= raw.len() {
            let split = raw.len() - leftover_count;
            (raw[..split].to_vec(), raw[split..].to_vec())
        } else {
            (raw, Vec::new())
        };
        let gap = self.details_gap();
        let summary_text = if summary_inner_is_empty(&inner) {
            RawText::Borrowed("")
        } else {
            self.push_buf_str(&inner)
        };
        if let Some(d) = self.top_details_mut() {
            d.summary_inner = summary_text;
            d.summary_raw = if summary_lines.is_empty() {
                SummaryRaw::Empty
            } else {
                SummaryRaw::Many(summary_lines)
            };
            d.pre_summary_gap = gap;
            d.summary_state = SummaryState::Done;
        }
        self.clear_details_gap();
        if !leftover_raw.is_empty() {
            self.replay(&leftover_raw, 0);
        }
    }

    fn summary_fail(&mut self, raw: &[&'a str], consume: bool) -> bool {
        let gap = self.details_pre_gap();
        if let Some(d) = self.top_details_mut() {
            d.failed = true;
            d.summary_state = SummaryState::Done;
            d.summary_replayed = true;
        }
        self.replay(raw, gap);
        consume
    }

    fn try_close_details(&mut self, rest: &'a str, probe_off: usize) -> bool {
        let Some(close) = parse_details_closer_line(rest) else {
            return false;
        };
        if !self.details_parent() {
            return false;
        }
        if self.collecting_summary() {
            let finalized = if let Some(d) = self.top_details() {
                if let Some(ref collector) = d.collector {
                    if collector.has_unmatched() {
                        return false;
                    }
                    collector.finalize()
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((inner, leftover)) = finalized {
                let raw = self.take_summary_raw();
                self.summary_complete(inner, raw, leftover.len());
            }
        }
        self.close_leaf();
        self.close_lists();
        let end = self.line_start + probe_off + close.tag_end;
        if self
            .containers
            .last()
            .is_some_and(ContainerKind::is_details)
        {
            self.containers.pop();
            if let Some(closed) = self.details_stack.pop() {
                self.finish_details(closed, trim_ascii_ws(rest), end, true);
                return true;
            }
        }
        false
    }

    fn try_open_details(&mut self, rest: &'a str, probe_off: usize) -> bool {
        let start = self.line_start + probe_off;
        if start >= self.details_window {
            return false;
        }
        let Some(open) = parse_details_opener_line(rest) else {
            return false;
        };
        if start + open.tag_end > self.details_window || self.containers.len() >= self.depth_limit {
            return false;
        }
        self.close_leaf();
        let leading = self.take_gap();
        self.containers.push(ContainerKind::Details);
        self.details_stack.push(DetailsContainer {
            open: open.open,
            opener_raw: trim_ascii_ws(rest),
            summary_inner: RawText::Borrowed(""),
            summary_raw: SummaryRaw::Empty,
            summary_replayed: false,
            pre_summary_gap: 0,
            summary_state: SummaryState::Awaiting,
            collector: None,
            collecting_raw: Vec::new(),
            failed: false,
            children: Vec::new(),
            gaps: Vec::new(),
            leading,
        });
        true
    }

    fn try_accept_summary(&mut self, rest: &'a str, probe_off: usize) -> bool {
        let budget = self
            .details_window
            .saturating_sub(self.line_start + probe_off);
        let extends_past = self.line_start + probe_off + rest.len() > self.details_window;
        let state = match self.top_details() {
            Some(d) if d.summary_state != SummaryState::Done => d.summary_state,
            _ => return false,
        };
        if budget == 0 {
            if state == SummaryState::Awaiting {
                self.end_summary_awaiting();
                return false;
            }
            let raw = self.take_summary_raw();
            return self.summary_fail(&raw, false);
        }
        if state == SummaryState::Collecting {
            if extends_past {
                let raw = self.take_summary_raw();
                return self.summary_fail(&raw, false);
            }
            let outcome = match self.top_details_mut() {
                Some(d) => {
                    let outcome = d
                        .collector
                        .get_or_insert_with(|| Box::new(SummaryCollector::default()))
                        .push_line(rest, budget);
                    d.collecting_raw.push(rest);
                    outcome
                }
                None => return false,
            };
            return match outcome {
                SummaryContinue::Complete(inner) => {
                    let raw = self.take_summary_raw();
                    self.summary_complete(inner, raw, 0);
                    true
                }
                SummaryContinue::StillOpen => true,
                SummaryContinue::Malformed => {
                    let raw = self.take_summary_raw();
                    self.summary_fail(&raw, true)
                }
            };
        }

        match parse_summary_line_bounded(rest, budget) {
            SummaryLine::NotSummary => {
                self.end_summary_awaiting();
                false
            }
            SummaryLine::Complete(inner) => {
                self.summary_complete_one(inner, rest);
                true
            }
            SummaryLine::OpenOnly(after_open) => {
                if !extends_past {
                    let gap = self.details_gap();
                    if let Some(d) = self.top_details_mut() {
                        d.collector = Some(Box::new(SummaryCollector::from_after_open(after_open)));
                        d.summary_state = SummaryState::Collecting;
                        d.pre_summary_gap = gap;
                        d.collecting_raw.push(rest);
                    }
                    self.clear_details_gap();
                    return true;
                }
                if let Some(d) = self.top_details_mut() {
                    d.failed = true;
                    d.summary_state = SummaryState::Done;
                }
                false
            }
            SummaryLine::Malformed => {
                if let Some(d) = self.top_details_mut() {
                    d.failed = true;
                    d.summary_state = SummaryState::Done;
                }
                false
            }
        }
    }

    fn flush_summary(&mut self) {
        if !self.collecting_summary() {
            return;
        }
        let finalized = self
            .top_details()
            .and_then(|d| d.collector.as_deref())
            .and_then(SummaryCollector::finalize);
        if let Some((inner, leftover)) = finalized {
            let raw = self.take_summary_raw();
            self.summary_complete(inner, raw, leftover.len());
            return;
        }
        let raw = self.take_summary_raw();
        self.summary_fail(&raw, true);
    }

    fn finish_details(
        &mut self,
        d: DetailsContainer<'a>,
        closer: &'a str,
        end: usize,
        has_closer: bool,
    ) {
        let DetailsContainer {
            open,
            opener_raw,
            summary_inner,
            summary_raw,
            summary_replayed,
            pre_summary_gap,
            summary_state,
            collecting_raw,
            failed,
            children,
            gaps,
            leading,
            ..
        } = d;

        let collecting = summary_state == SummaryState::Collecting;
        let matched = !failed && !collecting && has_closer && end <= self.details_window;
        if !matched {
            let has_raw = if collecting {
                !collecting_raw.is_empty()
            } else {
                !summary_raw.is_empty()
            };
            if !summary_replayed && has_raw {
                let raw_slice = if collecting {
                    collecting_raw.as_slice()
                } else {
                    summary_raw.as_slice()
                };
                let (restored, restored_gaps) = self.parse_ordinary(raw_slice, pre_summary_gap);
                self.push(RawBlock::Paragraph(RawText::Borrowed(opener_raw)), leading);
                for (block, g) in restored.into_iter().zip(restored_gaps) {
                    self.push(block, g);
                }
            } else {
                self.push(RawBlock::Paragraph(RawText::Borrowed(opener_raw)), leading);
            }
            for (block, g) in children.into_iter().zip(gaps) {
                self.push(block, g);
            }
            if has_closer {
                self.push(RawBlock::Paragraph(RawText::Borrowed(closer)), 0);
            }
            return;
        }
        let summary = if summary_inner.is_empty() {
            None
        } else {
            Some(summary_inner)
        };
        self.push(
            RawBlock::Details {
                summary,
                open,
                body: children,
                blank_lines_before: gaps,
            },
            leading,
        );
    }

    fn parse_ordinary(&mut self, lines: &[&'a str], first_gap: u8) -> (Vec<RawBlock<'a>>, Vec<u8>) {
        let mut replay = BlockParser::<NOSTR_ONLY>::new(
            0,
            self.depth_limit.saturating_sub(self.containers.len()),
        );
        replay.refs = std::mem::take(&mut self.refs);
        replay.text_buf = std::mem::take(&mut self.text_buf);
        if first_gap > 0 {
            replay.pending_gaps[0] = first_gap;
            replay.pending_gaps_mask = 1u128;
        }
        for &line in lines {
            replay.feed(line, 0);
        }
        replay.close_to(0);
        self.refs = replay.refs;
        self.text_buf = replay.text_buf;
        (replay.root, replay.root_gaps)
    }

    fn replay(&mut self, lines: &[&'a str], first_gap: u8) {
        let (blocks, gaps) = self.parse_ordinary(lines, first_gap);
        for (block, g) in blocks.into_iter().zip(gaps) {
            self.push(block, g);
        }
    }

    fn is_lazy(&self, line: &str, cursor: Cursor, depth: usize) -> bool {
        let (col, off) = measure_indent(&line.as_bytes()[cursor.off..]);
        if col >= 4 {
            return true;
        }
        let probe_col = cursor.col + col;
        let probe_off = cursor.off + off;
        let rest = &line[probe_off..];
        if rest.is_empty() {
            return false;
        }
        let first = rest.as_bytes()[0];
        if first == b'#' && parse_atx_heading(rest).is_some() {
            return false;
        }
        if first == b'>'
            || ((first == b'-' || first == b'*' || first == b'_') && is_thematic_break(rest))
        {
            return false;
        }
        if (first == b'`' || first == b'~') && is_fence_open_check(rest) {
            return false;
        }
        if first == b'$' && is_math_fence(rest) {
            return false;
        }
        if try_open_list_marker(line, cursor.col, cursor.off, true).is_some() {
            return false;
        }
        if first == b'<'
            && (parse_details_opener_line(rest).is_some()
                || parse_details_closer_line(rest).is_some())
        {
            return false;
        }
        if let Some(open) = try_open_list_marker(line, probe_col, probe_off, false) {
            let limit = depth.min(self.containers.len());
            for i in (0..limit).rev() {
                if let ContainerKind::List { kind, .. } = &self.containers[i] {
                    return !lists_compatible(*kind, open.kind);
                }
            }
        }
        true
    }

    fn harvest_refs(&mut self, raw: RawText<'a>) -> RawText<'a> {
        let text = raw.as_str(&self.text_buf);
        let bytes = text.as_bytes();
        let mut probe = 0usize;
        while probe < 4 && probe < bytes.len() && bytes[probe] == b' ' {
            probe += 1;
        }
        if probe >= 4 || probe >= bytes.len() || bytes[probe] != b'[' {
            return raw;
        }

        let mut offset = 0usize;
        loop {
            let slice = &text[offset..];
            let Some(parsed) = parse_one_ref_def(slice) else {
                break;
            };
            with_normalized_label(parsed.label, |normalized| {
                if !normalized.is_empty() && !self.refs.contains_key(normalized) {
                    self.refs.insert_if_absent(
                        normalized.to_owned(),
                        LinkRef {
                            dest: parsed.dest.into_owned(),
                            title: parsed.title.map(Cow::into_owned),
                        },
                    );
                }
            });
            offset += parsed.consumed;
            if bytes.get(offset) == Some(&b'\n') {
                offset += 1;
            }
        }
        if offset == 0 {
            raw
        } else {
            raw.advance(offset)
        }
    }
}

fn record_blank<'a>(
    gaps: &mut [u8; MAX_CONTAINER_DEPTH + 1],
    mask: &mut u128,
    containers: &[ContainerKind<'a>],
    physical: bool,
    mut owners: u128,
) {
    if physical {
        let mut inner_from = 0usize;
        for (i, c) in containers.iter().enumerate() {
            if c.is_details() {
                inner_from = i + 1;
            }
        }
        if inner_from == 0 {
            gaps[0] = gaps[0].saturating_add(1).min(MAX_SOURCE_BLANK_LINES);
            *mask |= 1u128;
        }
        for (i, c) in containers.iter().enumerate() {
            if i + 1 < inner_from {
                continue;
            }
            if !c.is_list() {
                gaps[i + 1] = gaps[i + 1].saturating_add(1).min(MAX_SOURCE_BLANK_LINES);
                *mask |= 1u128 << (i + 1);
            }
        }
    } else {
        while owners != 0 {
            let i = owners.trailing_zeros() as usize;
            gaps[i] = gaps[i].saturating_add(1).min(MAX_SOURCE_BLANK_LINES);
            *mask |= 1u128 << i;
            owners &= owners - 1;
        }
    }
}

fn record_list<'a>(pending: &mut u128, containers: &[ContainerKind<'a>], depth: usize) {
    let limit = depth.min(containers.len());
    for i in (0..limit).rev() {
        if containers[i].is_list() {
            *pending |= 1u128 << i;
            return;
        }
    }
}

fn try_open_blockquote(line: &str, col: usize, off: usize) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    let (sub_col, sub_off) = measure_indent(&bytes[off..]);
    let probe = off + sub_off;
    if sub_col >= 4 || probe >= bytes.len() || bytes[probe] != b'>' {
        return None;
    }
    let mut nc = col + sub_col + 1;
    let mut no = probe + 1;
    if no < bytes.len() {
        if bytes[no] == b' ' {
            nc += 1;
            no += 1;
        } else if bytes[no] == b'\t' {
            nc += 4 - (nc & 3);
            no += 1;
        }
    }
    Some((nc, no))
}

fn try_open_list_marker(
    line: &str,
    col: usize,
    off: usize,
    interrupting: bool,
) -> Option<ListMarker> {
    let bytes = line.as_bytes();
    let (sub_col, sub_off) = measure_indent(&bytes[off..]);
    if sub_col >= 4 {
        return None;
    }
    let marker_off = off + sub_off;
    let marker_col = col + sub_col;
    if marker_off >= bytes.len() {
        return None;
    }
    let b = bytes[marker_off];
    let (kind, marker_end) = if b == b'-' || b == b'+' || b == b'*' {
        (ListKind::Bullet { marker: b }, marker_off + 1)
    } else if b.is_ascii_digit() {
        let mut i = marker_off;
        let mut start = 0u32;
        while i < bytes.len() && bytes[i].is_ascii_digit() && i - marker_off < 9 {
            start = start * 10 + u32::from(bytes[i] - b'0');
            i += 1;
        }
        if i >= bytes.len()
            || (bytes[i] != b'.' && bytes[i] != b')')
            || (interrupting && start != 1)
        {
            return None;
        }
        (
            ListKind::Ordered {
                start,
                delimiter: bytes[i],
            },
            i + 1,
        )
    } else {
        return None;
    };

    if marker_end < bytes.len() && bytes[marker_end] != b' ' && bytes[marker_end] != b'\t' {
        return None;
    }
    let tail = &bytes[marker_end..];
    let tail_blank = marker_end >= bytes.len() || is_blank(tail);
    if interrupting && tail_blank {
        return None;
    }
    let after_marker = marker_col + marker_end - marker_off;
    let (nc, no) = if tail_blank {
        (after_marker + 1, bytes.len())
    } else {
        let (ws_col, ws_off) = measure_indent(tail);
        if ws_col >= 5 {
            (after_marker + 1, marker_end + 1)
        } else {
            (after_marker + ws_col, marker_end + ws_off)
        }
    };
    Some(ListMarker {
        kind,
        indent: nc,
        col_after: nc,
        off_after: no,
    })
}

#[inline]
fn lists_compatible(a: ListKind, b: ListKind) -> bool {
    match (a, b) {
        (ListKind::Bullet { marker: ma }, ListKind::Bullet { marker: mb }) => ma == mb,
        (ListKind::Ordered { delimiter: da, .. }, ListKind::Ordered { delimiter: db, .. }) => {
            da == db
        }
        _ => false,
    }
}

fn detect_task_marker(children: &mut [RawBlock<'_>], text_buf: &str) -> Option<bool> {
    let Some(RawBlock::Paragraph(text)) = children.first_mut() else {
        return None;
    };
    let b = text.as_str(text_buf).as_bytes();
    if b.len() >= 4 && b[0] == b'[' && b[2] == b']' && b[3] == b' ' {
        let checked = match b[1] {
            b' ' => Some(false),
            b'x' | b'X' => Some(true),
            _ => None,
        };
        if checked.is_some() {
            *text = text.advance(4);
            return checked;
        }
    }
    None
}

#[inline]
fn consume_cols(line: &[u8], start_col: usize, target: usize) -> (usize, usize) {
    let mut col = start_col;
    let mut off = 0usize;
    while col < target && off < line.len() {
        match line[off] {
            b' ' => col += 1,
            b'\t' => col += 4 - (col & 3),
            _ => break,
        }
        off += 1;
    }
    (col, off)
}

fn parse_atx_heading(s: &str) -> Option<(u8, &str)> {
    let b = s.as_bytes();
    if b.first() != Some(&b'#') {
        return None;
    }
    let mut n = 0usize;
    while n < b.len() && b[n] == b'#' {
        n += 1;
    }
    if n > 6 || (n < b.len() && b[n] != b' ' && b[n] != b'\t') {
        return None;
    }
    let mut core = trim_ascii_ws(&s[n..]);
    let cb = core.as_bytes();
    let mut i = cb.len();
    while i > 0 && cb[i - 1] == b'#' {
        i -= 1;
    }
    if i < cb.len() {
        if i == 0 {
            core = "";
        } else if cb[i - 1] == b' ' || cb[i - 1] == b'\t' {
            core = trim_ascii_ws(&core[..i]);
        }
    }
    Some((n as u8, core))
}

fn parse_setext_underline(s: &str) -> Option<u8> {
    let b = s.as_bytes();
    let first = *b.first()?;
    if first != b'=' && first != b'-' {
        return None;
    }
    let mut i = 0usize;
    while i < b.len() && b[i] == first {
        i += 1;
    }
    if !is_blank(&b[i..]) {
        return None;
    }
    Some(if first == b'=' { 1 } else { 2 })
}

fn is_fence_open_check(s: &str) -> bool {
    let b = s.as_bytes();
    let Some(&first) = b.first() else {
        return false;
    };
    if first != b'`' && first != b'~' {
        return false;
    }
    let mut i = 0usize;
    while i < b.len() && b[i] == first {
        i += 1;
    }
    i >= 3 && (first != b'`' || !b[i..].contains(&b'`'))
}

fn parse_fence_open<'a>(s: &'a str, text_buf: &mut String) -> Option<(u8, usize, RawText<'a>)> {
    let b = s.as_bytes();
    let first = *b.first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let mut i = 0usize;
    while i < b.len() && b[i] == first {
        i += 1;
    }
    if i < 3 || (first == b'`' && b[i..].contains(&b'`')) {
        return None;
    }
    let info = trim_ascii_ws(&s[i..]);
    if let Some((first_ctrl, _)) = info.char_indices().find(|&(_, ch)| is_control_char(ch)) {
        let start = text_buf.len();
        text_buf.push_str(&info[..first_ctrl]);
        for ch in info[first_ctrl..].chars() {
            if !is_control_char(ch) {
                text_buf.push(ch);
            }
        }
        Some((first, i, RawText::Buf(start, text_buf.len())))
    } else {
        Some((first, i, RawText::Borrowed(info)))
    }
}

fn is_close_fence(s: &str, fence: u8, count: usize) -> bool {
    let b = s.as_bytes();
    let (col, off) = measure_indent(b);
    if col >= 4 {
        return false;
    }
    let mut i = off;
    while i < b.len() && b[i] == fence {
        i += 1;
    }
    i - off >= count && is_blank(&b[i..])
}

#[inline]
fn is_math_fence(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0] == b'$' && b[1] == b'$' && b.get(2) != Some(&b'$') && is_blank(&b[2..])
}

#[inline]
fn is_math_close(s: &str) -> bool {
    let (col, off) = measure_indent(s.as_bytes());
    col < 4 && is_math_fence(&s[off..])
}

#[inline]
fn indented_strip(line: &str, off: usize) -> &str {
    let (_, consumed) = consume_cols(&line.as_bytes()[off..], 0, 4);
    &line[off + consumed..]
}

#[inline]
fn strip_n_leading_spaces(s: &str, n: usize) -> &str {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < n && i < b.len() && b[i] == b' ' {
        i += 1;
    }
    &s[i..]
}

#[inline]
fn fast_trim_str(s: &str) -> &str {
    let b = s.as_bytes();
    let mut lo = 0;
    let mut hi = b.len();
    while lo < hi && matches!(b[lo], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        lo += 1;
    }
    while hi > lo && matches!(b[hi - 1], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        hi -= 1;
    }
    if lo < hi && (b[lo] >= 0x80 || b[hi - 1] >= 0x80) {
        s[lo..hi].trim()
    } else {
        &s[lo..hi]
    }
}

fn parse_table_delim_row(line: &str) -> Option<Vec<Alignment>> {
    let b = line.as_bytes();
    let mut has_dash = false;
    for &byte in b {
        match byte {
            b'-' => has_dash = true,
            b' ' | b'\t' | 0x0b | 0x0c | b'|' | b':' | 0x80..=0xff => {}
            _ => return None,
        }
    }
    if !has_dash {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = b.len();
    while lo < hi && (b[lo] == b' ' || b[lo] == b'\t') {
        lo += 1;
    }
    while hi > lo && (b[hi - 1] == b' ' || b[hi - 1] == b'\t') {
        hi -= 1;
    }
    if lo < hi && b[lo] == b'|' {
        lo += 1;
    }
    if hi > lo && b[hi - 1] == b'|' && (hi < 2 || b[hi - 2] != b'\\') {
        hi -= 1;
    }
    let mut alignments = Vec::new();
    let mut start = lo;
    let mut k = lo;
    loop {
        if k == hi || b[k] == b'|' {
            if alignments.len() >= MAX_TABLE_COLUMNS {
                return None;
            }
            let s = fast_trim_str(&line[start..k]).as_bytes();
            if s.is_empty() {
                return None;
            }
            let left = s[0] == b':';
            let right = s[s.len() - 1] == b':';
            let slo = usize::from(left);
            let shi = s.len() - usize::from(right);
            if slo >= shi || !s[slo..shi].iter().all(|&c| c == b'-') {
                return None;
            }
            alignments.push(match (left, right) {
                (true, true) => Alignment::Center,
                (true, false) => Alignment::Left,
                (false, true) => Alignment::Right,
                (false, false) => Alignment::None,
            });
            if k == hi {
                break;
            }
            k += 1;
            start = k;
        } else {
            k += 1;
        }
    }
    if alignments.is_empty() {
        return None;
    }
    Some(alignments)
}

#[inline]
fn table_row_bounds(b: &[u8]) -> (usize, usize) {
    let mut lo = 0usize;
    let mut hi = b.len();
    while lo < hi && (b[lo] == b' ' || b[lo] == b'\t') {
        lo += 1;
    }
    while hi > lo && (b[hi - 1] == b' ' || b[hi - 1] == b'\t') {
        hi -= 1;
    }
    if lo < hi && b[lo] == b'|' {
        lo += 1;
    }
    if hi > lo && b[hi - 1] == b'|' && (hi < 2 || b[hi - 2] != b'\\') {
        hi -= 1;
    }
    (lo, hi)
}

/// Split a table header row into `out`, appending any `\|`-escaped cells into
/// the shared `text_buf` slab (zero per-cell `String` allocations).
fn split_table_row_into<'a>(line: &'a str, text_buf: &mut String, out: &mut Vec<RawText<'a>>) {
    let b = line.as_bytes();
    let (lo, hi) = table_row_bounds(b);
    let mut esc_start: Option<usize> = None;
    let mut start = lo;
    let mut k = lo;
    while k < hi {
        let byte = b[k];
        if byte == b'\\' && k + 1 < hi && b[k + 1] == b'|' {
            if esc_start.is_none() {
                esc_start = Some(text_buf.len());
            }
            text_buf.push_str(&line[start..k]);
            text_buf.push('|');
            k += 2;
            start = k;
            continue;
        }
        if byte == b'|' {
            out.push(finish_table_cell(
                esc_start.take(),
                &line[start..k],
                text_buf,
            ));
            k += 1;
            start = k;
            continue;
        }
        k += 1;
    }
    out.push(finish_table_cell(esc_start, &line[start..hi], text_buf));
}

/// Split a table body row directly into the flat `cells` vector, writing
/// exactly `cols` entries (truncating extra columns or padding with `""`).
fn split_table_row_fixed<'a>(
    line: &'a str,
    cols: usize,
    text_buf: &mut String,
    cells: &mut Vec<RawText<'a>>,
) {
    let b = line.as_bytes();
    let (lo, hi) = table_row_bounds(b);
    cells.reserve(cols);
    let mut written = 0usize;
    let mut esc_start: Option<usize> = None;
    let mut start = lo;
    let mut k = lo;
    while k < hi {
        if written == cols {
            return;
        }
        let byte = b[k];
        if byte == b'\\' && k + 1 < hi && b[k + 1] == b'|' {
            if esc_start.is_none() {
                esc_start = Some(text_buf.len());
            }
            text_buf.push_str(&line[start..k]);
            text_buf.push('|');
            k += 2;
            start = k;
            continue;
        }
        if byte == b'|' {
            cells.push(finish_table_cell(
                esc_start.take(),
                &line[start..k],
                text_buf,
            ));
            written += 1;
            k += 1;
            start = k;
            continue;
        }
        k += 1;
    }
    if written < cols {
        cells.push(finish_table_cell(esc_start, &line[start..hi], text_buf));
        written += 1;
        while written < cols {
            cells.push(RawText::Borrowed(""));
            written += 1;
        }
    }
}

#[inline]
fn fast_trim_bounds(s: &str) -> (usize, usize) {
    let b = s.as_bytes();
    let mut lo = 0;
    let mut hi = b.len();
    while lo < hi && matches!(b[lo], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        lo += 1;
    }
    while hi > lo && matches!(b[hi - 1], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        hi -= 1;
    }
    if lo < hi && (b[lo] >= 0x80 || b[hi - 1] >= 0x80) {
        let sub = &s[lo..hi];
        let trimmed_start = sub.trim_start();
        let lead = sub.len() - trimmed_start.len();
        let trimmed = trimmed_start.trim_end();
        (lo + lead, lo + lead + trimmed.len())
    } else {
        (lo, hi)
    }
}

#[inline]
fn finish_table_cell<'a>(
    esc_start: Option<usize>,
    tail: &'a str,
    text_buf: &mut String,
) -> RawText<'a> {
    match esc_start {
        Some(buf_start) => {
            text_buf.push_str(tail);
            let (lead, end) = fast_trim_bounds(&text_buf[buf_start..]);
            RawText::Buf(buf_start + lead, buf_start + end)
        }
        None => RawText::Borrowed(fast_trim_str(tail)),
    }
}

fn is_thematic_break(s: &str) -> bool {
    let b = s.as_bytes();
    let Some(&first) = b.first() else {
        return false;
    };
    if first != b'-' && first != b'*' && first != b'_' {
        return false;
    }
    let mut count = 0usize;
    for &byte in b {
        if byte == first {
            count += 1;
        } else if byte != b' ' && byte != b'\t' {
            return false;
        }
    }
    count >= 3
}

struct ParsedRefDef<'a> {
    label: &'a str,
    dest: Cow<'a, str>,
    title: Option<Cow<'a, str>>,
    consumed: usize,
}

fn parse_one_ref_def(s: &str) -> Option<ParsedRefDef<'_>> {
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut col = 0usize;
    while col < 4 && i < b.len() && b[i] == b' ' {
        i += 1;
        col += 1;
    }
    if col >= 4 || i >= b.len() || b[i] != b'[' {
        return None;
    }
    let label_start = i + 1;
    let mut j = label_start;
    while j < b.len() && b[j] != b']' {
        if b[j] == b'\\' && j + 1 < b.len() {
            j += 2;
        } else {
            j += 1;
        }
        if j - label_start > 999 {
            return None;
        }
    }
    if j >= b.len() || b[j] != b']' {
        return None;
    }
    let label = &s[label_start..j];
    if label.trim().is_empty() {
        return None;
    }
    i = j + 1;
    if i >= b.len() || b[i] != b':' {
        return None;
    }
    i = skip_ws_and_one_newline(b, i + 1);
    if i >= b.len() {
        return None;
    }
    let (dest, ni) = parse_link_destination(s, i)?;
    i = ni;
    let after_dest = i;
    let mut ws = skip_inline_ws(b, after_dest);
    if ws < b.len() && b[ws] == b'\n' {
        ws += 1;
    }
    let title_start = skip_inline_ws(b, ws);
    let mut title_out = None;
    let mut end = i;
    if title_start < b.len()
        && matches!(b[title_start], b'"' | b'\'' | b'(')
        && let Some((title, te)) = parse_link_title(s, title_start)
    {
        let after = skip_inline_ws(b, te);
        if after >= b.len() || b[after] == b'\n' {
            title_out = Some(title);
            end = after;
        }
    }
    if title_out.is_none() {
        let after = skip_inline_ws(b, after_dest);
        if after < b.len() && b[after] != b'\n' {
            return None;
        }
        end = after;
    }
    Some(ParsedRefDef {
        label,
        dest,
        title: title_out,
        consumed: end,
    })
}

pub(crate) fn parse_link_destination(s: &str, i: usize) -> Option<(Cow<'_, str>, usize)> {
    let b = s.as_bytes();
    if i >= b.len() {
        return None;
    }
    if b[i] == b'<' {
        let mut j = i + 1;
        while j < b.len() && b[j] != b'>' {
            let byte = b[j];
            if byte == b'<' || byte < 0x20 || byte == 0x7f {
                return None;
            }
            if byte == b'\\' && j + 1 < b.len() && is_ascii_punct(b[j + 1]) {
                j += 2;
                continue;
            }
            j += 1;
        }
        if j >= b.len() {
            return None;
        }
        return Some((decode_punctuation(&s[i + 1..j]), j + 1));
    }
    let mut j = i;
    let mut depth = 0usize;
    while j < b.len() {
        let byte = b[j];
        if byte == b' ' || byte == b'\t' || byte == b'\n' || byte < 0x20 || byte == 0x7f {
            break;
        }
        if byte == b'\\' && j + 1 < b.len() && is_ascii_punct(b[j + 1]) {
            j += 2;
            continue;
        }
        if byte == b'(' {
            depth += 1;
        } else if byte == b')' {
            if depth == 0 {
                break;
            }
            depth -= 1;
        }
        j += 1;
    }
    if i == j || depth != 0 {
        return None;
    }
    Some((decode_punctuation(&s[i..j]), j))
}

pub(crate) fn parse_link_title(s: &str, i: usize) -> Option<(Cow<'_, str>, usize)> {
    let b = s.as_bytes();
    if i >= b.len() {
        return None;
    }
    let open = b[i];
    let close = match open {
        b'"' => b'"',
        b'\'' => b'\'',
        b'(' => b')',
        _ => return None,
    };
    let mut j = i + 1;
    while j < b.len() {
        let byte = b[j];
        if byte == b'\\' && j + 1 < b.len() && is_ascii_punct(b[j + 1]) {
            j += 2;
            continue;
        }
        if byte == close {
            let raw = &s[i + 1..j];
            if raw.chars().any(is_control_char) {
                return None;
            }
            return Some((decode_punctuation(raw), j + 1));
        }
        if open == b'(' && byte == b'(' {
            return None;
        }
        j += 1;
    }
    None
}

fn decode_punctuation(raw: &str) -> Cow<'_, str> {
    let b = raw.as_bytes();
    let mut first = 0usize;
    while first + 1 < b.len() {
        if b[first] == b'\\' && is_ascii_punct(b[first + 1]) {
            break;
        }
        first += 1;
    }
    if first + 1 >= b.len() {
        return Cow::Borrowed(raw);
    }
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(&b[..first]);
    let mut i = first;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() && is_ascii_punct(b[i + 1]) {
            i += 1;
        }
        out.push(b[i]);
        i += 1;
    }
    // Removing ASCII '\\' before ASCII punctuation preserves UTF-8 validity.
    Cow::Owned(String::from_utf8(out).unwrap_or_else(|_| raw.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ref_map_growth_upsert_and_unicode_keys() {
        let mut m = RefMap::default();
        assert!(m.get("").is_none() && m.is_empty());
        let keys: Vec<String> = (0..512usize).map(|i| format!("k{i:04}")).collect();
        for key in &keys {
            m.set(
                key.clone(),
                LinkRef {
                    dest: key.clone(),
                    title: Some("original".into()),
                },
            );
        }
        assert_eq!(m.len(), keys.len());
        for key in &keys {
            let v = m.get(key).expect("present");
            assert_eq!(v.dest, *key);
            assert_eq!(v.title.as_deref(), Some("original"));
            m.set(
                key.clone(),
                LinkRef {
                    dest: key.clone(),
                    title: None,
                },
            );
        }
        assert_eq!(m.len(), keys.len());
        for key in &keys {
            let v = m.get(key).expect("present");
            assert_eq!(v.dest, *key);
            assert!(v.title.is_none());
        }
        for key in ["", "日本語", "café", "αβ"] {
            m.set(
                key.to_owned(),
                LinkRef {
                    dest: key.to_owned(),
                    title: Some("Unicode or empty".into()),
                },
            );
            let v = m.get(key).expect("present");
            assert_eq!(v.dest, key);
            assert_eq!(v.title.as_deref(), Some("Unicode or empty"));
        }
        assert_eq!(m.len(), keys.len() + 4);
        assert!(m.get("not present").is_none());
    }
}
