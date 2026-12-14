//! Bounded `<details>` / `<summary>` structural disclosure grammar.
//!
//! Test builds instrument scan and collector work via a thread-local counter
//! with zero overhead in non-test builds.

use std::borrow::Cow;
use std::collections::HashMap;

use crate::tables::{is_alnum, is_alpha, is_attr_cont};

pub(crate) const MAX_DETAILS_TAG_BYTES: usize = 4096;
pub(crate) const MAX_DETAILS_SCAN_BYTES: usize = 65536;

#[cfg(test)]
std::thread_local! {
    static DETAILS_WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[inline(always)]
pub(crate) fn details_work_reset() {
    #[cfg(test)]
    DETAILS_WORK.with(|c| c.set(0));
}

#[cfg(test)]
pub(crate) fn details_work_get() -> u64 {
    DETAILS_WORK.with(std::cell::Cell::get)
}

#[inline(always)]
fn details_charge(n: usize) {
    #[cfg(test)]
    DETAILS_WORK.with(|c| c.set(c.get().saturating_add(n as u64)));
    #[cfg(not(test))]
    let _ = n;
}

pub(crate) fn details_window(input: &str) -> usize {
    floor_char_boundary(input, input.len().min(MAX_DETAILS_SCAN_BYTES))
}

#[inline]
fn floor_char_boundary(s: &str, end: usize) -> usize {
    let b = s.as_bytes();
    let mut i = end.min(b.len());
    while i > 0 && i < b.len() && (b[i] & 0xc0) == 0x80 {
        i -= 1;
    }
    i
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DetailsOpen {
    pub(crate) open: bool,
    pub(crate) tag_end: usize,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DetailsClose {
    pub(crate) tag_end: usize,
}

#[derive(Debug)]
pub(crate) enum SummaryLine<'a> {
    NotSummary,
    Complete(Cow<'a, str>),
    OpenOnly(&'a str),
    Malformed,
}

#[derive(Debug)]
pub(crate) enum SummaryContinue {
    Complete(String),
    StillOpen,
    Malformed,
}

#[derive(Debug, Clone, Copy)]
struct DetailsDeferred {
    rel_start: usize,
    tag_end: usize,
    trailing_ws_only: bool,
}

#[derive(Debug, Clone, Copy)]
struct DetailsTick {
    start: usize,
    length: usize,
}

/// Fast small-length index with `HashMap` fallback for backtick runs >= 32.
#[derive(Debug, Default)]
pub(crate) struct RunLenMap {
    small: [u32; 32],
    large: Option<HashMap<usize, usize>>,
}

impl RunLenMap {
    #[inline]
    pub(crate) fn get(&self, len: usize) -> Option<usize> {
        if len < self.small.len() {
            let v = self.small[len];
            if v == 0 { None } else { Some((v - 1) as usize) }
        } else {
            self.large.as_ref().and_then(|m| m.get(&len).copied())
        }
    }

    #[inline]
    pub(crate) fn set(&mut self, len: usize, value: usize) {
        if len < self.small.len() {
            self.small[len] = (value + 1) as u32;
        } else {
            self.large
                .get_or_insert_with(HashMap::new)
                .insert(len, value);
        }
    }

    #[inline]
    pub(crate) fn delete(&mut self, len: usize) {
        if len < self.small.len() {
            self.small[len] = 0;
        } else if let Some(m) = self.large.as_mut() {
            m.remove(&len);
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct SummaryCollector {
    bytes: Vec<u8>,
    unmatched: Vec<DetailsTick>,
    unmatched_by_length: RunLenMap,
    deferred_closers: Vec<DetailsDeferred>,
}

impl SummaryCollector {
    pub(crate) fn from_after_open(after_open: &str) -> Self {
        let mut c = Self::default();
        let _ = c.push_segment(after_open, usize::MAX, true);
        c
    }

    #[inline]
    pub(crate) fn inner(&self) -> &str {
        // All pushed bytes come from valid UTF-8 slices or ASCII `\n`.
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    #[inline]
    pub(crate) fn has_unmatched(&self) -> bool {
        !self.unmatched.is_empty()
    }

    pub(crate) fn push_line(&mut self, next_line: &str, max_bytes: usize) -> SummaryContinue {
        details_charge(1);
        let (next, _) = trim_leading(next_line);
        if next.as_bytes().first() == Some(&b'<') && summary_looks_open(next) {
            return SummaryContinue::Malformed;
        }
        self.push_segment(next, max_bytes, false)
    }

    pub(crate) fn finalize(&self) -> Option<(String, Vec<String>)> {
        for closer in &self.deferred_closers {
            if !closer.trailing_ws_only {
                continue;
            }
            let text = self.inner();
            if closer.rel_start > text.len() || closer.tag_end > text.len() {
                return None;
            }
            let bytes = text.as_bytes();
            let mut lines = Vec::new();
            let mut start = closer.tag_end;
            while start < bytes.len() && bytes[start] != b'\n' {
                start += 1;
            }
            if start < bytes.len() {
                start += 1;
                let mut i = start;
                while i <= bytes.len() {
                    if i == bytes.len() || bytes[i] == b'\n' {
                        lines.push(text[start..i].to_owned());
                        start = i + 1;
                    }
                    i += 1;
                }
            }
            let inner = text[..summary_inner_end(closer.rel_start, bytes)].to_owned();
            return Some((inner, lines));
        }
        None
    }

    fn push_segment(&mut self, text: &str, max_bytes: usize, first: bool) -> SummaryContinue {
        let take = floor_char_boundary(text, text.len().min(max_bytes));
        let sliced = &text[..take];
        let join = !first && !self.bytes.is_empty();
        let from = self.bytes.len() + usize::from(join);
        details_charge(sliced.len() + usize::from(join));
        if join {
            self.bytes.push(b'\n');
        }
        self.bytes.extend_from_slice(sliced.as_bytes());
        match self.scan_from(from) {
            CloseSeek::Found(rel_start, tag_end) => {
                if !trailing_ws(&self.bytes, tag_end) {
                    return SummaryContinue::Malformed;
                }
                let end = summary_inner_end(rel_start, &self.bytes);
                let inner = self.inner()[..end].to_owned();
                SummaryContinue::Complete(inner)
            }
            CloseSeek::Absent => SummaryContinue::StillOpen,
            CloseSeek::Malformed => SummaryContinue::Malformed,
        }
    }

    fn scan_from(&mut self, from: usize) -> CloseSeek {
        let limit = self.bytes.len();
        let mut i = from;
        while i < limit {
            details_charge(1);
            let b = self.bytes[i];
            if b == b'`' {
                let mut end = i;
                while end < limit && self.bytes[end] == b'`' {
                    details_charge(1);
                    end += 1;
                }
                let run_len = end - i;
                details_charge(1);
                if let Some(opener_index) = self.unmatched_by_length.get(run_len) {
                    let opener_start = self.unmatched[opener_index].start;
                    while self.unmatched.len() > opener_index {
                        details_charge(1);
                        if let Some(last) = self.unmatched.pop() {
                            self.unmatched_by_length.delete(last.length);
                        }
                    }
                    while let Some(last_def) = self.deferred_closers.last() {
                        if last_def.rel_start > opener_start {
                            details_charge(1);
                            self.deferred_closers.pop();
                        } else {
                            break;
                        }
                    }
                } else {
                    self.unmatched_by_length.set(run_len, self.unmatched.len());
                    self.unmatched.push(DetailsTick {
                        start: i,
                        length: run_len,
                    });
                }
                i = end;
                continue;
            }
            if b == b'<'
                && byte_is(&self.bytes, i + 1, b'/')
                && match_name(&self.bytes[i + 2..], b"summary")
            {
                let mut j = i + 2 + "summary".len();
                if tag_boundary(&self.bytes, j) {
                    j = skip_ws(&self.bytes, j);
                    if byte_is(&self.bytes, j, b'>') {
                        let tag_end = j + 1;
                        if tag_end - i > MAX_DETAILS_TAG_BYTES {
                            return CloseSeek::Malformed;
                        }
                        if !self.unmatched.is_empty() {
                            let ws_only = trailing_ws(&self.bytes, tag_end);
                            self.deferred_closers.push(DetailsDeferred {
                                rel_start: i,
                                tag_end,
                                trailing_ws_only: ws_only,
                            });
                            i = tag_end;
                            continue;
                        }
                        return CloseSeek::Found(i, tag_end);
                    }
                    return CloseSeek::Malformed;
                }
            }
            i += 1;
        }
        CloseSeek::Absent
    }
}

enum CloseSeek {
    Found(usize, usize),
    Absent,
    Malformed,
}

#[inline]
fn summary_inner_end(start: usize, inner: &[u8]) -> usize {
    if start > 0 && inner[start - 1] == b'\n' {
        start - 1
    } else {
        start
    }
}

#[inline]
fn trailing_ws(text: &[u8], from: usize) -> bool {
    let mut i = from;
    while i < text.len() && text[i] != b'\n' && text[i] != b'\r' {
        if text[i] != b' ' && text[i] != b'\t' {
            return false;
        }
        i += 1;
    }
    true
}

pub(crate) fn parse_details_opener_line(line: &str) -> Option<DetailsOpen> {
    details_charge(1);
    let (body, start) = trim_line(line);
    let b = body.as_bytes();
    if b.first() != Some(&b'<') {
        return None;
    }
    let parsed = parse_open(b, b"details")?;
    if parsed.self_closing || !only_ws(&b[parsed.tag_end..]) {
        return None;
    }
    Some(DetailsOpen {
        open: parsed.has_open_attr,
        tag_end: start + parsed.tag_end,
    })
}

pub(crate) fn parse_details_closer_line(line: &str) -> Option<DetailsClose> {
    details_charge(1);
    let (body, start) = trim_line(line);
    let b = body.as_bytes();
    if b.first() != Some(&b'<') {
        return None;
    }
    let tag_end = parse_close(b, b"details")?;
    if !only_ws(&b[tag_end..]) {
        return None;
    }
    Some(DetailsClose {
        tag_end: start + tag_end,
    })
}

#[cfg(test)]
pub(crate) fn parse_summary_line(line: &str) -> SummaryLine<'_> {
    parse_summary_line_bounded(line, usize::MAX)
}

pub(crate) fn parse_summary_line_bounded(line: &str, max_bytes: usize) -> SummaryLine<'_> {
    details_charge(1);
    let (body, _) = trim_leading(line);
    let b = body.as_bytes();
    if b.first() != Some(&b'<') {
        return SummaryLine::NotSummary;
    }
    let Some(open) = parse_open(b, b"summary") else {
        return if summary_looks_open(body) {
            SummaryLine::Malformed
        } else {
            SummaryLine::NotSummary
        };
    };
    if open.self_closing {
        return SummaryLine::Malformed;
    }
    let budget = max_bytes.saturating_sub(open.tag_end);
    let rest = &body[open.tag_end..];
    let take = floor_char_boundary(rest, rest.len().min(budget));
    let sliced = &rest[..take];
    let sb = sliced.as_bytes();
    // Single-pass zero-allocation scan for one-line summaries; fall back to
    // SummaryCollector only if a backtick is encountered.
    let mut i = 0usize;
    while i < sb.len() {
        details_charge(1);
        let byte = sb[i];
        if byte == b'`' {
            let mut c = SummaryCollector::default();
            return match c.push_segment(sliced, usize::MAX, true) {
                SummaryContinue::Complete(inner) => SummaryLine::Complete(Cow::Owned(inner)),
                SummaryContinue::StillOpen => SummaryLine::OpenOnly(sliced),
                SummaryContinue::Malformed => SummaryLine::Malformed,
            };
        }
        if byte == b'<' && byte_is(sb, i + 1, b'/') && match_name(&sb[i + 2..], b"summary") {
            let mut j = i + 2 + "summary".len();
            if tag_boundary(sb, j) {
                j = skip_ws(sb, j);
                if byte_is(sb, j, b'>') {
                    let tag_end = j + 1;
                    if tag_end - i > MAX_DETAILS_TAG_BYTES || !trailing_ws(sb, tag_end) {
                        return SummaryLine::Malformed;
                    }
                    let end = summary_inner_end(i, sb);
                    return SummaryLine::Complete(Cow::Borrowed(&sliced[..end]));
                }
                return SummaryLine::Malformed;
            }
        }
        i += 1;
    }
    SummaryLine::OpenOnly(sliced)
}

#[cfg(test)]
pub(crate) fn continue_summary(accumulated: &str, next_line: &str) -> SummaryContinue {
    let mut c = SummaryCollector::from_after_open(accumulated);
    c.push_line(next_line, usize::MAX)
}

fn summary_looks_open(body: &str) -> bool {
    let b = body.as_bytes();
    b.first() == Some(&b'<') && match_name(&b[1..], b"summary")
}

struct ParsedOpen {
    tag_end: usize,
    has_open_attr: bool,
    self_closing: bool,
}

fn parse_open(text: &[u8], name: &[u8]) -> Option<ParsedOpen> {
    if text.first() != Some(&b'<') || byte_is(text, 1, b'/') {
        return None;
    }
    if !match_name(&text[1..], name) {
        return None;
    }
    let mut i = 1 + name.len();
    if !tag_boundary(text, i) {
        return None;
    }
    let mut has_open = false;
    let mut self_closing = false;
    loop {
        if i > MAX_DETAILS_TAG_BYTES {
            return None;
        }
        details_charge(1);
        i = skip_ws(text, i);
        if i >= text.len() || i + 1 > MAX_DETAILS_TAG_BYTES {
            return None;
        }
        match text[i] {
            b'>' => {
                return Some(ParsedOpen {
                    tag_end: i + 1,
                    has_open_attr: has_open,
                    self_closing,
                });
            }
            b'/' => {
                self_closing = true;
                i = skip_ws(text, i + 1);
                if !byte_is(text, i, b'>') || i + 1 > MAX_DETAILS_TAG_BYTES {
                    return None;
                }
                return Some(ParsedOpen {
                    tag_end: i + 1,
                    has_open_attr: has_open,
                    self_closing,
                });
            }
            _ => {
                let (end, is_open) = parse_attr(text, i)?;
                if end > MAX_DETAILS_TAG_BYTES {
                    return None;
                }
                if is_open {
                    has_open = true;
                }
                i = end;
            }
        }
    }
}

fn parse_close(text: &[u8], name: &[u8]) -> Option<usize> {
    if text.len() < 2 || text[0] != b'<' || text[1] != b'/' || !match_name(&text[2..], name) {
        return None;
    }
    let mut i = 2 + name.len();
    if !tag_boundary(text, i) {
        return None;
    }
    i = skip_ws(text, i);
    if !byte_is(text, i, b'>') || i + 1 > MAX_DETAILS_TAG_BYTES {
        return None;
    }
    details_charge(i + 1);
    Some(i + 1)
}

fn parse_attr(text: &[u8], start: usize) -> Option<(usize, bool)> {
    if start >= text.len() || !is_alpha(text[start]) {
        return None;
    }
    let mut i = start + 1;
    while i < text.len() && is_attr_cont(text[i]) {
        i += 1;
    }
    let name = &text[start..i];
    let is_open = name.len() == 4 && match_name(name, b"open");
    i = skip_ws(text, i);
    if !byte_is(text, i, b'=') {
        return Some((i, is_open));
    }
    i = skip_ws(text, i + 1);
    if i >= text.len() {
        return None;
    }
    match text[i] {
        b'"' | b'\'' => {
            let quote = text[i];
            i += 1;
            while i < text.len() && text[i] != quote {
                details_charge(1);
                i += 1;
                if i - start + 1 > MAX_DETAILS_TAG_BYTES {
                    return None;
                }
            }
            if i >= text.len() {
                return None;
            }
            Some((i + 1, is_open))
        }
        b'>' | b'/' => None,
        _ => {
            let val_start = i;
            while i < text.len()
                && text[i] != b' '
                && text[i] != b'\t'
                && text[i] != b'>'
                && text[i] != b'/'
            {
                details_charge(1);
                i += 1;
                if i - start + 1 > MAX_DETAILS_TAG_BYTES {
                    return None;
                }
            }
            if i == val_start {
                return None;
            }
            Some((i, is_open))
        }
    }
}

#[inline]
fn match_name(text: &[u8], name: &[u8]) -> bool {
    text.len() >= name.len() && text[..name.len()].eq_ignore_ascii_case(name)
}

#[inline]
fn byte_is(text: &[u8], i: usize, b: u8) -> bool {
    text.get(i) == Some(&b)
}

#[inline]
fn tag_boundary(text: &[u8], i: usize) -> bool {
    i >= text.len() || !is_alnum(text[i])
}

#[inline]
fn skip_ws(text: &[u8], mut i: usize) -> usize {
    while i < text.len() && (text[i] == b' ' || text[i] == b'\t') {
        details_charge(1);
        i += 1;
    }
    i
}

#[inline]
fn only_ws(text: &[u8]) -> bool {
    text.iter().all(|&b| b == b' ' || b == b'\t')
}

#[inline]
fn trim_line(line: &str) -> (&str, usize) {
    let b = line.as_bytes();
    let mut start = 0;
    let mut end = b.len();
    while start < end && (b[start] == b' ' || b[start] == b'\t') {
        start += 1;
    }
    while end > start && (b[end - 1] == b' ' || b[end - 1] == b'\t') {
        end -= 1;
    }
    (&line[start..end], start)
}

#[inline]
fn trim_leading(line: &str) -> (&str, usize) {
    let b = line.as_bytes();
    let mut start = 0;
    while start < b.len() && (b[start] == b' ' || b[start] == b'\t') {
        start += 1;
    }
    (&line[start..], start)
}

#[inline]
pub(crate) fn summary_inner_is_empty(inner: &str) -> bool {
    inner
        .as_bytes()
        .iter()
        .all(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Block, parse};

    fn no_details(doc: &crate::Document) -> bool {
        doc.blocks
            .iter()
            .all(|b| !matches!(b, Block::Details { .. }))
    }

    #[test]
    fn details_opener_grammar() {
        details_work_reset();
        let a = parse_details_opener_line("  <details>  ").expect("opener");
        assert!(!a.open && a.tag_end == 11);
        for line in ["<DETAILS open>", "<details open=\"false\">"] {
            let b = parse_details_opener_line(line).expect("open attr");
            assert!(b.open);
        }
        for line in [
            "<details opened>",
            "<details data-open=\"1\" class=\"open\">",
            "<details openx>",
            "<details foo='open'>",
            "<details title=\"a>b\">",
        ] {
            let b = parse_details_opener_line(line).expect("non-open attr");
            assert!(!b.open);
        }
        for line in [
            "<detailsx>",
            "<details/>",
            "<details> trailing",
            "<details><summary>x</summary></details>",
        ] {
            assert!(parse_details_opener_line(line).is_none());
        }
    }

    #[test]
    fn details_closer_grammar() {
        for line in ["  </details>  ", "</DETAILS>"] {
            assert!(parse_details_closer_line(line).is_some());
        }
        for line in ["</details foo>", "</detailsx>"] {
            assert!(parse_details_closer_line(line).is_none());
        }
    }

    #[test]
    fn summary_oneline_grammar() {
        assert!(matches!(
            parse_summary_line("<summary>Tap</summary>"),
            SummaryLine::Complete(ref s) if s == "Tap"
        ));
        assert!(matches!(
            parse_summary_line("<summary>`</summary>` more</summary>"),
            SummaryLine::Complete(ref s) if s == "`</summary>` more"
        ));
        assert!(matches!(
            parse_summary_line("<summary>"),
            SummaryLine::OpenOnly(s) if s.is_empty()
        ));
        assert!(matches!(
            parse_summary_line("<summary foo=>"),
            SummaryLine::Malformed
        ));
        assert!(matches!(
            parse_summary_line("hello"),
            SummaryLine::NotSummary
        ));
        assert!(matches!(
            parse_summary_line(&"`".repeat(64)),
            SummaryLine::NotSummary
        ));
    }

    #[test]
    fn summary_multiline_grammar() {
        assert!(matches!(
            continue_summary("", "More **information**"),
            SummaryContinue::StillOpen
        ));
        assert!(matches!(
            continue_summary("More **information**", "</summary>"),
            SummaryContinue::Complete(ref s) if s == "More **information**"
        ));
        assert!(matches!(
            continue_summary("use `literal", "</summary>` here</summary>"),
            SummaryContinue::Complete(ref s) if s == "use `literal\n</summary>` here"
        ));
        let mut c = SummaryCollector::from_after_open("`one");
        assert!(matches!(
            c.push_line("</summary>", usize::MAX),
            SummaryContinue::StillOpen
        ));
        assert!(c.has_unmatched());
        assert!(matches!(
            c.push_line("</details>", usize::MAX),
            SummaryContinue::StillOpen
        ));
        assert!(matches!(
            c.push_line("two`", usize::MAX),
            SummaryContinue::StillOpen
        ));
        assert!(!c.has_unmatched());
        assert!(matches!(
            c.push_line("</summary>", usize::MAX),
            SummaryContinue::Complete(ref s) if s == "`one\n</summary>\n</details>\ntwo`"
        ));
    }

    #[test]
    fn summary_bounded_suffix() {
        details_work_reset();
        let huge = format!("<summary>{}", "z".repeat(1_000_000));
        match parse_summary_line_bounded(&huge, 16) {
            SummaryLine::OpenOnly(after) => assert_eq!(after.len(), 7),
            other => panic!("expected OpenOnly, got {other:?}"),
        }
        assert!(details_work_get() < 8_192);
    }

    #[test]
    fn summary_backticks_linear() {
        let mut prev = 0u64;
        for n in [2_000usize, 4_000, 8_000, 16_000] {
            details_work_reset();
            let _ = continue_summary("after", &"`".repeat(n));
            let work = details_work_get();
            assert!(work <= (n as u64) * 8 + 256);
            if prev > 0 {
                assert!(work <= prev * 3);
            }
            prev = work;
        }
    }

    #[test]
    fn summary_deferred_linear() {
        for n in [500usize, 1_000, 2_000] {
            details_work_reset();
            let mut c = SummaryCollector::from_after_open("`");
            for _ in 0..n {
                let _ = c.push_line("</summary>", usize::MAX);
            }
            for _ in 0..n {
                let _ = c.push_line("``code``", usize::MAX);
            }
            let work = details_work_get();
            assert!(work <= (c.inner().len() as u64) * 16);
            assert!(c.finalize().is_some());
        }
    }

    #[test]
    fn details_tag_inclusive_cap() {
        let pad = "x".repeat(MAX_DETAILS_TAG_BYTES - "<details class=''>".len());
        let exact = format!("<details class='{pad}'>");
        assert_eq!(exact.len(), MAX_DETAILS_TAG_BYTES);
        assert!(parse_details_opener_line(&exact).is_some());
        let over = format!("<details class='{pad}y'>");
        assert!(over.len() > MAX_DETAILS_TAG_BYTES);
        assert!(parse_details_opener_line(&over).is_none());
    }

    #[test]
    fn details_utf8_window() {
        let s = format!("{}émore", "a".repeat(MAX_DETAILS_SCAN_BYTES - 1));
        let w = details_window(&s);
        assert!(w <= MAX_DETAILS_SCAN_BYTES);
        assert!(s.is_char_boundary(w));
        assert_eq!(w, MAX_DETAILS_SCAN_BYTES - 1);
    }

    #[test]
    fn details_failed_openers_linear() {
        let md = format!("{}tail\n", "<details>\n".repeat(200));
        let doc = parse(&md);
        assert!(no_details(&doc));
        assert!(details_work_get() < 200 * 64);
    }

    #[test]
    fn details_first_ticks_linear() {
        let mut prev = 0u64;
        for n in [4_000usize, 8_000, 16_000, 32_000] {
            details_work_reset();
            let md = format!("<details>\n{}\n</details>", "`".repeat(n));
            let _ = parse(&md);
            let work = details_work_get();
            assert!(work <= (n as u64) * 16 + 4_096);
            if prev > 0 {
                assert!(work <= prev * 3);
            }
            prev = work;
        }
        details_work_reset();
        let near_cap = 65_519usize.min(MAX_DETAILS_SCAN_BYTES - 16);
        let md = format!("<details>\n{}\n</details>", "`".repeat(near_cap));
        let _ = parse(&md);
        assert!(details_work_get() <= (near_cap as u64) * 16 + 4_096);
    }

    #[test]
    fn details_summary_ticks_linear() {
        let mut prev = 0u64;
        for n in [4_000usize, 8_000, 16_000, 32_000] {
            details_work_reset();
            let md = format!("<details>\n<summary>{}\n</details>", "`".repeat(n));
            let _ = parse(&md);
            let work = details_work_get();
            assert!(work <= (n as u64) * 16 + 4_096);
            if prev > 0 {
                assert!(work <= prev * 3);
            }
            prev = work;
        }
    }

    #[test]
    fn details_unequal_ticks_linear() {
        details_work_reset();
        let mut md = String::from("<details>\n<summary>");
        for n in 1..=64 {
            md.push_str(&"`".repeat(n));
            md.push('x');
        }
        md.push_str("\n</details>");
        let _ = parse(&md);
        assert!(details_work_get() < 64 * 64 * 8);
    }

    #[test]
    fn details_multiline_linear() {
        let mut prev = 0u64;
        for n in [1_000usize, 2_000, 4_000, 8_000] {
            details_work_reset();
            let md = format!("<details>\n<summary>\n{}</details>", "x\n".repeat(n));
            let _ = parse(&md);
            let work = details_work_get();
            assert!(work <= (md.len() as u64) * 16 + 4_096);
            if prev > 0 {
                assert!(work <= prev * 3);
            }
            prev = work;
        }
        details_work_reset();
        let md = format!("<details>\n<summary>\n{}", "x\n".repeat(32_000));
        let _ = parse(&md);
        assert!(details_work_get() <= (md.len() as u64) * 16 + 4_096);
    }

    #[test]
    fn details_deferred_linear() {
        for n in [500usize, 1_000, 2_000] {
            let md = format!(
                "<details>\n<summary>`\n{}{}",
                "</summary>\n".repeat(n),
                "``code``\n".repeat(n)
            );
            let _ = parse(&md);
            assert!(details_work_get() <= (md.len() as u64) * 16 + 4_096);
        }
    }

    #[test]
    fn run_len_map_growth_upsert_delete_reinsert() {
        let mut m = RunLenMap::default();
        assert_eq!(m.get(0), None);
        m.delete(0);
        for i in 0..512usize {
            m.set(i, i * 7);
        }
        for i in 0..512usize {
            assert_eq!(m.get(i), Some(i * 7));
            m.set(i, i * 11);
        }
        for i in (0..512usize).step_by(3) {
            m.delete(i);
        }
        m.delete(9999);
        for i in 0..512usize {
            if i % 3 == 0 {
                assert_eq!(m.get(i), None);
                m.set(i, i * 11);
            } else {
                assert_eq!(m.get(i), Some(i * 11));
            }
        }
        for i in 0..512usize {
            assert_eq!(m.get(i), Some(i * 11));
            m.delete(i);
        }
        m.set(0, 99);
        assert_eq!(m.get(0), Some(99));
    }
}
