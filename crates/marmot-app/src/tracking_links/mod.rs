//! Composer-side removal of tracking parameters from links in a draft.
//!
//! [`clean_tracking_links`] finds links with [`marmot_markdown::parse`], the
//! parser White Noise clients render messages with, and removes known
//! tracking query components (see `url.rs` for the rules). The AST carries no
//! source positions, so each link is located by searching for its exact URL
//! text, and every single edit is proven by parsing the edited draft again:
//! the edit is kept only if the new document equals the old one except that
//! links whose target was the original URL now target the cleaned URL (with
//! the same change in their visible text, which must not still show a removed
//! parameter). A URL written inside a link label belongs to that label. Code, titles, reference
//! definitions, escapes and every other construct are therefore preserved by
//! that comparison rather than by rules that predict how the parser reads
//! them. Anything the proof cannot cover is left as typed.
//!
//! This is a host-invoked preview, never applied implicitly: hosts call it on
//! the exact text they are about to send, show which links changed, and send
//! either the cleaned text or, if the user keeps the links, the original.

mod url;

#[cfg(test)]
mod tests;

use marmot_markdown::{AutolinkKind, Block, Document, Inline};

use self::url::{CleanedUrl, UrlForm, clean_url};

/// Largest draft, in UTF-8 bytes, that is examined. Longer text is returned
/// unchanged. Equal to the Markdown parse cap applied at the FFI boundary.
pub const MAX_TRACKING_LINK_CLEANUP_INPUT_BYTES: usize = 65_519;

/// Largest number of distinct URLs to clean, and of their source
/// occurrences, that is examined. Text with more is returned unchanged.
const MAX_CANDIDATE_OCCURRENCES: usize = 16;

/// Bound the owned AST's expanded destination and title bytes, including
/// references and images, before copying the parser's borrowed graph.
const MAX_EXPANDED_LINK_BYTES: usize = 256 * 1024;

/// Largest number of parses spent on one call, the initial parse included.
/// If the cleanup has not settled within it, the text is returned unchanged,
/// so a result is never a partial cleanup that a second call would extend.
const MAX_PARSES: usize = 64;

/// Result of [`clean_tracking_links`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrackingLinkCleanup {
    /// The draft with tracking parameters removed. Equal to the input when
    /// `links` is empty.
    pub text: String,
    /// One entry per distinct cleaned URL, ordered by where it first changed
    /// in the input. It records that at least one occurrence changed.
    pub links: Vec<CleanedTrackingLink>,
}

/// One URL whose tracking parameters were removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanedTrackingLink {
    /// The URL as written in the draft.
    pub original: String,
    /// The same URL without its tracking parameters.
    pub cleaned: String,
}

/// Remove known tracking query parameters (for example `utm_*`, `fbclid`,
/// YouTube `si`, X `s`/`t` on posts) from the links in a Markdown draft.
///
/// Pure and deterministic, with no network or storage access. Only links that
/// `marmot_markdown::parse` renders (bare `http(s)://` and `www.` links,
/// `<...>` autolinks and Markdown link destinations) are changed. Everything
/// else in the text, including code, images, link titles and reference
/// definitions that render no link, stays byte-for-byte. Text over
/// [`MAX_TRACKING_LINK_CLEANUP_INPUT_BYTES`], with more than sixteen distinct
/// URLs to clean or more than sixteen occurrences of them is returned unchanged.
/// The same applies if any parse exceeds 256 KiB of expanded link and image
/// data or cleanup does not settle within the parse budget. Applying the function to its own output
/// changes nothing further.
pub fn clean_tracking_links(text: &str) -> TrackingLinkCleanup {
    clean_with_link_budget(text, MAX_EXPANDED_LINK_BYTES)
}

fn clean_with_link_budget(text: &str, max_link_bytes: usize) -> TrackingLinkCleanup {
    let unchanged = || TrackingLinkCleanup {
        text: text.to_owned(),
        links: Vec::new(),
    };
    if text.len() > MAX_TRACKING_LINK_CLEANUP_INPUT_BYTES
        || !text.contains('?')
        || !(text.contains("://") || text.contains("www."))
    {
        return unchanged();
    }

    let Some((document, reference_indices)) =
        marmot_markdown::parse_with_reference_indices_bounded(text, max_link_bytes)
    else {
        return unchanged();
    };
    let Some(candidates) = candidates(&document) else {
        return unchanged();
    };
    let mut occurrences = 0;
    for candidate in &candidates {
        let left = MAX_CANDIDATE_OCCURRENCES + 1 - occurrences;
        occurrences += text.matches(candidate.original.as_str()).take(left).count();
        if occurrences > MAX_CANDIDATE_OCCURRENCES {
            return unchanged();
        }
    }
    if occurrences == 0 {
        return unchanged();
    }

    let mut cleanup = Cleanup {
        text: text.to_owned(),
        document,
        reference_indices,
        parses: 1,
        max_link_bytes,
        edits: EditLog::default(),
        accepted: Vec::new(),
    };
    // Repeat until a pass changes nothing: an edit can make another
    // occurrence of the same URL editable (for example a reference label once
    // its definition is cleaned). Each accepted edit removes an occurrence, so
    // this ends; a pass that changes nothing is exactly what a second call on
    // the result would do, which makes the function idempotent.
    loop {
        let before = cleanup.accepted.len();
        for candidate in &candidates {
            if cleanup.pass(candidate).is_none() {
                return unchanged();
            }
        }
        if cleanup.accepted.len() == before {
            break;
        }
    }

    let mut accepted = cleanup.accepted;
    accepted.sort_by_key(|(offset, _)| *offset);
    let mut links: Vec<CleanedTrackingLink> = Vec::new();
    for (_, index) in accepted {
        let candidate = &candidates[index];
        if !links.iter().any(|link| link.original == candidate.original) {
            links.push(CleanedTrackingLink {
                original: candidate.original.clone(),
                cleaned: candidate.cleaned.url.clone(),
            });
        }
    }
    TrackingLinkCleanup {
        text: cleanup.text,
        links,
    }
}

/// Working state of one [`clean_tracking_links`] call.
struct Cleanup {
    text: String,
    document: Document,
    reference_indices: Vec<u32>,
    parses: usize,
    max_link_bytes: usize,
    edits: EditLog,
    /// `(input offset of the first edited occurrence, candidate index)`.
    accepted: Vec<(usize, usize)>,
}

impl Cleanup {
    /// Try every occurrence of `candidate` once, left to right. An occurrence
    /// is edited on its own when that is proven safe. Two neighbouring
    /// occurrences of the same URL are tried together only when each was
    /// rejected alone yet changed the document, which covers a link whose
    /// label is its own URL (`[url](url)`) and a label next to the definition
    /// it uses, and keeps an occurrence that renders nothing (an unused
    /// definition, say) from riding along with a real link. `None` when the
    /// parse budget runs out or a trial parse exceeds the expanded link budget.
    fn pass(&mut self, candidate: &Candidate) -> Option<()> {
        let original = candidate.original.as_str();
        let mut from = 0;
        let mut known: Option<(usize, Outcome)> = None;
        while let Some(found) = self.text[from..].find(original) {
            let at = from + found;
            let alone = match known.take() {
                Some((position, outcome)) if position == at => outcome,
                _ => self.try_edit(&[at], candidate)?,
            };
            let at_changes_document = match alone {
                Outcome::Proven(edit) => {
                    from = self.apply(&[at], candidate, edit);
                    continue;
                }
                Outcome::Rejected { changes_document } => changes_document,
            };
            let after = at + original.len();
            let Some(found_next) = self.text[after..].find(original) else {
                break;
            };
            let next = after + found_next;
            let next_changes_document = match self.try_edit(&[next], candidate)? {
                Outcome::Proven(edit) => {
                    from = self.apply(&[next], candidate, edit);
                    continue;
                }
                Outcome::Rejected { changes_document } => changes_document,
            };
            from = next;
            known = Some((
                next,
                Outcome::Rejected {
                    changes_document: next_changes_document,
                },
            ));
            if at_changes_document
                && next_changes_document
                && let Outcome::Proven(edit) = self.try_edit(&[at, next], candidate)?
            {
                from = self.apply(&[at, next], candidate, edit);
                known = None;
            }
        }
        Some(())
    }

    /// Replace `candidate.original` at each of `positions` (ascending,
    /// non-overlapping) and check the result. `None` when the parse budget is
    /// spent or a trial parse exceeds the expanded link budget.
    fn try_edit(&mut self, positions: &[usize], candidate: &Candidate) -> Option<Outcome> {
        if self.parses >= MAX_PARSES {
            return None;
        }
        self.parses += 1;
        let original = candidate.original.as_str();
        let mut text = String::with_capacity(self.text.len());
        let mut copied = 0;
        for &position in positions {
            text.push_str(&self.text[copied..position]);
            text.push_str(&candidate.cleaned.url);
            copied = position + original.len();
        }
        text.push_str(&self.text[copied..]);
        let (document, reference_indices) =
            marmot_markdown::parse_with_reference_indices_bounded(&text, self.max_link_bytes)?;
        // The display AST cannot distinguish editing a reference destination
        // from selecting another definition via its key.
        if reference_indices != self.reference_indices {
            return Some(Outcome::Rejected {
                changes_document: false,
            });
        }
        Some(
            if only_links_changed(&self.document, &document, candidate) {
                Outcome::Proven(Edit { text, document })
            } else {
                Outcome::Rejected {
                    changes_document: document != self.document,
                }
            },
        )
    }

    /// Accept `edit` and return the offset just past its last replacement.
    fn apply(&mut self, positions: &[usize], candidate: &Candidate, edit: Edit) -> usize {
        let index = candidate.index;
        self.accepted
            .push((self.edits.original_offset(positions[0]), index));
        let shrink = candidate.original.len() - candidate.cleaned.url.len();
        let mut end = 0;
        for (count, &position) in positions.iter().enumerate() {
            let edited_at = position - shrink * count;
            self.edits.record(edited_at, shrink);
            end = edited_at + candidate.cleaned.url.len();
        }
        self.text = edit.text;
        self.document = edit.document;
        end
    }
}

enum Outcome {
    /// The edit changes only links to the original URL.
    Proven(Edit),
    /// The edit changes something else, or no link at all.
    Rejected { changes_document: bool },
}

struct Edit {
    text: String,
    document: Document,
}

struct Candidate {
    index: usize,
    original: String,
    form: UrlForm,
    cleaned: CleanedUrl,
    /// Folded key spellings and whether each needs a trailing boundary.
    needles: Vec<Needle>,
}

/// Distinct link targets in `document` that have tracking components to
/// remove, in document order.
fn candidates(document: &Document) -> Option<Vec<Candidate>> {
    let mut found: Vec<Candidate> = Vec::new();
    let mut crowded = false;
    visit_inlines(&document.blocks, &mut |inline| {
        let Some((url, form)) = link_url(inline) else {
            return;
        };
        if crowded || found.iter().any(|candidate| candidate.original == url) {
            return;
        }
        if let Some(cleaned) = clean_url(url, form)
            && !cleaned.url.is_empty()
            && cleaned.url.len() < url.len()
        {
            if found.len() == MAX_CANDIDATE_OCCURRENCES {
                crowded = true;
                return;
            }
            let needles = removed_needles(&cleaned.removed);
            found.push(Candidate {
                index: found.len(),
                original: url.to_owned(),
                form,
                cleaned,
                needles,
            });
        }
    });
    (!crowded).then_some(found)
}

/// The URL a rendered link points to and how it was written.
fn link_url(inline: &Inline) -> Option<(&str, UrlForm)> {
    match inline {
        Inline::Link { dest, .. } => Some((dest, UrlForm::Scheme)),
        Inline::Autolink { url, kind, .. } => match kind {
            AutolinkKind::Uri => Some((url, UrlForm::Scheme)),
            AutolinkKind::Www => Some((url, UrlForm::Www)),
            AutolinkKind::Email => None,
        },
        _ => None,
    }
}

/// Whether `after` differs from `before` only in links to the candidate's
/// original URL that now point to its cleaned URL, with at least one such
/// link. A changed link keeps its title, its classification and its label,
/// except that a bare link to `original` written in the label may become a
/// link to `cleaned` too, and its label must not show a removed component
/// (else the visible text would still promise the tracking the link no
/// longer carries). Links are compared
/// one to one in document order, and the documents must be equal once each
/// link of `before` is replaced by its partner in `after`, so nothing else
/// can change.
fn only_links_changed(before: &Document, after: &Document, candidate: &Candidate) -> bool {
    let before_links = links(before);
    let after_links = links(after);
    if before_links.len() != after_links.len() {
        return false;
    }
    let mut retargeted = 0;
    for (old, new) in before_links.iter().zip(&after_links) {
        if old == new {
            continue;
        }
        if !retargets(old, new, candidate) {
            return false;
        }
        retargeted += 1;
    }
    if retargeted == 0 {
        return false;
    }
    let mut spliced = before.clone();
    let mut partners = after_links.into_iter();
    visit_inlines_mut(&mut spliced.blocks, &mut |inline| {
        if matches!(inline, Inline::Link { .. } | Inline::Autolink { .. })
            && let Some(partner) = partners.next()
        {
            *inline = partner.clone();
        }
    });
    spliced == *after
}

/// Every rendered link in `document`, in document order.
fn links(document: &Document) -> Vec<&Inline> {
    let mut links = Vec::new();
    visit_inlines(&document.blocks, &mut |inline| {
        if matches!(inline, Inline::Link { .. } | Inline::Autolink { .. }) {
            links.push(inline);
        }
    });
    links
}

/// Whether `new` is `old` pointed from the candidate's original URL to its
/// cleaned URL, as [`only_links_changed`] allows.
fn retargets(old: &Inline, new: &Inline, candidate: &Candidate) -> bool {
    let original = candidate.original.as_str();
    let cleaned = candidate.cleaned.url.as_str();
    match (old, new) {
        (
            Inline::Link {
                dest,
                title,
                children,
                classification,
            },
            Inline::Link {
                dest: new_dest,
                title: new_title,
                children: new_children,
                classification: new_classification,
            },
        ) => {
            let mut expected = children.clone();
            retarget_label_links(&mut expected, original, cleaned);
            candidate.form == UrlForm::Scheme
                && dest == original
                && new_dest == cleaned
                && title == new_title
                && classification == new_classification
                && expected == *new_children
                && !label_shows_removed(new_children, candidate)
        }
        (
            Inline::Autolink {
                url,
                kind,
                classification,
            },
            Inline::Autolink {
                url: new_url,
                kind: new_kind,
                classification: new_classification,
            },
        ) => {
            link_url(old).is_some_and(|(_, form)| form == candidate.form)
                && url == original
                && new_url == cleaned
                && kind == new_kind
                && classification == new_classification
        }
        _ => false,
    }
}

/// A label substring that shows a removed key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Needle {
    text: String,
    /// The key must not continue into a longer key (`?si` vs `?since`).
    boundary: bool,
    /// Only counts inside a query (a `?` with no whitespace before the
    /// match), or in a code span.
    in_query: bool,
}

/// A valued parameter is shown by `&key=`, or, inside a query, by a bare
/// `&key`. Outside a query, ordinary labels like "AT&T" do not look like they
/// show an X share parameter.
fn removed_needles(removed: &[String]) -> Vec<Needle> {
    let needle = |text, boundary, in_query| Needle {
        text,
        boundary,
        in_query,
    };
    let mut needles: Vec<_> = removed
        .iter()
        .flat_map(|component| {
            let (raw_key, separator) = component
                .split_once('=')
                .map_or((component.as_str(), ""), |(key, _)| (key, "="));
            let key = folded(raw_key);
            let mut found = vec![
                needle(format!("?{key}"), true, false),
                needle(format!("&{key}{separator}"), separator.is_empty(), false),
            ];
            if !separator.is_empty() {
                found.push(needle(format!("&{key}"), true, true));
            }
            found
        })
        .collect();
    needles.sort_unstable();
    needles.dedup();
    needles
}

/// Whether the visible text of a link label shows one of the candidate's
/// removed keys, in any letter case or percent-encoding. A key can have no
/// value, but it cannot be the prefix of a longer key such as `?since`.
fn label_shows_removed(children: &[Inline], candidate: &Candidate) -> bool {
    let mut label = String::new();
    let mut code_spans = Vec::new();
    flatten_text(children, &mut label, &mut code_spans);

    // Code has a visible boundary of its own, even in a label like
    // "URLs with `?si`s". Also check the complete rendered text.
    std::iter::once((label.as_str(), false))
        .chain(code_spans.into_iter().map(|code| (code, true)))
        .map(|(text, is_code)| (folded(text), is_code))
        .filter(|(text, _)| text.contains(['?', '&']))
        .any(|(text, is_code)| {
            candidate.needles.iter().any(|needle| {
                text.match_indices(needle.text.as_str()).any(|(start, _)| {
                    (!needle.in_query
                        || is_code
                        || text[..start]
                            .rsplit_once('?')
                            .is_some_and(|(_, q)| !q.contains(char::is_whitespace)))
                        && (!needle.boundary
                            || !continues_label_key(&text[start + needle.text.len()..]))
                })
            })
        })
}

fn continues_label_key(suffix: &str) -> bool {
    // Punctuation can be part of a key (e.g. `?si.foo=`), or end a
    // sentence. Non-ASCII prose can follow a key without a space.
    let tail = suffix.trim_start_matches(['-', '.', '~', '%', '+']);
    tail.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        || (tail.len() < suffix.len() && tail.starts_with('='))
}

/// Percent-decode every valid escape in `text` (invalid ones stay as
/// written) and ASCII-lowercase the result, so `?SI=1` and `?%73i=1` in a
/// label both read as `?si=1`. An escape stays encoded when decoding it would
/// produce whitespace (`%20`, `%0B`, `%C2%A0`, `%E3%80%80`), a control byte or
/// `&`: those are query content, not a visible boundary (`?q=red%20shoes&si`).
fn folded(text: &str) -> String {
    let bytes = text.as_bytes();
    let escape_at = |i: usize| -> Option<u8> {
        if bytes.get(i) != Some(&b'%') {
            return None;
        }
        let hex = bytes.get(i + 1..i + 3)?;
        let hi = (hex[0] as char).to_digit(16)?;
        let lo = (hex[1] as char).to_digit(16)?;
        Some((hi * 16 + lo) as u8)
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match escape_at(i) {
            Some(byte) if byte.is_ascii_graphic() && byte != b'&' => {
                out.push(byte);
                i += 3;
            }
            Some(byte) if byte >= 0x80 => {
                // A run of escaped non-ASCII bytes decodes only as valid
                // UTF-8 free of whitespace and control characters.
                let mut run = vec![byte];
                let mut end = i + 3;
                while let Some(next) = escape_at(end).filter(|b| *b >= 0x80) {
                    run.push(next);
                    end += 3;
                }
                match std::str::from_utf8(&run) {
                    Ok(decoded)
                        if !decoded.chars().any(|c| c.is_whitespace() || c.is_control()) =>
                    {
                        out.extend_from_slice(&run);
                    }
                    _ => out.extend_from_slice(&bytes[i..end]),
                }
                i = end;
            }
            Some(_) => {
                out.extend_from_slice(&bytes[i..i + 3]);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    out.make_ascii_lowercase();
    String::from_utf8_lossy(&out).into_owned()
}

/// Point every link written in a label (a bare URL followed by a space, say)
/// whose URL is exactly `original` to `cleaned`. Plain text, code spans,
/// image descriptions and longer URLs that merely start with `original` stay
/// as they are, so a label showing anything else keeps its link as typed.
fn retarget_label_links(inlines: &mut [Inline], original: &str, cleaned: &str) {
    for inline in inlines {
        match inline {
            Inline::Emph(children) | Inline::Strong(children) | Inline::Strikethrough(children) => {
                retarget_label_links(children, original, cleaned);
            }
            Inline::Autolink { url, .. } => {
                if url == original {
                    *url = cleaned.to_owned();
                }
            }
            Inline::Link { children, .. } => retarget_label_links(children, original, cleaned),
            Inline::Text(_)
            | Inline::SoftBreak
            | Inline::HardBreak
            | Inline::Code(_)
            | Inline::Image { .. }
            | Inline::Math(_)
            | Inline::NostrMention(_)
            | Inline::NostrUri(_)
            | Inline::Timestamp { .. } => {}
        }
    }
}

/// Append the text a reader sees and collect separately formatted code spans.
fn flatten_text<'a>(inlines: &'a [Inline], out: &mut String, code_spans: &mut Vec<&'a str>) {
    for inline in inlines {
        match inline {
            Inline::Text(text) | Inline::Math(text) => out.push_str(text),
            Inline::Code(text) => {
                out.push_str(text);
                code_spans.push(text);
            }
            Inline::Autolink { url, .. } => out.push_str(url),
            Inline::Emph(children) | Inline::Strong(children) | Inline::Strikethrough(children) => {
                flatten_text(children, out, code_spans);
            }
            Inline::Link { children, .. } => flatten_text(children, out, code_spans),
            Inline::Image { alt, .. } => flatten_text(alt, out, code_spans),
            Inline::SoftBreak | Inline::HardBreak => out.push(' '),
            Inline::NostrMention(_) | Inline::NostrUri(_) | Inline::Timestamp { .. } => {}
        }
    }
}

/// Call `f` on every inline in `blocks` that is not inside a link label or an
/// image description, depth first, parents before children. A URL written
/// inside a link label is part of that label, not a link of its own: the
/// outer link is what a reader follows, and image descriptions are not
/// followed at all.
fn visit_inlines<'a>(blocks: &'a [Block], f: &mut impl FnMut(&'a Inline)) {
    for block in blocks {
        match block {
            Block::Paragraph { inlines } | Block::Heading { inlines, .. } => {
                visit_inline_list(inlines, f);
            }
            Block::BlockQuote { blocks, .. } => visit_inlines(blocks, f),
            Block::List { items, .. } => {
                for item in items {
                    visit_inlines(&item.blocks, f);
                }
            }
            Block::Table { header, rows, .. } => {
                for cell in header.iter().chain(rows.iter().flatten()) {
                    visit_inline_list(&cell.inlines, f);
                }
            }
            Block::Details { summary, body, .. } => {
                visit_inline_list(summary, f);
                visit_inlines(body, f);
            }
            Block::ThematicBreak | Block::CodeBlock { .. } | Block::MathBlock { .. } => {}
        }
    }
}

fn visit_inline_list<'a>(inlines: &'a [Inline], f: &mut impl FnMut(&'a Inline)) {
    for inline in inlines {
        f(inline);
        match inline {
            Inline::Emph(children) | Inline::Strong(children) | Inline::Strikethrough(children) => {
                visit_inline_list(children, f);
            }
            Inline::Text(_)
            | Inline::Link { .. }
            | Inline::Image { .. }
            | Inline::SoftBreak
            | Inline::HardBreak
            | Inline::Code(_)
            | Inline::Autolink { .. }
            | Inline::Math(_)
            | Inline::NostrMention(_)
            | Inline::NostrUri(_)
            | Inline::Timestamp { .. } => {}
        }
    }
}

/// Like [`visit_inlines`], for in-place rewriting. `f` handles a link's label
/// itself.
fn visit_inlines_mut(blocks: &mut [Block], f: &mut impl FnMut(&mut Inline)) {
    for block in blocks {
        match block {
            Block::Paragraph { inlines } | Block::Heading { inlines, .. } => {
                visit_inline_list_mut(inlines, f);
            }
            Block::BlockQuote { blocks, .. } => visit_inlines_mut(blocks, f),
            Block::List { items, .. } => {
                for item in items {
                    visit_inlines_mut(&mut item.blocks, f);
                }
            }
            Block::Table { header, rows, .. } => {
                for cell in header.iter_mut().chain(rows.iter_mut().flatten()) {
                    visit_inline_list_mut(&mut cell.inlines, f);
                }
            }
            Block::Details { summary, body, .. } => {
                visit_inline_list_mut(summary, f);
                visit_inlines_mut(body, f);
            }
            Block::ThematicBreak | Block::CodeBlock { .. } | Block::MathBlock { .. } => {}
        }
    }
}

fn visit_inline_list_mut(inlines: &mut [Inline], f: &mut impl FnMut(&mut Inline)) {
    for inline in inlines {
        f(inline);
        match inline {
            Inline::Emph(children) | Inline::Strong(children) | Inline::Strikethrough(children) => {
                visit_inline_list_mut(children, f);
            }
            Inline::Text(_)
            | Inline::Link { .. }
            | Inline::Image { .. }
            | Inline::SoftBreak
            | Inline::HardBreak
            | Inline::Code(_)
            | Inline::Autolink { .. }
            | Inline::Math(_)
            | Inline::NostrMention(_)
            | Inline::NostrUri(_)
            | Inline::Timestamp { .. } => {}
        }
    }
}

/// Maps offsets in the edited text back to the input.
#[derive(Default)]
struct EditLog {
    /// `(offset in the text at the time of the edit, bytes removed)`.
    edits: Vec<(usize, usize)>,
}

impl EditLog {
    fn record(&mut self, offset: usize, removed: usize) {
        self.edits.push((offset, removed));
    }

    fn original_offset(&self, mut offset: usize) -> usize {
        for &(edit_offset, removed) in self.edits.iter().rev() {
            if offset > edit_offset {
                offset += removed;
            }
        }
        offset
    }
}
