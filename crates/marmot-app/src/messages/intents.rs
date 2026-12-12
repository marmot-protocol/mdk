use cgka_traits::agent_events::{
    AGENT_EVENT_MAX_BYTES, AgentEventError, AgentRequest, validate_agent_item_edit_tags,
    validate_agent_item_tags,
};
use cgka_traits::app_event::{
    EVENT_REF_TAG, GROUP_SYSTEM_TYPE_TAG, MARMOT_APP_EVENT_KIND_AGENT_ITEM,
    MARMOT_APP_EVENT_KIND_AGENT_REQUEST, MARMOT_APP_EVENT_KIND_AGENT_STREAM_START,
    MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_DELETE, MARMOT_APP_EVENT_KIND_EDIT,
    MARMOT_APP_EVENT_KIND_GROUP_SYSTEM, MARMOT_APP_EVENT_KIND_REACTION,
    MarmotAppEvent as MarmotInnerEvent, QUOTE_REF_TAG,
};
use cgka_traits::app_event::{
    MARMOT_APP_EVENT_KIND_REMOVE, MARMOT_APP_EVENT_KIND_REPORT, MARMOT_APP_EVENT_KIND_REVIEW,
};
use cgka_traits::polls::{
    POLL_ENDS_AT_TAG, POLL_MAX_TAGS, POLL_OPTION_TAG, POLL_RESPONSE_TAG, POLL_TYPE_TAG,
    stamped_poll_response_tags,
};
use cgka_traits::reporting::ReportReason;
use cgka_traits::{
    MARMOT_APP_EVENT_KIND_POLL, MARMOT_APP_EVENT_KIND_POLL_RESPONSE, PollType, poll_tags,
};
use nostr::nips::nip21::Nip21;
use serde_json::{Map, Value, json};

use crate::ids::parse_account_id_hex;
use crate::{AppError, MediaAttachmentReference};
use crate::{
    MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST, MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
    MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE,
};

/// Nostr pubkey-reference (`p`) tag name.
pub(crate) const PUBKEY_REF_TAG: &str = "p";

/// Upper bound for app-internal Markdown mention scans over untrusted message
/// plaintext. The sender stores the full content, but p-tag derivation only
/// parses this bounded prefix so one hostile message cannot force unbounded
/// synchronous Markdown work before send/classification (mdk#654). The value
/// is the plaintext frame cap the retired agent text stream used.
pub(crate) const MAX_MARKDOWN_MENTION_SCAN_BYTES: usize = 65_519;

/// Reactions are display metadata that flow into timelines and notification
/// previews. Keep them compact and free of terminal/control sequences while
/// still allowing arbitrary multi-scalar emoji clusters.
const MAX_REACTION_CONTENT_CHARS: usize = 64;

/// Extract the mentioned pubkey hex from a token following a `nostr:` scheme (or
/// a bare hex/npub), covering NIP-21 `npub` + `nprofile` and a raw hex pubkey.
/// Event/coordinate references (`note`/`nevent`/`naddr`) are not pubkey mentions.
pub(crate) fn mention_pubkey_hex(token: &str) -> Option<String> {
    if let Ok(parsed) = Nip21::parse(&format!("nostr:{token}")) {
        return match parsed {
            Nip21::Pubkey(pubkey) => Some(pubkey.to_hex()),
            Nip21::Profile(profile) => Some(profile.public_key.to_hex()),
            _ => None,
        };
    }
    // Non-NIP-21 fallback: a bare hex pubkey or bare npub.
    parse_account_id_hex(token).ok()
}

/// Extract pubkey mentions from inline nostr entities in message content.
///
/// Derived from the `marmot-markdown` tokenizer's mention/URI tokens, which
/// recognize **both** bare `@npub1…` handles (`Inline::NostrMention`) and
/// explicit `nostr:<hrp>1…` URIs (`Inline::NostrUri`) — the same display
/// surface a client renders as a mention. Scanning the raw `"nostr:"`
/// substring missed bare `@npub1…` mentions (the form clients actually emit),
/// so those never got a `p`-tag on send or classified on receive
/// (mdk#617). Event/coordinate references (`note`/`nevent`/`naddr`) and
/// unparseable tokens are ignored.
#[cfg(feature = "markdown")]
pub(crate) fn inline_mention_pubkey_hexes(content: &str) -> Vec<String> {
    let content = markdown_mention_scan_input(content);
    // Both pubkey token forms require these literal HRPs. Keep escaped/entity
    // input on the parser path so Markdown normalization remains authoritative.
    if !content.contains("npub1")
        && !content.contains("nprofile1")
        && !content.contains(['\\', '&'])
    {
        return Vec::new();
    }
    let mut hexes = Vec::new();
    for block in &marmot_markdown::parse(content).blocks {
        collect_block_mention_hexes(block, &mut hexes);
    }
    hexes
}

/// Headless builds omit the Odin Markdown parser. The optional pure-Rust
/// fallback keeps common NIP-27 mention forms working so NIP-22 comments and
/// notification classification do not silently lose `@npub1…` or
/// `nostr:npub1…` mentions. Full app builds keep the default `markdown`
/// feature and use the Odin parser as the authoritative display surface.
#[cfg(all(not(feature = "markdown"), not(feature = "fallback-mentions")))]
pub(crate) fn inline_mention_pubkey_hexes(_content: &str) -> Vec<String> {
    // A build that disables both the Odin parser and the pure-Rust fallback
    // intentionally has no inline Markdown mention extraction.
    Vec::new()
}

#[cfg(all(not(feature = "markdown"), feature = "fallback-mentions"))]
pub(crate) fn inline_mention_pubkey_hexes(content: &str) -> Vec<String> {
    use pulldown_cmark::{Event, LinkType, Parser, Tag, TagEnd};

    let content = markdown_mention_scan_input(content);
    let content = content.replace("\r\n", "\n").replace('\r', "\n");
    let content = protect_escaped_at(&content);
    let mut hexes = Vec::new();
    let mut text = String::new();
    let mut skip = None;
    for event in Parser::new(&content) {
        if let Some(skipped) = skip {
            match (skipped, &event) {
                (Skipped::CodeBlock, Event::End(TagEnd::CodeBlock))
                | (Skipped::HtmlBlock, Event::End(TagEnd::HtmlBlock))
                | (Skipped::Autolink, Event::End(TagEnd::Link)) => skip = None,
                _ => {}
            }
            continue;
        }
        match event {
            Event::Text(value) => text.push_str(&value),
            Event::SoftBreak | Event::HardBreak => text.push(' '),
            Event::Code(_) | Event::Html(_) | Event::InlineHtml(_) => {
                flush_mention_text(&mut text, &mut hexes);
            }
            Event::Start(Tag::CodeBlock(_)) => {
                flush_mention_text(&mut text, &mut hexes);
                skip = Some(Skipped::CodeBlock);
            }
            Event::Start(Tag::HtmlBlock) => {
                flush_mention_text(&mut text, &mut hexes);
                skip = Some(Skipped::HtmlBlock);
            }
            Event::Start(Tag::Link { link_type, .. })
                if matches!(link_type, LinkType::Autolink | LinkType::Email) =>
            {
                flush_mention_text(&mut text, &mut hexes);
                skip = Some(Skipped::Autolink);
            }
            Event::Start(_) | Event::End(_) => {
                flush_mention_text(&mut text, &mut hexes);
            }
            _ => {}
        }
    }
    flush_mention_text(&mut text, &mut hexes);
    hexes
}

#[cfg(all(not(feature = "markdown"), feature = "fallback-mentions"))]
#[derive(Clone, Copy)]
enum Skipped {
    CodeBlock,
    HtmlBlock,
    Autolink,
}

#[cfg(all(not(feature = "markdown"), feature = "fallback-mentions"))]
fn flush_mention_text(text: &mut String, hexes: &mut Vec<String>) {
    if !text.is_empty() {
        collect_text_mentions(text, hexes);
        text.clear();
    }
}

#[cfg(all(not(feature = "markdown"), feature = "fallback-mentions"))]
fn collect_text_mentions(text: &str, hexes: &mut Vec<String>) {
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        if mention_boundary_before(text, i)
            && let Some(end) = bare_url_end(text, i)
        {
            i = end;
            continue;
        }
        if rest.starts_with('@') && mention_boundary_before(text, i) {
            let after = i + 1;
            if text[after..].starts_with('\u{fffc}') {
                // `\@npub1…` is literal text; consume the token so it is not
                // reconsidered as a bare mention.
                i = after + '\u{fffc}'.len_utf8();
                if let Some(end) = bech32_mention_end(text, i, true) {
                    i = end;
                }
                continue;
            }
            if let Some(end) = bech32_mention_end(text, after, false) {
                if let Some(hex) = mention_pubkey_hex(&text[after..end]) {
                    hexes.push(hex);
                }
                i = end;
                continue;
            }
        }
        if rest.starts_with("nostr:") && mention_boundary_before(text, i) {
            let start = i + 6;
            if let Some(end) = bech32_mention_end(text, start, true) {
                if let Some(hex) = mention_pubkey_hex(&text[start..end]) {
                    hexes.push(hex);
                }
                i = end;
                continue;
            }
        }
        if rest.starts_with("npub1")
            && mention_boundary_before(text, i)
            && !text[..i].ends_with("@")
            && !text[..i].ends_with('\u{fffc}')
            && !text[..i].ends_with("nostr:")
            && let Some(end) = bech32_mention_end(text, i, false)
        {
            if let Some(hex) = mention_pubkey_hex(&text[i..end]) {
                hexes.push(hex);
            }
            i = end;
            continue;
        }
        i += rest.chars().next().map_or(1, char::len_utf8);
    }
}

#[cfg(all(not(feature = "markdown"), feature = "fallback-mentions"))]
fn bare_url_end(text: &str, i: usize) -> Option<usize> {
    const PREFIXES: [&str; 8] = [
        "https://",
        "http://",
        "mailto:",
        "marmot://",
        "tel:",
        "www.",
        "whitenoise-staging://",
        "whitenoise://",
    ];
    let rest = &text[i..];
    let prefix_len = PREFIXES
        .iter()
        .find_map(|prefix| rest.starts_with(prefix).then_some(prefix.len()))?;
    let mut end = i + prefix_len;
    while end < text.len() {
        let c = text[end..].chars().next()?;
        if c.is_whitespace() || c.is_control() || c == '<' || c == '>' {
            break;
        }
        end += c.len_utf8();
    }
    while end > i + prefix_len {
        let c = text[..end].chars().next_back()?;
        if ".,;:!?*_~)".contains(c) {
            end -= c.len_utf8();
        } else {
            break;
        }
    }
    (end > i + prefix_len).then_some(end)
}

#[cfg(all(not(feature = "markdown"), feature = "fallback-mentions"))]
fn bech32_mention_end(text: &str, start: usize, allow_profile: bool) -> Option<usize> {
    let rest = text.get(start..)?;
    let prefix = if rest.starts_with("npub1") {
        5
    } else if allow_profile && rest.starts_with("nprofile1") {
        9
    } else {
        return None;
    };
    let mut end = start + prefix;
    while end < text.len() && text.as_bytes()[end].is_ascii_alphanumeric() {
        end += 1;
    }
    if end == start + prefix
        || text[end..]
            .chars()
            .next()
            .is_some_and(|c| !mention_boundary_char(c))
    {
        return None;
    }
    Some(end)
}

#[cfg(all(not(feature = "markdown"), feature = "fallback-mentions"))]
fn mention_boundary_before(text: &str, i: usize) -> bool {
    i == 0
        || text[..i]
            .chars()
            .next_back()
            .is_some_and(mention_boundary_char)
}

#[cfg(all(not(feature = "markdown"), feature = "fallback-mentions"))]
fn mention_boundary_char(c: char) -> bool {
    !c.is_ascii_alphanumeric() && c != '_' && c != '/'
}

#[cfg(all(not(feature = "markdown"), feature = "fallback-mentions"))]
fn protect_escaped_at(content: &str) -> String {
    const MARKER: char = '\u{fffc}';
    let mut out = String::with_capacity(content.len());
    let mut chars = content.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(&next) = chars.peek()
        {
            if next == '\\' {
                // An escaped backslash leaves the following `@` unescaped.
                out.push('\\');
                out.push('\\');
                chars.next();
                continue;
            }
            out.push('\\');
            out.push(next);
            chars.next();
            if next == '@' {
                // Parsers decode `\@` to a literal `@`; the marker lets the
                // mention pass distinguish it from an unescaped mention.
                out.push(MARKER);
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn markdown_mention_scan_input(content: &str) -> &str {
    if content.len() <= MAX_MARKDOWN_MENTION_SCAN_BYTES {
        return content;
    }
    let mut end = MAX_MARKDOWN_MENTION_SCAN_BYTES;
    while !content.is_char_boundary(end) {
        end -= 1;
    }
    &content[..end]
}

#[cfg(feature = "markdown")]
fn collect_block_mention_hexes(block: &marmot_markdown::Block, out: &mut Vec<String>) {
    use marmot_markdown::Block;
    match block {
        Block::Paragraph { inlines } | Block::Heading { inlines, .. } => {
            collect_inline_mention_hexes(inlines, out);
        }
        Block::BlockQuote { blocks, .. } => {
            for block in blocks {
                collect_block_mention_hexes(block, out);
            }
        }
        Block::List { items, .. } => {
            for item in items {
                for block in &item.blocks {
                    collect_block_mention_hexes(block, out);
                }
            }
        }
        Block::Table { header, rows, .. } => {
            for cell in header {
                collect_inline_mention_hexes(&cell.inlines, out);
            }
            for row in rows {
                for cell in row {
                    collect_inline_mention_hexes(&cell.inlines, out);
                }
            }
        }
        // Code blocks, math blocks, and thematic breaks carry no inline
        // mentions.
        Block::Details { summary, body, .. } => {
            collect_inline_mention_hexes(summary, out);
            for block in body {
                collect_block_mention_hexes(block, out);
            }
        }
        Block::ThematicBreak | Block::CodeBlock { .. } | Block::MathBlock { .. } => {}
    }
}

#[cfg(feature = "markdown")]
fn collect_inline_mention_hexes(inlines: &[marmot_markdown::Inline], out: &mut Vec<String>) {
    use marmot_markdown::Inline;
    for inline in inlines {
        match inline {
            Inline::NostrMention(entity) | Inline::NostrUri(entity) => {
                if let Some(hex) = mention_pubkey_hex(&entity.bech32) {
                    out.push(hex);
                }
            }
            Inline::Emph(children)
            | Inline::Strong(children)
            | Inline::Strikethrough(children)
            | Inline::Link { children, .. } => collect_inline_mention_hexes(children, out),
            Inline::Image { alt, .. } => collect_inline_mention_hexes(alt, out),
            Inline::Text(_)
            | Inline::SoftBreak
            | Inline::HardBreak
            | Inline::Code(_)
            | Inline::Autolink { .. }
            | Inline::Timestamp { .. }
            | Inline::Math(_) => {}
        }
    }
}

/// Derive NIP-27 `["p", <pubkey-hex>]` tags from inline nostr mentions in
/// message content (both bare `@npub1…` handles and explicit `nostr:<hrp>1…`
/// URIs). Each distinct mentioned pubkey gets one tag (in first-seen order);
/// event references and unparseable tokens are ignored. This is how a Marmot
/// client makes a mention discoverable (a p-tag alongside the inline
/// reference), per NIP-27.
fn mention_p_tags(content: &str) -> Vec<Vec<String>> {
    let mut seen = std::collections::HashSet::new();
    let mut tags = Vec::new();
    for hex in inline_mention_pubkey_hexes(content) {
        if seen.insert(hex.clone()) {
            tags.push(vec![PUBKEY_REF_TAG.to_owned(), hex]);
        }
    }
    tags
}

fn append_mention_tags(tags: &mut Vec<Vec<String>>, content: &str) {
    for mention in mention_p_tags(content) {
        if !tags.iter().any(|tag| {
            tag.first().is_some_and(|name| name == PUBKEY_REF_TAG) && tag.get(1) == mention.get(1)
        }) {
            tags.push(mention);
        }
    }
}

pub(crate) use cgka_traits::is_nip22_comment;

/// A structured outgoing app message, resolved into a [`MarmotInnerEvent`] by
/// the account worker, which owns the authoring account id and the clock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AppMessageIntent {
    Report {
        target_message_id: String,
        reason: ReportReason,
        explanation: String,
        target_author: Option<String>,
    },
    RemoveMessage {
        target_message_id: String,
    },
    DismissReports {
        report_ids: Vec<String>,
        explanation: String,
    },
    Chat {
        content: String,
    },
    TaggedChat {
        content: String,
        tags: Vec<Vec<String>>,
    },
    Sticker {
        sticker_ref: crate::AppStickerRef,
        message_tags: Vec<Vec<String>>,
    },
    Reaction {
        target_message_id: String,
        emoji: String,
        /// Extra tags, e.g. NIP-30 `emoji` naming a custom reaction image.
        tags: Vec<Vec<String>>,
        /// Encrypted images those tags point at, emitted as `imeta`.
        attachments: Vec<MediaAttachmentReference>,
    },
    Unreact {
        target_message_id: String,
        emoji: Option<String>,
    },
    DeleteReactions {
        reaction_message_ids: Vec<String>,
    },
    /// `tags` are extra application tags; the reply owns `e` and `q`.
    Reply {
        target_message_id: String,
        text: String,
        tags: Vec<Vec<String>>,
    },
    /// `tags` are extra application tags; the edit owns `e`.
    Edit {
        target_message_id: String,
        content: String,
        tags: Vec<Vec<String>>,
    },
    Delete {
        target_message_id: String,
    },
    Poll {
        question: String,
        options: Vec<String>,
        poll_type: PollType,
        ends_at: Option<u64>,
        message_tags: Vec<Vec<String>>,
    },
    PollResponse {
        poll_event_id: String,
        option_ids: Vec<String>,
        revision: i64,
    },
    Media {
        attachments: Vec<MediaAttachmentReference>,
        caption: Option<String>,
        message_tags: Vec<Vec<String>>,
    },
    /// A NIP-22 thread message (kind 1111) answering `parent_message_id`.
    /// The account worker fills `placement` from local rows before the event
    /// is built.
    ThreadMessage {
        parent_message_id: String,
        content: String,
        attachments: Vec<MediaAttachmentReference>,
        message_tags: Vec<Vec<String>>,
        placement: Option<ThreadPlacement>,
    },
    /// A later version of an agent item (kind 1201): a kind-1009 edit whose
    /// single `e` tag names the item's first event, carrying the whole item
    /// again (content and every tag) with a higher `v`. An item in a thread
    /// repeats its root's `E`/`K`/`P` but not its parent's `e`; the item stays
    /// where its first event placed it.
    AgentItemEdit {
        target_message_id: String,
        content: String,
        tags: Vec<Vec<String>>,
    },
    GroupSystem {
        system_type: String,
        text: String,
        data: Option<Value>,
    },
    PushTokenUpdate {
        version: crate::notifications::PushGossipVersion,
        content: String,
    },
    PushTokenList {
        version: crate::notifications::PushGossipVersion,
        content: String,
    },
    PushTokenRemoval {
        version: crate::notifications::PushGossipVersion,
        content: String,
    },
    /// An event with an arbitrary non-reserved kind. Tags and content pass
    /// through unchanged, except NIP-22 comments (1111 with a numeric lowercase
    /// `k` tag or a lowercase `e` tag) gain missing mention `p` tags.
    Custom {
        kind: u64,
        tags: Vec<Vec<String>>,
        content: String,
    },
}

/// Where a new thread message goes: its root and parent, with the kinds and
/// authors the NIP-22 tags name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ThreadPlacement {
    pub(crate) root_message_id: String,
    pub(crate) root_kind: u64,
    pub(crate) root_author: String,
    pub(crate) parent_kind: u64,
    pub(crate) parent_author: String,
}

/// Tag names a thread message's own placement owns; callers cannot pass them.
const THREAD_PLACEMENT_TAGS: [&str; 5] = ["E", "K", "P", "e", "k"];

/// Build the inner Marmot app event for `intent`, authored by `sender_pubkey_hex`
/// at `created_at`. `Unreact` must be resolved to `DeleteReactions` before this
/// is called.
pub(crate) fn build_inner_event(
    intent: &AppMessageIntent,
    sender_pubkey_hex: &str,
    created_at: u64,
) -> Result<MarmotInnerEvent, AppError> {
    build_inner_event_with_media_reply(intent, sender_pubkey_hex, created_at, None)
}

/// The optional media reply context keeps the public Media intent compatible.
/// Tags and validation still belong to this single event builder.
pub(crate) fn build_inner_event_with_media_reply(
    intent: &AppMessageIntent,
    sender_pubkey_hex: &str,
    created_at: u64,
    media_reply: Option<&str>,
) -> Result<MarmotInnerEvent, AppError> {
    let event = |kind, tags, content| {
        MarmotInnerEvent::new(
            sender_pubkey_hex.to_owned(),
            created_at,
            kind,
            tags,
            content,
        )
    };
    match intent {
        AppMessageIntent::Chat { content } => Ok(event(
            MARMOT_APP_EVENT_KIND_CHAT,
            mention_p_tags(content),
            content.clone(),
        )),
        AppMessageIntent::TaggedChat { content, tags } => {
            validate_message_tags(tags)?;
            let mut tags = tags.clone();
            for mention in mention_p_tags(content) {
                if !tags.contains(&mention) {
                    tags.push(mention);
                }
            }
            Ok(event(MARMOT_APP_EVENT_KIND_CHAT, tags, content.clone()))
        }
        AppMessageIntent::Sticker {
            sticker_ref,
            message_tags,
        } => {
            validate_message_tags(message_tags)?;
            if message_tags.iter().any(|tag| tag[0] == "sticker") {
                return Err(AppError::InvalidAppMessagePayload(
                    "sticker context cannot carry another sticker".into(),
                ));
            }
            let mut tags = Vec::with_capacity(1 + message_tags.len());
            tags.push(crate::stickers::sticker_ref_tag(sticker_ref)?);
            tags.extend_from_slice(message_tags);
            Ok(event(MARMOT_APP_EVENT_KIND_CHAT, tags, String::new()))
        }
        AppMessageIntent::Reaction {
            target_message_id,
            emoji,
            tags,
            attachments,
        } => {
            validate_message_ref(target_message_id)?;
            validate_reaction_content(emoji)?;
            validate_message_tags(tags)?;
            let mut event_tags = vec![event_ref_tag(target_message_id)];
            event_tags.extend(attachments.iter().map(MediaAttachmentReference::imeta_tag));
            event_tags.extend(tags.iter().cloned());
            Ok(event(
                MARMOT_APP_EVENT_KIND_REACTION,
                event_tags,
                emoji.clone(),
            ))
        }
        AppMessageIntent::Reply {
            target_message_id,
            text,
            tags: extra,
        } => {
            validate_message_ref(target_message_id)?;
            if text.trim().is_empty() {
                return Err(AppError::InvalidAppMessagePayload(
                    "reply requires non-empty text".into(),
                ));
            }
            let mut tags = vec![
                event_ref_tag(target_message_id),
                vec![QUOTE_REF_TAG.to_owned(), target_message_id.clone()],
            ];
            append_application_tags(&mut tags, extra, &["e", "q"])?;
            append_distinct(&mut tags, mention_p_tags(text));
            Ok(event(MARMOT_APP_EVENT_KIND_CHAT, tags, text.clone()))
        }
        AppMessageIntent::Edit {
            target_message_id,
            content,
            tags: extra,
        } => {
            validate_message_ref(target_message_id)?;
            if content.trim().is_empty() {
                return Err(AppError::InvalidAppMessagePayload(
                    "edit requires non-empty content".into(),
                ));
            }
            let mut tags = vec![event_ref_tag(target_message_id)];
            append_application_tags(&mut tags, extra, &["e"])?;
            append_distinct(&mut tags, mention_p_tags(content));
            Ok(event(MARMOT_APP_EVENT_KIND_EDIT, tags, content.clone()))
        }
        AppMessageIntent::Report {
            target_message_id,
            reason,
            explanation,
            target_author,
        } => {
            validate_message_ref(target_message_id)?;
            let author = target_author.as_ref().ok_or_else(|| {
                AppError::InvalidAppMessagePayload("report target has not been resolved".into())
            })?;
            validate_message_ref(author)?;
            Ok(event(
                MARMOT_APP_EVENT_KIND_REPORT,
                vec![
                    vec![
                        "e".into(),
                        target_message_id.clone(),
                        reason.as_str().into(),
                    ],
                    vec!["p".into(), author.clone()],
                ],
                explanation.clone(),
            ))
        }
        AppMessageIntent::DismissReports {
            report_ids,
            explanation,
        } => {
            if report_ids.is_empty() || report_ids.len() > 100 {
                return Err(AppError::InvalidAppMessagePayload(
                    "review requires between 1 and 100 reports".into(),
                ));
            }
            for id in report_ids {
                validate_message_ref(id)?;
            }
            let mut ids = report_ids.clone();
            ids.sort();
            ids.dedup();
            let namespace = cgka_traits::reporting::REPORT_REVIEW_NAMESPACE;
            let mut tags = vec![
                vec!["L".into(), namespace.into()],
                vec!["l".into(), "dismissed".into(), namespace.into()],
            ];
            tags.extend(ids.iter().map(|id| event_ref_tag(id)));
            Ok(event(
                MARMOT_APP_EVENT_KIND_REVIEW,
                tags,
                explanation.clone(),
            ))
        }
        AppMessageIntent::RemoveMessage { target_message_id } => {
            validate_message_ref(target_message_id)?;
            Ok(event(
                MARMOT_APP_EVENT_KIND_REMOVE,
                vec![event_ref_tag(target_message_id)],
                r#"{"v":1,"action":"remove"}"#.into(),
            ))
        }
        AppMessageIntent::Delete { target_message_id } => {
            validate_message_ref(target_message_id)?;
            Ok(event(
                MARMOT_APP_EVENT_KIND_DELETE,
                vec![event_ref_tag(target_message_id)],
                String::new(),
            ))
        }
        AppMessageIntent::Poll {
            question,
            options,
            poll_type,
            ends_at,
            message_tags,
        } => {
            validate_message_tags(message_tags)?;
            if message_tags.iter().any(|tag| {
                matches!(
                    tag[0].as_str(),
                    POLL_OPTION_TAG | POLL_TYPE_TAG | POLL_ENDS_AT_TAG | POLL_RESPONSE_TAG
                )
            }) {
                return Err(AppError::InvalidAppMessagePayload(
                    "poll context cannot override poll fields".into(),
                ));
            }
            let mut tags = poll_tags(created_at, question, options, *poll_type, *ends_at)
                .map_err(|error| AppError::InvalidAppMessagePayload(error.to_string()))?;
            if tags.len() + message_tags.len() > POLL_MAX_TAGS {
                return Err(AppError::InvalidAppMessagePayload(
                    "poll tags exceed limits".into(),
                ));
            }
            tags.extend_from_slice(message_tags);
            Ok(event(MARMOT_APP_EVENT_KIND_POLL, tags, question.clone()))
        }
        AppMessageIntent::PollResponse {
            poll_event_id,
            option_ids,
            revision,
        } => {
            let tags = stamped_poll_response_tags(poll_event_id, option_ids, *revision)
                .map_err(|error| AppError::InvalidAppMessagePayload(error.to_string()))?;
            Ok(event(
                MARMOT_APP_EVENT_KIND_POLL_RESPONSE,
                tags,
                String::new(),
            ))
        }
        AppMessageIntent::DeleteReactions {
            reaction_message_ids,
        } => {
            if reaction_message_ids.is_empty() {
                return Err(AppError::ReactionNotFound);
            }
            let mut tags = Vec::with_capacity(reaction_message_ids.len());
            for reaction_message_id in reaction_message_ids {
                validate_message_ref(reaction_message_id)?;
                tags.push(event_ref_tag(reaction_message_id));
            }
            Ok(event(MARMOT_APP_EVENT_KIND_DELETE, tags, String::new()))
        }
        AppMessageIntent::Unreact { .. } => Err(AppError::InvalidAppMessagePayload(
            "unreact must be resolved before event construction".into(),
        )),
        AppMessageIntent::Media {
            attachments,
            caption,
            message_tags,
        } => {
            validate_message_tags(message_tags)?;
            if attachments.is_empty() {
                return Err(AppError::InvalidAppMessagePayload(
                    "media message requires at least one attachment".into(),
                ));
            }
            // Structural + group-policy validation of outbound attachments
            // happens in `Client::send_media_attachments`, which holds the
            // group's `allowed_locator_kinds`. Here we only enforce the
            // cross-attachment invariant that one message shares a single
            // source epoch.
            validate_shared_source_epoch(attachments)?;
            let mut tags: Vec<Vec<String>> = attachments
                .iter()
                .map(MediaAttachmentReference::imeta_tag)
                .collect();
            tags.extend(message_tags.iter().cloned());
            if let Some(caption) = caption {
                tags.extend(mention_p_tags(caption));
            }
            if let Some(target) = media_reply {
                validate_message_ref(target)?;
                tags.push(event_ref_tag(target));
                tags.push(vec![QUOTE_REF_TAG.to_owned(), target.to_owned()]);
            }
            Ok(event(
                MARMOT_APP_EVENT_KIND_CHAT,
                tags,
                caption.clone().unwrap_or_default(),
            ))
        }
        AppMessageIntent::ThreadMessage {
            parent_message_id,
            content,
            attachments,
            message_tags,
            placement,
        } => {
            let placement = placement.as_ref().ok_or_else(|| {
                AppError::InvalidAppMessagePayload(
                    "thread message must be placed before event construction".into(),
                )
            })?;
            validate_message_ref(parent_message_id)?;
            validate_message_ref(&placement.root_message_id)?;
            validate_message_tags(message_tags)?;
            if message_tags
                .iter()
                .any(|tag| THREAD_PLACEMENT_TAGS.contains(&tag[0].as_str()))
            {
                return Err(AppError::InvalidAppMessagePayload(
                    "thread message tags E, K, P, e and k are built by MDK".into(),
                ));
            }
            if attachments.is_empty() && content.trim().is_empty() {
                return Err(AppError::InvalidAppMessagePayload(
                    "thread message requires text or an attachment".into(),
                ));
            }
            validate_shared_source_epoch(attachments)?;
            // NIP-22: E/K/P name the root, e/k the parent. The parent's author
            // gets no `p`: in Marmot a `p` tag on a message is a mention.
            let mut tags = vec![
                vec![
                    "E".to_owned(),
                    placement.root_message_id.clone(),
                    String::new(),
                    placement.root_author.clone(),
                ],
                vec!["K".to_owned(), placement.root_kind.to_string()],
                vec!["P".to_owned(), placement.root_author.clone()],
                vec![
                    EVENT_REF_TAG.to_owned(),
                    parent_message_id.clone(),
                    String::new(),
                    placement.parent_author.clone(),
                ],
                vec!["k".to_owned(), placement.parent_kind.to_string()],
            ];
            tags.extend(attachments.iter().map(MediaAttachmentReference::imeta_tag));
            tags.extend(message_tags.iter().cloned());
            append_mention_tags(&mut tags, content);
            Ok(event(
                cgka_traits::NIP22_COMMENT_KIND,
                tags,
                content.clone(),
            ))
        }
        AppMessageIntent::AgentItemEdit {
            target_message_id,
            content,
            tags: item,
        } => {
            validate_message_ref(target_message_id)?;
            validate_agent_item_edit_tags(item).map_err(agent_event_error)?;
            let mut tags = Vec::with_capacity(item.len() + 1);
            tags.push(event_ref_tag(target_message_id));
            tags.extend_from_slice(item);
            fitting_agent_event(event(MARMOT_APP_EVENT_KIND_EDIT, tags, content.clone()))
        }
        AppMessageIntent::GroupSystem {
            system_type,
            text,
            data,
        } => {
            let system_type = validate_non_empty_field(system_type, "group system type")?;
            let mut content = Map::new();
            content.insert("v".to_owned(), json!(1));
            content.insert("system_type".to_owned(), Value::String(system_type.clone()));
            content.insert("text".to_owned(), Value::String(text.clone()));
            if let Some(data) = data {
                content.insert("data".to_owned(), data.clone());
            }
            Ok(event(
                MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
                vec![vec![GROUP_SYSTEM_TYPE_TAG.to_owned(), system_type]],
                Value::Object(content).to_string(),
            ))
        }
        AppMessageIntent::PushTokenUpdate { version, content } => Ok(event(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE,
            vec![vec!["v".to_owned(), version.as_str().to_owned()]],
            content.clone(),
        )),
        AppMessageIntent::PushTokenList { version, content } => Ok(event(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
            vec![vec!["v".to_owned(), version.as_str().to_owned()]],
            content.clone(),
        )),
        AppMessageIntent::PushTokenRemoval { version, content } => Ok(event(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
            vec![vec!["v".to_owned(), version.as_str().to_owned()]],
            content.clone(),
        )),
        AppMessageIntent::Custom {
            kind,
            tags,
            content,
        } => {
            validate_custom_event_kind(*kind)?;
            match *kind {
                MARMOT_APP_EVENT_KIND_AGENT_ITEM => {
                    validate_agent_item_tags(tags).map_err(agent_event_error)?;
                    return fitting_agent_event(event(*kind, tags.clone(), content.clone()));
                }
                MARMOT_APP_EVENT_KIND_AGENT_REQUEST => {
                    AgentRequest::from_tags(tags).map_err(agent_event_error)?;
                    return fitting_agent_event(event(*kind, tags.clone(), content.clone()));
                }
                _ => {}
            }
            let mut tags = tags.clone();
            if is_nip22_comment(*kind, &tags) {
                append_mention_tags(&mut tags, content);
            }
            Ok(event(*kind, tags, content.clone()))
        }
    }
}

/// Inner app-event kinds MDK assigns protocol semantics to. The custom-event
/// path rejects these so an app cannot forge, e.g., a kind-5 delete or a
/// kind-447 push-token update that other members' clients would act on under
/// MDK's interpretation. Device-group kinds are reserved too, through
/// `is_device_group_kind`, which owns their list.
const RESERVED_APP_EVENT_KINDS: &[u64] = &[
    MARMOT_APP_EVENT_KIND_REPORT,
    MARMOT_APP_EVENT_KIND_REVIEW,
    MARMOT_APP_EVENT_KIND_REMOVE,
    MARMOT_APP_EVENT_KIND_DELETE,
    MARMOT_APP_EVENT_KIND_REACTION,
    MARMOT_APP_EVENT_KIND_CHAT,
    MARMOT_APP_EVENT_KIND_EDIT,
    MARMOT_APP_EVENT_KIND_POLL_RESPONSE,
    MARMOT_APP_EVENT_KIND_POLL,
    MARMOT_APP_EVENT_KIND_AGENT_STREAM_START,
    MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
    MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE,
    MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
    MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
];

/// True when `kind` is one MDK owns (chat, reactions, edits, group system,
/// push token, device group, `ReInit` request and offer). Custom sends must
/// use any other kind. Agent items (1201) and answers and controls (1202) are
/// not reserved: a program sends them through the custom-event path, which
/// checks their shape.
pub fn is_reserved_app_event_kind(kind: u64) -> bool {
    RESERVED_APP_EVENT_KINDS.contains(&kind)
        || crate::client::device_group::is_device_group_kind(kind)
        || is_reinit_kind(kind)
}

/// The in-group `ReInit` KeyPackage request and offer (kinds 462 and 463):
/// protocol traffic the session runtime answers, never a message.
pub(crate) fn is_reinit_kind(kind: u64) -> bool {
    matches!(
        kind,
        marmot_session::KIND_REINIT_KEY_PACKAGE_REQUEST
            | marmot_session::KIND_REINIT_KEY_PACKAGE_OFFER
    )
}

/// Append caller tags after the tags an event structure owns. `owned` names
/// the tags the structure already places (a reply's `e`/`q`, an edit's `e`);
/// a caller copy could name another target, so it is refused.
fn append_application_tags(
    tags: &mut Vec<Vec<String>>,
    extra: &[Vec<String>],
    owned: &[&str],
) -> Result<(), AppError> {
    validate_message_tags(extra)?;
    if extra.iter().any(|tag| owned.contains(&tag[0].as_str())) {
        return Err(AppError::InvalidAppMessagePayload(
            "additional tags cannot replace the event's own reference tags".into(),
        ));
    }
    tags.extend_from_slice(extra);
    Ok(())
}

fn append_distinct(tags: &mut Vec<Vec<String>>, more: Vec<Vec<String>>) {
    for tag in more {
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
}

// Application tags may decorate chat, but encrypted media references remain typed.
pub(crate) fn validate_message_tags(tags: &[Vec<String>]) -> Result<(), AppError> {
    if tags.len() > 64 || tags.iter().flatten().map(String::len).sum::<usize>() > 16 * 1024 {
        return Err(AppError::InvalidAppMessagePayload(
            "message tags exceed limits".into(),
        ));
    }
    for tag in tags {
        if tag.is_empty() || tag[0].is_empty() || tag[0] == "imeta" {
            return Err(AppError::InvalidAppMessagePayload(
                "invalid additional message tag".into(),
            ));
        }
        if tag[0] == "e" || tag[0] == "q" {
            let target = tag.get(1).ok_or_else(|| {
                AppError::InvalidAppMessagePayload("missing message reference".into())
            })?;
            validate_message_ref(target)?;
        }
    }
    Ok(())
}

fn agent_event_error(error: AgentEventError) -> AppError {
    AppError::InvalidAppMessagePayload(error.to_string())
}

/// Refuse an agent item, an edit of one, or a request larger than the agent
/// event limit as the encoded inner event.
fn fitting_agent_event(event: MarmotInnerEvent) -> Result<MarmotInnerEvent, AppError> {
    let size = event
        .encode()
        .map_err(|error| AppError::InvalidAppMessagePayload(error.to_string()))?
        .len();
    if size > AGENT_EVENT_MAX_BYTES {
        return Err(agent_event_error(AgentEventError::TooLarge));
    }
    Ok(event)
}

fn validate_custom_event_kind(kind: u64) -> Result<(), AppError> {
    if is_reserved_app_event_kind(kind) {
        return Err(AppError::InvalidAppMessagePayload(format!(
            "custom event kind {kind} is reserved for Marmot protocol use"
        )));
    }
    Ok(())
}

pub(crate) fn validate_reaction_content(emoji: &str) -> Result<(), AppError> {
    if emoji.trim().is_empty() {
        return Err(AppError::InvalidAppMessagePayload(
            "reaction add requires a non-empty emoji".into(),
        ));
    }
    if emoji.trim() != emoji {
        return Err(AppError::InvalidAppMessagePayload(
            "reaction content must not have leading or trailing whitespace".into(),
        ));
    }
    if emoji.chars().any(char::is_control) {
        return Err(AppError::InvalidAppMessagePayload(
            "reaction content must not contain control characters".into(),
        ));
    }
    if emoji.chars().count() > MAX_REACTION_CONTENT_CHARS {
        return Err(AppError::InvalidAppMessagePayload(
            "reaction content exceeds the maximum length".into(),
        ));
    }
    Ok(())
}

fn event_ref_tag(target_message_id: &str) -> Vec<String> {
    vec![EVENT_REF_TAG.to_owned(), target_message_id.to_owned()]
}

fn validate_shared_source_epoch(attachments: &[MediaAttachmentReference]) -> Result<(), AppError> {
    let Some(first) = attachments.first() else {
        return Ok(());
    };
    if attachments
        .iter()
        .any(|attachment| attachment.source_epoch != first.source_epoch)
    {
        return Err(AppError::InvalidAppMessagePayload(
            "media attachments in one message must share a source epoch".into(),
        ));
    }
    Ok(())
}

fn validate_message_ref(target_message_id: &str) -> Result<(), AppError> {
    if target_message_id.trim().is_empty() {
        return Err(AppError::InvalidAppMessagePayload(
            "target message id cannot be empty".into(),
        ));
    }
    Ok(())
}

fn validate_non_empty_field(value: &str, field: &str) -> Result<String, AppError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidAppMessagePayload(format!(
            "{field} cannot be empty"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Encode a built inner event into MLS application-message plaintext bytes.
pub(crate) fn encode_inner_event(event: &MarmotInnerEvent) -> Result<Vec<u8>, AppError> {
    event
        .encode()
        .map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))
}

/// First value of the named tag (`tag[0] == name` -> `tag[1]`).
pub fn tag_value<'a>(tags: &'a [Vec<String>], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|tag| tag.first().is_some_and(|tag_name| tag_name == name))
        .and_then(|tag| tag.get(1))
        .map(String::as_str)
}

/// All values of the named tag across every matching tag entry.
pub fn tag_values<'a>(tags: &'a [Vec<String>], name: &str) -> Vec<&'a str> {
    tags.iter()
        .filter(|tag| tag.first().is_some_and(|tag_name| tag_name == name))
        .filter_map(|tag| tag.get(1))
        .map(String::as_str)
        .collect()
}

#[cfg(test)]
mod mention_tests {
    use super::*;
    use crate::ids::{nprofile_for_account_id, npub_for_account_id};

    fn valid_pubkey_hex() -> String {
        nostr::prelude::Keys::generate().public_key().to_hex()
    }

    #[test]
    fn mention_p_tags_handles_nostr_uri_npub_and_nprofile() {
        let hex = valid_pubkey_hex();
        let npub = npub_for_account_id(&hex).unwrap();
        let nprofile = nprofile_for_account_id(&hex, &[]).unwrap();
        // NIP-27 `nostr:` URIs carry bech32 entities (npub/nprofile), which the
        // markdown tokenizer renders as mentions.
        for token in [npub.as_str(), nprofile.as_str()] {
            let content = format!("hey nostr:{token} how are you?");
            assert_eq!(
                mention_p_tags(&content),
                vec![vec!["p".to_owned(), hex.clone()]],
                "mention token form failed: {token}"
            );
        }
    }

    #[test]
    fn mention_p_tags_ignores_nostr_uri_with_raw_hex() {
        // `nostr:<raw-hex>` is not a NIP-21 URI (those carry bech32 entities,
        // never raw hex), so the markdown tokenizer leaves it as literal text
        // and never renders it as a mention. p-tag derivation tracks that
        // display surface, so it yields no p-tag (mdk#617).
        let hex = valid_pubkey_hex();
        assert!(mention_p_tags(&format!("hey nostr:{hex} how are you?")).is_empty());
    }

    #[test]
    fn mention_p_tags_dedups_same_pubkey_and_ignores_plain_text() {
        let hex = valid_pubkey_hex();
        let npub = npub_for_account_id(&hex).unwrap();
        // Same pubkey referenced twice (bare `@npub1…` then `nostr:npub1…`)
        // collapses to one p-tag.
        let content = format!("ping @{npub} ... and again nostr:{npub}");
        assert_eq!(mention_p_tags(&content), vec![vec!["p".to_owned(), hex]]);
        assert!(mention_p_tags("plain text, no mentions here").is_empty());
        assert!(mention_p_tags("a dangling nostr: with no token").is_empty());
    }

    #[cfg(all(not(feature = "markdown"), feature = "fallback-mentions"))]
    #[test]
    fn fallback_mention_scan_handles_common_forms_and_skips_code() {
        let hex = valid_pubkey_hex();
        let npub = npub_for_account_id(&hex).unwrap();
        assert_eq!(
            mention_p_tags(&format!("hey @{npub} and nostr:{npub}")),
            vec![vec!["p".to_owned(), hex.clone()]]
        );
        assert!(mention_p_tags(&format!("`@{npub}`")).is_empty());
    }

    #[cfg(all(not(feature = "markdown"), feature = "fallback-mentions"))]
    #[test]
    fn fallback_mention_scan_respects_escapes_and_delimiter_runs() {
        let hex = valid_pubkey_hex();
        let npub = npub_for_account_id(&hex).unwrap();
        let tag = vec![vec!["p".to_owned(), hex]];

        // A backslash escapes the `@`, so the following npub is literal text.
        assert!(mention_p_tags(&format!(r"\@{npub}")).is_empty());
        // An escaped backslash leaves the `@` unescaped.
        assert_eq!(mention_p_tags(&format!(r"\\@{npub}")), tag);

        // A code span is delimited by a complete backtick run of equal length.
        assert!(mention_p_tags(&format!("`@{npub}`")).is_empty());
        assert!(mention_p_tags(&format!("``@{npub}``")).is_empty());
        assert!(mention_p_tags(&format!("`` `@{npub}` ``")).is_empty());
        assert_eq!(mention_p_tags(&format!("``@{npub}`` and @{npub}")), tag);
    }

    #[cfg(all(not(feature = "markdown"), feature = "fallback-mentions"))]
    #[test]
    fn fallback_mention_scan_matches_blocks_and_links() {
        let hex = valid_pubkey_hex();
        let npub = npub_for_account_id(&hex).unwrap();
        let tag = vec![vec!["p".to_owned(), hex]];

        // Inline code does not pair across a paragraph break.
        assert_eq!(mention_p_tags(&format!("`orphan\n\n@{npub}\n\n`")), tag);
        // Fenced code suppresses mentions through its closing fence or EOF.
        assert!(mention_p_tags(&format!("```\n@{npub}")).is_empty());
        assert!(mention_p_tags(&format!("````\n@{npub}\n````")).is_empty());
        // A prefixed handle is not a standalone mention.
        assert!(mention_p_tags(&format!("mail@{npub}")).is_empty());
        // Link labels count; link destinations do not.
        assert!(mention_p_tags(&format!("[x](https://example.com/@{npub})")).is_empty());
        assert_eq!(
            mention_p_tags(&format!("[@{npub}](https://example.com)")),
            tag
        );
    }

    #[cfg(all(not(feature = "markdown"), feature = "fallback-mentions"))]
    #[test]
    fn fallback_mention_scan_matches_odin_block_and_boundary_rules() {
        let hex = valid_pubkey_hex();
        let npub = npub_for_account_id(&hex).unwrap();
        let nprofile = nprofile_for_account_id(&hex, &[]).unwrap();
        let tag = vec![vec!["p".to_owned(), hex]];

        // Block syntax that Odin treats as code must not contribute mentions.
        assert!(mention_p_tags(&format!("    @{npub}")).is_empty());
        assert!(mention_p_tags(&format!("> ~~~\n> @{npub}\n> ~~~")).is_empty());
        assert!(mention_p_tags(&format!("~~~\n@{npub}\n~~~\u{a0}\n@{npub}")).is_empty());
        assert!(mention_p_tags(&format!("`\n@{npub}`")).is_empty());
        assert!(mention_p_tags(&format!("<nostr:{npub}>")).is_empty());
        // An unmatched bracket stays literal, and a quoted title does not end
        // the link destination at its inner parenthesis.
        assert_eq!(mention_p_tags(&format!("](@{npub})")), tag);
        assert!(
            mention_p_tags(&format!("[x](https://example.com \"close ) @{npub}\")")).is_empty()
        );
        // Complete-form boundaries, nprofile rules, and lone-CR fences.
        assert!(mention_p_tags(&format!("path/@{npub}")).is_empty());
        assert!(mention_p_tags(&format!("@{npub}_suffix")).is_empty());
        assert!(mention_p_tags(&format!("@{nprofile}")).is_empty());
        assert_eq!(mention_p_tags(&format!("nostr:{nprofile}")), tag);
        assert!(mention_p_tags(&format!("foonostr:{npub}")).is_empty());
        assert_eq!(mention_p_tags(&format!("~~~\r{npub}\r~~~\r@{npub}")), tag);
        // A backtick in the info string invalidates the fence opener.
        assert_eq!(mention_p_tags(&format!("```bad`\n@{npub}")), tag);
        // A link suffix cannot cross a paragraph boundary.
        assert_eq!(mention_p_tags(&format!("[x](\n\n@{npub}\n)")), tag);
        // Code-span delimiters are parsed before escape handling; a backslash
        // does not escape a backtick inside a code span.
        assert_eq!(mention_p_tags(&format!("`a\\` @{npub}`")), tag);
        // Odin consumes bare URLs as autolinks, not mention text.
        assert!(mention_p_tags(&format!("https://example.com/?who=@{npub}")).is_empty());
    }

    #[test]
    fn mention_p_tags_covers_bare_npub_mention() {
        // Clients insert mentions as the bare `@npub1…` form (no `nostr:`),
        // which the markdown tokenizer renders as a mention. That form must
        // still get its NIP-27 `p`-tag on send. Regression for mdk#617.
        let hex = valid_pubkey_hex();
        let npub = npub_for_account_id(&hex).unwrap();
        let content = format!("hey @{npub} how are you?");
        assert_eq!(mention_p_tags(&content), vec![vec!["p".to_owned(), hex]]);
    }

    #[cfg(feature = "markdown")]
    #[test]
    fn mention_prefilter_matches_ast() {
        let hex = valid_pubkey_hex();
        let npub = npub_for_account_id(&hex).unwrap();
        let profile = nprofile_for_account_id(&hex, &[]).unwrap();
        for content in [
            "ordinary **Markdown**, no references".to_owned(),
            "日本語\n\n```rust\nlet n = 1;\n```".to_owned(),
            format!("{npub} @{npub} nostr:{profile}"),
            format!("`@{npub}` [@{npub}](https://example.com)"),
            format!("&#64;{npub} \\@{npub}"),
            format!("<details>\n<summary>@{npub}</summary>\nnostr:{profile}\n</details>"),
            format!("{} @{npub}", "x".repeat(MAX_MARKDOWN_MENTION_SCAN_BYTES)),
        ] {
            let mut expected = Vec::new();
            for block in &marmot_markdown::parse(markdown_mention_scan_input(&content)).blocks {
                collect_block_mention_hexes(block, &mut expected);
            }
            assert_eq!(inline_mention_pubkey_hexes(&content), expected);
        }
    }

    #[test]
    fn chat_intent_p_tags_the_inline_mention() {
        let hex = valid_pubkey_hex();
        let npub = npub_for_account_id(&hex).unwrap();
        let intent = AppMessageIntent::Chat {
            content: format!("yo nostr:{npub}"),
        };
        let event = build_inner_event(&intent, &valid_pubkey_hex(), 0).unwrap();
        assert!(event.tags.contains(&vec!["p".to_owned(), hex]));
    }

    #[test]
    fn custom_comment_mentions() {
        let hex = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let npub = npub_for_account_id(hex).unwrap();
        let content = format!("hi @{npub}, again nostr:{npub}, and @{npub}");
        for existing in [
            None,
            Some(vec!["p".into(), hex.into()]),
            Some(vec!["p".into(), hex.into(), "wss://relay.example".into()]),
            Some(vec![
                "p".into(),
                hex.into(),
                String::new(),
                "mention".into(),
            ]),
        ] {
            let mut tags = vec![
                vec!["k".into(), "9".into()],
                vec!["e".into(), "ab".repeat(32), "parent hint".into()],
                vec!["q".into(), "cd".repeat(32)],
                vec!["app".into(), "keep me".into()],
            ];
            if let Some(existing) = existing {
                tags.push(existing);
            }
            let mut expected = tags.clone();
            if expected.len() == 4 {
                expected.push(vec!["p".into(), hex.into()]);
            }
            let event = build_inner_event(
                &AppMessageIntent::Custom {
                    kind: 1111,
                    tags,
                    content: content.clone(),
                },
                hex,
                42,
            )
            .unwrap();
            assert_eq!(event.kind, 1111);
            assert_eq!(event.content, content);
            assert_eq!(event.tags, expected);
        }
    }

    #[test]
    fn custom_mentions_require_kind() {
        let hex = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let npub = npub_for_account_id(hex).unwrap();
        let content = format!("unchanged @{npub} and nostr:{npub}");
        for (kind, tags) in [
            (12345, vec![vec!["k".into(), "9".into()]]),
            (1111, vec![]),
            (1111, vec![vec!["K".into(), "9".into()]]),
            (1111, vec![vec!["k".into()]]),
            (1111, vec![vec!["k".into(), "not a kind".into()]]),
            (1111, vec![vec!["k".into(), "-1".into()]]),
            (1111, vec![vec!["k".into(), "18446744073709551616".into()]]),
        ] {
            let event = build_inner_event(
                &AppMessageIntent::Custom {
                    kind,
                    tags: tags.clone(),
                    content: content.clone(),
                },
                hex,
                42,
            )
            .unwrap();
            assert_eq!(event.kind, kind);
            assert_eq!(event.tags, tags);
            assert_eq!(event.content, content);
        }
    }

    #[test]
    fn local_admission_preserves_legacy_chat_reply_and_media_wire_identity() {
        let sender = valid_pubkey_hex();
        let intents = [
            AppMessageIntent::Chat {
                content: "same text".into(),
            },
            AppMessageIntent::Reply {
                target_message_id: "aa".repeat(32),
                text: "same text".into(),
                tags: Vec::new(),
            },
            AppMessageIntent::Media {
                message_tags: Vec::new(),
                caption: Some("same text".into()),
                attachments: vec![MediaAttachmentReference {
                    locators: vec![],
                    ciphertext_sha256: "11".repeat(32),
                    plaintext_sha256: "22".repeat(32),
                    nonce_hex: "33".repeat(12),
                    file_name: "photo.jpg".into(),
                    media_type: "image/jpeg".into(),
                    version: "2".into(),
                    source_epoch: 0,
                    source_epoch_identity: None,
                    dim: None,
                    thumbhash: None,
                }],
            },
        ];
        for intent in intents {
            let legacy = build_inner_event(&intent, &sender, 42).unwrap();
            let admitted = build_inner_event_with_media_reply(&intent, &sender, 42, None).unwrap();
            assert_eq!(legacy.id, admitted.id);
            assert_eq!(
                encode_inner_event(&legacy).unwrap(),
                encode_inner_event(&admitted).unwrap()
            );
            assert_eq!(legacy.content, admitted.content);
            for event in [legacy, admitted] {
                event.validate_id().unwrap();
                let nonces: Vec<_> = event.tags.iter().filter(|tag| tag[0] == "nonce").collect();
                assert!(nonces.is_empty());
            }
        }
    }

    #[test]
    fn reply_intent_keeps_e_q_and_adds_mention_p_tag() {
        let hex = valid_pubkey_hex();
        let npub = npub_for_account_id(&hex).unwrap();
        let target = "ff".repeat(32);
        let intent = AppMessageIntent::Reply {
            target_message_id: target.clone(),
            text: format!("re nostr:{npub}"),
            tags: Vec::new(),
        };
        let event = build_inner_event(&intent, &valid_pubkey_hex(), 0).unwrap();
        assert!(
            event
                .tags
                .contains(&vec![EVENT_REF_TAG.to_owned(), target.clone()])
        );
        assert!(event.tags.contains(&vec![QUOTE_REF_TAG.to_owned(), target]));
        assert!(event.tags.contains(&vec!["p".to_owned(), hex]));
    }

    #[test]
    fn mention_scan_input_cap_preserves_utf8_boundary() {
        let input = format!("{}🦫", "a".repeat(MAX_MARKDOWN_MENTION_SCAN_BYTES - 1));
        let capped = markdown_mention_scan_input(&input);
        assert_eq!(capped, "a".repeat(MAX_MARKDOWN_MENTION_SCAN_BYTES - 1));
    }

    #[cfg(feature = "markdown")]
    #[test]
    fn mention_p_tags_walk_details_summary_and_body() {
        let summary_hex = valid_pubkey_hex();
        let body_hex = valid_pubkey_hex();
        let summary_npub = npub_for_account_id(&summary_hex).unwrap();
        let body_npub = npub_for_account_id(&body_hex).unwrap();
        let closed = format!(
            "<details>\n<summary>hi @{summary_npub}</summary>\nalso @{body_npub}\n</details>"
        );
        let opened = format!(
            "<details open>\n<summary>hi @{summary_npub}</summary>\nalso @{body_npub}\n</details>"
        );
        let expected = vec![
            vec!["p".to_owned(), summary_hex.clone()],
            vec!["p".to_owned(), body_hex.clone()],
        ];
        assert_eq!(mention_p_tags(&closed), expected);
        assert_eq!(mention_p_tags(&opened), expected);
        let nested = format!(
            "<details>\n<summary>outer</summary>\n<details>\n<summary>@{summary_npub}</summary>\n@{body_npub}\n</details>\n</details>"
        );
        assert_eq!(mention_p_tags(&nested), expected);
        let in_code = format!(
            "<details>\n<summary>`@{summary_npub}`</summary>\n```\n@{body_npub}\n```\n</details>"
        );
        assert!(mention_p_tags(&in_code).is_empty());
        let ignored_attr = format!(
            "<details title=\"@{summary_npub}\">\n<summary>plain</summary>\nbody\n</details>"
        );
        assert!(mention_p_tags(&ignored_attr).is_empty());
        let duplicate = format!(
            "<details>\n<summary>@{summary_npub}</summary>\nagain @{summary_npub}\n</details>"
        );
        assert_eq!(
            mention_p_tags(&duplicate),
            vec![vec!["p".to_owned(), summary_hex.clone()]]
        );
        let fallback = format!("<details>\n<summary>hi @{summary_npub}</summary>\nbody");
        assert_eq!(
            mention_p_tags(&fallback),
            vec![vec!["p".to_owned(), summary_hex.clone()]]
        );
        let later = format!(
            "<details>\n    code\n<summary>@{summary_npub}</summary>\n@{body_npub}\n</details>"
        );
        assert_eq!(mention_p_tags(&later), expected);
        let heading_fallback =
            format!("<details>\n<summary>@{summary_npub}\n# heading\n\n@{body_npub}\n</details>");
        assert_eq!(mention_p_tags(&heading_fallback), expected);
    }

    #[cfg(feature = "markdown")]
    #[test]
    fn mention_p_tags_caps_pathological_markdown_before_parsing() {
        let hex = valid_pubkey_hex();
        let npub = npub_for_account_id(&hex).unwrap();
        let input = format!(
            "{}{} @{npub}",
            "[".repeat(MAX_MARKDOWN_MENTION_SCAN_BYTES + 1024),
            "]".repeat(MAX_MARKDOWN_MENTION_SCAN_BYTES + 1024)
        );
        assert!(mention_p_tags(&input).is_empty());
    }
}

#[cfg(test)]
mod reporting_tests {
    use super::*;
    #[test]
    fn report_and_label_builders_follow_the_simple_wire_contract() {
        let target = "11".repeat(32);
        let author = "22".repeat(32);
        let reporter = "33".repeat(32);
        let report = build_inner_event(
            &AppMessageIntent::Report {
                target_message_id: target.clone(),
                target_author: Some(author.clone()),
                reason: ReportReason::Other,
                explanation: String::new(),
            },
            &reporter,
            1,
        )
        .unwrap();
        assert_eq!(report.kind, 1984);
        assert_eq!(
            report.tags,
            vec![
                vec!["e".to_owned(), target, "other".into()],
                vec!["p".to_owned(), author]
            ]
        );
        assert!(report.content.is_empty());
        let label = build_inner_event(
            &AppMessageIntent::DismissReports {
                report_ids: vec![report.id.clone()],
                explanation: "reviewed".into(),
            },
            &reporter,
            2,
        )
        .unwrap();
        assert_eq!(label.kind, 1985);
        assert_eq!(label.content, "reviewed");
        assert_eq!(
            cgka_traits::reporting::parse_dismissal(&label.tags, &label.content),
            Some(vec![report.id])
        );
        for kind in [1984, 1985, 4891] {
            assert!(is_reserved_app_event_kind(kind));
        }
    }
}

#[cfg(test)]
mod application_tag_tests {
    use super::*;

    fn tags() -> Vec<Vec<String>> {
        vec![
            vec!["effect".into(), "party".into()],
            vec!["q".into(), "ab".repeat(32)],
        ]
    }

    fn emoji_reference() -> MediaAttachmentReference {
        MediaAttachmentReference {
            locators: vec![],
            ciphertext_sha256: "ab".repeat(32),
            plaintext_sha256: "cd".repeat(32),
            nonce_hex: "11".repeat(12),
            file_name: "party.png".into(),
            media_type: "image/png".into(),
            version: "encrypted-media-v2".into(),
            source_epoch: 1,
            source_epoch_identity: None,
            dim: None,
            thumbhash: None,
        }
    }

    fn sender() -> String {
        nostr::prelude::Keys::generate().public_key().to_hex()
    }

    #[test]
    fn tagged_chat_keeps_application_tags() {
        let intent = AppMessageIntent::TaggedChat {
            content: "hello".into(),
            tags: tags(),
        };
        let event = build_inner_event(&intent, &sender(), 1).unwrap();
        assert_eq!(event.kind, MARMOT_APP_EVENT_KIND_CHAT);
        assert_eq!(event.tags, tags());
    }

    #[test]
    fn reply_and_edit_place_application_tags_after_their_own_references() {
        let target = "abc123".to_owned();
        let words = vec![
            vec!["turn".to_owned(), "turn-1".to_owned()],
            vec!["phase".to_owned(), "commentary".to_owned()],
        ];
        let reply = AppMessageIntent::Reply {
            target_message_id: target.clone(),
            text: "hello".into(),
            tags: words.clone(),
        };
        let event = build_inner_event(&reply, &sender(), 1).unwrap();
        assert_eq!(event.tags[0], vec!["e".to_owned(), target.clone()]);
        assert_eq!(event.tags[1], vec!["q".to_owned(), target.clone()]);
        assert_eq!(&event.tags[2..], words);
        let edit = AppMessageIntent::Edit {
            target_message_id: target.clone(),
            content: "hello".into(),
            tags: words.clone(),
        };
        let event = build_inner_event(&edit, &sender(), 1).unwrap();
        assert_eq!(event.kind, MARMOT_APP_EVENT_KIND_EDIT);
        assert_eq!(event.tags[0], vec!["e".to_owned(), target.clone()]);
        assert_eq!(&event.tags[1..], words);

        // A caller copy of an owned reference could name another target.
        let other = vec![vec!["e".to_owned(), "def456".to_owned()]];
        for intent in [
            AppMessageIntent::Reply {
                target_message_id: target.clone(),
                text: "hello".into(),
                tags: vec![vec!["q".to_owned(), "def456".to_owned()]],
            },
            AppMessageIntent::Edit {
                target_message_id: target.clone(),
                content: "hello".into(),
                tags: other,
            },
            AppMessageIntent::Edit {
                target_message_id: target.clone(),
                content: "hello".into(),
                tags: vec![vec!["imeta".to_owned(), "url x".to_owned()]],
            },
        ] {
            assert!(matches!(
                build_inner_event(&intent, &sender(), 1),
                Err(AppError::InvalidAppMessagePayload(_))
            ));
        }
    }

    #[test]
    fn media_appends_tags_after_imeta() {
        let intent = AppMessageIntent::Media {
            attachments: vec![emoji_reference()],
            caption: None,
            message_tags: tags(),
        };
        let event = build_inner_event(&intent, &sender(), 1).unwrap();
        assert_eq!(event.kind, MARMOT_APP_EVENT_KIND_CHAT);
        assert_eq!(event.tags[0][0], "imeta");
        assert_eq!(&event.tags[1..], tags());
    }

    #[test]
    fn media_reaction_emits_imeta_and_emoji() {
        let emoji = vec!["emoji".into(), "party".into(), "https://blob/x".into()];
        let intent = AppMessageIntent::Reaction {
            target_message_id: "abc123".into(),
            emoji: ":party:".into(),
            tags: vec![emoji.clone()],
            attachments: vec![emoji_reference()],
        };
        let event = build_inner_event(&intent, &sender(), 1).unwrap();
        assert_eq!(event.kind, MARMOT_APP_EVENT_KIND_REACTION);
        assert_eq!(event.content, ":party:");
        assert_eq!(event.tags[0][0], "e");
        assert_eq!(event.tags[1][0], "imeta");
        assert_eq!(event.tags[2], emoji);
    }

    #[test]
    fn reaction_rejects_forged_imeta_tag() {
        let intent = AppMessageIntent::Reaction {
            target_message_id: "abc123".into(),
            emoji: ":party:".into(),
            tags: vec![vec!["imeta".into(), "url https://blob/x".into()]],
            attachments: Vec::new(),
        };
        assert!(build_inner_event(&intent, &sender(), 1).is_err());
    }

    #[test]
    fn message_tag_count_limit() {
        let tag = vec!["effect".to_owned()];
        assert!(validate_message_tags(&vec![tag.clone(); 64]).is_ok());
        assert!(validate_message_tags(&vec![tag; 65]).is_err());
    }

    #[test]
    fn message_tag_byte_limit() {
        let at_limit = vec![vec!["t".to_owned(), "x".repeat(16 * 1024 - 1)]];
        assert!(validate_message_tags(&at_limit).is_ok());
        let over_limit = vec![vec!["t".to_owned(), "x".repeat(16 * 1024)]];
        assert!(validate_message_tags(&over_limit).is_err());
    }

    #[test]
    fn message_tags_reject_malformed_rows() {
        assert!(validate_message_tags(&[vec![]]).is_err());
        assert!(validate_message_tags(&[vec![String::new(), "x".into()]]).is_err());
        assert!(validate_message_tags(&[vec!["imeta".into(), "forged".into()]]).is_err());
        assert!(validate_message_tags(&[vec!["q".into(), " ".into()]]).is_err());
        assert!(validate_message_tags(&[vec!["e".into()]]).is_err());
    }
}
