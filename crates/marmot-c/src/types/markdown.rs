//! C mirrors of the app-message Markdown display tree.
//!
//! The tree is recursive (blocks contain blocks and inlines; inlines
//! contain inlines), so the enums-with-payload mirrors and their
//! deep-frees are written by hand; the plain records still come from the
//! macros. C renders the enums as tag + union per cbindgen's tagged-enum
//! layout.

use std::ffi::c_char;

use marmot_uniffi::{
    MarkdownAlignmentFfi, MarkdownAutolinkKindFfi, MarkdownBlockFfi, MarkdownCodeBlockKindFfi,
    MarkdownDocumentFfi, MarkdownInlineFfi, MarkdownLinkConfirmationReasonFfi,
    MarkdownLinkDestinationKindFfi, MarkdownLinkDisplayHostFfi, MarkdownLinkVerdictFfi,
    MarkdownListItemFfi, MarkdownListKindFfi, MarkdownNostrEntityFfi, MarkdownNostrHrpFfi,
    MarkdownTableCellFfi, MarkdownTimestampStyleFfi,
};

use crate::macros::{c_enum, c_mirror};
use crate::memory::{
    CFree, boxed, boxed_opt, free_boxed, free_c_string, free_vec, owned_c_string,
    owned_opt_c_string, owned_vec,
};

c_enum! {
    /// How a fenced/indented code block was written.
    MarmotMarkdownCodeBlockKind from MarkdownCodeBlockKindFfi {
        Indented,
        Fenced,
    }
}

c_enum! {
    /// Table column alignment.
    MarmotMarkdownAlignment from MarkdownAlignmentFfi {
        None,
        Left,
        Center,
        Right,
    }
}

c_enum! {
    /// Autolink flavor.
    MarmotMarkdownAutolinkKind from MarkdownAutolinkKindFfi {
        Uri,
        Email,
        /// Bare `www.` host/path text. Hosts synthesize `https://`.
        Www,
    }
}

c_enum! {
    /// Safety classification of a link/image/autolink destination.
    MarmotMarkdownLinkDestinationKind from MarkdownLinkDestinationKindFfi {
        Web,
        Contact,
        App,
        Nostr,
        Relative,
        Unknown,
        Dangerous,
        Sensitive,
    }
}

c_enum! {
    /// Why an external link asks before opening.
    MarmotMarkdownLinkConfirmationReason from MarkdownLinkConfirmationReasonFfi {
        /// The visible text is not the destination URL.
        LabelNotUrl,
        /// The visible text contains bidirectional controls or invisible characters.
        LabelHiddenCharacters,
        /// The host has internationalized (punycode) labels.
        InternationalizedHost,
        /// The host is an IP address literal.
        IpAddressHost,
        /// The host is a private, loopback or special-purpose address, a
        /// single-label name, or a local-only name.
        NonPublicHost,
        /// The URL carries a user name or password before the host.
        Userinfo,
        /// The URL names a port other than the scheme's default.
        NonDefaultPort,
    }
}

c_mirror! {
    /// A link's host prepared for a confirmation. Show both forms when they differ.
    MarmotMarkdownLinkDisplayHost from MarkdownLinkDisplayHostFfi {
        /// Lowercase ASCII with punycode labels, or an IP literal.
        str ascii,
        /// Punycode decoded, bidirectional and invisible characters removed.
        str unicode,
    }
}

/// What tapping a rendered link does. Open the verdict's `url`, never the
/// source destination.
#[repr(C)]
pub enum MarmotMarkdownLinkVerdict {
    /// Render the label as plain text; the link never opens.
    Inert,
    /// One of the app's own routes; navigate in the app without confirmation.
    InApp { url: *mut c_char },
    /// An `http`, `https` or `mailto` link opened outside the app. With any
    /// confirmation reason, show the host (or `url`) and open only after the
    /// user confirms.
    External {
        url: *mut c_char,
        /// Nullable: the host, or a `mailto` link's first recipient domain;
        /// NULL for a `mailto` link without recipients.
        display_host: *mut MarmotMarkdownLinkDisplayHost,
        confirmation_reasons: *mut MarmotMarkdownLinkConfirmationReason,
        confirmation_reasons_len: usize,
    },
}

impl From<MarkdownLinkVerdictFfi> for MarmotMarkdownLinkVerdict {
    fn from(value: MarkdownLinkVerdictFfi) -> Self {
        match value {
            MarkdownLinkVerdictFfi::Inert => Self::Inert,
            MarkdownLinkVerdictFfi::InApp { url } => Self::InApp {
                url: owned_c_string(url),
            },
            MarkdownLinkVerdictFfi::External {
                url,
                display_host,
                confirmation_reasons,
            } => {
                let (confirmation_reasons, confirmation_reasons_len) =
                    owned_vec(confirmation_reasons.into_iter().map(Into::into).collect());
                Self::External {
                    url: owned_c_string(url),
                    display_host: boxed_opt(display_host.map(Into::into)),
                    confirmation_reasons,
                    confirmation_reasons_len,
                }
            }
        }
    }
}

impl CFree for MarmotMarkdownLinkVerdict {
    unsafe fn free_in_place(&mut self) {
        unsafe {
            match self {
                Self::Inert => {}
                Self::InApp { url } => free_c_string(*url),
                Self::External {
                    url,
                    display_host,
                    confirmation_reasons,
                    confirmation_reasons_len,
                } => {
                    free_c_string(*url);
                    free_boxed(*display_host);
                    free_vec(*confirmation_reasons, *confirmation_reasons_len);
                }
            }
        }
    }
}

c_enum! {
    /// Bech32 human-readable prefix of a Nostr entity.
    MarmotMarkdownNostrHrp from MarkdownNostrHrpFfi {
        Npub,
        Note,
        Nevent,
        Nprofile,
        Naddr,
        Nrelay,
    }
}

c_mirror! {
    /// One referenced Nostr entity.
    MarmotMarkdownNostrEntity from MarkdownNostrEntityFfi {
        copy hrp: MarmotMarkdownNostrHrp,
        str bech32,
    }
}

c_enum! {
    /// Timestamp presentation style; hosts format using the device locale and time zone.
    MarmotMarkdownTimestampStyle from MarkdownTimestampStyleFfi {
        ShortTime,
        LongTime,
        ShortDate,
        LongDate,
        ShortDateTime,
        LongDateTime,
        CompactDateTime,
        CompactDateTimeSeconds,
        Relative,
    }
}

/// One inline Markdown node. Child arrays are owned by the parent; free
/// only the document root.
#[repr(C)]
pub enum MarmotMarkdownInline {
    Text {
        content: *mut c_char,
    },
    SoftBreak,
    HardBreak,
    Code {
        content: *mut c_char,
    },
    Emph {
        children: *mut MarmotMarkdownInline,
        children_len: usize,
    },
    Strong {
        children: *mut MarmotMarkdownInline,
        children_len: usize,
    },
    Strikethrough {
        children: *mut MarmotMarkdownInline,
        children_len: usize,
    },
    Link {
        dest: *mut c_char,
        /// Nullable.
        title: *mut c_char,
        children: *mut MarmotMarkdownInline,
        children_len: usize,
        classification: MarmotMarkdownLinkDestinationKind,
        /// Owned, never NULL.
        verdict: *mut MarmotMarkdownLinkVerdict,
    },
    Image {
        dest: *mut c_char,
        /// Nullable.
        title: *mut c_char,
        alt: *mut MarmotMarkdownInline,
        alt_len: usize,
        classification: MarmotMarkdownLinkDestinationKind,
    },
    Autolink {
        url: *mut c_char,
        kind: MarmotMarkdownAutolinkKind,
        classification: MarmotMarkdownLinkDestinationKind,
        /// Owned, never NULL.
        verdict: *mut MarmotMarkdownLinkVerdict,
    },
    Math {
        content: *mut c_char,
    },
    NostrMention {
        entity: MarmotMarkdownNostrEntity,
    },
    NostrUri {
        entity: MarmotMarkdownNostrEntity,
    },
    /// Signed Unix seconds and presentation style, without an allocated label.
    Timestamp {
        unix_seconds: i64,
        style: MarmotMarkdownTimestampStyle,
    },
}

fn inline_vec(children: Vec<MarkdownInlineFfi>) -> (*mut MarmotMarkdownInline, usize) {
    owned_vec(children.into_iter().map(Into::into).collect())
}

impl From<MarkdownInlineFfi> for MarmotMarkdownInline {
    fn from(value: MarkdownInlineFfi) -> Self {
        match value {
            MarkdownInlineFfi::Text { content } => Self::Text {
                content: owned_c_string(content),
            },
            MarkdownInlineFfi::SoftBreak => Self::SoftBreak,
            MarkdownInlineFfi::HardBreak => Self::HardBreak,
            MarkdownInlineFfi::Code { content } => Self::Code {
                content: owned_c_string(content),
            },
            MarkdownInlineFfi::Emph { children } => {
                let (children, children_len) = inline_vec(children);
                Self::Emph {
                    children,
                    children_len,
                }
            }
            MarkdownInlineFfi::Strong { children } => {
                let (children, children_len) = inline_vec(children);
                Self::Strong {
                    children,
                    children_len,
                }
            }
            MarkdownInlineFfi::Strikethrough { children } => {
                let (children, children_len) = inline_vec(children);
                Self::Strikethrough {
                    children,
                    children_len,
                }
            }
            MarkdownInlineFfi::Link {
                dest,
                title,
                children,
                classification,
                verdict,
            } => {
                let (children, children_len) = inline_vec(children);
                Self::Link {
                    dest: owned_c_string(dest),
                    title: owned_opt_c_string(title),
                    children,
                    children_len,
                    classification: classification.into(),
                    verdict: boxed(verdict.into()),
                }
            }
            MarkdownInlineFfi::Image {
                dest,
                title,
                alt,
                classification,
            } => {
                let (alt, alt_len) = inline_vec(alt);
                Self::Image {
                    dest: owned_c_string(dest),
                    title: owned_opt_c_string(title),
                    alt,
                    alt_len,
                    classification: classification.into(),
                }
            }
            MarkdownInlineFfi::Autolink {
                url,
                kind,
                classification,
                verdict,
            } => Self::Autolink {
                url: owned_c_string(url),
                kind: kind.into(),
                classification: classification.into(),
                verdict: boxed(verdict.into()),
            },
            MarkdownInlineFfi::Math { content } => Self::Math {
                content: owned_c_string(content),
            },
            MarkdownInlineFfi::NostrMention { entity } => Self::NostrMention {
                entity: entity.into(),
            },
            MarkdownInlineFfi::NostrUri { entity } => Self::NostrUri {
                entity: entity.into(),
            },
            MarkdownInlineFfi::Timestamp {
                unix_seconds,
                style,
            } => Self::Timestamp {
                unix_seconds,
                style: style.into(),
            },
        }
    }
}

impl CFree for MarmotMarkdownInline {
    unsafe fn free_in_place(&mut self) {
        unsafe {
            match self {
                Self::Text { content } | Self::Code { content } | Self::Math { content } => {
                    free_c_string(*content)
                }
                Self::SoftBreak | Self::HardBreak | Self::Timestamp { .. } => {}
                Self::Emph {
                    children,
                    children_len,
                }
                | Self::Strong {
                    children,
                    children_len,
                }
                | Self::Strikethrough {
                    children,
                    children_len,
                } => free_vec(*children, *children_len),
                Self::Link {
                    dest,
                    title,
                    children,
                    children_len,
                    verdict,
                    ..
                } => {
                    free_c_string(*dest);
                    free_c_string(*title);
                    free_vec(*children, *children_len);
                    free_boxed(*verdict);
                }
                Self::Image {
                    dest,
                    title,
                    alt,
                    alt_len,
                    ..
                } => {
                    free_c_string(*dest);
                    free_c_string(*title);
                    free_vec(*alt, *alt_len);
                }
                Self::Autolink { url, verdict, .. } => {
                    free_c_string(*url);
                    free_boxed(*verdict);
                }
                Self::NostrMention { entity } | Self::NostrUri { entity } => entity.free_in_place(),
            }
        }
    }
}

/// List flavor (bullet vs ordered).
#[repr(C)]
pub enum MarmotMarkdownListKind {
    /// `marker` is a single-character string: "-", "*", or "+".
    Bullet { marker: *mut c_char },
    /// `delimiter` is a single-character string: "." or ")".
    Ordered { start: u32, delimiter: *mut c_char },
}

impl From<MarkdownListKindFfi> for MarmotMarkdownListKind {
    fn from(value: MarkdownListKindFfi) -> Self {
        match value {
            MarkdownListKindFfi::Bullet { marker } => Self::Bullet {
                marker: owned_c_string(marker),
            },
            MarkdownListKindFfi::Ordered { start, delimiter } => Self::Ordered {
                start,
                delimiter: owned_c_string(delimiter),
            },
        }
    }
}

impl CFree for MarmotMarkdownListKind {
    unsafe fn free_in_place(&mut self) {
        unsafe {
            match self {
                Self::Bullet { marker } => free_c_string(*marker),
                Self::Ordered { delimiter, .. } => free_c_string(*delimiter),
            }
        }
    }
}

/// One list item: nested blocks plus an optional task-list checkbox.
#[repr(C)]
pub struct MarmotMarkdownListItem {
    pub blocks: *mut MarmotMarkdownBlock,
    pub blocks_len: usize,
    /// Task-list state: unset for plain items.
    pub has_checked: bool,
    pub checked: bool,
    /// Blank source lines before each corresponding child block.
    pub blank_lines_before: *mut u8,
    pub blank_lines_before_len: usize,
}

impl From<MarkdownListItemFfi> for MarmotMarkdownListItem {
    fn from(value: MarkdownListItemFfi) -> Self {
        let (blocks, blocks_len) = block_vec(value.blocks);
        let (blank_lines_before, blank_lines_before_len) = owned_vec(value.blank_lines_before);
        Self {
            blocks,
            blocks_len,
            has_checked: value.checked.is_some(),
            checked: value.checked.unwrap_or_default(),
            blank_lines_before,
            blank_lines_before_len,
        }
    }
}

impl CFree for MarmotMarkdownListItem {
    unsafe fn free_in_place(&mut self) {
        unsafe {
            free_vec(self.blocks, self.blocks_len);
            free_vec(self.blank_lines_before, self.blank_lines_before_len);
        }
    }
}

c_mirror! {
    /// One table cell.
    MarmotMarkdownTableCell from MarkdownTableCellFfi {
        vec inlines/inlines_len: MarmotMarkdownInline,
    }
}

/// One table body row.
#[repr(C)]
pub struct MarmotMarkdownTableRow {
    pub cells: *mut MarmotMarkdownTableCell,
    pub cells_len: usize,
}

impl From<Vec<MarkdownTableCellFfi>> for MarmotMarkdownTableRow {
    fn from(value: Vec<MarkdownTableCellFfi>) -> Self {
        let (cells, cells_len) = owned_vec(value.into_iter().map(Into::into).collect());
        Self { cells, cells_len }
    }
}

impl CFree for MarmotMarkdownTableRow {
    unsafe fn free_in_place(&mut self) {
        unsafe { free_vec(self.cells, self.cells_len) };
    }
}

/// One block-level Markdown node.
#[repr(C)]
pub enum MarmotMarkdownBlock {
    Paragraph {
        inlines: *mut MarmotMarkdownInline,
        inlines_len: usize,
    },
    Heading {
        level: u8,
        inlines: *mut MarmotMarkdownInline,
        inlines_len: usize,
    },
    ThematicBreak,
    CodeBlock {
        kind: MarmotMarkdownCodeBlockKind,
        info: *mut c_char,
        content: *mut c_char,
    },
    BlockQuote {
        blocks: *mut MarmotMarkdownBlock,
        blocks_len: usize,
        /// Blank source lines before each corresponding child block.
        blank_lines_before: *mut u8,
        blank_lines_before_len: usize,
    },
    ListBlock {
        kind: MarmotMarkdownListKind,
        tight: bool,
        items: *mut MarmotMarkdownListItem,
        items_len: usize,
    },
    Table {
        alignments: *mut MarmotMarkdownAlignment,
        alignments_len: usize,
        header: *mut MarmotMarkdownTableCell,
        header_len: usize,
        rows: *mut MarmotMarkdownTableRow,
        rows_len: usize,
    },
    MathBlock {
        content: *mut c_char,
    },
    Details {
        details: *mut MarmotMarkdownDetails,
    },
}

/// Owned payload for [`MarmotMarkdownBlock::Details`]. Indirection keeps the
/// existing tagged-union size and discriminants unchanged.
#[repr(C)]
pub struct MarmotMarkdownDetails {
    pub summary: *mut MarmotMarkdownInline,
    pub summary_len: usize,
    pub open: bool,
    pub body: *mut MarmotMarkdownBlock,
    pub body_len: usize,
    pub blank_lines_before: *mut u8,
    pub blank_lines_before_len: usize,
}

fn block_vec(blocks: Vec<MarkdownBlockFfi>) -> (*mut MarmotMarkdownBlock, usize) {
    owned_vec(blocks.into_iter().map(Into::into).collect())
}

impl From<MarkdownBlockFfi> for MarmotMarkdownBlock {
    fn from(value: MarkdownBlockFfi) -> Self {
        match value {
            MarkdownBlockFfi::Paragraph { inlines } => {
                let (inlines, inlines_len) = inline_vec(inlines);
                Self::Paragraph {
                    inlines,
                    inlines_len,
                }
            }
            MarkdownBlockFfi::Heading { level, inlines } => {
                let (inlines, inlines_len) = inline_vec(inlines);
                Self::Heading {
                    level,
                    inlines,
                    inlines_len,
                }
            }
            MarkdownBlockFfi::ThematicBreak => Self::ThematicBreak,
            MarkdownBlockFfi::CodeBlock {
                kind,
                info,
                content,
            } => Self::CodeBlock {
                kind: kind.into(),
                info: owned_c_string(info),
                content: owned_c_string(content),
            },
            MarkdownBlockFfi::BlockQuote {
                blocks,
                blank_lines_before,
            } => {
                let (blocks, blocks_len) = block_vec(blocks);
                let (blank_lines_before, blank_lines_before_len) = owned_vec(blank_lines_before);
                Self::BlockQuote {
                    blocks,
                    blocks_len,
                    blank_lines_before,
                    blank_lines_before_len,
                }
            }
            MarkdownBlockFfi::ListBlock { kind, tight, items } => {
                let (items, items_len) = owned_vec(items.into_iter().map(Into::into).collect());
                Self::ListBlock {
                    kind: kind.into(),
                    tight,
                    items,
                    items_len,
                }
            }
            MarkdownBlockFfi::Table {
                alignments,
                header,
                rows,
            } => {
                let (alignments, alignments_len) =
                    owned_vec(alignments.into_iter().map(Into::into).collect());
                let (header, header_len) = owned_vec(header.into_iter().map(Into::into).collect());
                let (rows, rows_len) = owned_vec(rows.into_iter().map(Into::into).collect());
                Self::Table {
                    alignments,
                    alignments_len,
                    header,
                    header_len,
                    rows,
                    rows_len,
                }
            }
            MarkdownBlockFfi::MathBlock { content } => Self::MathBlock {
                content: owned_c_string(content),
            },
            MarkdownBlockFfi::Details {
                summary,
                open,
                body,
                blank_lines_before,
            } => {
                let (summary, summary_len) = inline_vec(summary);
                let (body, body_len) = block_vec(body);
                let (blank_lines_before, blank_lines_before_len) = owned_vec(blank_lines_before);
                Self::Details {
                    details: boxed(MarmotMarkdownDetails {
                        summary,
                        summary_len,
                        open,
                        body,
                        body_len,
                        blank_lines_before,
                        blank_lines_before_len,
                    }),
                }
            }
        }
    }
}

impl CFree for MarmotMarkdownBlock {
    unsafe fn free_in_place(&mut self) {
        unsafe {
            match self {
                Self::Paragraph {
                    inlines,
                    inlines_len,
                }
                | Self::Heading {
                    inlines,
                    inlines_len,
                    ..
                } => free_vec(*inlines, *inlines_len),
                Self::ThematicBreak => {}
                Self::CodeBlock { info, content, .. } => {
                    free_c_string(*info);
                    free_c_string(*content);
                }
                Self::BlockQuote {
                    blocks,
                    blocks_len,
                    blank_lines_before,
                    blank_lines_before_len,
                } => {
                    free_vec(*blocks, *blocks_len);
                    free_vec(*blank_lines_before, *blank_lines_before_len);
                }
                Self::ListBlock {
                    kind,
                    items,
                    items_len,
                    ..
                } => {
                    kind.free_in_place();
                    free_vec(*items, *items_len);
                }
                Self::Table {
                    alignments,
                    alignments_len,
                    header,
                    header_len,
                    rows,
                    rows_len,
                } => {
                    free_vec(*alignments, *alignments_len);
                    free_vec(*header, *header_len);
                    free_vec(*rows, *rows_len);
                }
                Self::MathBlock { content } => free_c_string(*content),
                Self::Details { details } => free_boxed(*details),
            }
        }
    }
}

impl CFree for MarmotMarkdownDetails {
    unsafe fn free_in_place(&mut self) {
        unsafe {
            free_vec(self.summary, self.summary_len);
            free_vec(self.body, self.body_len);
            free_vec(self.blank_lines_before, self.blank_lines_before_len);
        }
    }
}

c_mirror! {
    /// A parsed Markdown display document.
    MarmotMarkdownDocument from MarkdownDocumentFfi,
    free marmot_markdown_document_free {
        vec blocks/blocks_len: MarmotMarkdownBlock,
        /// True when the input exceeded the FFI Markdown safety cap and
        /// `blocks` were parsed from a UTF-8-boundary prefix.
        copy truncated: bool,
        /// Blank source lines before each corresponding block.
        prim_vec blank_lines_before/blank_lines_before_len: u8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::boxed;

    // The recursive tagged-union free path is the one place a leak can
    // hide structurally; walk a document exercising every container kind.
    #[test]
    fn nested_document_deep_roundtrip() {
        let _guard = crate::memory::audit::test_lock();
        #[cfg(feature = "alloc-audit")]
        let start = crate::memory::audit::live_allocations();

        let doc = MarkdownDocumentFfi {
            blocks: vec![
                MarkdownBlockFfi::Heading {
                    level: 2,
                    inlines: vec![MarkdownInlineFfi::Strong {
                        children: vec![MarkdownInlineFfi::Text {
                            content: "hi".into(),
                        }],
                    }],
                },
                MarkdownBlockFfi::BlockQuote {
                    blocks: vec![MarkdownBlockFfi::ListBlock {
                        kind: MarkdownListKindFfi::Ordered {
                            start: 3,
                            delimiter: ".".into(),
                        },
                        tight: true,
                        items: vec![MarkdownListItemFfi {
                            blocks: vec![MarkdownBlockFfi::Paragraph {
                                inlines: vec![MarkdownInlineFfi::Link {
                                    dest: "https://example.test".into(),
                                    title: None,
                                    children: vec![MarkdownInlineFfi::Code {
                                        content: "x".into(),
                                    }],
                                    classification: MarkdownLinkDestinationKindFfi::Web,
                                    verdict: MarkdownLinkVerdictFfi::External {
                                        url: "https://example.test/".into(),
                                        display_host: Some(MarkdownLinkDisplayHostFfi {
                                            ascii: "example.test".into(),
                                            unicode: "example.test".into(),
                                        }),
                                        confirmation_reasons: vec![
                                            MarkdownLinkConfirmationReasonFfi::LabelNotUrl,
                                        ],
                                    },
                                }],
                            }],
                            checked: Some(true),
                            blank_lines_before: vec![0],
                        }],
                    }],
                    blank_lines_before: vec![1],
                },
                MarkdownBlockFfi::Table {
                    alignments: vec![MarkdownAlignmentFfi::Left],
                    header: vec![MarkdownTableCellFfi {
                        inlines: vec![MarkdownInlineFfi::Text {
                            content: "h".into(),
                        }],
                    }],
                    rows: vec![vec![MarkdownTableCellFfi {
                        inlines: vec![MarkdownInlineFfi::NostrMention {
                            entity: MarkdownNostrEntityFfi {
                                hrp: MarkdownNostrHrpFfi::Npub,
                                bech32: "npub1xyz".into(),
                            },
                        }],
                    }]],
                },
            ],
            truncated: false,
            blank_lines_before: vec![0, 1, 0],
        };

        let mirror: MarmotMarkdownDocument = doc.into();
        assert_eq!(mirror.blocks_len, 3);
        assert!(!mirror.truncated);
        unsafe {
            assert_eq!(
                std::slice::from_raw_parts(
                    mirror.blank_lines_before,
                    mirror.blank_lines_before_len
                ),
                &[0, 1, 0]
            );
            let blocks = std::slice::from_raw_parts(mirror.blocks, mirror.blocks_len);
            let MarmotMarkdownBlock::Heading {
                level,
                inlines,
                inlines_len,
            } = &blocks[0]
            else {
                panic!("expected heading")
            };
            assert_eq!(*level, 2);
            assert_eq!(*inlines_len, 1);
            let MarmotMarkdownInline::Strong {
                children,
                children_len,
            } = &**inlines
            else {
                panic!("expected strong")
            };
            assert_eq!(*children_len, 1);
            let MarmotMarkdownInline::Text { content } = &**children else {
                panic!("expected text")
            };
            assert_eq!(std::ffi::CStr::from_ptr(*content).to_bytes(), b"hi");
            let MarmotMarkdownBlock::BlockQuote {
                blocks,
                blocks_len,
                blank_lines_before,
                blank_lines_before_len,
            } = &blocks[1]
            else {
                panic!("expected quote")
            };
            assert_eq!(*blocks_len, 1);
            assert_eq!(
                std::slice::from_raw_parts(*blank_lines_before, *blank_lines_before_len),
                &[1]
            );
            let MarmotMarkdownBlock::ListBlock {
                kind,
                tight,
                items,
                items_len,
            } = &**blocks
            else {
                panic!("expected list")
            };
            assert!(*tight);
            let MarmotMarkdownListKind::Ordered { start, delimiter } = kind else {
                panic!("expected ordered list")
            };
            assert_eq!(*start, 3);
            assert_eq!(std::ffi::CStr::from_ptr(*delimiter).to_bytes(), b".");
            assert_eq!(*items_len, 1);
            let item = &**items;
            assert!(item.has_checked && item.checked);
            assert_eq!(item.blocks_len, 1);
            assert_eq!(
                std::slice::from_raw_parts(item.blank_lines_before, item.blank_lines_before_len),
                &[0]
            );
            let MarmotMarkdownBlock::Paragraph {
                inlines,
                inlines_len,
            } = &*item.blocks
            else {
                panic!("expected item paragraph")
            };
            assert_eq!(*inlines_len, 1);
            let MarmotMarkdownInline::Link {
                dest,
                title,
                children,
                children_len,
                classification,
                verdict,
            } = &**inlines
            else {
                panic!("expected link")
            };
            let MarmotMarkdownLinkVerdict::External {
                url,
                display_host,
                confirmation_reasons,
                confirmation_reasons_len,
            } = &**verdict
            else {
                panic!("expected external verdict")
            };
            assert_eq!(
                std::ffi::CStr::from_ptr(*url).to_bytes(),
                b"https://example.test/"
            );
            assert_eq!(
                std::ffi::CStr::from_ptr((**display_host).unicode).to_bytes(),
                b"example.test"
            );
            assert_eq!(
                std::slice::from_raw_parts(*confirmation_reasons, *confirmation_reasons_len),
                &[MarmotMarkdownLinkConfirmationReason::LabelNotUrl]
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(*dest).to_bytes(),
                b"https://example.test"
            );
            assert!(title.is_null());
            assert_eq!(*classification, MarmotMarkdownLinkDestinationKind::Web);
            assert_eq!(*children_len, 1);
            let MarmotMarkdownInline::Code { content } = &**children else {
                panic!("expected code")
            };
            assert_eq!(std::ffi::CStr::from_ptr(*content).to_bytes(), b"x");
            let MarmotMarkdownBlock::Table {
                alignments,
                alignments_len,
                header,
                header_len,
                rows,
                rows_len,
            } = &std::slice::from_raw_parts(mirror.blocks, mirror.blocks_len)[2]
            else {
                panic!("expected table")
            };
            assert_eq!(*alignments_len, 1);
            assert_eq!(**alignments, MarmotMarkdownAlignment::Left);
            assert_eq!(*header_len, 1);
            assert_eq!((**header).inlines_len, 1);
            let MarmotMarkdownInline::Text { content } = &*(**header).inlines else {
                panic!("expected header text")
            };
            assert_eq!(std::ffi::CStr::from_ptr(*content).to_bytes(), b"h");
            assert_eq!(*rows_len, 1);
            assert_eq!((**rows).cells_len, 1);
            let cell = &*(**rows).cells;
            assert_eq!(cell.inlines_len, 1);
            let MarmotMarkdownInline::NostrMention { entity } = &*cell.inlines else {
                panic!("expected mention")
            };
            assert_eq!(entity.hrp, MarmotMarkdownNostrHrp::Npub);
            assert_eq!(
                std::ffi::CStr::from_ptr(entity.bech32).to_bytes(),
                b"npub1xyz"
            );
        }
        let root = boxed(mirror);
        unsafe { marmot_markdown_document_free(root) };

        #[cfg(feature = "alloc-audit")]
        assert_eq!(crate::memory::audit::live_allocations(), start);
    }

    #[test]
    fn details_payload_is_indirect_and_existing_tags_stay_stable() {
        assert_eq!(std::mem::size_of::<MarmotMarkdownBlock>(), 56);
        assert_eq!(std::mem::align_of::<MarmotMarkdownBlock>(), 8);
        let paragraph = MarmotMarkdownBlock::Paragraph {
            inlines: std::ptr::null_mut(),
            inlines_len: 0,
        };
        let heading = MarmotMarkdownBlock::Heading {
            level: 1,
            inlines: std::ptr::null_mut(),
            inlines_len: 0,
        };
        let math = MarmotMarkdownBlock::MathBlock {
            content: std::ptr::null_mut(),
        };
        assert_eq!(block_tag(&paragraph), 0);
        assert_eq!(block_tag(&heading), 1);
        assert_eq!(block_tag(&MarmotMarkdownBlock::ThematicBreak), 2);
        assert_eq!(block_tag(&math), 7);
        let details = MarmotMarkdownBlock::Details {
            details: std::ptr::null_mut(),
        };
        assert_eq!(block_tag(&details), 8);
        assert_eq!(
            std::mem::size_of_val(&[paragraph, heading, math, details]),
            56 * 4
        );
    }

    fn block_tag(block: &MarmotMarkdownBlock) -> u32 {
        unsafe { *(block as *const MarmotMarkdownBlock as *const u32) }
    }

    #[test]
    fn details_nested_empty_roundtrip_returns_to_baseline() {
        let _guard = crate::memory::audit::test_lock();
        #[cfg(feature = "alloc-audit")]
        let start = crate::memory::audit::live_allocations();

        let doc = MarkdownDocumentFfi {
            blocks: vec![MarkdownBlockFfi::Details {
                summary: vec![],
                open: true,
                body: vec![MarkdownBlockFfi::Details {
                    summary: vec![MarkdownInlineFfi::Text {
                        content: "inner".into(),
                    }],
                    open: false,
                    body: vec![],
                    blank_lines_before: vec![],
                }],
                blank_lines_before: vec![0],
            }],
            truncated: false,
            blank_lines_before: vec![0],
        };
        let mirror: MarmotMarkdownDocument = doc.into();
        assert_eq!(mirror.blocks_len, 1);
        unsafe {
            match &*mirror.blocks {
                MarmotMarkdownBlock::Details { details } => {
                    assert!(!details.is_null());
                    assert!((**details).open);
                    assert_eq!((**details).body_len, 1);
                }
                other => panic!("expected details, got tag {}", block_tag(other)),
            }
        }
        let root = boxed(mirror);
        unsafe { marmot_markdown_document_free(root) };

        #[cfg(feature = "alloc-audit")]
        assert_eq!(crate::memory::audit::live_allocations(), start);
    }
}
