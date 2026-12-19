use crate::memory::boxed;
use crate::types::markdown::*;
use marmot_uniffi::{
    MarkdownAlignmentFfi, MarkdownBlockFfi, MarkdownDocumentFfi, MarkdownInlineFfi,
    MarkdownLinkConfirmationReasonFfi, MarkdownLinkDestinationKindFfi, MarkdownLinkDisplayHostFfi,
    MarkdownLinkVerdictFfi, MarkdownListItemFfi, MarkdownListKindFfi, MarkdownNostrEntityFfi,
    MarkdownNostrHrpFfi, MarkdownTableCellFfi,
};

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
            std::slice::from_raw_parts(mirror.blank_lines_before, mirror.blank_lines_before_len),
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
