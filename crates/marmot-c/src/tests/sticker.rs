use marmot_uniffi::conversions::{StickerFfi, StickerImportResultFfi, StickerPackFfi};

use crate::memory::boxed;
use crate::types::sticker::*;

fn pack() -> StickerPackFfi {
    StickerPackFfi {
        coordinate: format!("30031:{}:cats", "ab".repeat(32)),
        author_pubkey_hex: "ab".repeat(32),
        identifier: "cats".to_owned(),
        event_id_hex: "cd".repeat(32),
        created_at: 1,
        title: "Cats".to_owned(),
        description: None,
        cover: None,
        stickers: vec![StickerFfi {
            pack_coordinate: format!("30031:{}:cats", "ab".repeat(32)),
            shortcode: "wave".to_owned(),
            url: "https://cdn.example/wave.png".to_owned(),
            plaintext_sha256: "11".repeat(32),
            mime: "image/png".to_owned(),
            width: Some(32),
            height: Some(32),
            alt: None,
            emoji: None,
        }],
        license: None,
        installed: false,
    }
}

#[test]
fn import_result_exports_skipped_ids_as_a_u32_array() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();

    let populated: MarmotStickerImportResult = StickerImportResultFfi {
        pack: pack(),
        skipped_signal_sticker_ids: vec![3, 7],
    }
    .into();
    assert_eq!(populated.skipped_signal_sticker_ids_len, 2);
    let ids = unsafe {
        std::slice::from_raw_parts(
            populated.skipped_signal_sticker_ids,
            populated.skipped_signal_sticker_ids_len,
        )
    };
    assert_eq!(ids, [3, 7]);
    assert_eq!(populated.pack.stickers_len, 1);
    unsafe { marmot_sticker_import_result_free(boxed(populated)) };

    let empty: MarmotStickerImportResult = StickerImportResultFfi {
        pack: pack(),
        skipped_signal_sticker_ids: Vec::new(),
    }
    .into();
    assert!(empty.skipped_signal_sticker_ids.is_null());
    assert_eq!(empty.skipped_signal_sticker_ids_len, 0);
    unsafe { marmot_sticker_import_result_free(boxed(empty)) };
    unsafe { marmot_sticker_import_result_free(std::ptr::null_mut()) };

    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}
