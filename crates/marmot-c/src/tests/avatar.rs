use crate::memory::{audit, boxed};
use crate::types::avatar::*;
use marmot_uniffi::conversions::{AvatarAvailabilityFfi, AvatarBytesFfi};
#[test]
fn avatar_bytes_deep_free_preserves_binary_payload() {
    let _guard = audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = audit::live_allocations();
    let image = AvatarBytesFfi {
        reference: "ref".into(),
        availability: AvatarAvailabilityFfi::Stale,
        content_revision: 4,
        byte_count: 4,
        deferred: false,
        bytes: vec![0, 1, 0, 255],
        media_type: Some("image/png".into()),
        width: 1,
        height: 1,
    };
    let mirror: MarmotAvatarBytesList = vec![image].into();
    unsafe {
        assert_eq!(
            (*mirror.items).availability,
            MarmotAvatarAvailability::Stale
        );
        assert_eq!(
            std::slice::from_raw_parts((*mirror.items).bytes, (*mirror.items).bytes_len),
            &[0, 1, 0, 255]
        );
        marmot_avatar_bytes_list_free(boxed(mirror));
        marmot_avatar_bytes_list_free(std::ptr::null_mut());
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(before, audit::live_allocations());
}
