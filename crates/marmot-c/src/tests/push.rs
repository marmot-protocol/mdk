use crate::memory::CFree;
use crate::types::push::*;
use marmot_uniffi::conversions::PushServerKemConfigFfi;

#[test]
fn push_server_kem_config_mirror_roundtrips_and_deep_frees() {
    let _lock = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    let kem_pk = vec![0x5a_u8; 1_216];
    let ffi = PushServerKemConfigFfi {
        server_pubkey_hex: "aa".repeat(32),
        server_kem_pk: kem_pk.clone(),
        server_key_id_hex: "0123456789abcdef".to_owned(),
        updated_at_ms: 1_735_680_000_123,
    };
    let mut mirrored = MarmotPushServerKemConfig::from(ffi);
    unsafe {
        assert_eq!(
            std::ffi::CStr::from_ptr(mirrored.server_pubkey_hex)
                .to_str()
                .unwrap(),
            "aa".repeat(32)
        );
        assert_eq!(mirrored.server_kem_pk_len, 1_216);
        assert_eq!(
            std::slice::from_raw_parts(mirrored.server_kem_pk, mirrored.server_kem_pk_len),
            kem_pk.as_slice()
        );
        assert_eq!(
            std::ffi::CStr::from_ptr(mirrored.server_key_id_hex)
                .to_str()
                .unwrap(),
            "0123456789abcdef"
        );
        assert_eq!(mirrored.updated_at_ms, 1_735_680_000_123);
        mirrored.free_in_place();
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}
