use crate::memory::{audit, boxed};
use crate::types::device_security::*;
use marmot_uniffi::conversions::{
    DeviceGroupDeviceKeyFfi, DeviceGroupSecurityFfi, DeviceSecurityStatusFfi,
    KeyPackageSlotStatusFfi,
};

#[test]
fn device_security_status_deep_free_preserves_every_field() {
    let _lock = audit::test_lock();
    let before = audit::live_allocations();
    let status = boxed(MarmotDeviceSecurityStatus::from(DeviceSecurityStatusFfi {
        device_group: Some(DeviceGroupSecurityFfi {
            group_id_hex: "12".repeat(16),
            ciphersuite: 0x0020,
            post_quantum: true,
            required_app_components: vec![0x800d, 0x800e, 0x8011],
            devices: vec![
                DeviceGroupDeviceKeyFfi {
                    slot_id_hex: "ab".repeat(32),
                    is_this_device: true,
                    account_pq_key_hash_hex: Some("cd".repeat(32)),
                },
                DeviceGroupDeviceKeyFfi {
                    slot_id_hex: "ef".repeat(32),
                    is_this_device: false,
                    account_pq_key_hash_hex: None,
                },
            ],
        }),
        account_pq_key_hash_hex: Some("cd".repeat(32)),
        key_package_slots: vec![
            KeyPackageSlotStatusFfi {
                ciphersuite: 0x0001,
                primary: true,
                slot_id_hex: Some("ab".repeat(32)),
                published: true,
                event_id_hex: Some("34".repeat(32)),
                published_at: Some(7),
                replacement_pending: false,
                account_pq_key_hash_hex: Some("cd".repeat(32)),
            },
            KeyPackageSlotStatusFfi {
                ciphersuite: 0x0020,
                primary: false,
                slot_id_hex: None,
                published: false,
                event_id_hex: None,
                published_at: None,
                replacement_pending: true,
                account_pq_key_hash_hex: None,
            },
        ],
    }));
    let text = |ptr: *mut std::ffi::c_char| unsafe {
        std::ffi::CStr::from_ptr(ptr).to_str().unwrap().to_owned()
    };
    unsafe {
        let group = &*(*status).device_group;
        assert_eq!(text(group.group_id_hex), "12".repeat(16));
        assert_eq!(group.ciphersuite, 0x0020);
        assert!(group.post_quantum);
        assert_eq!(
            std::slice::from_raw_parts(
                group.required_app_components,
                group.required_app_components_len
            ),
            [0x800d, 0x800e, 0x8011]
        );
        assert_eq!(group.devices_len, 2);
        let this = &*group.devices;
        assert_eq!(text(this.slot_id_hex), "ab".repeat(32));
        assert!(this.is_this_device);
        assert_eq!(text(this.account_pq_key_hash_hex), "cd".repeat(32));
        let sibling = &*group.devices.add(1);
        assert!(!sibling.is_this_device);
        assert!(sibling.account_pq_key_hash_hex.is_null());
        assert_eq!(text((*status).account_pq_key_hash_hex), "cd".repeat(32));
        assert_eq!((*status).key_package_slots_len, 2);
        let primary = &*(*status).key_package_slots;
        assert_eq!(primary.ciphersuite, 0x0001);
        assert!(primary.primary && primary.published && !primary.replacement_pending);
        assert_eq!(text(primary.event_id_hex), "34".repeat(32));
        assert!(primary.has_published_at);
        assert_eq!(primary.published_at, 7);
        let secondary = &*(*status).key_package_slots.add(1);
        assert_eq!(secondary.ciphersuite, 0x0020);
        assert!(!secondary.primary && !secondary.published && secondary.replacement_pending);
        assert!(secondary.slot_id_hex.is_null());
        assert!(!secondary.has_published_at);
        assert!(secondary.account_pq_key_hash_hex.is_null());
        marmot_device_security_status_free(status);
        marmot_device_security_status_free(std::ptr::null_mut());
    }
    assert_eq!(audit::live_allocations(), before);
}
