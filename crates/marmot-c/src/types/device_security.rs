//! C mirrors of a device-group security screen's details (marmot#562).

use marmot_uniffi::conversions::{
    DeviceGroupDeviceKeyFfi, DeviceGroupSecurityFfi, DeviceSecurityStatusFfi,
    KeyPackageSlotStatusFfi,
};

use crate::macros::c_mirror;

c_mirror! {
    /// One roster device and the account post-quantum key its leaf
    /// carries. `slot_id_hex` names the device as `marmot_linked_devices`
    /// does. `account_pq_key_hash_hex` is the key's SHA-256 in lowercase
    /// hex, verified against the leaf; NULL while the device has no leaf
    /// tagged with its slot or the leaf carries no valid proof.
    MarmotDeviceGroupDeviceKey from DeviceGroupDeviceKeyFfi {
        str slot_id_hex,
        copy is_this_device: bool,
        opt_str account_pq_key_hash_hex,
    }
}

c_mirror! {
    /// The device group this device trusts. `ciphersuite` is its MLS
    /// ciphersuite (`0x0001`, `0x0020`, ...); `required_app_components` the
    /// app components every member must support, ascending; `devices` each
    /// device in the roster, in roster order.
    MarmotDeviceGroupSecurity from DeviceGroupSecurityFfi {
        str group_id_hex,
        copy ciphersuite: u16,
        copy post_quantum: bool,
        prim_vec required_app_components/required_app_components_len: u16,
        vec devices/devices_len: MarmotDeviceGroupDeviceKey,
    }
}

c_mirror! {
    /// One of this device's KeyPackage slots. `primary` marks the `0x0001`
    /// slot. `slot_id_hex` is NULL until the slot exists. `published` is set
    /// while a relay accepted the current KeyPackage and the slot was not
    /// withdrawn since; `event_id_hex` and `published_at` (Unix seconds,
    /// valid when `has_published_at`) describe that event.
    /// `account_pq_key_hash_hex` is the SHA-256, in lowercase hex, of the
    /// account post-quantum key the current KeyPackage carries.
    MarmotKeyPackageSlotStatus from KeyPackageSlotStatusFfi {
        copy ciphersuite: u16,
        copy primary: bool,
        opt_str slot_id_hex,
        copy published: bool,
        opt_str event_id_hex,
        opt_copy has_published_at/published_at: u64,
        copy replacement_pending: bool,
        opt_str account_pq_key_hash_hex,
    }
}

c_mirror! {
    /// This device's security details. `device_group` is NULL until this
    /// device trusts a device group, and unless the host turns device groups
    /// on. `account_pq_key_hash_hex` is the SHA-256, in lowercase hex, of the
    /// account post-quantum key this device's proofs carry; NULL when it
    /// holds none. `key_package_slots` has one entry per configured
    /// ciphersuite, the primary slot first.
    MarmotDeviceSecurityStatus from DeviceSecurityStatusFfi,
    free marmot_device_security_status_free {
        opt_rec device_group: MarmotDeviceGroupSecurity,
        opt_str account_pq_key_hash_hex,
        vec key_package_slots/key_package_slots_len: MarmotKeyPackageSlotStatus,
    }
}

#[cfg(all(test, feature = "alloc-audit"))]
mod tests {
    use super::*;
    use crate::memory::{audit, boxed};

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
}
