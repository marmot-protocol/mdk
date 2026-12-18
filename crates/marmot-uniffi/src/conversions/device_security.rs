//! A device-group security screen's details (marmot#562).

use marmot_app::{
    DeviceGroupDeviceKey, DeviceGroupSecurity, DeviceSecurityStatus, KeyPackageSlotStatus,
};

/// This device's security details: its device group, its account
/// post-quantum key and its KeyPackage slots. Every key is a SHA-256 hash,
/// 64 lowercase hex characters, as peer key alerts show them.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeviceSecurityStatusFfi {
    /// `None` until this device trusts a device group, and unless the host
    /// turns device groups on.
    pub device_group: Option<DeviceGroupSecurityFfi>,
    /// The account post-quantum key this device's proofs carry: for the
    /// device group's ciphersuite when it has one. `None` when it holds none.
    pub account_pq_key_hash_hex: Option<String>,
    /// One per configured ciphersuite, the primary slot first.
    pub key_package_slots: Vec<KeyPackageSlotStatusFfi>,
}

/// The device group this device trusts.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeviceGroupSecurityFfi {
    pub group_id_hex: String,
    /// The MLS ciphersuite, such as `0x0001` or `0x0020`.
    pub ciphersuite: u16,
    /// Whether the ciphersuite is post-quantum.
    pub post_quantum: bool,
    /// The app components every member must support, ascending.
    pub required_app_components: Vec<u16>,
    /// Each device in the roster, in roster order.
    pub devices: Vec<DeviceGroupDeviceKeyFfi>,
}

/// One roster device and the account post-quantum key its leaf carries.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeviceGroupDeviceKeyFfi {
    /// The device's slot, as `linked_devices` names it.
    pub slot_id_hex: String,
    pub is_this_device: bool,
    /// Verified against the device's leaf. `None` while the device has no
    /// leaf tagged with its slot, or the leaf carries no valid proof.
    pub account_pq_key_hash_hex: Option<String>,
}

/// One of this device's KeyPackage slots.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct KeyPackageSlotStatusFfi {
    pub ciphersuite: u16,
    /// The `0x0001` slot, which names this device in its device group.
    pub primary: bool,
    /// `None` until the slot exists.
    pub slot_id_hex: Option<String>,
    /// A relay accepted the current KeyPackage and the slot was not
    /// withdrawn since.
    pub published: bool,
    pub event_id_hex: Option<String>,
    /// The published event's `created_at`, in Unix seconds.
    pub published_at: Option<u64>,
    /// A replacement is prepared and waits to be published.
    pub replacement_pending: bool,
    /// The account post-quantum key the current KeyPackage carries.
    pub account_pq_key_hash_hex: Option<String>,
}

impl From<DeviceSecurityStatus> for DeviceSecurityStatusFfi {
    fn from(value: DeviceSecurityStatus) -> Self {
        Self {
            device_group: value.device_group.map(Into::into),
            account_pq_key_hash_hex: value.account_pq_key_hash_hex,
            key_package_slots: value
                .key_package_slots
                .into_iter()
                .map(Into::into)
                .collect(),
        }
    }
}

impl From<DeviceGroupSecurity> for DeviceGroupSecurityFfi {
    fn from(value: DeviceGroupSecurity) -> Self {
        Self {
            group_id_hex: value.group_id_hex,
            ciphersuite: value.ciphersuite,
            post_quantum: value.post_quantum,
            required_app_components: value.required_app_components,
            devices: value.devices.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<DeviceGroupDeviceKey> for DeviceGroupDeviceKeyFfi {
    fn from(value: DeviceGroupDeviceKey) -> Self {
        Self {
            slot_id_hex: value.slot_id_hex,
            is_this_device: value.is_this_device,
            account_pq_key_hash_hex: value.account_pq_key_hash_hex,
        }
    }
}

impl From<KeyPackageSlotStatus> for KeyPackageSlotStatusFfi {
    fn from(value: KeyPackageSlotStatus) -> Self {
        Self {
            ciphersuite: value.ciphersuite,
            primary: value.primary,
            slot_id_hex: value.slot_id_hex,
            published: value.published,
            event_id_hex: value.event_id_hex,
            published_at: value.published_at,
            replacement_pending: value.replacement_pending,
            account_pq_key_hash_hex: value.account_pq_key_hash_hex,
        }
    }
}
