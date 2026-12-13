//! What a host's device-group security screen shows (marmot#562): the
//! device group's ciphersuite and required components, this device's
//! account post-quantum key and KeyPackage slots, and the key each linked
//! device's leaf carries, so a user can check that every device ended on
//! the same key after linking.
//!
//! Read-only: it changes nothing and shows public values only. A key is
//! shown as its SHA-256, the form peer key alerts use
//! ([`crate::PeerPqKeyAlert`]).

use cgka_traits::app_components::{DeviceSlotId, pq_pubkey_hash};
use cgka_traits::{DEFAULT_CIPHERSUITE_ID, KeyPackageLifecycleState};

use super::AppClient;
use super::device_group::device_slot;
use super::peer_pq_keys::key_hash;
use crate::AppError;

/// This device's security details: its device group, its account
/// post-quantum key and its KeyPackage slots.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeviceSecurityStatus {
    /// The device group this device trusts; `None` until it trusts one, and
    /// unless the host turns device groups on.
    pub device_group: Option<DeviceGroupSecurity>,
    /// SHA-256 of the account `ML-DSA-44` key this device's `0x8011` proofs
    /// carry, 64 lowercase hex characters: for the device group's
    /// ciphersuite when it has one, otherwise for the first configured
    /// ciphersuite it holds a proof for, post-quantum ones first. `None` when
    /// it holds none.
    pub account_pq_key_hash_hex: Option<String>,
    /// One per configured ciphersuite, the primary slot first.
    pub key_package_slots: Vec<KeyPackageSlotStatus>,
}

/// The device group this device trusts.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeviceGroupSecurity {
    /// The device group's MLS group id, lowercase hex.
    pub group_id_hex: String,
    /// Its MLS ciphersuite, such as `0x0001` or `0x0020`.
    pub ciphersuite: u16,
    /// Whether that ciphersuite signs and encrypts with post-quantum
    /// primitives, so the account key can travel between its devices.
    pub post_quantum: bool,
    /// The app components the group requires of every member, ascending.
    pub required_app_components: Vec<u16>,
    /// Each device in its roster, in roster order.
    pub devices: Vec<DeviceGroupDeviceKey>,
}

/// One device in the device group's roster and the key its leaf carries.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeviceGroupDeviceKey {
    /// The device's KeyPackage slot, as `linked_devices` names it.
    pub slot_id_hex: String,
    pub is_this_device: bool,
    /// SHA-256 of the account `ML-DSA-44` key in the `0x8011` proof of the
    /// device's leaf, verified against that leaf, 64 lowercase hex
    /// characters. `None` while the device has no leaf tagged with its slot,
    /// or its leaf carries no valid proof.
    pub account_pq_key_hash_hex: Option<String>,
}

/// One of this device's KeyPackage slots.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KeyPackageSlotStatus {
    /// The slot's ciphersuite.
    pub ciphersuite: u16,
    /// Whether this is the primary (`0x0001`) slot, which names the device
    /// in its device group's roster.
    pub primary: bool,
    /// The slot (the Nostr `d` tag); `None` until the slot exists.
    pub slot_id_hex: Option<String>,
    /// Whether a relay accepted the slot's current KeyPackage, and the slot
    /// was not withdrawn since.
    pub published: bool,
    /// The published event's id, lowercase hex.
    pub event_id_hex: Option<String>,
    /// The published event's `created_at`, in Unix seconds.
    pub published_at: Option<u64>,
    /// A replacement is prepared and waits to be published.
    pub replacement_pending: bool,
    /// SHA-256 of the account `ML-DSA-44` key the current KeyPackage's
    /// `0x8011` proof carries, 64 lowercase hex characters; `None` when it
    /// has none or the slot holds no KeyPackage.
    pub account_pq_key_hash_hex: Option<String>,
}

impl AppClient {
    pub(crate) fn device_security_status(&mut self) -> Result<DeviceSecurityStatus, AppError> {
        let mut ciphersuites = vec![DEFAULT_CIPHERSUITE_ID];
        ciphersuites.extend(self.runtime.secondary_ciphersuite_ids());
        let key_package_slots = ciphersuites
            .iter()
            .map(|&ciphersuite| {
                let lifecycle = self
                    .runtime
                    .key_package_maintenance_status_for(ciphersuite)?;
                Ok(self.key_package_slot_status(ciphersuite, lifecycle))
            })
            .collect::<Result<Vec<_>, AppError>>()?;
        let device_group = self.device_group_security()?;
        // The account has one key: any suite's proof shows it, unless a
        // switch to the device group's key is half done, which the device
        // group's suite then shows the outcome of.
        let mut key_suites: Vec<u16> = device_group
            .as_ref()
            .map(|group| group.ciphersuite)
            .into_iter()
            .collect();
        let (post_quantum, classical): (Vec<u16>, Vec<u16>) = ciphersuites
            .into_iter()
            .partition(|suite| marmot_session::is_post_quantum_ciphersuite_id(*suite));
        key_suites.extend(post_quantum);
        key_suites.extend(classical);
        let mut account_pq_key_hash_hex = None;
        for suite in key_suites {
            if let Some(key) = self.runtime.own_account_pq_pubkey(suite)? {
                account_pq_key_hash_hex = Some(hex::encode(pq_pubkey_hash(&key)));
                break;
            }
        }
        Ok(DeviceSecurityStatus {
            device_group,
            account_pq_key_hash_hex,
            key_package_slots,
        })
    }

    fn key_package_slot_status(
        &self,
        ciphersuite: u16,
        lifecycle: Option<KeyPackageLifecycleState>,
    ) -> KeyPackageSlotStatus {
        let primary = ciphersuite == DEFAULT_CIPHERSUITE_ID;
        let Some(lifecycle) = lifecycle else {
            return KeyPackageSlotStatus {
                ciphersuite,
                primary,
                slot_id_hex: None,
                published: false,
                event_id_hex: None,
                published_at: None,
                replacement_pending: false,
                account_pq_key_hash_hex: None,
            };
        };
        let account_pq_key_hash_hex = lifecycle
            .current_key_package
            .as_ref()
            .and_then(|key_package| self.runtime.key_package_metadata(key_package).ok())
            .and_then(|metadata| key_hash(metadata.pq_pubkey.as_deref()))
            .map(hex::encode);
        KeyPackageSlotStatus {
            ciphersuite,
            primary,
            published: lifecycle.current_key_package.is_some()
                && lifecycle.authored_event_id.is_some()
                && lifecycle.slot_withdrawn_at.is_none(),
            event_id_hex: lifecycle
                .authored_event_id
                .as_ref()
                .map(|id| hex::encode(id.as_slice())),
            published_at: lifecycle.authored_event_created_at.map(|at| at.0),
            replacement_pending: lifecycle.pending_replacement.is_some(),
            slot_id_hex: (!lifecycle.stable_slot_id.is_empty()).then_some(lifecycle.stable_slot_id),
            account_pq_key_hash_hex,
        }
    }

    fn device_group_security(&mut self) -> Result<Option<DeviceGroupSecurity>, AppError> {
        let Some((group_id, roster)) = self.trusted_device_roster()? else {
            return Ok(None);
        };
        let own_slot: Option<DeviceSlotId> = self
            .runtime
            .key_package_maintenance_status_for(DEFAULT_CIPHERSUITE_ID)?
            .and_then(|lifecycle| device_slot(&lifecycle.stable_slot_id).ok());
        let ciphersuite = self.runtime.group_ciphersuite_id(&group_id)?;
        let required_app_components = self
            .runtime
            .group_record(&group_id)?
            .required_capabilities
            .app_components
            .ids
            .iter()
            .copied()
            .collect();
        let leaves = self
            .runtime
            .group_member_pq_keys(&group_id, Some(&roster))?;
        let devices = roster
            .devices
            .keys()
            .map(|slot| DeviceGroupDeviceKey {
                slot_id_hex: hex::encode(slot),
                is_this_device: own_slot.as_ref() == Some(slot),
                account_pq_key_hash_hex: leaves
                    .iter()
                    .find(|leaf| leaf.device_slot.as_ref() == Some(slot))
                    .and_then(|leaf| key_hash(leaf.pq_pubkey.as_deref()))
                    .map(hex::encode),
            })
            .collect();
        Ok(Some(DeviceGroupSecurity {
            group_id_hex: hex::encode(group_id.as_slice()),
            ciphersuite,
            post_quantum: marmot_session::is_post_quantum_ciphersuite_id(ciphersuite),
            required_app_components,
            devices,
        }))
    }
}
