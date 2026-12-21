//! Which of an account's devices sent a message (mdk#3682).
//!
//! A message names its sender's account, and an account can hold several MLS
//! leaves: this device's, its linked devices', and any a holder of the
//! account key added without linking. They differ by signature key, which the
//! device group's roster binds to each linked device. [`classify_sender_device`]
//! is the one place that reads a stored key against that roster, so a device
//! linked or approved later changes how its earlier messages classify.

use cgka_traits::app_components::DeviceRosterV1;

/// Which of the account's devices sent a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SenderDevice {
    /// This device.
    ThisDevice,
    /// A device the account's device group lists.
    LinkedDevice {
        /// The device's slot in the roster, as lowercase hex.
        slot_id_hex: String,
        /// The name the user gave the device.
        label: String,
    },
    /// Another leaf of this account that no listed device signs with: a device
    /// that was never linked, or one signed in before the user linked any.
    /// Not necessarily an intruder, so clients word it neutrally.
    OtherSignIn,
    /// A different account.
    OtherAccount,
    /// The message names no leaf key: this device sent it, the engine named no
    /// leaf, or it was recorded before the key was kept. Nothing says it is
    /// not the user's own.
    Unknown,
}

/// Classify the sender of a message from its account, the signature key of the
/// leaf that sent it, this device's signature keys and the trusted device
/// group's roster (`None` when this device trusts none).
///
/// A roster entry without a tag signature key never matches: a key is only
/// ever compared to a key the roster holds.
pub fn classify_sender_device(
    sender_account_id_hex: &str,
    sender_signature_key: Option<&[u8]>,
    own_account_id_hex: &str,
    own_signature_keys: &[Vec<u8>],
    roster: Option<&DeviceRosterV1>,
) -> SenderDevice {
    if !sender_account_id_hex.eq_ignore_ascii_case(own_account_id_hex) {
        return SenderDevice::OtherAccount;
    }
    let Some(key) = sender_signature_key else {
        return SenderDevice::Unknown;
    };
    if own_signature_keys.iter().any(|own| own.as_slice() == key) {
        return SenderDevice::ThisDevice;
    }
    roster
        .and_then(|roster| {
            roster
                .devices
                .iter()
                .find(|(_, entry)| entry.tag_signature_key.as_deref() == Some(key))
        })
        .map_or(SenderDevice::OtherSignIn, |(slot, entry)| {
            SenderDevice::LinkedDevice {
                slot_id_hex: hex::encode(slot),
                label: entry.label.clone(),
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::app_components::DeviceEntryV1;

    const ME: &str = "aa";
    const OTHER: &str = "bb";

    fn roster() -> DeviceRosterV1 {
        let mut roster = DeviceRosterV1::default();
        roster.devices.insert(
            [2; 32],
            DeviceEntryV1 {
                label: "Laptop".into(),
                tag_signature_key: Some(vec![0x22; 32]),
                ..DeviceEntryV1::default()
            },
        );
        // A device whose entry holds no key yet cannot be told from a sign-in.
        roster.devices.insert([3; 32], DeviceEntryV1::default());
        roster
    }

    fn classify(sender: &str, key: Option<&[u8]>, roster: Option<&DeviceRosterV1>) -> SenderDevice {
        classify_sender_device(sender, key, ME, &[vec![0x11; 32]], roster)
    }

    #[test]
    fn a_message_from_another_account_is_from_another_account() {
        assert_eq!(
            classify(OTHER, Some(&[0x11; 32]), Some(&roster())),
            SenderDevice::OtherAccount
        );
    }

    #[test]
    fn a_message_without_a_leaf_key_is_unknown_not_a_sign_in() {
        assert_eq!(classify(ME, None, Some(&roster())), SenderDevice::Unknown);
    }

    #[test]
    fn a_message_signed_with_this_devices_key_is_from_this_device() {
        assert_eq!(
            classify(ME, Some(&[0x11; 32]), Some(&roster())),
            SenderDevice::ThisDevice
        );
    }

    #[test]
    fn a_message_signed_with_a_listed_devices_key_is_from_that_device() {
        assert_eq!(
            classify(ME, Some(&[0x22; 32]), Some(&roster())),
            SenderDevice::LinkedDevice {
                slot_id_hex: hex::encode([2; 32]),
                label: "Laptop".into(),
            }
        );
    }

    #[test]
    fn a_key_the_roster_does_not_hold_is_another_sign_in() {
        assert_eq!(
            classify(ME, Some(&[0x99; 32]), Some(&roster())),
            SenderDevice::OtherSignIn
        );
        assert_eq!(
            classify(ME, Some(&[0x99; 32]), None),
            SenderDevice::OtherSignIn,
            "no trusted device group lists no device"
        );
    }

    /// Linking a device later moves its earlier messages out of "other
    /// sign-in", because the key was stored and the roster is read afresh.
    #[test]
    fn linking_a_device_reclassifies_its_earlier_messages() {
        let key = [0x44; 32];
        assert_eq!(
            classify(ME, Some(&key), Some(&roster())),
            SenderDevice::OtherSignIn
        );
        let mut linked = roster();
        linked.devices.insert(
            [4; 32],
            DeviceEntryV1 {
                label: "Tablet".into(),
                tag_signature_key: Some(key.to_vec()),
                ..DeviceEntryV1::default()
            },
        );
        assert_eq!(
            classify(ME, Some(&key), Some(&linked)),
            SenderDevice::LinkedDevice {
                slot_id_hex: hex::encode([4; 32]),
                label: "Tablet".into(),
            }
        );
    }
}
