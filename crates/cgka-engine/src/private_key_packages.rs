//! Private KeyPackages (mdk#2628 item 3.4b): single-use KeyPackages a device
//! issues to one sibling in its device group. They travel only inside the
//! device group and are never published.
//!
//! - The issuer keeps one [`IssuedPrivateKeyPackage`] per KeyPackage, written
//!   and deleted in the same transaction as its OpenMLS private bundle, so a
//!   bundle never outlives its record or the reverse.
//! - A private KeyPackage has the public one's lifetime and capabilities but
//!   is not last-resort, so OpenMLS deletes its bundle when a Welcome consumes
//!   it. Only a sibling Welcome from the device group may consume one (3.5):
//!   an ordinary Welcome naming it is refused as not addressed to this device,
//!   which leaves its content eligible for that sibling Welcome.
//! - A request (kind 459) and a hand-off (kind 460) carry the sender's and the
//!   addressee's slots in their content. This module owns their wire codecs;
//!   the app sends and receives them.
//! - A sibling Welcome (kind 461) carries the Welcome for an add that consumed
//!   the addressee's private KeyPackage, with that KeyPackage's ref and the
//!   chat's relays (marmot#471). This module owns its codec too.

use crate::engine::Engine;
use crate::key_package::{
    KeyPackageMetadata, decoded_key_package_metadata_for_private, key_package_device_tag_claim,
    key_package_ref,
};
use cgka_traits::app_components::{
    DeviceRosterV1, DeviceSlotId, DeviceTagClaim, NOSTR_ROUTING_MAX_RELAYS,
};
use cgka_traits::engine::{ForwardedInvitation, KeyPackage};
use cgka_traits::error::EngineError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::ingest::{PeeledContent, PeeledMessage};
use cgka_traits::ratchet_tree_reference::{
    RATCHET_TREE_MAX_LOCATOR_KIND_LEN, RATCHET_TREE_MAX_LOCATOR_VALUE_LEN,
    RATCHET_TREE_MAX_LOCATORS, RATCHET_TREE_REFERENCE_VERSION, RatchetTreeLocator,
    RatchetTreeReference,
};
use cgka_traits::storage::{
    IssuedPrivateKeyPackage, PrivateKeyPackageStorage, StorageProvider, private_key_package_halfway,
};
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
use cgka_traits::welcome::SiblingWelcomeJoin;
use cgka_traits::{MemberId, MessageId};
use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn};
use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use tls_codec::{Deserialize as _, Serialize as _, VLBytes};

/// Kind of a request for private KeyPackages, sent inside the device group.
pub const KIND_PRIVATE_KEY_PACKAGE_REQUEST: u64 = 459;
/// Kind of a hand-off of private KeyPackages, sent inside the device group.
pub const KIND_PRIVATE_KEY_PACKAGE_HAND_OFF: u64 = 460;
/// Kind of a sibling Welcome, sent inside the device group.
pub const KIND_SIBLING_WELCOME: u64 = 461;
/// How many usable private KeyPackages an issuer keeps with each sibling.
pub const PRIVATE_KEY_PACKAGE_STOCK_TARGET: usize = 10;
/// Below this many usable ones, the issuer tops a sibling up to the target.
pub const PRIVATE_KEY_PACKAGE_STOCK_LOW: usize = 5;
/// The most private KeyPackages one request may ask for.
pub const MAX_PRIVATE_KEY_PACKAGE_WANT: u32 = 100;
/// The most private KeyPackages one hand-off carries.
pub const MAX_HAND_OFF_KEY_PACKAGES: usize = 20;
/// Maximum raw byte length of a single `PrivateKeyPackageHandOffV1` payload
/// (`28 KiB`, `marmot#544`). A single KeyPackage exceeding this still goes out
/// alone as a 1-package hand-off.
pub const MAX_HAND_OFF_RAW_BYTES: usize = 28 * 1024;
/// Unexpired records an issuer keeps per `(sibling, ciphersuite)` (`marmot#544`),
/// three full requests' worth. Issuing stops there until some are used or
/// expire, so repeated requests cannot grow storage, and no key goes before
/// its `not_after`. A request that finds the cap reached is answered with
/// KeyPackages of that ciphersuite the sibling was already given, handed over
/// again (mdk#2628 D42).
pub const MAX_RETAINED_PRIVATE_KEY_PACKAGES: usize = 3 * MAX_PRIVATE_KEY_PACKAGE_WANT as usize;
const HAND_OFF_VERSION: u8 = 1;
const HAND_OFF_HEADER_BYTES: usize = 1 + 32 + 32;
const REQUEST_VERSION_V1: u64 = 1;
const REQUEST_VERSION_V2: u64 = 2;
const SIBLING_WELCOME_VERSION: u8 = 1;
/// Adds an inherited invitation generation to version 1.
const SIBLING_WELCOME_INHERITED_VERSION: u8 = 2;
/// Adds the adding device's [`ForwardedInvitation`].
const SIBLING_WELCOME_FORWARDED_VERSION: u8 = 3;
/// Adds `RatchetTreeReferenceV1` (`features/device-group.md#sibling-welcomes`).
const SIBLING_WELCOME_REFERENCE_VERSION: u8 = 4;
/// The longest `KeyPackageRefV1` the roster's encoding allows.
const MAX_KEY_PACKAGE_REF_LEN: usize = 64;
/// The longest relay URL a sibling Welcome carries.
const MAX_SIBLING_WELCOME_RELAY_LEN: usize = 512;

/// A sibling asks the addressee for `want` new private KeyPackages in
/// `ciphersuite` (`0x0001` encodes as `v: 1` by default; any other suite
/// encodes as `v: 2` with `"ciphersuite"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateKeyPackageRequest {
    pub from: DeviceSlotId,
    pub to: DeviceSlotId,
    /// 1 to [`MAX_PRIVATE_KEY_PACKAGE_WANT`].
    pub want: u32,
    /// Target MLS ciphersuite identifier.
    pub ciphersuite: u16,
}

impl PrivateKeyPackageRequest {
    fn encode_v1(&self) -> String {
        format!(
            r#"{{"v":{REQUEST_VERSION_V1},"from":"{}","to":"{}","want":{}}}"#,
            hex::encode(self.from),
            hex::encode(self.to),
            self.want
        )
    }

    /// Canonical v2 JSON:
    /// `{"v":2,"from":"<slot>","to":"<slot>","want":n,"ciphersuite":"0x<hex>"}`.
    pub fn encode_v2(&self) -> String {
        format!(
            r#"{{"v":{REQUEST_VERSION_V2},"from":"{}","to":"{}","want":{},"ciphersuite":"0x{:04x}"}}"#,
            hex::encode(self.from),
            hex::encode(self.to),
            self.want,
            self.ciphersuite
        )
    }

    /// The request's canonical JSON content: `v: 1` for `0x0001` and `v: 2`
    /// with `"ciphersuite"` for any other ciphersuite (`marmot#544`).
    pub fn encode(&self) -> String {
        if self.ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID {
            self.encode_v1()
        } else {
            self.encode_v2()
        }
    }

    /// Decode a v1 or v2 request's content, accepting only the canonical form.
    pub fn decode(content: &str) -> Result<Self, EngineError> {
        let invalid = || EngineError::Serialize("invalid private KeyPackage request".into());
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            v: u64,
            from: String,
            to: String,
            want: u32,
            ciphersuite: Option<String>,
        }
        let wire: Wire = serde_json::from_str(content).map_err(|_| invalid())?;
        let slot = |hex_slot: &str| -> Result<DeviceSlotId, EngineError> {
            hex::decode(hex_slot)
                .ok()
                .and_then(|bytes| DeviceSlotId::try_from(bytes).ok())
                .ok_or_else(invalid)
        };
        let from = slot(&wire.from)?;
        let to = slot(&wire.to)?;
        if !(1..=MAX_PRIVATE_KEY_PACKAGE_WANT).contains(&wire.want) {
            return Err(invalid());
        }
        match wire.v {
            REQUEST_VERSION_V1 => {
                if wire.ciphersuite.is_some() {
                    return Err(invalid());
                }
                let request = Self {
                    from,
                    to,
                    want: wire.want,
                    ciphersuite: cgka_traits::DEFAULT_CIPHERSUITE_ID,
                };
                if request.encode_v1() != content {
                    return Err(invalid());
                }
                Ok(request)
            }
            REQUEST_VERSION_V2 => {
                let cs_hex = wire.ciphersuite.as_deref().ok_or_else(invalid)?;
                let hex_digits = cs_hex.strip_prefix("0x").ok_or_else(invalid)?;
                if hex_digits.len() != 4 {
                    return Err(invalid());
                }
                let ciphersuite = u16::from_str_radix(hex_digits, 16).map_err(|_| invalid())?;
                let request = Self {
                    from,
                    to,
                    want: wire.want,
                    ciphersuite,
                };
                if request.encode_v2() != content {
                    return Err(invalid());
                }
                Ok(request)
            }
            _ => Err(invalid()),
        }
    }
}

/// Byte length of the TLS variable-length vector header for `payload_len`.
fn tls_vlbytes_prefix_len(payload_len: usize) -> usize {
    if payload_len < 64 {
        1
    } else if payload_len < 16_384 {
        2
    } else if payload_len < 1_073_741_824 {
        4
    } else {
        8
    }
}

/// Exact raw byte length of a `PrivateKeyPackageHandOffV1` envelope whose
/// concatenated `key_packages` MLSMessage bytes total `key_packages_payload_len`.
pub fn hand_off_encoded_len(key_packages_payload_len: usize) -> usize {
    HAND_OFF_HEADER_BYTES
        + tls_vlbytes_prefix_len(key_packages_payload_len)
        + key_packages_payload_len
}

/// Partition single-ciphersuite hand-off items into batches of
/// `1..=MAX_HAND_OFF_KEY_PACKAGES` (`1..=20`) items keeping each raw
/// `PrivateKeyPackageHandOffV1` payload within [`MAX_HAND_OFF_RAW_BYTES`]
/// (`28 KiB`). A single item exceeding the byte cap still goes out alone as a
/// 1-item batch.
pub fn partition_hand_off_batches<T>(items: &[T], byte_len: impl Fn(&T) -> usize) -> Vec<&[T]> {
    let mut batches = Vec::new();
    let mut start = 0;
    while start < items.len() {
        let mut end = start;
        let mut payload_len = 0usize;
        while end < items.len() && end - start < MAX_HAND_OFF_KEY_PACKAGES {
            let next_payload_len = payload_len.saturating_add(byte_len(&items[end]));
            if end > start && hand_off_encoded_len(next_payload_len) > MAX_HAND_OFF_RAW_BYTES {
                break;
            }
            payload_len = next_payload_len;
            end += 1;
        }
        batches.push(&items[start..end]);
        start = end;
    }
    batches
}

/// An issuer hands private KeyPackages to the addressee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateKeyPackageHandOff {
    pub from: DeviceSlotId,
    pub to: DeviceSlotId,
    /// 1 to [`MAX_HAND_OFF_KEY_PACKAGES`] `mls_key_package` MLSMessages.
    pub key_packages: Vec<KeyPackage>,
}

impl PrivateKeyPackageHandOff {
    /// The binary `PrivateKeyPackageHandOffV1 { uint8 version; SlotId from;
    /// SlotId to; MLSMessage key_packages<V> }`. The message content is its
    /// standard base64.
    pub fn encode(&self) -> Result<Vec<u8>, EngineError> {
        if !(1..=MAX_HAND_OFF_KEY_PACKAGES).contains(&self.key_packages.len()) {
            return Err(EngineError::Serialize(
                "a hand-off carries 1 to 20 KeyPackages".into(),
            ));
        }
        let mut bytes = Vec::new();
        bytes.push(HAND_OFF_VERSION);
        bytes.extend_from_slice(&self.from);
        bytes.extend_from_slice(&self.to);
        let key_packages: Vec<u8> = self
            .key_packages
            .iter()
            .flat_map(|key_package| key_package.bytes().iter().copied())
            .collect();
        VLBytes::new(key_packages)
            .tls_serialize(&mut bytes)
            .map_err(|error| EngineError::Serialize(format!("hand-off encode: {error:?}")))?;
        Ok(bytes)
    }

    /// Decode a hand-off. Every element must be an `mls_key_package`
    /// MLSMessage; it is not validated here
    /// ([`validate_received_private_key_package`] does that).
    pub fn decode(bytes: &[u8]) -> Result<Self, EngineError> {
        let invalid = || EngineError::Serialize("invalid private KeyPackage hand-off".into());
        let (&version, rest) = bytes.split_first().ok_or_else(invalid)?;
        if version != HAND_OFF_VERSION || rest.len() < 64 {
            return Err(invalid());
        }
        let (from, rest) = rest.split_at(32);
        let (to, mut rest) = rest.split_at(32);
        let list = VLBytes::tls_deserialize(&mut rest).map_err(|_| invalid())?;
        if !rest.is_empty() {
            return Err(invalid());
        }
        let mut remaining = list.as_slice();
        let mut key_packages = Vec::new();
        while !remaining.is_empty() {
            let before = remaining;
            let message = MlsMessageIn::tls_deserialize(&mut remaining).map_err(|_| invalid())?;
            if !matches!(message.extract(), MlsMessageBodyIn::KeyPackage(_)) {
                return Err(invalid());
            }
            // Only current-profile devices hold device groups.
            key_packages.push(
                KeyPackage::new(before[..before.len() - remaining.len()].to_vec())
                    .with_protocol_profile(ProtocolProfile::Current),
            );
            if key_packages.len() > MAX_HAND_OFF_KEY_PACKAGES {
                return Err(invalid());
            }
        }
        if key_packages.is_empty() {
            return Err(invalid());
        }
        Ok(Self {
            from: from.try_into().map_err(|_| invalid())?,
            to: to.try_into().map_err(|_| invalid())?,
            key_packages,
        })
    }
}

/// A Welcome that consumes the addressee's private KeyPackage, sent by the
/// sibling whose Commit added it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingWelcome {
    pub from: DeviceSlotId,
    pub to: DeviceSlotId,
    /// Original account invitation inherited by this automatic sibling Add.
    /// None retains the exact version-1, local-only invitation contract.
    pub invitation_generation: Option<[u8; 32]>,
    /// What the sender's copy says about the invitation it came in by. Empty
    /// keeps the version-1 or version-2 encoding.
    pub forwarded: ForwardedInvitation,
    /// The consumed private KeyPackage's `KeyPackageRef`, 1 to 64 bytes.
    pub key_package_ref: Vec<u8>,
    /// One `mls_welcome` MLSMessage, as MLS encodes it.
    pub welcome: Vec<u8>,
    /// Where the new member fetches the chat's group messages.
    pub relays: Vec<String>,
    /// External ratchet tree reference (`SiblingWelcomeV4`), when the Commit
    /// omits the inline `ratchet_tree` extension.
    pub ratchet_tree: Option<RatchetTreeReference>,
}

impl SiblingWelcome {
    /// The binary `SiblingWelcomeV1 { uint8 version; SlotId from; SlotId to;
    /// KeyPackageRefV1 key_package_ref; MLSMessage welcome;
    /// SiblingWelcomeRelayV1 relays<V> }`, each relay an `opaque url<1..512>`.
    /// With an original invitation generation, V2 inserts its fixed 32 bytes
    /// after `to`; otherwise this remains byte-identical V1. With anything
    /// forwarded, V3 instead inserts `optional<opaque generation[32]>`,
    /// `optional<opaque inviter[32]>` and `uint8 confirmed` after `to`, and
    /// `confirmed` is 1 only without a generation. When `ratchet_tree` is
    /// present, V4 encodes those fields (allowing empty `forwarded`) and
    /// appends `RatchetTreeReferenceV1`. The message content is its standard
    /// base64.
    pub fn encode(&self) -> Result<Vec<u8>, EngineError> {
        let invalid = |reason: &str| EngineError::Serialize(format!("sibling Welcome: {reason}"));
        if !(1..=MAX_KEY_PACKAGE_REF_LEN).contains(&self.key_package_ref.len()) {
            return Err(invalid("a KeyPackageRef is 1 to 64 bytes"));
        }
        if !is_one_welcome(&self.welcome) {
            return Err(invalid("not one mls_welcome MLSMessage"));
        }
        if let Some(reference) = &self.ratchet_tree {
            reference.validate().map_err(invalid)?;
        }
        let mut relays = Vec::new();
        for relay in &self.relays {
            if !(1..=MAX_SIBLING_WELCOME_RELAY_LEN).contains(&relay.len()) {
                return Err(invalid("a relay URL is 1 to 512 bytes"));
            }
            VLBytes::new(relay.as_bytes().to_vec())
                .tls_serialize(&mut relays)
                .map_err(|error| invalid(&format!("{error:?}")))?;
        }
        let mut bytes = Vec::new();
        if self.ratchet_tree.is_none() && self.forwarded.is_empty() {
            bytes.push(if self.invitation_generation.is_some() {
                SIBLING_WELCOME_INHERITED_VERSION
            } else {
                SIBLING_WELCOME_VERSION
            });
            bytes.extend_from_slice(&self.from);
            bytes.extend_from_slice(&self.to);
            bytes.extend(self.invitation_generation.iter().flatten());
        } else {
            if self.forwarded.confirmed && self.invitation_generation.is_some() {
                return Err(invalid("an identified invitation forwards no confirmation"));
            }
            bytes.push(if self.ratchet_tree.is_some() {
                SIBLING_WELCOME_REFERENCE_VERSION
            } else {
                SIBLING_WELCOME_FORWARDED_VERSION
            });
            bytes.extend_from_slice(&self.from);
            bytes.extend_from_slice(&self.to);
            for optional in [self.invitation_generation, self.forwarded.inviter] {
                bytes.push(u8::from(optional.is_some()));
                bytes.extend(optional.iter().flatten());
            }
            bytes.push(u8::from(self.forwarded.confirmed));
        }
        VLBytes::new(self.key_package_ref.clone())
            .tls_serialize(&mut bytes)
            .map_err(|error| invalid(&format!("{error:?}")))?;
        bytes.extend_from_slice(&self.welcome);
        VLBytes::new(relays)
            .tls_serialize(&mut bytes)
            .map_err(|error| invalid(&format!("{error:?}")))?;
        if let Some(reference) = &self.ratchet_tree {
            encode_ratchet_tree_v1(reference, &mut bytes).map_err(invalid)?;
        }
        Ok(bytes)
    }

    /// Decode a sibling Welcome, accepting only the exact encoding: version
    /// 1, 2 (with its fixed inherited generation), 3 (with something forwarded,
    /// a presence byte of 0 or 1 before each optional field, and no confirmation
    /// beside a generation), or 4 (same optional fields permitting both
    /// `inviter` absent and `confirmed` `0`, plus trailing `RatchetTreeReferenceV1`),
    /// a ref of 1 to 64 bytes, one `mls_welcome` MLSMessage, at most
    /// [`NOSTR_ROUTING_MAX_RELAYS`] relay URLs of 1 to 512 bytes of UTF-8, and
    /// nothing left over. The Welcome itself is not processed here.
    pub fn decode(bytes: &[u8]) -> Result<Self, EngineError> {
        let invalid = || EngineError::Serialize("invalid sibling Welcome".into());
        let (&version, mut rest) = bytes.split_first().ok_or_else(invalid)?;
        let from = take_array(&mut rest).ok_or_else(invalid)?;
        let to = take_array(&mut rest).ok_or_else(invalid)?;
        let (invitation_generation, forwarded) = match version {
            SIBLING_WELCOME_VERSION => (None, ForwardedInvitation::default()),
            SIBLING_WELCOME_INHERITED_VERSION => (
                Some(take_array(&mut rest).ok_or_else(invalid)?),
                ForwardedInvitation::default(),
            ),
            SIBLING_WELCOME_FORWARDED_VERSION | SIBLING_WELCOME_REFERENCE_VERSION => {
                let mut optional = || match take_array(&mut rest) {
                    Some([0]) => Ok(None),
                    Some([1]) => take_array::<32>(&mut rest).map(Some).ok_or_else(invalid),
                    _ => Err(invalid()),
                };
                let generation = optional()?;
                let inviter = optional()?;
                let confirmed = match take_array(&mut rest) {
                    Some([0]) => false,
                    Some([1]) if generation.is_none() => true,
                    _ => return Err(invalid()),
                };
                let forwarded = ForwardedInvitation { inviter, confirmed };
                // In v3 an empty forwarded is forbidden (encoded as v1 or v2); v4 permits it.
                if version == SIBLING_WELCOME_FORWARDED_VERSION && forwarded.is_empty() {
                    return Err(invalid());
                }
                (generation, forwarded)
            }
            _ => return Err(invalid()),
        };
        let key_package_ref = VLBytes::tls_deserialize(&mut rest).map_err(|_| invalid())?;
        if !(1..=MAX_KEY_PACKAGE_REF_LEN).contains(&key_package_ref.as_slice().len()) {
            return Err(invalid());
        }
        let before = rest;
        let message = MlsMessageIn::tls_deserialize(&mut rest).map_err(|_| invalid())?;
        if !matches!(message.extract(), MlsMessageBodyIn::Welcome(_)) {
            return Err(invalid());
        }
        let welcome = before[..before.len() - rest.len()].to_vec();
        let list = VLBytes::tls_deserialize(&mut rest).map_err(|_| invalid())?;
        let ratchet_tree = if version == SIBLING_WELCOME_REFERENCE_VERSION {
            Some(decode_ratchet_tree_v1(&mut rest).map_err(|_| invalid())?)
        } else {
            None
        };
        if !rest.is_empty() {
            return Err(invalid());
        }
        let mut remaining = list.as_slice();
        let mut relays = Vec::new();
        while !remaining.is_empty() {
            if relays.len() >= NOSTR_ROUTING_MAX_RELAYS {
                return Err(invalid());
            }
            let relay = VLBytes::tls_deserialize(&mut remaining).map_err(|_| invalid())?;
            if !(1..=MAX_SIBLING_WELCOME_RELAY_LEN).contains(&relay.as_slice().len()) {
                return Err(invalid());
            }
            relays.push(String::from_utf8(relay.as_slice().to_vec()).map_err(|_| invalid())?);
        }
        Ok(Self {
            from,
            to,
            invitation_generation,
            forwarded,
            key_package_ref: key_package_ref.as_slice().to_vec(),
            welcome,
            relays,
            ratchet_tree,
        })
    }
}

fn encode_ratchet_tree_v1(
    reference: &RatchetTreeReference,
    out: &mut Vec<u8>,
) -> Result<(), &'static str> {
    out.push(reference.version);
    out.extend_from_slice(&reference.blob_sha256);
    out.extend_from_slice(&reference.blob_size.to_be_bytes());
    out.extend_from_slice(&reference.available_until.to_be_bytes());
    let mut locators = Vec::new();
    for locator in &reference.locators {
        VLBytes::new(locator.kind.as_bytes().to_vec())
            .tls_serialize(&mut locators)
            .map_err(|_| "locator kind encode")?;
        VLBytes::new(locator.value.as_bytes().to_vec())
            .tls_serialize(&mut locators)
            .map_err(|_| "locator value encode")?;
    }
    VLBytes::new(locators)
        .tls_serialize(out)
        .map_err(|_| "locators list encode")?;
    Ok(())
}

fn decode_ratchet_tree_v1(rest: &mut &[u8]) -> Result<RatchetTreeReference, ()> {
    let [version] = take_array::<1>(rest).ok_or(())?;
    if version != RATCHET_TREE_REFERENCE_VERSION {
        return Err(());
    }
    let blob_sha256 = take_array::<32>(rest).ok_or(())?;
    let blob_size = u32::from_be_bytes(take_array::<4>(rest).ok_or(())?);
    let available_until = u64::from_be_bytes(take_array::<8>(rest).ok_or(())?);
    let list = VLBytes::tls_deserialize(rest).map_err(|_| ())?;
    let mut remaining = list.as_slice();
    let mut locators = Vec::new();
    while !remaining.is_empty() {
        if locators.len() >= RATCHET_TREE_MAX_LOCATORS {
            return Err(());
        }
        let kind_bytes = VLBytes::tls_deserialize(&mut remaining).map_err(|_| ())?;
        if !(1..=RATCHET_TREE_MAX_LOCATOR_KIND_LEN).contains(&kind_bytes.as_slice().len()) {
            return Err(());
        }
        let kind = String::from_utf8(kind_bytes.as_slice().to_vec()).map_err(|_| ())?;
        let value_bytes = VLBytes::tls_deserialize(&mut remaining).map_err(|_| ())?;
        if !(1..=RATCHET_TREE_MAX_LOCATOR_VALUE_LEN).contains(&value_bytes.as_slice().len()) {
            return Err(());
        }
        let value = String::from_utf8(value_bytes.as_slice().to_vec()).map_err(|_| ())?;
        locators.push(RatchetTreeLocator { kind, value });
    }
    let reference = RatchetTreeReference {
        version,
        blob_sha256,
        blob_size,
        available_until,
        locators,
    };
    reference.validate().map_err(|_| ())?;
    Ok(reference)
}

/// The first `N` bytes of `rest`, leaving `rest` after them.
fn take_array<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (taken, remaining) = rest.split_first_chunk::<N>()?;
    *rest = remaining;
    Some(*taken)
}

/// The id a sibling Welcome's join is recorded under, derived from the id of
/// the device-group message that carried it, which keeps its own record.
pub(crate) fn sibling_welcome_id(message_id: &MessageId) -> MessageId {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot sibling welcome v1");
    hasher.update(message_id.as_slice());
    MessageId::new(hasher.finalize().to_vec())
}

/// Whether `bytes` are exactly one `mls_welcome` MLSMessage.
fn is_one_welcome(mut bytes: &[u8]) -> bool {
    MlsMessageIn::tls_deserialize(&mut bytes)
        .is_ok_and(|message| matches!(message.extract(), MlsMessageBodyIn::Welcome(_)))
        && bytes.is_empty()
}

/// Validate a KeyPackage a sibling handed over, as decoded: a current-profile
/// KeyPackage of `account`, single-use, unexpired at `now`, whose leaf
/// carries a device tag that reads as `from`'s in `roster`, the device
/// group's current roster (mdk#2628 D33). Assumes the device group uses
/// [`crate::DEFAULT_CIPHERSUITE`] (`0x0001`); prefer
/// [`validate_received_private_key_package_for_ciphersuite`] when the device
/// group's active ciphersuite is known. The tag binds the KeyPackage to the
/// sibling that handed it over. It is the device group's rule for accepting
/// a hand-off, not a validity rule: an untagged KeyPackage stays valid
/// everywhere else.
pub fn validate_received_private_key_package(
    key_package: &KeyPackage,
    account: &MemberId,
    roster: &DeviceRosterV1,
    from: &DeviceSlotId,
    now: u64,
) -> Result<KeyPackageMetadata, EngineError> {
    validate_received_private_key_package_for_ciphersuite(
        key_package,
        account,
        roster,
        from,
        now,
        crate::DEFAULT_CIPHERSUITE,
    )
}

/// [`validate_received_private_key_package`] using `device_group_ciphersuite`
/// as the signature scheme to verify the sender's `0x800f` device tag against
/// `roster`.
pub fn validate_received_private_key_package_for_ciphersuite(
    key_package: &KeyPackage,
    account: &MemberId,
    roster: &DeviceRosterV1,
    from: &DeviceSlotId,
    now: u64,
    device_group_ciphersuite: openmls_traits::types::Ciphersuite,
) -> Result<KeyPackageMetadata, EngineError> {
    let refused =
        |reason: &str| EngineError::Other(format!("private KeyPackage refused: {reason}"));
    let (decoded, metadata) = decoded_key_package_metadata_for_private(key_package)?;
    if metadata.welcome_wrap_key.is_some() {
        return Err(refused("carries 0x8014 welcome wrap key"));
    }
    if metadata.credential_identity_hex != hex::encode(account.as_slice()) {
        return Err(refused("another account"));
    }
    if key_package_device_tag_claim(&decoded, roster, device_group_ciphersuite)?
        != DeviceTagClaim::Device(*from)
    {
        return Err(refused("not tagged as the sender's"));
    }
    if metadata.last_resort {
        return Err(refused("last resort"));
    }
    if metadata.not_after <= now {
        return Err(refused("expired"));
    }
    Ok(metadata)
}

/// The refs of every private KeyPackage this device issued.
pub(crate) fn issued_references<S: StorageProvider>(
    storage: &S,
) -> Result<BTreeSet<Vec<u8>>, EngineError> {
    Ok(match storage.private_key_package_storage() {
        Some(private) => private
            .list_issued_private_key_packages()?
            .into_iter()
            .map(|record| record.key_package_ref)
            .collect(),
        None => BTreeSet::new(),
    })
}

/// The record of the private KeyPackage `key_package_ref` names, if this
/// device issued it.
pub(crate) fn issued_record<S: StorageProvider>(
    storage: &S,
    key_package_ref: &[u8],
) -> Result<Option<IssuedPrivateKeyPackage>, EngineError> {
    Ok(match storage.private_key_package_storage() {
        Some(private) => private.issued_private_key_package(key_package_ref)?,
        None => None,
    })
}

pub(crate) fn private_storage<S: StorageProvider>(
    storage: &S,
) -> Result<&dyn PrivateKeyPackageStorage, EngineError> {
    storage
        .private_key_package_storage()
        .ok_or_else(|| EngineError::Backend("private KeyPackage storage is unavailable".into()))
}

/// Delete a record and its private bundle.
///
/// For `PrivateKeyPackageKind::SiblingRecovery`, also cleans up a fresh
/// per-grant signing keypair ONLY when no device signer binding, live group
/// own leaf, remaining issued private KeyPackage, or stored KeyPackage bundle
/// still references that signature public key — NEVER deleting a shared
/// private signer (e.g. a retained chat leaf signing key).
pub(crate) fn delete_issued<S: StorageProvider>(
    storage: &S,
    record: &IssuedPrivateKeyPackage,
) -> Result<(), EngineError> {
    // OpenMLS builds a ref from bytes only by decoding its TLS form.
    let reference = openmls::prelude::KeyPackageRef::tls_deserialize_exact(
        VLBytes::new(record.key_package_ref.clone())
            .tls_serialize_detached()
            .map_err(|error| EngineError::Serialize(format!("key_package ref: {error:?}")))?,
    )
    .map_err(|error| EngineError::Serialize(format!("key_package ref: {error:?}")))?;
    OpenMlsStorageProvider::delete_key_package(storage.mls_storage(), &reference)
        .map_err(|error| EngineError::Backend(format!("key_package delete: {error:?}")))?;
    storage.delete_welcome_wrap_key(&record.key_package_ref)?;
    private_storage(storage)?.delete_issued_private_key_package(&record.key_package_ref)?;
    if matches!(
        record.kind,
        cgka_traits::storage::PrivateKeyPackageKind::SiblingRecovery { .. }
            | cgka_traits::storage::PrivateKeyPackageKind::AccountInboxRecovery { .. }
    ) {
        maybe_delete_unused_sibling_recovery_signer(storage, record)?;
    }
    Ok(())
}

/// Candidate per-group recovery signing keypair captured before forgetting or
/// deleting local group state so it can be reclaimed afterward if no longer
/// referenced anywhere on this device.
#[derive(Clone, Debug)]
pub struct RecoverySignerCandidate {
    member_id: cgka_traits::MemberId,
    sig_key: Vec<u8>,
    signature_scheme: openmls_traits::types::SignatureScheme,
}

fn recovery_package_target_group(
    kind: &cgka_traits::storage::PrivateKeyPackageKind,
) -> Option<&cgka_traits::GroupId> {
    match kind {
        cgka_traits::storage::PrivateKeyPackageKind::SiblingRecovery { group_id, .. }
        | cgka_traits::storage::PrivateKeyPackageKind::AccountInboxRecovery { group_id } => {
            Some(group_id)
        }
        _ => None,
    }
}

/// Collect candidate signing keypairs owned by `group_ids` (each group's own
/// leaf plus any issued `SiblingRecovery` / `AccountInboxRecovery` private
/// KeyPackages targeting those groups) BEFORE the group rows and private
/// KeyPackage records are deleted.
pub fn collect_group_recovery_signers<S: StorageProvider>(
    storage: &S,
    group_ids: &[cgka_traits::GroupId],
) -> Vec<RecoverySignerCandidate> {
    if group_ids.is_empty() {
        return Vec::new();
    }
    let crypto = crate::provider::new_crypto();
    let mut candidates = Vec::new();
    let mut push_unique =
        |member_id: cgka_traits::MemberId,
         sig_key: Vec<u8>,
         signature_scheme: openmls_traits::types::SignatureScheme| {
            if !candidates.iter().any(|c: &RecoverySignerCandidate| {
                c.member_id == member_id
                    && c.signature_scheme == signature_scheme
                    && c.sig_key == sig_key
            }) {
                candidates.push(RecoverySignerCandidate {
                    member_id,
                    sig_key,
                    signature_scheme,
                });
            }
        };
    for group_id in group_ids {
        if let Ok(Some(mls_group)) =
            crate::openmls_projection::load_unfiltered_mls_group(storage.mls_storage(), group_id)
            && let Some(own_leaf) = mls_group.own_leaf_node()
            && let Ok(member_id) = crate::identity::validated_member_id_of_leaf(own_leaf)
        {
            push_unique(
                member_id,
                own_leaf.signature_key().as_slice().to_vec(),
                mls_group.ciphersuite().signature_algorithm(),
            );
        }
    }
    if let Ok(private) = private_storage(storage)
        && let Ok(records) = private.list_issued_private_key_packages()
    {
        for record in records {
            if recovery_package_target_group(&record.kind)
                .is_none_or(|group_id| !group_ids.contains(group_id))
            {
                continue;
            }
            if let Ok(msg) = MlsMessageIn::tls_deserialize_exact(&record.key_package)
                && let MlsMessageBodyIn::KeyPackage(kp_in) = msg.extract()
                && let Ok(kp) =
                    crate::key_package::validate_key_package_for_retirement(kp_in, &crypto)
                && let Ok(member_id) = crate::identity::validated_member_id_of_leaf(kp.leaf_node())
            {
                push_unique(
                    member_id,
                    kp.leaf_node().signature_key().as_slice().to_vec(),
                    kp.ciphersuite().signature_algorithm(),
                );
            }
        }
    }
    candidates
}

/// Delete a terminal MLS group along with any active sibling-recovery grant
/// and per-group recovery KeyPackages, then reclaim any signing keypairs that
/// are no longer referenced by surviving groups or packages.
///
/// Must run inside the caller's storage transaction so candidate signer
/// collection, grant/package deletion, MLS group deletion, and signer
/// reclamation stay atomic and strictly ordered.
pub(crate) fn delete_mls_group_and_recovery_state<S: StorageProvider>(
    storage: &S,
    mls_group: &mut openmls::prelude::MlsGroup,
    group_id: &cgka_traits::GroupId,
    delete_context: &str,
) -> Result<(), EngineError> {
    let recovery_signers = collect_group_recovery_signers(storage, std::slice::from_ref(group_id));
    if let Some(grant_store) = storage.sibling_recovery_grant_storage() {
        grant_store.delete_active_sibling_recovery_grant(group_id)?;
    }
    if let Some(private) = storage.private_key_package_storage() {
        for kp in private.list_issued_private_key_packages()? {
            if recovery_package_target_group(&kp.kind) == Some(group_id) {
                delete_issued(storage, &kp)?;
            }
        }
    }
    mls_group
        .delete(storage.mls_storage())
        .map_err(|error| EngineError::Backend(format!("{delete_context}: {error:?}")))?;
    reclaim_unused_signers(storage, &recovery_signers)?;
    Ok(())
}

/// Reclaim any candidate recovery signing keypairs that are no longer
/// referenced by the device signer binding, any remaining issued private
/// KeyPackage, any stored MLS group's own leaf (failing safe on read error),
/// or any remaining stored KeyPackage bundle.
pub fn reclaim_unused_signers<S: StorageProvider>(
    storage: &S,
    candidates: &[RecoverySignerCandidate],
) -> Result<(), EngineError> {
    for candidate in candidates {
        maybe_delete_unused_signer(
            storage,
            &candidate.member_id,
            &candidate.sig_key,
            candidate.signature_scheme,
        )?;
    }
    Ok(())
}

fn maybe_delete_unused_sibling_recovery_signer<S: StorageProvider>(
    storage: &S,
    record: &IssuedPrivateKeyPackage,
) -> Result<(), EngineError> {
    let Ok(msg) = MlsMessageIn::tls_deserialize_exact(&record.key_package) else {
        return Ok(());
    };
    let MlsMessageBodyIn::KeyPackage(kp_in) = msg.extract() else {
        return Ok(());
    };
    let crypto = crate::provider::new_crypto();
    let Ok(kp) = crate::key_package::validate_key_package_for_retirement(kp_in, &crypto) else {
        return Ok(());
    };
    let Ok(member_id) = crate::identity::validated_member_id_of_leaf(kp.leaf_node()) else {
        return Ok(());
    };
    maybe_delete_unused_signer(
        storage,
        &member_id,
        kp.leaf_node().signature_key().as_slice(),
        kp.ciphersuite().signature_algorithm(),
    )
}

fn maybe_delete_unused_signer<S: StorageProvider>(
    storage: &S,
    member_id: &cgka_traits::MemberId,
    sig_key: &[u8],
    signature_scheme: openmls_traits::types::SignatureScheme,
) -> Result<(), EngineError> {
    let crypto = crate::provider::new_crypto();
    let scheme_id = signature_scheme as u16;
    // 1. Preserve the device's persistent per-scheme signer binding.
    if storage
        .account_device_signer(member_id)?
        .is_some_and(|binding| binding.signature_public_key(scheme_id) == Some(sig_key))
    {
        return Ok(());
    }
    // 2. Preserve if any other issued private KeyPackage shares this signing key.
    //    Fail safe (preserve the key) if an unrelated issued row is undecodable
    //    (`StorageError::Serialization`) so a single corrupted row never blocks
    //    forgetting a group, while still propagating persistent storage/I/O errors.
    if let Ok(private) = private_storage(storage) {
        let records = match private.list_issued_private_key_packages() {
            Ok(records) => records,
            Err(cgka_traits::storage::StorageError::Serialization(_)) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        for other in records {
            if let Ok(other_msg) = MlsMessageIn::tls_deserialize_exact(&other.key_package)
                && let MlsMessageBodyIn::KeyPackage(other_kp_in) = other_msg.extract()
                && let Ok(other_kp) =
                    crate::key_package::validate_key_package_for_retirement(other_kp_in, &crypto)
                && other_kp.leaf_node().signature_key().as_slice() == sig_key
            {
                return Ok(());
            }
        }
    }
    // 3. Preserve if any stored MLS group's own leaf uses this signing key
    //    (including a newly joined group after consuming a fresh-signer grant,
    //    an active chat when discarding an unused retained-signer grant, or a
    //    quarantined group). Fail safe (preserve the key) if any group fails to
    //    load so a transient read fault never deletes an in-use signer.
    for group_id in storage.list_groups()? {
        match crate::openmls_projection::load_unfiltered_mls_group(storage.mls_storage(), &group_id)
        {
            Ok(Some(mls_group))
                if mls_group
                    .own_leaf_node()
                    .is_some_and(|leaf| leaf.signature_key().as_slice() == sig_key) =>
            {
                return Ok(());
            }
            Ok(_) => {}
            Err(_) => return Ok(()),
        }
    }
    // 4. Preserve if any remaining stored KeyPackage bundle uses this signing key.
    for stored in storage.stored_key_package_bundles::<openmls::prelude::KeyPackageBundle>()? {
        if stored
            .bundle
            .as_ref()
            .is_some_and(|b| b.key_package().leaf_node().signature_key().as_slice() == sig_key)
        {
            return Ok(());
        }
    }
    // Safe to delete: this ephemeral fresh signing keypair is unused everywhere.
    openmls_basic_credential::SignatureKeyPair::delete(
        storage.mls_storage(),
        sig_key,
        signature_scheme,
    )
    .map_err(|error| EngineError::Backend(format!("signature_key_pair delete: {error:?}")))?;
    Ok(())
}

fn in_stock(record: &IssuedPrivateKeyPackage, recipient: &DeviceSlotId, now: u64) -> bool {
    matches!(
        record.kind,
        cgka_traits::storage::PrivateKeyPackageKind::Sibling
    ) && &record.recipient_slot == recipient
        && record.counted
        && now < private_key_package_halfway(record.not_before, record.not_after)
}

/// How many of `records` count toward `recipient`'s stock at `now`: counted
/// and before halfway.
pub fn private_key_package_stock(
    records: &[IssuedPrivateKeyPackage],
    recipient: &DeviceSlotId,
    now: u64,
) -> usize {
    records
        .iter()
        .filter(|record| in_stock(record, recipient, now))
        .count()
}

/// How many of `records` matching `ciphersuite` count toward `recipient`'s
/// stock at `now`: counted, before halfway, and matching `ciphersuite`.
pub fn private_key_package_stock_for_ciphersuite(
    records: &[IssuedPrivateKeyPackage],
    recipient: &DeviceSlotId,
    ciphersuite: u16,
    now: u64,
) -> usize {
    records
        .iter()
        .filter(|record| {
            in_stock(record, recipient, now)
                && private_key_package_ciphersuite_id(&record.key_package) == Some(ciphersuite)
        })
        .count()
}

/// Read the MLS ciphersuite identifier from a serialized `mls_key_package`
/// `MLSMessage`, without requiring the ciphersuite to be supported locally.
pub fn private_key_package_ciphersuite_id(key_package: &[u8]) -> Option<u16> {
    let mut cursor = key_package;
    let msg_version = openmls::prelude::ProtocolVersion::tls_deserialize(&mut cursor).ok()?;
    let wire_format = openmls::prelude::WireFormat::tls_deserialize(&mut cursor).ok()?;
    if msg_version != openmls::prelude::ProtocolVersion::Mls10
        || wire_format != openmls::prelude::WireFormat::KeyPackage
    {
        return None;
    }
    let kp_version = openmls::prelude::ProtocolVersion::tls_deserialize(&mut cursor).ok()?;
    if kp_version != openmls::prelude::ProtocolVersion::Mls10 {
        return None;
    }
    u16::tls_deserialize(&mut cursor).ok()
}

fn issued_record_ciphersuite(
    record: &IssuedPrivateKeyPackage,
) -> Option<openmls_traits::types::Ciphersuite> {
    private_key_package_ciphersuite_id(&record.key_package)
        .and_then(|id| openmls_traits::types::Ciphersuite::try_from(id).ok())
}

impl<S: StorageProvider> Engine<S> {
    /// Issue `count` private KeyPackages to the sibling in `recipient`, each
    /// recorded in the same transaction as its private bundle, its hand-off
    /// not yet queued. Returns how many answer it: fewer once the sibling
    /// holds [`MAX_RETAINED_PRIVATE_KEY_PACKAGES`] unexpired records for that
    /// ciphersuite.
    ///
    /// With `request`, they answer that request from the sibling: every
    /// earlier record for it stops counting, since their hand-offs may have
    /// been lost, but keeps its key until used or expired, since the sibling
    /// may still hold it. A request already answered issues nothing. At the
    /// cap, the newest unexpired records for the sibling make up the rest:
    /// they count again and their hand-offs go out again, so a sibling whose
    /// hand-offs were all lost still gets some, and nothing is deleted before
    /// `not_after` (mdk#2628 D42). The sibling ignores one it has used.
    pub fn issue_private_key_packages(
        &mut self,
        recipient: &DeviceSlotId,
        count: usize,
        request: Option<&MessageId>,
        now: u64,
    ) -> Result<usize, EngineError> {
        self.issue_private_key_packages_for_ciphersuite(
            recipient,
            count,
            request,
            now,
            self.ciphersuite,
        )
    }

    /// Issue single-use private KeyPackages under `ciphersuite` to `recipient`.
    ///
    /// Enforces the per-`(recipient, ciphersuite)`
    /// [`MAX_RETAINED_PRIVATE_KEY_PACKAGES`] bound (`marmot#544`) while scoping
    /// request uncounting and at-cap retained reissuance strictly to packages
    /// matching `ciphersuite`, returning fewer (including `0`) if fewer
    /// matching packages fit or exist.
    pub fn issue_private_key_packages_for_ciphersuite(
        &mut self,
        recipient: &DeviceSlotId,
        count: usize,
        request: Option<&MessageId>,
        now: u64,
        ciphersuite: openmls_traits::types::Ciphersuite,
    ) -> Result<usize, EngineError> {
        self.ensure_ciphersuite_supported(ciphersuite)?;
        let count = count.min(MAX_PRIVATE_KEY_PACKAGE_WANT as usize);
        self.storage.with_transaction(|storage| {
            let private = private_storage(storage)?;
            let records = private.list_issued_private_key_packages()?;
            if let Some(request) = request
                && records
                    .iter()
                    .any(|record| record.request_id.as_ref() == Some(request))
            {
                return Ok(0);
            }
            let mut retained = 0;
            let mut held = Vec::new();
            for mut record in records {
                if &record.recipient_slot != recipient
                    || !matches!(
                        record.kind,
                        cgka_traits::storage::PrivateKeyPackageKind::Sibling
                    )
                    || issued_record_ciphersuite(&record) != Some(ciphersuite)
                {
                    continue;
                }
                if request.is_some() && record.counted {
                    record.counted = false;
                    private.put_issued_private_key_package(&record)?;
                }
                if now < record.not_after {
                    retained += 1;
                    if request.is_some() {
                        held.push(record);
                    }
                }
            }
            let fresh = count.min(MAX_RETAINED_PRIVATE_KEY_PACKAGES.saturating_sub(retained));
            for _ in 0..fresh {
                let (wire, key_package) =
                    self.build_private_sibling_key_package_for_ciphersuite(storage, ciphersuite)?;
                private.put_issued_private_key_package(&IssuedPrivateKeyPackage {
                    key_package_ref: key_package_ref(&key_package)?.as_slice().to_vec(),
                    recipient_slot: *recipient,
                    not_before: key_package.life_time().not_before(),
                    not_after: key_package.life_time().not_after(),
                    key_package: wire.bytes().to_vec(),
                    issued_at: now,
                    hand_off_queued: false,
                    counted: true,
                    request_id: request.cloned(),
                    kind: cgka_traits::storage::PrivateKeyPackageKind::Sibling,
                })?;
            }
            let Some(request) = request else {
                return Ok::<_, EngineError>(fresh);
            };
            held.sort_by(|a, b| {
                (b.issued_at, b.not_after, &b.key_package_ref).cmp(&(
                    a.issued_at,
                    a.not_after,
                    &a.key_package_ref,
                ))
            });
            let again = held.into_iter().take(count - fresh);
            let mut answered = fresh;
            for mut record in again {
                record.hand_off_queued = false;
                record.counted = true;
                record.request_id = Some(request.clone());
                private.put_issued_private_key_package(&record)?;
                answered += 1;
            }
            Ok(answered)
        })
    }

    /// Join a chat from a sibling Welcome (mdk#2628 3.5), carried by the
    /// device-group message `message_id`, which `created_at` dates as its
    /// sender wrote it. The caller admits it first: it arrived in the trusted
    /// device group, `to` is this device's slot, `from` is another device of
    /// the roster, and the sending leaf's tag reads as `from`'s.
    ///
    /// The join consumes only the private KeyPackage the Welcome names, and
    /// only one this device issued to `from` and still holds; it then deletes
    /// that KeyPackage's issued record. Every other check is a Welcome join's.
    /// Settled outcomes are an ingested Welcome's: a refusal names its
    /// reason, and only storage and internal failures are errors. Into a
    /// chat this device still holds an active copy of, it is held: nothing is
    /// written, and the Welcome joins once that copy reads removed or
    /// unrecoverable.
    pub fn join_sibling_welcome(
        &mut self,
        message_id: &MessageId,
        welcome: &SiblingWelcome,
        created_at: Option<Timestamp>,
    ) -> Result<SiblingWelcomeJoin, EngineError> {
        self.join_sibling_welcome_with_ratchet_tree(message_id, welcome, created_at, None)
    }

    /// Join a chat from a sibling Welcome with an optional caller-supplied
    /// TLS ratchet tree for tree-less Welcomes (marmot-protocol/mdk#3516).
    pub fn join_sibling_welcome_with_ratchet_tree(
        &mut self,
        message_id: &MessageId,
        welcome: &SiblingWelcome,
        created_at: Option<Timestamp>,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<SiblingWelcomeJoin, EngineError> {
        let msg = TransportMessage {
            id: sibling_welcome_id(message_id),
            payload: welcome.welcome.clone(),
            timestamp: created_at.unwrap_or_default(),
            causal_deps: Vec::new(),
            source: TransportSource("device-group".into()),
            envelope: TransportEnvelope::Welcome {
                recipient: self.identity.self_id().clone(),
            },
        };
        let peeled = PeeledMessage {
            id: msg.id.clone(),
            group_id: None,
            // Every device of the account is a sibling's sender.
            sender: Some(self.identity.self_id().clone()),
            content: PeeledContent::Welcome {
                bytes: welcome.welcome.clone(),
                created_at,
                key_package_event_id: None,
                ratchet_tree_reference: welcome.ratchet_tree.clone(),
                key_package_ref: None,
                pq_welcome: None,
            },
            origin: msg.clone(),
        };
        let content_id = crate::welcome_content::WelcomeContentId::of(&peeled)?;
        let joined = self.do_join_welcome(
            msg.clone(),
            (&peeled, content_id.clone()),
            crate::group_lifecycle::WelcomeRoute::Sibling {
                from: welcome.from,
                key_package_ref: welcome.key_package_ref.clone(),
                invitation_generation: welcome.invitation_generation,
                forwarded: welcome.forwarded.clone(),
            },
            ratchet_tree,
        );
        if let Err(EngineError::SiblingWelcomeHeld { group_id }) = joined {
            return Ok(SiblingWelcomeJoin::Held { group_id });
        }
        // A private KeyPackage has no publication to name.
        self.welcome_join_outcome(&msg, Some(content_id), None, joined)
            .map(SiblingWelcomeJoin::Settled)
    }

    /// Every sibling private KeyPackage this device issued, oldest first.
    /// ReInit offer KeyPackages are excluded from sibling stock and hand-offs.
    pub fn issued_private_key_packages(&self) -> Result<Vec<IssuedPrivateKeyPackage>, EngineError> {
        Ok(private_storage(self.storage.as_ref())?
            .list_issued_private_key_packages()?
            .into_iter()
            .filter(|record| {
                matches!(
                    record.kind,
                    cgka_traits::storage::PrivateKeyPackageKind::Sibling
                )
            })
            .collect())
    }

    /// Record whether the hand-offs of `references` are queued: before they
    /// are sent, and undone when their publication reaches no one.
    pub fn set_private_key_package_hand_offs_queued(
        &mut self,
        references: &[Vec<u8>],
        queued: bool,
    ) -> Result<(), EngineError> {
        self.storage.with_transaction(|storage| {
            let private = private_storage(storage)?;
            for reference in references {
                if let Some(record) = private.issued_private_key_package(reference)? {
                    private.put_issued_private_key_package(&IssuedPrivateKeyPackage {
                        hand_off_queued: queued,
                        ..record
                    })?;
                }
            }
            Ok::<_, EngineError>(())
        })
    }

    /// Stop counting every private KeyPackage that no longer advertises what
    /// one built now would, so upkeep issues replacements, as a published
    /// KeyPackage is replaced when the capabilities change. Their keys stay
    /// until a Welcome consumes them or they expire. Returns how many. With
    /// none outdated it reads only and opens no writer transaction, as each
    /// maintenance pass asks (mdk#3479).
    pub fn uncount_outdated_private_key_packages(&mut self) -> Result<usize, EngineError> {
        let mut outdated = Vec::new();
        for record in self.issued_private_key_packages()? {
            if !record.counted {
                continue;
            }
            let key_package = KeyPackage::new(record.key_package.clone())
                .with_protocol_profile(ProtocolProfile::Current);
            // One this device cannot decode is left to expire; otherwise judge
            // it against its own ciphersuite without decoding twice.
            let is_current =
                match crate::key_package::decoded_key_package_metadata_for_private(&key_package) {
                    Ok((decoded, meta)) => {
                        match openmls_traits::types::Ciphersuite::try_from(meta.ciphersuite) {
                        Ok(suite) => self
                            .decoded_key_package_advertises_current_capabilities_with_wrap_policy(
                                &decoded, &meta, suite, false,
                            )
                            .unwrap_or(true),
                        Err(_) => false,
                    }
                    }
                    Err(_) => true,
                };
            if !is_current {
                outdated.push(IssuedPrivateKeyPackage {
                    counted: false,
                    ..record
                });
            }
        }
        if outdated.is_empty() {
            return Ok(0);
        }
        self.storage.with_transaction(|storage| {
            let private = private_storage(storage)?;
            for record in &outdated {
                private.put_issued_private_key_package(record)?;
            }
            Ok::<_, EngineError>(outdated.len())
        })
    }

    /// When the earliest issued private KeyPackage expires, so maintenance
    /// can wake to discard it (mdk#3265). `None` with none issued.
    pub fn private_key_packages_next_expiry(&self) -> Result<Option<u64>, EngineError> {
        Ok(private_storage(self.storage.as_ref())?
            .list_issued_private_key_packages()?
            .iter()
            .map(|record| record.not_after)
            .min())
    }

    /// Delete private KeyPackages with their keys: those expired at `now`,
    /// and with `recipient`, every one issued to that sibling. Returns how
    /// many went. With none to discard it reads only and opens no writer
    /// transaction, so a maintenance pass that finds nothing costs no write
    /// (mdk#2923).
    pub fn discard_private_key_packages(
        &mut self,
        now: u64,
        recipient: Option<&DeviceSlotId>,
    ) -> Result<usize, EngineError> {
        let discards = |record: &IssuedPrivateKeyPackage| {
            record.not_after <= now
                || (matches!(
                    record.kind,
                    cgka_traits::storage::PrivateKeyPackageKind::Sibling
                        | cgka_traits::storage::PrivateKeyPackageKind::SiblingRecovery { .. }
                ) && recipient == Some(&record.recipient_slot))
        };
        if !private_storage(self.storage.as_ref())?
            .list_issued_private_key_packages()?
            .iter()
            .any(discards)
        {
            return Ok(0);
        }
        self.storage.with_transaction(|storage| {
            let mut discarded = 0;
            for record in private_storage(storage)?.list_issued_private_key_packages()? {
                if discards(&record) {
                    delete_issued(storage, &record)?;
                    discarded += 1;
                }
            }
            Ok::<_, EngineError>(discarded)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_serialize_error<T: std::fmt::Debug>(result: Result<T, EngineError>, expected: &str) {
        let error = result.expect_err("the wire value is refused");
        assert!(
            matches!(&error, EngineError::Serialize(message) if message == expected),
            "{error:?}"
        );
    }

    // The framing decoder accepts MLS KeyPackages before the separate Marmot
    // admission check. Real OpenMLS builds this syntactically valid message.
    fn one_key_package() -> KeyPackage {
        use openmls::prelude::{
            BasicCredential, CredentialWithKey, KeyPackage as MlsKeyPackage, MlsMessageOut,
        };
        let suite = crate::engine::DEFAULT_CIPHERSUITE;
        let signer =
            openmls_basic_credential::SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
        let bundle = MlsKeyPackage::builder()
            .build(
                suite,
                &openmls_rust_crypto::OpenMlsRustCrypto::default(),
                &signer,
                CredentialWithKey {
                    credential: BasicCredential::new(vec![7; 32]).into(),
                    signature_key: signer.public().into(),
                },
            )
            .unwrap();
        KeyPackage::new(
            MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .unwrap(),
        )
        .with_protocol_profile(ProtocolProfile::Current)
    }

    #[test]
    fn a_request_is_canonical_json() {
        let request = PrivateKeyPackageRequest {
            from: [0xab; 32],
            to: [0x01; 32],
            want: 10,
            ciphersuite: cgka_traits::DEFAULT_CIPHERSUITE_ID,
        };
        let content = request.encode();
        assert_eq!(
            content,
            format!(
                r#"{{"v":1,"from":"{}","to":"{}","want":10}}"#,
                "ab".repeat(32),
                "01".repeat(32)
            )
        );
        assert_eq!(PrivateKeyPackageRequest::decode(&content).unwrap(), request);
        for want in [1, 100] {
            let boundary = PrivateKeyPackageRequest {
                want,
                ..request.clone()
            };
            assert_eq!(
                PrivateKeyPackageRequest::decode(&boundary.encode()).unwrap(),
                boundary
            );
        }
        for refused in [
            content.replace(r#""want":10"#, r#""want":0"#),
            content.replace(r#""want":10"#, r#""want":101"#),
            content.replace(r#""v":1"#, r#""v":0"#),
            content.replace(r#""v":1"#, r#""v":2"#),
            content.replace(r#""v":1"#, r#""v":3"#),
            content.replace("ab", "AB"),
            content.replace(r#","want""#, r#", "want""#),
            content.replace('}', r#","extra":1}"#),
            content.replace('}', r#","ciphersuite":"0x0001"}"#),
            content.replace('}', r#","ciphersuite":null}"#),
            content.replace(&"01".repeat(32), &"01".repeat(31)),
        ] {
            assert_serialize_error(
                PrivateKeyPackageRequest::decode(&refused),
                "invalid private KeyPackage request",
            );
        }

        let pq_request = PrivateKeyPackageRequest {
            from: [0xab; 32],
            to: [0x01; 32],
            want: 10,
            ciphersuite: 0x0020,
        };
        let pq_content = pq_request.encode();
        assert_eq!(
            pq_content,
            format!(
                r#"{{"v":2,"from":"{}","to":"{}","want":10,"ciphersuite":"0x0020"}}"#,
                "ab".repeat(32),
                "01".repeat(32)
            )
        );
        assert_eq!(
            PrivateKeyPackageRequest::decode(&pq_content).unwrap(),
            pq_request
        );
        // v2 explicitly naming 0x0001 decodes cleanly for backward-flexible peers.
        let v2_classical = request.encode_v2();
        assert_eq!(
            v2_classical,
            format!(
                r#"{{"v":2,"from":"{}","to":"{}","want":10,"ciphersuite":"0x0001"}}"#,
                "ab".repeat(32),
                "01".repeat(32)
            )
        );
        assert_eq!(
            PrivateKeyPackageRequest::decode(&v2_classical).unwrap(),
            request
        );
        for refused_v2 in [
            pq_content.replace(r#""want":10"#, r#""want":0"#),
            pq_content.replace(r#""want":10"#, r#""want":101"#),
            pq_content.replace(r#""v":2"#, r#""v":3"#),
            pq_content
                .replace(r#""0x0020""#, r#""0x002a""#)
                .replace("2a", "2A"),
            pq_content.replace(r#""0x0020""#, r#""0X0020""#),
            pq_content.replace(r#""0x0020""#, r#""0x20""#),
            pq_content.replace(r#""0x0020""#, r#""0020""#),
            pq_content.replace(r#""0x0020""#, "null"),
            pq_content.replace(r#","ciphersuite":"0x0020""#, ""),
            pq_content.replace(r#","ciphersuite""#, r#", "ciphersuite""#),
            pq_content.replace('}', r#","extra":1}"#),
            format!(
                r#"{{"v":2,"ciphersuite":"0x0020","from":"{}","to":"{}","want":10}}"#,
                "ab".repeat(32),
                "01".repeat(32)
            ),
        ] {
            assert_serialize_error(
                PrivateKeyPackageRequest::decode(&refused_v2),
                "invalid private KeyPackage request",
            );
        }
    }

    #[test]
    fn hand_off_encoded_len_and_batch_partition_enforce_28_kib_cap() {
        let kp = one_key_package();
        let kp_len = kp.bytes().len();
        assert_eq!(
            private_key_package_ciphersuite_id(kp.bytes()),
            Some(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        );
        assert_eq!(private_key_package_ciphersuite_id(&[0, 1, 2]), None);

        // Verify exact byte length parity against `PrivateKeyPackageHandOff::encode`
        // across <64, 64..16_383, and >=16_384 varint boundaries.
        let one_encoded = PrivateKeyPackageHandOff {
            from: [1; 32],
            to: [2; 32],
            key_packages: vec![kp.clone()],
        }
        .encode()
        .unwrap();
        assert_eq!(one_encoded.len(), hand_off_encoded_len(kp_len));

        let two_encoded = PrivateKeyPackageHandOff {
            from: [1; 32],
            to: [2; 32],
            key_packages: vec![kp.clone(); 2],
        }
        .encode()
        .unwrap();
        assert_eq!(two_encoded.len(), hand_off_encoded_len(kp_len * 2));

        let mut large_kp = vec![0xab; 17_000];
        large_kp[..kp_len].copy_from_slice(kp.bytes());
        let mut large_raw = vec![HAND_OFF_VERSION];
        large_raw.extend_from_slice(&[1; 32]);
        large_raw.extend_from_slice(&[2; 32]);
        VLBytes::new(large_kp.clone())
            .tls_serialize(&mut large_raw)
            .unwrap();
        assert_eq!(large_raw.len(), hand_off_encoded_len(large_kp.len()));
        assert_eq!(hand_off_encoded_len(63), HAND_OFF_HEADER_BYTES + 1 + 63);
        assert_eq!(hand_off_encoded_len(64), HAND_OFF_HEADER_BYTES + 2 + 64);
        assert_eq!(
            hand_off_encoded_len(16_383),
            HAND_OFF_HEADER_BYTES + 2 + 16_383
        );
        assert_eq!(
            hand_off_encoded_len(16_384),
            HAND_OFF_HEADER_BYTES + 4 + 16_384
        );

        // 21 small classical KeyPackages partition as [20, 1].
        let small = vec![kp_len; 21];
        let small_batches: Vec<usize> = partition_hand_off_batches(&small, |len| *len)
            .into_iter()
            .map(<[usize]>::len)
            .collect();
        assert_eq!(small_batches, vec![20, 1]);

        // Exact 28,672-byte boundary: 65 (header) + 4 (varint >= 16,384) = 69 overhead.
        // 28,672 - 69 = 28,603 bytes payload fits in 1 hand-off; 28,604 splits.
        assert_eq!(hand_off_encoded_len(28_603), MAX_HAND_OFF_RAW_BYTES);
        assert_eq!(hand_off_encoded_len(28_604), MAX_HAND_OFF_RAW_BYTES + 1);
        assert_eq!(
            partition_hand_off_batches(&[28_600usize, 3usize], |len| *len),
            vec![&[28_600usize, 3usize][..]]
        );
        assert_eq!(
            partition_hand_off_batches(&[28_600usize, 4usize], |len| *len),
            vec![&[28_600usize][..], &[4usize][..]]
        );

        // ~11 KiB PQ-sized packages batch at 2 per hand-off (2 * 11,000 + 69 = 22,069 <= 28,672;
        // 3 * 11,000 + 69 = 33,069 > 28,672).
        let pq_sized = vec![11_000usize; 5];
        let pq_batches: Vec<usize> = partition_hand_off_batches(&pq_sized, |len| *len)
            .into_iter()
            .map(<[usize]>::len)
            .collect();
        assert_eq!(pq_batches, vec![2, 2, 1]);

        // A single package exceeding MAX_HAND_OFF_RAW_BYTES still goes out alone as 1.
        assert_eq!(
            partition_hand_off_batches(&[30_000usize, 1_000usize], |len| *len),
            vec![&[30_000usize][..], &[1_000usize][..]]
        );
    }

    #[test]
    fn a_hand_off_refuses_an_empty_list_and_trailing_bytes() {
        let empty = PrivateKeyPackageHandOff {
            from: [1; 32],
            to: [2; 32],
            key_packages: Vec::new(),
        };
        assert_serialize_error(empty.encode(), "a hand-off carries 1 to 20 KeyPackages");
        let mut bytes = vec![HAND_OFF_VERSION];
        bytes.extend_from_slice(&[1; 32]);
        bytes.extend_from_slice(&[2; 32]);
        VLBytes::new(Vec::new()).tls_serialize(&mut bytes).unwrap();
        let assert_invalid = |bytes: &[u8]| {
            assert_serialize_error(
                PrivateKeyPackageHandOff::decode(bytes),
                "invalid private KeyPackage hand-off",
            );
        };
        assert_invalid(&bytes);
        bytes.push(0);
        assert_invalid(&bytes);
        bytes[0] = 2;
        assert_invalid(&bytes);
        // Each framing guard also gets a nonempty valid control, so another
        // guard cannot supply the refusal when the intended one regresses.
        let valid = PrivateKeyPackageHandOff {
            key_packages: vec![one_key_package()],
            ..empty
        };
        let bytes = valid.encode().unwrap();
        assert_eq!(PrivateKeyPackageHandOff::decode(&bytes).unwrap(), valid);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_invalid(&trailing);
        let mut wrong_version = bytes;
        wrong_version[0] = 2;
        assert_invalid(&wrong_version);
    }

    #[test]
    fn sibling_welcome_round_trips_48_byte_sha384_key_package_ref_and_rejects_oversize() {
        use openmls::prelude::{
            BasicCredential, Capabilities, CredentialType, CredentialWithKey,
            KeyPackage as MlsKeyPackage, MlsGroup, MlsGroupCreateConfig,
        };
        use openmls_basic_credential::SignatureKeyPair;
        use openmls_rust_crypto::OpenMlsRustCrypto;

        let provider = OpenMlsRustCrypto::default();
        let suite = crate::engine::DEFAULT_CIPHERSUITE;
        let creator_signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
        let caps = Capabilities::new(
            None,
            Some(&[suite]),
            None,
            None,
            Some(&[CredentialType::Basic]),
        );
        let group_cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(suite)
            .capabilities(caps.clone())
            .wire_format_policy(crate::wire_format::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let mut group = MlsGroup::new(
            &provider,
            &creator_signer,
            &group_cfg,
            CredentialWithKey {
                credential: BasicCredential::new(vec![0x01; 32]).into(),
                signature_key: creator_signer.public().into(),
            },
        )
        .unwrap();
        let member_signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
        let member_kp = MlsKeyPackage::builder()
            .leaf_node_capabilities(caps)
            .build(
                suite,
                &provider,
                &member_signer,
                CredentialWithKey {
                    credential: BasicCredential::new(vec![0x02; 32]).into(),
                    signature_key: member_signer.public().into(),
                },
            )
            .unwrap();
        let (_, welcome_out, _) = group
            .add_members(
                &provider,
                &creator_signer,
                &[member_kp.key_package().clone()],
            )
            .unwrap();
        let welcome_bytes = welcome_out.tls_serialize_detached().unwrap();

        let msg = SiblingWelcome {
            from: [0x11; 32],
            to: [0x22; 32],
            invitation_generation: None,
            forwarded: ForwardedInvitation::default(),
            key_package_ref: vec![0x48; 48],
            welcome: welcome_bytes.clone(),
            relays: vec!["wss://relay.example".into()],
            ratchet_tree: None,
        };
        let encoded = msg.encode().unwrap();
        assert_eq!(SiblingWelcome::decode(&encoded).unwrap(), msg);

        let too_long = SiblingWelcome {
            key_package_ref: vec![0x65; MAX_KEY_PACKAGE_REF_LEN + 1],
            welcome: welcome_bytes,
            ..msg
        };
        assert_serialize_error(
            too_long.encode(),
            "sibling Welcome: a KeyPackageRef is 1 to 64 bytes",
        );
    }
}
