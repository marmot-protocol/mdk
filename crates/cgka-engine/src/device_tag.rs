//! Device tags (`marmot.member.device-tag.v1`, mdk#2628 D32): sealing a tag
//! for one of this device's leaves, and reading which roster slot a leaf
//! belongs to.
//!
//! The wire structures live in `cgka_traits::app_components`. A tag is signed
//! under the device group's MLS ciphersuite signature scheme (supporting both
//! Ed25519 and post-quantum schemes such as ML-DSA-44). A tag never makes
//! anything invalid: reading one that does not decode, open or verify gives
//! [`DeviceTagClaim::Unclaimed`], never an error.
//!
//! This device signs its tags with its MLS signature key, so the roster's
//! `tag_signature_key` for its entry is that key, which the Commit that added
//! the device set (marmot#521). Its entry is the one at its slot, its
//! KeyPackage publication slot: [`OwnDeviceTag`] tags from that entry, never
//! from another entry carrying the key. A joined device's first Commit in the
//! device group tags its leaf there, and it tags nothing else until that
//! Commit has landed. Other devices read the link as made from that
//! committed leaf ([`link_made`]).
//! `SignWithLabel`'s label keeps a tag signature apart from every MLS
//! signature made with the same key.

use crate::engine::Engine;
use crate::provider::{EngineCrypto, new_crypto};
pub use cgka_traits::app_components::DeviceTagClaim;
use cgka_traits::app_components::{
    DEVICE_ROSTER_COMPONENT_ID, DEVICE_TAG_COMPONENT_ID, DEVICE_TAG_NONCE_LEN, DeviceRosterV1,
    DeviceSlotId, DeviceTagContentV1, DeviceTagV1, RejectedSlotReasonV1, decode_device_roster_v1,
    decode_device_tag_content_v1, decode_device_tag_v1, encode_component_vectors,
    encode_device_tag_content_v1, encode_device_tag_signed_content_v1, encode_device_tag_v1,
};
use cgka_traits::error::EngineError;
use cgka_traits::storage::{RosterTagKey, StorageProvider};
use cgka_traits::types::GroupId;
use openmls::group::{MlsGroup, StagedCommit};
use openmls::messages::proposals::Proposal;
use openmls::prelude::LeafNode;
#[cfg(test)]
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::signatures::Signer;
use openmls_traits::types::{AeadType, Ciphersuite, SignatureScheme};
use std::sync::LazyLock;

/// `SignWithLabel`'s label for "Marmot DeviceTag" (RFC 9420, section 5.1.2).
const SIGN_LABEL: &[u8] = b"MLS 1.0 Marmot DeviceTag";

// Reading only verifies and opens, so it needs no RNG-bearing provider of the
// caller's; this one never draws randomness.
static VERIFY_CRYPTO: LazyLock<EngineCrypto> = LazyLock::new(new_crypto);

/// The `0x800f` entry for a leaf whose signature key is
/// `leaf_signature_key`: `slot` signed by `tag_signer`, the device's tag
/// signature key, sealed under the roster's `leaf_tag_key` with a nonce drawn
/// from `crypto`.
pub fn seal_device_tag<C: OpenMlsCrypto>(
    crypto: &C,
    leaf_tag_key: &[u8; 32],
    slot: &DeviceSlotId,
    tag_signer: &impl Signer,
    leaf_signature_key: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let nonce = crypto
        .random_array::<DEVICE_TAG_NONCE_LEN>()
        .map_err(|e| EngineError::Backend(format!("device tag nonce: {e:?}")))?;
    seal_with_nonce(
        crypto,
        leaf_tag_key,
        slot,
        tag_signer,
        leaf_signature_key,
        nonce,
    )
}

fn seal_with_nonce(
    crypto: &impl OpenMlsCrypto,
    leaf_tag_key: &[u8; 32],
    slot: &DeviceSlotId,
    tag_signer: &impl Signer,
    leaf_signature_key: &[u8],
    nonce: [u8; DEVICE_TAG_NONCE_LEN],
) -> Result<Vec<u8>, EngineError> {
    let signature = tag_signer
        .sign(&sign_content(slot, leaf_signature_key))
        .map_err(|e| EngineError::Backend(format!("device tag signature: {e:?}")))?;
    let content = encode_device_tag_content_v1(&DeviceTagContentV1 {
        slot: *slot,
        signature,
    })
    .map_err(EngineError::Serialize)?;
    let sealed = crypto
        .aead_encrypt(
            AeadType::ChaCha20Poly1305,
            leaf_tag_key,
            &content,
            &nonce,
            leaf_signature_key,
        )
        .map_err(|e| EngineError::Backend(format!("device tag seal: {e:?}")))?;
    encode_device_tag_v1(&DeviceTagV1 { nonce, sealed }).map_err(EngineError::Serialize)
}

/// This device's entry in its device group's roster, once it can tag
/// (device-tag-v1.md, "Producing tags"): the roster holds `leaf_tag_key`, and
/// the entry at this device's slot carries its MLS signature key as its
/// `tag_signature_key`.
#[derive(Clone, Debug)]
pub(crate) struct OwnDeviceTag {
    roster: DeviceRosterV1,
    slot: DeviceSlotId,
    tag_ciphersuite: Ciphersuite,
}

impl OwnDeviceTag {
    /// The entry at `own_slot` in `roster`, once it carries
    /// `own_signature_key` under `tag_ciphersuite`; `None` while
    /// it does not, even if another entry does.
    pub(crate) fn find(
        roster: DeviceRosterV1,
        own_slot: Option<DeviceSlotId>,
        tag_ciphersuite: Ciphersuite,
        own_signature_key: &[u8],
    ) -> Option<Self> {
        let slot = own_slot?;
        let entry_key = roster.devices.get(&slot)?.tag_signature_key.as_deref();
        (entry_key == Some(own_signature_key)).then_some(Self {
            roster,
            slot,
            tag_ciphersuite,
        })
    }

    /// The device group's ciphersuite whose MLS key signs tags.
    pub(crate) fn tag_ciphersuite(&self) -> Ciphersuite {
        self.tag_ciphersuite
    }

    /// The device group's current roster this entry was read from.
    pub(crate) fn roster(&self) -> &DeviceRosterV1 {
        &self.roster
    }

    /// This device's roster slot.
    pub(crate) fn slot(&self) -> DeviceSlotId {
        self.slot
    }

    /// Whether `leaf`, one of this device's, carries a tag that reads as this
    /// device's. A leaf that does not needs a tagged replacement.
    pub(crate) fn reads_as_own(&self, leaf: &LeafNode) -> bool {
        device_tag_claim_for_ciphersuite(leaf, &self.roster, self.tag_ciphersuite)
            == DeviceTagClaim::Device(self.slot)
    }

    /// Whether `leaf`, this device's leaf in the device group, shows that
    /// this device's own Commit there has landed ([`committed_or_founded`]).
    /// Its tag need not read as this device's once it has committed: after a
    /// move, ordinary maintenance tags the destination leaf for the original
    /// group until the next destination Commit retags it.
    pub(crate) fn committed_or_founded(&self, leaf: &LeafNode) -> bool {
        committed_or_founded(
            leaf,
            &self.roster,
            &self.slot,
            self.tag_ciphersuite.signature_algorithm(),
        )
    }

    /// A fresh tag for a leaf carrying `leaf_signature_key`, signed by
    /// `tag_signer` from this device's device group.
    pub(crate) fn seal_for_leaf<C: OpenMlsCrypto>(
        &self,
        crypto: &C,
        tag_signer: &impl Signer,
        leaf_signature_key: &[u8],
    ) -> Result<Vec<u8>, EngineError> {
        seal_device_tag(
            crypto,
            &self.roster.leaf_tag_key,
            &self.slot,
            tag_signer,
            leaf_signature_key,
        )
    }
}

impl<S: StorageProvider> Engine<S> {
    /// Seal a device tag from `own` (authenticated by the device group's key)
    /// for a leaf or KeyPackage whose MLS signature key is `leaf_ciphersuite`'s.
    pub(crate) fn seal_own_device_tag_for_ciphersuite(
        &self,
        own: &OwnDeviceTag,
        leaf_ciphersuite: Ciphersuite,
    ) -> Result<Vec<u8>, EngineError> {
        let tag_signer = self.signer_for_ciphersuite(own.tag_ciphersuite())?;
        let leaf_signature_key = self
            .signer_key_pair_for_ciphersuite(leaf_ciphersuite)?
            .public();
        own.seal_for_leaf(&self.crypto, &tag_signer, leaf_signature_key)
    }
    /// Tag this device's KeyPackages and own leaves from the roster of
    /// `group_id`, its device group, or stop tagging with `None`. The host
    /// names a device group only once it trusts it: holding the account key
    /// never authenticates a device, so an untrusted group's `leaf_tag_key`
    /// must never seal an ordinary tag. The one destination-first-own
    /// roster-key Commit tags its own UpdatePath there before Made (D102).
    /// Kept in memory; the host sets it again after every open.
    ///
    /// Naming a group the session only seeded hydrates it, so its roster is
    /// read only once hydration has validated it. A group that fails
    /// hydration is quarantined, and the device tags nothing from a group that
    /// is not live. The group is named either way, since the host's trust has
    /// moved to it and no earlier group may tag in its place; the error says
    /// it is not live, as it does on every later call while that holds.
    ///
    /// This device's entry carries its MLS signature key (`own_signature_key`)
    /// from the Commit that added it. Its first own Commit in the device group
    /// tags its UpdatePath there; it tags its KeyPackages and its leaves in
    /// other groups only once that Commit has landed (device-tag-v1.md,
    /// "Producing tags").
    pub fn set_device_tag_group(&mut self, group_id: Option<GroupId>) -> Result<(), EngineError> {
        self.device_tag_group = group_id;
        match self.device_tag_group.clone() {
            Some(group_id) => {
                self.ensure_hydrated(&group_id)?;
                self.ensure_group_live(&group_id)
            }
            None => Ok(()),
        }
    }

    /// This device's entry in its device group's current roster, read through
    /// `storage`: `None` while it cannot tag, and an error while the named
    /// group is not live or its MLS state does not load, when it cannot tell.
    ///
    /// Building goes ahead untagged on an error, since a tag never blocks
    /// anything, and the device tags again once the group is readable. The
    /// KeyPackage check passes the error on, so a tagged KeyPackage is not
    /// replaced with an untagged one meanwhile.
    pub(crate) fn own_device_tag(&self, storage: &S) -> Result<Option<OwnDeviceTag>, EngineError> {
        let Some(group_id) = self.device_tag_group.as_ref() else {
            return Ok(None);
        };
        self.ensure_group_live(group_id)?;
        let device_group = self
            .load_mls_group_in(storage.mls_storage(), group_id)
            .and_then(|device_group| {
                device_group.ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))
            })
            .inspect_err(|_| {
                tracing::warn!(
                    target: "cgka_engine::device_tag",
                    method = "own_device_tag",
                    "the device group did not load; building untagged"
                );
            })?;
        let own_slot = own_device_slot(storage, device_group.ciphersuite())?;
        Ok(self
            .own_device_tag_after(&device_group, &[], own_slot)
            .filter(|own| {
                device_group
                    .own_leaf_node()
                    .is_some_and(|leaf| own.committed_or_founded(leaf))
            }))
    }

    /// This device's entry, the one at `own_slot`, in `device_group`'s roster
    /// as a Commit carrying `proposals` leaves it, or `None` while it cannot
    /// tag. A Commit that sets this device's key tags its own UpdatePath leaf
    /// under that key. A roster that does not resolve leaves the device unable
    /// to tag rather than failing what it was building.
    pub(crate) fn own_device_tag_after(
        &self,
        device_group: &MlsGroup,
        proposals: &[Proposal],
        own_slot: Option<DeviceSlotId>,
    ) -> Option<OwnDeviceTag> {
        if !device_group.is_active()
            || !crate::app_components::group_requires_device_roster(device_group).ok()?
        {
            return None;
        }
        let mut roster = crate::app_components::app_component_data_of_group(
            device_group,
            DEVICE_ROSTER_COMPONENT_ID,
        )?;
        for proposal in proposals {
            let Proposal::AppDataUpdate(update) = proposal else {
                continue;
            };
            if update.component_id() != DEVICE_ROSTER_COMPONENT_ID {
                continue;
            }
            roster = crate::app_components::resolved_app_data_update(true, Some(&roster), update)
                .ok()??;
        }
        let roster = decode_device_roster_v1(&roster).ok()?;
        let suite = device_group.ciphersuite();
        let own_key = self.identity.signer_for_ciphersuite(suite)?.public();
        OwnDeviceTag::find(roster, own_slot, suite, own_key)
    }

    /// This device's first own Commit in a device group other than the named
    /// one, a move's destination or a device group it just joined, tags only
    /// its UpdatePath there (D102, marmot#521): the Commit that replaces the
    /// leaf its Add built, from the entry the Add bound to that leaf or the
    /// one this Commit writes. This does not name the group for ordinary
    /// leaves or KeyPackages before the link is made.
    pub(crate) fn first_own_roster_tag(
        &self,
        group: &MlsGroup,
        proposals: &[Proposal],
    ) -> Option<OwnDeviceTag> {
        if self
            .device_tag_group
            .as_ref()
            .is_some_and(|named| named.as_slice() == group.group_id().as_slice())
        {
            return None;
        }
        let leaf = group.own_leaf_node()?;
        if !matches!(crate::engine::add_leaf_lifetime(leaf), Ok(Some(_))) {
            return None;
        }
        let own_slot = own_device_slot(self.storage.as_ref(), group.ciphersuite())
            .ok()
            .flatten();
        self.own_device_tag_after(group, proposals, own_slot)
    }

    /// The entry to tag this device's leaf in `mls_group` from, when a Commit
    /// carrying `proposals` replaces that leaf and its tag does not read as
    /// this device's; `None` when the leaf keeps its tag or the device cannot
    /// tag. In the device group itself the roster is the one the Commit
    /// leaves.
    pub(crate) fn device_tag_due(
        &self,
        mls_group: &MlsGroup,
        proposals: &[Proposal],
    ) -> Option<OwnDeviceTag> {
        let leaf = mls_group.own_leaf_node()?;
        let in_device_group = self
            .device_tag_group
            .as_ref()
            .is_some_and(|group_id| group_id.as_slice() == mls_group.group_id().as_slice());
        let own = if in_device_group {
            let own_slot = own_device_slot(self.storage.as_ref(), mls_group.ciphersuite())
                .ok()
                .flatten();
            self.own_device_tag_after(mls_group, proposals, own_slot)
        } else {
            self.first_own_roster_tag(mls_group, proposals)
                .or_else(|| self.own_device_tag(&self.storage).ok().flatten())
        };
        own.filter(|own| !own.reads_as_own(leaf))
    }

    /// Whether the target roster names this device's selected own Commit leaf.
    /// Later own updates can retag it before the trust cut without undoing
    /// participation. A Welcome-installed KeyPackage leaf is
    /// not Made proof, even if another device prefilled its public key.
    pub fn own_device_tag_commit_landed(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        slot: &DeviceSlotId,
    ) -> Result<bool, EngineError> {
        use tls_codec::Serialize as _;
        self.ensure_group_live(group_id)?;
        self.with_mls_group(group_id, |group| {
            let Some(leaf) = group.own_leaf_node() else {
                return Ok(false);
            };
            if roster
                .devices
                .get(slot)
                .and_then(|entry| entry.tag_signature_key.as_deref())
                != Some(leaf.signature_key().as_slice())
            {
                return Ok(false);
            }
            let source = leaf
                .leaf_node_source()
                .tls_serialize_detached()
                .map_err(|_| EngineError::Other("selected own leaf source unavailable".into()))?;
            Ok(source.first() == Some(&3))
        })
    }

    /// The slots of `roster`, `group_id`'s current roster, whose link the
    /// group's current tree shows made ([`link_made`]), this device's own
    /// included: the device group's leaves of this account that sign with
    /// their slot's key and have committed since their Add, or are the
    /// founder's. The Commit that adds a device sets its key, so a key in an
    /// entry alone says nothing about whether its link is made. Errs while
    /// the group is not live.
    pub fn made_device_links(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
    ) -> Result<std::collections::BTreeSet<DeviceSlotId>, EngineError> {
        self.ensure_group_live(group_id)?;
        let account = self.identity.self_id().as_slice().to_vec();
        self.with_mls_group(group_id, |group| Ok(made_links(group, &account, roster)))
    }

    /// [`Self::made_device_links`] of the device group this device tags in,
    /// read through `storage`, or `None` while it names none. Errs while that
    /// group does not load.
    pub(crate) fn own_device_group_made_links(
        &self,
        storage: &S,
        roster: &DeviceRosterV1,
    ) -> Result<Option<std::collections::BTreeSet<DeviceSlotId>>, EngineError> {
        let Some(group_id) = self.device_tag_group.as_ref() else {
            return Ok(None);
        };
        let device_group = self
            .load_mls_group_in(storage.mls_storage(), group_id)?
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;
        Ok(Some(made_links(
            &device_group,
            self.identity.self_id().as_slice(),
            roster,
        )))
    }

    /// The roster slots of this account's other devices whose leaves `staged`
    /// adds to `group_id`, as each leaf's device tag reads against the device
    /// group's current roster, read through `storage` (mdk#2628 D76). Empty
    /// in the device group itself, while this device names no device group,
    /// and while that group is not live or its roster does not read, so a
    /// confirmation never fails on it.
    pub(crate) fn sibling_slots_added(
        &self,
        storage: &S,
        group_id: &GroupId,
        staged: &StagedCommit,
    ) -> Vec<DeviceSlotId> {
        let Some(device_group_id) = self
            .device_tag_group
            .as_ref()
            .filter(|device_group_id| *device_group_id != group_id)
        else {
            return Vec::new();
        };
        let own_leaves: Vec<LeafNode> = staged
            .add_proposals()
            .map(|proposal| proposal.add_proposal().key_package().leaf_node().clone())
            .filter(|leaf| {
                crate::identity::validated_member_id_of_leaf(leaf)
                    .is_ok_and(|member| member == *self.identity.self_id())
            })
            .collect();
        if own_leaves.is_empty() || self.ensure_group_live(device_group_id).is_err() {
            return Vec::new();
        }
        let Some((signature_scheme, roster)) = self
            .load_mls_group_in(storage.mls_storage(), device_group_id)
            .ok()
            .flatten()
            .filter(|device_group| {
                crate::app_components::group_requires_device_roster(device_group).unwrap_or(false)
            })
            .and_then(|device_group| {
                let signature_scheme = device_group.ciphersuite().signature_algorithm();
                crate::app_components::app_component_data_of_group(
                    &device_group,
                    DEVICE_ROSTER_COMPONENT_ID,
                )
                .map(|roster| (signature_scheme, roster))
            })
            .and_then(|(signature_scheme, roster)| {
                decode_device_roster_v1(&roster)
                    .ok()
                    .map(|roster| (signature_scheme, roster))
            })
        else {
            return Vec::new();
        };
        let mut slots = Vec::new();
        for leaf in own_leaves {
            if let DeviceTagClaim::Device(slot) =
                device_tag_claim_for_scheme(&leaf, &roster, signature_scheme)
                && !slots.contains(&slot)
            {
                slots.push(slot);
            }
        }
        slots
    }
}

/// The slots of `roster` whose link `group`, a device group, shows made
/// ([`link_made`]): the leaves of `account` that sign with their slot's key.
fn made_links(
    group: &MlsGroup,
    account: &[u8],
    roster: &DeviceRosterV1,
) -> std::collections::BTreeSet<DeviceSlotId> {
    let signature_scheme = group.ciphersuite().signature_algorithm();
    group
        .members()
        .filter(|member| {
            openmls::prelude::BasicCredential::try_from(member.credential.clone())
                .is_ok_and(|credential| credential.identity() == account)
        })
        .filter_map(|member| {
            let leaf = group.public_group().leaf(member.index)?;
            let (slot, _) = roster.devices.iter().find(|(_, entry)| {
                entry.tag_signature_key.as_deref() == Some(member.signature_key.as_slice())
            })?;
            link_made(leaf, roster, slot, signature_scheme).then_some(*slot)
        })
        .collect()
}

/// Whether `leaf`, a leaf of the account in its device group, shows that the
/// link of `slot` is made (device-group.md, "Approving"; marmot#521): it signs
/// with the key `slot`'s entry carries, which the Add bound to the leaf it
/// added, and it has committed since its Add, which only that device can do,
/// or it is the founding leaf of `slot` ([`committed_or_founded`]). Its tag
/// need not read as `slot`: during a move, ordinary maintenance tags the
/// destination leaf for the original group. A leaf still built from its Add's
/// KeyPackage is a link not made yet.
pub(crate) fn link_made(
    leaf: &LeafNode,
    roster: &DeviceRosterV1,
    slot: &DeviceSlotId,
    signature_scheme: SignatureScheme,
) -> bool {
    roster.devices.get(slot).is_some_and(|entry| {
        entry.tag_signature_key.as_deref() == Some(leaf.signature_key().as_slice())
    }) && committed_or_founded(leaf, roster, slot, signature_scheme)
}

/// Whether `leaf`, the leaf of `slot` in its device group, has committed
/// since its Add, or is the founding leaf of `slot`, the device that created
/// the group: OpenMLS builds that leaf from a KeyPackage too, and the
/// creation tags it as `slot`'s. A joined device's KeyPackage leaf carries no
/// tag that reads as its slot.
pub(crate) fn committed_or_founded(
    leaf: &LeafNode,
    roster: &DeviceRosterV1,
    slot: &DeviceSlotId,
    signature_scheme: SignatureScheme,
) -> bool {
    if matches!(crate::engine::add_leaf_lifetime(leaf), Ok(None)) {
        return true;
    }
    roster
        .devices
        .get(slot)
        .is_some_and(|entry| entry.linked_by.is_none())
        && device_tag_claim_for_scheme(leaf, roster, signature_scheme)
            == DeviceTagClaim::Device(*slot)
}

/// This device's roster slot, the slot its KeyPackage lifecycle publishes
/// under (`stable_slot_id`), or `None` while storage keeps no lifecycle or
/// its slot is not a roster slot id.
///
/// A device's canonical roster slot is always its primary `0x0001` slot
/// (`foundation/key-packages.md`), even when its device group uses another
/// ciphersuite; fall back to `ciphersuite`'s row only if no `0x0001`
/// lifecycle row exists.
pub(crate) fn own_device_slot(
    storage: &impl StorageProvider,
    ciphersuite: openmls_traits::types::Ciphersuite,
) -> Result<Option<DeviceSlotId>, EngineError> {
    let Some(maintenance) = storage.maintenance_storage() else {
        return Ok(None);
    };
    let lifecycle = match maintenance.key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)? {
        Some(primary) => Some(primary),
        None if ciphersuite != crate::DEFAULT_CIPHERSUITE => {
            maintenance.key_package_lifecycle(u16::from(ciphersuite))?
        }
        None => None,
    };
    Ok(lifecycle
        .and_then(|lifecycle| hex::decode(lifecycle.stable_slot_id).ok())
        .and_then(|bytes| DeviceSlotId::try_from(bytes).ok()))
}

/// Which roster slot `leaf` belongs to, as its device tag says
/// (device-tag-v1.md, "Reading tags"), read against `roster`, the device
/// group's current roster, assuming the default ciphersuite (`0x0001`).
///
/// Prefer [`device_tag_claim_for_ciphersuite`] when the device group's
/// ciphersuite is known. The spec reads tags only on leaves whose credential
/// identity is the reader's own account; the caller checks that first, as
/// `Engine::member_device_tag_claim` does.
pub fn device_tag_claim(leaf: &LeafNode, roster: &DeviceRosterV1) -> DeviceTagClaim {
    device_tag_claim_for_ciphersuite(leaf, roster, crate::DEFAULT_CIPHERSUITE)
}

/// Which roster slot `leaf` belongs to under `device_group_ciphersuite`
/// (device-tag-v1.md, "Reading tags"), read against `roster`, the device
/// group's current roster.
pub fn device_tag_claim_for_ciphersuite(
    leaf: &LeafNode,
    roster: &DeviceRosterV1,
    device_group_ciphersuite: Ciphersuite,
) -> DeviceTagClaim {
    device_tag_claim_for_scheme(leaf, roster, device_group_ciphersuite.signature_algorithm())
}

pub(crate) fn device_tag_claim_for_scheme(
    leaf: &LeafNode,
    roster: &DeviceRosterV1,
    signature_scheme: SignatureScheme,
) -> DeviceTagClaim {
    let Some(entry) = leaf
        .extensions()
        .app_data_dictionary()
        .and_then(|dictionary| dictionary.dictionary().get(&DEVICE_TAG_COMPONENT_ID))
    else {
        return DeviceTagClaim::Unclaimed;
    };
    read_entry(
        entry,
        leaf.signature_key().as_slice(),
        roster,
        signature_scheme,
    )
}

fn read_entry(
    entry: &[u8],
    leaf_signature_key: &[u8],
    roster: &DeviceRosterV1,
    signature_scheme: SignatureScheme,
) -> DeviceTagClaim {
    let Some(content) = open_entry(entry, leaf_signature_key, &roster.leaf_tag_key) else {
        return DeviceTagClaim::Unclaimed;
    };
    let signed = sign_content(&content.slot, leaf_signature_key);
    let verifies = |key: &[u8]| {
        VERIFY_CRYPTO
            .verify_signature(signature_scheme, &signed, key, &content.signature)
            .is_ok()
    };
    let device_key = roster
        .devices
        .get(&content.slot)
        .and_then(|device| device.tag_signature_key.as_deref());
    if device_key.is_some_and(verifies) {
        return DeviceTagClaim::Device(content.slot);
    }
    let removed_key = roster
        .rejected_slots
        .get(&content.slot)
        .filter(|rejected| rejected.reason == RejectedSlotReasonV1::Removed)
        .and_then(|rejected| rejected.tag_signature_key.as_deref());
    if removed_key.is_some_and(verifies) {
        return DeviceTagClaim::RejectedSlot(content.slot);
    }
    DeviceTagClaim::Unclaimed
}

/// The slot `leaf`'s device tag reads as under `leaf_tag_key` and
/// `signature_scheme`, when one of `keys` names that slot and its key verifies
/// the tag. Reads against tag signature keys this device remembers a roster
/// listing (mdk#2761) rather than against the current roster, so a device the
/// roster no longer lists is still recognized. Like [`device_tag_claim`], only
/// for leaves of the reader's own account.
pub(crate) fn device_tag_reads_as_one_of(
    leaf: &LeafNode,
    leaf_tag_key: &[u8; 32],
    keys: &[RosterTagKey],
    signature_scheme: SignatureScheme,
) -> Option<DeviceSlotId> {
    let entry = leaf
        .extensions()
        .app_data_dictionary()
        .and_then(|dictionary| dictionary.dictionary().get(&DEVICE_TAG_COMPONENT_ID))?;
    entry_reads_as_one_of(
        entry,
        leaf.signature_key().as_slice(),
        leaf_tag_key,
        keys,
        signature_scheme,
    )
}

fn entry_reads_as_one_of(
    entry: &[u8],
    leaf_signature_key: &[u8],
    leaf_tag_key: &[u8; 32],
    keys: &[RosterTagKey],
    signature_scheme: SignatureScheme,
) -> Option<DeviceSlotId> {
    let content = open_entry(entry, leaf_signature_key, leaf_tag_key)?;
    let signed = sign_content(&content.slot, leaf_signature_key);
    keys.iter()
        .filter(|key| key.slot == content.slot)
        .any(|key| {
            VERIFY_CRYPTO
                .verify_signature(
                    signature_scheme,
                    &signed,
                    &key.tag_signature_key,
                    &content.signature,
                )
                .is_ok()
        })
        .then_some(content.slot)
}

fn open_entry(
    entry: &[u8],
    leaf_signature_key: &[u8],
    leaf_tag_key: &[u8; 32],
) -> Option<DeviceTagContentV1> {
    let tag = decode_device_tag_v1(entry).ok()?;
    let content = VERIFY_CRYPTO
        .aead_decrypt(
            AeadType::ChaCha20Poly1305,
            leaf_tag_key,
            &tag.sealed,
            &tag.nonce,
            leaf_signature_key,
        )
        .ok()?;
    decode_device_tag_content_v1(&content).ok()
}

/// `SignContent { label<V>; content<V> }` over `DeviceTagSignedContentV1`.
fn sign_content(slot: &DeviceSlotId, leaf_signature_key: &[u8]) -> Vec<u8> {
    encode_component_vectors(&[
        SIGN_LABEL,
        &encode_device_tag_signed_content_v1(slot, leaf_signature_key),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::app_components::{DeviceEntryV1, RejectedSlotV1};

    const LEAF_TAG_KEY: [u8; 32] = [0x33; 32];
    const SLOT: DeviceSlotId = [0x11; 32];
    const LEAF_SIGNATURE_KEY: [u8; 32] = [0x66; 32];
    const TAG_PRIVATE_KEY: [u8; 32] = [0x55; 32];
    const TAG_PUBLIC_KEY: &str = "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242";

    fn tag_signer() -> SignatureKeyPair {
        SignatureKeyPair::from_raw(
            SignatureScheme::ED25519,
            TAG_PRIVATE_KEY.to_vec(),
            tag_public_key(),
        )
    }

    fn spec_tag() -> Vec<u8> {
        seal_with_nonce(
            &new_crypto(),
            &LEAF_TAG_KEY,
            &SLOT,
            &tag_signer(),
            &LEAF_SIGNATURE_KEY,
            [0x77; 12],
        )
        .unwrap()
    }

    fn roster_with_device(tag_signature_key: Option<Vec<u8>>) -> DeviceRosterV1 {
        let mut roster = DeviceRosterV1 {
            leaf_tag_key: LEAF_TAG_KEY.into(),
            ..DeviceRosterV1::default()
        };
        roster.devices.insert(
            SLOT,
            DeviceEntryV1 {
                tag_signature_key,
                ..DeviceEntryV1::default()
            },
        );
        roster
    }

    fn tag_public_key() -> Vec<u8> {
        hex::decode(TAG_PUBLIC_KEY).unwrap()
    }

    /// device-tag-v1.md, "Test vectors".
    #[test]
    fn sealing_reproduces_the_spec_vector() {
        assert_eq!(
            hex::encode(sign_content(&SLOT, &LEAF_SIGNATURE_KEY)),
            concat!(
                "18",
                "4d4c5320312e30204d61726d6f7420446576696365546167",
                "4041",
                "1111111111111111111111111111111111111111111111111111111111111111",
                "20",
                "6666666666666666666666666666666666666666666666666666666666666666",
            )
        );
        assert_eq!(
            hex::encode(spec_tag()),
            concat!(
                "777777777777777777777777",
                "4072",
                "711af2f06f38f0f04032cfdf0f23a8ea57773ecac4fde7f4b8e7d4789c38ba13",
                "4a727afee6b3858640acf81557466cdb6abd9251bafa8de2c6cb69d4e15993fe",
                "39ed1ca968e78f4b4e804bf74ed76d782a2ba3d3a3ac51afda04f00318e3a2a5",
                "7e181129d2430033adf59c6160510eae4782",
            )
        );
        let content = open_entry(&spec_tag(), &LEAF_SIGNATURE_KEY, &LEAF_TAG_KEY).unwrap();
        assert_eq!(
            hex::encode(content.signature),
            concat!(
                "601cd5e2a4fc4fc0871cac3ce66a8f2376b199110700f92abb693460bb282849",
                "695ff8afe6da3432ca7a60a1b409195e9cac96b3ed1ff25a31ab138f8c455e01",
            )
        );
    }

    #[test]
    fn a_tag_reads_as_the_device_whose_key_verifies_it() {
        let roster = roster_with_device(Some(tag_public_key()));
        assert_eq!(
            read_entry(
                &spec_tag(),
                &LEAF_SIGNATURE_KEY,
                &roster,
                SignatureScheme::ED25519
            ),
            DeviceTagClaim::Device(SLOT)
        );
        let other_leaf_key = [0x67; 32];
        let rekeyed = seal_device_tag(
            &new_crypto(),
            &LEAF_TAG_KEY,
            &SLOT,
            &tag_signer(),
            &other_leaf_key,
        )
        .unwrap();
        assert_eq!(
            read_entry(&rekeyed, &other_leaf_key, &roster, SignatureScheme::ED25519),
            DeviceTagClaim::Device(SLOT),
            "one verified device tag principal authenticates both source leaf keys"
        );
        assert_eq!(
            read_entry(
                &rekeyed,
                &LEAF_SIGNATURE_KEY,
                &roster,
                SignatureScheme::ED25519
            ),
            DeviceTagClaim::Unclaimed,
            "the tag proof cannot be detached from the leaf key it attests"
        );
    }

    #[test]
    fn a_removed_slot_that_keeps_its_key_reads_as_rejected() {
        let mut roster = roster_with_device(None);
        roster.devices.clear();
        roster.rejected_slots.insert(
            SLOT,
            RejectedSlotV1 {
                reason: RejectedSlotReasonV1::Removed,
                rejected_at: 1,
                tag_signature_key: Some(tag_public_key()),
            },
        );
        assert_eq!(
            read_entry(
                &spec_tag(),
                &LEAF_SIGNATURE_KEY,
                &roster,
                SignatureScheme::ED25519
            ),
            DeviceTagClaim::RejectedSlot(SLOT)
        );

        // A dropped record, or one that kept no key, leaves the leaf unclaimed.
        roster
            .rejected_slots
            .get_mut(&SLOT)
            .unwrap()
            .tag_signature_key = None;
        assert_eq!(
            read_entry(
                &spec_tag(),
                &LEAF_SIGNATURE_KEY,
                &roster,
                SignatureScheme::ED25519
            ),
            DeviceTagClaim::Unclaimed
        );
    }

    /// A remembered key reads a leaf as its slot with no roster at all; a
    /// key remembered for another slot, another key for the slot, or another
    /// account's `leaf_tag_key` does not.
    #[test]
    fn a_remembered_key_reads_a_leaf_as_its_slot() {
        let remembered = |slot, tag_signature_key| RosterTagKey {
            slot,
            tag_signature_key,
            held_as_removed: false,
        };
        let reads = |leaf_tag_key: &[u8; 32], keys: &[RosterTagKey]| {
            entry_reads_as_one_of(
                &spec_tag(),
                &LEAF_SIGNATURE_KEY,
                leaf_tag_key,
                keys,
                SignatureScheme::ED25519,
            )
        };
        let other_key = remembered(SLOT, vec![0x01; 32]);
        assert_eq!(
            reads(
                &LEAF_TAG_KEY,
                &[other_key.clone(), remembered(SLOT, tag_public_key())]
            ),
            Some(SLOT)
        );
        assert_eq!(
            reads(&LEAF_TAG_KEY, &[remembered([0x12; 32], tag_public_key())]),
            None
        );
        assert_eq!(reads(&LEAF_TAG_KEY, &[other_key]), None);
        assert_eq!(
            reads(&[0x34; 32], &[remembered(SLOT, tag_public_key())]),
            None
        );
    }

    #[test]
    fn anything_that_does_not_decode_open_or_verify_is_unclaimed() {
        let roster = roster_with_device(Some(tag_public_key()));
        let unclaimed = |entry: &[u8], leaf_signature_key: &[u8], roster: &DeviceRosterV1| {
            assert_eq!(
                read_entry(entry, leaf_signature_key, roster, SignatureScheme::ED25519),
                DeviceTagClaim::Unclaimed
            );
        };

        // Copied onto a leaf with another signature key: the aad differs.
        unclaimed(&spec_tag(), &[0x67; 32], &roster);
        // Another account's leaf_tag_key.
        let other_key = DeviceRosterV1 {
            leaf_tag_key: [0x34; 32].into(),
            ..roster.clone()
        };
        unclaimed(&spec_tag(), &LEAF_SIGNATURE_KEY, &other_key);
        // The slot's device has not set its key yet, or holds another one.
        unclaimed(&spec_tag(), &LEAF_SIGNATURE_KEY, &roster_with_device(None));
        unclaimed(
            &spec_tag(),
            &LEAF_SIGNATURE_KEY,
            &roster_with_device(Some(vec![0x01; 32])),
        );
        // A slot the roster does not hold.
        let mut moved = roster.clone();
        let device = moved.devices.remove(&SLOT).unwrap();
        moved.devices.insert([0x12; 32], device);
        unclaimed(&spec_tag(), &LEAF_SIGNATURE_KEY, &moved);
        // Trailing bytes, truncation and a flipped sealed byte.
        let mut trailing = spec_tag();
        trailing.push(0);
        unclaimed(&trailing, &LEAF_SIGNATURE_KEY, &roster);
        unclaimed(&spec_tag()[..127], &LEAF_SIGNATURE_KEY, &roster);
        let mut flipped = spec_tag();
        flipped[20] ^= 1;
        unclaimed(&flipped, &LEAF_SIGNATURE_KEY, &roster);
        unclaimed(&[], &LEAF_SIGNATURE_KEY, &roster);
    }

    #[test]
    fn a_not_me_record_never_claims_a_leaf() {
        // A valid roster never gives a not-me record a key; reading still
        // refuses one rather than trusting validation upstream.
        let mut roster = roster_with_device(None);
        roster.devices.clear();
        roster.rejected_slots.insert(
            SLOT,
            RejectedSlotV1 {
                reason: RejectedSlotReasonV1::NotMe,
                rejected_at: 1,
                tag_signature_key: Some(tag_public_key()),
            },
        );
        assert_eq!(
            read_entry(
                &spec_tag(),
                &LEAF_SIGNATURE_KEY,
                &roster,
                SignatureScheme::ED25519
            ),
            DeviceTagClaim::Unclaimed
        );
    }

    #[test]
    fn this_devices_entry_is_the_one_at_its_slot_carrying_its_key() {
        let signer = tag_signer();
        let mut roster = roster_with_device(Some(tag_public_key()));
        roster.devices.insert([0x12; 32], DeviceEntryV1::default());
        let own = OwnDeviceTag::find(
            roster.clone(),
            Some(SLOT),
            crate::DEFAULT_CIPHERSUITE,
            signer.public(),
        )
        .unwrap();
        assert_eq!(own.slot, SLOT);
        // Its MLS key signs the tag and is also the leaf's signature key.
        let tag = own
            .seal_for_leaf(&new_crypto(), &signer, signer.public())
            .unwrap();
        assert_eq!(
            read_entry(&tag, signer.public(), &roster, SignatureScheme::ED25519),
            DeviceTagClaim::Device(SLOT)
        );
        assert!(
            OwnDeviceTag::find(
                roster_with_device(None),
                Some(SLOT),
                crate::DEFAULT_CIPHERSUITE,
                signer.public()
            )
            .is_none()
        );
        // Another entry carrying its key is not its own, and neither is any
        // entry while it has no slot.
        assert!(
            OwnDeviceTag::find(
                roster.clone(),
                Some([0x12; 32]),
                crate::DEFAULT_CIPHERSUITE,
                signer.public()
            )
            .is_none()
        );
        assert!(
            OwnDeviceTag::find(roster, None, crate::DEFAULT_CIPHERSUITE, signer.public()).is_none()
        );
    }

    #[test]
    fn sealing_draws_a_fresh_nonce_and_reads_back() {
        let crypto = new_crypto();
        let seal = || {
            seal_device_tag(
                &crypto,
                &LEAF_TAG_KEY,
                &SLOT,
                &tag_signer(),
                &LEAF_SIGNATURE_KEY,
            )
            .unwrap()
        };
        let (first, second) = (seal(), seal());
        assert_eq!(first.len(), 128);
        assert_ne!(first[..12], second[..12]);
        let roster = roster_with_device(Some(tag_public_key()));
        for tag in [first, second] {
            assert_eq!(
                read_entry(&tag, &LEAF_SIGNATURE_KEY, &roster, SignatureScheme::ED25519),
                DeviceTagClaim::Device(SLOT)
            );
        }
    }

    #[cfg(feature = "pq-ciphersuites-experimental")]
    #[test]
    fn pq_device_group_signs_and_finds_own_mldsa44_tag() {
        let crypto = new_crypto();
        let pq_suite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
        let kp = SignatureKeyPair::generate(&crypto, SignatureScheme::MLDSA44).unwrap();
        let signer = kp.signer(&crypto);
        let roster = roster_with_device(Some(kp.public().to_vec()));

        let own = OwnDeviceTag::find(roster.clone(), Some(SLOT), pq_suite, kp.public())
            .expect("OwnDeviceTag::find must accept MLDSA44 device groups");

        // PQ device group tags both classical (32B Ed25519) and PQ (MLDSA44) leaves.
        for leaf_key in [&LEAF_SIGNATURE_KEY[..], kp.public()] {
            let tag = own
                .seal_for_leaf(&crypto, &signer, leaf_key)
                .expect("seal_device_tag must accept MLDSA44 signers");
            assert_eq!(
                read_entry(&tag, leaf_key, &roster, SignatureScheme::MLDSA44),
                DeviceTagClaim::Device(SLOT)
            );
            // Cross-suite verification must fail closed under ED25519.
            assert_eq!(
                read_entry(&tag, leaf_key, &roster, SignatureScheme::ED25519),
                DeviceTagClaim::Unclaimed
            );
            // Tampering any ciphertext byte or binding to another leaf key fails.
            let mut tampered = tag.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0xff;
            assert_eq!(
                read_entry(&tampered, leaf_key, &roster, SignatureScheme::MLDSA44),
                DeviceTagClaim::Unclaimed
            );
            assert_eq!(
                read_entry(&tag, &[0x99; 32], &roster, SignatureScheme::MLDSA44),
                DeviceTagClaim::Unclaimed
            );
            // Remembered-key read works under MLDSA44 and rejects ED25519.
            let remembered = [RosterTagKey {
                slot: SLOT,
                tag_signature_key: kp.public().to_vec(),
                held_as_removed: false,
            }];
            assert_eq!(
                entry_reads_as_one_of(
                    &tag,
                    leaf_key,
                    &LEAF_TAG_KEY,
                    &remembered,
                    SignatureScheme::MLDSA44,
                ),
                Some(SLOT)
            );
            assert_eq!(
                entry_reads_as_one_of(
                    &tag,
                    leaf_key,
                    &LEAF_TAG_KEY,
                    &remembered,
                    SignatureScheme::ED25519,
                ),
                None
            );
        }

        // Removed PQ slot still reads as RejectedSlot under MLDSA44.
        let mut removed_roster = roster_with_device(None);
        removed_roster.devices.clear();
        removed_roster.rejected_slots.insert(
            SLOT,
            RejectedSlotV1 {
                reason: RejectedSlotReasonV1::Removed,
                rejected_at: 1,
                tag_signature_key: Some(kp.public().to_vec()),
            },
        );
        let pq_tag = own
            .seal_for_leaf(&crypto, &signer, &LEAF_SIGNATURE_KEY)
            .unwrap();
        assert_eq!(
            read_entry(
                &pq_tag,
                &LEAF_SIGNATURE_KEY,
                &removed_roster,
                SignatureScheme::MLDSA44,
            ),
            DeviceTagClaim::RejectedSlot(SLOT)
        );
        // Ed25519 tag must NOT verify under MLDSA44.
        assert_eq!(
            read_entry(
                &spec_tag(),
                &LEAF_SIGNATURE_KEY,
                &roster_with_device(Some(tag_public_key())),
                SignatureScheme::MLDSA44,
            ),
            DeviceTagClaim::Unclaimed
        );
    }
}
