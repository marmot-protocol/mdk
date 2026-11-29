//! What this device's own leaf advertises, and refreshing it.
//!
//! A LeafNode's `app_components` support list only changes when the member
//! replaces its leaf, so a leaf keeps whatever its KeyPackage advertised unless
//! something refreshes it. Without a refresh, an existing group can never
//! become eligible to require a component added after the member joined (spec
//! `app-components/README.md`, "Enabling a Component in an Existing Group").
//!
//! - [`own_leaf_refresh_extensions`]: the replacement extensions a self-update
//!   uses to re-advertise every supported component and, once this device
//!   can tag, to carry a device tag that reads as its own.
//! - [`Engine::own_leaf_missing_app_components`]: whether a self-update would
//!   refresh the leaf. Account maintenance schedules the randomized refresh.
//! - [`Engine::own_commit_leaf_parameters`]: the UpdatePath leaf of every
//!   other own Commit, which needs a tag the same way (device-tag-v1.md,
//!   "Producing tags").
//! - [`Engine::app_component_support_blockers`]: which members' leaves do not
//!   advertise a component yet, i.e. what keeps a group from being eligible.
//! - [`Engine::group_component_compatibility`]: every member account whose
//!   leaves lack components this device supports, and the components this
//!   device lacks that the group holds data for or that every other account
//!   advertises (mdk#3869).
//!
//! Activating a component (requiring it in GroupContext) is not here:
//! account-devices activation is `crate::account_devices_activation`.

use std::collections::BTreeSet;

use crate::device_tag::OwnDeviceTag;
use crate::engine::Engine;
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, APP_COMPONENTS_COMPONENT_ID, AppComponentId,
    AppComponentSet, DEVICE_ROSTER_COMPONENT_ID, DEVICE_TAG_COMPONENT_ID,
    GroupComponentCompatibility, MemberComponentGap, encode_components_list,
};
use cgka_traits::error::EngineError;
use cgka_traits::storage::StorageProvider;
use cgka_traits::types::{GroupId, MemberId};
use openmls::extensions::{AppDataDictionaryExtension, Extension, Extensions};
use openmls::group::MlsGroup;
use openmls::messages::proposals::Proposal;
use openmls::prelude::{LeafNode, LeafNodeParameters};

/// Replacement extensions for this device's own leaf when it advertises fewer
/// component ids than the device supports or `device_tag` is a tag it needs,
/// or `None` when neither holds.
///
/// Every extension and every other dictionary entry, including the account
/// identity proof, is copied unchanged; only the `app_components` support list
/// grows, and the `0x800f` entry becomes `device_tag`. The list is the union
/// of what the leaf already advertises and the supported set, plus `0x800f`
/// for a tagged leaf, so a refresh never withdraws support the group may
/// require.
pub(crate) fn own_leaf_refresh_extensions(
    leaf: &LeafNode,
    supported: &AppComponentSet,
    device_tag: Option<Vec<u8>>,
) -> Result<Option<Extensions<LeafNode>>, EngineError> {
    let advertised = crate::app_components::app_components_of_leaf(leaf)?;
    if supported.missing_from(&advertised).is_empty() && device_tag.is_none() {
        return Ok(None);
    }
    let mut merged: BTreeSet<AppComponentId> = advertised.ids;
    merged.extend(supported.ids.iter().copied());
    merged.insert(APP_COMPONENTS_COMPONENT_ID);
    if device_tag.is_some() {
        merged.insert(DEVICE_TAG_COMPONENT_ID);
    }

    let mut saw_dictionary = false;
    let mut extensions = Vec::new();
    for extension in leaf.extensions().iter() {
        match extension {
            Extension::AppDataDictionary(existing) => {
                saw_dictionary = true;
                let mut dictionary = existing.dictionary().clone();
                dictionary.insert(APP_COMPONENTS_COMPONENT_ID, encode_components_list(&merged));
                if let Some(tag) = &device_tag {
                    dictionary.insert(DEVICE_TAG_COMPONENT_ID, tag.clone());
                }
                extensions.push(Extension::AppDataDictionary(
                    AppDataDictionaryExtension::new(dictionary),
                ));
            }
            other => extensions.push(other.clone()),
        }
    }
    if !saw_dictionary {
        // A leaf with no dictionary cannot carry the identity proof, so it is
        // not a current-profile leaf; leave it for the profile checks.
        return Ok(None);
    }
    Extensions::from_vec(extensions)
        .map(Some)
        .map_err(|error| EngineError::Backend(format!("refreshed leaf extensions: {error:?}")))
}

/// Components a leaf advertises about its own device rather than a feature
/// the group can turn on: the support list itself, the account identity proof
/// (leaf-only, and outside the host's supported set), the device roster (only
/// device groups) and the device tag (no group may require it). A
/// GroupContext entry under one of them is no feature this device lacks
/// either: `0x0001` is the built-in requirement list, a proof entry is
/// rejected, and a roster entry outside a device group or a device-tag entry
/// is opaque data to every client, so no update reads it.
const PER_DEVICE_COMPONENTS: [AppComponentId; 4] = [
    APP_COMPONENTS_COMPONENT_ID,
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
    DEVICE_ROSTER_COMPONENT_ID,
    DEVICE_TAG_COMPONENT_ID,
];

fn without_per_device(set: &AppComponentSet) -> AppComponentSet {
    set.missing_from(&AppComponentSet::new(PER_DEVICE_COMPONENTS))
}

/// One current leaf: its account, what it advertises, and whether it is this
/// device's own leaf.
pub(crate) struct LeafAdvertisement {
    pub(crate) member: MemberId,
    pub(crate) advertised: AppComponentSet,
    pub(crate) own_leaf: bool,
}

/// [`Engine::group_component_compatibility`] on already-read leaves.
///
/// A leaf is outdated when it lacks a component this device supports that
/// the group does not require. A required component is never a gap: a
/// current-profile group rejects a leaf without it, and a legacy group
/// skips that check, so a listed id says nothing about the member's app.
/// The own leaf is skipped because
/// account maintenance refreshes it, but it still counts toward its
/// account's leaves. `unsupported` has two sources: GroupContext entries
/// this device cannot read (an unrequired entry is allowed and is unknown
/// data to it), and components every leaf of every other account advertises.
/// A component only some of them advertise is not something this device
/// alone keeps the group from using.
pub(crate) fn component_compatibility(
    leaves: impl IntoIterator<Item = LeafAdvertisement>,
    self_member: &MemberId,
    supported: &AppComponentSet,
    required: &AppComponentSet,
    group_entries: &AppComponentSet,
) -> GroupComponentCompatibility {
    let candidates = without_per_device(&supported.missing_from(required));
    let mut member_gaps: Vec<MemberComponentGap> = Vec::new();
    let mut others: Option<AppComponentSet> = None;
    for leaf in leaves {
        if &leaf.member != self_member {
            others = Some(match others {
                Some(common) => common.intersection(&leaf.advertised),
                None => leaf.advertised.clone(),
            });
        }
        let index = match member_gaps.iter().position(|gap| gap.member == leaf.member) {
            Some(index) => index,
            None => {
                member_gaps.push(MemberComponentGap {
                    member: leaf.member.clone(),
                    missing: AppComponentSet::default(),
                    outdated_leaves: 0,
                    leaves: 0,
                });
                member_gaps.len() - 1
            }
        };
        let gap = &mut member_gaps[index];
        gap.leaves += 1;
        if leaf.own_leaf {
            continue;
        }
        let missing = candidates.missing_from(&leaf.advertised);
        if !missing.is_empty() {
            gap.outdated_leaves += 1;
            gap.missing.ids.extend(missing.ids);
        }
    }
    member_gaps.retain(|gap| gap.outdated_leaves > 0);
    let mut unsupported = others.unwrap_or_default();
    unsupported.ids.extend(group_entries.ids.iter().copied());
    let unsupported = without_per_device(&unsupported.missing_from(supported));
    GroupComponentCompatibility {
        member_gaps,
        unsupported,
    }
}

impl<S: StorageProvider> Engine<S> {
    fn load_live_mls_group(&self, group_id: &GroupId) -> Result<MlsGroup, EngineError> {
        self.ensure_group_live(group_id)?;
        self.load_mls_group(group_id)
    }

    /// Component ids this device supports that its own leaf in `group_id` does
    /// not advertise yet, plus `0x800f` while the leaf needs a device tag that
    /// reads as its own. Non-empty exactly when a self-update would change the
    /// leaf: a leaf [`own_leaf_refresh_extensions`] cannot refresh (no
    /// `app_data_dictionary`) reports nothing missing, so maintenance never
    /// schedules a refresh that would leave it stale again.
    pub fn own_leaf_missing_app_components(
        &self,
        group_id: &GroupId,
    ) -> Result<AppComponentSet, EngineError> {
        let mls_group = self.load_live_mls_group(group_id)?;
        let leaf = mls_group
            .own_leaf_node()
            .ok_or_else(|| EngineError::Backend("group has no local leaf".into()))?;
        // An empty stand-in tag is enough to ask whether the leaf can take one.
        let tag_due = self.device_tag_due(&mls_group, &[]).is_some();
        if own_leaf_refresh_extensions(
            leaf,
            &self.supported_app_components,
            tag_due.then(Vec::new),
        )?
        .is_none()
        {
            return Ok(AppComponentSet::default());
        }
        let advertised = crate::app_components::app_components_of_leaf(leaf)?;
        let mut missing = self.supported_app_components.missing_from(&advertised);
        if tag_due {
            missing.insert(DEVICE_TAG_COMPONENT_ID);
        }
        Ok(missing)
    }

    /// The replacement extensions a self-update gives this device's leaf in
    /// `mls_group`, or `None` when the leaf needs nothing.
    pub(crate) fn own_leaf_replacement(
        &self,
        mls_group: &MlsGroup,
    ) -> Result<Option<Extensions<LeafNode>>, EngineError> {
        let due = self.device_tag_due(mls_group, &[]);
        self.replace_own_leaf(mls_group, due)
    }

    /// The UpdatePath leaf parameters of an own Commit other than a
    /// self-update that carries `proposals`. Once this device can tag,
    /// "every LeafNode it creates for its own leaf" carries a tag
    /// (device-tag-v1.md, "Producing tags"). The parameters stay empty, so the
    /// UpdatePath keeps the leaf's extensions and its tag, unless the leaf
    /// needs one. Then they replace the leaf as a self-update would, and force
    /// an UpdatePath into a Commit that would otherwise omit it.
    pub(crate) fn own_commit_leaf_parameters(
        &self,
        mls_group: &MlsGroup,
        proposals: &[Proposal],
    ) -> Result<LeafNodeParameters, EngineError> {
        let Some(due) = self.device_tag_due(mls_group, proposals) else {
            return Ok(LeafNodeParameters::default());
        };
        Ok(self
            .replace_own_leaf(mls_group, Some(due))?
            .map(|extensions| {
                LeafNodeParameters::builder()
                    .with_extensions(extensions)
                    .build()
            })
            .unwrap_or_default())
    }

    fn replace_own_leaf(
        &self,
        mls_group: &MlsGroup,
        due: Option<OwnDeviceTag>,
    ) -> Result<Option<Extensions<LeafNode>>, EngineError> {
        let Some(leaf) = mls_group.own_leaf_node() else {
            return Ok(None);
        };
        let device_tag = due
            .map(|own| own.seal(&self.crypto, &self.identity.signer))
            .transpose()?;
        own_leaf_refresh_extensions(leaf, &self.supported_app_components, device_tag)
    }

    /// Which member accounts have leaves that lack components this device
    /// supports and the group does not require, and which components this
    /// device lacks that hold a GroupContext entry or that every other account
    /// advertises. An advisory read of the local group state; see
    /// [`component_compatibility`].
    pub fn group_component_compatibility(
        &self,
        group_id: &GroupId,
    ) -> Result<GroupComponentCompatibility, EngineError> {
        let mls_group = self.load_live_mls_group(group_id)?;
        let required = crate::app_components::required_app_components_of_group(&mls_group)?;
        let own = mls_group.own_leaf_index();
        let leaves = mls_group
            .public_group()
            .treesync()
            .full_leaves()
            .map(|(index, leaf)| {
                Ok(LeafAdvertisement {
                    member: crate::identity::validated_member_id_of_leaf(leaf)?,
                    advertised: crate::app_components::app_components_of_leaf(leaf)?,
                    own_leaf: index == own,
                })
            })
            .collect::<Result<Vec<_>, EngineError>>()?;
        let group_entries = mls_group
            .extensions()
            .app_data_dictionary()
            .map(|dictionary| {
                AppComponentSet::new(dictionary.dictionary().entries().map(|entry| entry.id()))
            })
            .unwrap_or_default();
        Ok(component_compatibility(
            leaves,
            self.identity.self_id(),
            &self.supported_app_components,
            &required,
            &group_entries,
        ))
    }

    /// Account identifiers whose leaves do not advertise `component_id` yet.
    /// Empty means the group is eligible to require it.
    pub fn app_component_support_blockers(
        &self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> Result<Vec<cgka_traits::MemberId>, EngineError> {
        let mls_group = self.load_live_mls_group(group_id)?;
        crate::app_components::app_component_support_blockers(&mls_group, component_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_identity_proof::{
        AccountIdentityProofMaterial, account_identity_proof_capability,
    };
    use crate::engine::DEFAULT_CIPHERSUITE;
    use openmls::extensions::{AppDataDictionary, ExtensionType, UnknownExtension};
    use openmls::prelude::{Capabilities, CredentialType, KeyPackage};

    #[test]
    fn refresh_unions_support_and_preserves_every_other_leaf_byte() {
        let engine = crate::distributed_convergence::tests::test_engine();
        let AccountIdentityProofMaterial::LegacyExtension(proof) =
            &engine.identity.account_identity_proof
        else {
            panic!("legacy fixture");
        };
        let old = 0x9101;
        let new = 0x9102;
        let opaque_id = 0x9201;
        let opaque = vec![0, 255, 7, 0];
        let other = Extension::Unknown(0xf123, UnknownExtension(vec![0, 3, 0xff]));
        let mut dictionary = AppDataDictionary::new();
        dictionary.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&BTreeSet::from([APP_COMPONENTS_COMPONENT_ID, old])),
        );
        dictionary.insert(opaque_id, opaque.clone());
        let make_leaf = |with_dictionary| {
            let mut extensions = vec![proof.clone(), other.clone()];
            if with_dictionary {
                extensions.push(Extension::AppDataDictionary(
                    AppDataDictionaryExtension::new(dictionary.clone()),
                ));
            }
            KeyPackage::builder()
                .leaf_node_capabilities(Capabilities::new(
                    None,
                    Some(&[DEFAULT_CIPHERSUITE]),
                    Some(&[
                        account_identity_proof_capability(),
                        ExtensionType::Unknown(0xf123),
                        ExtensionType::AppDataDictionary,
                    ]),
                    None,
                    Some(&[CredentialType::Basic]),
                ))
                .leaf_node_extensions(Extensions::from_vec(extensions).unwrap())
                .build(
                    DEFAULT_CIPHERSUITE,
                    &openmls_rust_crypto::OpenMlsRustCrypto::default(),
                    &engine.identity.signer,
                    engine.identity.credential_with_key.clone(),
                )
                .unwrap()
                .key_package()
                .leaf_node()
                .clone()
        };
        let leaf = make_leaf(true);
        crate::account_identity_proof::validate_leaf_account_identity_proof(
            &leaf,
            DEFAULT_CIPHERSUITE,
        )
        .unwrap();
        let tag = vec![4, 0, 0xfe];
        let refreshed =
            own_leaf_refresh_extensions(&leaf, &AppComponentSet::new([new]), Some(tag.clone()))
                .unwrap()
                .unwrap();
        assert_eq!(refreshed.unknown(0xf123), leaf.extensions().unknown(0xf123));
        assert_eq!(refreshed.unknown(0xf2f1), leaf.extensions().unknown(0xf2f1));
        assert_eq!(refreshed.iter().count(), leaf.extensions().iter().count());
        let result = refreshed.app_data_dictionary().unwrap().dictionary();
        assert_eq!(result.len(), 3);
        assert_eq!(result.get(&opaque_id), Some(opaque.as_slice()));
        assert_eq!(result.get(&DEVICE_TAG_COMPONENT_ID), Some(tag.as_slice()));
        assert_eq!(
            result.get(&APP_COMPONENTS_COMPONENT_ID),
            Some(
                encode_components_list(&BTreeSet::from([
                    APP_COMPONENTS_COMPONENT_ID,
                    old,
                    new,
                    DEVICE_TAG_COMPONENT_ID
                ]))
                .as_slice()
            )
        );
        let no_dictionary = make_leaf(false);
        crate::account_identity_proof::validate_leaf_account_identity_proof(
            &no_dictionary,
            DEFAULT_CIPHERSUITE,
        )
        .unwrap();
        assert!(
            own_leaf_refresh_extensions(&no_dictionary, &AppComponentSet::new([new]), Some(tag))
                .unwrap()
                .is_none()
        );
    }

    fn member(byte: u8) -> MemberId {
        MemberId::new(vec![byte; 32])
    }

    fn leaf(member_byte: u8, advertised: &[AppComponentId], own_leaf: bool) -> LeafAdvertisement {
        LeafAdvertisement {
            member: member(member_byte),
            advertised: AppComponentSet::new(advertised.iter().copied()),
            own_leaf,
        }
    }

    const FEATURE_A: AppComponentId = 0x800c;
    const FEATURE_B: AppComponentId = 0x800d;
    const BASE: AppComponentId = 0x8001;
    const FOREIGN: AppComponentId = 0xf00a;

    #[test]
    fn an_account_with_one_old_device_is_reported_once_with_its_counts() {
        let supported = AppComponentSet::new([BASE, FEATURE_A, FEATURE_B]);
        let report = component_compatibility(
            [
                leaf(1, &[BASE, FEATURE_A, FEATURE_B], true),
                leaf(2, &[BASE, FEATURE_A, FEATURE_B], false),
                leaf(2, &[BASE, FEATURE_A], false),
                leaf(3, &[BASE, FEATURE_A, FEATURE_B], false),
            ],
            &member(1),
            &supported,
            &AppComponentSet::default(),
            &AppComponentSet::default(),
        );
        assert_eq!(
            report.member_gaps,
            vec![MemberComponentGap {
                member: member(2),
                missing: AppComponentSet::new([FEATURE_B]),
                outdated_leaves: 1,
                leaves: 2,
            }]
        );
        assert!(report.unsupported.is_empty());
    }

    #[test]
    fn required_and_per_device_components_are_never_gaps() {
        let supported = AppComponentSet::new([
            APP_COMPONENTS_COMPONENT_ID,
            BASE,
            FEATURE_A,
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
            DEVICE_ROSTER_COMPONENT_ID,
            DEVICE_TAG_COMPONENT_ID,
        ]);
        let report = component_compatibility(
            [
                leaf(1, &[APP_COMPONENTS_COMPONENT_ID, BASE, FEATURE_A], true),
                // A legacy group can list FEATURE_A as required without every
                // leaf advertising it; that is no gap in the member's app.
                leaf(2, &[BASE], false),
            ],
            &member(1),
            &supported,
            &AppComponentSet::new([FEATURE_A]),
            &AppComponentSet::default(),
        );
        assert!(report.member_gaps.is_empty(), "{:?}", report.member_gaps);
    }

    #[test]
    fn the_own_leaf_is_not_reported_but_a_sibling_device_is() {
        let supported = AppComponentSet::new([BASE, FEATURE_B]);
        let report = component_compatibility(
            [
                leaf(1, &[BASE], true),
                leaf(1, &[BASE], false),
                leaf(2, &[BASE, FEATURE_B], false),
            ],
            &member(1),
            &supported,
            &AppComponentSet::default(),
            &AppComponentSet::default(),
        );
        assert_eq!(
            report.member_gaps,
            vec![MemberComponentGap {
                member: member(1),
                missing: AppComponentSet::new([FEATURE_B]),
                outdated_leaves: 1,
                leaves: 2,
            }]
        );
    }

    #[test]
    fn unsupported_needs_every_leaf_of_every_other_account() {
        let supported = AppComponentSet::new([BASE]);
        let everyone = component_compatibility(
            [
                leaf(1, &[BASE], true),
                leaf(1, &[BASE], false),
                leaf(
                    2,
                    &[
                        BASE,
                        FOREIGN,
                        ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
                        DEVICE_TAG_COMPONENT_ID,
                    ],
                    false,
                ),
                leaf(
                    3,
                    &[BASE, FOREIGN, ACCOUNT_IDENTITY_PROOF_COMPONENT_ID],
                    false,
                ),
            ],
            &member(1),
            &supported,
            &AppComponentSet::default(),
            &AppComponentSet::default(),
        );
        assert_eq!(everyone.unsupported, AppComponentSet::new([FOREIGN]));
        assert!(everyone.member_gaps.is_empty());

        let some = component_compatibility(
            [
                leaf(1, &[BASE], true),
                leaf(2, &[BASE, FOREIGN], false),
                leaf(3, &[BASE, FOREIGN], false),
                leaf(3, &[BASE], false),
            ],
            &member(1),
            &supported,
            &AppComponentSet::default(),
            &AppComponentSet::default(),
        );
        assert!(some.unsupported.is_empty(), "one old device of 3 lacks it");

        let alone = component_compatibility(
            [leaf(1, &[BASE], true), leaf(1, &[BASE, FOREIGN], false)],
            &member(1),
            &supported,
            &AppComponentSet::default(),
            &AppComponentSet::default(),
        );
        assert!(alone.unsupported.is_empty(), "no other account");
    }

    #[test]
    fn group_context_entries_this_device_cannot_read_are_unsupported() {
        // The host's set never lists the built-in `0x0001`.
        let supported = AppComponentSet::new([BASE]);
        let report = component_compatibility(
            [
                leaf(1, &[APP_COMPONENTS_COMPONENT_ID, BASE], true),
                leaf(2, &[APP_COMPONENTS_COMPONENT_ID, BASE, FOREIGN], false),
                leaf(3, &[APP_COMPONENTS_COMPONENT_ID, BASE], false),
            ],
            &member(1),
            &supported,
            &AppComponentSet::new([APP_COMPONENTS_COMPONENT_ID, BASE]),
            &AppComponentSet::new([
                APP_COMPONENTS_COMPONENT_ID,
                BASE,
                FOREIGN,
                DEVICE_ROSTER_COMPONENT_ID,
                DEVICE_TAG_COMPONENT_ID,
            ]),
        );
        assert_eq!(report.unsupported, AppComponentSet::new([FOREIGN]));
    }
}
