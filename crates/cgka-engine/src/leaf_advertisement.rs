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
//!
//! Activating a component (requiring it in GroupContext) is not here:
//! account-devices activation is `crate::account_devices_activation`.

use std::collections::BTreeSet;

use crate::device_tag::OwnDeviceTag;
use crate::engine::Engine;
use crate::feature_registry::FeatureRegistry;
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
    APP_COMPONENTS_COMPONENT_ID, AppComponentId, AppComponentSet, DEVICE_TAG_COMPONENT_ID,
    DeviceRosterV1, DeviceSlotId, LEAF_INSTANCE_COMPONENT_ID, LeafInstanceV1,
    decode_components_list, encode_components_list, encode_leaf_instance_v1,
};
use cgka_traits::capabilities::Capability as CTCapability;
use cgka_traits::error::EngineError;
use cgka_traits::storage::StorageProvider;
use cgka_traits::types::GroupId;
use openmls::extensions::{AppDataDictionaryExtension, Extension, ExtensionType, Extensions};
use openmls::group::MlsGroup;
use openmls::messages::proposals::Proposal;
use openmls::prelude::{Capabilities, LeafNode, LeafNodeParameters};
use openmls_traits::types::Ciphersuite;

/// Replacement extensions for this device's own leaf when it advertises fewer
/// component ids than the device supports, needs a fresh `device_tag`, carries
/// an Epoch-1 `0x8010` ReInit proof, or needs a fresh `leaf_instance`
/// (`0x8013`), or `None` when none holds.
///
/// Every extension and every other dictionary entry, including the account
/// identity proof and any existing valid `0x8013` instance id when
/// `leaf_instance` is `None`, is copied unchanged; only the `app_components`
/// support list grows, `0x800f` becomes `device_tag` when given, and `0x8013`
/// becomes `leaf_instance` when given.
pub(crate) fn own_leaf_refresh_extensions(
    leaf: &LeafNode,
    supported: &AppComponentSet,
    device_tag: Option<Vec<u8>>,
    leaf_instance: Option<LeafInstanceV1>,
) -> Result<Option<Extensions<LeafNode>>, EngineError> {
    own_leaf_refresh_extensions_with_proofs(leaf, supported, device_tag, leaf_instance, None, false)
}

/// Replacement extensions for `leaf`, adding supported components, optional
/// `device_tag`, optional `0x8013` (`leaf_instance`), and optional `0x8011`
/// (`account_identity_proof_v3`) data when missing or changed, or removing
/// `0x8009` data when `omit_v2_proof_data` is requested in a `{0x8011}`-only
/// group.
pub(crate) fn own_leaf_refresh_extensions_with_proofs(
    leaf: &LeafNode,
    supported: &AppComponentSet,
    device_tag: Option<Vec<u8>>,
    leaf_instance: Option<LeafInstanceV1>,
    account_identity_proof_v3: Option<&[u8]>,
    omit_v2_proof_data: bool,
) -> Result<Option<Extensions<LeafNode>>, EngineError> {
    let mut effective_supported = supported.clone();
    effective_supported
        .ids
        .remove(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
    effective_supported
        .ids
        .remove(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    let advertised = crate::app_components::app_components_of_leaf(leaf)?;
    let has_reinit_proof = crate::app_components::leaf_has_reinit_proof(leaf);
    let is_legacy_leaf = leaf
        .extensions()
        .unknown(crate::account_identity_proof::ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE)
        .is_some();
    let effective_v3 = if is_legacy_leaf {
        None
    } else {
        account_identity_proof_v3
    };
    let effective_omit_v2 = !is_legacy_leaf && omit_v2_proof_data;
    let existing_dict = leaf
        .extensions()
        .app_data_dictionary()
        .map(|ext| ext.dictionary());
    let needs_v3_data = effective_v3.is_some_and(|proof| {
        existing_dict.and_then(|d| d.get(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)) != Some(proof)
    });
    let resulting_has_v3 = effective_v3.is_some()
        || existing_dict.is_some_and(|d| d.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    let drops_v2_data = effective_omit_v2
        && resulting_has_v3
        && existing_dict.is_some_and(|d| d.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    if effective_supported.missing_from(&advertised).is_empty()
        && device_tag.is_none()
        && !has_reinit_proof
        && leaf_instance.is_none()
        && !needs_v3_data
        && !drops_v2_data
    {
        return Ok(None);
    }
    let mut merged: BTreeSet<AppComponentId> = advertised.ids;
    merged.extend(effective_supported.ids.iter().copied());
    merged.insert(APP_COMPONENTS_COMPONENT_ID);
    if device_tag.is_some() {
        merged.insert(DEVICE_TAG_COMPONENT_ID);
    }
    if leaf_instance.is_some() {
        merged.insert(LEAF_INSTANCE_COMPONENT_ID);
    }
    if effective_v3.is_some() {
        merged.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    }

    let mut saw_dictionary = false;
    let mut extensions = Vec::new();
    for extension in leaf.extensions().iter() {
        match extension {
            Extension::AppDataDictionary(existing) => {
                saw_dictionary = true;
                let mut dictionary = existing.dictionary().clone();
                // group-reinit-v1.md: strip Epoch-1 `LeafNode[0x8010]` proof
                // on every Epoch >= 2 replacement LeafNode while preserving
                // `0x8010` inside `0x0001` advertised support.
                dictionary.remove(&cgka_traits::app_components::GROUP_REINIT_COMPONENT_ID);
                // Preserve `0x8009` in `merged` (`app_components` advertisement)
                // while omitting its payload in `{0x8011}`-only groups.
                if effective_omit_v2 && resulting_has_v3 {
                    dictionary.remove(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
                }
                dictionary.insert(APP_COMPONENTS_COMPONENT_ID, encode_components_list(&merged));
                if let Some(tag) = &device_tag {
                    dictionary.insert(DEVICE_TAG_COMPONENT_ID, tag.clone());
                }
                if let Some(instance) = &leaf_instance {
                    dictionary.insert(
                        LEAF_INSTANCE_COMPONENT_ID,
                        encode_leaf_instance_v1(instance),
                    );
                }
                if let Some(proof_v3) = effective_v3 {
                    dictionary.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, proof_v3.to_vec());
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

/// Whether `leaf`'s `capabilities.ciphersuites` differs from the client's
/// locally supported ciphersuites (plus `group_ciphersuite`).
pub(crate) fn own_leaf_ciphersuites_need_refresh(
    leaf: &LeafNode,
    supported_ciphersuites: &[Ciphersuite],
    group_ciphersuite: Ciphersuite,
) -> bool {
    let target =
        crate::capabilities::effective_leaf_ciphersuites(supported_ciphersuites, group_ciphersuite);
    let mut target_ids: Vec<u16> = target.iter().copied().map(u16::from).collect();
    target_ids.sort_unstable();
    target_ids.dedup();
    crate::capabilities::advertised_ciphersuites_from_caps(leaf.capabilities()) != target_ids
}

/// Replacement `Capabilities` for this device's own leaf when its
/// `ciphersuites` list differs from the client's locally supported ciphersuites
/// (plus `group_ciphersuite`), or when `registry` advertises non-default
/// `ExtensionType`s not yet present in `leaf.capabilities().extensions()`.
/// Existing extensions (e.g. legacy capabilities) as well as `versions`,
/// `proposals`, and `credentials` are preserved intact.
pub(crate) fn own_leaf_refresh_capabilities(
    leaf: &LeafNode,
    supported_ciphersuites: &[Ciphersuite],
    group_ciphersuite: Ciphersuite,
    registry: &FeatureRegistry,
) -> Option<Capabilities> {
    let ciphersuites_changed =
        own_leaf_ciphersuites_need_refresh(leaf, supported_ciphersuites, group_ciphersuite);
    let caps = leaf.capabilities();
    let missing_ext_ids: BTreeSet<u16> = registry
        .iter()
        .filter_map(|(_feat, req)| match req.requires {
            CTCapability::Extension(t)
                if !crate::capabilities::DEFAULT_MLS_EXTENSION_TYPES.contains(&t)
                    && !caps.extensions().contains(&ExtensionType::from(t)) =>
            {
                Some(t)
            }
            _ => None,
        })
        .collect();
    if !ciphersuites_changed && missing_ext_ids.is_empty() {
        return None;
    }
    let target =
        crate::capabilities::effective_leaf_ciphersuites(supported_ciphersuites, group_ciphersuite);
    let mut target_extensions = caps.extensions().to_vec();
    target_extensions.extend(missing_ext_ids.into_iter().map(ExtensionType::from));
    Some(Capabilities::new(
        Some(caps.versions()),
        Some(&target),
        Some(&target_extensions),
        Some(caps.proposals()),
        Some(caps.credentials()),
    ))
}

fn leaf_node_parameters_from_parts(
    extensions: Option<Extensions<LeafNode>>,
    capabilities: Option<Capabilities>,
) -> LeafNodeParameters {
    if extensions.is_none() && capabilities.is_none() {
        return LeafNodeParameters::default();
    }
    let mut builder = LeafNodeParameters::builder();
    if let Some(extensions) = extensions {
        builder = builder.with_extensions(extensions);
    }
    if let Some(capabilities) = capabilities {
        builder = builder.with_capabilities(capabilities);
    }
    builder.build()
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
    ///
    /// Hosts enabling `marmot-push-v2` MUST enable `0x8013` and `0xf2e3`
    /// together in a single configuration update so the missing `0x8013` report
    /// schedules the `SelfUpdate` that installs both `0x8013` and `0xf2e3`
    /// without needing a separate extension-only refresh scheduler.
    ///
    /// Intentional exception to "Non-empty exactly when a self-update would
    /// change the leaf": omitting an obsolete `0x8009` payload in a
    /// `{0x8011}`-only group is opportunistic on replacement leaves
    /// ([`Self::own_leaf_refresh_parameters`] / [`Self::own_commit_leaf_parameters`])
    /// rather than reported as missing here, so sunsetting `0x8009` never
    /// forces an immediate cluster-wide maintenance `SelfUpdate`.
    pub fn own_leaf_missing_app_components(
        &self,
        group_id: &GroupId,
    ) -> Result<AppComponentSet, EngineError> {
        let mls_group = self.load_live_mls_group(group_id)?;
        let leaf = mls_group
            .own_leaf_node()
            .ok_or_else(|| EngineError::Backend("group has no local leaf".into()))?;
        let mut effective_supported = self.supported_app_components.clone();
        effective_supported
            .ids
            .remove(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
        effective_supported
            .ids
            .remove(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
        // Empty/sentinel stand-ins are enough to ask whether the leaf can take them.
        let tag_due = self.device_tag_due(&mls_group, &[]).is_some();
        let instance_due = self.leaf_instance_due(&mls_group);
        let sentinel_instance = instance_due.then(|| {
            LeafInstanceV1::new([1_u8; cgka_traits::app_components::LEAF_INSTANCE_ID_LEN])
                .expect("non-zero sentinel")
        });
        let leaf_uses_default_signer = self
            .signer_key_pair_for_ciphersuite(mls_group.ciphersuite())
            .ok()
            .is_some_and(|kp| kp.public() == leaf.signature_key().as_slice());
        let is_current = crate::account_identity_proof::protocol_profile_of_group(&mls_group).ok()
            == Some(cgka_traits::group::ProtocolProfile::Current);
        let v3_proof = if is_current && leaf_uses_default_signer {
            self.identity
                .account_identity_proof_v3_for_ciphersuite(mls_group.ciphersuite())
        } else {
            None
        };
        // Intentionally omit `0x8009` stripping here: obsolete `0x8009` payload
        // removal in `{0x8011}`-only groups is opportunistic during the next
        // replacement leaf rather than scheduled as a maintenance `SelfUpdate`.
        if own_leaf_refresh_extensions_with_proofs(
            leaf,
            &effective_supported,
            tag_due.then(Vec::new),
            sentinel_instance,
            v3_proof,
            false,
        )?
        .is_none()
        {
            return Ok(AppComponentSet::default());
        }
        let advertised = crate::app_components::app_components_of_leaf(leaf)?;
        let mut missing = effective_supported.missing_from(&advertised);
        if tag_due {
            missing.insert(DEVICE_TAG_COMPONENT_ID);
        }
        if instance_due {
            missing.insert(LEAF_INSTANCE_COMPONENT_ID);
        }
        if let Some(expected_v3) = v3_proof
            && leaf.extensions().app_data_dictionary().and_then(|ext| {
                ext.dictionary()
                    .get(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
            }) != Some(expected_v3)
        {
            missing.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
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
        self.replace_own_leaf(mls_group, due, &[])
    }

    /// Replacement `Capabilities` for this device's own leaf in `mls_group`,
    /// or `None` when its `ciphersuites` and registered non-default extension
    /// capabilities already match.
    fn own_leaf_refresh_capabilities_for_group(
        &self,
        mls_group: &MlsGroup,
    ) -> Option<Capabilities> {
        let leaf = mls_group.own_leaf_node()?;
        own_leaf_refresh_capabilities(
            leaf,
            &self.supported_ciphersuites,
            mls_group.ciphersuite(),
            &self.registry,
        )
    }

    /// Complete `LeafNodeParameters` for an own `SelfUpdate`, combining missing
    /// app components / device tag extensions with stale ciphersuite
    /// capabilities when needed.
    pub(crate) fn own_leaf_refresh_parameters(
        &self,
        mls_group: &MlsGroup,
    ) -> Result<LeafNodeParameters, EngineError> {
        let extensions = self.own_leaf_replacement(mls_group)?;
        let capabilities = self.own_leaf_refresh_capabilities_for_group(mls_group);
        Ok(leaf_node_parameters_from_parts(extensions, capabilities))
    }

    /// The UpdatePath leaf parameters of an own Commit other than a
    /// self-update that carries `proposals`. Once this device can tag,
    /// "every LeafNode it creates for its own leaf" carries a tag
    /// (device-tag-v1.md, "Producing tags"). The parameters also update
    /// `capabilities.ciphersuites` if the local leaf is stale relative to
    /// `self.supported_ciphersuites`. Otherwise they stay empty.
    ///
    /// Standalone background refresh scheduling for stale ciphersuites
    /// ([`Self::own_leaf_ciphersuites_stale`]) belongs to higher-layer
    /// maintenance (`mdk#3974` Phase B2), keeping
    /// [`Self::own_leaf_missing_app_components`] scoped to app components and
    /// device tags.
    pub(crate) fn own_commit_leaf_parameters(
        &self,
        mls_group: &MlsGroup,
        proposals: &[Proposal],
    ) -> Result<LeafNodeParameters, EngineError> {
        let extensions = match self.device_tag_due(mls_group, proposals) {
            Some(due) => self.replace_own_leaf(mls_group, Some(due), proposals)?,
            None if self.leaf_instance_due(mls_group)
                || mls_group
                    .own_leaf_node()
                    .is_some_and(crate::app_components::leaf_has_reinit_proof) =>
            {
                self.replace_own_leaf(mls_group, None, proposals)?
            }
            None => None,
        };
        let capabilities = self.own_leaf_refresh_capabilities_for_group(mls_group);
        Ok(leaf_node_parameters_from_parts(extensions, capabilities))
    }

    /// Whether this device's own leaf in `group_id` advertises a different
    /// set of `capabilities.ciphersuites` than the engine's configured
    /// `supported_ciphersuites` (plus the group's ciphersuite).
    pub fn own_leaf_ciphersuites_stale(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        let mls_group = self.load_live_mls_group(group_id)?;
        Ok(mls_group.own_leaf_node().is_some_and(|leaf| {
            own_leaf_ciphersuites_need_refresh(
                leaf,
                &self.supported_ciphersuites,
                mls_group.ciphersuite(),
            )
        }))
    }

    /// Whether this device's own leaf in `group_id` lists `ciphersuite` in
    /// `capabilities.ciphersuites`.
    pub fn own_leaf_advertises_ciphersuite(
        &self,
        group_id: &GroupId,
        ciphersuite: Ciphersuite,
    ) -> Result<bool, EngineError> {
        self.own_leaf_advertises_ciphersuite_id(group_id, u16::from(ciphersuite))
    }

    /// Whether this device's own leaf in `group_id` lists `ciphersuite_id` in
    /// `capabilities.ciphersuites`.
    pub fn own_leaf_advertises_ciphersuite_id(
        &self,
        group_id: &GroupId,
        ciphersuite_id: u16,
    ) -> Result<bool, EngineError> {
        let mls_group = self.load_live_mls_group(group_id)?;
        Ok(mls_group.own_leaf_node().is_some_and(|leaf| {
            crate::capabilities::leaf_node_advertises_ciphersuite_id(leaf, ciphersuite_id)
        }))
    }

    /// Whether the live leaf belonging to `slot` in device group `group_id`
    /// advertises `ciphersuite` in `capabilities.ciphersuites`.
    pub fn sibling_leaf_advertises_ciphersuite(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        slot: &DeviceSlotId,
        ciphersuite: Ciphersuite,
    ) -> Result<bool, EngineError> {
        self.sibling_leaf_advertises_ciphersuite_id(group_id, roster, slot, u16::from(ciphersuite))
    }

    /// Whether the live leaf belonging to `slot` in device group `group_id`
    /// advertises `ciphersuite_id` in `capabilities.ciphersuites`.
    pub fn sibling_leaf_advertises_ciphersuite_id(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        slot: &DeviceSlotId,
        ciphersuite_id: u16,
    ) -> Result<bool, EngineError> {
        Ok(self
            .sibling_leaf_advertised_ciphersuites(group_id, roster, slot)?
            .contains(&ciphersuite_id))
    }

    /// Sorted deduplicated non-GREASE ciphersuite ids advertised by the live
    /// leaf belonging to `slot` in device group `group_id`.
    ///
    /// Matches leaves carrying a verified device tag for `slot`, as well as an
    /// unclaimed leaf carrying `roster.devices[slot].tag_signature_key` (for
    /// a newly linked device whose first Commit has not yet added its device
    /// tag). Empty when `slot` has no matching leaf in `group_id`.
    pub fn sibling_leaf_advertised_ciphersuites(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        slot: &DeviceSlotId,
    ) -> Result<Vec<u16>, EngineError> {
        self.ensure_group_live(group_id)?;
        let expected_sig_key = roster
            .devices
            .get(slot)
            .and_then(|entry| entry.tag_signature_key.as_deref());
        let named_scheme = self.device_tag_group_signature_scheme(group_id);
        self.with_mls_group(group_id, |group| {
            let scheme = Self::tag_signature_scheme_for_group(group, named_scheme);
            let own_leaf = group.own_leaf_index();
            let mut suites = BTreeSet::new();
            for member in group.members() {
                if member.index == own_leaf
                    || !openmls::prelude::BasicCredential::try_from(member.credential.clone())
                        .is_ok_and(|credential| {
                            credential.identity() == self.identity.self_id().as_slice()
                        })
                {
                    continue;
                }
                let Some(leaf) = group.public_group().leaf(member.index) else {
                    continue;
                };
                let claim = scheme.map_or(
                    cgka_traits::app_components::DeviceTagClaim::Unclaimed,
                    |scheme| crate::device_tag::device_tag_claim_for_scheme(leaf, roster, scheme),
                );
                let matches_slot = claim
                    == cgka_traits::app_components::DeviceTagClaim::Device(*slot)
                    || (claim == cgka_traits::app_components::DeviceTagClaim::Unclaimed
                        && expected_sig_key == Some(leaf.signature_key().as_slice()));
                if matches_slot {
                    suites.extend(crate::capabilities::advertised_ciphersuites_from_caps(
                        leaf.capabilities(),
                    ));
                }
            }
            Ok(suites.into_iter().collect())
        })
    }

    fn leaf_instance_due(&self, mls_group: &MlsGroup) -> bool {
        self.supported_app_components
            .contains(LEAF_INSTANCE_COMPONENT_ID)
            && mls_group
                .own_leaf_node()
                .is_some_and(|leaf| crate::push_v2::leaf_instance_id_of_leaf(leaf).is_none())
    }

    fn resulting_required_account_proofs(
        mls_group: &MlsGroup,
        proposals: &[Proposal],
    ) -> Result<
        (
            cgka_traits::group::ProtocolProfile,
            crate::account_identity_proof::AccountProofSet,
        ),
        EngineError,
    > {
        let (profile, mut required_proofs) =
            crate::account_identity_proof::required_account_proofs_of_group_extensions(
                mls_group.extensions(),
            )?;
        if profile == cgka_traits::group::ProtocolProfile::Current {
            for proposal in proposals {
                if let Proposal::AppDataUpdate(update) = proposal
                    && update.component_id() == APP_COMPONENTS_COMPONENT_ID
                    && let openmls::messages::proposals::AppDataUpdateOperation::Update(data) =
                        update.operation()
                {
                    let ids = decode_components_list(data.as_slice()).map_err(|e| {
                        EngineError::Serialize(format!("staged app_components decode failed: {e}"))
                    })?;
                    required_proofs = crate::account_identity_proof::AccountProofSet {
                        v2: ids.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID),
                        v3: ids.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID),
                    };
                }
            }
        }
        Ok((profile, required_proofs))
    }

    fn replace_own_leaf(
        &self,
        mls_group: &MlsGroup,
        due: Option<OwnDeviceTag>,
        proposals: &[Proposal],
    ) -> Result<Option<Extensions<LeafNode>>, EngineError> {
        let Some(leaf) = mls_group.own_leaf_node() else {
            return Ok(None);
        };
        let leaf_ciphersuite = mls_group.ciphersuite();
        let device_tag = due
            .map(|own| self.seal_own_device_tag_for_leaf_key(&own, leaf.signature_key().as_slice()))
            .transpose()?;
        let leaf_instance = self
            .leaf_instance_due(mls_group)
            .then(|| crate::push_v2::generate_leaf_instance_id(&self.crypto))
            .transpose()?;
        let (profile, required_proofs) =
            Self::resulting_required_account_proofs(mls_group, proposals)?;
        let mut effective_supported = self.supported_app_components.clone();
        effective_supported
            .ids
            .remove(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
        effective_supported
            .ids
            .remove(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
        let leaf_uses_default_signer = self
            .signer_key_pair_for_ciphersuite(leaf_ciphersuite)
            .ok()
            .is_some_and(|kp| kp.public() == leaf.signature_key().as_slice());
        let (v3_proof, omit_v2_proof_data) = match profile {
            cgka_traits::group::ProtocolProfile::Current => (
                leaf_uses_default_signer
                    .then(|| {
                        self.identity
                            .account_identity_proof_v3_for_ciphersuite(leaf_ciphersuite)
                    })
                    .flatten(),
                !required_proofs.v2 && required_proofs.v3,
            ),
            cgka_traits::group::ProtocolProfile::Legacy => (None, false),
        };
        own_leaf_refresh_extensions_with_proofs(
            leaf,
            &effective_supported,
            device_tag,
            leaf_instance,
            v3_proof,
            omit_v2_proof_data,
        )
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
            engine.identity.account_identity_proof()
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
                    engine.identity.signer(),
                    engine
                        .identity
                        .credential_with_key_for_ciphersuite(DEFAULT_CIPHERSUITE)
                        .unwrap(),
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
        let refreshed = own_leaf_refresh_extensions(
            &leaf,
            &AppComponentSet::new([new]),
            Some(tag.clone()),
            None,
        )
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
            own_leaf_refresh_extensions(
                &no_dictionary,
                &AppComponentSet::new([new]),
                Some(tag),
                None,
            )
            .unwrap()
            .is_none()
        );

        let empty_registry = FeatureRegistry::new();
        assert_eq!(
            own_leaf_refresh_capabilities(
                &leaf,
                &[DEFAULT_CIPHERSUITE],
                DEFAULT_CIPHERSUITE,
                &empty_registry,
            ),
            None
        );
        let pq = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
        let expanded = own_leaf_refresh_capabilities(
            &leaf,
            &[DEFAULT_CIPHERSUITE, pq],
            DEFAULT_CIPHERSUITE,
            &empty_registry,
        )
        .expect("adding pq suite must refresh capabilities");
        assert_eq!(
            crate::capabilities::advertised_ciphersuites_from_caps(&expanded),
            vec![u16::from(DEFAULT_CIPHERSUITE), u16::from(pq)]
        );
        assert_eq!(expanded.versions(), leaf.capabilities().versions());
        assert_eq!(expanded.extensions(), leaf.capabilities().extensions());
        assert_eq!(expanded.proposals(), leaf.capabilities().proposals());
        assert_eq!(expanded.credentials(), leaf.capabilities().credentials());

        let mut push_registry = FeatureRegistry::new();
        push_registry.register(
            cgka_traits::push_notifications::PUSH_NOTIFICATIONS_V2_FEATURE,
            cgka_traits::capabilities::CapabilityRequirement {
                requires: cgka_traits::push_notifications::PUSH_NOTIFICATIONS_V2_CAPABILITY,
                level: cgka_traits::capabilities::RequirementLevel::Optional,
                description: "marmot-push-v2",
            },
        );
        assert!(
            !own_leaf_ciphersuites_need_refresh(&leaf, &[DEFAULT_CIPHERSUITE], DEFAULT_CIPHERSUITE),
            "missing extension capability alone must not mark ciphersuites stale"
        );
        let with_push_ext = own_leaf_refresh_capabilities(
            &leaf,
            &[DEFAULT_CIPHERSUITE],
            DEFAULT_CIPHERSUITE,
            &push_registry,
        )
        .expect("newly registered 0xf2e3 extension must refresh capabilities");
        assert_eq!(with_push_ext.versions(), leaf.capabilities().versions());
        assert_eq!(
            with_push_ext.ciphersuites(),
            leaf.capabilities().ciphersuites()
        );
        assert_eq!(with_push_ext.proposals(), leaf.capabilities().proposals());
        assert_eq!(
            with_push_ext.credentials(),
            leaf.capabilities().credentials()
        );
        for existing in leaf.capabilities().extensions() {
            assert!(
                with_push_ext.extensions().contains(existing),
                "existing extension {existing:?} must be preserved"
            );
        }
        assert!(with_push_ext.extensions().contains(&ExtensionType::Unknown(
            cgka_traits::push_notifications::PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE
        )));
    }
}
