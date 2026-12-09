//! Capability derivation from the [`FeatureRegistry`] into OpenMLS
//! [`Capabilities`] / [`RequiredCapabilitiesExtension`] shapes.
//!
//! The engine is the one place that speaks both Marmot-capability vocabulary
//! (Feature / Capability / RequirementLevel) AND OpenMLS vocabulary
//! (ExtensionType / ProposalType). This module is the translator.

use crate::feature_registry::FeatureRegistry;
use cgka_traits::app_components::AppComponentSet;
use cgka_traits::capabilities::{
    Capability as CTCapability, Feature, GroupCapabilities, RequirementLevel, TransportKind,
};
use cgka_traits::error::EngineError;
use cgka_traits::group::ProtocolProfile;
use openmls::extensions::RequiredCapabilitiesExtension;
use openmls::prelude::{Capabilities, CredentialType, ExtensionType, LeafNode, ProposalType};
use openmls_traits::types::{Ciphersuite, VerifiableCiphersuite};

// RFC 9420 section 7.2. These types are implicitly supported, never advertised.
pub(crate) const DEFAULT_MLS_EXTENSION_TYPES: std::ops::RangeInclusive<u16> = 1..=5;
pub(crate) const DEFAULT_MLS_PROPOSAL_TYPES: std::ops::RangeInclusive<u16> = 1..=7;

/// Deduplicated local ciphersuite list to advertise in `LeafNode.capabilities`,
/// preserving configured order and ensuring `active_ciphersuite` is always listed.
pub(crate) fn effective_leaf_ciphersuites(
    supported_ciphersuites: &[Ciphersuite],
    active_ciphersuite: Ciphersuite,
) -> Vec<Ciphersuite> {
    let mut suites = Vec::with_capacity(supported_ciphersuites.len() + 1);
    for &suite in supported_ciphersuites {
        if !suites.contains(&suite) {
            suites.push(suite);
        }
    }
    if !suites.contains(&active_ciphersuite) {
        suites.push(active_ciphersuite);
    }
    suites
}

/// Sorted, deduplicated non-GREASE ciphersuite ids listed in `caps.ciphersuites()`.
pub(crate) fn advertised_ciphersuites_from_caps(caps: &Capabilities) -> Vec<u16> {
    let mut suites: Vec<u16> = caps
        .ciphersuites()
        .iter()
        .filter(|cs| !cs.is_grease())
        .map(VerifiableCiphersuite::value)
        .collect();
    suites.sort_unstable();
    suites.dedup();
    suites
}

/// Whether `leaf`'s `Capabilities.ciphersuites` advertises `ciphersuite_id`.
pub(crate) fn leaf_node_advertises_ciphersuite_id(leaf: &LeafNode, ciphersuite_id: u16) -> bool {
    leaf.capabilities()
        .ciphersuites()
        .iter()
        .any(|cs| !cs.is_grease() && cs.value() == ciphersuite_id)
}

/// Derive the per-leaf `Capabilities` this client advertises. Includes every
/// locally supported registered ciphersuite (`effective_leaf_ciphersuites`) and
/// every non-default MLS capability in the registry regardless of requirement
/// level; default MLS capabilities are implicitly supported and must be omitted.
///
/// Runtime support deliberately remains broader than the profile emitted for
/// new KeyPackages: create/invite gates require candidates to match the target
/// group profile, while join/reopen must continue accepting both profiles so
/// existing legacy groups remain usable after the strict cutover.
pub(crate) fn leaf_capabilities(
    registry: &FeatureRegistry,
    supported_ciphersuites: &[Ciphersuite],
    active_ciphersuite: Ciphersuite,
    protocol_profile: ProtocolProfile,
) -> Capabilities {
    // RFC 9420 section 7.2 forbids advertising default extension types such
    // as RequiredCapabilities. Their support is implicit; the GroupContext
    // still carries its RequiredCapabilities extension as usual.
    let mut ext_types: Vec<ExtensionType> = vec![ExtensionType::AppDataDictionary];
    if protocol_profile == ProtocolProfile::Legacy {
        ext_types.push(crate::account_identity_proof::account_identity_proof_capability());
    }
    let mut proposal_types: Vec<ProposalType> = vec![ProposalType::AppDataUpdate];

    for (_feat, req) in registry.iter() {
        match req.requires {
            CTCapability::Extension(t) => ext_types.push(ExtensionType::from(t)),
            CTCapability::Proposal(t) => proposal_types.push(ProposalType::from(t)),
            CTCapability::AppComponent(_) => {}
        }
    }
    // Registry entries must not reintroduce default types into signed leaves.
    ext_types.retain(|t| !DEFAULT_MLS_EXTENSION_TYPES.contains(&u16::from(*t)));
    proposal_types.retain(|t| !DEFAULT_MLS_PROPOSAL_TYPES.contains(&u16::from(*t)));
    ext_types.sort();
    ext_types.dedup();
    proposal_types.sort();
    proposal_types.dedup();

    let leaf_suites = effective_leaf_ciphersuites(supported_ciphersuites, active_ciphersuite);
    Capabilities::new(
        None,
        Some(&leaf_suites),
        Some(&ext_types),
        Some(&proposal_types),
        Some(&[CredentialType::Basic]),
    )
}

/// Derive the `RequiredCapabilities` extension for a new group. Includes
/// every `Required` feature + every `TransportRequired` feature whose
/// transport is listed in `active_transports`.
pub(crate) fn required_capabilities_extension(
    registry: &FeatureRegistry,
    active_transports: &[TransportKind],
    protocol_profile: ProtocolProfile,
) -> (GroupCapabilities, RequiredCapabilitiesExtension) {
    let mut caps = GroupCapabilities::default();
    caps.insert(CTCapability::Extension(u16::from(
        ExtensionType::AppDataDictionary,
    )));
    match protocol_profile {
        ProtocolProfile::Legacy => caps.insert(CTCapability::Extension(
            crate::account_identity_proof::ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE,
        )),
        ProtocolProfile::Current => caps.insert(CTCapability::AppComponent(
            cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
        )),
    }
    caps.insert(CTCapability::Proposal(u16::from(
        ProposalType::AppDataUpdate,
    )));
    for (_f, req) in registry.iter() {
        match &req.level {
            RequirementLevel::Required => caps.insert(req.requires),
            RequirementLevel::TransportRequired { transport }
                if active_transports.contains(transport) =>
            {
                caps.insert(req.requires);
            }
            _ => {}
        }
    }

    let ext_types: Vec<ExtensionType> = caps
        .extensions
        .iter()
        .map(|t| ExtensionType::from(*t))
        .collect();
    let proposal_types: Vec<ProposalType> = caps
        .proposals
        .iter()
        .map(|t| ProposalType::from(*t))
        .collect();

    let ext = RequiredCapabilitiesExtension::new(&ext_types, &proposal_types, &[]);
    (caps, ext)
}

/// Derive RequiredCapabilities and additionally force specific caller-
/// requested features to be required for this group, even when their registry
/// level is `Optional`.
pub(crate) fn required_capabilities_extension_for_features(
    registry: &FeatureRegistry,
    active_transports: &[TransportKind],
    requested: &[Feature],
    protocol_profile: ProtocolProfile,
) -> Result<(GroupCapabilities, RequiredCapabilitiesExtension), EngineError> {
    let (mut caps, _) =
        required_capabilities_extension(registry, active_transports, protocol_profile);
    for feature in requested {
        let req = registry
            .get(feature)
            .ok_or_else(|| EngineError::Other(format!("unknown feature {feature}")))?;
        if req.requires == cgka_traits::ratchet_tree_reference::RATCHET_TREE_REFERENCE_CAPABILITY
            || req.requires == cgka_traits::push_notifications::PUSH_NOTIFICATIONS_V2_CAPABILITY
        {
            return Err(EngineError::Other(format!(
                "feature {feature} is per-leaf only and cannot enter RequiredCapabilities"
            )));
        }
        caps.insert(req.requires);
    }
    if caps.contains(&cgka_traits::ratchet_tree_reference::RATCHET_TREE_REFERENCE_CAPABILITY) {
        return Err(EngineError::Other(
            "marmot.feature.ratchet_tree_reference.v1 (0xf2e1) is per-leaf only and cannot enter RequiredCapabilities"
                .into(),
        ));
    }
    if caps.contains(&cgka_traits::push_notifications::PUSH_NOTIFICATIONS_V2_CAPABILITY) {
        return Err(EngineError::Other(
            "marmot.feature.push_notifications.v2 (0xf2e3) is per-leaf only and cannot enter RequiredCapabilities"
                .into(),
        ));
    }
    Ok((caps.clone(), extension_from_group_capabilities(&caps)))
}

pub(crate) fn extension_from_group_capabilities(
    caps: &GroupCapabilities,
) -> RequiredCapabilitiesExtension {
    let ext_types: Vec<ExtensionType> = caps
        .extensions
        .iter()
        .map(|t| ExtensionType::from(*t))
        .collect();
    let proposal_types: Vec<ProposalType> = caps
        .proposals
        .iter()
        .map(|t| ProposalType::from(*t))
        .collect();
    RequiredCapabilitiesExtension::new(&ext_types, &proposal_types, &[])
}

/// Read a KeyPackage's supported capabilities, including implicit MLS defaults,
/// into Marmot [`GroupCapabilities`]. Used by `constructable_capabilities` and by the
/// invite-validation path.
pub(crate) fn capabilities_of_key_package(kp: &openmls::prelude::KeyPackage) -> GroupCapabilities {
    capabilities_of_leaf(kp.leaf_node())
}

/// Read a LeafNode's supported capabilities for constructability checks and
/// cache-on-ingest updates.
pub(crate) fn capabilities_of_leaf(leaf: &openmls::prelude::LeafNode) -> GroupCapabilities {
    with_implicit_default_capabilities(advertised_capabilities_of_leaf(leaf))
}

/// Read only the signed advertisements for publication metadata. Implicit MLS
/// support must never be added to these wire-facing lists.
pub(crate) fn advertised_capabilities_of_leaf(
    leaf: &openmls::prelude::LeafNode,
) -> GroupCapabilities {
    let mut out = advertised_capabilities_from_caps(leaf.capabilities());
    out.app_components = crate::app_components::app_components_of_leaf(leaf)
        .unwrap_or_else(|_| AppComponentSet::default());
    out
}

/// Expand an internal support set without changing any wire advertisements.
pub(crate) fn with_implicit_default_capabilities(mut caps: GroupCapabilities) -> GroupCapabilities {
    caps.extensions.extend(DEFAULT_MLS_EXTENSION_TYPES);
    caps.proposals.extend(DEFAULT_MLS_PROPOSAL_TYPES);
    caps
}

/// Convert OpenMLS [`Capabilities`] into Marmot [`GroupCapabilities`]
/// (extensions + proposals only; app components are carried separately).
pub(crate) fn advertised_capabilities_from_caps(caps: &Capabilities) -> GroupCapabilities {
    let mut out = GroupCapabilities::default();
    for ext in caps.extensions() {
        if !ext.is_grease() {
            out.extensions.insert(u16::from(*ext));
        }
    }
    for prop in caps.proposals() {
        out.proposals.insert(u16::from(*prop));
    }
    out
}

/// The full set of capabilities this client supports at runtime:
/// implicit MLS defaults, extensions/proposals it advertises (derived from the
/// feature registry, same as [`leaf_capabilities`]), and supported app components.
/// Used by the join path to reject a Welcome whose group requires capabilities this client
/// cannot apply (joining.md:65, convergence.md:19), independent of what the
/// consumed KeyPackage's leaf happened to advertise.
pub(crate) fn self_supported_capabilities(
    registry: &FeatureRegistry,
    ciphersuite: Ciphersuite,
    supported_app_components: &AppComponentSet,
    account_proofs: crate::account_identity_proof::AccountProofSet,
) -> GroupCapabilities {
    // Runtime support is deliberately broader than the profile emitted by a
    // fresh KeyPackage: one upgraded engine must continue operating existing
    // legacy groups while producing current-profile state for new groups.
    let mut out = advertised_capabilities_from_caps(&leaf_capabilities(
        registry,
        &[ciphersuite],
        ciphersuite,
        ProtocolProfile::Legacy,
    ));
    out.app_components = supported_app_components.clone();
    account_proofs.apply_to(&mut out.app_components);
    with_implicit_default_capabilities(out)
}
