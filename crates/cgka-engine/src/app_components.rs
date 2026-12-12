//! Marmot app-component state carried in OpenMLS `app_data_dictionary`.

use cgka_traits::agent_text_stream::AgentTextStreamQuicPolicyV1;
use cgka_traits::app_components::AGENT_TEXT_STREAM_QUIC_COMPONENT_ID;
use cgka_traits::app_components::{
    ACCOUNT_DEVICES_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
    ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, APP_COMPONENTS_COMPONENT_ID, AccountEntryV1,
    AppComponentData, AppComponentId, AppComponentSet, DEVICE_ROSTER_COMPONENT_ID,
    DEVICE_TAG_COMPONENT_ID, DeviceEntryV1, DeviceRosterV1, DeviceSlotId,
    GROUP_ADMIN_POLICY_COMPONENT_ID, GROUP_AVATAR_URL_COMPONENT_ID,
    GROUP_BLOSSOM_IMAGE_COMPONENT_ID, GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, GROUP_LIFECYCLE_COMPONENT_ID,
    GROUP_MESSAGE_RETENTION_COMPONENT_ID, GROUP_PROFILE_COMPONENT_ID, GROUP_REINIT_COMPONENT_ID,
    GroupLifecycleV1, GroupProfileV1, GroupReInitOriginV1, LEAF_INSTANCE_COMPONENT_ID,
    LeafInstanceV1, MAX_LEAVES_PER_ACCOUNT, MEMBER_STATE_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID,
    NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID, NostrRoutingV1, PROTOCOL_OWNED_APP_COMPONENT_IDS,
    SAFE_AAD_COMPONENT_ID, apply_device_roster_update_v1, decode_components_list,
    decode_device_roster_v1, decode_encrypted_media_policy_v1, decode_encrypted_media_policy_v2,
    decode_group_avatar_url_v1, decode_group_blossom_image_v1, decode_group_lifecycle_v1,
    decode_group_profile_v1, decode_group_reinit_origin_v1, decode_nostr_routing_v1,
    decode_quic_varint, decode_reinit_leaf_proof_v1, encode_component_vectors,
    encode_components_list, encode_group_lifecycle_v1, encode_group_profile_v1,
    encode_leaf_instance_v1,
};
use cgka_traits::error::EngineError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::ingest::{InputRejectionCategory, ProposalRejectionCategory};
use cgka_traits::push_notifications::PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE;
use cgka_traits::types::{GroupId, MemberId};
use openmls::component::ComponentData;
use openmls::extensions::{AppDataDictionary, AppDataDictionaryExtension, Extension, Extensions};
use openmls::framing::errors::{MessageDecryptionError, SecretTreeError};
use openmls::group::{
    AppDataDictionaryUpdater, ExternalCommitValidationError, GroupContext, MlsGroup,
    ProcessMessageError, StageCommitError, StagedCommit, ValidationError,
};
use openmls::key_packages::errors::KeyPackageVerifyError;
use openmls::messages::proposals::{AppDataUpdateOperation, AppDataUpdateProposal, Proposal};
use openmls::prelude::{
    BasicCredential, ContentType, ExtensionType, LeafNode, LeafNodeIndex, ProposalOrRefType,
    ProposalType, ProposalValidationError, QueuedProposal, Sender,
};
use openmls::schedule::errors::PskError;
use openmls::treesync::errors::ApplyUpdatePathError;
use std::collections::{BTreeMap, BTreeSet};

/// Registry-level contract constants for current-profile groups (`0x8003` + `{0x8009 | 0x8011}`).
///
/// `validate_current_profile_group_context` directly enforces the four sets below:
/// - [`CURRENT_PROFILE_REQUIRED_GROUP_CONTEXT_EXTENSIONS`] (`[0x0006]`)
/// - [`CURRENT_PROFILE_REQUIRED_PROPOSALS`] (`[0x0008]`)
/// - [`CURRENT_PROFILE_REQUIRED_GROUP_CONTEXT_STATE_COMPONENTS`] (`[0x8003]`)
/// - [`CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS`] (at least one leaf-only proof of `[0x8009, 0x8011]`)
///
/// The V2-default founding baseline constants ([`CURRENT_PROFILE_REQUIRED_APP_COMPONENTS`] =
/// `[0x8003, 0x8009]` and [`CURRENT_PROFILE_LEAF_ONLY_APP_COMPONENTS`] = `[0x8009]`) remain scoped
/// to `default_group_components()` and the existing V2-default `v1` simulator conformance vectors
/// while `0x8011` is opt-in (PR 3.1b switches default group creation and updates simulator vectors).
pub const CURRENT_PROFILE_REQUIRED_GROUP_CONTEXT_EXTENSIONS: [u16; 1] = [0x0006];
pub const CURRENT_PROFILE_REQUIRED_PROPOSALS: [u16; 1] = [0x0008];
pub const CURRENT_PROFILE_REQUIRED_APP_COMPONENTS: [AppComponentId; 2] = [
    GROUP_ADMIN_POLICY_COMPONENT_ID,
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
];
pub const CURRENT_PROFILE_REQUIRED_GROUP_CONTEXT_STATE_COMPONENTS: [AppComponentId; 1] =
    [GROUP_ADMIN_POLICY_COMPONENT_ID];
pub const CURRENT_PROFILE_LEAF_ONLY_APP_COMPONENTS: [AppComponentId; 1] =
    [ACCOUNT_IDENTITY_PROOF_COMPONENT_ID];

/// Current-profile leaf-only account identity proof components, at least one of
/// which every current-profile GroupContext must require alongside `0x8003`.
pub const CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS: [AppComponentId; 2] = [
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
    ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
];

/// Protocol components with no data at any location
/// (app-components/README.md, "Placement"). A group that requires one carries
/// no GroupContext state for it; the component's own rules say what an entry
/// under its id means.
const NO_DATA_APP_COMPONENTS: [AppComponentId; 1] = [ACCOUNT_DEVICES_COMPONENT_ID];

/// Protocol components that no group may require and whose data, if any,
/// lives only in LeafNodes (`device-tag-v1.md`, `leaf-instance-v1.md`;
/// `member-state-v1.md` carries none). Unlike the account proof, a GroupContext entry under one of these ids is unknown data, not an
/// error. Requiring one fails as an unsupported requirement, which is also how a
/// client that does not know the id rejects it, so both kinds of client agree.
const NEVER_REQUIRED_APP_COMPONENTS: [AppComponentId; 4] = [
    DEVICE_TAG_COMPONENT_ID,
    LEAF_INSTANCE_COMPONENT_ID,
    NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
    MEMBER_STATE_COMPONENT_ID,
];

/// MLS custom extension types that act solely as per-leaf capability markers
/// and MUST NOT appear in `GroupContext.required_capabilities`
/// (`features/push-notifications.md`, "Capability advertisement").
const NEVER_REQUIRED_GROUP_CONTEXT_EXTENSIONS: [u16; 1] = [PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE];

/// Protocol-owned component ids this engine implements and may advertise in
/// its KeyPackages and leaves. A protocol id outside this list is refused by
/// [`validate_supported_app_components`]: advertising a component tells other
/// clients this one enforces its rules, and a group may then require it.
const ADVERTISABLE_PROTOCOL_APP_COMPONENTS: [AppComponentId; 19] = [
    APP_COMPONENTS_COMPONENT_ID,
    GROUP_PROFILE_COMPONENT_ID,
    GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
    GROUP_ADMIN_POLICY_COMPONENT_ID,
    NOSTR_ROUTING_COMPONENT_ID,
    GROUP_MESSAGE_RETENTION_COMPONENT_ID,
    AGENT_TEXT_STREAM_QUIC_COMPONENT_ID,
    GROUP_AVATAR_URL_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
    ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
    GROUP_LIFECYCLE_COMPONENT_ID,
    ACCOUNT_DEVICES_COMPONENT_ID,
    DEVICE_ROSTER_COMPONENT_ID,
    GROUP_REINIT_COMPONENT_ID,
    LEAF_INSTANCE_COMPONENT_ID,
    NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
    MEMBER_STATE_COMPONENT_ID,
];

/// Refuse to advertise a protocol-owned component this engine does not
/// implement. Application-owned ids (at or above
/// `APP_OWNED_APP_COMPONENT_ID_START`) and ids the protocol has not assigned
/// stay the host's business.
pub(crate) fn validate_supported_app_components(
    supported: &AppComponentSet,
) -> Result<(), EngineError> {
    for component_id in &supported.ids {
        if PROTOCOL_OWNED_APP_COMPONENT_IDS.contains(component_id)
            && !ADVERTISABLE_PROTOCOL_APP_COMPONENTS.contains(component_id)
        {
            return Err(EngineError::Other(format!(
                "engine cannot advertise protocol app component {component_id:#06x}: \
                 it does not implement it"
            )));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InitialComponentState {
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) admins: Vec<[u8; 32]>,
    pub(crate) app_components: Vec<AppComponentData>,
    pub(crate) optional_app_components: Vec<AppComponentData>,
}

/// The `app_data_dictionary` of a new own LeafNode. A leaf that carries
/// `device_tag` also advertises `0x800f` (device-tag-v1.md, "Producing
/// tags"); the host never lists it among its supported components.
#[cfg(test)]
pub(crate) fn leaf_app_components_extension(
    supported: &AppComponentSet,
    account_identity_proof: Option<&[u8]>,
    device_tag: Option<Vec<u8>>,
) -> Result<Extension, EngineError> {
    leaf_app_components_extension_with_options(
        supported,
        account_identity_proof,
        None,
        device_tag,
        None,
        None,
    )
}

pub(crate) fn leaf_app_components_extension_with_options(
    supported: &AppComponentSet,
    account_identity_proof: Option<&[u8]>,
    account_identity_proof_v3: Option<&[u8]>,
    device_tag: Option<Vec<u8>>,
    reinit_leaf_proof: Option<Vec<u8>>,
    leaf_instance: Option<LeafInstanceV1>,
) -> Result<Extension, EngineError> {
    let mut dict = AppDataDictionary::new();
    let mut advertised = supported.ids.clone();
    advertised.insert(APP_COMPONENTS_COMPONENT_ID);
    if account_identity_proof.is_some() {
        advertised.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
    } else {
        advertised.remove(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
    }
    if account_identity_proof_v3.is_some() {
        advertised.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    } else {
        advertised.remove(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    }
    if device_tag.is_some() {
        advertised.insert(DEVICE_TAG_COMPONENT_ID);
    }
    if reinit_leaf_proof.is_some() {
        advertised.insert(GROUP_REINIT_COMPONENT_ID);
    }
    if leaf_instance.is_some() {
        advertised.insert(LEAF_INSTANCE_COMPONENT_ID);
    }
    dict.insert(
        APP_COMPONENTS_COMPONENT_ID,
        encode_components_list(&advertised),
    );
    dict.insert(
        SAFE_AAD_COMPONENT_ID,
        encode_components_list(&BTreeSet::new()),
    );
    if let Some(proof) = account_identity_proof {
        dict.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, proof.to_vec());
    }
    if let Some(proof_v3) = account_identity_proof_v3 {
        dict.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, proof_v3.to_vec());
    }
    if let Some(tag) = device_tag {
        dict.insert(DEVICE_TAG_COMPONENT_ID, tag);
    }
    if let Some(reinit_proof) = reinit_leaf_proof {
        dict.insert(GROUP_REINIT_COMPONENT_ID, reinit_proof);
    }
    if let Some(instance) = leaf_instance {
        dict.insert(
            LEAF_INSTANCE_COMPONENT_ID,
            encode_leaf_instance_v1(&instance),
        );
    }
    Ok(Extension::AppDataDictionary(
        AppDataDictionaryExtension::new(dict),
    ))
}

pub(crate) fn leaf_has_leaf_instance(leaf: &LeafNode) -> bool {
    leaf.extensions()
        .app_data_dictionary()
        .is_some_and(|dict| dict.dictionary().contains(&LEAF_INSTANCE_COMPONENT_ID))
}

pub(crate) fn reject_never_required_app_components(
    required: &AppComponentSet,
    context: &str,
) -> Result<(), EngineError> {
    for component_id in NEVER_REQUIRED_APP_COMPONENTS {
        if required.contains(component_id) {
            return Err(EngineError::Other(format!(
                "invalid {context}: unsupported required component {component_id:#06x}"
            )));
        }
    }
    Ok(())
}

pub(crate) fn reject_never_required_app_components_in_extensions(
    extensions: &Extensions<GroupContext>,
    context: &str,
) -> Result<(), EngineError> {
    let required = optional_required_app_components_of_extensions(extensions, context)?;
    reject_never_required_app_components(&required, context)
}

pub(crate) fn reject_never_required_extensions(
    extension_types: impl IntoIterator<Item = u16>,
    context: &str,
) -> Result<(), EngineError> {
    for ext_type in extension_types {
        if NEVER_REQUIRED_GROUP_CONTEXT_EXTENSIONS.contains(&ext_type) {
            return Err(EngineError::Other(format!(
                "invalid {context}: unsupported required extension {ext_type:#06x}"
            )));
        }
    }
    Ok(())
}

pub(crate) fn reject_never_required_extensions_in_group_context(
    extensions: &Extensions<GroupContext>,
    context: &str,
) -> Result<(), EngineError> {
    let Some(required) = extensions.required_capabilities() else {
        return Ok(());
    };
    reject_never_required_extensions(
        required.extension_types().iter().copied().map(u16::from),
        context,
    )
}

pub(crate) fn reject_never_required_group_context_capabilities(
    extensions: &Extensions<GroupContext>,
    context: &str,
) -> Result<(), EngineError> {
    reject_never_required_app_components_in_extensions(extensions, context)?;
    reject_never_required_extensions_in_group_context(extensions, context)
}

pub(crate) fn leaf_has_reinit_proof(leaf: &LeafNode) -> bool {
    leaf.extensions()
        .app_data_dictionary()
        .is_some_and(|dict| dict.dictionary().contains(&GROUP_REINIT_COMPONENT_ID))
}

pub(crate) fn reinit_origin_of_extensions(
    extensions: &Extensions<GroupContext>,
) -> Result<Option<GroupReInitOriginV1>, EngineError> {
    let Some(bytes) = extensions
        .app_data_dictionary()
        .and_then(|dict| dict.dictionary().get(&GROUP_REINIT_COMPONENT_ID))
    else {
        return Ok(None);
    };
    decode_group_reinit_origin_v1(bytes)
        .map(Some)
        .map_err(|e| EngineError::Serialize(format!("invalid GroupContext 0x8010 origin: {e}")))
}

pub(crate) fn validate_signature_public_key_for_ciphersuite(
    crypto: &crate::provider::EngineCrypto,
    ciphersuite: openmls_traits::types::Ciphersuite,
    pk: &[u8],
) -> Result<(), EngineError> {
    use openmls_traits::crypto::OpenMlsCrypto as _;
    use openmls_traits::types::{CryptoError, SignatureScheme};

    if pk.is_empty() || pk.len() > cgka_traits::app_components::GROUP_REINIT_KEY_OR_SIG_MAX_LEN {
        return Err(EngineError::Serialize(
            "reinit primary_creator_signature_key length out of bounds".into(),
        ));
    }
    let scheme = ciphersuite.signature_algorithm();
    let probe_sig: Vec<u8> = match scheme {
        SignatureScheme::ED25519 => vec![0u8; 64],
        SignatureScheme::ECDSA_SECP256R1_SHA256 | SignatureScheme::ECDSA_SECP384R1_SHA384 => {
            vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]
        }
        #[cfg(feature = "pq-ciphersuites-experimental")]
        SignatureScheme::MLDSA44 => vec![0u8; 2420],
        #[cfg(feature = "pq-ciphersuites-experimental")]
        SignatureScheme::MLDSA65 => vec![0u8; 3309],
        #[cfg(feature = "pq-ciphersuites-experimental")]
        SignatureScheme::MLDSA87 => vec![0u8; 4627],
        _ => {
            return Err(EngineError::Serialize(
                "reinit primary_creator_signature_key uses unsupported signature scheme".into(),
            ));
        }
    };
    match crypto.verify_signature(scheme, b"", pk, &probe_sig) {
        Ok(()) | Err(CryptoError::InvalidSignature) => Ok(()),
        Err(error) => Err(EngineError::Serialize(format!(
            "reinit primary_creator_signature_key is invalid for ciphersuite: {error:?}"
        ))),
    }
}

pub(crate) fn app_components_of_leaf(leaf: &LeafNode) -> Result<AppComponentSet, EngineError> {
    app_components_of_leaf_extensions(leaf.extensions())
}

/// The app component ids a LeafNode with `extensions` advertises.
pub(crate) fn app_components_of_leaf_extensions(
    extensions: &Extensions<LeafNode>,
) -> Result<AppComponentSet, EngineError> {
    let Some(ext) = extensions.app_data_dictionary() else {
        return Ok(AppComponentSet::default());
    };
    let Some(bytes) = ext.dictionary().get(&APP_COMPONENTS_COMPONENT_ID) else {
        return Ok(AppComponentSet::default());
    };
    let ids = decode_components_list(bytes)
        .map_err(|e| EngineError::Serialize(format!("leaf app_components decode failed: {e}")))?;
    Ok(AppComponentSet::from(ids))
}

pub(crate) fn app_data_dictionary_extension_for_group(
    required: &AppComponentSet,
    initial: &InitialComponentState,
) -> Result<Extension, EngineError> {
    if required.contains(GROUP_REINIT_COMPONENT_ID) {
        return Err(EngineError::Other(
            "group creation request cannot require 0x8010 reinit component".into(),
        ));
    }
    reject_never_required_app_components(required, "group creation request")?;
    let mut dict = AppDataDictionary::new();
    dict.insert(
        APP_COMPONENTS_COMPONENT_ID,
        encode_components_list(&required.ids),
    );
    if required.contains(GROUP_PROFILE_COMPONENT_ID) {
        dict.insert(
            GROUP_PROFILE_COMPONENT_ID,
            encode_group_profile(&initial.name, &initial.description)?,
        );
    }
    if required.contains(GROUP_BLOSSOM_IMAGE_COMPONENT_ID) {
        // The spec's "absent image" encoding is five empty var-bytes fields
        // (group-blossom-image-v1.md), not zero bytes. `encode_component_vectors(&[])`
        // yields an empty Vec, which `validate_group_image` rejects (its first
        // `decode_var_bytes` fails on an empty cursor). Write the canonical
        // five-empty-fields absent state so the created GroupContext validates.
        dict.insert(
            GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
            encode_component_vectors(&[&[], &[], &[], &[], &[]]),
        );
    }
    if required.contains(GROUP_ADMIN_POLICY_COMPONENT_ID) {
        dict.insert(
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            encode_admin_policy(&initial.admins)?,
        );
    }
    if required.contains(GROUP_LIFECYCLE_COMPONENT_ID) {
        dict.insert(
            GROUP_LIFECYCLE_COMPONENT_ID,
            encode_group_lifecycle_v1(GroupLifecycleV1::Active),
        );
    }
    let mut seen_initial = BTreeSet::new();
    for component in &initial.app_components {
        if !seen_initial.insert(component.component_id) {
            return Err(EngineError::Other(
                "group creation request contains duplicate app components".into(),
            ));
        }
        validate_initial_app_component(component)?;
        if required.contains(component.component_id) {
            dict.insert(component.component_id, component.data.clone());
        }
    }
    for component in &initial.optional_app_components {
        if !seen_initial.insert(component.component_id) {
            return Err(EngineError::Other(
                "group creation request contains duplicate app components".into(),
            ));
        }
        // A roster entry in a group that does not require it would carry a
        // device-group marker's data without its rules.
        if component.component_id == DEVICE_ROSTER_COMPONENT_ID {
            return Err(EngineError::Other(
                "group creation request cannot carry an optional device roster".into(),
            ));
        }
        validate_initial_app_component(component)?;
        dict.insert(component.component_id, component.data.clone());
    }
    Ok(Extension::AppDataDictionary(
        AppDataDictionaryExtension::new(dict),
    ))
}

pub(crate) fn required_app_components_of_group(
    mls_group: &MlsGroup,
) -> Result<AppComponentSet, EngineError> {
    required_app_components_of_group_extensions(mls_group.extensions())
}

pub(crate) fn required_app_components_of_group_extensions(
    extensions: &Extensions<GroupContext>,
) -> Result<AppComponentSet, EngineError> {
    let Some(bytes) = app_component_bytes_of_extensions(extensions, APP_COMPONENTS_COMPONENT_ID)
    else {
        return Ok(AppComponentSet::default());
    };
    let ids = decode_components_list(bytes)
        .map_err(|e| EngineError::Serialize(format!("group app_components decode failed: {e}")))?;
    Ok(AppComponentSet::from(ids))
}

pub(crate) fn group_profile_of_group(
    mls_group: &MlsGroup,
) -> Result<Option<(String, String)>, EngineError> {
    let Some(bytes) = app_component_bytes(mls_group, GROUP_PROFILE_COMPONENT_ID) else {
        return Ok(None);
    };
    decode_group_profile(bytes).map(Some)
}

pub(crate) fn decode_group_profile(bytes: &[u8]) -> Result<(String, String), EngineError> {
    let profile = decode_group_profile_v1(bytes)
        .map_err(|e| EngineError::Serialize(format!("profile component decode failed: {e}")))?;
    Ok((profile.name, profile.description))
}

pub(crate) fn admins_of_group(mls_group: &MlsGroup) -> Result<Vec<[u8; 32]>, EngineError> {
    let Some(bytes) = app_component_bytes(mls_group, GROUP_ADMIN_POLICY_COMPONENT_ID) else {
        return Ok(Vec::new());
    };
    decode_admin_policy(bytes)
}

pub(crate) fn lifecycle_of_group(
    mls_group: &MlsGroup,
) -> Result<Option<GroupLifecycleV1>, EngineError> {
    lifecycle_of_group_extensions(mls_group.extensions())
}

pub(crate) fn lifecycle_of_group_extensions(
    extensions: &Extensions<GroupContext>,
) -> Result<Option<GroupLifecycleV1>, EngineError> {
    let Some(bytes) = app_component_bytes_of_extensions(extensions, GROUP_LIFECYCLE_COMPONENT_ID)
    else {
        return Ok(None);
    };
    decode_group_lifecycle_v1(bytes).map(Some).map_err(|error| {
        EngineError::Serialize(format!("invalid group lifecycle component: {error}"))
    })
}

pub(crate) fn app_component_data_of_group(
    mls_group: &MlsGroup,
    component_id: AppComponentId,
) -> Option<Vec<u8>> {
    app_component_bytes(mls_group, component_id).map(ToOwned::to_owned)
}

/// Every application-owned component entry `mls_group`'s GroupContext holds,
/// in id order: what [`app_component_data_of_group`] answers for each id at or
/// above [`cgka_traits::app_components::APP_OWNED_APP_COMPONENT_ID_START`].
pub(crate) fn app_owned_component_entries_of_group(
    mls_group: &MlsGroup,
) -> Vec<(AppComponentId, Vec<u8>)> {
    mls_group
        .extensions()
        .app_data_dictionary()
        .map(|extension| {
            extension
                .dictionary()
                .entries()
                .filter(|entry| {
                    entry.id() >= cgka_traits::app_components::APP_OWNED_APP_COMPONENT_ID_START
                })
                .map(|entry| (entry.id(), entry.data().to_vec()))
                .collect()
        })
        .unwrap_or_default()
}

/// The device roster `mls_group` holds. `None` when it holds none or it
/// cannot be read.
pub(crate) fn device_roster_of_group(mls_group: &MlsGroup) -> Option<DeviceRosterV1> {
    app_component_bytes(mls_group, DEVICE_ROSTER_COMPONENT_ID)
        .and_then(|bytes| decode_device_roster_v1(bytes).ok())
}

/// The entry of `slot` in the device roster `mls_group` holds. `None` when
/// the roster lists no device there or cannot be read.
pub(crate) fn device_entry_of_group(
    mls_group: &MlsGroup,
    slot: &DeviceSlotId,
) -> Option<DeviceEntryV1> {
    device_roster_of_group(mls_group).and_then(|mut roster| roster.devices.remove(slot))
}

/// The account entry the device roster `mls_group` holds. `None` when the
/// roster cannot be read.
pub(crate) fn account_entry_of_group(mls_group: &MlsGroup) -> Option<AccountEntryV1> {
    device_roster_of_group(mls_group).map(|roster| roster.account)
}

pub(crate) fn message_retention_seconds_of_group(
    mls_group: &MlsGroup,
) -> Result<Option<u64>, EngineError> {
    let Some(bytes) = app_component_bytes(mls_group, GROUP_MESSAGE_RETENTION_COMPONENT_ID) else {
        return Ok(None);
    };
    let seconds = decode_message_retention(bytes)?;
    if seconds == 0 {
        Ok(None)
    } else {
        Ok(Some(seconds))
    }
}

pub(crate) fn nostr_routing_of_group(
    mls_group: &MlsGroup,
) -> Result<Option<NostrRoutingV1>, EngineError> {
    let Some(bytes) = app_component_bytes(mls_group, NOSTR_ROUTING_COMPONENT_ID) else {
        return Ok(None);
    };
    decode_nostr_routing_v1(bytes)
        .map(Some)
        .map_err(|e| EngineError::Serialize(format!("Nostr routing component decode failed: {e}")))
}

pub(crate) fn transport_group_id_of_group(mls_group: &MlsGroup) -> Result<Vec<u8>, EngineError> {
    if let Some(routing) = nostr_routing_of_group(mls_group)? {
        return Ok(routing.nostr_group_id.to_vec());
    }
    Ok(mls_group.group_id().as_slice().to_vec())
}

pub(crate) fn require_admin(
    mls_group: &MlsGroup,
    group_id: &GroupId,
    member_id: &MemberId,
) -> Result<(), EngineError> {
    let member_pubkey = admin_pubkey_from_member_id(member_id)?;
    let admins = admins_of_group(mls_group)?;
    if admins.iter().any(|admin| admin == &member_pubkey) {
        return Ok(());
    }
    Err(EngineError::NotGroupAdmin {
        group_id: group_id.clone(),
    })
}

/// Require an active admin committer for an admin-required Commit. `class` is
/// the Commit's [`crate::commit_class::CommitClass`] in `mls_group`, its
/// candidate parent state.
pub(crate) fn require_admin_for_staged_commit(
    mls_group: &MlsGroup,
    group_id: &GroupId,
    sender: Option<&MemberId>,
    staged: &StagedCommit,
    class: crate::commit_class::CommitClass,
) -> Result<(), EngineError> {
    reject_admin_self_remove_proposals(mls_group, group_id, staged)?;
    if !class.requires_admin() {
        return Ok(());
    }
    let Some(sender) = sender else {
        return Err(EngineError::NotGroupAdmin {
            group_id: group_id.clone(),
        });
    };
    require_admin(mls_group, group_id, sender)
}

/// Receiving-flow step 8 (`protocol-core/joining.md`): the Welcome's `author`
/// may add in the `joined` state. An active admin may, and so may a device of
/// the `joiner`'s own account once that state requires
/// `marmot.group.account-devices.v1` ("Welcome acceptance"). Any other author
/// is [`EngineError::NotGroupAdmin`], an authorization failure.
pub(crate) fn require_welcome_author_authority(
    joined: &MlsGroup,
    group_id: &GroupId,
    author: &MemberId,
    joiner: &MemberId,
) -> Result<(), EngineError> {
    if author == joiner && group_requires_account_devices(joined)? {
        return Ok(());
    }
    require_admin(joined, group_id, author)
}

pub(crate) const fn proposal_rejection_category_tag(
    category: ProposalRejectionCategory,
) -> &'static str {
    match category {
        ProposalRejectionCategory::AuthorizationFailed => "authorization_failed",
        ProposalRejectionCategory::UnsupportedProposal => "unsupported_proposal",
        ProposalRejectionCategory::InvalidEncoding => "invalid_encoding",
        ProposalRejectionCategory::InvalidSignature => "invalid_signature",
        ProposalRejectionCategory::InvalidSelfRemove => "invalid_self_remove",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StandaloneProposalRejection {
    pub(crate) category: ProposalRejectionCategory,
}

impl StandaloneProposalRejection {
    const fn authorization(_reason: &'static str) -> Self {
        Self {
            category: ProposalRejectionCategory::AuthorizationFailed,
        }
    }

    const fn invalid_self_remove(_reason: &'static str) -> Self {
        Self {
            category: ProposalRejectionCategory::InvalidSelfRemove,
        }
    }

    const fn unsupported(_reason: &'static str) -> Self {
        Self {
            category: ProposalRejectionCategory::UnsupportedProposal,
        }
    }

    const fn invalid(_reason: &'static str) -> Self {
        Self {
            category: ProposalRejectionCategory::InvalidEncoding,
        }
    }
}

/// Membership-tag and sender-leaf authentication depend on the source-epoch
/// group state. A same-epoch proposal can therefore fail against the live
/// branch but authenticate against a retained parent branch.
pub(crate) fn is_parent_dependent_process_message_error<StorageError>(
    error: &ProcessMessageError<StorageError>,
    content_type: ContentType,
) -> bool {
    matches!(
        (content_type, error),
        (
            ContentType::Proposal,
            ProcessMessageError::ValidationError(
                ValidationError::UnknownMember | ValidationError::InvalidMembershipTag
            )
        )
    )
}

/// Terminal classification for direct-ingest OpenMLS `process_message`
/// rejections. Proposals and Commits use the proposal rejection taxonomy;
/// Application messages use the input rejection taxonomy (`Ignored`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectProcessMessageRejection {
    ProposalOrCommit(ProposalRejectionCategory),
    Application(InputRejectionCategory),
}

fn is_deterministic_decryption_rejection(error: &MessageDecryptionError) -> bool {
    !matches!(
        error,
        MessageDecryptionError::LibraryError(_)
            | MessageDecryptionError::SecretTreeError(
                SecretTreeError::LibraryError
                    | SecretTreeError::TooDistantInThePast
                    | SecretTreeError::TooDistantInTheFuture
            )
    )
}

/// Map parent-independent deterministic MLS processing failures into the
/// stable, privacy-safe rejection taxonomy shared by direct ingest and
/// candidate-branch replay.
///
/// Local/storage/library faults, `WrongEpoch`, `NoPastEpochData`,
/// `TooDistantInThePast`, `TooDistantInTheFuture`,
/// `is_parent_dependent_process_message_error`, and
/// parent-dependent Commit errors (which may succeed against a rival candidate
/// parent branch during convergence replay) remain `None`.
pub(crate) fn classify_process_message_rejection<StorageError>(
    error: &ProcessMessageError<StorageError>,
    content_type: ContentType,
) -> Option<ProposalRejectionCategory> {
    if is_parent_dependent_process_message_error(error, content_type) {
        return None;
    }
    match (content_type, error) {
        (
            ContentType::Proposal | ContentType::Commit,
            ProcessMessageError::UnsupportedProposalType,
        ) => Some(ProposalRejectionCategory::UnsupportedProposal),
        (
            ContentType::Proposal | ContentType::Commit,
            ProcessMessageError::IncompatibleWireFormat | ProcessMessageError::MalformedSafeAad,
        ) => Some(ProposalRejectionCategory::InvalidEncoding),
        (
            ContentType::Proposal | ContentType::Commit,
            ProcessMessageError::UnauthorizedExternalApplicationMessage,
        ) => Some(ProposalRejectionCategory::InvalidSignature),
        (
            ContentType::Proposal | ContentType::Commit,
            ProcessMessageError::UnauthorizedExternalCommitMessage,
        ) => Some(ProposalRejectionCategory::AuthorizationFailed),
        (ContentType::Proposal, ProcessMessageError::ValidationError(validation)) => {
            match validation {
                ValidationError::WrongEpoch
                | ValidationError::NoPastEpochData
                | ValidationError::LibraryError(_)
                | ValidationError::KeyPackageVerifyError(KeyPackageVerifyError::LibraryError(_))
                | ValidationError::ExternalCommitValidation(
                    ExternalCommitValidationError::LibraryError(_),
                ) => None,
                ValidationError::UnableToDecrypt(decryption)
                    if !is_deterministic_decryption_rejection(decryption) =>
                {
                    None
                }
                ValidationError::MissingMembershipTag
                | ValidationError::InvalidSignature
                | ValidationError::UnauthorizedExternalSender
                | ValidationError::NoExternalSendersExtension
                | ValidationError::InvalidLeafNodeSignature
                | ValidationError::InvalidSenderType => {
                    Some(ProposalRejectionCategory::InvalidSignature)
                }
                _ => Some(ProposalRejectionCategory::InvalidEncoding),
            }
        }
        (ContentType::Commit, ProcessMessageError::ValidationError(validation)) => {
            match validation {
                // Keep parent-dependent, epoch-skew, and library failures
                // unclassified here so candidate-branch replay can still try
                // rival parents before dropping a Commit.
                ValidationError::WrongEpoch
                | ValidationError::NoPastEpochData
                | ValidationError::LibraryError(_)
                | ValidationError::UnknownMember
                | ValidationError::InvalidMembershipTag
                | ValidationError::InvalidSignature
                | ValidationError::UnableToDecrypt(_)
                | ValidationError::UpdatePathError(_)
                | ValidationError::KeyPackageVerifyError(KeyPackageVerifyError::LibraryError(_))
                | ValidationError::ExternalCommitValidation(
                    ExternalCommitValidationError::LibraryError(_),
                ) => None,
                ValidationError::MissingMembershipTag
                | ValidationError::NonMemberApplicationMessage
                | ValidationError::UnauthorizedExternalSender
                | ValidationError::NoExternalSendersExtension
                | ValidationError::InvalidLeafNodeSignature
                | ValidationError::InvalidSenderType => {
                    Some(ProposalRejectionCategory::InvalidSignature)
                }
                ValidationError::WrongGroupId
                | ValidationError::NotACommit
                | ValidationError::NotAnExternalAddProposal
                | ValidationError::NoPath
                | ValidationError::UnencryptedApplicationMessage
                | ValidationError::MissingConfirmationTag
                | ValidationError::WrongWireFormat
                | ValidationError::KeyPackageVerifyError(_)
                | ValidationError::InvalidLeafNodeSourceType
                | ValidationError::CommitterIncludedOwnUpdate
                | ValidationError::InvalidAddProposalCiphersuite
                | ValidationError::ExternalCommitValidation(_)
                | ValidationError::InvalidExtension(_) => {
                    Some(ProposalRejectionCategory::InvalidEncoding)
                }
            }
        }
        (
            ContentType::Commit,
            ProcessMessageError::InvalidCommit(StageCommitError::ProposalValidationError(
                validation,
            )),
        ) => match validation {
            ProposalValidationError::LibraryError(_)
            | ProposalValidationError::Psk(PskError::LibraryError(_) | PskError::Storage) => None,
            ProposalValidationError::InsufficientCapabilities
            | ProposalValidationError::UnsupportedProposalType => {
                Some(ProposalRejectionCategory::UnsupportedProposal)
            }
            ProposalValidationError::UnknownMember
            | ProposalValidationError::UpdateFromNonMember => {
                Some(ProposalRejectionCategory::InvalidSignature)
            }
            _ => Some(ProposalRejectionCategory::InvalidEncoding),
        },
        (
            ContentType::Commit,
            ProcessMessageError::InvalidCommit(
                StageCommitError::SenderTypeExternal
                | StageCommitError::SenderTypeNewMemberProposal,
            ),
        ) => Some(ProposalRejectionCategory::InvalidSignature),
        (
            ContentType::Commit,
            ProcessMessageError::InvalidCommit(StageCommitError::ExternalCommitValidation(error)),
        ) if !matches!(error, ExternalCommitValidationError::LibraryError(_)) => {
            Some(ProposalRejectionCategory::InvalidEncoding)
        }
        (
            ContentType::Commit,
            ProcessMessageError::InvalidCommit(
                StageCommitError::AppDataUpdateValidationError(_)
                | StageCommitError::ApplyAppDataUpdateError(_)
                | StageCommitError::GroupContextExtensionsProposalValidationError(_)
                | StageCommitError::LeafNodeValidation(_)
                | StageCommitError::WrongPlaintextContentType
                | StageCommitError::ConfirmationTagMissing
                | StageCommitError::AttemptedSelfRemoval
                | StageCommitError::InconsistentSenderIndex
                | StageCommitError::TooManyNewMembers
                | StageCommitError::DuplicatePskId(_),
            ),
        ) => Some(ProposalRejectionCategory::InvalidEncoding),
        _ => None,
    }
}

/// Classify deterministic OpenMLS `process_message` rejections on the direct
/// ingest seam across `Application`, `Proposal`, and `Commit` (mdk#4011).
///
/// Direct ingest runs only after convergence routing, `TooDistantInThePast`,
/// `WrongEpoch`, `UseAfterEviction`, and `is_parent_dependent_process_message_error`
/// have already claimed their cases. Local/storage/library faults and epoch-skew
/// errors stay `None` so callers never terminalize transient failures.
pub(crate) fn classify_direct_process_message_rejection<StorageError>(
    error: &ProcessMessageError<StorageError>,
    content_type: ContentType,
) -> Option<DirectProcessMessageRejection> {
    if let Some(category) = classify_process_message_rejection(error, content_type) {
        return Some(DirectProcessMessageRejection::ProposalOrCommit(category));
    }
    match (content_type, error) {
        (
            ContentType::Application,
            ProcessMessageError::IncompatibleWireFormat
            | ProcessMessageError::MalformedSafeAad
            | ProcessMessageError::UnsupportedProposalType,
        ) => Some(DirectProcessMessageRejection::Application(
            InputRejectionCategory::InvalidEncoding,
        )),
        (
            ContentType::Application,
            ProcessMessageError::UnauthorizedExternalApplicationMessage
            | ProcessMessageError::UnauthorizedExternalCommitMessage,
        ) => Some(DirectProcessMessageRejection::Application(
            InputRejectionCategory::InvalidSignature,
        )),
        (ContentType::Application, ProcessMessageError::ValidationError(validation)) => {
            match validation {
                ValidationError::WrongEpoch
                | ValidationError::NoPastEpochData
                | ValidationError::LibraryError(_)
                | ValidationError::KeyPackageVerifyError(KeyPackageVerifyError::LibraryError(_))
                | ValidationError::ExternalCommitValidation(
                    ExternalCommitValidationError::LibraryError(_),
                ) => None,
                ValidationError::UnableToDecrypt(decryption)
                    if !is_deterministic_decryption_rejection(decryption) =>
                {
                    None
                }
                ValidationError::UnknownMember
                | ValidationError::MissingMembershipTag
                | ValidationError::InvalidMembershipTag
                | ValidationError::InvalidSignature
                | ValidationError::NonMemberApplicationMessage
                | ValidationError::UnauthorizedExternalSender
                | ValidationError::NoExternalSendersExtension
                | ValidationError::InvalidLeafNodeSignature
                | ValidationError::InvalidSenderType => {
                    Some(DirectProcessMessageRejection::Application(
                        InputRejectionCategory::InvalidSignature,
                    ))
                }
                _ => Some(DirectProcessMessageRejection::Application(
                    InputRejectionCategory::InvalidEncoding,
                )),
            }
        }
        // Any Commit reaching direct `process_message` already bypassed
        // convergence admission (non-admissible past or below-copy-history
        // commit), so remaining deterministic validation/staging errors can
        // never succeed on retry.
        (ContentType::Commit, ProcessMessageError::ValidationError(validation)) => match validation
        {
            ValidationError::UnknownMember
            | ValidationError::InvalidMembershipTag
            | ValidationError::InvalidSignature => {
                Some(DirectProcessMessageRejection::ProposalOrCommit(
                    ProposalRejectionCategory::InvalidSignature,
                ))
            }
            ValidationError::UnableToDecrypt(decryption)
                if is_deterministic_decryption_rejection(decryption) =>
            {
                Some(DirectProcessMessageRejection::ProposalOrCommit(
                    ProposalRejectionCategory::InvalidEncoding,
                ))
            }
            ValidationError::UpdatePathError(_) => {
                Some(DirectProcessMessageRejection::ProposalOrCommit(
                    ProposalRejectionCategory::InvalidEncoding,
                ))
            }
            _ => None,
        },
        (ContentType::Commit, ProcessMessageError::InvalidCommit(stage)) => match stage {
            StageCommitError::PathLeafNodeVerificationFailure
            | StageCommitError::RequiredPathNotFound
            | StageCommitError::ConfirmationTagMismatch
            | StageCommitError::VerifiedUpdatePathError(_) => {
                Some(DirectProcessMessageRejection::ProposalOrCommit(
                    ProposalRejectionCategory::InvalidEncoding,
                ))
            }
            StageCommitError::UpdatePathError(error)
                if !matches!(error, ApplyUpdatePathError::LibraryError(_)) =>
            {
                Some(DirectProcessMessageRejection::ProposalOrCommit(
                    ProposalRejectionCategory::InvalidEncoding,
                ))
            }
            _ => None,
        },
        _ => None,
    }
}

/// Authorize one authenticated proposal against its source-epoch group state.
///
/// This is shared by direct ingest, convergence replay, delayed SelfRemove
/// replay, and staged-Commit validation. OpenMLS has already authenticated the
/// sender and parsed the proposal before this function runs; this layer owns
/// Marmot roles, component semantics, profile rules, and capability checks.
pub(crate) fn authorize_standalone_proposal(
    mls_group: &MlsGroup,
    proposal: &QueuedProposal,
) -> Result<(), StandaloneProposalRejection> {
    authorize_proposal(mls_group, proposal, None)
}

/// `commit` is `None` when admitting a proposal on its own, and the class of
/// the Commit when re-authorizing the proposals that Commit carries. A
/// Commit's AppDataUpdate batch and its resulting state are validated as a
/// whole elsewhere, so the checks that need only the proposal and its source
/// state run here for standalone proposals alone.
fn authorize_proposal(
    mls_group: &MlsGroup,
    proposal: &QueuedProposal,
    commit: Option<crate::commit_class::CommitClass>,
) -> Result<(), StandaloneProposalRejection> {
    let standalone = commit.is_none();
    let Sender::Member(sender_index) = proposal.sender() else {
        return Err(StandaloneProposalRejection::authorization(
            "proposal_sender_not_member",
        ));
    };
    let Some(sender_member) = mls_group.member_at(*sender_index) else {
        return Err(StandaloneProposalRejection::authorization(
            "proposal_sender_not_current_member",
        ));
    };
    let sender_id = crate::identity::validated_member_id(&sender_member.credential)
        .map_err(|_| StandaloneProposalRejection::invalid("proposal_sender_identity_invalid"))?;
    let profile = crate::account_identity_proof::protocol_profile_of_group(mls_group)
        .map_err(|_| StandaloneProposalRejection::invalid("proposal_group_profile_invalid"))?;
    let admins = admins_of_group(mls_group)
        .map_err(|_| StandaloneProposalRejection::invalid("proposal_admin_policy_invalid"))?;
    let sender_pubkey = admin_pubkey_from_member_id(&sender_id)
        .map_err(|_| StandaloneProposalRejection::invalid("proposal_sender_identity_invalid"))?;
    let sender_is_admin = admins.iter().any(|admin| admin == &sender_pubkey);

    match proposal.proposal() {
        Proposal::SelfRemove => {
            if sender_is_admin {
                return Err(StandaloneProposalRejection::invalid_self_remove(
                    "self_remove_sender_is_active_admin",
                ));
            }
        }
        Proposal::AppDataUpdate(update) => {
            if !sender_is_admin {
                return Err(StandaloneProposalRejection::authorization(
                    "app_data_update_sender_not_admin",
                ));
            }
            if update.component_id() == GROUP_REINIT_COMPONENT_ID {
                return Err(StandaloneProposalRejection::authorization(
                    "group_reinit_component_immutable",
                ));
            }
            // `0x8014` and an unrequired `0x8011` are opaque GroupContext
            // state; `0x8009`, like a required `0x8011`, is LeafNode-only.
            if update.component_id() == ACCOUNT_IDENTITY_PROOF_COMPONENT_ID
                || (update.component_id() == ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID
                    && required_app_components_of_group(mls_group)
                        .map_err(|_| {
                            StandaloneProposalRejection::invalid("proposal_group_state_invalid")
                        })?
                        .contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID))
            {
                return Err(StandaloneProposalRejection::invalid(
                    "app_data_update_leaf_only_account_proof",
                ));
            }
            if update.component_id() == GROUP_LIFECYCLE_COMPONENT_ID
                && proposal.proposal_or_ref_type() == ProposalOrRefType::Reference
            {
                return Err(StandaloneProposalRejection::invalid(
                    "group_lifecycle_update_must_be_inline",
                ));
            }
            if standalone {
                validate_standalone_app_data_update(update).map_err(|_| {
                    StandaloneProposalRejection::invalid("app_data_update_payload_invalid")
                })?;
                // The required list this update proposes, when it sets one.
                let proposed_required = match update.operation() {
                    AppDataUpdateOperation::Update(data)
                        if update.component_id() == APP_COMPONENTS_COMPONENT_ID =>
                    {
                        Some(AppComponentSet::from(
                            decode_components_list(data.as_slice()).map_err(|_| {
                                StandaloneProposalRejection::invalid(
                                    "app_data_update_payload_invalid",
                                )
                            })?,
                        ))
                    }
                    _ => None,
                };
                let required_before =
                    required_app_components_of_group(mls_group).map_err(|_| {
                        StandaloneProposalRejection::invalid("proposal_group_state_invalid")
                    })?;
                let reinit_required_before = required_before.contains(GROUP_REINIT_COMPONENT_ID);
                if proposed_required.as_ref().is_some_and(|ids| {
                    ids.contains(GROUP_REINIT_COMPONENT_ID) != reinit_required_before
                }) {
                    return Err(StandaloneProposalRejection::authorization(
                        "group_reinit_component_immutable",
                    ));
                }
                if profile == ProtocolProfile::Current
                    && proposed_required.as_ref().is_some_and(|ids| {
                        !ids.contains(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
                            && !ids.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                    })
                {
                    return Err(StandaloneProposalRejection::invalid(
                        "app_components_missing_account_identity_proof",
                    ));
                }
                if required_before.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                    && proposed_required
                        .as_ref()
                        .is_some_and(|ids| !ids.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID))
                {
                    return Err(StandaloneProposalRejection::authorization(
                        "app_components_unrequire_account_identity_proof_v3",
                    ));
                }
                // device-tag-v1.md, "Registry": no group requires a
                // never-required LeafNode component, and neither does a
                // proposal.
                if proposed_required.as_ref().is_some_and(|ids| {
                    NEVER_REQUIRED_APP_COMPONENTS
                        .iter()
                        .any(|component_id| ids.contains(*component_id))
                }) {
                    return Err(StandaloneProposalRejection::invalid(
                        "app_components_require_never_required_component",
                    ));
                }
                // admin-policy-v1.md: 0x8003 is mandatory in every Marmot
                // group and cannot be dropped from 0x0001 in either profile.
                if proposed_required
                    .as_ref()
                    .is_some_and(|ids| !ids.contains(GROUP_ADMIN_POLICY_COMPONENT_ID))
                {
                    return Err(StandaloneProposalRejection::invalid(
                        "app_components_unrequire_admin_policy",
                    ));
                }
                // group-lifecycle-v1.md: once 0x800c is required, no proposal
                // may drop it from 0x0001 in either profile.
                if proposed_required
                    .as_ref()
                    .is_some_and(|ids| !ids.contains(GROUP_LIFECYCLE_COMPONENT_ID))
                    && required_app_components_of_group(mls_group)
                        .map_err(|_| {
                            StandaloneProposalRejection::invalid("proposal_group_state_invalid")
                        })?
                        .contains(GROUP_LIFECYCLE_COMPONENT_ID)
                {
                    return Err(StandaloneProposalRejection::invalid(
                        "app_components_unrequire_group_lifecycle",
                    ));
                }
                // account-devices-v1.md, "Data": no AppDataUpdate targets the
                // component once its source state requires it. "Removal": no
                // proposal drops it from the required list either.
                let unrequires = proposed_required
                    .as_ref()
                    .is_some_and(|ids| !ids.contains(ACCOUNT_DEVICES_COMPONENT_ID));
                if (update.component_id() == ACCOUNT_DEVICES_COMPONENT_ID || unrequires)
                    && group_requires_account_devices(mls_group).map_err(|_| {
                        StandaloneProposalRejection::invalid("proposal_group_state_invalid")
                    })?
                {
                    return Err(StandaloneProposalRejection::invalid(if unrequires {
                        "app_components_unrequire_account_devices"
                    } else {
                        "account_devices_app_data_update"
                    }));
                }
                // device-roster: a group requires the roster from creation or
                // never, and a roster update applies to the source state.
                let roster_required = group_requires_device_roster(mls_group).map_err(|_| {
                    StandaloneProposalRejection::invalid("proposal_group_state_invalid")
                })?;
                if proposed_required
                    .as_ref()
                    .is_some_and(|ids| ids.contains(DEVICE_ROSTER_COMPONENT_ID) != roster_required)
                {
                    return Err(StandaloneProposalRejection::invalid(
                        "app_components_change_device_roster_requirement",
                    ));
                }
                if update.component_id() == DEVICE_ROSTER_COMPONENT_ID {
                    // device-roster-v1.md, "Removal": a device group keeps
                    // its roster, so no Commit can carry this removal.
                    if roster_required
                        && matches!(update.operation(), AppDataUpdateOperation::Remove)
                    {
                        return Err(StandaloneProposalRejection::invalid("device_roster_remove"));
                    }
                    resolved_app_data_update(
                        roster_required,
                        app_component_bytes(mls_group, DEVICE_ROSTER_COMPONENT_ID),
                        update,
                    )
                    .map_err(|_| {
                        StandaloneProposalRejection::invalid("device_roster_update_invalid")
                    })?;
                    crate::roster_key_binding::validate_standalone_update(mls_group, update)
                        .map_err(|_| {
                            StandaloneProposalRejection::invalid("device_roster_key_binding")
                        })?;
                }
            }
        }
        Proposal::GroupContextExtensions(update) => {
            if !sender_is_admin {
                return Err(StandaloneProposalRejection::authorization(
                    "group_context_extensions_sender_not_admin",
                ));
            }
            let current_required = required_app_components_of_group(mls_group).map_err(|_| {
                StandaloneProposalRejection::invalid("proposal_group_state_invalid")
            })?;
            let proposed_required_any = optional_required_app_components_of_extensions(
                update.extensions(),
                "proposed group state",
            )
            .map_err(|_| {
                StandaloneProposalRejection::invalid(
                    "group_context_extensions_app_components_invalid",
                )
            })?;
            if profile == ProtocolProfile::Current
                && !proposed_required_any.contains(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
                && !proposed_required_any.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
            {
                return Err(StandaloneProposalRejection::invalid(
                    "group_context_extensions_current_profile_invalid",
                ));
            }
            if current_required.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                && !proposed_required_any.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
            {
                return Err(StandaloneProposalRejection::authorization(
                    "group_context_extensions_unrequire_account_identity_proof_v3",
                ));
            }
            let proposed_required =
                validate_group_context_extension_proposal(mls_group, profile, update.extensions())?;
            if standalone {
                let current_dict = mls_group
                    .extensions()
                    .app_data_dictionary()
                    .map(|ext| ext.dictionary());
                let proposed_dict = update
                    .extensions()
                    .app_data_dictionary()
                    .map(|ext| ext.dictionary());
                if current_dict.is_some() && proposed_dict.is_none() {
                    return Err(StandaloneProposalRejection::invalid(
                        "group_context_extensions_drops_app_data_dictionary",
                    ));
                }
                if current_dict.is_some_and(|dict| dict.contains(&GROUP_ADMIN_POLICY_COMPONENT_ID))
                    && !proposed_dict
                        .is_some_and(|dict| dict.contains(&GROUP_ADMIN_POLICY_COMPONENT_ID))
                {
                    return Err(StandaloneProposalRejection::invalid(
                        "group_context_extensions_drops_admin_policy",
                    ));
                }
                if current_dict.is_some_and(|dict| dict.contains(&GROUP_LIFECYCLE_COMPONENT_ID))
                    && !proposed_dict
                        .is_some_and(|dict| dict.contains(&GROUP_LIFECYCLE_COMPONENT_ID))
                {
                    return Err(StandaloneProposalRejection::invalid(
                        "group_context_extensions_drops_group_lifecycle",
                    ));
                }
                if (current_required.contains(GROUP_ADMIN_POLICY_COMPONENT_ID)
                    || proposed_dict
                        .is_some_and(|dict| dict.contains(&APP_COMPONENTS_COMPONENT_ID)))
                    && !proposed_required_any.contains(GROUP_ADMIN_POLICY_COMPONENT_ID)
                {
                    return Err(StandaloneProposalRejection::invalid(
                        "group_context_extensions_unrequire_admin_policy",
                    ));
                }
                if current_required.contains(GROUP_LIFECYCLE_COMPONENT_ID)
                    && !proposed_required_any.contains(GROUP_LIFECYCLE_COMPONENT_ID)
                {
                    return Err(StandaloneProposalRejection::invalid(
                        "group_context_extensions_unrequire_group_lifecycle",
                    ));
                }
                if current_dict.and_then(|d| d.get(&GROUP_REINIT_COMPONENT_ID))
                    != proposed_dict.and_then(|d| d.get(&GROUP_REINIT_COMPONENT_ID))
                    || current_required.contains(GROUP_REINIT_COMPONENT_ID)
                        != proposed_required_any.contains(GROUP_REINIT_COMPONENT_ID)
                {
                    return Err(StandaloneProposalRejection::authorization(
                        "group_reinit_component_immutable",
                    ));
                }
            }
            if standalone
                && profile == ProtocolProfile::Current
                && proposed_required.contains(DEVICE_ROSTER_COMPONENT_ID)
                    != group_requires_device_roster(mls_group).map_err(|_| {
                        StandaloneProposalRejection::invalid("proposal_group_state_invalid")
                    })?
            {
                return Err(StandaloneProposalRejection::invalid(
                    "group_context_extensions_change_device_roster_requirement",
                ));
            }
            // account-devices-v1.md, "Removal": a group that requires the
            // component keeps requiring it.
            if standalone
                && !proposed_required.contains(ACCOUNT_DEVICES_COMPONENT_ID)
                && group_requires_account_devices(mls_group).map_err(|_| {
                    StandaloneProposalRejection::invalid("proposal_group_state_invalid")
                })?
            {
                return Err(StandaloneProposalRejection::invalid(
                    "group_context_extensions_unrequire_account_devices",
                ));
            }
        }
        Proposal::Add(add) => {
            if add
                .key_package()
                .extensions()
                .app_data_dictionary()
                .is_some_and(|d| d.dictionary().contains(&GROUP_REINIT_COMPONENT_ID))
                || leaf_has_reinit_proof(add.key_package().leaf_node())
            {
                return Err(StandaloneProposalRejection::invalid(
                    "add_carries_reinit_component",
                ));
            }
            if !sender_is_admin && commit != Some(crate::commit_class::CommitClass::SameAccount) {
                return Err(StandaloneProposalRejection::authorization(
                    "membership_proposal_sender_not_admin",
                ));
            }
            validate_membership_proposal(mls_group, proposal)?;
        }
        Proposal::Remove(_) => {
            // account-devices-v1.md, "Authorization": in a same-account
            // Commit every proposal is the committer's own by-value Add or
            // Remove of its account's leaves, which needs no admin. Such
            // operations have no standalone authority.
            if !sender_is_admin && commit != Some(crate::commit_class::CommitClass::SameAccount) {
                return Err(StandaloneProposalRejection::authorization(
                    "membership_proposal_sender_not_admin",
                ));
            }
            validate_membership_proposal(mls_group, proposal)?;
        }
        Proposal::Update(update) => {
            if leaf_has_reinit_proof(update.leaf_node()) {
                return Err(StandaloneProposalRejection::invalid(
                    "update_leaf_carries_reinit_proof",
                ));
            }
            // The current profile's only non-admin standalone proposal is
            // SelfRemove. Deployed legacy groups retain the ordinary MLS
            // member self-update proposal flow.
            if profile == ProtocolProfile::Current && !sender_is_admin {
                return Err(StandaloneProposalRejection::authorization(
                    "update_proposal_sender_not_admin",
                ));
            }
            validate_membership_proposal(mls_group, proposal)?;
            if standalone {
                crate::roster_key_binding::validate_standalone_leaf_update(
                    mls_group,
                    *sender_index,
                    update.leaf_node(),
                )
                .map_err(|_| StandaloneProposalRejection::invalid("device_roster_key_binding"))?;
            }
        }
        Proposal::ReInit(_) => {
            if standalone || proposal.proposal_or_ref_type() != ProposalOrRefType::Proposal {
                return Err(StandaloneProposalRejection::authorization(
                    "reinit_proposal_must_be_inline_commit",
                ));
            }
            if !sender_is_admin {
                return Err(StandaloneProposalRejection::authorization(
                    "reinit_sender_not_admin",
                ));
            }
            let is_device_group = group_requires_device_roster(mls_group).map_err(|_| {
                StandaloneProposalRejection::invalid("proposal_group_state_invalid")
            })?;
            if is_device_group {
                return Err(StandaloneProposalRejection::authorization(
                    "reinit_disallowed_on_device_group",
                ));
            }
        }
        Proposal::AppEphemeral(ephemeral) => {
            if ephemeral.component_id() == GROUP_REINIT_COMPONENT_ID {
                if group_requires_device_roster(mls_group).unwrap_or(false) {
                    return Err(StandaloneProposalRejection::authorization(
                        "reinit_disallowed_on_device_group",
                    ));
                }
                return Err(StandaloneProposalRejection::invalid(
                    "app_ephemeral_carries_reinit_component",
                ));
            }
            if ephemeral.component_id() == NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID {
                return Err(StandaloneProposalRejection::invalid(
                    "app_ephemeral_carries_welcome_wrap_key",
                ));
            }
            if CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS.contains(&ephemeral.component_id()) {
                return Err(StandaloneProposalRejection::invalid(
                    "app_ephemeral_carries_leaf_only_account_proof",
                ));
            }
            return Err(StandaloneProposalRejection::unsupported(
                "standalone_proposal_type_unsupported",
            ));
        }
        Proposal::PreSharedKey(_) | Proposal::ExternalInit(_) | Proposal::Custom(_) => {
            return Err(StandaloneProposalRejection::unsupported(
                "standalone_proposal_type_unsupported",
            ));
        }
    }

    Ok(())
}

/// Re-run proposal-sender authorization for every proposal carried by a
/// staged Commit of class `class`. By-reference proposals keep their original
/// authenticated sender; by-value proposals are attributed to the committer by
/// MLS.
pub(crate) fn authorize_staged_commit_proposals(
    mls_group: &MlsGroup,
    staged: &StagedCommit,
    class: crate::commit_class::CommitClass,
) -> Result<(), StandaloneProposalRejection> {
    let mut proposal_count = 0usize;
    let mut reinit_proposal = None;
    for proposal in staged.queued_proposals() {
        proposal_count += 1;
        authorize_proposal(mls_group, proposal, Some(class))?;
        if let Proposal::ReInit(reinit) = proposal.proposal() {
            reinit_proposal = Some(reinit.as_ref());
        }
    }
    if staged
        .update_path_leaf_node()
        .is_some_and(leaf_has_reinit_proof)
    {
        return Err(StandaloneProposalRejection::invalid(
            "commit_path_carries_reinit_leaf_proof",
        ));
    }
    if let Some(reinit) = reinit_proposal {
        if proposal_count != 1 || staged.update_path_leaf_node().is_some() {
            return Err(StandaloneProposalRejection::authorization(
                "reinit_commit_must_be_sole_without_path",
            ));
        }
        crate::reinit::validate_reinit_proposal_against_parent(mls_group, reinit).map_err(
            |err| match err {
                EngineError::Serialize(_) => {
                    StandaloneProposalRejection::invalid("reinit_proposal_invalid_encoding")
                }
                _ => StandaloneProposalRejection::authorization("reinit_proposal_unauthorized"),
            },
        )?;
    }
    validate_app_data_update_batch_checked(
        mls_group,
        staged.queued_proposals().filter_map(|proposal| {
            if let Proposal::AppDataUpdate(update) = proposal.proposal() {
                Some(update.as_ref())
            } else {
                None
            }
        }),
    )
    .map_err(|err| match err {
        AppDataUpdateBatchError::Authorization(reason)
        | AppDataUpdateBatchError::ReInitAuthorization(reason) => {
            StandaloneProposalRejection::authorization(reason)
        }
        AppDataUpdateBatchError::Invalid(_) => {
            StandaloneProposalRejection::invalid("app_data_update_payload_invalid")
        }
    })?;
    Ok(())
}

fn validate_membership_proposal(
    mls_group: &MlsGroup,
    proposal: &QueuedProposal,
) -> Result<(), StandaloneProposalRejection> {
    if let Proposal::Remove(remove) = proposal.proposal()
        && mls_group.member_at(remove.removed()).is_none()
    {
        return Err(StandaloneProposalRejection::invalid(
            "remove_target_not_current_member",
        ));
    }
    crate::account_identity_proof::validate_standalone_proposal_account_identity_proof(
        proposal,
        mls_group,
        mls_group.ciphersuite(),
    )
    .map_err(|_| StandaloneProposalRejection::invalid("proposal_account_proof_invalid"))
}

/// Validate a GroupContextExtensions proposal's state against the current
/// leaves and return the component ids it requires (none on the legacy
/// profile, which has no required-component list to check).
fn validate_group_context_extension_proposal(
    mls_group: &MlsGroup,
    profile: ProtocolProfile,
    extensions: &Extensions<GroupContext>,
) -> Result<AppComponentSet, StandaloneProposalRejection> {
    reject_never_required_extensions_in_group_context(extensions, "proposed group state").map_err(
        |_| {
            StandaloneProposalRejection::invalid(
                "group_context_extensions_require_never_required_extension",
            )
        },
    )?;
    let required_components = if profile == ProtocolProfile::Current {
        validate_current_profile_group_context(extensions, "proposed group state").map_err(
            |_| {
                StandaloneProposalRejection::invalid(
                    "group_context_extensions_current_profile_invalid",
                )
            },
        )?
    } else {
        let legacy_required =
            optional_required_app_components_of_extensions(extensions, "proposed group state")
                .map_err(|_| {
                    StandaloneProposalRejection::invalid(
                        "group_context_extensions_app_components_invalid",
                    )
                })?;
        reject_never_required_app_components(&legacy_required, "proposed group state").map_err(
            |_| {
                StandaloneProposalRejection::invalid(
                    "app_components_require_never_required_component",
                )
            },
        )?;
        AppComponentSet::default()
    };
    let leaves = group_tree_leaves(mls_group)
        .map(|(_, leaf)| leaf)
        .collect::<Vec<_>>();
    validate_resulting_leaf_capabilities(leaves.iter().copied(), extensions, &required_components)
        .map_err(|_| {
            StandaloneProposalRejection::unsupported(
                "group_context_extensions_not_supported_by_all_members",
            )
        })?;
    if profile == ProtocolProfile::Current {
        validate_resulting_leaf_account_proofs(
            leaves.iter().copied(),
            mls_group.ciphersuite(),
            extensions,
            "proposed group state",
        )
        .map_err(|_| {
            StandaloneProposalRejection::invalid(
                "group_context_extensions_leaf_account_proof_missing",
            )
        })?;
    }
    // A roster the proposed state requires must be valid now, as every other
    // known component's bytes must; unknown data elsewhere stays opaque.
    validate_device_roster_state(extensions, &required_components, leaves).map_err(|_| {
        StandaloneProposalRejection::invalid("group_context_extensions_device_roster_invalid")
    })?;
    Ok(required_components)
}

pub(crate) fn credential_account_pubkey(cred: openmls::prelude::Credential) -> Option<[u8; 32]> {
    let basic = BasicCredential::try_from(cred).ok()?;
    <[u8; 32]>::try_from(basic.identity()).ok()
}

/// Enforce the admin-policy resulting-epoch invariant
/// (spec/app-components/admin-policy-v1.md): in the resulting epoch every admin
/// key MUST correspond to an account with at least one member leaf. A commit
/// that removes an account's last member leaf without dropping that account from
/// `admins` (or otherwise leaves an admin with no leaf) is invalid.
///
/// Validated PRE-merge from the staged commit's resulting GroupContext and its
/// membership changes: a post-merge rejection would be too late even though the
/// storage provider now wraps `merge_staged_commit` in a backend transaction.
pub(crate) fn validate_admin_leaf_coupling_for_staged_commit(
    mls_group: &MlsGroup,
    group_id: &GroupId,
    staged: &StagedCommit,
) -> Result<(), EngineError> {
    // Resulting admins come from the staged (provisional) app_data_dictionary, so
    // an admin-policy update in this same commit is already reflected. When the
    // staged GroupContext carries no admin-policy bytes, the resulting epoch's
    // admin set is the prior epoch's set carried forward
    // (admin-policy-v1.md "Validation"), so evaluate against the current
    // group's admin set instead of skipping the check.
    let staged_admin_bytes = staged
        .group_context()
        .extensions()
        .app_data_dictionary()
        .and_then(|dict| dict.dictionary().get(&GROUP_ADMIN_POLICY_COMPONENT_ID));
    let resulting_admins = match staged_admin_bytes {
        Some(admin_bytes) => decode_admin_policy(admin_bytes)?,
        None => admins_of_group(mls_group)?,
    };
    // An empty carried-forward set means the current epoch has no admin-policy
    // state at all (component bytes cannot encode an empty list), so there is
    // no admin key to orphan and the check is vacuously satisfied. This is not
    // a bypass for admin-less groups: every commit shape that can remove
    // ANOTHER member's leaf requires an authenticated admin sender
    // (`require_admin_for_staged_commit`, enforced before this check on the
    // send, ingest, and convergence-replay paths), which fail-closes when the
    // admin set is empty; the leaf-removing shapes a non-admin may commit are
    // SelfRemove-only and same-account (`crate::commit_class`), which remove
    // only the committer's own account's leaves, so neither can de-leaf
    // another member.
    if resulting_admins.is_empty() {
        return Ok(());
    }

    // Leaves this commit removes: by-reference Remove proposals plus SelfRemove.
    let mut removed_leaves: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for remove in staged.remove_proposals() {
        removed_leaves.insert(remove.remove_proposal().removed().u32());
    }
    for queued in staged.queued_proposals() {
        if matches!(queued.proposal(), Proposal::SelfRemove)
            && let Sender::Member(leaf) = queued.sender()
        {
            removed_leaves.insert(leaf.u32());
        }
    }

    // Resulting member accounts: an account remains a member if ANY of its leaves
    // survives (multi-device), so collect surviving current leaves plus added
    // leaves by account.
    let mut accounts: BTreeSet<[u8; 32]> = BTreeSet::new();
    for member in mls_group.members() {
        if removed_leaves.contains(&member.index.u32()) {
            continue;
        }
        if let Some(pk) = credential_account_pubkey(member.credential) {
            accounts.insert(pk);
        }
    }
    for add in staged.add_proposals() {
        if let Some(pk) = credential_account_pubkey(
            add.add_proposal()
                .key_package()
                .leaf_node()
                .credential()
                .clone(),
        ) {
            accounts.insert(pk);
        }
    }

    if let Some(orphaned) = resulting_admins
        .iter()
        .find(|admin| !accounts.contains(*admin))
    {
        return Err(EngineError::UnknownMember {
            group_id: group_id.clone(),
            member: MemberId::new(orphaned.to_vec()),
        });
    }
    Ok(())
}

/// Reject (pre-merge) a commit whose resulting GroupContext strips or rewrites
/// Marmot component state outside the validated `AppDataUpdate` channel.
///
/// OpenMLS's draft-08 guard only validates the resulting dictionary against a
/// commit's `AppDataUpdate` proposals and returns early when there are none,
/// and the engine's component validators ([`validate_app_component_update`] /
/// [`validate_app_component_remove`]) likewise only run for `AppDataUpdate`
/// operations — so a `GroupContextExtensions`-only commit could otherwise
/// replace the extensions with a set that drops the `app_data_dictionary`
/// (making the group admin-less and freezing every admin-gated operation), or
/// keep every entry present while rewriting its bytes (swapping the admin set,
/// or corrupting profile/routing/retention state with bytes that never passed
/// the component validators).
///
/// Enforced rules, in order:
/// 1. the `app_data_dictionary` extension itself may never be dropped;
/// 2. the engine-owned `app_components` entry and the state entry of every
///    component in the resulting epoch's required set may never be dropped;
///    one Commit may atomically unrequire and remove an optional component;
/// 3. every dictionary entry that changes relative to the current epoch —
///    added, rewritten, or removed — must match one of this commit's own
///    `AppDataUpdate` operations, whose payloads passed the component
///    validators before the commit was staged.
pub(crate) fn validate_app_component_integrity_for_staged_commit(
    mls_group: &MlsGroup,
    _group_id: &GroupId,
    staged: &StagedCommit,
) -> Result<(), EngineError> {
    let current = mls_group.extensions().app_data_dictionary();
    let resulting = staged.group_context().extensions().app_data_dictionary();
    if current.is_some() && resulting.is_none() {
        return Err(EngineError::Other(
            "commit is invalid: resulting GroupContext drops the app_data_dictionary".into(),
        ));
    }
    let current = current.map(|ext| ext.dictionary());
    let resulting = resulting.map(|ext| ext.dictionary());

    // Protect the RESULTING required set. This deliberately permits one
    // authorized Commit to atomically unrequire and remove an optional
    // component, while still rejecting a required entry that disappears.
    let is_current = crate::account_identity_proof::protocol_profile_of_group(mls_group)?
        == ProtocolProfile::Current;
    let mut protected = if resulting
        .and_then(|dictionary| dictionary.get(&APP_COMPONENTS_COMPONENT_ID))
        .is_some()
    {
        required_app_components_of_extensions(
            staged.group_context().extensions(),
            "resulting GroupContext",
        )?
        .ids
    } else if is_current {
        return Err(EngineError::Other(
            "commit is invalid: resulting GroupContext drops current-profile app_components".into(),
        ));
    } else {
        BTreeSet::new()
    };
    if is_current
        || current.is_some_and(|dictionary| dictionary.contains(&APP_COMPONENTS_COMPONENT_ID))
    {
        protected.insert(APP_COMPONENTS_COMPONENT_ID);
    }
    for component_id in [
        GROUP_ADMIN_POLICY_COMPONENT_ID,
        GROUP_LIFECYCLE_COMPONENT_ID,
    ] {
        if current.is_some_and(|dictionary| dictionary.contains(&component_id)) {
            protected.insert(component_id);
        }
    }
    for component_id in &protected {
        // Account proof data (`0x8009`, `0x8011`) is LeafNode-only, and on the
        // current profile a no-data component has none at all. Neither has
        // GroupContext state to keep. Legacy groups keep every other required
        // entry, as they always have.
        if CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS.contains(component_id)
            || (is_current && NO_DATA_APP_COMPONENTS.contains(component_id))
        {
            continue;
        }
        let still_present = resulting.is_some_and(|dict| dict.contains(component_id));
        if !still_present {
            return Err(EngineError::Other(format!(
                "commit is invalid: resulting GroupContext drops required app component \
                 {component_id:#06x}"
            )));
        }
    }

    // This commit's AppDataUpdate operations by component id: the exact set of
    // resulting values a changed entry is allowed to take, resolved against
    // the parent as every path resolves them. `None` is a Remove.
    let roster_required = group_requires_device_roster(mls_group)?;
    let mut update_ops: BTreeMap<AppComponentId, Vec<Option<Vec<u8>>>> = BTreeMap::new();
    for queued in staged.queued_proposals() {
        if let Proposal::AppDataUpdate(update) = queued.proposal() {
            let parent_bytes = current.and_then(|dict| dict.get(&update.component_id()));
            let op = resolved_app_data_update(roster_required, parent_bytes, update)?;
            update_ops
                .entry(update.component_id())
                .or_default()
                .push(op);
        }
    }
    let component_ids: BTreeSet<AppComponentId> = current
        .into_iter()
        .chain(resulting)
        .flat_map(|dict| dict.entries().map(|entry| entry.id()))
        .collect();
    for component_id in component_ids {
        let before = current.and_then(|dict| dict.get(&component_id));
        let after = resulting.and_then(|dict| dict.get(&component_id));
        if before == after {
            continue;
        }
        let update_backed = update_ops
            .get(&component_id)
            .is_some_and(|ops| ops.iter().any(|op| op.as_deref() == after));
        if !update_backed {
            return Err(EngineError::Other(format!(
                "commit is invalid: resulting GroupContext changes app component \
                 {component_id:#06x} outside an AppDataUpdate proposal"
            )));
        }
    }
    Ok(())
}

/// Validate the complete current application profile carried by an already
/// materialized MLS group.
///
/// Legacy groups deliberately skip these current-profile requirements. Their
/// deployed proof/component rules remain selected by their explicit profile.
pub(crate) fn validate_current_profile_group_invariants(
    group: &MlsGroup,
) -> Result<(), EngineError> {
    reject_never_required_group_context_capabilities(group.extensions(), "group state")?;
    let leaves = || group_tree_leaves(group).map(|(_, leaf)| leaf);
    validate_reinit_group_state(group.ciphersuite(), group.extensions(), leaves())?;
    let profile = crate::account_identity_proof::protocol_profile_of_group(group)?;
    if profile == ProtocolProfile::Legacy {
        return Ok(());
    }
    let required_components =
        validate_current_profile_group_context(group.extensions(), "group state")?;
    validate_resulting_leaf_capabilities(leaves(), group.extensions(), &required_components)?;
    validate_resulting_leaf_account_proof_structure(leaves(), group.extensions(), "group state")?;
    validate_account_devices_state(group.extensions(), &required_components, leaves())?;
    validate_device_roster_state(group.extensions(), &required_components, leaves())
}

pub(crate) fn validate_joined_group_invariants(
    joined: &MlsGroup,
    group_info_app_data: Option<&AppDataDictionaryExtension>,
) -> Result<(), EngineError> {
    if group_info_app_data.is_some_and(|ext| ext.dictionary().contains(&GROUP_REINIT_COMPONENT_ID))
    {
        return Err(EngineError::Serialize(
            "invalid reinit state: GroupInfo app_data_dictionary carries 0x8010".into(),
        ));
    }
    // A GroupInfo `0x8014` entry, and a `0x8011` one in a group that does not
    // require `0x8011`, is opaque: the joiner never uses it.
    let v3_required =
        required_app_components_of_group(joined)?.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    if group_info_app_data.is_some_and(|ext| {
        ext.dictionary()
            .contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
            || (v3_required
                && ext
                    .dictionary()
                    .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID))
    }) {
        return Err(EngineError::Serialize(
            "invalid account proof state: GroupInfo app_data_dictionary carries a leaf-only proof"
                .into(),
        ));
    }
    validate_current_profile_group_invariants(joined)?;
    if lifecycle_of_group(joined)? == Some(GroupLifecycleV1::Disbanded) {
        return Err(EngineError::Other(
            "invalid group lifecycle state: cannot join a Disbanded group".into(),
        ));
    }
    if carries_account_devices_data(group_info_app_data) && group_requires_account_devices(joined)?
    {
        return Err(EngineError::Other(
            "invalid account-devices state: the GroupInfo carries account-devices data".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_current_profile_invariants_for_staged_commit(
    group: &MlsGroup,
    staged: &StagedCommit,
    committer_index: LeafNodeIndex,
) -> Result<(), EngineError> {
    let profile = crate::account_identity_proof::protocol_profile_of_group(group)?;
    let staged_extensions = staged.group_context().extensions();
    if staged.reinit_proposal().is_none() {
        reject_never_required_group_context_capabilities(
            staged_extensions,
            "resulting group state",
        )?;
        let leaves = conceptual_resulting_leaves(group, staged, committer_index)?;
        validate_reinit_group_state(group.ciphersuite(), staged_extensions, leaves.iter())?;
        if staged_extensions
            .app_data_dictionary()
            .and_then(|d| d.dictionary().get(&GROUP_REINIT_COMPONENT_ID))
            != group
                .extensions()
                .app_data_dictionary()
                .and_then(|d| d.dictionary().get(&GROUP_REINIT_COMPONENT_ID))
            || required_app_components_of_group(group)?.contains(GROUP_REINIT_COMPONENT_ID)
                != optional_required_app_components_of_extensions(
                    staged_extensions,
                    "resulting group state",
                )?
                .contains(GROUP_REINIT_COMPONENT_ID)
        {
            return Err(EngineError::ReInitAuthorizationFailed(
                "group_reinit_component_immutable",
            ));
        }
        if profile == ProtocolProfile::Legacy {
            return validate_group_lifecycle_transition_inner(group, staged, committer_index, None);
        }
        let required_components =
            validate_current_profile_group_context(staged_extensions, "resulting group state")?;
        validate_resulting_leaf_capabilities(
            leaves.iter(),
            staged_extensions,
            &required_components,
        )?;
        let (_, parent_proofs) =
            crate::account_identity_proof::required_account_proofs_of_group_extensions(
                group.extensions(),
            )?;
        let (_, resulting_proofs) =
            crate::account_identity_proof::required_account_proofs_of_group_extensions(
                staged_extensions,
            )?;
        if (resulting_proofs.v3 && !parent_proofs.v3) || (resulting_proofs.v2 && !parent_proofs.v2)
        {
            validate_resulting_leaf_account_proofs(
                leaves.iter(),
                group.ciphersuite(),
                staged_extensions,
                "resulting group state",
            )?;
        } else {
            validate_resulting_leaf_account_proof_structure(
                leaves.iter(),
                staged_extensions,
                "resulting group state",
            )?;
        }
        validate_account_devices_transition(group, staged, &required_components)?;
        validate_account_devices_state(staged_extensions, &required_components, &leaves)?;
        validate_device_roster_transition(group, &required_components)?;
        crate::roster_key_binding::validate_commit(group, staged, committer_index, &leaves)?;
        validate_device_roster_state(staged_extensions, &required_components, &leaves)?;
        return validate_group_lifecycle_transition_inner(
            group,
            staged,
            committer_index,
            Some(&leaves),
        );
    }
    if profile == ProtocolProfile::Legacy {
        validate_group_lifecycle_transition_inner(group, staged, committer_index, None)
    } else {
        Ok(())
    }
}

fn validate_reinit_group_state<'a>(
    ciphersuite: openmls_traits::types::Ciphersuite,
    extensions: &Extensions<GroupContext>,
    leaves: impl IntoIterator<Item = &'a LeafNode>,
) -> Result<(), EngineError> {
    let required = optional_required_app_components_of_extensions(extensions, "reinit check")?;
    let is_device_group = required.contains(DEVICE_ROSTER_COMPONENT_ID);
    let dict = extensions.app_data_dictionary().map(|ext| ext.dictionary());
    if is_device_group
        && (required.contains(GROUP_REINIT_COMPONENT_ID)
            || dict.is_some_and(|d| d.contains(&GROUP_REINIT_COMPONENT_ID)))
    {
        return Err(EngineError::ReInitAuthorizationFailed(
            "reinit_component_disallowed_on_device_group",
        ));
    }
    let origin_bytes = dict.and_then(|d| d.get(&GROUP_REINIT_COMPONENT_ID));
    if required.contains(GROUP_REINIT_COMPONENT_ID) != origin_bytes.is_some() {
        return Err(EngineError::Serialize(
            "GroupContext 0x8010 requirement and origin data mismatch".into(),
        ));
    }
    if let Some(bytes) = origin_bytes {
        let origin = decode_group_reinit_origin_v1(bytes)
            .map_err(|e| EngineError::Serialize(format!("invalid GroupContext 0x8010: {e}")))?;
        validate_signature_public_key_for_ciphersuite(
            &crate::provider::new_crypto(),
            ciphersuite,
            &origin.primary_creator_signature_key,
        )?;
    }
    for leaf in leaves {
        let Some(bytes) = leaf
            .extensions()
            .app_data_dictionary()
            .and_then(|d| d.dictionary().get(&GROUP_REINIT_COMPONENT_ID))
        else {
            continue;
        };
        if is_device_group {
            return Err(EngineError::ReInitAuthorizationFailed(
                "reinit_leaf_proof_disallowed_on_device_group",
            ));
        }
        if origin_bytes.is_none() {
            return Err(EngineError::Serialize(
                "LeafNode 0x8010 reinit proof is invalid in non-ReInit group".into(),
            ));
        }
        decode_reinit_leaf_proof_v1(bytes)
            .map_err(|e| EngineError::Serialize(format!("invalid LeafNode 0x8010 proof: {e}")))?;
    }
    Ok(())
}

/// Whether `group` requires `marmot.group.account-devices.v1`. A group on
/// the legacy profile never does: its rules predate the component, so the id
/// in a legacy required list changes nothing, as for clients that predate it.
pub(crate) fn group_requires_account_devices(group: &MlsGroup) -> Result<bool, EngineError> {
    group_requires_account_devices_extensions(group.extensions())
}

pub(crate) fn group_requires_account_devices_extensions(
    extensions: &Extensions<GroupContext>,
) -> Result<bool, EngineError> {
    if crate::account_identity_proof::protocol_profile_of_group_extensions(extensions)?
        == ProtocolProfile::Legacy
    {
        return Ok(false);
    }
    Ok(required_app_components_of_group_extensions(extensions)?
        .contains(ACCOUNT_DEVICES_COMPONENT_ID))
}

/// Whether an `app_data_dictionary`, at any location, carries an entry under
/// `marmot.group.account-devices.v1`, which defines none.
pub(crate) fn carries_account_devices_data(
    dictionary: Option<&AppDataDictionaryExtension>,
) -> bool {
    dictionary.is_some_and(|ext| ext.dictionary().contains(&ACCOUNT_DEVICES_COMPONENT_ID))
}

/// Whether `group` requires `marmot.account.device-roster.v1`, which marks
/// it as a device group. A group on the legacy profile never does, as for
/// account-devices.
pub(crate) fn group_requires_device_roster(group: &MlsGroup) -> Result<bool, EngineError> {
    group_requires_device_roster_extensions(group.extensions())
}

pub(crate) fn group_requires_device_roster_extensions(
    extensions: &Extensions<GroupContext>,
) -> Result<bool, EngineError> {
    if crate::account_identity_proof::protocol_profile_of_group_extensions(extensions)?
        == ProtocolProfile::Legacy
    {
        return Ok(false);
    }
    Ok(required_app_components_of_group_extensions(extensions)?
        .contains(DEVICE_ROSTER_COMPONENT_ID))
}

/// The resulting GroupContext bytes of one AppDataUpdate operation, given the
/// parent's bytes for its component. `None` removes the entry.
///
/// Every other v1 component's update replaces its state whole. While the
/// parent requires the device roster, a roster update is a diff applied to the
/// parent's roster instead. Before a group requires the roster, its bytes are
/// unknown data and replace whole like any other's. Every send, inbound and
/// replay path resolves updates here, so all of them compute the same state.
pub(crate) fn resolved_app_data_update(
    roster_required: bool,
    parent_bytes: Option<&[u8]>,
    update: &AppDataUpdateProposal,
) -> Result<Option<Vec<u8>>, EngineError> {
    let AppDataUpdateOperation::Update(data) = update.operation() else {
        return Ok(None);
    };
    if roster_required && update.component_id() == DEVICE_ROSTER_COMPONENT_ID {
        let prior = parent_bytes.ok_or_else(|| {
            EngineError::Other(
                "invalid device roster state: the required roster has no GroupContext state".into(),
            )
        })?;
        return apply_device_roster_update_v1(prior, data.as_slice())
            .map(Some)
            .map_err(|error| {
                EngineError::Serialize(format!("invalid device roster update: {error}"))
            });
    }
    Ok(Some(data.as_slice().to_vec()))
}

/// Mirror `updates` into `updater` as resulting GroupContext bytes, each
/// resolved by [`resolved_app_data_update`] against the parent bytes the
/// updater holds. `roster_required` is whether the parent requires the
/// device roster ([`group_requires_device_roster`]).
pub(crate) fn apply_app_data_updates<'a>(
    roster_required: bool,
    updater: &mut AppDataDictionaryUpdater<'_>,
    updates: impl IntoIterator<Item = &'a AppDataUpdateProposal>,
) -> Result<(), EngineError> {
    for update in updates {
        let component_id = update.component_id();
        match resolved_app_data_update(roster_required, updater.old_value(component_id), update)? {
            Some(data) => updater.set(ComponentData::from_parts(component_id, data.into())),
            None => updater.remove(&component_id),
        }
    }
    Ok(())
}

/// The state rules of `marmot.account.device-roster.v1`, for a state whose
/// required list is `required`. They apply only while that list contains the
/// component; before that, roster bytes are unknown data.
///
/// - The roster decodes canonically and keeps its own invariants (at most
///   [`MAX_LEAVES_PER_ACCOUNT`] devices, no slot both a device and rejected).
///   That its entry is present is the generic required-state check.
/// - Every leaf is the same account: a device group holds only the devices of
///   one account.
fn validate_device_roster_state<'a>(
    extensions: &Extensions<GroupContext>,
    required: &AppComponentSet,
    leaves: impl IntoIterator<Item = &'a LeafNode>,
) -> Result<(), EngineError> {
    if !required.contains(DEVICE_ROSTER_COMPONENT_ID) {
        return Ok(());
    }
    let bytes = extensions
        .app_data_dictionary()
        .and_then(|dictionary| dictionary.dictionary().get(&DEVICE_ROSTER_COMPONENT_ID))
        .ok_or_else(|| {
            EngineError::Other(
                "invalid device roster state: the required roster has no GroupContext state".into(),
            )
        })?;
    decode_device_roster_v1(bytes)
        .map_err(|error| EngineError::Serialize(format!("invalid device roster state: {error}")))?;
    let mut account: Option<Vec<u8>> = None;
    for leaf in leaves {
        let identity = BasicCredential::try_from(leaf.credential().clone())
            .map_err(|_| {
                EngineError::Other(
                    "invalid device roster state: a leaf has no basic credential".into(),
                )
            })?
            .identity()
            .to_vec();
        match &account {
            None => account = Some(identity),
            Some(account) if *account != identity => {
                return Err(EngineError::Other(
                    "invalid device roster state: a device group holds another account's leaf"
                        .into(),
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// The Commit rule of `marmot.account.device-roster.v1`: a group requires the
/// roster from its creation or never. A Commit may neither start nor stop
/// requiring it, whoever commits it.
fn validate_device_roster_transition(
    parent: &MlsGroup,
    resulting_required: &AppComponentSet,
) -> Result<(), EngineError> {
    if group_requires_device_roster(parent)?
        != resulting_required.contains(DEVICE_ROSTER_COMPONENT_ID)
    {
        return Err(EngineError::Other(
            "commit is invalid: a group requires the device roster from creation or never".into(),
        ));
    }
    Ok(())
}

/// The state rules of `marmot.group.account-devices.v1`, for a state whose
/// required list is `required`. They apply only while that list contains the
/// component; before that, an entry under its id is unknown data.
///
/// - "Data": no entry under the id in the GroupContext or in any leaf.
/// - "Leaf limit": at most [`MAX_LEAVES_PER_ACCOUNT`] leaves per credential
///   identity.
///
/// The support invariant is the generic required-component check
/// ([`validate_resulting_leaf_capabilities`]), which the caller runs first.
fn validate_account_devices_state<'a>(
    extensions: &Extensions<GroupContext>,
    required: &AppComponentSet,
    leaves: impl IntoIterator<Item = &'a LeafNode>,
) -> Result<(), EngineError> {
    if !required.contains(ACCOUNT_DEVICES_COMPONENT_ID) {
        return Ok(());
    }
    if carries_account_devices_data(extensions.app_data_dictionary()) {
        return Err(EngineError::Other(
            "invalid account-devices state: GroupContext carries account-devices data".into(),
        ));
    }
    let mut leaves_per_account: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    for leaf in leaves {
        if carries_account_devices_data(leaf.extensions().app_data_dictionary()) {
            return Err(EngineError::Other(
                "invalid account-devices state: a leaf carries account-devices data".into(),
            ));
        }
        let identity = BasicCredential::try_from(leaf.credential().clone())
            .map_err(|_| {
                EngineError::Other(
                    "invalid account-devices state: a leaf has no basic credential".into(),
                )
            })?
            .identity()
            .to_vec();
        let count = leaves_per_account.entry(identity).or_default();
        *count += 1;
        if *count > MAX_LEAVES_PER_ACCOUNT {
            return Err(EngineError::Other(format!(
                "invalid account-devices state: an account holds more than \
                 {MAX_LEAVES_PER_ACCOUNT} leaves"
            )));
        }
    }
    Ok(())
}

/// The Commit rules of `marmot.group.account-devices.v1`, which read the
/// candidate parent or what the Commit adds:
///
/// - "Removal": a Commit whose parent requires the component keeps requiring
///   it.
/// - "Data": such a Commit carries no AppDataUpdate for the component, and a
///   Commit whose resulting state requires it adds no KeyPackage with a
///   KeyPackage-level entry under its id. An entry in the KeyPackage's leaf is
///   a leaf entry, which [`validate_account_devices_state`] covers.
fn validate_account_devices_transition(
    parent: &MlsGroup,
    staged: &StagedCommit,
    resulting_required: &AppComponentSet,
) -> Result<(), EngineError> {
    if group_requires_account_devices(parent)? {
        if !resulting_required.contains(ACCOUNT_DEVICES_COMPONENT_ID) {
            return Err(EngineError::Other(
                "commit is invalid: account-devices cannot be un-required".into(),
            ));
        }
        if staged.queued_proposals().any(|queued| {
            matches!(
                queued.proposal(),
                Proposal::AppDataUpdate(update)
                    if update.component_id() == ACCOUNT_DEVICES_COMPONENT_ID
            )
        }) {
            return Err(EngineError::Other(
                "commit is invalid: AppDataUpdate targets account-devices".into(),
            ));
        }
    }
    if resulting_required.contains(ACCOUNT_DEVICES_COMPONENT_ID)
        && staged.add_proposals().any(|add| {
            carries_account_devices_data(
                add.add_proposal()
                    .key_package()
                    .extensions()
                    .app_data_dictionary(),
            )
        })
    {
        return Err(EngineError::Other(
            "commit is invalid: an added KeyPackage carries account-devices data".into(),
        ));
    }
    Ok(())
}

fn lifecycle_from_extensions(
    extensions: &Extensions<GroupContext>,
) -> Result<Option<GroupLifecycleV1>, EngineError> {
    let Some(bytes) = extensions
        .app_data_dictionary()
        .and_then(|dictionary| dictionary.dictionary().get(&GROUP_LIFECYCLE_COMPONENT_ID))
    else {
        return Ok(None);
    };
    decode_group_lifecycle_v1(bytes).map(Some).map_err(|error| {
        EngineError::Serialize(format!("invalid group lifecycle component: {error}"))
    })
}

pub(crate) fn staged_commit_disbands(
    group: &MlsGroup,
    staged: &StagedCommit,
) -> Result<bool, EngineError> {
    Ok(
        lifecycle_from_extensions(group.extensions())? == Some(GroupLifecycleV1::Active)
            && lifecycle_from_extensions(staged.group_context().extensions())?
                == Some(GroupLifecycleV1::Disbanded),
    )
}

/// Enforce lifecycle-v1 transition and terminal Commit shape at the shared
/// staged-Commit chokepoint used by local sends, direct ingest, convergence
/// replay, and fork recovery.
fn validate_group_lifecycle_transition_inner(
    group: &MlsGroup,
    staged: &StagedCommit,
    committer_index: LeafNodeIndex,
    prevalidated_leaves: Option<&[LeafNode]>,
) -> Result<(), EngineError> {
    let before = lifecycle_from_extensions(group.extensions())?;
    let after = lifecycle_from_extensions(staged.group_context().extensions())?;
    let before_required =
        required_app_components_of_group(group)?.contains(GROUP_LIFECYCLE_COMPONENT_ID);
    let after_required = optional_required_app_components_of_extensions(
        staged.group_context().extensions(),
        "resulting group state",
    )?
    .contains(GROUP_LIFECYCLE_COMPONENT_ID);

    if before == Some(GroupLifecycleV1::Disbanded) {
        return Err(EngineError::Other(
            "commit is invalid: Disbanded has no outgoing transition".into(),
        ));
    }

    let enabling = !before_required && after_required;
    if before_required && !after_required {
        return Err(EngineError::Other(
            "commit is invalid: lifecycle-v1 cannot be un-required".into(),
        ));
    }
    // On the Current profile, `validate_resulting_leaf_capabilities` already
    // verified every resulting leaf advertises every required component. On
    // Legacy (where `prevalidated_leaves` is `None`), enforce the lifecycle-v1
    // support invariant directly whenever the resulting epoch requires 0x800c.
    if after_required && prevalidated_leaves.is_none() {
        for leaf in conceptual_resulting_leaves(group, staged, committer_index)? {
            if !app_components_of_leaf(&leaf)?.contains(GROUP_LIFECYCLE_COMPONENT_ID) {
                return Err(EngineError::Other(
                    "commit is invalid: lifecycle-v1 requires every resulting leaf to advertise \
                     lifecycle-v1"
                        .into(),
                ));
            }
        }
    }
    if enabling {
        if after != Some(GroupLifecycleV1::Active) {
            return Err(EngineError::Other(
                "commit is invalid: lifecycle enablement must install Active".into(),
            ));
        }
        for queued in staged.queued_proposals() {
            if queued.proposal_or_ref_type() != ProposalOrRefType::Proposal {
                return Err(EngineError::Other(
                    "commit is invalid: lifecycle enablement proposals must be inline".into(),
                ));
            }
            match queued.proposal() {
                Proposal::AppDataUpdate(update)
                    if matches!(
                        update.component_id(),
                        APP_COMPONENTS_COMPONENT_ID | GROUP_LIFECYCLE_COMPONENT_ID
                    ) => {}
                _ => {
                    return Err(EngineError::Other(
                        "commit is invalid: lifecycle enablement contains unrelated proposals"
                            .into(),
                    ));
                }
            }
        }
        return Ok(());
    }

    if before != Some(GroupLifecycleV1::Active) || after != Some(GroupLifecycleV1::Disbanded) {
        if before != after {
            return Err(EngineError::Other(
                "commit is invalid: unsupported group lifecycle transition".into(),
            ));
        }
        if staged.queued_proposals().any(|queued| {
            matches!(
                queued.proposal(),
                Proposal::AppDataUpdate(update)
                    if update.component_id() == GROUP_LIFECYCLE_COMPONENT_ID
            )
        }) {
            return Err(EngineError::Other(
                "commit is invalid: redundant lifecycle update".into(),
            ));
        }
        return Ok(());
    }

    // Checks above on `!after_required` and `enabling` guarantee `before_required == after_required` here.
    if !before_required {
        return Err(EngineError::Other(
            "commit is invalid: disband requires lifecycle-v1 in the parent and result".into(),
        ));
    }

    let committer = group
        .member_at(committer_index)
        .ok_or_else(|| EngineError::Other("commit is invalid: committer leaf is absent".into()))?;
    let committer_id = crate::identity::validated_member_id(&committer.credential)?;
    let committer_admin = admin_pubkey_from_member_id(&committer_id)?;
    let mut lifecycle_updates = 0usize;
    let mut admin_updates = 0usize;
    let mut removed = BTreeSet::new();

    for queued in staged.queued_proposals() {
        if queued.proposal_or_ref_type() != ProposalOrRefType::Proposal {
            return Err(EngineError::Other(
                "commit is invalid: every disband proposal must be inline".into(),
            ));
        }
        match queued.proposal() {
            Proposal::Remove(remove) => {
                removed.insert(remove.removed().u32());
            }
            Proposal::AppDataUpdate(update)
                if update.component_id() == GROUP_LIFECYCLE_COMPONENT_ID =>
            {
                let AppDataUpdateOperation::Update(data) = update.operation() else {
                    return Err(EngineError::Other(
                        "commit is invalid: lifecycle component cannot be removed".into(),
                    ));
                };
                if decode_group_lifecycle_v1(data.as_slice()).map_err(|error| {
                    EngineError::Serialize(format!("invalid group lifecycle component: {error}"))
                })? != GroupLifecycleV1::Disbanded
                {
                    return Err(EngineError::Other(
                        "commit is invalid: terminal lifecycle update is not Disbanded".into(),
                    ));
                }
                lifecycle_updates += 1;
            }
            Proposal::AppDataUpdate(update)
                if update.component_id() == GROUP_ADMIN_POLICY_COMPONENT_ID =>
            {
                let AppDataUpdateOperation::Update(data) = update.operation() else {
                    return Err(EngineError::Other(
                        "commit is invalid: disband must replace the admin policy".into(),
                    ));
                };
                if decode_admin_policy(data.as_slice())? != vec![committer_admin] {
                    return Err(EngineError::Other(
                        "commit is invalid: disband admin policy must contain only the committer"
                            .into(),
                    ));
                }
                admin_updates += 1;
            }
            _ => {
                return Err(EngineError::Other(
                    "commit is invalid: disband contains a forbidden proposal".into(),
                ));
            }
        }
    }
    if lifecycle_updates != 1 || admin_updates != 1 {
        return Err(EngineError::Other(
            "commit is invalid: disband needs exactly one lifecycle and one admin-policy update"
                .into(),
        ));
    }

    let expected: BTreeSet<u32> = group
        .members()
        .filter_map(|member| (member.index != committer_index).then_some(member.index.u32()))
        .collect();
    if removed != expected {
        return Err(EngineError::Other(
            "commit is invalid: disband must remove every source-state leaf except the committer"
                .into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_current_profile_group_context(
    extensions: &Extensions<GroupContext>,
    context: &str,
) -> Result<AppComponentSet, EngineError> {
    let required = extensions.required_capabilities().ok_or_else(|| {
        EngineError::Other(format!(
            "invalid current-profile {context}: missing required_capabilities"
        ))
    })?;
    reject_never_required_extensions(
        required.extension_types().iter().copied().map(u16::from),
        context,
    )?;
    if !CURRENT_PROFILE_REQUIRED_GROUP_CONTEXT_EXTENSIONS
        .iter()
        .all(|extension_type| {
            required
                .extension_types()
                .contains(&ExtensionType::from(*extension_type))
        })
    {
        return Err(EngineError::Other(format!(
            "invalid current-profile {context}: app_data_dictionary is not a required extension"
        )));
    }
    if !CURRENT_PROFILE_REQUIRED_PROPOSALS
        .iter()
        .all(|proposal_type| {
            required
                .proposal_types()
                .contains(&ProposalType::from(*proposal_type))
        })
    {
        return Err(EngineError::Other(format!(
            "invalid current-profile {context}: app_data_update is not a required proposal"
        )));
    }

    let dictionary = extensions.app_data_dictionary().ok_or_else(|| {
        EngineError::Other(format!(
            "invalid current-profile {context}: missing app_data_dictionary"
        ))
    })?;
    let required_components = required_app_components_of_extensions(extensions, context)?;
    if required_components.contains(GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID)
        || dictionary
            .dictionary()
            .contains(&GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID)
    {
        return Err(EngineError::Other(format!(
            "invalid current-profile {context}: frozen encrypted-media V1 component \
             {GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID:#06x} is not permitted"
        )));
    }
    for mandatory in CURRENT_PROFILE_REQUIRED_GROUP_CONTEXT_STATE_COMPONENTS {
        if !required_components.contains(mandatory) {
            return Err(EngineError::Other(format!(
                "invalid current-profile {context}: missing mandatory component requirement \
                 {mandatory:#06x}"
            )));
        }
    }
    if !CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS
        .iter()
        .any(|id| required_components.contains(*id))
    {
        return Err(EngineError::Other(format!(
            "invalid current-profile {context}: missing mandatory component requirement \
             {ACCOUNT_IDENTITY_PROOF_COMPONENT_ID:#06x} or {ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID:#06x}"
        )));
    }
    // `0x8011` GroupContext data is opaque until the group requires `0x8011`.
    for component_id in CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS {
        if dictionary.dictionary().contains(&component_id)
            && (component_id == ACCOUNT_IDENTITY_PROOF_COMPONENT_ID
                || required_components.contains(component_id))
        {
            return Err(EngineError::Other(format!(
                "invalid current-profile {context}: leaf-only account proof appears in GroupContext"
            )));
        }
    }
    for component_id in CURRENT_PROFILE_REQUIRED_GROUP_CONTEXT_STATE_COMPONENTS {
        if !dictionary.dictionary().contains(&component_id) {
            return Err(EngineError::Other(format!(
                "invalid current-profile {context}: required component {component_id:#06x} \
                 has no GroupContext state"
            )));
        }
    }

    for entry in dictionary.dictionary().entries() {
        validate_app_component_bytes(entry.id(), entry.data())?;
    }
    for component_id in &required_components.ids {
        if CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS.contains(component_id)
            || NO_DATA_APP_COMPONENTS.contains(component_id)
        {
            continue;
        }
        if !is_known_group_component(*component_id) {
            return Err(EngineError::Other(format!(
                "invalid current-profile {context}: unsupported required component \
                 {component_id:#06x}"
            )));
        }
        if !dictionary.dictionary().contains(component_id) {
            return Err(EngineError::Other(format!(
                "invalid current-profile {context}: required component {component_id:#06x} \
                 has no GroupContext state"
            )));
        }
    }
    Ok(required_components)
}

pub(crate) fn optional_required_app_components_of_extensions(
    extensions: &Extensions<GroupContext>,
    context: &str,
) -> Result<AppComponentSet, EngineError> {
    let Some(bytes) = extensions
        .app_data_dictionary()
        .and_then(|dictionary| dictionary.dictionary().get(&APP_COMPONENTS_COMPONENT_ID))
    else {
        return Ok(AppComponentSet::default());
    };
    let ids = decode_components_list(bytes).map_err(|error| {
        EngineError::Serialize(format!("invalid {context} app_components: {error}"))
    })?;
    Ok(AppComponentSet::from(ids))
}

fn required_app_components_of_extensions(
    extensions: &Extensions<GroupContext>,
    context: &str,
) -> Result<AppComponentSet, EngineError> {
    let dictionary = extensions.app_data_dictionary().ok_or_else(|| {
        EngineError::Other(format!("invalid {context}: missing app_data_dictionary"))
    })?;
    let bytes = dictionary
        .dictionary()
        .get(&APP_COMPONENTS_COMPONENT_ID)
        .ok_or_else(|| {
            EngineError::Other(format!(
                "invalid {context}: missing app_components requirement list"
            ))
        })?;
    let ids = decode_components_list(bytes).map_err(|error| {
        EngineError::Serialize(format!("invalid {context} app_components: {error}"))
    })?;
    Ok(AppComponentSet::from(ids))
}

fn is_known_group_component(component_id: AppComponentId) -> bool {
    // Protocol-owned minus the ids that carry no GroupContext state at all:
    // the leaf-only account proofs, the no-data components and the
    // never-required LeafNode components. Reading the canonical list keeps a
    // newly assigned component id format-validated without editing this
    // function.
    PROTOCOL_OWNED_APP_COMPONENT_IDS.contains(&component_id)
        && !CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS.contains(&component_id)
        && !NO_DATA_APP_COMPONENTS.contains(&component_id)
        && !NEVER_REQUIRED_APP_COMPONENTS.contains(&component_id)
}

/// Each non-blank leaf of `group`'s ratchet tree with its leaf index, in
/// leaf order: the leaves `export_ratchet_tree` would export, borrowed from
/// the loaded tree instead of copied out of an exported one.
pub(crate) fn group_tree_leaves(
    group: &MlsGroup,
) -> impl Iterator<Item = (LeafNodeIndex, &LeafNode)> {
    group.public_group().treesync().full_leaves()
}

/// Deduplicated account identifiers for current leaves that have not yet
/// advertised lifecycle-v1 support.
pub(crate) fn lifecycle_support_blockers(group: &MlsGroup) -> Result<Vec<MemberId>, EngineError> {
    app_component_support_blockers(group, GROUP_LIFECYCLE_COMPONENT_ID)
}

/// Deduplicated account identifiers for current leaves that do not advertise
/// `component_id` (and for leaf-only account proofs, also carry valid proof data).
/// An empty result means the group is eligible to require it. The tree walk is
/// leaf-precise, so one device's support never stands in for a sibling's.
pub(crate) fn app_component_support_blockers(
    group: &MlsGroup,
    component_id: AppComponentId,
) -> Result<Vec<MemberId>, EngineError> {
    let mut seen = std::collections::HashSet::new();
    let mut blockers = Vec::new();
    for (_, leaf) in group_tree_leaves(group) {
        let leaf_supports = if CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS.contains(&component_id) {
            if !app_components_of_leaf(leaf)?.contains(component_id) {
                false
            } else if let Ok((_, carried)) =
                crate::account_identity_proof::validate_leaf_account_identity_proof_details(
                    leaf,
                    group.ciphersuite(),
                )
            {
                if component_id == ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID {
                    carried.v3
                } else {
                    carried.v2
                }
            } else {
                false
            }
        } else {
            app_components_of_leaf(leaf)?.contains(component_id)
        };
        if !leaf_supports {
            let member = crate::identity::validated_member_id_of_leaf(leaf)?;
            if seen.insert(member.clone()) {
                blockers.push(member);
            }
        }
    }
    Ok(blockers)
}

fn conceptual_resulting_leaves(
    group: &MlsGroup,
    staged: &StagedCommit,
    committer_index: LeafNodeIndex,
) -> Result<Vec<LeafNode>, EngineError> {
    let mut leaves = group_tree_leaves(group)
        .map(|(index, leaf)| (index.u32(), leaf.clone()))
        .collect::<BTreeMap<_, _>>();
    for remove in staged.remove_proposals() {
        leaves.remove(&remove.remove_proposal().removed().u32());
    }
    for queued in staged.queued_proposals() {
        if matches!(queued.proposal(), Proposal::SelfRemove)
            && let Sender::Member(index) = queued.sender()
        {
            leaves.remove(&index.u32());
        }
    }
    for update in staged.update_proposals() {
        let Sender::Member(index) = update.sender() else {
            return Err(EngineError::Other(
                "invalid resulting group state: Update has no member sender".into(),
            ));
        };
        leaves.insert(index.u32(), update.update_proposal().leaf_node().clone());
    }
    if let Some(path_leaf) = staged.update_path_leaf_node() {
        leaves.insert(committer_index.u32(), path_leaf.clone());
    }
    let mut result = leaves.into_values().collect::<Vec<_>>();
    result.extend(
        staged
            .add_proposals()
            .map(|add| add.add_proposal().key_package().leaf_node().clone()),
    );
    Ok(result)
}

fn validate_resulting_leaf_capabilities<'a>(
    leaves: impl Iterator<Item = &'a LeafNode>,
    extensions: &Extensions<GroupContext>,
    required_components: &AppComponentSet,
) -> Result<(), EngineError> {
    let required = extensions.required_capabilities().ok_or_else(|| {
        EngineError::Other(
            "invalid current-profile group state: missing required_capabilities".into(),
        )
    })?;
    for leaf in leaves {
        let capabilities = leaf.capabilities();
        let supports_required = required.extension_types().iter().all(|required| {
            crate::capabilities::DEFAULT_MLS_EXTENSION_TYPES.contains(&u16::from(*required))
                || capabilities.extensions().contains(required)
        }) && required.proposal_types().iter().all(|required| {
            crate::capabilities::DEFAULT_MLS_PROPOSAL_TYPES.contains(&u16::from(*required))
                || capabilities.proposals().contains(required)
        }) && required
            .credential_types()
            .iter()
            .all(|required| capabilities.credentials().contains(required));
        if !supports_required {
            return Err(EngineError::Other(
                "invalid current-profile resulting state: member lacks a required MLS capability"
                    .into(),
            ));
        }
        let advertised = app_components_of_leaf(leaf)?;
        if !required_components.missing_from(&advertised).is_empty() {
            return Err(EngineError::Other(
                "invalid current-profile resulting state: member lacks a required app component"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn validate_resulting_leaf_account_proof_structure<'a>(
    leaves: impl IntoIterator<Item = &'a LeafNode>,
    extensions: &Extensions<GroupContext>,
    context: &str,
) -> Result<(), EngineError> {
    let (profile, required_proofs) =
        crate::account_identity_proof::required_account_proofs_of_group_extensions(extensions)?;
    for leaf in leaves {
        crate::account_identity_proof::validate_leaf_carries_required_account_proofs_structure(
            leaf,
            profile,
            required_proofs,
            context,
        )?;
    }
    Ok(())
}

fn validate_resulting_leaf_account_proofs<'a>(
    leaves: impl IntoIterator<Item = &'a LeafNode>,
    ciphersuite: openmls_traits::types::Ciphersuite,
    extensions: &Extensions<GroupContext>,
    context: &str,
) -> Result<(), EngineError> {
    let (profile, required_proofs) =
        crate::account_identity_proof::required_account_proofs_of_group_extensions(extensions)?;
    for leaf in leaves {
        crate::account_identity_proof::validate_leaf_satisfies_group_account_proofs(
            leaf,
            ciphersuite,
            profile,
            required_proofs,
            crate::account_identity_proof::ProofScope::Shared,
            context,
        )?;
    }
    Ok(())
}

/// Reject an admin set that lists an admin with no member leaf in the CURRENT
/// epoch (admin-policy-v1.md). Used on the outbound `UpdateAppComponents` path,
/// where the commit changes only component bytes and not membership, so the
/// resulting member set equals the current one.
pub(crate) fn reject_admins_without_member_leaf(
    mls_group: &MlsGroup,
    group_id: &GroupId,
    admins: &[[u8; 32]],
) -> Result<(), EngineError> {
    reject_admins_without_member_accounts(admins, &member_account_pubkeys(mls_group), group_id)
}

/// Member account pubkeys currently in the group's ratchet tree.
pub(crate) fn member_account_pubkeys(mls_group: &MlsGroup) -> BTreeSet<[u8; 32]> {
    let mut accounts: BTreeSet<[u8; 32]> = BTreeSet::new();
    for member in mls_group.members() {
        if let Some(pk) = credential_account_pubkey(member.credential) {
            accounts.insert(pk);
        }
    }
    accounts
}

/// Core admin-leaf-coupling check (admin-policy-v1.md "Validation") over an
/// explicit set of member account pubkeys: every admin key MUST correspond to a
/// member account. This is the single validator shared by every seam that
/// establishes or mutates a group's admin set — outbound component updates and
/// commit apply resolve the set from the live `MlsGroup`
/// ([`reject_admins_without_member_leaf`]); group creation resolves it from the
/// projected creator+invitee set (no `MlsGroup` exists yet); welcome-join
/// resolves it from the joined group. Keeping them on one function is why a
/// phantom/pre-provisioned admin can no longer slip in at a seam that "forgot"
/// the check (mdk#737).
///
/// Note the callers build `member_accounts` on two different bases, and that is
/// intentional. Creation uses `member_id_of_key_package` /
/// `validated_member_id_of_leaf` (secp256k1-validated) because it is the
/// authoring path and controls exactly which invitees it admits. The
/// `MlsGroup`-backed callers use [`member_account_pubkeys`] /
/// `credential_account_pubkey` (32-byte length only) because every leaf already
/// present in the tree passed credential validation at its own ingress seam
/// (welcome-join step 5b `validate_member_credentials_and_account_proofs`, and
/// add/commit ingest), so the tree cannot carry an unvalidated member leaf here.
/// The admin set (`decode_admin_policy`) is likewise length-only, so both sides
/// of the coupling comparison share a basis.
///
/// The refusal is [`EngineError::UnknownMember`], naming the orphaned admin key:
/// the account it names has no leaf in this group, which is exactly what that
/// variant says, and it is already wired through the FFI
/// (`MemberNotInGroup`), the CLI, the audit classifier and the conformance
/// simulator. It used to be [`EngineError::Other`] — the unclassified bucket —
/// which reported a policy refusal as a generic fault and threw away which key
/// was at fault. [`validate_admin_leaf_coupling_for_staged_commit`] answers the
/// same way, so the rule reads identically whether it fires on the authoring
/// side or on ingest.
pub(crate) fn reject_admins_without_member_accounts(
    admins: &[[u8; 32]],
    member_accounts: &BTreeSet<[u8; 32]>,
    group_id: &GroupId,
) -> Result<(), EngineError> {
    if admins.is_empty() {
        return Ok(());
    }
    if let Some(orphaned) = admins
        .iter()
        .find(|admin| !member_accounts.contains(*admin))
    {
        return Err(EngineError::UnknownMember {
            group_id: group_id.clone(),
            member: MemberId::new(orphaned.to_vec()),
        });
    }
    Ok(())
}

fn reject_admin_self_remove_proposals(
    mls_group: &MlsGroup,
    group_id: &GroupId,
    staged: &StagedCommit,
) -> Result<(), EngineError> {
    let admins = admins_of_group(mls_group)?;
    if admins.is_empty() {
        return Ok(());
    }
    for queued in staged.queued_proposals() {
        if !matches!(queued.proposal(), Proposal::SelfRemove) {
            continue;
        }
        // Resolve the sender's account pubkey on the SAME (length-based) basis
        // the admin set is decoded on (`decode_admin_policy` /
        // `credential_account_pubkey`), NOT the secp256k1-validating
        // `identity::member_id_of_sender` (mdk#728 review). The admin set is not
        // curve-validated, so a leaf whose 32-byte identity equals a listed
        // admin key but fails secp256k1 validation would resolve to `None` under
        // the validating chokepoint and SKIP this guard — letting that admin
        // self-remove in violation of MIP-03. Matching the admin-set basis keeps
        // both sides of the comparison comparable. Fail CLOSED: a `SelfRemove`
        // whose sender cannot be resolved to a member account is rejected, never
        // waved through (mirrors the Sm7 auto-committer / fork-recovery posture).
        let sender_pubkey = match queued.sender() {
            Sender::Member(leaf_idx) => mls_group
                .member_at(*leaf_idx)
                .and_then(|member| credential_account_pubkey(member.credential)),
            _ => None,
        };
        let Some(sender_pubkey) = sender_pubkey else {
            return Err(EngineError::AdminCannotSelfRemove {
                group_id: group_id.clone(),
            });
        };
        if admins.iter().any(|admin| admin == &sender_pubkey) {
            return Err(EngineError::AdminCannotSelfRemove {
                group_id: group_id.clone(),
            });
        }
    }
    Ok(())
}

pub(crate) fn admin_pubkey_from_member_id(id: &MemberId) -> Result<[u8; 32], EngineError> {
    let bytes = id.as_slice();
    if bytes.len() != 32 {
        return Err(EngineError::Backend(format!(
            "Marmot admin policy requires 32-byte member identities; got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

pub(crate) fn encode_group_profile(name: &str, description: &str) -> Result<Vec<u8>, EngineError> {
    encode_group_profile_v1(&GroupProfileV1 {
        name: name.to_owned(),
        description: description.to_owned(),
    })
    .map_err(EngineError::Other)
}

/// Encode an admin set as admin-policy-v1 component bytes.
///
/// The empty-set guard below is an encoder invariant, not a live policy
/// refusal: no call site can reach it. Creation seeds the set with the creator
/// (`group_lifecycle::do_create_group`), invite only encodes inside the
/// non-empty-grants branch, disband passes the committer, and remove is guarded
/// by an explicit [`EngineError::AdminDepletion`] check before it gets here
/// (`message_processor::send`). MIP-03 §150 depletion arriving through an
/// author-supplied payload is likewise refused upstream as `AdminDepletion` by
/// [`admin_policy_is_empty`] (#1523). So this stays [`EngineError::Other`]:
/// reaching it would be an engine bug, and dressing it as a policy verdict
/// would claim a refusal no caller can actually provoke.
pub(crate) fn encode_admin_policy(admins: &[[u8; 32]]) -> Result<Vec<u8>, EngineError> {
    let mut admins = admins.to_vec();
    admins.sort();
    admins.dedup();
    if admins.is_empty() {
        return Err(EngineError::Other(
            "admin policy must contain at least one admin".into(),
        ));
    }
    let mut admin_bytes = Vec::with_capacity(admins.len() * 32);
    for admin in &admins {
        admin_bytes.extend_from_slice(admin);
    }
    let mut out = Vec::new();
    cgka_traits::app_components::encode_quic_varint(admin_bytes.len() as u64, &mut out)
        .map_err(EngineError::Serialize)?;
    out.extend_from_slice(&admin_bytes);
    Ok(out)
}

/// Whether an admin-policy payload names no admin at all.
///
/// Bytes this cannot parse are not empty, they are malformed, and that verdict
/// belongs to [`decode_admin_policy`] — so an unparseable payload answers
/// `false` here and is refused there.
pub(crate) fn admin_policy_is_empty(bytes: &[u8]) -> bool {
    decode_quic_varint(bytes).is_ok_and(|(len, prefix_len)| len == 0 && prefix_len == bytes.len())
}

pub(crate) fn decode_admin_policy(bytes: &[u8]) -> Result<Vec<[u8; 32]>, EngineError> {
    let (len, prefix_len) = decode_quic_varint(bytes)
        .map_err(|e| EngineError::Serialize(format!("admin policy length decode failed: {e}")))?;
    let len = usize::try_from(len)
        .map_err(|_| EngineError::Serialize("admin policy length is too large".into()))?;
    let end = prefix_len
        .checked_add(len)
        .ok_or_else(|| EngineError::Serialize("admin policy length overflow".into()))?;
    if end != bytes.len() {
        return Err(EngineError::Serialize(
            "admin policy has trailing bytes".into(),
        ));
    }
    if len == 0 || len % 32 != 0 {
        return Err(EngineError::Serialize(
            "admin policy must contain one or more 32-byte keys".into(),
        ));
    }
    let (admins, _) = bytes[prefix_len..end].as_chunks::<32>();
    if !admins.is_sorted_by(|a, b| a < b) {
        return Err(EngineError::Serialize(
            "admin policy keys must be sorted and unique".into(),
        ));
    }
    Ok(admins.to_vec())
}

fn app_component_bytes(mls_group: &MlsGroup, component_id: AppComponentId) -> Option<&[u8]> {
    app_component_bytes_of_extensions(mls_group.extensions(), component_id)
}

pub(crate) fn app_component_bytes_of_extensions(
    extensions: &Extensions<GroupContext>,
    component_id: AppComponentId,
) -> Option<&[u8]> {
    extensions
        .app_data_dictionary()?
        .dictionary()
        .get(&component_id)
}

/// The removal an outbound Commit adds when its `updates` make the group
/// require `0x8011` while an opaque `0x8011` GroupContext entry another client
/// wrote is still present: the activation Commit must drop it atomically, or
/// its resulting state is invalid.
pub(crate) fn stray_account_proof_v3_removal(
    mls_group: &MlsGroup,
    updates: &[AppComponentData],
) -> Result<Option<AppComponentId>, EngineError> {
    if app_component_bytes(mls_group, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID).is_none()
        || required_app_components_of_group(mls_group)?
            .contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
    {
        return Ok(None);
    }
    for update in updates {
        if update.component_id == APP_COMPONENTS_COMPONENT_ID
            && decode_components_list(&update.data)
                .map_err(|e| EngineError::Serialize(format!("invalid app_components: {e}")))?
                .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
        {
            return Ok(Some(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
        }
    }
    Ok(None)
}

/// Refuse a GroupContext entry this client must never create: a
/// never-required LeafNode component's data belongs in leaves only
/// (device-tag-v1.md, "Registry"). An entry another client created stays
/// unknown data, so only local writes are refused.
pub(crate) fn refuse_local_group_context_entry(
    component_id: AppComponentId,
) -> Result<(), EngineError> {
    if NEVER_REQUIRED_APP_COMPONENTS.contains(&component_id)
        || CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS.contains(&component_id)
    {
        return Err(EngineError::Other(format!(
            "app component {component_id:#06x} lives only in LeafNodes and cannot be set in \
             GroupContext"
        )));
    }
    Ok(())
}

fn validate_initial_app_component(component: &AppComponentData) -> Result<(), EngineError> {
    refuse_local_group_context_entry(component.component_id)?;
    // A no-data component has no entry for a client to create
    // (app-components/README.md, "Placement"); the engine decides whether a
    // group requires it.
    if NO_DATA_APP_COMPONENTS.contains(&component.component_id) {
        return Err(EngineError::NoDataAppComponent {
            component_id: component.component_id,
        });
    }
    match component.component_id {
        APP_COMPONENTS_COMPONENT_ID
        | SAFE_AAD_COMPONENT_ID
        | ACCOUNT_IDENTITY_PROOF_COMPONENT_ID
        | ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID
        | GROUP_PROFILE_COMPONENT_ID
        | GROUP_ADMIN_POLICY_COMPONENT_ID
        | GROUP_LIFECYCLE_COMPONENT_ID
        | GROUP_REINIT_COMPONENT_ID => Err(EngineError::Other(
            "group creation request cannot override engine-owned app components".into(),
        )),
        NOSTR_ROUTING_COMPONENT_ID => decode_nostr_routing_v1(&component.data)
            .map(|_| ())
            .map_err(|e| EngineError::Serialize(format!("invalid Nostr routing component: {e}"))),
        GROUP_BLOSSOM_IMAGE_COMPONENT_ID => validate_group_image(&component.data),
        GROUP_AVATAR_URL_COMPONENT_ID => validate_group_avatar_url(&component.data),
        GROUP_MESSAGE_RETENTION_COMPONENT_ID => validate_message_retention(&component.data),
        AGENT_TEXT_STREAM_QUIC_COMPONENT_ID => validate_agent_text_stream_policy(&component.data),
        GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID => {
            validate_encrypted_media_policy_v1(&component.data)
        }
        GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID => {
            validate_encrypted_media_policy_v2(&component.data)
        }
        DEVICE_ROSTER_COMPONENT_ID => decode_device_roster_v1(&component.data)
            .map(|_| ())
            .map_err(|e| EngineError::Serialize(format!("invalid device roster state: {e}"))),
        _ => Ok(()),
    }
}

/// Validate every known component in a complete GroupContext dictionary.
/// Unknown optional components remain opaque and are intentionally accepted.
pub(crate) fn validate_app_component_dictionary(mls_group: &MlsGroup) -> Result<(), EngineError> {
    validate_app_component_dictionary_extensions(mls_group.extensions())
}

pub(crate) fn validate_app_component_dictionary_extensions(
    extensions: &Extensions<GroupContext>,
) -> Result<(), EngineError> {
    let Some(dictionary) = extensions.app_data_dictionary() else {
        return Ok(());
    };
    for entry in dictionary.dictionary().entries() {
        validate_app_component_bytes(entry.id(), entry.data())?;
    }
    Ok(())
}

pub(crate) fn validate_app_component_update(
    component: &AppComponentData,
) -> Result<(), EngineError> {
    validate_app_component_bytes(component.component_id, &component.data)
}

fn validate_app_component_bytes(
    component_id: AppComponentId,
    data: &[u8],
) -> Result<(), EngineError> {
    match component_id {
        APP_COMPONENTS_COMPONENT_ID => decode_components_list(data)
            .map(|_| ())
            .map_err(|e| EngineError::Serialize(format!("invalid app_components component: {e}"))),
        SAFE_AAD_COMPONENT_ID => Err(EngineError::Other(
            "safe_aad group-component state is not supported yet".into(),
        )),
        // `0x8011` bytes are opaque here: whether the entry may exist depends
        // on whether the group requires `0x8011`, which its callers check.
        ACCOUNT_IDENTITY_PROOF_COMPONENT_ID => Err(EngineError::Other(
            "account identity proof is LeafNode-only and cannot be updated in GroupContext".into(),
        )),
        GROUP_PROFILE_COMPONENT_ID => decode_group_profile(data).map(|_| ()),
        GROUP_ADMIN_POLICY_COMPONENT_ID => decode_admin_policy(data).map(|_| ()),
        NOSTR_ROUTING_COMPONENT_ID => decode_nostr_routing_v1(data)
            .map(|_| ())
            .map_err(|e| EngineError::Serialize(format!("invalid Nostr routing component: {e}"))),
        GROUP_BLOSSOM_IMAGE_COMPONENT_ID => validate_group_image(data),
        GROUP_AVATAR_URL_COMPONENT_ID => validate_group_avatar_url(data),
        GROUP_MESSAGE_RETENTION_COMPONENT_ID => validate_message_retention(data),
        AGENT_TEXT_STREAM_QUIC_COMPONENT_ID => validate_agent_text_stream_policy(data),
        GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID => validate_encrypted_media_policy_v1(data),
        GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID => validate_encrypted_media_policy_v2(data),
        GROUP_LIFECYCLE_COMPONENT_ID => {
            decode_group_lifecycle_v1(data)
                .map(|_| ())
                .map_err(|error| {
                    EngineError::Serialize(format!("invalid group lifecycle component: {error}"))
                })
        }
        GROUP_REINIT_COMPONENT_ID => {
            decode_group_reinit_origin_v1(data)
                .map(|_| ())
                .map_err(|error| {
                    EngineError::Serialize(format!("invalid group reinit component: {error}"))
                })
        }
        // Device-roster (`0x800e`) and unknown component bytes are context-dependent
        // or opaque here; `0x800e` is validated contextually in
        // `validate_device_roster_state`, `resolved_app_data_update`, and
        // `validate_initial_app_component`.
        _ => Ok(()),
    }
}

/// Validate all AppDataUpdate operations in one Commit as a batch.
///
/// Removal legality is evaluated against the resulting `app_components`
/// requirement list, not the parent epoch's list. That permits the spec's
/// atomic "unrequire and remove" operation while still failing closed if the
/// resulting epoch requires a component whose GroupContext data is removed.
pub(crate) enum AppDataUpdateBatchError {
    Authorization(&'static str),
    ReInitAuthorization(&'static str),
    Invalid(EngineError),
}

impl From<EngineError> for AppDataUpdateBatchError {
    fn from(error: EngineError) -> Self {
        match error {
            EngineError::ReInitAuthorizationFailed(reason) => Self::ReInitAuthorization(reason),
            other => Self::Invalid(other),
        }
    }
}

impl From<AppDataUpdateBatchError> for EngineError {
    fn from(err: AppDataUpdateBatchError) -> Self {
        match err {
            AppDataUpdateBatchError::Authorization(reason) => Self::Other(reason.into()),
            AppDataUpdateBatchError::ReInitAuthorization(reason) => {
                Self::ReInitAuthorizationFailed(reason)
            }
            AppDataUpdateBatchError::Invalid(other) => other,
        }
    }
}

pub(crate) fn validate_app_data_update_batch<'a>(
    mls_group: &MlsGroup,
    updates: impl IntoIterator<Item = &'a AppDataUpdateProposal>,
) -> Result<(), EngineError> {
    validate_app_data_update_batch_checked(mls_group, updates).map_err(EngineError::from)
}

pub(crate) fn validate_app_data_update_batch_checked<'a>(
    mls_group: &MlsGroup,
    updates: impl IntoIterator<Item = &'a AppDataUpdateProposal>,
) -> Result<(), AppDataUpdateBatchError> {
    let updates = updates.into_iter().collect::<Vec<_>>();
    validate_app_data_update_batch_against_checked(
        required_app_components_of_group(mls_group)?,
        crate::account_identity_proof::protocol_profile_of_group(mls_group)?,
        updates.iter().copied(),
    )?;
    // A roster diff is valid only against the parent it applies to.
    let roster_required = group_requires_device_roster(mls_group)?;
    for update in updates {
        if update.component_id() == DEVICE_ROSTER_COMPONENT_ID {
            resolved_app_data_update(
                roster_required,
                app_component_bytes(mls_group, DEVICE_ROSTER_COMPONENT_ID),
                update,
            )?;
        }
    }
    Ok(())
}

/// Validate the parts of an AppDataUpdate operation that are decidable before
/// a Commit supplies the complete proposal batch.
///
/// A standalone removal can be valid only together with another proposal that
/// un-requires the component in the same Commit. Therefore proposal admission
/// checks the operation's intrinsic encoding/removability here and defers the
/// resulting required-component rule to [`validate_app_data_update_batch`].
fn validate_standalone_app_data_update(update: &AppDataUpdateProposal) -> Result<(), EngineError> {
    match update.operation() {
        AppDataUpdateOperation::Update(data) => validate_app_component_update(&AppComponentData {
            component_id: update.component_id(),
            data: data.as_slice().to_vec(),
        }),
        AppDataUpdateOperation::Remove => validate_app_component_remove_against(
            &AppComponentSet::default(),
            update.component_id(),
        ),
    }
}

#[cfg(test)]
fn validate_app_data_update_batch_against<'a>(
    resulting_required: AppComponentSet,
    profile: ProtocolProfile,
    updates: impl IntoIterator<Item = &'a AppDataUpdateProposal>,
) -> Result<(), EngineError> {
    validate_app_data_update_batch_against_checked(resulting_required, profile, updates)
        .map_err(EngineError::from)
}

fn validate_app_data_update_batch_against_checked<'a>(
    mut resulting_required: AppComponentSet,
    profile: ProtocolProfile,
    updates: impl IntoIterator<Item = &'a AppDataUpdateProposal>,
) -> Result<(), AppDataUpdateBatchError> {
    let updates = updates.into_iter().collect::<Vec<_>>();
    let mut seen = BTreeSet::new();

    let prior_requires_reinit = resulting_required.contains(GROUP_REINIT_COMPONENT_ID);
    let prior_requires_v3 = resulting_required.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    for update in &updates {
        if !seen.insert(update.component_id()) {
            return Err(EngineError::Other(format!(
                "commit contains multiple AppDataUpdate operations for component {:#06x}",
                update.component_id()
            ))
            .into());
        }
        if update.component_id() == GROUP_REINIT_COMPONENT_ID {
            return Err(AppDataUpdateBatchError::ReInitAuthorization(
                "group_reinit_component_immutable",
            ));
        }
        if update.component_id() == APP_COMPONENTS_COMPONENT_ID {
            match update.operation() {
                AppDataUpdateOperation::Update(data) => {
                    resulting_required = AppComponentSet::from(
                        decode_components_list(data.as_slice()).map_err(|error| {
                            EngineError::Serialize(format!(
                                "invalid app_components component: {error}"
                            ))
                        })?,
                    );
                    reject_never_required_app_components(
                        &resulting_required,
                        "app_data_update app_components",
                    )?;
                    if !resulting_required.contains(GROUP_ADMIN_POLICY_COMPONENT_ID) {
                        return Err(EngineError::Other(
                            "commit is invalid: admin-policy component cannot be un-required"
                                .into(),
                        )
                        .into());
                    }
                    if profile == ProtocolProfile::Current
                        && !resulting_required.contains(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
                        && !resulting_required.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                    {
                        return Err(EngineError::InvalidAccountIdentityProof(
                            "commit is invalid: current-profile group must require 0x8009 or 0x8011"
                                .into(),
                        )
                        .into());
                    }
                    if prior_requires_v3
                        && !resulting_required.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                    {
                        return Err(AppDataUpdateBatchError::Authorization(
                            "app_components_unrequire_account_identity_proof_v3",
                        ));
                    }
                    if resulting_required.contains(GROUP_REINIT_COMPONENT_ID)
                        != prior_requires_reinit
                    {
                        return Err(AppDataUpdateBatchError::ReInitAuthorization(
                            "group_reinit_component_immutable",
                        ));
                    }
                }
                AppDataUpdateOperation::Remove => {
                    return Err(EngineError::Other(
                        "app_components component cannot be removed".into(),
                    )
                    .into());
                }
            }
        }
    }

    // On the current profile a required no-data component has no state to
    // keep, so the Commit that activates account-devices may remove an entry
    // left under its id (account-devices-v1.md, "Data"). Legacy groups keep
    // the rule for every required id.
    if profile == ProtocolProfile::Current {
        for component_id in NO_DATA_APP_COMPONENTS {
            resulting_required.ids.remove(&component_id);
        }
    }
    // `0x8011` data is LeafNode-only once required, so a Commit that
    // activates `0x8011` may remove an opaque entry left under its id; the
    // resulting-state check rejects one it keeps or writes.
    resulting_required
        .ids
        .remove(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    for update in updates {
        if update.component_id() == GROUP_REINIT_COMPONENT_ID {
            return Err(AppDataUpdateBatchError::ReInitAuthorization(
                "group_reinit_component_immutable",
            ));
        }
        if update.component_id() == ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID && prior_requires_v3 {
            return Err(EngineError::Other(
                "account identity proof 0x8011 is LeafNode-only in a group that requires it".into(),
            )
            .into());
        }
        match update.operation() {
            AppDataUpdateOperation::Update(data) => {
                validate_app_component_update(&AppComponentData {
                    component_id: update.component_id(),
                    data: data.as_slice().to_vec(),
                })?;
            }
            AppDataUpdateOperation::Remove => {
                validate_app_component_remove_against(&resulting_required, update.component_id())?;
            }
        }
    }
    Ok(())
}

fn validate_app_component_remove_against(
    resulting_required: &AppComponentSet,
    component_id: AppComponentId,
) -> Result<(), EngineError> {
    if component_id == APP_COMPONENTS_COMPONENT_ID {
        return Err(EngineError::Other(
            "app_components component cannot be removed".into(),
        ));
    }
    if component_id == SAFE_AAD_COMPONENT_ID {
        return Err(EngineError::Other(
            "safe_aad group-component state is not supported yet".into(),
        ));
    }
    if component_id == ACCOUNT_IDENTITY_PROOF_COMPONENT_ID {
        return Err(EngineError::Other(
            "account identity proof is LeafNode-only and cannot be removed in GroupContext".into(),
        ));
    }
    if component_id == GROUP_ADMIN_POLICY_COMPONENT_ID {
        return Err(EngineError::Other(
            "group admin policy component cannot be removed".into(),
        ));
    }
    if component_id == GROUP_LIFECYCLE_COMPONENT_ID {
        return Err(EngineError::Other(
            "group lifecycle component cannot be removed".into(),
        ));
    }
    if component_id == GROUP_REINIT_COMPONENT_ID {
        return Err(EngineError::ReInitAuthorizationFailed(
            "group_reinit_component_immutable",
        ));
    }
    if resulting_required.contains(component_id) {
        return Err(EngineError::Other(
            "required Marmot app components cannot be removed".into(),
        ));
    }
    Ok(())
}

fn validate_group_avatar_url(bytes: &[u8]) -> Result<(), EngineError> {
    decode_group_avatar_url_v1(bytes)
        .map(|_| ())
        .map_err(|e| EngineError::Serialize(format!("invalid group avatar URL component: {e}")))
}

fn validate_group_image(bytes: &[u8]) -> Result<(), EngineError> {
    decode_group_blossom_image_v1(bytes)
        .map(|_| ())
        .map_err(|e| EngineError::Serialize(format!("invalid group image component: {e}")))
}

/// Return the rejection reason if `processed` carries SafeAAD items for
/// protocol components whose payloads are forbidden in SafeAAD (`0x8010` ReInit,
/// `0x8014` KeyPackage-only welcome wrap key, or leaf-only `0x8009`/`0x8011`
/// account proofs).
pub(crate) fn forbidden_safe_aad_component(
    processed: &openmls::prelude::ProcessedMessage,
) -> Option<&'static str> {
    if processed.safe_aad_item(GROUP_REINIT_COMPONENT_ID).is_some() {
        return Some("safe_aad_carries_group_reinit");
    }
    if processed
        .safe_aad_item(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)
        .is_some()
    {
        return Some("safe_aad_carries_welcome_wrap_key");
    }
    if CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS
        .iter()
        .any(|id| processed.safe_aad_item(*id).is_some())
    {
        return Some("safe_aad_carries_leaf_only_account_proof");
    }
    None
}

/// Whether avatar/image component bytes encode a *present* avatar. An empty
/// avatar-url or an all-empty blossom-image is the canonical "absent" encoding
/// (see `encode_group_avatar_url_v1`) and is equivalent to the component being
/// missing entirely. Unparseable bytes are treated as present (conservative:
/// surface a change rather than silently drop one).
pub(crate) fn avatar_component_present(component_id: AppComponentId, bytes: &[u8]) -> bool {
    match component_id {
        GROUP_AVATAR_URL_COMPONENT_ID => {
            decode_group_avatar_url_v1(bytes).map_or(true, |avatar| !avatar.url.is_empty())
        }
        GROUP_BLOSSOM_IMAGE_COMPONENT_ID => group_image_present(bytes),
        _ => true,
    }
}

fn group_image_present(bytes: &[u8]) -> bool {
    decode_group_blossom_image_v1(bytes).map_or(true, |image| image.is_present())
}

pub(crate) fn decode_message_retention(bytes: &[u8]) -> Result<u64, EngineError> {
    if bytes.len() != 8 {
        return Err(EngineError::Serialize(format!(
            "message-retention component must be 8 bytes, got {}",
            bytes.len()
        )));
    }
    let mut encoded = [0u8; 8];
    encoded.copy_from_slice(bytes);
    Ok(u64::from_be_bytes(encoded))
}

fn validate_message_retention(bytes: &[u8]) -> Result<(), EngineError> {
    decode_message_retention(bytes)?;
    Ok(())
}

fn validate_agent_text_stream_policy(bytes: &[u8]) -> Result<(), EngineError> {
    AgentTextStreamQuicPolicyV1::decode_component_state(bytes)
        .map(|_| ())
        .map_err(|e| EngineError::Serialize(format!("invalid agent text stream component: {e}")))
}

fn validate_encrypted_media_policy_v1(bytes: &[u8]) -> Result<(), EngineError> {
    decode_encrypted_media_policy_v1(bytes)
        .map(|_| ())
        .map_err(|e| EngineError::Serialize(format!("invalid encrypted media V1 component: {e}")))
}

fn validate_encrypted_media_policy_v2(bytes: &[u8]) -> Result<(), EngineError> {
    decode_encrypted_media_policy_v2(bytes)
        .map(|_| ())
        .map_err(|e| EngineError::Serialize(format!("invalid encrypted media V2 component: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::app_components::default_group_components;
    use openmls::extensions::RequiredCapabilitiesExtension;
    use openmls_traits::OpenMlsProvider;

    fn current_profile_extensions(
        required_components: impl IntoIterator<Item = AppComponentId>,
        include_admin_state: bool,
        include_leaf_only_proof_state: bool,
        required_extensions: &[ExtensionType],
        required_proposals: &[ProposalType],
    ) -> Extensions<GroupContext> {
        let required_components = required_components.into_iter().collect();
        let mut dictionary = AppDataDictionary::new();
        dictionary.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&required_components),
        );
        if include_admin_state {
            dictionary.insert(
                GROUP_ADMIN_POLICY_COMPONENT_ID,
                encode_admin_policy(&[[1; 32]]).unwrap(),
            );
        }
        if include_leaf_only_proof_state {
            dictionary.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, vec![0; 104]);
        }
        Extensions::from_vec(vec![
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                required_extensions,
                required_proposals,
                &[],
            )),
            Extension::AppDataDictionary(AppDataDictionaryExtension::new(dictionary)),
        ])
        .unwrap()
    }

    /// `group_tree_leaves` borrows exactly the leaves, at exactly the leaf
    /// indices and with the same contents, that the exported ratchet tree's
    /// serde form carries, across a blank middle leaf and trimmed trailing
    /// blanks.
    #[test]
    fn group_tree_leaves_match_the_exported_ratchet_tree() {
        use crate::engine::DEFAULT_CIPHERSUITE;
        use openmls::prelude::{
            BasicCredential, CredentialWithKey, KeyPackage, MlsGroupCreateConfig,
        };
        use openmls::treesync::Node;
        use openmls_basic_credential::SignatureKeyPair;

        let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
        let member = |name: &[u8]| {
            let signer = SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm()).unwrap();
            let credential = CredentialWithKey {
                credential: BasicCredential::new(name.to_vec()).into(),
                signature_key: signer.public().into(),
            };
            (signer, credential)
        };
        let (signer, credential) = member(b"alice");
        let mut group = MlsGroup::new(
            &provider,
            &signer,
            &MlsGroupCreateConfig::builder()
                .ciphersuite(DEFAULT_CIPHERSUITE)
                .build(),
            credential,
        )
        .unwrap();
        let key_packages = [b"bob".as_slice(), b"carol", b"dave"].map(|name| {
            let (signer, credential) = member(name);
            KeyPackage::builder()
                .build(DEFAULT_CIPHERSUITE, &provider, &signer, credential)
                .unwrap()
                .key_package()
                .clone()
        });
        group
            .add_members(&provider, &signer, &key_packages)
            .unwrap();
        group.merge_pending_commit(&provider).unwrap();
        group
            .remove_members(
                &provider,
                &signer,
                &[LeafNodeIndex::new(1), LeafNodeIndex::new(3)],
            )
            .unwrap();
        group.merge_pending_commit(&provider).unwrap();

        let exported: Vec<Option<Node>> =
            serde_json::from_value(serde_json::to_value(group.export_ratchet_tree()).unwrap())
                .unwrap();
        let reference = exported
            .into_iter()
            .enumerate()
            .filter_map(|(node_index, node)| match node {
                Some(Node::LeafNode(leaf)) => Some((u32::try_from(node_index / 2).unwrap(), *leaf)),
                _ => None,
            })
            .collect::<Vec<_>>();
        let borrowed = group_tree_leaves(&group)
            .map(|(index, leaf)| (index.u32(), leaf.clone()))
            .collect::<Vec<_>>();
        assert_eq!(
            borrowed.iter().map(|(index, _)| *index).collect::<Vec<_>>(),
            [0, 2]
        );
        assert_eq!(borrowed, reference);
    }

    /// Build the group-creation `app_data_dictionary` for `required` with no
    /// initial component bytes, then assert that every entry the engine writes
    /// passes the engine's own `validate_app_component_update`. Regression for
    /// mdk#174: the engine wrote zero bytes for a required blossom-image
    /// at creation, which its own `validate_group_image` rejects.
    fn assert_creation_state_self_validates(required: AppComponentSet) {
        let initial = InitialComponentState {
            name: "name".to_string(),
            description: "desc".to_string(),
            admins: vec![[7u8; 32]],
            app_components: Vec::new(),
            optional_app_components: Vec::new(),
        };
        let ext = app_data_dictionary_extension_for_group(&required, &initial)
            .expect("creation dictionary should build");
        let Extension::AppDataDictionary(ext) = ext else {
            panic!("expected an AppDataDictionary extension");
        };
        let actual_ids: BTreeSet<_> = ext.dictionary().entries().map(|entry| entry.id()).collect();
        let expected_ids = required
            .ids
            .iter()
            .copied()
            .chain([APP_COMPONENTS_COMPONENT_ID])
            .collect::<BTreeSet<_>>();
        assert_eq!(actual_ids, expected_ids);
        if required.contains(GROUP_BLOSSOM_IMAGE_COMPONENT_ID) {
            assert_eq!(
                ext.dictionary().get(&GROUP_BLOSSOM_IMAGE_COMPONENT_ID),
                Some([0u8; 5].as_slice())
            );
        }
        for entry in ext.dictionary().entries() {
            // `app_components` itself is the negotiated id list, validated via
            // the update path's APP_COMPONENTS_COMPONENT_ID arm — include it.
            let component = AppComponentData {
                component_id: entry.id(),
                data: entry.data().to_vec(),
            };
            let component_id = component.component_id;
            validate_app_component_update(&component).unwrap_or_else(|e| {
                panic!(
                    "engine wrote component {component_id:#06x} at creation that its own \
                     validator rejects: {e:?}"
                )
            });
        }
    }

    #[test]
    fn every_build_may_advertise_the_device_roster() {
        let supported = AppComponentSet::new([DEVICE_ROSTER_COMPONENT_ID]);
        validate_supported_app_components(&supported).unwrap();
    }

    #[test]
    fn group_creation_blossom_image_state_self_validates() {
        let mut ids = BTreeSet::new();
        ids.insert(GROUP_BLOSSOM_IMAGE_COMPONENT_ID);
        assert_creation_state_self_validates(AppComponentSet::from(ids));
    }

    #[test]
    fn group_creation_full_required_set_self_validates() {
        let ids: BTreeSet<AppComponentId> = [
            GROUP_PROFILE_COMPONENT_ID,
            GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
            GROUP_ADMIN_POLICY_COMPONENT_ID,
        ]
        .into_iter()
        .collect();
        assert_creation_state_self_validates(AppComponentSet::from(ids));
    }

    #[test]
    fn leaf_dictionary_advertises_app_components_and_understands_safe_aad() {
        let mut supported = AppComponentSet::from(default_group_components());
        supported.insert(NOSTR_ROUTING_COMPONENT_ID);

        let ext = leaf_app_components_extension(&supported, None, None).unwrap();
        let Extension::AppDataDictionary(ext) = ext else {
            panic!("expected an AppDataDictionary extension");
        };
        let dictionary = ext.dictionary();

        let advertised = decode_components_list(
            dictionary
                .get(&APP_COMPONENTS_COMPONENT_ID)
                .expect("leaf has app_components entry"),
        )
        .unwrap();
        assert!(advertised.contains(&APP_COMPONENTS_COMPONENT_ID));
        assert!(advertised.contains(&GROUP_PROFILE_COMPONENT_ID));
        assert!(advertised.contains(&GROUP_ADMIN_POLICY_COMPONENT_ID));
        assert!(advertised.contains(&NOSTR_ROUTING_COMPONENT_ID));

        let safe_aad = decode_components_list(
            dictionary
                .get(&SAFE_AAD_COMPONENT_ID)
                .expect("leaf has safe_aad support entry"),
        )
        .unwrap();
        assert!(
            safe_aad.is_empty(),
            "MDK understands safe_aad but does not yet use SafeAAD components"
        );
    }

    #[test]
    fn group_creation_dictionary_does_not_enable_safe_aad_framing() {
        let required = AppComponentSet::from(default_group_components());
        let initial = InitialComponentState {
            name: "name".to_string(),
            description: "desc".to_string(),
            admins: vec![[7u8; 32]],
            app_components: Vec::new(),
            optional_app_components: Vec::new(),
        };

        let ext = app_data_dictionary_extension_for_group(&required, &initial)
            .expect("creation dictionary should build");
        let Extension::AppDataDictionary(ext) = ext else {
            panic!("expected an AppDataDictionary extension");
        };

        assert!(
            ext.dictionary().get(&SAFE_AAD_COMPONENT_ID).is_none(),
            "a GroupContext safe_aad entry would require SafeAAD-framed authenticated_data"
        );
    }

    #[test]
    fn safe_aad_group_state_is_rejected_until_aad_framing_exists() {
        let component = AppComponentData {
            component_id: SAFE_AAD_COMPONENT_ID,
            data: encode_components_list(&BTreeSet::new()),
        };

        assert!(matches!(validate_initial_app_component(&component),
            Err(EngineError::Other(reason)) if reason == "group creation request cannot override engine-owned app components"));
        assert!(matches!(validate_app_component_update(&component),
            Err(EngineError::Other(reason)) if reason == "safe_aad group-component state is not supported yet"));
    }

    #[test]
    fn withdrawn_join_authorization_id_validates_like_an_unassigned_id() {
        // The registry withdrew 0x800a (marmot#427). Every validator that once
        // refused it now answers exactly as for an id the registry never
        // assigned: opaque optional data passes, and requiring it fails closed.
        const WITHDRAWN_JOIN_AUTHORIZATION_ID: AppComponentId = 0x800a;
        const UNASSIGNED_PROTOCOL_ID: AppComponentId = 0xefff;
        for component_id in [WITHDRAWN_JOIN_AUTHORIZATION_ID, UNASSIGNED_PROTOCOL_ID] {
            let component = AppComponentData {
                component_id,
                data: vec![0; 104],
            };
            validate_initial_app_component(&component).expect("opaque initial data");
            validate_app_component_update(&component).expect("opaque update");
            validate_standalone_app_data_update(&AppDataUpdateProposal::update(
                component_id,
                component.data.clone(),
            ))
            .expect("opaque standalone update");

            let mandatory = [
                GROUP_ADMIN_POLICY_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
            ];
            let with_data = |required: &[AppComponentId]| {
                let extensions = current_profile_extensions(
                    required.iter().copied(),
                    true,
                    false,
                    &[ExtensionType::AppDataDictionary],
                    &[ProposalType::AppDataUpdate],
                );
                let mut dictionary = extensions
                    .app_data_dictionary()
                    .unwrap()
                    .dictionary()
                    .clone();
                dictionary.insert(component_id, component.data.clone());
                Extensions::from_vec(vec![
                    Extension::RequiredCapabilities(
                        extensions.required_capabilities().unwrap().clone(),
                    ),
                    Extension::AppDataDictionary(AppDataDictionaryExtension::new(dictionary)),
                ])
                .unwrap()
            };
            validate_current_profile_group_context(&with_data(&mandatory), "optional")
                .expect("unknown optional state is preserved");
            let error = validate_current_profile_group_context(
                &with_data(&[mandatory[0], mandatory[1], component_id]),
                "required",
            )
            .expect_err("unknown required component fails closed");
            assert!(
                error.to_string().contains(&format!(
                    "unsupported required component {component_id:#06x}"
                )),
                "{error}"
            );
        }
    }

    #[test]
    fn device_tag_is_never_required_and_unknown_data_in_group_context() {
        // device-tag-v1.md, "Registry": an entry another client put in the
        // GroupContext is unknown data, a group that requires the id is
        // invalid, and this client never creates such an entry.
        let component = AppComponentData {
            component_id: DEVICE_TAG_COMPONENT_ID,
            data: vec![0x77; 128],
        };
        validate_app_component_update(&component).expect("received entry is unknown data");
        validate_standalone_app_data_update(&AppDataUpdateProposal::update(
            DEVICE_TAG_COMPONENT_ID,
            component.data.clone(),
        ))
        .expect("received standalone update is unknown data");

        let mandatory = [
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
        ];
        let with_entry = |required: &[AppComponentId]| {
            let extensions = current_profile_extensions(
                required.iter().copied(),
                true,
                false,
                &[ExtensionType::AppDataDictionary],
                &[ProposalType::AppDataUpdate],
            );
            let mut dictionary = extensions
                .app_data_dictionary()
                .unwrap()
                .dictionary()
                .clone();
            dictionary.insert(DEVICE_TAG_COMPONENT_ID, component.data.clone());
            Extensions::from_vec(vec![
                Extension::RequiredCapabilities(
                    extensions.required_capabilities().unwrap().clone(),
                ),
                Extension::AppDataDictionary(AppDataDictionaryExtension::new(dictionary)),
            ])
            .unwrap()
        };
        validate_current_profile_group_context(&with_entry(&mandatory), "optional")
            .expect("an unrequired GroupContext entry is unknown data");
        let error = validate_current_profile_group_context(
            &with_entry(&[mandatory[0], mandatory[1], DEVICE_TAG_COMPONENT_ID]),
            "required",
        )
        .expect_err("no group may require the device tag");
        assert!(
            error
                .to_string()
                .contains("unsupported required component 0x800f"),
            "{error}"
        );

        for result in [
            validate_initial_app_component(&component),
            refuse_local_group_context_entry(DEVICE_TAG_COMPONENT_ID),
        ] {
            assert!(
                matches!(result, Err(EngineError::Other(reason)) if reason ==
                "app component 0x800f lives only in LeafNodes and cannot be set in GroupContext")
            );
        }
        refuse_local_group_context_entry(DEVICE_ROSTER_COMPONENT_ID)
            .expect("only never-required LeafNode ids are refused");
    }

    #[test]
    fn leaf_instance_is_never_required_and_unknown_data_in_group_context() {
        let component = AppComponentData {
            component_id: LEAF_INSTANCE_COMPONENT_ID,
            data: vec![0xaa; 32],
        };
        validate_app_component_update(&component).expect("received entry is unknown data");
        validate_standalone_app_data_update(&AppDataUpdateProposal::update(
            LEAF_INSTANCE_COMPONENT_ID,
            component.data.clone(),
        ))
        .expect("received standalone update is unknown data");

        let mandatory = [
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
        ];
        let with_entry = |required: &[AppComponentId]| {
            let extensions = current_profile_extensions(
                required.iter().copied(),
                true,
                false,
                &[ExtensionType::AppDataDictionary],
                &[ProposalType::AppDataUpdate],
            );
            let mut dictionary = extensions
                .app_data_dictionary()
                .unwrap()
                .dictionary()
                .clone();
            dictionary.insert(LEAF_INSTANCE_COMPONENT_ID, component.data.clone());
            Extensions::from_vec(vec![
                Extension::RequiredCapabilities(
                    extensions.required_capabilities().unwrap().clone(),
                ),
                Extension::AppDataDictionary(AppDataDictionaryExtension::new(dictionary)),
            ])
            .unwrap()
        };
        validate_current_profile_group_context(&with_entry(&mandatory), "optional")
            .expect("an unrequired GroupContext entry is unknown data");
        let error = validate_current_profile_group_context(
            &with_entry(&[mandatory[0], mandatory[1], LEAF_INSTANCE_COMPONENT_ID]),
            "required",
        )
        .expect_err("no group may require leaf_instance");
        assert!(
            error
                .to_string()
                .contains("unsupported required component 0x8013"),
            "{error}"
        );

        let batch_err = validate_app_data_update_batch_against(
            AppComponentSet::new(mandatory),
            ProtocolProfile::Legacy,
            &[AppDataUpdateProposal::update(
                APP_COMPONENTS_COMPONENT_ID,
                encode_components_list(&BTreeSet::from([
                    mandatory[0],
                    mandatory[1],
                    LEAF_INSTANCE_COMPONENT_ID,
                ])),
            )],
        )
        .expect_err("legacy batch update also forbids requiring 0x8013");
        assert!(batch_err.to_string().contains("0x8013"), "{batch_err}");

        for result in [
            validate_initial_app_component(&component),
            refuse_local_group_context_entry(LEAF_INSTANCE_COMPONENT_ID),
        ] {
            assert!(
                matches!(result, Err(EngineError::Other(reason)) if reason ==
                "app component 0x8013 lives only in LeafNodes and cannot be set in GroupContext")
            );
        }
    }

    #[test]
    fn blossom_image_requires_canonical_media_type() {
        let component = |media_type: &[u8]| {
            encode_component_vectors(&[&[1u8; 32], &[2u8; 32], &[3u8; 12], &[4u8; 32], media_type])
        };

        for canonical in [b"image/png".as_slice(), b"image/jpeg".as_slice()] {
            validate_group_image(&component(canonical)).expect("canonical media type");
        }
        for (non_canonical, expected) in [
            (
                b"Image/PNG".as_slice(),
                "group image media type is not canonical",
            ),
            (
                b"image/png; charset=utf-8".as_slice(),
                "group image media type is not canonical",
            ),
            (
                b"image/jpg".as_slice(),
                "group image media type is not canonical",
            ),
            (
                b" image/png ".as_slice(),
                "group image media type is not canonical",
            ),
            (
                b"image/png/extra".as_slice(),
                "media type must contain exactly one slash",
            ),
            (
                b"image/(png)".as_slice(),
                "media type contains an invalid token byte",
            ),
        ] {
            assert!(
                matches!(validate_group_image(&component(non_canonical)),
                Err(EngineError::Serialize(reason)) if reason == format!("invalid group image component: {expected}")),
                "media type {:?}",
                String::from_utf8_lossy(non_canonical)
            );
        }
    }

    #[test]
    fn absent_blossom_image_is_five_empty_fields() {
        // The canonical absent encoding is five zero-length var-bytes fields:
        // 5 bytes of 0x00, not an empty Vec.
        let absent = encode_component_vectors(&[&[], &[], &[], &[], &[]]);
        assert_eq!(absent, vec![0u8; 5]);
        // It must round-trip through the image validator as "absent".
        validate_group_image(&absent).expect("five-empty-fields is the absent state");
        // The previous (buggy) zero-byte encoding must NOT validate.
        assert!(
            matches!(validate_group_image(&[]), Err(EngineError::Serialize(reason))
            if reason == "invalid group image component: group image hash length decode failed: missing QUIC varint")
        );
    }

    #[test]
    fn message_retention_state_is_big_endian_seconds() {
        assert_eq!(decode_message_retention(&42u64.to_be_bytes()).unwrap(), 42);
        assert_eq!(decode_message_retention(&0u64.to_be_bytes()).unwrap(), 0);
        assert!(
            matches!(decode_message_retention(&[0u8; 7]), Err(EngineError::Serialize(reason))
            if reason == "message-retention component must be 8 bytes, got 7")
        );
    }

    #[test]
    fn admin_policy_validation_error_names_the_orphaned_admin_without_displaying_ids() {
        let secret_group_id = GroupId::new(vec![0xA5; 32]);
        let error = reject_admins_without_member_accounts(
            &[[0x11; 32]],
            &BTreeSet::new(),
            &secret_group_id,
        )
        .unwrap_err();

        // The typed refusal carries both ids for callers that need them...
        match &error {
            EngineError::UnknownMember { group_id, member } => {
                assert_eq!(group_id, &secret_group_id);
                assert_eq!(member.as_slice(), [0x11; 32]);
            }
            other => panic!("expected UnknownMember, got {other:?}"),
        }
        // ...while the display string, which the audit log records verbatim,
        // stays free of them.
        assert!(!error.to_string().contains(&hex::encode([0xA5; 32])));
        assert!(!error.to_string().contains(&hex::encode([0x11; 32])));
    }

    #[test]
    fn app_data_update_batch_rejects_duplicate_component_operations() {
        let updates = [
            AppDataUpdateProposal::update(GROUP_PROFILE_COMPONENT_ID, vec![0, 0]),
            AppDataUpdateProposal::remove(GROUP_PROFILE_COMPONENT_ID),
        ];

        let error = validate_app_data_update_batch_against(
            AppComponentSet::default(),
            ProtocolProfile::Current,
            updates.iter(),
        )
        .expect_err("one operation per component id");

        assert!(error.to_string().contains("multiple AppDataUpdate"));
    }

    #[test]
    fn app_data_update_batch_allows_atomic_unrequire_and_remove() {
        let initial = AppComponentSet::new([
            GROUP_PROFILE_COMPONENT_ID,
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
            GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
        ]);
        let resulting = [
            GROUP_PROFILE_COMPONENT_ID,
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
        ]
        .into_iter()
        .collect();
        let updates = [
            AppDataUpdateProposal::update(
                APP_COMPONENTS_COMPONENT_ID,
                encode_components_list(&resulting),
            ),
            AppDataUpdateProposal::remove(GROUP_BLOSSOM_IMAGE_COMPONENT_ID),
        ];

        validate_app_data_update_batch_against(initial, ProtocolProfile::Current, updates.iter())
            .expect("the component is optional in the resulting epoch");
    }

    #[test]
    fn app_data_update_batch_enforces_account_proof_anti_downgrade_and_v2_sunset() {
        let with_both = AppComponentSet::new([
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
        ]);

        let neither_proof = [GROUP_ADMIN_POLICY_COMPONENT_ID].into_iter().collect();
        let neither_err = validate_app_data_update_batch_against_checked(
            with_both.clone(),
            ProtocolProfile::Current,
            [AppDataUpdateProposal::update(
                APP_COMPONENTS_COMPONENT_ID,
                encode_components_list(&neither_proof),
            )]
            .iter(),
        )
        .expect_err("current-profile groups must require 0x8009 or 0x8011");
        assert!(matches!(
            neither_err,
            AppDataUpdateBatchError::Invalid(EngineError::InvalidAccountIdentityProof(ref reason))
                if reason.contains("0x8009 or 0x8011")
        ));

        let v3_only = [
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
        ]
        .into_iter()
        .collect();
        assert!(
            validate_app_data_update_batch_against_checked(
                with_both,
                ProtocolProfile::Current,
                [AppDataUpdateProposal::update(
                    APP_COMPONENTS_COMPONENT_ID,
                    encode_components_list(&v3_only),
                )]
                .iter(),
            )
            .is_ok(),
            "0x8009 may be un-required once 0x8011 is required"
        );

        let v3_initial = AppComponentSet::new([
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
        ]);
        let v2_only = [
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
        ]
        .into_iter()
        .collect();
        let downgrade_err = validate_app_data_update_batch_against_checked(
            v3_initial,
            ProtocolProfile::Current,
            [AppDataUpdateProposal::update(
                APP_COMPONENTS_COMPONENT_ID,
                encode_components_list(&v2_only),
            )]
            .iter(),
        )
        .expect_err("dropping 0x8011 once required must fail authorization");
        assert!(matches!(
            downgrade_err,
            AppDataUpdateBatchError::Authorization(
                "app_components_unrequire_account_identity_proof_v3"
            )
        ));
    }

    #[test]
    fn standalone_app_data_remove_defers_batch_dependent_requirement_check() {
        let optional_remove = AppDataUpdateProposal::remove(GROUP_BLOSSOM_IMAGE_COMPONENT_ID);
        validate_standalone_app_data_update(&optional_remove)
            .expect("a later commit may atomically unrequire and remove the component");

        let intrinsic_remove = AppDataUpdateProposal::remove(APP_COMPONENTS_COMPONENT_ID);
        assert!(
            matches!(validate_standalone_app_data_update(&intrinsic_remove),
            Err(EngineError::Other(reason)) if reason == "app_components component cannot be removed")
        );
    }

    #[test]
    fn app_data_update_batch_rejects_removing_resulting_required_component() {
        let initial = AppComponentSet::new([
            GROUP_PROFILE_COMPONENT_ID,
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
        ]);
        let updates = [AppDataUpdateProposal::remove(
            GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
        )];

        let error = validate_app_data_update_batch_against(
            initial,
            ProtocolProfile::Current,
            updates.iter(),
        )
        .expect_err("required state must remain present");

        assert!(error.to_string().contains("required Marmot app components"));
    }

    #[test]
    fn required_account_devices_entry_is_removable_only_on_the_current_profile() {
        let required = AppComponentSet::new([
            GROUP_PROFILE_COMPONENT_ID,
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            ACCOUNT_DEVICES_COMPONENT_ID,
        ]);
        let updates = [AppDataUpdateProposal::remove(ACCOUNT_DEVICES_COMPONENT_ID)];

        validate_app_data_update_batch_against(
            required.clone(),
            ProtocolProfile::Current,
            updates.iter(),
        )
        .expect("a no-data component has no state to keep");
        // On a legacy group 0x800d is an opaque id, whose required data stays.
        assert!(
            matches!(validate_app_data_update_batch_against(required, ProtocolProfile::Legacy, updates.iter()),
            Err(EngineError::Other(reason)) if reason == "required Marmot app components cannot be removed")
        );
    }

    #[test]
    fn current_profile_group_context_requires_the_complete_mandatory_set() {
        struct Case {
            label: &'static str,
            components: Vec<AppComponentId>,
            admin_state: bool,
            proof_state: bool,
            extensions: Vec<ExtensionType>,
            proposals: Vec<ProposalType>,
            expected_error: &'static str,
        }
        let mandatory = vec![
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
        ];
        let cases = [
            Case {
                label: "missing admin requirement",
                components: vec![ACCOUNT_IDENTITY_PROOF_COMPONENT_ID],
                admin_state: true,
                proof_state: false,
                extensions: vec![ExtensionType::AppDataDictionary],
                proposals: vec![ProposalType::AppDataUpdate],
                expected_error: "0x8003",
            },
            Case {
                label: "missing proof requirement",
                components: vec![GROUP_ADMIN_POLICY_COMPONENT_ID],
                admin_state: true,
                proof_state: false,
                extensions: vec![ExtensionType::AppDataDictionary],
                proposals: vec![ProposalType::AppDataUpdate],
                expected_error: "0x8009",
            },
            Case {
                label: "missing admin state",
                components: mandatory.clone(),
                admin_state: false,
                proof_state: false,
                extensions: vec![ExtensionType::AppDataDictionary],
                proposals: vec![ProposalType::AppDataUpdate],
                expected_error: "has no GroupContext state",
            },
            Case {
                label: "proof incorrectly in GroupContext",
                components: mandatory.clone(),
                admin_state: true,
                proof_state: true,
                extensions: vec![ExtensionType::AppDataDictionary],
                proposals: vec![ProposalType::AppDataUpdate],
                expected_error: "leaf-only account proof",
            },
            Case {
                label: "unknown required component",
                components: vec![
                    GROUP_ADMIN_POLICY_COMPONENT_ID,
                    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
                    0xF301,
                ],
                admin_state: true,
                proof_state: false,
                extensions: vec![ExtensionType::AppDataDictionary],
                proposals: vec![ProposalType::AppDataUpdate],
                expected_error: "unsupported required component 0xf301",
            },
            Case {
                label: "missing dictionary capability",
                components: mandatory.clone(),
                admin_state: true,
                proof_state: false,
                extensions: vec![],
                proposals: vec![ProposalType::AppDataUpdate],
                expected_error: "not a required extension",
            },
            Case {
                label: "missing update capability",
                components: mandatory,
                admin_state: true,
                proof_state: false,
                extensions: vec![ExtensionType::AppDataDictionary],
                proposals: vec![],
                expected_error: "not a required proposal",
            },
        ];

        for case in cases {
            let extensions = current_profile_extensions(
                case.components,
                case.admin_state,
                case.proof_state,
                &case.extensions,
                &case.proposals,
            );
            let error = validate_current_profile_group_context(&extensions, case.label)
                .expect_err(case.label);
            assert!(
                error.to_string().contains(case.expected_error),
                "{}: {error}",
                case.label
            );
        }
    }

    #[test]
    fn current_profile_group_context_accepts_unknown_optional_state() {
        let mut extensions = current_profile_extensions(
            [
                GROUP_ADMIN_POLICY_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
            ],
            true,
            false,
            &[ExtensionType::AppDataDictionary],
            &[ProposalType::AppDataUpdate],
        );
        let mut dictionary = extensions
            .app_data_dictionary()
            .unwrap()
            .dictionary()
            .clone();
        dictionary.insert(0xF301, vec![0xde, 0xad, 0xbe, 0xef]);
        extensions = Extensions::from_vec(vec![
            Extension::RequiredCapabilities(extensions.required_capabilities().unwrap().clone()),
            Extension::AppDataDictionary(AppDataDictionaryExtension::new(dictionary)),
        ])
        .unwrap();

        validate_current_profile_group_context(&extensions, "test")
            .expect("unknown optional component state is opaque");
    }

    #[test]
    fn current_profile_rejects_frozen_encrypted_media_v1() {
        let extensions = current_profile_extensions(
            [
                GROUP_ADMIN_POLICY_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
                GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
            ],
            true,
            false,
            &[ExtensionType::AppDataDictionary],
            &[ProposalType::AppDataUpdate],
        );
        let error = validate_current_profile_group_context(&extensions, "test").unwrap_err();
        assert!(
            error.to_string().contains("encrypted-media V1"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn encrypted_media_component_ids_do_not_reinterpret_each_others_bytes() {
        let v1 = cgka_traits::app_components::EncryptedMediaPolicyV1::blossom_default(
            ["https://blossom.primal.net".to_owned()],
            false,
        )
        .unwrap();
        let v1 = cgka_traits::app_components::encode_encrypted_media_policy_v1(&v1).unwrap();
        let v2 = cgka_traits::app_components::EncryptedMediaPolicyV2::blossom_default([
            "https://blossom.primal.net".to_owned(),
        ])
        .unwrap();
        let v2 = cgka_traits::app_components::encode_encrypted_media_policy_v2(&v2).unwrap();

        validate_initial_app_component(&AppComponentData {
            component_id: GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
            data: v1.clone(),
        })
        .unwrap();
        validate_initial_app_component(&AppComponentData {
            component_id: GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
            data: v2.clone(),
        })
        .unwrap();
        for (id, bytes, expected) in [
            (
                GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
                v2,
                "invalid encrypted media V1 component: encrypted media format must be encrypted-media-v1",
            ),
            (
                GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
                v1,
                "invalid encrypted media V2 component: encrypted media format must be encrypted-media-v2",
            ),
        ] {
            assert!(
                matches!(validate_initial_app_component(&AppComponentData { component_id: id, data: bytes }),
                Err(EngineError::Serialize(reason)) if reason == expected)
            );
        }
    }
    #[test]
    fn process_message_rejection_taxonomy_keeps_parent_dependent_failures_retryable() {
        use ProposalRejectionCategory::{InvalidEncoding, InvalidSignature, UnsupportedProposal};
        type Error = ProcessMessageError<std::io::Error>;
        let proposal = ContentType::Proposal;
        let commit = ContentType::Commit;
        let rows = [
            (
                proposal,
                Error::UnsupportedProposalType,
                Some(UnsupportedProposal),
            ),
            (
                proposal,
                Error::IncompatibleWireFormat,
                Some(InvalidEncoding),
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::WrongEpoch),
                None,
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::UnknownMember),
                None,
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::InvalidMembershipTag),
                None,
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::MissingMembershipTag),
                Some(InvalidSignature),
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::InvalidSignature),
                Some(InvalidSignature),
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::UnauthorizedExternalSender),
                Some(InvalidSignature),
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::NoExternalSendersExtension),
                Some(InvalidSignature),
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::InvalidLeafNodeSignature),
                Some(InvalidSignature),
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::InvalidSenderType),
                Some(InvalidSignature),
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::WrongGroupId),
                Some(InvalidEncoding),
            ),
            (
                commit,
                Error::ValidationError(ValidationError::WrongWireFormat),
                Some(InvalidEncoding),
            ),
            (
                commit,
                Error::ValidationError(ValidationError::UnknownMember),
                None,
            ),
            (
                commit,
                Error::ValidationError(ValidationError::InvalidSignature),
                None,
            ),
            (
                ContentType::Application,
                Error::UnsupportedProposalType,
                None,
            ),
            (
                proposal,
                Error::StorageError(std::io::Error::other("local storage")),
                None,
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::ProposalValidationError(
                    ProposalValidationError::InsufficientCapabilities,
                )),
                Some(UnsupportedProposal),
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::ProposalValidationError(
                    ProposalValidationError::UnsupportedProposalType,
                )),
                Some(UnsupportedProposal),
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::ProposalValidationError(
                    ProposalValidationError::UnknownMember,
                )),
                Some(InvalidSignature),
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::ProposalValidationError(
                    ProposalValidationError::UpdateFromNonMember,
                )),
                Some(InvalidSignature),
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::ProposalValidationError(
                    ProposalValidationError::DuplicateSignatureKey,
                )),
                Some(InvalidEncoding),
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::AppDataUpdateValidationError(
                    openmls::prelude::AppDataUpdateValidationError::CannotUpdateDictionaryDirectly,
                )),
                Some(InvalidEncoding),
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::MissingProposal),
                None,
            ),
            (commit, Error::IncompatibleWireFormat, Some(InvalidEncoding)),
            (commit, Error::MalformedSafeAad, Some(InvalidEncoding)),
            (
                commit,
                Error::UnauthorizedExternalCommitMessage,
                Some(ProposalRejectionCategory::AuthorizationFailed),
            ),
            (
                commit,
                Error::ValidationError(ValidationError::WrongGroupId),
                Some(InvalidEncoding),
            ),
            (
                commit,
                Error::ValidationError(ValidationError::InvalidMembershipTag),
                None,
            ),
            (
                commit,
                Error::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::AeadError,
                )),
                None,
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::ConfirmationTagMismatch),
                None,
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::ConfirmationTagMissing),
                Some(InvalidEncoding),
            ),
            (proposal, Error::MalformedSafeAad, Some(InvalidEncoding)),
            (
                proposal,
                Error::ValidationError(ValidationError::NoPastEpochData),
                None,
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::SecretTreeError(SecretTreeError::TooDistantInThePast),
                )),
                None,
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::SecretTreeError(SecretTreeError::LibraryError),
                )),
                None,
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::ProposalValidationError(
                    ProposalValidationError::Psk(PskError::Storage),
                )),
                None,
            ),
            (
                commit,
                Error::StorageError(std::io::Error::other("local storage")),
                None,
            ),
            (
                proposal,
                Error::UnauthorizedExternalApplicationMessage,
                Some(InvalidSignature),
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::AeadError,
                )),
                Some(InvalidEncoding),
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::SenderTypeExternal),
                Some(InvalidSignature),
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::SenderTypeNewMemberProposal),
                Some(InvalidSignature),
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::ExternalCommitValidation(
                    ExternalCommitValidationError::NoExternalInitProposals,
                )),
                Some(InvalidEncoding),
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::ExternalCommitValidation(
                    ExternalCommitValidationError::LibraryError(test_library_error()),
                )),
                None,
            ),
        ];
        for (content, error, expected) in rows {
            assert_eq!(
                classify_process_message_rejection(&error, content),
                expected,
                "{content:?}: {error:?}"
            );
        }
        for content in [
            ContentType::Proposal,
            ContentType::Commit,
            ContentType::Application,
        ] {
            for validation in [
                ValidationError::UnknownMember,
                ValidationError::InvalidMembershipTag,
            ] {
                assert_eq!(
                    is_parent_dependent_process_message_error(
                        &Error::ValidationError(validation),
                        content
                    ),
                    content == ContentType::Proposal
                );
            }
        }
    }

    #[test]
    fn classify_direct_process_message_rejection_covers_deterministic_variants_and_preserves_retryable_guards()
     {
        use DirectProcessMessageRejection::{Application, ProposalOrCommit};
        use InputRejectionCategory as AppCat;
        use ProposalRejectionCategory as PropCat;
        use openmls::group::MlsGroupStateError;
        type Error = ProcessMessageError<std::io::Error>;

        let app = ContentType::Application;
        let proposal = ContentType::Proposal;
        let commit = ContentType::Commit;

        let rows: Vec<(ContentType, Error, Option<DirectProcessMessageRejection>)> = vec![
            // Application: deterministic crypto, framing, and signature errors terminalize.
            (
                app,
                Error::IncompatibleWireFormat,
                Some(Application(AppCat::InvalidEncoding)),
            ),
            (
                app,
                Error::MalformedSafeAad,
                Some(Application(AppCat::InvalidEncoding)),
            ),
            (
                app,
                Error::UnauthorizedExternalApplicationMessage,
                Some(Application(AppCat::InvalidSignature)),
            ),
            (
                app,
                Error::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::AeadError,
                )),
                Some(Application(AppCat::InvalidEncoding)),
            ),
            (
                app,
                Error::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::GenerationOutOfBound,
                )),
                Some(Application(AppCat::InvalidEncoding)),
            ),
            (
                app,
                Error::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::SecretTreeError(SecretTreeError::SecretReuseError),
                )),
                Some(Application(AppCat::InvalidEncoding)),
            ),
            (
                app,
                Error::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::SecretTreeError(SecretTreeError::TooDistantInTheFuture),
                )),
                None,
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::SecretTreeError(SecretTreeError::TooDistantInTheFuture),
                )),
                None,
            ),
            (
                commit,
                Error::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::SecretTreeError(SecretTreeError::TooDistantInTheFuture),
                )),
                None,
            ),
            (
                app,
                Error::ValidationError(ValidationError::InvalidSignature),
                Some(Application(AppCat::InvalidSignature)),
            ),
            (
                app,
                Error::ValidationError(ValidationError::UnknownMember),
                Some(Application(AppCat::InvalidSignature)),
            ),
            (
                app,
                Error::ValidationError(ValidationError::NonMemberApplicationMessage),
                Some(Application(AppCat::InvalidSignature)),
            ),
            (
                app,
                Error::ValidationError(ValidationError::UnencryptedApplicationMessage),
                Some(Application(AppCat::InvalidEncoding)),
            ),
            (
                app,
                Error::ValidationError(ValidationError::WrongGroupId),
                Some(Application(AppCat::InvalidEncoding)),
            ),
            // Direct Commit: non-convergence past commits terminalize deterministic errors.
            (
                commit,
                Error::ValidationError(ValidationError::InvalidSignature),
                Some(ProposalOrCommit(PropCat::InvalidSignature)),
            ),
            (
                commit,
                Error::ValidationError(ValidationError::UnknownMember),
                Some(ProposalOrCommit(PropCat::InvalidSignature)),
            ),
            (
                commit,
                Error::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::AeadError,
                )),
                Some(ProposalOrCommit(PropCat::InvalidEncoding)),
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::ConfirmationTagMismatch),
                Some(ProposalOrCommit(PropCat::InvalidEncoding)),
            ),
            // Guards that MUST stay None across all content types:
            // WrongEpoch, NoPastEpochData, TooDistantInThePast, StorageError, GroupStateError,
            // LibraryError, and parent-dependent Proposal errors.
            (
                app,
                Error::ValidationError(ValidationError::WrongEpoch),
                None,
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::WrongEpoch),
                None,
            ),
            (
                commit,
                Error::ValidationError(ValidationError::WrongEpoch),
                None,
            ),
            (
                app,
                Error::ValidationError(ValidationError::NoPastEpochData),
                None,
            ),
            (
                app,
                Error::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::SecretTreeError(SecretTreeError::TooDistantInThePast),
                )),
                None,
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::UnknownMember),
                None,
            ),
            (
                proposal,
                Error::ValidationError(ValidationError::InvalidMembershipTag),
                None,
            ),
            (
                app,
                Error::StorageError(std::io::Error::other("sqlite busy")),
                None,
            ),
            (
                commit,
                Error::StorageError(std::io::Error::other("sqlite busy")),
                None,
            ),
            (
                app,
                Error::GroupStateError(MlsGroupStateError::PendingCommit),
                None,
            ),
            (
                app,
                Error::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::SecretTreeError(SecretTreeError::LibraryError),
                )),
                None,
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::MissingProposal),
                None,
            ),
            (
                commit,
                Error::ValidationError(ValidationError::UpdatePathError(
                    openmls::treesync::errors::UpdatePathError::InvalidType,
                )),
                Some(ProposalOrCommit(PropCat::InvalidEncoding)),
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::UpdatePathError(
                    ApplyUpdatePathError::PathMismatch,
                )),
                Some(ProposalOrCommit(PropCat::InvalidEncoding)),
            ),
            (
                commit,
                Error::InvalidCommit(StageCommitError::UpdatePathError(
                    ApplyUpdatePathError::LibraryError(test_library_error()),
                )),
                None,
            ),
        ];
        for (content, error, expected) in rows {
            assert_eq!(
                classify_direct_process_message_rejection(&error, content),
                expected,
                "{content:?}: {error:?}"
            );
        }
    }

    #[test]
    fn admin_policy_cannot_be_removed_or_unrequired_in_either_profile() {
        let remove = AppDataUpdateProposal::remove(GROUP_ADMIN_POLICY_COMPONENT_ID);
        assert!(
            matches!(
                validate_app_component_remove_against(
                    &AppComponentSet::default(),
                    GROUP_ADMIN_POLICY_COMPONENT_ID,
                ),
                Err(EngineError::Other(reason)) if reason == "group admin policy component cannot be removed"
            ),
            "admin policy removal must be unconditionally forbidden"
        );
        assert!(
            matches!(
                validate_standalone_app_data_update(&remove),
                Err(EngineError::Other(reason)) if reason == "group admin policy component cannot be removed"
            ),
            "standalone admin policy removal must be rejected"
        );

        let initial =
            AppComponentSet::new([GROUP_PROFILE_COMPONENT_ID, GROUP_ADMIN_POLICY_COMPONENT_ID]);
        let without_admin: BTreeSet<AppComponentId> =
            [GROUP_PROFILE_COMPONENT_ID].into_iter().collect();
        let unrequire_only = [AppDataUpdateProposal::update(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&without_admin),
        )];
        let unrequire_and_remove = [
            AppDataUpdateProposal::update(
                APP_COMPONENTS_COMPONENT_ID,
                encode_components_list(&without_admin),
            ),
            AppDataUpdateProposal::remove(GROUP_ADMIN_POLICY_COMPONENT_ID),
        ];

        for profile in [ProtocolProfile::Current, ProtocolProfile::Legacy] {
            for batch in [unrequire_only.as_slice(), unrequire_and_remove.as_slice()] {
                let error =
                    validate_app_data_update_batch_against(initial.clone(), profile, batch.iter())
                        .expect_err("un-requiring admin policy must be rejected in every profile");
                assert!(
                    matches!(error, EngineError::Other(ref reason) if reason.contains("admin-policy component cannot be un-required")),
                    "{profile:?}: unexpected error: {error:?}"
                );
            }
        }
    }

    #[test]
    fn group_creation_rejects_caller_supplied_lifecycle_component() {
        for state in [GroupLifecycleV1::Active, GroupLifecycleV1::Disbanded] {
            let component = AppComponentData {
                component_id: GROUP_LIFECYCLE_COMPONENT_ID,
                data: encode_group_lifecycle_v1(state),
            };
            assert!(
                matches!(
                    validate_initial_app_component(&component),
                    Err(EngineError::Other(reason))
                        if reason == "group creation request cannot override engine-owned app components"
                ),
                "{state:?}: caller lifecycle override must be rejected"
            );
        }
    }

    #[test]
    fn admin_policy_is_empty_and_avatar_presence_helpers_handle_boundaries() {
        use cgka_traits::app_components::{GroupAvatarUrlV1, encode_group_avatar_url_v1};

        assert!(admin_policy_is_empty(&[0x00]));
        assert!(!admin_policy_is_empty(&[0x00, 0xff]));
        assert!(!admin_policy_is_empty(
            &encode_admin_policy(&[[1; 32]]).unwrap()
        ));
        assert!(!admin_policy_is_empty(&[]));

        let empty_url = encode_group_avatar_url_v1(&GroupAvatarUrlV1::default()).unwrap();
        let present_url = encode_group_avatar_url_v1(&GroupAvatarUrlV1 {
            url: "https://example.com/avatar.png".into(),
            ..Default::default()
        })
        .unwrap();
        assert!(!avatar_component_present(
            GROUP_AVATAR_URL_COMPONENT_ID,
            &empty_url
        ));
        assert!(avatar_component_present(
            GROUP_AVATAR_URL_COMPONENT_ID,
            &present_url
        ));
        assert!(avatar_component_present(
            GROUP_AVATAR_URL_COMPONENT_ID,
            &[0xff]
        ));

        let absent_image = [0u8; 5];
        let present_image = encode_component_vectors(&[
            &[1u8; 32],
            &[2u8; 32],
            &[3u8; 12],
            &[4u8; 32],
            b"image/png",
        ]);
        assert!(!group_image_present(&absent_image));
        assert!(!avatar_component_present(
            GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
            &absent_image
        ));
        assert!(group_image_present(&present_image));
        assert!(avatar_component_present(
            GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
            &present_image
        ));
        assert!(group_image_present(&[0xff]));
        assert!(avatar_component_present(GROUP_PROFILE_COMPONENT_ID, &[]));
    }

    #[test]
    fn initial_component_and_update_validators_reject_invalid_payloads_per_arm() {
        let invalid = vec![0xff];
        for component_id in [
            NOSTR_ROUTING_COMPONENT_ID,
            GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
            GROUP_AVATAR_URL_COMPONENT_ID,
            GROUP_MESSAGE_RETENTION_COMPONENT_ID,
            AGENT_TEXT_STREAM_QUIC_COMPONENT_ID,
            DEVICE_ROSTER_COMPONENT_ID,
        ] {
            let err = validate_initial_app_component(&AppComponentData {
                component_id,
                data: invalid.clone(),
            })
            .expect_err("invalid initial payload must fail");
            assert!(
                matches!(err, EngineError::Serialize(_)),
                "unexpected initial error for {component_id:#06x}: {err:?}"
            );
        }

        for component_id in [
            APP_COMPONENTS_COMPONENT_ID,
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            NOSTR_ROUTING_COMPONENT_ID,
            GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
            GROUP_MESSAGE_RETENTION_COMPONENT_ID,
            AGENT_TEXT_STREAM_QUIC_COMPONENT_ID,
            GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
            GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
            GROUP_LIFECYCLE_COMPONENT_ID,
        ] {
            let err = validate_app_component_update(&AppComponentData {
                component_id,
                data: invalid.clone(),
            })
            .expect_err("invalid component update must fail");
            assert!(
                matches!(err, EngineError::Serialize(_)),
                "unexpected update error for {component_id:#06x}: {err:?}"
            );
        }

        assert!(matches!(
            validate_app_component_update(&AppComponentData {
                component_id: ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
                data: invalid.clone(),
            }),
            Err(EngineError::Other(msg)) if msg.contains("LeafNode-only")
        ));
        assert!(matches!(
            validate_message_retention(&invalid),
            Err(EngineError::Serialize(_))
        ));
        assert!(matches!(
            validate_agent_text_stream_policy(&invalid),
            Err(EngineError::Serialize(_))
        ));
    }

    #[test]
    fn validate_resulting_leaf_capabilities_checks_proposals_and_credentials() {
        use crate::engine::DEFAULT_CIPHERSUITE;
        use openmls::prelude::{
            BasicCredential, CredentialType, CredentialWithKey, MlsGroupCreateConfig,
        };
        use openmls_basic_credential::SignatureKeyPair;

        let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm()).unwrap();
        let credential = CredentialWithKey {
            credential: BasicCredential::new(vec![1; 32]).into(),
            signature_key: signer.public().into(),
        };
        let group = MlsGroup::new(
            &provider,
            &signer,
            &MlsGroupCreateConfig::builder()
                .ciphersuite(DEFAULT_CIPHERSUITE)
                .build(),
            credential,
        )
        .unwrap();
        let leaf = group_tree_leaves(&group).next().unwrap().1;
        let none = AppComponentSet::default();

        let missing_proposal = Extensions::from_vec(vec![Extension::RequiredCapabilities(
            RequiredCapabilitiesExtension::new(&[], &[ProposalType::Custom(0x0999)], &[]),
        )])
        .unwrap();
        assert!(matches!(
            validate_resulting_leaf_capabilities(std::iter::once(leaf), &missing_proposal, &none),
            Err(EngineError::Other(msg)) if msg.contains("required MLS capability")
        ));

        let missing_credential = Extensions::from_vec(vec![Extension::RequiredCapabilities(
            RequiredCapabilitiesExtension::new(&[], &[], &[CredentialType::X509]),
        )])
        .unwrap();
        assert!(matches!(
            validate_resulting_leaf_capabilities(std::iter::once(leaf), &missing_credential, &none),
            Err(EngineError::Other(msg)) if msg.contains("required MLS capability")
        ));
    }

    struct RawMember {
        pk: [u8; 32],
        provider: openmls_rust_crypto::OpenMlsRustCrypto,
        signer: openmls_basic_credential::SignatureKeyPair,
        group: MlsGroup,
    }

    fn test_library_error() -> openmls::error::LibraryError {
        use openmls::prelude::KeyPackage;
        use openmls_traits::crypto::OpenMlsCrypto;
        use openmls_traits::types::{
            AeadType, Ciphersuite, CryptoError, ExporterSecret, HashType, HpkeCiphertext,
            HpkeConfig, HpkeKeyPair, KemOutput, SignatureScheme,
        };
        use tls_codec::SecretVLBytes;

        struct FailingCrypto;

        impl OpenMlsCrypto for FailingCrypto {
            fn supports(&self, _ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
                Vec::new()
            }

            fn hkdf_extract(
                &self,
                _hash_type: HashType,
                _salt: &[u8],
                _ikm: &[u8],
            ) -> Result<SecretVLBytes, CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn hmac(
                &self,
                _hash_type: HashType,
                _key: &[u8],
                _message: &[u8],
            ) -> Result<SecretVLBytes, CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn hkdf_expand(
                &self,
                _hash_type: HashType,
                _prk: &[u8],
                _info: &[u8],
                _okm_len: usize,
            ) -> Result<SecretVLBytes, CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn hash(&self, _hash_type: HashType, _data: &[u8]) -> Result<Vec<u8>, CryptoError> {
                Err(CryptoError::CryptoLibraryError)
            }

            fn aead_encrypt(
                &self,
                _alg: AeadType,
                _key: &[u8],
                _data: &[u8],
                _nonce: &[u8],
                _aad: &[u8],
            ) -> Result<Vec<u8>, CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn aead_decrypt(
                &self,
                _alg: AeadType,
                _key: &[u8],
                _ct_tag: &[u8],
                _nonce: &[u8],
                _aad: &[u8],
            ) -> Result<Vec<u8>, CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn signature_key_gen(
                &self,
                _alg: SignatureScheme,
            ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn verify_signature(
                &self,
                _alg: SignatureScheme,
                _data: &[u8],
                _pk: &[u8],
                _signature: &[u8],
            ) -> Result<(), CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn sign(
                &self,
                _alg: SignatureScheme,
                _data: &[u8],
                _key: &[u8],
            ) -> Result<Vec<u8>, CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn hpke_seal(
                &self,
                _config: HpkeConfig,
                _pk_r: &[u8],
                _info: &[u8],
                _aad: &[u8],
                _ptxt: &[u8],
            ) -> Result<HpkeCiphertext, CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn hpke_open(
                &self,
                _config: HpkeConfig,
                _input: &HpkeCiphertext,
                _sk_r: &[u8],
                _info: &[u8],
                _aad: &[u8],
            ) -> Result<Vec<u8>, CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn hpke_setup_sender_and_export(
                &self,
                _config: HpkeConfig,
                _pk_r: &[u8],
                _info: &[u8],
                _exporter_context: &[u8],
                _exporter_length: usize,
            ) -> Result<(KemOutput, ExporterSecret), CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn hpke_setup_receiver_and_export(
                &self,
                _config: HpkeConfig,
                _enc: &[u8],
                _sk_r: &[u8],
                _info: &[u8],
                _exporter_context: &[u8],
                _exporter_length: usize,
            ) -> Result<ExporterSecret, CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn derive_hpke_keypair(
                &self,
                _config: HpkeConfig,
                _ikm: &[u8],
            ) -> Result<HpkeKeyPair, CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn random_array<const N: usize>(&self) -> Result<[u8; N], CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }

            fn random_vec(&self, _len: usize) -> Result<Vec<u8>, CryptoError> {
                Err(CryptoError::UnsupportedCiphersuite)
            }
        }

        let (_, provider, signer, cred) = raw_keypair(0x99);
        let kp = KeyPackage::builder()
            .leaf_node_capabilities(raw_caps())
            .build(crate::engine::DEFAULT_CIPHERSUITE, &provider, &signer, cred)
            .unwrap()
            .key_package()
            .clone();
        kp.hash_ref(&FailingCrypto)
            .expect_err("failing crypto must yield LibraryError")
    }

    fn raw_pubkey(seed: u8) -> [u8; 32] {
        k256::schnorr::SigningKey::from_bytes((&[seed; 32]).into())
            .unwrap()
            .verifying_key()
            .to_bytes()
            .into()
    }

    fn raw_keypair(
        byte: u8,
    ) -> (
        [u8; 32],
        openmls_rust_crypto::OpenMlsRustCrypto,
        openmls_basic_credential::SignatureKeyPair,
        openmls::prelude::CredentialWithKey,
    ) {
        use crate::engine::DEFAULT_CIPHERSUITE;
        use openmls::prelude::{BasicCredential, CredentialWithKey};
        use openmls_basic_credential::SignatureKeyPair;

        let pk = raw_pubkey(byte);
        let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm()).unwrap();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(pk.to_vec()).into(),
            signature_key: signer.public().into(),
        };
        (pk, provider, signer, cred)
    }

    fn raw_caps() -> openmls::prelude::Capabilities {
        openmls::prelude::Capabilities::new(
            None,
            Some(&[crate::engine::DEFAULT_CIPHERSUITE]),
            Some(&[
                ExtensionType::RequiredCapabilities,
                ExtensionType::AppDataDictionary,
                ExtensionType::LastResort,
                ExtensionType::Unknown(
                    crate::account_identity_proof::ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE,
                ),
            ]),
            Some(&[
                ProposalType::GroupContextExtensions,
                ProposalType::AppDataUpdate,
                ProposalType::SelfRemove,
            ]),
            Some(&[openmls::prelude::CredentialType::Basic]),
        )
    }

    fn raw_leaf_extensions(advertised: &[AppComponentId]) -> Extensions<LeafNode> {
        let mut dict = AppDataDictionary::new();
        let set: BTreeSet<AppComponentId> = advertised.iter().copied().collect();
        dict.insert(APP_COMPONENTS_COMPONENT_ID, encode_components_list(&set));
        Extensions::from_vec(vec![Extension::AppDataDictionary(
            AppDataDictionaryExtension::new(dict),
        )])
        .unwrap()
    }

    fn raw_two_member_group(
        dict: AppDataDictionary,
        alice_advertised: &[AppComponentId],
        bob_advertised: &[AppComponentId],
    ) -> (RawMember, RawMember) {
        raw_two_member_group_with_caps(dict, alice_advertised, bob_advertised, raw_caps())
    }

    fn raw_two_member_group_with_caps(
        dict: AppDataDictionary,
        alice_advertised: &[AppComponentId],
        bob_advertised: &[AppComponentId],
        caps: openmls::prelude::Capabilities,
    ) -> (RawMember, RawMember) {
        use crate::engine::DEFAULT_CIPHERSUITE;
        use openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY;
        use openmls::prelude::{
            KeyPackage, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyOut, StagedWelcome,
        };

        let (alice_pk, alice_provider, alice_signer, alice_cred) = raw_keypair(0x11);
        let (bob_pk, bob_provider, bob_signer, bob_cred) = raw_keypair(0x22);
        let bob_kp = KeyPackage::builder()
            .leaf_node_capabilities(caps.clone())
            .leaf_node_extensions(raw_leaf_extensions(bob_advertised))
            .build(DEFAULT_CIPHERSUITE, &bob_provider, &bob_signer, bob_cred)
            .unwrap()
            .key_package()
            .clone();
        let is_current = dict
            .get(&APP_COMPONENTS_COMPONENT_ID)
            .and_then(|bytes| decode_components_list(bytes).ok())
            .is_some_and(|set| set.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
        let mut required_ext_types = vec![ExtensionType::AppDataDictionary];
        if !is_current {
            required_ext_types.push(ExtensionType::Unknown(
                crate::account_identity_proof::ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE,
            ));
        }
        let gc_exts = Extensions::from_vec(vec![
            Extension::RequiredCapabilities(
                openmls::extensions::RequiredCapabilitiesExtension::new(
                    &required_ext_types,
                    &[ProposalType::AppDataUpdate],
                    &[],
                ),
            ),
            Extension::AppDataDictionary(AppDataDictionaryExtension::new(dict)),
        ])
        .unwrap();
        let create_cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(DEFAULT_CIPHERSUITE)
            .capabilities(caps.clone())
            .with_leaf_node_extensions(raw_leaf_extensions(alice_advertised))
            .unwrap()
            .with_group_context_extensions(gc_exts)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .build();
        let mut alice_group =
            MlsGroup::new(&alice_provider, &alice_signer, &create_cfg, alice_cred).unwrap();
        let (_commit, welcome, _) = alice_group
            .add_members(&alice_provider, &alice_signer, &[bob_kp])
            .unwrap();
        alice_group.merge_pending_commit(&alice_provider).unwrap();
        let MlsMessageBodyOut::Welcome(welcome_body) = welcome.body() else {
            panic!("expected Welcome");
        };
        let join_cfg = MlsGroupJoinConfig::builder()
            .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let bob_group =
            StagedWelcome::new_from_welcome(&bob_provider, &join_cfg, welcome_body.clone(), None)
                .unwrap()
                .into_group(&bob_provider)
                .unwrap();
        (
            RawMember {
                pk: alice_pk,
                provider: alice_provider,
                signer: alice_signer,
                group: alice_group,
            },
            RawMember {
                pk: bob_pk,
                provider: bob_provider,
                signer: bob_signer,
                group: bob_group,
            },
        )
    }

    fn process_proposal(
        receiver: &mut RawMember,
        msg: openmls::prelude::MlsMessageOut,
    ) -> QueuedProposal {
        use openmls::prelude::{MlsMessageIn, ProcessedMessageContent};
        let proto = MlsMessageIn::from(msg).try_into_protocol_message().unwrap();
        let ProcessedMessageContent::ProposalMessage(queued) = receiver
            .group
            .process_message(&receiver.provider, proto)
            .unwrap()
            .into_content()
        else {
            panic!("expected ProposalMessage");
        };
        *queued
    }

    fn build_and_process_commit(
        committer: &mut RawMember,
        receiver: &mut RawMember,
        removals: Vec<LeafNodeIndex>,
        proposals: Vec<Proposal>,
    ) -> StagedCommit {
        use openmls::prelude::{MlsMessageIn, ProcessedMessageContent};
        use openmls_traits::OpenMlsProvider as _;

        let mut builder = committer
            .group
            .commit_builder()
            .consume_proposal_store(true)
            .propose_removals(removals)
            .add_proposals(proposals)
            .load_psks(committer.provider.storage())
            .unwrap();
        let mut app_data = builder.app_data_dictionary_updater();
        for proposal in builder.app_data_update_proposals() {
            match proposal.operation() {
                AppDataUpdateOperation::Update(data) => {
                    app_data.set(ComponentData::from_parts(
                        proposal.component_id(),
                        data.clone(),
                    ));
                }
                AppDataUpdateOperation::Remove => {
                    app_data.remove(&proposal.component_id());
                }
            }
        }
        builder.with_app_data_dictionary_updates(app_data.changes());
        let bundle = builder
            .build(committer.provider.crypto(), &committer.signer, |_| true)
            .unwrap()
            .stage_commit(&committer.provider)
            .unwrap();
        let (commit_msg, _, _) = bundle.into_contents();
        let proto = MlsMessageIn::from(commit_msg)
            .try_into_protocol_message()
            .unwrap();
        let processed = receiver
            .group
            .process_message(&receiver.provider, proto)
            .unwrap();
        let resolved = match processed.content() {
            ProcessedMessageContent::UnresolvedAppDataCommit(unresolved) => {
                let updates: Vec<_> = unresolved.app_data_update_proposals().cloned().collect();
                let mut updater = receiver.group.app_data_dictionary_updater();
                for proposal in updates {
                    match proposal.operation() {
                        AppDataUpdateOperation::Update(data) => {
                            updater.set(ComponentData::from_parts(
                                proposal.component_id(),
                                data.clone(),
                            ));
                        }
                        AppDataUpdateOperation::Remove => {
                            updater.remove(&proposal.component_id());
                        }
                    }
                }
                receiver
                    .group
                    .resolve_app_data_commit(&receiver.provider, processed, updater.changes())
                    .unwrap()
            }
            _ => processed,
        };
        let ProcessedMessageContent::StagedCommitMessage(staged) = resolved.into_content() else {
            panic!("expected StagedCommitMessage");
        };
        *staged
    }

    #[test]
    fn app_owned_entries_and_dictionary_validation_filter_and_validate() {
        let mut dict = AppDataDictionary::new();
        dict.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&[GROUP_ADMIN_POLICY_COMPONENT_ID].into()),
        );
        dict.insert(
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            encode_admin_policy(&[raw_pubkey(0x11)]).unwrap(),
        );
        dict.insert(
            cgka_traits::app_components::APP_OWNED_APP_COMPONENT_ID_START - 1,
            vec![1],
        );
        dict.insert(
            cgka_traits::app_components::APP_OWNED_APP_COMPONENT_ID_START,
            vec![2, 3],
        );
        dict.insert(
            cgka_traits::app_components::APP_OWNED_APP_COMPONENT_ID_START + 5,
            vec![4],
        );
        let (alice, _) = raw_two_member_group(
            dict,
            &[GROUP_ADMIN_POLICY_COMPONENT_ID],
            &[GROUP_ADMIN_POLICY_COMPONENT_ID],
        );
        assert_eq!(
            app_owned_component_entries_of_group(&alice.group),
            vec![
                (
                    cgka_traits::app_components::APP_OWNED_APP_COMPONENT_ID_START,
                    vec![2, 3]
                ),
                (
                    cgka_traits::app_components::APP_OWNED_APP_COMPONENT_ID_START + 5,
                    vec![4]
                ),
            ]
        );
        validate_app_component_dictionary(&alice.group).unwrap();

        let mut bad_dict = AppDataDictionary::new();
        bad_dict.insert(GROUP_ADMIN_POLICY_COMPONENT_ID, vec![0xff]);
        let (bad_alice, _) = raw_two_member_group(bad_dict, &[], &[]);
        assert!(matches!(
            validate_app_component_dictionary(&bad_alice.group),
            Err(EngineError::Serialize(_))
        ));
    }

    #[test]
    fn authorize_standalone_proposal_covers_non_list_lifecycle_roster_remove_and_legacy_gce() {
        // Group with lifecycle required: covers non-APP_COMPONENTS update, keeping vs dropping
        // 0x800c, and removing 0x800e when not required.
        let mut dict = AppDataDictionary::new();
        let req_with_lifecycle: BTreeSet<_> = [
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            GROUP_LIFECYCLE_COMPONENT_ID,
        ]
        .into();
        dict.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&req_with_lifecycle),
        );
        dict.insert(
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            encode_admin_policy(&[raw_pubkey(0x11)]).unwrap(),
        );
        dict.insert(
            GROUP_LIFECYCLE_COMPONENT_ID,
            encode_group_lifecycle_v1(GroupLifecycleV1::Active),
        );
        let (mut alice, mut bob) = raw_two_member_group(
            dict,
            &[
                GROUP_ADMIN_POLICY_COMPONENT_ID,
                GROUP_LIFECYCLE_COMPONENT_ID,
            ],
            &[
                GROUP_ADMIN_POLICY_COMPONENT_ID,
                GROUP_LIFECYCLE_COMPONENT_ID,
            ],
        );

        let (profile_msg, _) = alice
            .group
            .propose_app_data_update(
                &alice.provider,
                &alice.signer,
                GROUP_PROFILE_COMPONENT_ID,
                AppDataUpdateOperation::Update(
                    encode_group_profile("name", "desc").unwrap().into(),
                ),
            )
            .unwrap();
        let profile_prop = process_proposal(&mut bob, profile_msg);
        authorize_standalone_proposal(&bob.group, &profile_prop).unwrap();

        let (keep_lifecycle_msg, _) = alice
            .group
            .propose_app_data_update(
                &alice.provider,
                &alice.signer,
                APP_COMPONENTS_COMPONENT_ID,
                AppDataUpdateOperation::Update(encode_components_list(&req_with_lifecycle).into()),
            )
            .unwrap();
        let keep_lifecycle_prop = process_proposal(&mut bob, keep_lifecycle_msg);
        authorize_standalone_proposal(&bob.group, &keep_lifecycle_prop).unwrap();

        let without_lifecycle: BTreeSet<_> = [GROUP_ADMIN_POLICY_COMPONENT_ID].into();
        let (drop_lifecycle_msg, _) = alice
            .group
            .propose_app_data_update(
                &alice.provider,
                &alice.signer,
                APP_COMPONENTS_COMPONENT_ID,
                AppDataUpdateOperation::Update(encode_components_list(&without_lifecycle).into()),
            )
            .unwrap();
        let drop_lifecycle_prop = process_proposal(&mut bob, drop_lifecycle_msg);
        assert!(authorize_standalone_proposal(&bob.group, &drop_lifecycle_prop).is_err());

        let (remove_roster_msg, _) = alice
            .group
            .propose_app_data_update(
                &alice.provider,
                &alice.signer,
                DEVICE_ROSTER_COMPONENT_ID,
                AppDataUpdateOperation::Remove,
            )
            .unwrap();
        let remove_roster_prop = process_proposal(&mut bob, remove_roster_msg);
        authorize_standalone_proposal(&bob.group, &remove_roster_prop).unwrap();

        // Legacy group with no initial app_components list: standalone GCE setting 0x0001
        // without 0x8003 must still be rejected.
        let mut legacy_dict = AppDataDictionary::new();
        legacy_dict.insert(
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            encode_admin_policy(&[raw_pubkey(0x11)]).unwrap(),
        );
        let (mut leg_alice, mut leg_bob) = raw_two_member_group(legacy_dict, &[], &[]);
        let mut gce_exts = leg_alice.group.extensions().clone();
        let mut gce_dict = gce_exts.app_data_dictionary().unwrap().dictionary().clone();
        gce_dict.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&[GROUP_PROFILE_COMPONENT_ID].into()),
        );
        gce_exts
            .add_or_replace(Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(gce_dict),
            ))
            .unwrap();
        let (gce_msg, _) = leg_alice
            .group
            .propose_group_context_extensions(&leg_alice.provider, gce_exts, &leg_alice.signer)
            .unwrap();
        let gce_prop = process_proposal(&mut leg_bob, gce_msg);
        let gce_err = authorize_standalone_proposal(&leg_bob.group, &gce_prop)
            .expect_err("legacy GCE introducing 0x0001 without 0x8003 must fail");
        assert_eq!(gce_err.category, ProposalRejectionCategory::InvalidEncoding);
    }

    #[test]
    fn staged_integrity_coupling_batch_and_admin_self_remove_enforce_guards() {
        let gid = GroupId::new(vec![0x77; 16]);
        let mut dict = AppDataDictionary::new();
        let req: BTreeSet<_> = [
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            ACCOUNT_DEVICES_COMPONENT_ID,
        ]
        .into();
        dict.insert(APP_COMPONENTS_COMPONENT_ID, encode_components_list(&req));
        dict.insert(
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            encode_admin_policy(&[raw_pubkey(0x11)]).unwrap(),
        );
        dict.insert(ACCOUNT_DEVICES_COMPONENT_ID, vec![1, 2]);
        let (mut alice, mut bob) = raw_two_member_group(dict, &[], &[]);

        // Legacy group dropping 0x0001 must fail even when is_current is false.
        let drop_0001 = build_and_process_commit(
            &mut alice,
            &mut bob,
            vec![],
            vec![Proposal::AppDataUpdate(Box::new(
                AppDataUpdateProposal::remove(APP_COMPONENTS_COMPONENT_ID),
            ))],
        );
        let err_0001 =
            validate_app_component_integrity_for_staged_commit(&bob.group, &gid, &drop_0001)
                .expect_err("legacy drop of 0x0001 must fail");
        assert!(err_0001.to_string().contains("0x0001"), "{err_0001}");
        alice
            .group
            .clear_pending_commit(alice.provider.storage())
            .unwrap();
        bob.group
            .clear_pending_commit(bob.provider.storage())
            .unwrap();

        // Legacy group dropping required no-data component 0x800d must still fail (&& vs ||).
        let drop_800d = build_and_process_commit(
            &mut alice,
            &mut bob,
            vec![],
            vec![Proposal::AppDataUpdate(Box::new(
                AppDataUpdateProposal::remove(ACCOUNT_DEVICES_COMPONENT_ID),
            ))],
        );
        let err_800d =
            validate_app_component_integrity_for_staged_commit(&bob.group, &gid, &drop_800d)
                .expect_err("legacy drop of 0x800d must fail");
        assert!(err_800d.to_string().contains("0x800d"), "{err_800d}");
        alice
            .group
            .clear_pending_commit(alice.provider.storage())
            .unwrap();
        bob.group
            .clear_pending_commit(bob.provider.storage())
            .unwrap();

        // Committing an admin's SelfRemove proposal fails reject_admin_self_remove_proposals.
        let sr_msg = alice
            .group
            .leave_group_via_self_remove(&alice.provider, &alice.signer)
            .unwrap();
        let sr_queued = process_proposal(&mut bob, sr_msg);
        bob.group
            .store_pending_proposal(bob.provider.storage(), sr_queued)
            .unwrap();
        let sr_staged = build_and_process_commit(&mut bob, &mut alice, vec![], vec![]);
        assert!(matches!(
            reject_admin_self_remove_proposals(&alice.group, &gid, &sr_staged),
            Err(EngineError::AdminCannotSelfRemove { .. })
        ));
        alice
            .group
            .clear_pending_commit(alice.provider.storage())
            .unwrap();
        bob.group
            .clear_pending_commit(bob.provider.storage())
            .unwrap();

        // Batch validation on a Current-profile device group accepts valid non-roster updates
        // and rejects malformed 0x800e updates.
        let mut roster_dict = AppDataDictionary::new();
        roster_dict.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(
                &[
                    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
                    GROUP_ADMIN_POLICY_COMPONENT_ID,
                    DEVICE_ROSTER_COMPONENT_ID,
                ]
                .into(),
            ),
        );
        roster_dict.insert(
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            encode_admin_policy(&[raw_pubkey(0x11)]).unwrap(),
        );
        roster_dict.insert(
            DEVICE_ROSTER_COMPONENT_ID,
            cgka_traits::app_components::encode_device_roster_v1(
                &cgka_traits::app_components::DeviceRosterV1::default(),
            )
            .unwrap(),
        );
        let (roster_alice, _) = raw_two_member_group(roster_dict, &[], &[]);
        let ok_profile_update = AppDataUpdateProposal::update(
            GROUP_PROFILE_COMPONENT_ID,
            encode_group_profile("ok", "desc").unwrap(),
        );
        validate_app_data_update_batch(&roster_alice.group, [&ok_profile_update]).unwrap();
        let bad_roster_update =
            AppDataUpdateProposal::update(DEVICE_ROSTER_COMPONENT_ID, vec![0xff]);
        assert!(matches!(
            validate_app_data_update_batch(&roster_alice.group, [&bad_roster_update]),
            Err(EngineError::Serialize(_))
        ));
    }

    #[test]
    fn staged_commit_disbands_and_lifecycle_transitions_cover_edge_branches() {
        // Active lifecycle group: non-disband commit, extra forbidden AppDataUpdate on disband,
        // and clean disband.
        let mut active_dict = AppDataDictionary::new();
        let req_lc: BTreeSet<_> = [
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            GROUP_LIFECYCLE_COMPONENT_ID,
        ]
        .into();
        active_dict.insert(APP_COMPONENTS_COMPONENT_ID, encode_components_list(&req_lc));
        active_dict.insert(
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            encode_admin_policy(&[raw_pubkey(0x11)]).unwrap(),
        );
        active_dict.insert(
            GROUP_LIFECYCLE_COMPONENT_ID,
            encode_group_lifecycle_v1(GroupLifecycleV1::Active),
        );
        let (mut alice, mut bob) = raw_two_member_group(
            active_dict,
            &[GROUP_LIFECYCLE_COMPONENT_ID],
            &[GROUP_LIFECYCLE_COMPONENT_ID],
        );
        let profile_only = build_and_process_commit(
            &mut alice,
            &mut bob,
            vec![],
            vec![Proposal::AppDataUpdate(Box::new(
                AppDataUpdateProposal::update(
                    GROUP_PROFILE_COMPONENT_ID,
                    encode_group_profile("p", "d").unwrap(),
                ),
            ))],
        );
        assert!(!staged_commit_disbands(&bob.group, &profile_only).unwrap());
        alice
            .group
            .clear_pending_commit(alice.provider.storage())
            .unwrap();
        bob.group
            .clear_pending_commit(bob.provider.storage())
            .unwrap();

        // Legacy disband commit carrying an unrelated profile update must be rejected with
        // "forbidden proposal" (not misinterpreted as an admin-policy update).
        let alice_pk = alice.pk;
        let forbidden_disband = build_and_process_commit(
            &mut alice,
            &mut bob,
            vec![LeafNodeIndex::new(1)],
            vec![
                Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
                    GROUP_LIFECYCLE_COMPONENT_ID,
                    encode_group_lifecycle_v1(GroupLifecycleV1::Disbanded),
                ))),
                Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
                    GROUP_ADMIN_POLICY_COMPONENT_ID,
                    encode_admin_policy(&[alice_pk]).unwrap(),
                ))),
                Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
                    GROUP_PROFILE_COMPONENT_ID,
                    encode_group_profile("x", "y").unwrap(),
                ))),
            ],
        );
        assert!(matches!(
            validate_group_lifecycle_transition_inner(
                &bob.group,
                &forbidden_disband,
                LeafNodeIndex::new(0),
                None,
            ),
            Err(EngineError::Other(msg)) if msg == "commit is invalid: disband contains a forbidden proposal"
        ));
        alice
            .group
            .clear_pending_commit(alice.provider.storage())
            .unwrap();
        bob.group
            .clear_pending_commit(bob.provider.storage())
            .unwrap();

        let clean_disband = build_and_process_commit(
            &mut alice,
            &mut bob,
            vec![LeafNodeIndex::new(1)],
            vec![
                Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
                    GROUP_LIFECYCLE_COMPONENT_ID,
                    encode_group_lifecycle_v1(GroupLifecycleV1::Disbanded),
                ))),
                Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
                    GROUP_ADMIN_POLICY_COMPONENT_ID,
                    encode_admin_policy(&[alice_pk]).unwrap(),
                ))),
            ],
        );
        assert!(staged_commit_disbands(&bob.group, &clean_disband).unwrap());
        validate_group_lifecycle_transition_inner(
            &bob.group,
            &clean_disband,
            LeafNodeIndex::new(0),
            None,
        )
        .unwrap();

        // Parent with no lifecycle component: staged commit setting Disbanded has
        // staged_commit_disbands == false; non-lifecycle legacy leaves pass ordinary commits;
        // enabling lifecycle with an unrelated AppDataUpdate fails.
        let mut no_lc_dict = AppDataDictionary::new();
        no_lc_dict.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&[GROUP_ADMIN_POLICY_COMPONENT_ID].into()),
        );
        no_lc_dict.insert(
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            encode_admin_policy(&[raw_pubkey(0x11)]).unwrap(),
        );
        let (mut n_alice, mut n_bob) = raw_two_member_group(no_lc_dict, &[], &[]);

        let no_lc_profile = build_and_process_commit(
            &mut n_alice,
            &mut n_bob,
            vec![],
            vec![Proposal::AppDataUpdate(Box::new(
                AppDataUpdateProposal::update(
                    GROUP_PROFILE_COMPONENT_ID,
                    encode_group_profile("p", "d").unwrap(),
                ),
            ))],
        );
        validate_group_lifecycle_transition_inner(
            &n_bob.group,
            &no_lc_profile,
            LeafNodeIndex::new(0),
            None,
        )
        .unwrap();
        n_alice
            .group
            .clear_pending_commit(n_alice.provider.storage())
            .unwrap();
        n_bob
            .group
            .clear_pending_commit(n_bob.provider.storage())
            .unwrap();

        let fake_disband = build_and_process_commit(
            &mut n_alice,
            &mut n_bob,
            vec![],
            vec![Proposal::AppDataUpdate(Box::new(
                AppDataUpdateProposal::update(
                    GROUP_LIFECYCLE_COMPONENT_ID,
                    encode_group_lifecycle_v1(GroupLifecycleV1::Disbanded),
                ),
            ))],
        );
        assert!(!staged_commit_disbands(&n_bob.group, &fake_disband).unwrap());
        n_alice
            .group
            .clear_pending_commit(n_alice.provider.storage())
            .unwrap();
        n_bob
            .group
            .clear_pending_commit(n_bob.provider.storage())
            .unwrap();

        let (mut lc_alice, mut lc_bob) = raw_two_member_group(
            {
                let mut d = AppDataDictionary::new();
                d.insert(
                    APP_COMPONENTS_COMPONENT_ID,
                    encode_components_list(&[GROUP_ADMIN_POLICY_COMPONENT_ID].into()),
                );
                d.insert(
                    GROUP_ADMIN_POLICY_COMPONENT_ID,
                    encode_admin_policy(&[raw_pubkey(0x11)]).unwrap(),
                );
                d
            },
            &[GROUP_LIFECYCLE_COMPONENT_ID],
            &[GROUP_LIFECYCLE_COMPONENT_ID],
        );
        let unrelated_enable = build_and_process_commit(
            &mut lc_alice,
            &mut lc_bob,
            vec![],
            vec![
                Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
                    APP_COMPONENTS_COMPONENT_ID,
                    encode_components_list(&req_lc),
                ))),
                Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
                    GROUP_LIFECYCLE_COMPONENT_ID,
                    encode_group_lifecycle_v1(GroupLifecycleV1::Active),
                ))),
                Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
                    GROUP_PROFILE_COMPONENT_ID,
                    encode_group_profile("extra", "prop").unwrap(),
                ))),
            ],
        );
        assert!(matches!(
            validate_group_lifecycle_transition_inner(
                &lc_bob.group,
                &unrelated_enable,
                LeafNodeIndex::new(0),
                None,
            ),
            Err(EngineError::Other(msg)) if msg == "commit is invalid: lifecycle enablement contains unrelated proposals"
        ));
    }

    #[test]
    fn nostr_welcome_wrap_key_0x8014_is_opaque_to_receivers_and_refused_by_senders() {
        let mut supported = AppComponentSet::default();
        supported.insert(GROUP_ADMIN_POLICY_COMPONENT_ID);
        supported.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
        supported.insert(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID);
        validate_supported_app_components(&supported).unwrap();

        let bad_component = AppComponentData {
            component_id: NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
            data: vec![0x64, 0x7a],
        };
        assert!(refuse_local_group_context_entry(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID).is_err());
        assert!(validate_initial_app_component(&bad_component).is_err());

        let mandatory = [
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
            NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
        ];
        let required_ctx = current_profile_extensions(
            mandatory,
            true,
            false,
            &[ExtensionType::AppDataDictionary],
            &[ProposalType::AppDataUpdate],
        );
        let err =
            validate_current_profile_group_context(&required_ctx, "required 0x8014").unwrap_err();
        assert!(
            err.to_string()
                .contains("unsupported required component 0x8014"),
            "{err}"
        );

        let mut base_dict = AppDataDictionary::new();
        base_dict.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&[GROUP_ADMIN_POLICY_COMPONENT_ID].into()),
        );
        base_dict.insert(
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            encode_admin_policy(&[raw_pubkey(0x11)]).unwrap(),
        );
        let (mut r_alice, mut r_bob) = raw_two_member_group(base_dict, &[], &[]);
        let staged_update = build_and_process_commit(
            &mut r_alice,
            &mut r_bob,
            vec![],
            vec![Proposal::AppDataUpdate(Box::new(
                AppDataUpdateProposal::update(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID, vec![0x01; 16]),
            ))],
        );
        // Receivers treat a never-required id's GroupContext update as an
        // opaque replacement, as 0.23.0 does; only local writes are refused.
        authorize_staged_commit_proposals(
            &r_bob.group,
            &staged_update,
            crate::commit_class::CommitClass::AdminRequired,
        )
        .expect("an AppDataUpdate targeting 0x8014 is an opaque replacement");
        validate_app_data_update_batch_against(
            AppComponentSet::new([
                GROUP_ADMIN_POLICY_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
            ]),
            ProtocolProfile::Current,
            &[AppDataUpdateProposal::update(
                NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
                vec![0x01; 16],
            )],
        )
        .expect("a Commit's AppDataUpdate for 0x8014 is an opaque replacement");

        let mut eph_dict = AppDataDictionary::new();
        eph_dict.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&[GROUP_ADMIN_POLICY_COMPONENT_ID].into()),
        );
        eph_dict.insert(
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            encode_admin_policy(&[raw_pubkey(0x11)]).unwrap(),
        );
        let eph_caps = openmls::prelude::Capabilities::new(
            None,
            Some(&[crate::engine::DEFAULT_CIPHERSUITE]),
            Some(&[
                ExtensionType::RequiredCapabilities,
                ExtensionType::AppDataDictionary,
                ExtensionType::Unknown(
                    crate::account_identity_proof::ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE,
                ),
            ]),
            Some(&[
                ProposalType::GroupContextExtensions,
                ProposalType::AppDataUpdate,
                ProposalType::SelfRemove,
                ProposalType::AppEphemeral,
            ]),
            Some(&[openmls::prelude::CredentialType::Basic]),
        );
        let (mut eph_alice, mut eph_bob) =
            raw_two_member_group_with_caps(eph_dict, &[], &[], eph_caps);
        let staged_ephemeral = build_and_process_commit(
            &mut eph_alice,
            &mut eph_bob,
            vec![],
            vec![Proposal::AppEphemeral(Box::new(
                openmls::prelude::AppEphemeralProposal::new(
                    NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
                    vec![0x01; 16],
                ),
            ))],
        );
        let eph_err = authorize_staged_commit_proposals(
            &eph_bob.group,
            &staged_ephemeral,
            crate::commit_class::CommitClass::AdminRequired,
        )
        .expect_err("AppEphemeral carrying 0x8014 must be rejected");
        assert_eq!(
            eph_err.category,
            cgka_traits::ingest::ProposalRejectionCategory::InvalidEncoding
        );

        let mut gi_dict = AppDataDictionary::new();
        gi_dict.insert(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID, vec![0x01; 8]);
        let gi_ext = AppDataDictionaryExtension::new(gi_dict);
        let gi_result = validate_joined_group_invariants(&r_bob.group, Some(&gi_ext));
        assert!(
            !gi_result.is_err_and(|err| err.to_string().contains("0x8014")),
            "a GroupInfo 0x8014 entry is opaque to the joiner"
        );
    }

    #[test]
    fn current_profile_public_constants_align_with_v2_baseline_and_validator() {
        for state_component in CURRENT_PROFILE_REQUIRED_GROUP_CONTEXT_STATE_COMPONENTS {
            assert!(CURRENT_PROFILE_REQUIRED_APP_COMPONENTS.contains(&state_component));
        }
        assert!(
            CURRENT_PROFILE_REQUIRED_APP_COMPONENTS
                .iter()
                .any(|id| CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS.contains(id))
        );
        for leaf_only in CURRENT_PROFILE_LEAF_ONLY_APP_COMPONENTS {
            assert!(CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS.contains(&leaf_only));
        }
    }
}
