//! Marmot MLS app component ids and small byte helpers.
//!
//! Component state itself lives in the MLS `app_data_dictionary` extension.
//! These helpers deliberately stay OpenMLS-free so the public trait surface can
//! talk about component ids without exposing engine internals.
//!
//! This module is split into:
//!
//! - shared component ids, schema-name strings, and length limits (this file),
//! - [`codec`]: QUIC-varint / var-bytes primitives and the `ComponentsList`
//!   encoder,
//! - [`host_safety`]: public-IP / loopback host classifiers,
//! - per-schema component state and codecs: [`routing`], [`profile`],
//!   [`blossom_image`], [`encrypted_media`], [`encrypted_media_v2`], and
//!   [`avatar_url`].
//!
//! Everything public is re-exported here, so every `cgka_traits::app_components::*`
//! path is unchanged.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

mod account_identity_proof_v3;
mod avatar_url;
mod blossom_image;
mod codec;
mod device_roster;
mod device_tag;
mod encrypted_media;
mod encrypted_media_v2;
mod group_reinit;
mod host_safety;
mod leaf_instance;
mod lifecycle;
mod nostr_welcome_wrap_key;
mod profile;
mod routing;

#[cfg(test)]
mod tests;

pub use account_identity_proof_v3::{
    ACCOUNT_IDENTITY_PROOF_V3_CONTENT, ACCOUNT_IDENTITY_PROOF_V3_DOMAIN,
    ACCOUNT_IDENTITY_PROOF_V3_EVENT_KIND, ACCOUNT_IDENTITY_PROOF_V3_LEN,
    ACCOUNT_IDENTITY_PROOF_V3_MAX_MLS_SIGNATURE_KEY_LEN, ACCOUNT_IDENTITY_PROOF_V3_MAX_TIMESTAMP,
    ACCOUNT_IDENTITY_PROOF_V3_ML_DSA_CONTEXT, AccountIdentityProofV3, AccountIdentityProofV3TBS,
    MARMOT_AUTHORIZATION_PROOF_LEN, ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN,
    MarmotAuthorizationProof, decode_account_identity_proof_v3,
    decode_account_identity_proof_v3_tbs, decode_marmot_authorization_proof,
    encode_account_identity_proof_v3, encode_account_identity_proof_v3_tbs,
    encode_marmot_authorization_proof, pq_pubkey_hash,
};
pub use avatar_url::{
    GroupAvatarUrlV1, decode_group_avatar_url_v1, encode_group_avatar_url_v1,
    reject_unsafe_group_avatar_contact_url, validate_and_normalize_group_avatar_url,
};
pub use blossom_image::{
    GroupBlossomImageV1, canonicalize_marmot_media_type, decode_group_blossom_image_v1,
    encode_group_blossom_image_v1,
};
pub(crate) use codec::encode_var_bytes;
pub use codec::{
    MAX_QUIC_VARINT, decode_components_list, decode_quic_varint, encode_component_vectors,
    encode_components_list, encode_quic_varint,
};
pub use device_roster::{
    AccountEntryV1, DEVICE_ROSTER_KEY_PACKAGE_REF_MAX_LEN, DEVICE_ROSTER_RESERVED_KEY_MAX_LEN,
    DEVICE_ROSTER_TAG_SIGNATURE_KEY_MAX_LEN, DEVICE_ROSTER_TEXT_MAX_LEN, DeviceEntryV1,
    DeviceRenameId, DeviceRosterOperationV1, DeviceRosterUpdateV1, DeviceRosterV1,
    DeviceSettingsV1, DeviceSlotId, DeviceStatusV1, RejectedSlotReasonV1, RejectedSlotV1,
    SUITE_SLOT_DERIVATION_DOMAIN, apply_device_roster_update_v1, decode_device_roster_update_v1,
    decode_device_roster_v1, derive_suite_slot, derive_suite_slot_hex,
    encode_device_roster_update_v1, encode_device_roster_v1, parse_canonical_slot_id,
};
pub use device_tag::{
    DEVICE_TAG_NONCE_LEN, DEVICE_TAG_VECTOR_MAX_LEN, DeviceTagClaim, DeviceTagContentV1,
    DeviceTagV1, OwnDeviceLeaf, decode_device_tag_content_v1, decode_device_tag_v1,
    encode_device_tag_content_v1, encode_device_tag_signed_content_v1, encode_device_tag_v1,
};
pub use encrypted_media::{
    BlobStoreEndpointV1, EncryptedMediaPolicyV1, decode_encrypted_media_policy_v1,
    encode_encrypted_media_policy_v1, validate_and_normalize_blob_endpoint_url,
};
pub use encrypted_media_v2::{
    BlobStoreEndpointV2, EncryptedMediaPolicyV2, decode_encrypted_media_policy_v2,
    encode_encrypted_media_policy_v2, validate_and_normalize_blob_endpoint_url_v2,
};
pub use group_reinit::{
    GROUP_REINIT_KEY_OR_SIG_MAX_LEN, GROUP_REINIT_OLD_GROUP_ID_MAX_LEN,
    GROUP_REINIT_RECORD_TYPE_LEAF_PROOF, GROUP_REINIT_RECORD_TYPE_ORIGIN, GroupReInitComponentV1,
    GroupReInitOriginV1, REINIT_LEAF_PROOF_SIGN_LABEL, REINIT_MAX_OFFER_LIFETIME_SECS,
    REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS, ReInitLeafProofContentV1, ReInitLeafProofV1,
    decode_group_reinit_component_v1, decode_group_reinit_origin_v1,
    decode_reinit_leaf_proof_content_v1, decode_reinit_leaf_proof_v1,
    encode_group_reinit_component_v1, encode_group_reinit_origin_v1,
    encode_reinit_leaf_proof_content_v1, encode_reinit_leaf_proof_v1,
    reinit_leaf_proof_sign_content,
};
pub use host_safety::{
    is_loopback_host, is_loopback_ip, is_public_ip, is_public_ipv4, is_public_ipv6,
    reject_non_public_ip, reject_non_public_socket_addr,
};
pub use leaf_instance::{
    LEAF_INSTANCE_ID_LEN, LeafInstanceV1, decode_leaf_instance_v1, encode_leaf_instance_v1,
};
pub use lifecycle::{GroupLifecycleV1, decode_group_lifecycle_v1, encode_group_lifecycle_v1};
pub use nostr_welcome_wrap_key::{
    NOSTR_WELCOME_WRAP_KEY_CANONICAL_LEN, NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
    NOSTR_WELCOME_WRAP_KEY_MAX_PUBLIC_KEY_LEN, NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_ENC_LEN,
    NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN, NostrWelcomeWrapKeyV1,
    decode_nostr_welcome_wrap_key_v1, encode_nostr_welcome_wrap_key_v1,
    validate_mlkem768_x25519_public_key,
};
pub use profile::{
    GROUP_PROFILE_DESCRIPTION_MAX_LEN, GROUP_PROFILE_NAME_MAX_LEN, GroupProfileV1,
    decode_group_profile_v1, encode_group_profile_v1,
};
pub use routing::{
    NOSTR_RELAY_URL_MAX_LEN, NOSTR_ROUTING_MAX_RELAYS, NostrRoutingV1, decode_nostr_routing_v1,
    encode_nostr_routing_v1, valid_sibling_welcome_relays, validate_nostr_relay_url,
};

/// MLS ComponentID.
pub type AppComponentId = u16;

/// First application-component id in the private-use range.
///
/// Kind-30443 KeyPackage events publish only private-use application
/// components; upstream standardized component ids below this boundary remain
/// discoverable from the decoded MLS capabilities.
pub const PRIVATE_USE_APP_COMPONENT_ID_START: AppComponentId = 0x8000;

/// Upstream MLS extensions draft component that carries supported/required
/// application component ids in an `AppDataDictionary` entry.
pub const APP_COMPONENTS_COMPONENT_ID: AppComponentId = 0x0001;
/// Upstream MLS extensions draft component that advertises SafeAAD component
/// usage in LeafNodes and requires SafeAAD framing in GroupContexts.
pub const SAFE_AAD_COMPONENT_ID: AppComponentId = 0x0002;

pub const GROUP_PROFILE_COMPONENT_ID: AppComponentId = 0x8001;
pub const GROUP_BLOSSOM_IMAGE_COMPONENT_ID: AppComponentId = 0x8002;
pub const GROUP_ADMIN_POLICY_COMPONENT_ID: AppComponentId = 0x8003;
pub const NOSTR_ROUTING_COMPONENT_ID: AppComponentId = 0x8004;
pub const GROUP_MESSAGE_RETENTION_COMPONENT_ID: AppComponentId = 0x8005;
pub const AGENT_TEXT_STREAM_QUIC_COMPONENT_ID: AppComponentId = 0x8006;
pub const GROUP_AVATAR_URL_COMPONENT_ID: AppComponentId = 0x8007;
pub const GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID: AppComponentId = 0x8008;
/// Backward-compatible name for the frozen V1 component. New code should use
/// the explicit V1/V2 constants so a group cannot silently change formats.
#[deprecated(
    note = "use GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID or GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID"
)]
pub const GROUP_ENCRYPTED_MEDIA_COMPONENT_ID: AppComponentId =
    GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID;
/// LeafNode-only account identity proof binding the Marmot account key to the
/// MLS signature key. The proof bytes live in the LeafNode
/// `app_data_dictionary`; GroupContext dictionaries only require the id via
/// `app_components`.
pub const ACCOUNT_IDENTITY_PROOF_COMPONENT_ID: AppComponentId = 0x8009;
// 0x800a was the draft multi-device join authorization. The registry
// withdrew it (marmot#427), so MDK treats it like any id the registry does
// not assign.
pub const GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID: AppComponentId = 0x800b;
pub const GROUP_LIFECYCLE_COMPONENT_ID: AppComponentId = 0x800c;
/// `marmot.group.account-devices.v1`: lets a member add and remove leaves of
/// its own account without admin authority once a group requires it. It has
/// no data at any location; its id appears only in `app_components` support
/// and required lists.
pub const ACCOUNT_DEVICES_COMPONENT_ID: AppComponentId = 0x800d;

/// `max_leaves_per_account` of `marmot.group.account-devices.v1`: while a
/// group requires the component, no account holds more current leaves than
/// this. Fixed for the component id; a different cap needs a new id.
pub const MAX_LEAVES_PER_ACCOUNT: usize = 20;

/// `marmot.account.device-roster.v1`: the roster of an account's device
/// group (mdk#2628 D16). Requiring it marks a group as a device group; the
/// marker alone never makes a group trusted. Its update is a diff of keyed
/// entries ([`DeviceRosterUpdateV1`]). Every build may advertise the
/// adopted roster once a host turns device groups on.
pub const DEVICE_ROSTER_COMPONENT_ID: AppComponentId = 0x800e;

/// `marmot.member.device-tag.v1`: a LeafNode entry that says which of the
/// account's linked devices holds the leaf (mdk#2628 D32). It is sealed under
/// the device roster's `leaf_tag_key`, so only the account's devices can read
/// it. No group may require it, and an entry under its id anywhere but a
/// LeafNode is unknown data.
pub const DEVICE_TAG_COMPONENT_ID: AppComponentId = 0x800f;

/// `marmot.group.reinit.v1`: carries predecessor group binding (`reinit_origin`)
/// in `G_new`'s `GroupContext` and predecessor leaf continuity proofs
/// (`leaf_proof`) in non-creator `ReInit` `KeyPackage`s and Epoch-1 leaves.
pub const GROUP_REINIT_COMPONENT_ID: AppComponentId = 0x8010;

/// `marmot.member.account-identity-proof.v3` (`0x8011`): LeafNode-only hybrid
/// post-quantum account identity proof binding the Marmot account key and
/// `ML-DSA-44` verifying key to the MLS leaf signature key. Its 3,836-byte
/// payload lives solely in `LeafNode` `app_data_dictionary`.
pub const ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID: AppComponentId = 0x8011;

/// `marmot.member.leaf-instance.v1`: fixed 32-byte non-zero random per-membership
/// instance identifier in an active group member's `LeafNode`. Never required in
/// `GroupContext` and never placed in `KeyPackage`s.
pub const LEAF_INSTANCE_COMPONENT_ID: AppComponentId = 0x8013;

/// `marmot.transport.nostr.welcome-wrap-key.v1`: carries a per-KeyPackage PQ
/// HPKE encapsulation public key (`MLKEM768-X25519`, `0x647a`) strictly in
/// `KeyPackage.extensions` `app_data_dictionary` (`0x0006`) for standard NIP-59
/// `kind 442` (`MarmotPqWelcomeV1`) Welcome delivery. Never required in
/// `GroupContext`.
pub const NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID: AppComponentId = 0x8014;

/// `marmot.group.member-state.v1`: a no-data capability a client advertises in
/// its KeyPackages and LeafNodes when it applies member-state messages
/// ([`MARMOT_APP_EVENT_KIND_MEMBER_STATE`](crate::app_event::MARMOT_APP_EVENT_KIND_MEMBER_STATE))
/// instead of showing them as chat rows. A client sends that kind only into an
/// epoch whose every leaf advertises it. Never required in `GroupContext`.
pub const MEMBER_STATE_COMPONENT_ID: AppComponentId = 0x8015;

/// First component id applications may allocate for themselves.
///
/// The protocol registry allocates upward from `0x8001` and is at `0x8015`
/// today, so "any private-use id the registry has not taken yet" is not a
/// safe rule for applications: an id chosen that way can be assigned by a
/// later registry entry, stranding state already committed in live groups.
/// Applications allocate at or above this boundary instead, which the
/// protocol never reaches, so the two spaces cannot collide.
pub const APP_OWNED_APP_COMPONENT_ID_START: AppComponentId = 0xf000;

/// Largest application-owned component payload accepted for a group.
///
/// Component state is re-encoded into the GroupContext of every later commit
/// and into the GroupInfo of every Welcome, so an oversized value inflates
/// each commit and can push a Welcome past a relay's event-size limit, where
/// it fails after the commit is already staged. Matches
/// [`GROUP_PROFILE_DESCRIPTION_MAX_LEN`]: enough for settings, not a blob
/// store.
pub const APP_COMPONENT_DATA_MAX_LEN: usize = 4096;

/// Every component id the protocol owns, in registry assignment order.
///
/// Add every new protocol component constant here, including draft ones: the
/// engine's GroupContext format validation reads
/// this list, so an id left out is never format-checked. Applications are
/// kept away from all of these by the separate
/// [`APP_OWNED_APP_COMPONENT_ID_START`] boundary rather than by this list, so
/// a new entry here cannot collide with an id an application already uses.
pub const PROTOCOL_OWNED_APP_COMPONENT_IDS: &[AppComponentId] = &[
    APP_COMPONENTS_COMPONENT_ID,
    SAFE_AAD_COMPONENT_ID,
    GROUP_PROFILE_COMPONENT_ID,
    GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
    GROUP_ADMIN_POLICY_COMPONENT_ID,
    NOSTR_ROUTING_COMPONENT_ID,
    GROUP_MESSAGE_RETENTION_COMPONENT_ID,
    AGENT_TEXT_STREAM_QUIC_COMPONENT_ID,
    GROUP_AVATAR_URL_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
    GROUP_LIFECYCLE_COMPONENT_ID,
    ACCOUNT_DEVICES_COMPONENT_ID,
    DEVICE_ROSTER_COMPONENT_ID,
    DEVICE_TAG_COMPONENT_ID,
    GROUP_REINIT_COMPONENT_ID,
    ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
    LEAF_INSTANCE_COMPONENT_ID,
    NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
    MEMBER_STATE_COMPONENT_ID,
];

/// Lookup key for the encrypted-media secret in the
/// [`crate::group_context::GroupContextSnapshot`] secrets map. This is an
/// internal cache key, NOT the MLS exporter label/context: the secret is derived
/// as `MLS-Exporter("marmot", "encrypted-media", 32)` — label `"marmot"`,
/// context `"encrypted-media"` — per the Marmot spec.
pub const GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY: &str = "marmot/encrypted-media";

pub const GROUP_PROFILE_COMPONENT: &str = "marmot.group.profile.v1";
pub const GROUP_BLOSSOM_IMAGE_COMPONENT: &str = "marmot.group.blossom.image.v1";
pub const GROUP_ADMIN_POLICY_COMPONENT: &str = "marmot.group.admin-policy.v1";
pub const NOSTR_ROUTING_COMPONENT: &str = "marmot.transport.nostr.routing.v1";
pub const GROUP_MESSAGE_RETENTION_COMPONENT: &str = "marmot.group.message-retention.v1";
pub const AGENT_TEXT_STREAM_QUIC_COMPONENT: &str = "marmot.group.agent-text-stream.quic.v1";
pub const GROUP_AVATAR_URL_COMPONENT: &str = "marmot.group.avatar-url.v1";
pub const GROUP_ENCRYPTED_MEDIA_V1_COMPONENT: &str = "marmot.group.encrypted-media.v1";
/// Backward-compatible name for the frozen V1 component.
#[deprecated(note = "use GROUP_ENCRYPTED_MEDIA_V1_COMPONENT or GROUP_ENCRYPTED_MEDIA_V2_COMPONENT")]
pub const GROUP_ENCRYPTED_MEDIA_COMPONENT: &str = GROUP_ENCRYPTED_MEDIA_V1_COMPONENT;
pub const ACCOUNT_IDENTITY_PROOF_COMPONENT: &str = "marmot.member.account-identity-proof.v2";
pub const GROUP_ENCRYPTED_MEDIA_V2_COMPONENT: &str = "marmot.group.encrypted-media.v2";
pub const GROUP_LIFECYCLE_COMPONENT: &str = "marmot.group.lifecycle.v1";
pub const ACCOUNT_DEVICES_COMPONENT: &str = "marmot.group.account-devices.v1";
pub const DEVICE_ROSTER_COMPONENT: &str = "marmot.account.device-roster.v1";
pub const GROUP_REINIT_COMPONENT: &str = "marmot.group.reinit.v1";
pub const ACCOUNT_IDENTITY_PROOF_V3_COMPONENT: &str = "marmot.member.account-identity-proof.v3";
pub const LEAF_INSTANCE_COMPONENT: &str = "marmot.member.leaf-instance.v1";
pub const NOSTR_WELCOME_WRAP_KEY_COMPONENT: &str = "marmot.transport.nostr.welcome-wrap-key.v1";
pub const MEMBER_STATE_COMPONENT: &str = "marmot.group.member-state.v1";
pub const ENCRYPTED_MEDIA_FORMAT_V1: &str = "encrypted-media-v1";
pub const ENCRYPTED_MEDIA_FORMAT_V2: &str = "encrypted-media-v2";
pub const BLOSSOM_LOCATOR_KIND_V1: &str = "blossom-v1";

/// Maximum encoded length of a group avatar URL, in bytes.
pub const GROUP_AVATAR_URL_MAX_LEN: usize = 2048;
/// Maximum encoded length of the optional `dim` / `thumbhash` render hints.
pub const GROUP_AVATAR_HINT_MAX_LEN: usize = 256;
pub const ENCRYPTED_MEDIA_LOCATOR_KIND_MAX_LEN: usize = 64;
pub const ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN: usize = 2048;
pub const ENCRYPTED_MEDIA_MAX_LOCATOR_KINDS: usize = 16;
pub const ENCRYPTED_MEDIA_MAX_BLOB_ENDPOINTS: usize = 16;

/// Initial app-component state supplied by the app layer at group creation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppComponentData {
    pub component_id: AppComponentId,
    pub data: Vec<u8>,
}

/// The group-state components this implementation creates by default when
/// every founding member advertises support for them.
pub fn default_group_components() -> BTreeSet<AppComponentId> {
    [
        GROUP_PROFILE_COMPONENT_ID,
        GROUP_ADMIN_POLICY_COMPONENT_ID,
        GROUP_LIFECYCLE_COMPONENT_ID,
    ]
    .into_iter()
    .collect()
}

/// Sorted set of app component ids.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppComponentSet {
    pub ids: BTreeSet<AppComponentId>,
}

impl AppComponentSet {
    pub fn new(ids: impl IntoIterator<Item = AppComponentId>) -> Self {
        Self {
            ids: ids.into_iter().collect(),
        }
    }

    pub fn contains(&self, id: AppComponentId) -> bool {
        self.ids.contains(&id)
    }

    pub fn insert(&mut self, id: AppComponentId) {
        self.ids.insert(id);
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    pub fn missing_from(&self, other: &Self) -> Self {
        Self {
            ids: self.ids.difference(&other.ids).copied().collect(),
        }
    }

    pub fn intersection(&self, other: &Self) -> Self {
        Self {
            ids: self.ids.intersection(&other.ids).copied().collect(),
        }
    }
}

impl From<BTreeSet<AppComponentId>> for AppComponentSet {
    fn from(ids: BTreeSet<AppComponentId>) -> Self {
        Self { ids }
    }
}
