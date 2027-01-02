//! KeyPackage generation + validation.
//!
//! Scope for 0.1.0: produce a fresh KeyPackage whose leaf capabilities are
//! derived from the [`crate::FeatureRegistry`]. Transported KeyPackages are
//! validated for OpenMLS lifetime validity and accepted lifetime range;
//! refresh scheduling is handled above the engine.

use crate::capabilities::leaf_capabilities;
use crate::engine::Engine;
use crate::provider::{EngineCrypto, EngineOpenMlsProvider, new_crypto};
use cgka_traits::Timestamp;
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
    NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519, NostrWelcomeWrapKeyV1,
    decode_account_identity_proof_v3, decode_nostr_welcome_wrap_key_v1,
    encode_nostr_welcome_wrap_key_v1,
};
use cgka_traits::engine::KeyPackage;
use cgka_traits::error::EngineError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::maintenance::EntropySource;
use cgka_traits::peeler::{
    LocalWelcomeWrapKey, PQ_WELCOME_DELIVERY_KIND_PUBLISHED, PQ_WELCOME_DELIVERY_KIND_REINIT,
    PqWelcomeWrapTarget,
};
use cgka_traits::storage::StorageProvider;
use hpke_rs::{Hpke, Mode};
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_rust_crypto::HpkeRustCrypto;
use openmls::extensions::{AppDataDictionary, AppDataDictionaryExtension, Extension, Extensions};
use openmls::prelude::{
    KeyPackage as MlsKeyPackage, KeyPackageBundle, KeyPackageVerifyError, LeafNodeLifetimePolicy,
    Lifetime, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProtocolVersion,
};
use openmls::treesync::LeafNodeSource;
use openmls_traits::OpenMlsProvider as _;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;
use tls_codec::{Deserialize as _, Serialize as _};
use web_time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

// The backend is private even to this parent module: callers can only validate
// or hash, and cannot obtain the process-wide RNG-bearing provider.
mod validation_crypto {
    use super::*;
    use std::sync::LazyLock;

    static CRYPTO: LazyLock<EngineCrypto> = LazyLock::new(new_crypto);

    pub(super) fn validate(
        kp: openmls::prelude::KeyPackageIn,
    ) -> Result<MlsKeyPackage, EngineError> {
        validate_key_package(kp, &*CRYPTO)
    }

    pub(super) fn hash_ref(
        kp: &MlsKeyPackage,
    ) -> Result<openmls::prelude::KeyPackageRef, EngineError> {
        kp.hash_ref(&*CRYPTO)
            .map_err(|e| EngineError::Backend(format!("key_package ref: {e:?}")))
    }
}

/// How long a KeyPackage this device publishes stays valid. OpenMLS starts the
/// `Lifetime` an hour early for clock skew, so the range is 30 days plus one
/// hour, the publishing target in `foundation/key-packages.md` ("Refreshing a
/// slot"). Receivers still accept ranges up to the 84-day validity limit.
const KEY_PACKAGE_LIFETIME_SECS: u64 = 30 * 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPackageMetadata {
    pub key_package_ref_hex: String,
    pub credential_identity_hex: String,
    pub protocol_profile: ProtocolProfile,
    pub not_before: u64,
    pub not_after: u64,
    pub ciphersuite: u16,
    /// Sorted, deduplicated non-GREASE ciphersuite ids advertised in
    /// `LeafNode.capabilities.ciphersuites`.
    pub advertised_ciphersuites: Vec<u16>,
    pub mls_extensions: Vec<u16>,
    pub mls_proposals: Vec<u16>,
    pub app_components: Vec<u16>,
    /// The embedded LeafNode's MLS signature public key. RFC 9420 keeps it
    /// unique among a group's leaves, so one Commit cannot add two
    /// KeyPackages that share it.
    pub leaf_signature_key: Vec<u8>,
    /// Whether the KeyPackage is marked last-resort.
    pub last_resort: bool,
    /// Validated `0x8014` (`marmot.transport.nostr.welcome-wrap-key.v1`) HPKE
    /// encapsulation public key carried in `KeyPackage.extensions`, when present.
    pub welcome_wrap_key: Option<NostrWelcomeWrapKeyV1>,
    /// `ML-DSA-44` public key carried in validated `LeafNode[0x8011]`, when present.
    pub pq_pubkey: Option<Vec<u8>>,
    /// Whether `LeafNode.capabilities` advertises `marmot-push-v2` (`0xf2e3`).
    pub push_v2_advertised: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyPackageRetirementReport {
    pub legacy_retired: usize,
    pub invalid_retired: usize,
    pub current_retained: usize,
}

/// Enumerate KeyPackages whose private OpenMLS bundles are durably usable.
/// Private KeyPackages issued to a sibling are left out: they are never
/// published, so they are no part of the host's inventory.
///
/// This is deliberately a storage-only query so callers can establish device
/// ownership while an account is signed out and no signing runtime is active.
pub fn durably_owned_key_packages<S: StorageProvider>(
    storage: &S,
    protocol_profile: ProtocolProfile,
) -> Result<Vec<KeyPackage>, EngineError> {
    durably_owned_key_packages_with_validity(storage, protocol_profile)
        .map(|owned| owned.key_packages)
}

/// [`durably_owned_key_packages`], with how long the list holds while
/// nothing writes (mdk#3273): a caller that keeps the list reuses it only
/// inside that window.
#[derive(Clone, Debug)]
pub struct OwnedKeyPackages {
    pub key_packages: Vec<KeyPackage>,
    /// The one system-clock reading every bundle's lifetime is judged at,
    /// on the clock OpenMLS checks lifetimes against. The list holds from it
    /// and says nothing about earlier times.
    pub checked_at: Timestamp,
    /// The first time after `checked_at` the list can change with no write:
    /// the soonest `not_after` of a listed KeyPackage, or the soonest
    /// `not_before` of a bundle left out because it is not valid yet. `None`
    /// when neither lies ahead.
    pub changes_at: Option<Timestamp>,
    /// Whether a stored bundle was skipped because it did not decode.
    pub skipped_undecodable: bool,
    /// Whether a bundle's lifetime check disagreed with its lifetime at
    /// `checked_at`: OpenMLS reads the clock itself, and the clock crossed a
    /// lifetime bound between the two readings. The window then says nothing
    /// about the list.
    pub clock_moved: bool,
}

/// A bundle's lifetime judged at `at` by OpenMLS's rule (valid while
/// `not_before <= at < not_after`): whether it is valid, and when that next
/// changes as the clock moves forward.
fn lifetime_at(lifetime: &Lifetime, at: u64) -> (bool, Option<u64>) {
    if at < lifetime.not_before() {
        (false, Some(lifetime.not_before()))
    } else if at < lifetime.not_after() {
        (true, Some(lifetime.not_after()))
    } else {
        (false, None)
    }
}

/// The clock crossed a lifetime bound between the list's reading and a
/// bundle's own check.
#[derive(Debug, PartialEq, Eq)]
struct ClockMoved;

/// When a bundle's place in the owned list next changes after `at`, given
/// its check. Only the lifetime failure OpenMLS reports (no bounds attached)
/// depends on the time; the accepted-range failure and every other one
/// leave the bundle out at any time. A check that listed the bundle, or left
/// it out for its lifetime, must agree with its lifetime at `at`;
/// otherwise the clock moved between the two readings.
fn lifetime_change<T>(
    checked: &Result<T, EngineError>,
    lifetime: &Lifetime,
    at: u64,
) -> Result<Option<u64>, ClockMoved> {
    let listed = match checked {
        Ok(_) => true,
        Err(EngineError::InvalidKeyPackageLifetime {
            not_before: None,
            not_after: None,
        }) => false,
        Err(_) => return Ok(None),
    };
    let (valid, change) = lifetime_at(lifetime, at);
    if listed == valid {
        Ok(change)
    } else {
        Err(ClockMoved)
    }
}

/// Seconds since the Unix epoch on the clock OpenMLS checks lifetimes against.
#[expect(
    clippy::disallowed_methods,
    reason = "must agree with the system clock OpenMLS checks KeyPackage lifetimes against"
)]
pub(crate) fn lifetime_clock_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// [`durably_owned_key_packages`] with its [`OwnedKeyPackages`] validity.
pub fn durably_owned_key_packages_with_validity<S: StorageProvider>(
    storage: &S,
    protocol_profile: ProtocolProfile,
) -> Result<OwnedKeyPackages, EngineError> {
    owned_key_packages_judged_at(storage, protocol_profile, lifetime_clock_now())
}

/// The owned list with every bundle's lifetime judged at the system-clock
/// reading `checked_at`, which OpenMLS's own checks may not share. Its reads
/// (the issued private KeyPackages and the stored bundles) share one read
/// snapshot, so a write on another connection lands wholly before or wholly
/// after the list (mdk#3273).
fn owned_key_packages_judged_at<S: StorageProvider>(
    storage: &S,
    protocol_profile: ProtocolProfile,
    checked_at: u64,
) -> Result<OwnedKeyPackages, EngineError> {
    storage.with_read_snapshot(|storage| {
        owned_key_packages_in_snapshot(storage, protocol_profile, checked_at)
    })
}

/// [`owned_key_packages_judged_at`]'s reads, inside its read snapshot.
fn owned_key_packages_in_snapshot<S: StorageProvider>(
    storage: &S,
    protocol_profile: ProtocolProfile,
    checked_at: u64,
) -> Result<OwnedKeyPackages, EngineError> {
    let private = crate::private_key_packages::issued_references(storage)?;
    let mut owned = Vec::new();
    let mut changes_at: Option<u64> = None;
    let mut skipped_undecodable = false;
    let mut clock_moved = false;
    let mut seen_references = std::collections::BTreeSet::new();
    let mut skipped = 0_usize;
    for stored in storage.stored_key_package_bundles::<KeyPackageBundle>()? {
        let Some(bundle) = stored.bundle else {
            skipped += 1;
            skipped_undecodable = true;
            continue;
        };
        let Ok(reference) = validation_crypto::hash_ref(bundle.key_package()) else {
            skipped += 1;
            skipped_undecodable = true;
            continue;
        };
        if private.contains(reference.as_slice()) {
            continue;
        }
        if stored.lookup_key_package_ref.as_deref() != Some(reference.as_slice()) {
            skipped += 1;
            continue;
        }
        if !seen_references.insert(reference.as_slice().to_vec()) {
            skipped += 1;
            continue;
        }
        let mls_message: MlsMessageOut = bundle.key_package().clone().into();
        let Ok(bytes) = mls_message.tls_serialize_detached() else {
            skipped += 1;
            skipped_undecodable = true;
            continue;
        };
        let key_package = KeyPackage::new(bytes).with_protocol_profile(protocol_profile);
        let checked = key_package_metadata(&key_package);
        // A leaf added by an Update or a Commit has no lifetime, and the
        // check refuses its source whatever the time. `life_time()` would
        // unwrap it, so read the lifetime from the source.
        if let LeafNodeSource::KeyPackage(lifetime) =
            bundle.key_package().leaf_node().leaf_node_source()
        {
            match lifetime_change(&checked, lifetime, checked_at) {
                Ok(change) => changes_at = changes_at.into_iter().chain(change).min(),
                Err(ClockMoved) => clock_moved = true,
            }
        }
        if checked.is_err() {
            skipped += 1;
            continue;
        }
        owned.push(key_package);
    }
    if skipped > 0 {
        tracing::warn!(
            target: "cgka_engine::key_package",
            method = "durably_owned_key_packages",
            skipped,
            "stored key package bundles were not usable"
        );
    }
    Ok(OwnedKeyPackages {
        key_packages: owned,
        checked_at: Timestamp(checked_at),
        changes_at: changes_at.map(Timestamp),
        skipped_undecodable,
        clock_moved,
    })
}

fn key_package_input(kp: &KeyPackage) -> Result<openmls::prelude::KeyPackageIn, EngineError> {
    let msg = MlsMessageIn::tls_deserialize_exact(kp.bytes())
        .map_err(|e| EngineError::Serialize(format!("key_package deserialize: {e:?}")))?;
    match msg.extract() {
        MlsMessageBodyIn::KeyPackage(key_package) => Ok(key_package),
        _ => Err(EngineError::Serialize(
            "MLS message did not carry a KeyPackage".into(),
        )),
    }
}

/// Decode a transported KeyPackage and verify its signature and structure.
fn decode_key_package(kp: &KeyPackage) -> Result<MlsKeyPackage, EngineError> {
    validation_crypto::validate(key_package_input(kp)?)
}

/// Parse and validate a transported KeyPackage enough for transport-directory
/// publication/fetch checks.
pub fn key_package_metadata(kp: &KeyPackage) -> Result<KeyPackageMetadata, EngineError> {
    Ok(decoded_key_package_metadata(kp)?.1)
}

/// Parse and validate a private sibling KeyPackage (`kind 460`), permitting
/// `0x8014` in `LeafNode.app_components` while rejecting any `0x8014` welcome
/// wrap key in `KeyPackage.extensions`.
pub fn private_key_package_metadata(kp: &KeyPackage) -> Result<KeyPackageMetadata, EngineError> {
    let (_, metadata) = decoded_key_package_metadata_for_private(kp)?;
    if metadata.welcome_wrap_key.is_some() {
        return Err(EngineError::Serialize(
            "private sibling KeyPackage cannot carry 0x8014 welcome wrap key".into(),
        ));
    }
    Ok(metadata)
}

/// The account a transported KeyPackage belongs to: the recipient of the
/// Welcome that adds it. Decodes and validates the KeyPackage, as an invite
/// would.
pub fn key_package_member_id(kp: &KeyPackage) -> Result<cgka_traits::MemberId, EngineError> {
    crate::identity::validated_member_id_of_leaf(decode_key_package(kp)?.leaf_node())
}

/// [`key_package_metadata`] plus the validated KeyPackage it read, for a
/// caller that inspects the package further without decoding and verifying
/// it a second time.
pub(crate) fn decoded_key_package_metadata(
    kp: &KeyPackage,
) -> Result<(MlsKeyPackage, KeyPackageMetadata), EngineError> {
    decoded_key_package_metadata_inner(kp, true)
}

/// Like [`decoded_key_package_metadata`], but skips the published-KeyPackage
/// invariant requiring `KeyPackage.extensions[0x8014]` whenever
/// `LeafNode.app_components` advertises `0x8014` (used for private `kind 460`
/// sibling KeyPackages, which MUST NOT embed `0x8014` wrap keys).
pub(crate) fn decoded_key_package_metadata_for_private(
    kp: &KeyPackage,
) -> Result<(MlsKeyPackage, KeyPackageMetadata), EngineError> {
    decoded_key_package_metadata_inner(kp, false)
}

pub(crate) fn welcome_wrap_key_of_key_package(
    key_package: &MlsKeyPackage,
) -> Result<Option<NostrWelcomeWrapKeyV1>, EngineError> {
    let Some(raw) = key_package
        .extensions()
        .app_data_dictionary()
        .and_then(|dict| dict.dictionary().get(&NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID))
    else {
        return Ok(None);
    };
    let wrap_key = decode_nostr_welcome_wrap_key_v1(raw).map_err(|error| {
        EngineError::Serialize(format!(
            "invalid KeyPackage 0x8014 welcome wrap key: {error}"
        ))
    })?;
    Ok(Some(wrap_key))
}

fn reject_leaf_wrap_key(key_package: &MlsKeyPackage) -> Result<(), EngineError> {
    if key_package
        .leaf_node()
        .extensions()
        .app_data_dictionary()
        .is_some_and(|dict| {
            dict.dictionary()
                .contains(&NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)
        })
    {
        return Err(EngineError::Serialize(
            "KeyPackage LeafNode app_data_dictionary cannot carry 0x8014".into(),
        ));
    }
    Ok(())
}

fn welcome_wrap_target_for_key_package(
    key_package: &MlsKeyPackage,
    key_package_ref: &[u8],
    delivery_kind: u8,
) -> Result<Option<PqWelcomeWrapTarget>, EngineError> {
    reject_leaf_wrap_key(key_package)?;
    let capabilities =
        crate::capabilities::advertised_capabilities_of_leaf(key_package.leaf_node());
    let wrap_key = welcome_wrap_key_of_key_package(key_package)?;
    if capabilities
        .app_components
        .contains(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)
        && wrap_key.is_none()
    {
        return Err(EngineError::Serialize(
            "KeyPackage advertises 0x8014 in LeafNode.app_components without KeyPackage.extensions 0x8014 wrap key".into(),
        ));
    }
    Ok(wrap_key.map(|key| PqWelcomeWrapTarget {
        kem_id: key.kem_id,
        wrap_pk: key.public_key,
        key_package_ref: key_package_ref.to_vec(),
        delivery_kind,
    }))
}

pub(crate) fn welcome_wrap_target_for_published_key_package(
    key_package: &MlsKeyPackage,
    key_package_ref: &[u8],
) -> Result<Option<PqWelcomeWrapTarget>, EngineError> {
    welcome_wrap_target_for_key_package(
        key_package,
        key_package_ref,
        PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
    )
}

pub(crate) fn welcome_wrap_target_for_reinit_key_package(
    key_package: &MlsKeyPackage,
    key_package_ref: &[u8],
) -> Result<Option<PqWelcomeWrapTarget>, EngineError> {
    welcome_wrap_target_for_key_package(
        key_package,
        key_package_ref,
        PQ_WELCOME_DELIVERY_KIND_REINIT,
    )
}

fn decoded_key_package_metadata_inner(
    kp: &KeyPackage,
    require_wrap_key_when_advertised: bool,
) -> Result<(MlsKeyPackage, KeyPackageMetadata), EngineError> {
    let key_package = decode_key_package(kp)?;
    if crate::app_components::leaf_has_reinit_proof(key_package.leaf_node()) {
        return Err(EngineError::Serialize(
            "ordinary KeyPackage cannot carry LeafNode 0x8010 reinit proof".into(),
        ));
    }
    let member_id = crate::identity::validated_member_id_of_leaf(key_package.leaf_node())?;
    // Validate the account-identity proof against the KeyPackage's OWN
    // ciphersuite, matching `parse_key_package` (mdk#747). `DEFAULT_CIPHERSUITE`
    // is correct only while the engine is single-ciphersuite; deriving it from
    // the KeyPackage keeps these directory helpers consistent with the invite
    // path the instant a second ciphersuite is supported.
    let protocol_profile =
        crate::account_identity_proof::validate_key_package_account_identity_proof(
            key_package.leaf_node(),
            key_package.ciphersuite(),
        )?;
    ensure_key_package_profile(kp, protocol_profile)?;
    let advertised_ciphersuites = crate::capabilities::advertised_ciphersuites_from_caps(
        key_package.leaf_node().capabilities(),
    );
    let capabilities =
        crate::capabilities::advertised_capabilities_of_leaf(key_package.leaf_node());
    let welcome_wrap_key = welcome_wrap_key_of_key_package(&key_package)?;
    if require_wrap_key_when_advertised
        && capabilities
            .app_components
            .contains(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)
        && welcome_wrap_key.is_none()
    {
        return Err(EngineError::Serialize(
            "KeyPackage advertises 0x8014 in LeafNode.app_components without KeyPackage.extensions 0x8014 wrap key".into(),
        ));
    }
    let pq_pubkey = key_package
        .leaf_node()
        .extensions()
        .app_data_dictionary()
        .and_then(|dict| {
            dict.dictionary()
                .get(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
        })
        .and_then(|raw| decode_account_identity_proof_v3(raw).ok())
        .map(|proof| proof.pq_pubkey.to_vec());
    let push_v2_advertised = crate::push_v2::leaf_advertises_push_v2(key_package.leaf_node());
    let key_package_ref = validation_crypto::hash_ref(&key_package)?;
    let metadata = KeyPackageMetadata {
        key_package_ref_hex: hex::encode(key_package_ref.as_slice()),
        credential_identity_hex: hex::encode(member_id.as_slice()),
        protocol_profile,
        not_before: key_package.life_time().not_before(),
        not_after: key_package.life_time().not_after(),
        ciphersuite: u16::from(key_package.ciphersuite()),
        advertised_ciphersuites,
        mls_extensions: capabilities.extensions.into_iter().collect(),
        mls_proposals: capabilities.proposals.into_iter().collect(),
        app_components: capabilities.app_components.ids.into_iter().collect(),
        leaf_signature_key: key_package.leaf_node().signature_key().as_slice().to_vec(),
        last_resort: key_package.last_resort(),
        welcome_wrap_key,
        pq_pubkey,
        push_v2_advertised,
    };
    Ok((key_package, metadata))
}

/// The KeyPackageRef of an already validated KeyPackage, such as one a staged
/// Commit adds.
pub(crate) fn key_package_ref(
    key_package: &MlsKeyPackage,
) -> Result<openmls::prelude::KeyPackageRef, EngineError> {
    validation_crypto::hash_ref(key_package)
}

/// Parse and validate a transported KeyPackage and report whether it carries
/// either the current last-resort application-data component or the legacy
/// last-resort extension.
pub fn is_last_resort_key_package(kp: &KeyPackage) -> Result<bool, EngineError> {
    let key_package = decode_key_package(kp)?;
    crate::identity::validated_member_id_of_leaf(key_package.leaf_node())?;
    // See `key_package_metadata`: validate against the KeyPackage's own
    // ciphersuite, not `DEFAULT_CIPHERSUITE` (mdk#747).
    let protocol_profile =
        crate::account_identity_proof::validate_key_package_account_identity_proof(
            key_package.leaf_node(),
            key_package.ciphersuite(),
        )?;
    ensure_key_package_profile(kp, protocol_profile)?;
    Ok(key_package.last_resort())
}

/// Read-only admission snapshot used to filter discovery candidates before ranking.
/// Sending still revalidates against canonical group state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPackageRequirements {
    profile: ProtocolProfile,
    ciphersuite: openmls_traits::types::Ciphersuite,
    required: cgka_traits::capabilities::GroupCapabilities,
}

impl KeyPackageRequirements {
    /// Target MLS ciphersuite required of candidate KeyPackages.
    pub fn ciphersuite(&self) -> openmls_traits::types::Ciphersuite {
        self.ciphersuite
    }

    /// Target protocol profile required of candidate KeyPackages.
    pub fn protocol_profile(&self) -> ProtocolProfile {
        self.profile
    }

    /// Required application-data components enforced by this admission snapshot.
    pub fn required_app_components(&self) -> &cgka_traits::app_components::AppComponentSet {
        &self.required.app_components
    }

    /// Cheap, time-independent rejection using authenticated publication
    /// metadata. This is only a prefilter: it does not authenticate the
    /// supplied metadata, check lifetime or device tags, or authorize an Add.
    /// Callers must still validate the actual candidate before consuming it.
    pub fn supports_metadata(&self, metadata: &KeyPackageMetadata) -> bool {
        use crate::capabilities::{
            DEFAULT_MLS_EXTENSION_TYPES, DEFAULT_MLS_PROPOSAL_TYPES,
            with_implicit_default_capabilities,
        };
        // Invitees must omit implicit MLS defaults from their signed
        // advertisements, as `validate_invitee_capabilities` requires.
        if metadata.protocol_profile != self.profile
            || metadata.ciphersuite != u16::from(self.ciphersuite)
            || metadata
                .mls_extensions
                .iter()
                .any(|id| DEFAULT_MLS_EXTENSION_TYPES.contains(id))
            || metadata
                .mls_proposals
                .iter()
                .any(|id| DEFAULT_MLS_PROPOSAL_TYPES.contains(id))
        {
            return false;
        }
        let had =
            with_implicit_default_capabilities(cgka_traits::capabilities::GroupCapabilities {
                extensions: metadata.mls_extensions.iter().copied().collect(),
                proposals: metadata.mls_proposals.iter().copied().collect(),
                app_components: cgka_traits::app_components::AppComponentSet::new(
                    metadata.app_components.iter().copied(),
                ),
            });
        self.required.missing_from(&had).is_empty()
    }

    /// Whether a member's `leaf`, in a group of `profile`, advertises the
    /// target chat's ciphersuite and everything this requires of a KeyPackage.
    /// A KeyPackage built by that member's client for the target chat's
    /// ciphersuite would carry at least the leaf's capabilities, so this tells
    /// whether asking the member for one could help (mdk#2883, marmot#544). It
    /// authorizes nothing.
    pub(crate) fn supported_by_leaf(
        &self,
        leaf: &openmls::prelude::LeafNode,
        profile: ProtocolProfile,
    ) -> bool {
        profile == self.profile
            && crate::capabilities::leaf_node_advertises_ciphersuite_id(
                leaf,
                u16::from(self.ciphersuite),
            )
            && self
                .required
                .missing_from(&crate::capabilities::capabilities_of_leaf(leaf))
                .is_empty()
    }

    /// Validate identity, lifetime, profile, ciphersuite, and required capabilities.
    /// Client labels never participate in this admission check.
    pub fn validate(&self, package: &KeyPackage) -> Result<(), EngineError> {
        self.validate_for_ciphersuite_ids(package, &[u16::from(self.ciphersuite)])
    }

    /// Validate identity, lifetime, profile, membership in `allowed_ciphersuites`,
    /// and required capabilities. Client labels never participate in this admission check.
    pub fn validate_for_ciphersuite_ids(
        &self,
        package: &KeyPackage,
        allowed_ciphersuites: &[u16],
    ) -> Result<(), EngineError> {
        let parsed = parse_invitation_key_package(package, true)?;
        self.validate_parsed(package, &parsed, allowed_ciphersuites)
    }

    /// Validate a private sibling KeyPackage (`kind 460`) against profile,
    /// ciphersuite, and required capabilities while rejecting any `0x8014`
    /// wrap key in `KeyPackage.extensions`.
    pub fn validate_private_sibling(&self, package: &KeyPackage) -> Result<(), EngineError> {
        let parsed = parse_private_sibling_key_package(package)?;
        self.validate_parsed(package, &parsed, &[u16::from(self.ciphersuite)])
    }

    fn validate_parsed(
        &self,
        package: &KeyPackage,
        parsed: &MlsKeyPackage,
        allowed_ciphersuites: &[u16],
    ) -> Result<(), EngineError> {
        if package.protocol_profile != self.profile
            || !allowed_ciphersuites.contains(&u16::from(parsed.ciphersuite()))
        {
            return Err(EngineError::Other(
                "KeyPackage does not match target group profile or ciphersuite".into(),
            ));
        }
        let had = crate::capabilities::capabilities_of_key_package(parsed);
        if !self.required.missing_from(&had).is_empty() {
            return Err(EngineError::MissingRequiredCapabilities {
                required: Box::new(self.required.clone()),
                had: Box::new(had),
            });
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WelcomeWrapKeyMode {
    Omit,
    Published,
    ReInitOffer,
}

enum KeyPackageLeafSource<'a> {
    EngineIdentity {
        reinit_leaf_proof: Option<Vec<u8>>,
    },
    CustomSigner {
        keypair: &'a openmls_basic_credential::SignatureKeyPair,
        leaf_extensions: Extensions<openmls::prelude::LeafNode>,
        protocol_profile: ProtocolProfile,
    },
}

impl Default for KeyPackageLeafSource<'_> {
    fn default() -> Self {
        Self::EngineIdentity {
            reinit_leaf_proof: None,
        }
    }
}

#[derive(Default)]
struct KeyPackageBuildOptions<'a> {
    last_resort: bool,
    supported_override: Option<cgka_traits::app_components::AppComponentSet>,
    lifetime_override: Option<Lifetime>,
    leaf_source: KeyPackageLeafSource<'a>,
}

impl<S: StorageProvider> Engine<S> {
    /// Snapshot required capabilities, including component-owned member roles.
    pub fn invite_key_package_requirements(
        &self,
        group_id: &cgka_traits::GroupId,
    ) -> Result<KeyPackageRequirements, EngineError> {
        self.ensure_group_live(group_id)?;
        let record = self.live_group_record(group_id)?;
        self.with_mls_group(group_id, |group| {
            let required = crate::capability_manager::effective_required_capabilities(
                &record.required_capabilities,
                group,
            );
            Ok(KeyPackageRequirements {
                profile: record.protocol_profile,
                ciphersuite: group.ciphersuite(),
                required,
            })
        })
    }

    /// Admission requirements for a proposed group using the engine's primary
    /// ciphersuite, before any MLS state is created.
    pub fn create_key_package_requirements(
        &self,
        request: &cgka_traits::engine::CreateGroupRequest,
    ) -> Result<KeyPackageRequirements, EngineError> {
        self.create_key_package_requirements_for_ciphersuite(request, self.ciphersuite)
    }

    /// Admission requirements for a proposed group using `ciphersuite`, before
    /// any MLS state is created.
    pub fn create_key_package_requirements_for_ciphersuite(
        &self,
        request: &cgka_traits::engine::CreateGroupRequest,
        ciphersuite: openmls_traits::types::Ciphersuite,
    ) -> Result<KeyPackageRequirements, EngineError> {
        self.ensure_ciphersuite_supported(ciphersuite)?;
        let CreationKeyPackageCapabilities {
            mut required,
            mandatory_components,
            required_roles,
            explicit_account_proofs,
        } = self.creation_key_package_capabilities(request)?;
        for id in mandatory_components.ids {
            required.app_components.insert(id);
        }
        // Only require an account-proof version up-front when explicit policy/features
        // require it or when the creator cannot issue the other version. Dual v2+v3
        // creators accept either v2 or v3 invitees here (absent an explicit proof
        // requirement) and negotiate `{0x8011}` vs `{0x8009}` in `create_group`; the
        // directory picks one coherent proof set for the founding KeyPackages.
        if self.new_protocol_profile == ProtocolProfile::Current {
            let effective_proofs = if explicit_account_proofs.any() {
                explicit_account_proofs
            } else {
                let self_proofs = self.identity.account_proof_set_for_ciphersuite(ciphersuite);
                if self_proofs.v2 != self_proofs.v3 {
                    self_proofs
                } else {
                    crate::account_identity_proof::AccountProofSet::default()
                }
            };
            effective_proofs.apply_to(&mut required.app_components);
        }
        crate::capability_manager::merge_capabilities(&mut required, &required_roles);
        Ok(KeyPackageRequirements {
            profile: self.new_protocol_profile,
            ciphersuite,
            required,
        })
    }

    pub(crate) fn sibling_leaf_matches(
        &self,
        group_id: &cgka_traits::GroupId,
        roster: &cgka_traits::app_components::DeviceRosterV1,
        slot: &cgka_traits::app_components::DeviceSlotId,
        predicate: impl Fn(
            &openmls::group::MlsGroup,
            ProtocolProfile,
            &openmls::prelude::LeafNode,
        ) -> bool,
    ) -> Result<bool, EngineError> {
        self.ensure_group_live(group_id)?;
        let profile = self.live_group_record(group_id)?.protocol_profile;
        let named_scheme = self.device_tag_group_signature_scheme(group_id);
        self.with_mls_group(group_id, |group| {
            let Some(scheme) = Self::tag_signature_scheme_for_group(group, named_scheme) else {
                return Ok(false);
            };
            let own_leaf = group.own_leaf_index();
            Ok(group.members().any(|member| {
                member.index != own_leaf
                    && openmls::prelude::BasicCredential::try_from(member.credential.clone())
                        .is_ok_and(|credential| {
                            credential.identity() == self.identity.self_id().as_slice()
                        })
                    && group.public_group().leaf(member.index).is_some_and(|leaf| {
                        crate::device_tag::device_tag_claim_for_scheme(leaf, roster, scheme)
                            == cgka_traits::app_components::DeviceTagClaim::Device(*slot)
                            && predicate(group, profile, leaf)
                    })
            }))
        })
    }

    /// Whether a leaf of this account's other device in `slot`, read by its
    /// device tag against `roster`, in the device group `group_id`, advertises
    /// everything `requirements` asks of a KeyPackage
    /// ([`KeyPackageRequirements::supported_by_leaf`]). False when no such
    /// leaf is in the current tree. A device asks that sibling for private
    /// KeyPackages for a chat its held ones cannot serve only while this
    /// holds (mdk#2883); it is advisory and authorizes no Add.
    pub fn sibling_leaf_supports(
        &self,
        group_id: &cgka_traits::GroupId,
        roster: &cgka_traits::app_components::DeviceRosterV1,
        slot: &cgka_traits::app_components::DeviceSlotId,
        requirements: &KeyPackageRequirements,
    ) -> Result<bool, EngineError> {
        self.sibling_leaf_matches(group_id, roster, slot, |_group, profile, leaf| {
            requirements.supported_by_leaf(leaf, profile)
        })
    }
}

/// Shared creation requirements. Role advertisements are checked per member,
/// separately from the capabilities persisted in the group's MLS context.
pub(crate) struct CreationKeyPackageCapabilities {
    pub required: cgka_traits::capabilities::GroupCapabilities,
    pub mandatory_components: cgka_traits::app_components::AppComponentSet,
    pub required_roles: cgka_traits::capabilities::GroupCapabilities,
    pub explicit_account_proofs: crate::account_identity_proof::AccountProofSet,
}

impl<S: StorageProvider> Engine<S> {
    pub(crate) fn creation_key_package_capabilities(
        &self,
        request: &cgka_traits::engine::CreateGroupRequest,
    ) -> Result<CreationKeyPackageCapabilities, EngineError> {
        let (mut required, _) = crate::capabilities::required_capabilities_extension_for_features(
            &self.registry,
            &[],
            &request.required_features,
            self.new_protocol_profile,
        )?;
        crate::app_components::reject_never_required_extensions(
            required.extensions.iter().copied(),
            "group creation request",
        )?;
        let mut explicit_account_proofs = crate::account_identity_proof::AccountProofSet::default();
        if self.new_protocol_profile == ProtocolProfile::Current {
            use cgka_traits::app_components::{
                ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            };
            use cgka_traits::capabilities::{Capability as CTCapability, RequirementLevel};

            let mut note_explicit = |cap: CTCapability| match cap {
                CTCapability::AppComponent(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID) => {
                    explicit_account_proofs.v2 = true;
                }
                CTCapability::AppComponent(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID) => {
                    explicit_account_proofs.v3 = true;
                }
                _ => {}
            };
            for (_feature, req) in self.registry.iter() {
                if req.level == RequirementLevel::Required {
                    note_explicit(req.requires);
                }
            }
            for feature in &request.required_features {
                if let Some(req) = self.registry.get(feature) {
                    note_explicit(req.requires);
                }
            }
            explicit_account_proofs.apply_to(&mut required.app_components);
        }
        for component in &request.app_components {
            required.app_components.insert(component.component_id);
        }
        let mandatory_components = cgka_traits::app_components::AppComponentSet::from(
            cgka_traits::app_components::default_group_components(),
        );
        Ok(CreationKeyPackageCapabilities {
            required,
            mandatory_components,
            required_roles:
                crate::capability_manager::required_role_capabilities_from_request_components(
                    &request.app_components,
                ),
            explicit_account_proofs,
        })
    }
}

impl<S: StorageProvider> Engine<S> {
    /// Permanently retire every locally persisted KeyPackage bundle that is not
    /// usable by the current protocol profile.
    ///
    /// This runs synchronously during strict-cutover session open, before any
    /// Welcome can be processed. Enumeration and deletion occur in one storage
    /// transaction, making restart behavior idempotent. Corrupt or
    /// unclassifiable bundles are deleted as well: retaining private join
    /// capability is only safe when the bundle is positively identified as
    /// current-profile.
    pub fn retire_non_current_key_packages(
        &mut self,
    ) -> Result<KeyPackageRetirementReport, EngineError> {
        self.storage.with_transaction(|storage| {
            let mut report = KeyPackageRetirementReport::default();
            for stored in storage.stored_key_package_bundles::<KeyPackageBundle>()? {
                let Some(bundle) = stored.bundle else {
                    storage.delete_stored_key_package_bundle(&stored.storage_key)?;
                    report.invalid_retired += 1;
                    continue;
                };
                match crate::account_identity_proof::validate_leaf_account_identity_proof(
                    bundle.key_package().leaf_node(),
                    bundle.key_package().ciphersuite(),
                ) {
                    Ok(ProtocolProfile::Current) => report.current_retained += 1,
                    Ok(ProtocolProfile::Legacy) => {
                        storage.delete_stored_key_package_bundle(&stored.storage_key)?;
                        report.legacy_retired += 1;
                    }
                    Err(_) => {
                        storage.delete_stored_key_package_bundle(&stored.storage_key)?;
                        report.invalid_retired += 1;
                    }
                }
            }
            Ok::<_, EngineError>(report)
        })
    }

    /// Build + persist a fresh KeyPackage under the engine's primary
    /// ciphersuite, returning its wire bytes.
    pub(crate) fn do_fresh_key_package(&mut self) -> Result<KeyPackage, EngineError> {
        self.do_fresh_key_package_for_ciphersuite(self.ciphersuite)
    }

    /// Build + persist a fresh KeyPackage under `ciphersuite`, returning its
    /// wire bytes.
    pub(crate) fn do_fresh_key_package_for_ciphersuite(
        &mut self,
        ciphersuite: openmls_traits::types::Ciphersuite,
    ) -> Result<KeyPackage, EngineError> {
        let storage = std::sync::Arc::clone(&self.storage);
        storage.with_transaction(|tx| self.build_fresh_key_package_for_ciphersuite(tx, ciphersuite))
    }

    /// Enumerate KeyPackages whose private OpenMLS bundles are durably usable
    /// by this account-device.
    ///
    /// The storage row key is part of the ownership proof: OpenMLS looks a
    /// bundle up by the serialized KeyPackageRef while processing a Welcome.
    /// A decodable bundle stored under any other key is therefore not usable
    /// and must not be reported as device-owned. Corrupt or otherwise invalid
    /// rows are skipped rather than turning a read-only ownership query into a
    /// destructive repair operation. A storage failure (I/O, busy, closed)
    /// fails the read instead: skipping it would report an owned KeyPackage
    /// as not owned.
    pub fn durably_owned_key_packages(&self) -> Result<Vec<KeyPackage>, EngineError> {
        durably_owned_key_packages(self.storage.as_ref(), self.new_protocol_profile)
    }

    /// [`Self::durably_owned_key_packages`] with how long the list holds while
    /// nothing writes (mdk#3273).
    pub fn durably_owned_key_packages_with_validity(
        &self,
    ) -> Result<OwnedKeyPackages, EngineError> {
        durably_owned_key_packages_with_validity(self.storage.as_ref(), self.new_protocol_profile)
    }

    /// Whether `key_package` advertises what a KeyPackage built now under
    /// `self.ciphersuite` would.
    pub fn key_package_advertises_current_capabilities(
        &self,
        key_package: &KeyPackage,
    ) -> Result<bool, EngineError> {
        self.key_package_advertises_current_capabilities_for_ciphersuite(
            key_package,
            self.ciphersuite,
        )
    }

    /// Whether `key_package` advertises what a KeyPackage built now under
    /// `ciphersuite` would: the same profile, ciphersuite, MLS extensions and
    /// proposals, and app components, and, once this device can tag, a device
    /// tag that reads as its own. When the set this client supports changes, or
    /// the device starts tagging, its published KeyPackage is due for
    /// replacement (`foundation/key-packages.md`, "Capability advertising";
    /// device-tag-v1.md, "Producing tags").
    pub fn key_package_advertises_current_capabilities_for_ciphersuite(
        &self,
        key_package: &KeyPackage,
        ciphersuite: openmls_traits::types::Ciphersuite,
    ) -> Result<bool, EngineError> {
        let (decoded, metadata) = decoded_key_package_metadata(key_package)?;
        self.decoded_key_package_advertises_current_capabilities(&decoded, &metadata, ciphersuite)
    }

    /// Whether `key_package` advertises what a KeyPackage built now under
    /// `ciphersuite_id` would. Returns `Ok(false)` when `ciphersuite_id` is not
    /// supported by this engine.
    pub fn key_package_advertises_current_capabilities_for_ciphersuite_id(
        &self,
        key_package: &KeyPackage,
        ciphersuite_id: u16,
    ) -> Result<bool, EngineError> {
        let Ok(ciphersuite) = openmls_traits::types::Ciphersuite::try_from(ciphersuite_id) else {
            return Ok(false);
        };
        if !self.is_ciphersuite_supported(ciphersuite) {
            return Ok(false);
        }
        self.key_package_advertises_current_capabilities_for_ciphersuite(key_package, ciphersuite)
    }

    pub(crate) fn decoded_key_package_advertises_current_capabilities(
        &self,
        decoded: &MlsKeyPackage,
        metadata: &KeyPackageMetadata,
        ciphersuite: openmls_traits::types::Ciphersuite,
    ) -> Result<bool, EngineError> {
        self.decoded_key_package_advertises_current_capabilities_with_wrap_policy(
            decoded,
            metadata,
            ciphersuite,
            true,
        )
    }

    pub(crate) fn decoded_key_package_advertises_current_capabilities_with_wrap_policy(
        &self,
        decoded: &MlsKeyPackage,
        metadata: &KeyPackageMetadata,
        ciphersuite: openmls_traits::types::Ciphersuite,
        expect_welcome_wrap_key: bool,
    ) -> Result<bool, EngineError> {
        if !self.is_ciphersuite_supported(ciphersuite)
            || metadata.ciphersuite != u16::from(ciphersuite)
        {
            return Ok(false);
        }
        let caps = leaf_capabilities(
            &self.registry,
            &self.supported_ciphersuites,
            ciphersuite,
            self.new_protocol_profile,
        );
        let advertised = crate::capabilities::advertised_capabilities_from_caps(&caps);
        let advertised_ciphersuites = crate::capabilities::advertised_ciphersuites_from_caps(&caps);
        if crate::app_components::leaf_has_leaf_instance(decoded.leaf_node()) {
            return Ok(false);
        }
        let own_tag = self.own_device_tag(&self.storage)?;
        if let Some(own_tag) = &own_tag
            && !own_tag.reads_as_own(decoded.leaf_node())
        {
            return Ok(false);
        }
        // An empty stand-in tag gives the list a tagged KeyPackage advertises.
        let app_components = crate::app_components::app_components_of_leaf_extensions(
            &self.identity.leaf_extensions_for(
                ciphersuite,
                &self.supported_app_components,
                own_tag.map(|_| Vec::new()),
            )?,
        )?;
        let wrap_key_matches = if expect_welcome_wrap_key {
            !app_components.contains(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)
                || metadata.welcome_wrap_key.is_some()
        } else {
            metadata.welcome_wrap_key.is_none()
        };
        let v3_proof_matches = if self.new_protocol_profile == ProtocolProfile::Current {
            decoded
                .leaf_node()
                .extensions()
                .app_data_dictionary()
                .and_then(|dict| {
                    dict.dictionary()
                        .get(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                })
                == self
                    .identity
                    .account_identity_proof_v3_for_ciphersuite(ciphersuite)
        } else {
            true
        };
        Ok(metadata.protocol_profile == self.new_protocol_profile
            && metadata.advertised_ciphersuites == advertised_ciphersuites
            && metadata
                .mls_extensions
                .iter()
                .copied()
                .eq(advertised.extensions)
            && metadata
                .mls_proposals
                .iter()
                .copied()
                .eq(advertised.proposals)
            && metadata
                .app_components
                .iter()
                .copied()
                .eq(app_components.ids)
            && wrap_key_matches
            && v3_proof_matches)
    }

    /// Build + persist a fresh KeyPackage under `ciphersuite` using the
    /// supplied storage view.
    ///
    /// Maintenance uses this inside `StorageProvider::with_transaction` so the
    /// OpenMLS private bundle and the lifecycle record become durable together.
    ///
    /// Once this device can tag, every KeyPackage it builds carries a fresh
    /// device tag, whether it is published or handed to a sibling
    /// (device-tag-v1.md, "Producing tags").
    pub(crate) fn build_fresh_key_package_for_ciphersuite(
        &self,
        storage: &S,
        ciphersuite: openmls_traits::types::Ciphersuite,
    ) -> Result<KeyPackage, EngineError> {
        Ok(self
            .build_key_package_for_ciphersuite(storage, true, ciphersuite)?
            .0)
    }

    /// Build + persist a published KeyPackage under `ciphersuite`
    /// with this device's current lifetime and capabilities, returning its wire
    /// bytes and validated KeyPackage.
    pub(crate) fn build_key_package_for_ciphersuite(
        &self,
        storage: &S,
        last_resort: bool,
        ciphersuite: openmls_traits::types::Ciphersuite,
    ) -> Result<(KeyPackage, MlsKeyPackage), EngineError> {
        self.build_key_package_for_ciphersuite_inner(
            storage,
            ciphersuite,
            WelcomeWrapKeyMode::Published,
            KeyPackageBuildOptions {
                last_resort,
                ..Default::default()
            },
        )
    }

    /// Build + persist a private sibling KeyPackage (`kind 460`) without
    /// `0x8014` in `KeyPackage.extensions` (sibling Welcomes travel inside the
    /// encrypted device group rather than over NIP-59 `kind 1059`).
    pub(crate) fn build_private_sibling_key_package_for_ciphersuite(
        &self,
        storage: &S,
        ciphersuite: openmls_traits::types::Ciphersuite,
    ) -> Result<(KeyPackage, MlsKeyPackage), EngineError> {
        self.build_key_package_for_ciphersuite_inner(
            storage,
            ciphersuite,
            WelcomeWrapKeyMode::Omit,
            KeyPackageBuildOptions::default(),
        )
    }

    /// Build + persist a fresh, single-use, unpublished non-last-resort
    /// `kind 479` sibling recovery KeyPackage with an explicit signing keypair
    /// (retained chat leaf signer OR freshly generated signing keypair),
    /// prebuilt leaf extensions (carrying `0x800f`, omitting `0x8013`), and
    /// explicit `Lifetime` (`not_after >= grant.expires_at + 86,400`,
    /// `not_after - not_before <= 7,261,200`), omitting `0x8014`.
    pub(crate) fn build_sibling_recovery_key_package_for_ciphersuite(
        &self,
        storage: &S,
        ciphersuite: openmls_traits::types::Ciphersuite,
        signer: &openmls_basic_credential::SignatureKeyPair,
        leaf_extensions: Extensions<openmls::prelude::LeafNode>,
        lifetime: Lifetime,
    ) -> Result<(KeyPackage, MlsKeyPackage), EngineError> {
        self.ensure_ciphersuite_supported(ciphersuite)?;
        let caps = leaf_capabilities(
            &self.registry,
            &self.supported_ciphersuites,
            ciphersuite,
            self.new_protocol_profile,
        );
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
        let credential_with_key = openmls::prelude::CredentialWithKey {
            credential: openmls::prelude::BasicCredential::new(
                self.identity.self_id().as_slice().to_vec(),
            )
            .into(),
            signature_key: signer.public().into(),
        };
        let provider_signer = signer.signer(&self.crypto);
        let bundle = MlsKeyPackage::builder()
            .key_package_lifetime(lifetime)
            .leaf_node_capabilities(caps)
            .leaf_node_extensions(leaf_extensions)
            .build(
                ciphersuite,
                &provider,
                &provider_signer,
                credential_with_key,
            )
            .map_err(|e| {
                EngineError::Backend(format!("sibling recovery key_package build: {e:?}"))
            })?;
        let mls_msg: MlsMessageOut = bundle.key_package().clone().into();
        let bytes = mls_msg
            .tls_serialize_detached()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        Ok((
            KeyPackage::new(bytes).with_protocol_profile(self.new_protocol_profile),
            bundle.key_package().clone(),
        ))
    }

    /// Build + persist an unpublished `#2672` account-inbox recovery KeyPackage
    /// signed by a group's custom per-group signing keypair, sharing wrap-key,
    /// reset-cutoff, persistence, and serialization logic with
    /// [`Self::build_key_package_for_ciphersuite_inner`].
    pub(crate) fn build_custom_signer_recovery_key_package_for_ciphersuite(
        &self,
        storage: &S,
        ciphersuite: openmls_traits::types::Ciphersuite,
        signer: &openmls_basic_credential::SignatureKeyPair,
        leaf_extensions: Extensions<openmls::prelude::LeafNode>,
        protocol_profile: ProtocolProfile,
        lifetime: Lifetime,
    ) -> Result<(KeyPackage, MlsKeyPackage), EngineError> {
        self.build_key_package_for_ciphersuite_inner(
            storage,
            ciphersuite,
            WelcomeWrapKeyMode::Published,
            KeyPackageBuildOptions {
                lifetime_override: Some(lifetime),
                leaf_source: KeyPackageLeafSource::CustomSigner {
                    keypair: signer,
                    leaf_extensions,
                    protocol_profile,
                },
                ..Default::default()
            },
        )
    }

    pub(crate) fn build_reinit_offer_key_package_for_ciphersuite(
        &self,
        storage: &S,
        ciphersuite: openmls_traits::types::Ciphersuite,
        supported_app_components: cgka_traits::app_components::AppComponentSet,
        lifetime: Lifetime,
        reinit_leaf_proof: Vec<u8>,
    ) -> Result<(KeyPackage, MlsKeyPackage), EngineError> {
        self.build_key_package_for_ciphersuite_inner(
            storage,
            ciphersuite,
            WelcomeWrapKeyMode::ReInitOffer,
            KeyPackageBuildOptions {
                supported_override: Some(supported_app_components),
                lifetime_override: Some(lifetime),
                leaf_source: KeyPackageLeafSource::EngineIdentity {
                    reinit_leaf_proof: Some(reinit_leaf_proof),
                },
                ..Default::default()
            },
        )
    }

    fn build_key_package_for_ciphersuite_inner(
        &self,
        storage: &S,
        ciphersuite: openmls_traits::types::Ciphersuite,
        wrap_key_mode: WelcomeWrapKeyMode,
        options: KeyPackageBuildOptions<'_>,
    ) -> Result<(KeyPackage, MlsKeyPackage), EngineError> {
        self.ensure_ciphersuite_supported(ciphersuite)?;
        let protocol_profile = match &options.leaf_source {
            KeyPackageLeafSource::EngineIdentity { .. } => self.new_protocol_profile,
            KeyPackageLeafSource::CustomSigner {
                protocol_profile, ..
            } => *protocol_profile,
        };
        let caps = leaf_capabilities(
            &self.registry,
            &self.supported_ciphersuites,
            ciphersuite,
            protocol_profile,
        );
        let supported = options
            .supported_override
            .as_ref()
            .unwrap_or(&self.supported_app_components);
        let (leaf_extensions, signer, credential_with_key) = match options.leaf_source {
            KeyPackageLeafSource::CustomSigner {
                keypair: custom_kp,
                leaf_extensions,
                ..
            } => {
                let credential_with_key = openmls::prelude::CredentialWithKey {
                    credential: openmls::prelude::BasicCredential::new(
                        self.identity.self_id().as_slice().to_vec(),
                    )
                    .into(),
                    signature_key: custom_kp.public().into(),
                };
                (
                    leaf_extensions,
                    custom_kp.signer(&self.crypto),
                    credential_with_key,
                )
            }
            KeyPackageLeafSource::EngineIdentity { reinit_leaf_proof } => {
                let device_tag = self
                    .own_device_tag(storage)
                    .ok()
                    .flatten()
                    .map(|own| self.seal_own_device_tag_for_ciphersuite(&own, ciphersuite))
                    .transpose()?;
                let leaf_extensions = self.identity.leaf_extensions_for_with_options(
                    ciphersuite,
                    supported,
                    device_tag,
                    reinit_leaf_proof,
                    None,
                )?;
                // Every current-profile KeyPackage carries `0x8009`, so an engine
                // built with `account_identity_proof_v3_only` cannot issue one.
                if protocol_profile == ProtocolProfile::Current
                    && !leaf_extensions.app_data_dictionary().is_some_and(|ext| {
                        ext.dictionary().contains(
                            &cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
                        )
                    })
                {
                    return Err(EngineError::InvalidAccountIdentityProof(
                        "a current-profile KeyPackage requires a 0x8009 account identity proof"
                            .into(),
                    ));
                }
                (
                    leaf_extensions,
                    self.signer_for_ciphersuite(ciphersuite)?,
                    self.credential_with_key_for_ciphersuite(ciphersuite)?,
                )
            }
        };
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());

        let mut builder = MlsKeyPackage::builder()
            .key_package_lifetime(
                options
                    .lifetime_override
                    .unwrap_or_else(|| Lifetime::new(KEY_PACKAGE_LIFETIME_SECS)),
            )
            .leaf_node_capabilities(caps)
            .leaf_node_extensions(leaf_extensions);
        let wrap_delivery_kind = match wrap_key_mode {
            WelcomeWrapKeyMode::Omit => None,
            WelcomeWrapKeyMode::Published => Some(PQ_WELCOME_DELIVERY_KIND_PUBLISHED),
            WelcomeWrapKeyMode::ReInitOffer => Some(PQ_WELCOME_DELIVERY_KIND_REINIT),
        };
        let wrap_pair = if let Some(delivery_kind) = wrap_delivery_kind
            && supported.contains(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)
        {
            // Resolve cutoff before building/persisting the OpenMLS bundle so a
            // reset-cutoff read failure aborts cleanly without leaving an orphan.
            let mut wrap_created_at = self.wall_clock.now();
            // Advance strictly past any recorded local group forget cutoff so a
            // same-second KP rotation still authorizes PQ re-invites; a later
            // rapid forget then raises `reset_at` to match this `cutoff + 1`.
            if let Some(max_cutoff) = storage.max_group_local_reset_cutoff()?
                && wrap_created_at <= max_cutoff
            {
                wrap_created_at = Timestamp(max_cutoff.0.saturating_add(1));
            }
            let (wrap_key, wrap_sk) = generate_welcome_wrap_keypair(self.entropy.as_ref())?;
            let encoded = encode_nostr_welcome_wrap_key_v1(&wrap_key).map_err(|e| {
                EngineError::Backend(format!("encode 0x8014 welcome wrap key: {e}"))
            })?;
            let mut dict = AppDataDictionary::new();
            dict.insert(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID, encoded);
            let kp_extensions = Extensions::single(Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(dict),
            ))
            .map_err(|e| EngineError::Backend(format!("key_package 0x8014 extension: {e:?}")))?;
            builder = builder.key_package_extensions(kp_extensions);
            Some((wrap_key, wrap_sk, wrap_created_at, delivery_kind))
        } else {
            None
        };
        if options.last_resort {
            builder = builder.mark_as_last_resort();
        }
        let bundle = builder
            .build(ciphersuite, &provider, &signer, credential_with_key)
            .map_err(|e| EngineError::Backend(format!("key_package build: {e:?}")))?;

        let kp_ref = bundle
            .key_package()
            .hash_ref(provider.crypto())
            .map_err(|e| EngineError::Backend(format!("key_package ref: {e:?}")))?;
        if let Some((wrap_key, wrap_sk, wrap_created_at, delivery_kind)) = wrap_pair {
            let local_wrap = LocalWelcomeWrapKey {
                key_package_ref: kp_ref.as_slice().to_vec(),
                kem_id: wrap_key.kem_id,
                wrap_pk: wrap_key.public_key,
                wrap_sk,
                created_at: wrap_created_at,
                not_after: Some(Timestamp(bundle.key_package().life_time().not_after())),
                delivery_kind,
            };
            if let Err(err) = storage.put_welcome_wrap_key(&local_wrap) {
                let _ = OpenMlsStorageProvider::delete_key_package(provider.storage(), &kp_ref);
                return Err(EngineError::Storage(err));
            }
        }

        let mls_msg: MlsMessageOut = bundle.key_package().clone().into();
        let bytes = mls_msg
            .tls_serialize_detached()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        Ok((
            KeyPackage::new(bytes).with_protocol_profile(protocol_profile),
            bundle.key_package().clone(),
        ))
    }

    /// Delete a previously generated (and persisted) KeyPackage bundle from
    /// storage, identified by its wire bytes.
    ///
    /// `do_fresh_key_package` persists the bundle's private HPKE init key
    /// material through the OpenMLS storage provider as a side effect of
    /// `KeyPackageBuilder::build`. When the higher layer fails to publish that
    /// KeyPackage it must call this to prune the orphaned private bundle;
    /// otherwise retries against a failing publisher accumulate unused private
    /// key material indefinitely (mdk#160). The KeyPackages produced
    /// here carry the last-resort application-data component, so OpenMLS never
    /// deletes them on the welcome path — cleanup is entirely the caller's
    /// responsibility.
    ///
    /// Deleting a KeyPackage that is not present in storage is a no-op (the
    /// underlying `DELETE` matches zero rows), so this is safe to call
    /// idempotently on a retry path.
    pub(crate) fn do_delete_key_package(&mut self, kp: &KeyPackage) -> Result<(), EngineError> {
        let kp_in = key_package_input(kp)?;
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        let key_package = validate_key_package(kp_in, provider.crypto())?;
        let hash_ref = key_package
            .hash_ref(provider.crypto())
            .map_err(|e| EngineError::Backend(format!("key_package ref: {e:?}")))?;
        OpenMlsStorageProvider::delete_key_package(provider.storage(), &hash_ref)
            .map_err(|e| EngineError::Backend(format!("key_package delete: {e:?}")))?;
        // SQLite drops the wrap key in the same transaction as the bundle; a
        // read keeps that path free of a second write transaction, while
        // providers that keep the two apart still get the cleanup.
        if self
            .storage
            .welcome_wrap_key(hash_ref.as_slice())?
            .is_some()
        {
            self.storage.delete_welcome_wrap_key(hash_ref.as_slice())?;
        }
        Ok(())
    }

    /// Parse a transported KeyPackage back into an OpenMLS
    /// [`MlsKeyPackage`], running the MLS 1.0 validation pass and failing
    /// closed on incomplete `0x8014` capability/extension advertisements. Used
    /// by `create_group` and `invite`.
    pub(crate) fn parse_key_package(&self, kp: &KeyPackage) -> Result<MlsKeyPackage, EngineError> {
        parse_invitation_key_package(kp, true)
    }

    /// Parse a private sibling KeyPackage (`kind 460`) back into an OpenMLS
    /// [`MlsKeyPackage`], rejecting any `KeyPackage.extensions[0x8014]` while
    /// permitting `0x8014` in `LeafNode.app_components`.
    pub(crate) fn parse_sibling_key_package(
        &self,
        kp: &KeyPackage,
    ) -> Result<MlsKeyPackage, EngineError> {
        parse_private_sibling_key_package(kp)
    }

    pub(crate) fn parse_group_key_package(
        &self,
        kp: &KeyPackage,
        profile: ProtocolProfile,
        required: &cgka_traits::capabilities::GroupCapabilities,
    ) -> Result<MlsKeyPackage, EngineError> {
        let parsed = self.parse_key_package(kp)?;
        self.validate_parsed_group_key_package(kp, parsed, profile, required)
    }

    pub(crate) fn parse_group_sibling_key_package(
        &self,
        kp: &KeyPackage,
        profile: ProtocolProfile,
        required: &cgka_traits::capabilities::GroupCapabilities,
    ) -> Result<MlsKeyPackage, EngineError> {
        let parsed = self.parse_sibling_key_package(kp)?;
        self.validate_parsed_group_key_package(kp, parsed, profile, required)
    }

    fn validate_parsed_group_key_package(
        &self,
        kp: &KeyPackage,
        parsed: MlsKeyPackage,
        profile: ProtocolProfile,
        required: &cgka_traits::capabilities::GroupCapabilities,
    ) -> Result<MlsKeyPackage, EngineError> {
        if kp.protocol_profile != profile {
            return Err(EngineError::InvalidAccountIdentityProof(format!(
                "cannot invite a {:?} KeyPackage into a {:?} group",
                kp.protocol_profile, profile,
            )));
        }
        let had = crate::capabilities::capabilities_of_key_package(&parsed);
        if !required.missing_from(&had).is_empty() {
            return Err(EngineError::MissingRequiredCapabilities {
                required: Box::new(required.clone()),
                had: Box::new(had),
            });
        }
        let required_proofs = crate::account_identity_proof::AccountProofSet {
            v2: required
                .app_components
                .contains(cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID),
            v3: required
                .app_components
                .contains(cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID),
        };
        crate::account_identity_proof::validate_leaf_satisfies_group_account_proofs(
            parsed.leaf_node(),
            parsed.ciphersuite(),
            profile,
            required_proofs,
            crate::account_identity_proof::ProofScope::Local,
            "group KeyPackage",
        )?;
        Ok(parsed)
    }
}

/// Which roster slot `key_package`'s leaf belongs to, as its device tag says
/// ([`crate::device_tag::device_tag_claim`]), for a KeyPackage
/// [`decoded_key_package_metadata`] already validated. Refuses it first under
/// the invitee capability rule [`parse_invitation_key_package`] applies.
/// Tags are read only on the reader's own account's leaves; the caller
/// checks that first.
pub(crate) fn key_package_device_tag_claim(
    key_package: &MlsKeyPackage,
    roster: &cgka_traits::app_components::DeviceRosterV1,
    device_group_ciphersuite: openmls_traits::types::Ciphersuite,
) -> Result<cgka_traits::app_components::DeviceTagClaim, EngineError> {
    let member = crate::identity::validated_member_id_of_leaf(key_package.leaf_node())?;
    validate_invitee_capabilities(key_package, member)?;
    Ok(crate::device_tag::device_tag_claim_for_ciphersuite(
        key_package.leaf_node(),
        roster,
        device_group_ciphersuite,
    ))
}

fn parse_private_sibling_key_package(kp: &KeyPackage) -> Result<MlsKeyPackage, EngineError> {
    let parsed = parse_invitation_key_package(kp, false)?;
    if welcome_wrap_key_of_key_package(&parsed)?.is_some() {
        return Err(EngineError::Serialize(
            "private sibling KeyPackage cannot carry 0x8014 welcome wrap key".into(),
        ));
    }
    Ok(parsed)
}

fn parse_invitation_key_package(
    kp: &KeyPackage,
    require_wrap_key_when_advertised: bool,
) -> Result<MlsKeyPackage, EngineError> {
    let key_package = decode_key_package(kp)?;
    if crate::app_components::leaf_has_reinit_proof(key_package.leaf_node()) {
        return Err(EngineError::Serialize(
            "ordinary invitation KeyPackage cannot carry LeafNode 0x8010 reinit proof".into(),
        ));
    }
    // foundation/key-packages.md: reject a KeyPackage whose credential
    // identity is not a valid Marmot account identity. This single gate
    // covers both the create-group and invite invitee paths.
    let member = crate::identity::validated_member_id_of_leaf(key_package.leaf_node())?;
    let protocol_profile =
        crate::account_identity_proof::validate_key_package_account_identity_proof(
            key_package.leaf_node(),
            key_package.ciphersuite(),
        )?;
    ensure_key_package_profile(kp, protocol_profile)?;
    if require_wrap_key_when_advertised {
        let capabilities =
            crate::capabilities::advertised_capabilities_of_leaf(key_package.leaf_node());
        if capabilities
            .app_components
            .contains(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)
            && welcome_wrap_key_of_key_package(&key_package)?.is_none()
        {
            return Err(EngineError::Serialize(
                "KeyPackage advertises 0x8014 in LeafNode.app_components without KeyPackage.extensions 0x8014 wrap key".into(),
            ));
        }
    }
    validate_invitee_capabilities(&key_package, member)?;
    Ok(key_package)
}

/// Enforce the RFC 9420 section 7.2 advertisement rule before using a
/// KeyPackage for a new membership operation. This is an intentional admission
/// policy beyond RFC 9420 section 7.3 / OpenMLS validation: avoid copying known
/// nonconforming signed leaves into new membership state. The inviter cannot
/// repair the advertisement without invalidating its signature; the recipient
/// must regenerate it. This accepts a cross-version availability cost until
/// affected recipients upgrade and publish a conforming package.
/// Keep this out of the shared storage/maintenance validator: old private
/// bundles may still be needed to process Welcomes sent before the peer
/// refreshed its public KeyPackage.
fn validate_invitee_capabilities(
    key_package: &MlsKeyPackage,
    member: cgka_traits::MemberId,
) -> Result<(), EngineError> {
    use crate::capabilities::{DEFAULT_MLS_EXTENSION_TYPES, DEFAULT_MLS_PROPOSAL_TYPES};

    let capabilities = key_package.leaf_node().capabilities();
    if capabilities
        .extensions()
        .iter()
        .any(|kind| DEFAULT_MLS_EXTENSION_TYPES.contains(&u16::from(*kind)))
        || capabilities
            .proposals()
            .iter()
            .any(|kind| DEFAULT_MLS_PROPOSAL_TYPES.contains(&u16::from(*kind)))
    {
        return Err(EngineError::InvalidKeyPackageCapabilities { member });
    }
    Ok(())
}

fn ensure_key_package_profile(
    key_package: &KeyPackage,
    wire_profile: ProtocolProfile,
) -> Result<(), EngineError> {
    if key_package.protocol_profile != wire_profile {
        return Err(EngineError::InvalidAccountIdentityProof(format!(
            "KeyPackage metadata says {:?}, but its decoded account proof is {wire_profile:?}",
            key_package.protocol_profile
        )));
    }
    Ok(())
}

/// Local validation of a KeyPackage this device may invite or rely on. It is
/// stricter than shared Add validity: it refuses KeyPackage-level proof
/// entries and a LeafNode `0x8014` entry that receivers tolerate.
pub(crate) fn validate_key_package(
    kp_in: openmls::prelude::KeyPackageIn,
    crypto: &impl OpenMlsCrypto,
) -> Result<MlsKeyPackage, EngineError> {
    validate_key_package_with_lifetime_policy(kp_in, crypto, LeafNodeLifetimePolicy::Verify)
}

/// Authenticate the exact package before deriving its local storage key for
/// deletion. A package whose validity window has elapsed can still be retired.
pub(crate) fn validate_key_package_for_retirement(
    kp_in: openmls::prelude::KeyPackageIn,
    crypto: &impl OpenMlsCrypto,
) -> Result<MlsKeyPackage, EngineError> {
    validate_key_package_with_lifetime_policy(kp_in, crypto, LeafNodeLifetimePolicy::Skip)
}

fn validate_key_package_with_lifetime_policy(
    kp_in: openmls::prelude::KeyPackageIn,
    crypto: &impl OpenMlsCrypto,
    lifetime_policy: LeafNodeLifetimePolicy,
) -> Result<MlsKeyPackage, EngineError> {
    let key_package = kp_in
        .validate_with_lifetime_policy(crypto, ProtocolVersion::Mls10, lifetime_policy)
        .map_err(key_package_verify_error)?;
    if key_package
        .extensions()
        .app_data_dictionary()
        .is_some_and(|dict| {
            dict.dictionary()
                .contains(&cgka_traits::app_components::GROUP_REINIT_COMPONENT_ID)
        })
    {
        return Err(EngineError::Serialize(
            "KeyPackage extensions app_data_dictionary cannot carry 0x8010".into(),
        ));
    }
    reject_leaf_wrap_key(&key_package)?;
    if crate::account_identity_proof::key_package_carries_top_level_account_proof(&key_package) {
        return Err(EngineError::InvalidAccountIdentityProof(
            "KeyPackage-level app_data_dictionary cannot carry leaf-only account identity proof"
                .into(),
        ));
    }
    let _ = welcome_wrap_key_of_key_package(&key_package)?;
    validate_key_package_lifetime_range(&key_package)?;
    Ok(key_package)
}

pub(crate) fn generate_welcome_wrap_keypair(
    entropy: &dyn EntropySource,
) -> Result<(NostrWelcomeWrapKeyV1, Zeroizing<Vec<u8>>), EngineError> {
    let mut seed = Zeroizing::new([0_u8; 32]);
    entropy.fill_bytes(&mut *seed);
    let hpke = Hpke::<HpkeRustCrypto>::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha384,
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .map_err(|e| EngineError::Backend(format!("welcome wrap key hpke init: {e:?}")))?;
    let (sk, pk) = hpke
        .derive_key_pair(&*seed)
        .map_err(|e| EngineError::Backend(format!("welcome wrap key generation: {e:?}")))?
        .into_keys();
    let wrap_key = NostrWelcomeWrapKeyV1::new(
        NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
        pk.as_slice().to_vec(),
    )
    .map_err(EngineError::Backend)?;
    Ok((wrap_key, Zeroizing::new(sk.as_slice().to_vec())))
}

fn key_package_verify_error(err: KeyPackageVerifyError) -> EngineError {
    match err {
        KeyPackageVerifyError::LifetimeError(_) | KeyPackageVerifyError::MissingLifetime => {
            EngineError::InvalidKeyPackageLifetime {
                not_before: None,
                not_after: None,
            }
        }
        other => EngineError::Backend(format!("key_package validate: {other:?}")),
    }
}

fn validate_key_package_lifetime_range(key_package: &MlsKeyPackage) -> Result<(), EngineError> {
    let lifetime = key_package.life_time();
    if !lifetime.has_acceptable_range() {
        return Err(EngineError::InvalidKeyPackageLifetime {
            not_before: Some(lifetime.not_before()),
            not_after: Some(lifetime.not_after()),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_identity_proof::{AccountIdentityProofRequest, AccountIdentityProofSigner};
    use crate::feature_registry::FeatureRegistry;
    use crate::identity::Identity;
    use nostr::prelude::{FinalizeEvent, Keys};
    use openmls::prelude::Ciphersuite;
    use openmls_rust_crypto::OpenMlsRustCrypto;

    struct TestProofSigner(Keys);
    impl AccountIdentityProofSigner for TestProofSigner {
        fn sign_account_identity_proof(
            &self,
            request: &AccountIdentityProofRequest,
        ) -> Result<[u8; 64], String> {
            Ok(request
                .proof_event()?
                .finalize(&self.0)
                .map_err(|e| e.to_string())?
                .sig
                .to_bytes())
        }
    }

    fn package_builder<'a>(
        suites: &'a [Ciphersuite],
        components: &'a cgka_traits::app_components::AppComponentSet,
        last_resort: bool,
    ) -> impl Fn(Ciphersuite) -> KeyPackage + 'a {
        let store = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
        let proof_signer = TestProofSigner(Keys::generate());
        let account_bytes = proof_signer.0.public_key().to_bytes().to_vec();
        let crypto = OpenMlsRustCrypto::default();
        let identity = Identity::load_or_generate_for_ciphersuites(
            crate::DEFAULT_CIPHERSUITE,
            suites,
            account_bytes,
            &store,
            crypto.crypto(),
            ProtocolProfile::Current,
            Timestamp(1_700_000_000),
            &proof_signer,
        )
        .unwrap();
        let registry = FeatureRegistry::default();
        move |suite| {
            let caps = leaf_capabilities(&registry, suites, suite, ProtocolProfile::Current);
            let leaf_extensions = identity
                .leaf_extensions_for(suite, components, None)
                .unwrap();
            let signer_pair = identity.signer_for_ciphersuite(suite).unwrap();
            let cred = identity.credential_with_key_for_ciphersuite(suite).unwrap();
            let builder = MlsKeyPackage::builder()
                .key_package_lifetime(Lifetime::new(KEY_PACKAGE_LIFETIME_SECS))
                .leaf_node_capabilities(caps)
                .leaf_node_extensions(leaf_extensions);
            let builder = if last_resort {
                builder.mark_as_last_resort()
            } else {
                builder
            };
            let bundle = builder
                .build(suite, &crypto, &signer_pair.signer(crypto.crypto()), cred)
                .unwrap();
            let bytes = MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .unwrap();
            KeyPackage::new(bytes).with_protocol_profile(ProtocolProfile::Current)
        }
    }

    fn lifetime_failure() -> Result<(), EngineError> {
        Err(EngineError::InvalidKeyPackageLifetime {
            not_before: None,
            not_after: None,
        })
    }

    /// The clock stepped across a bound during a build: the list's reading
    /// lies past a stored bundle's `not_after` (the clock then stepped back
    /// before OpenMLS checked it) or before its `not_before` (the clock then
    /// stepped forward). Either way the check disagrees with the reading, and
    /// the list is not reusable (mdk#3273).
    #[test]
    fn a_clock_stepped_across_a_bound_during_a_build_makes_the_list_unreusable() {
        let storage = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
        let engine =
            crate::distributed_convergence::tests::test_engine_with_storage(storage.clone());
        let generated = engine
            .build_fresh_key_package_for_ciphersuite(&storage, crate::DEFAULT_CIPHERSUITE)
            .unwrap();
        let lifetime = key_package_metadata(&generated).unwrap();
        let profile = engine.new_protocol_profile;
        let read_at = |at| owned_key_packages_judged_at(&storage, profile, at).unwrap();

        let steady = read_at(lifetime_clock_now());
        assert_eq!(steady.key_packages, vec![generated.clone()]);
        assert!(!steady.clock_moved);
        assert_eq!(steady.changes_at, Some(Timestamp(lifetime.not_after)));

        let stepped_back = read_at(lifetime.not_after);
        assert_eq!(stepped_back.key_packages, vec![generated.clone()]);
        assert!(stepped_back.clock_moved);

        let stepped_forward = read_at(lifetime.not_before - 1);
        assert_eq!(stepped_forward.key_packages, vec![generated]);
        assert!(stepped_forward.clock_moved);
    }

    /// A stored bundle whose leaf an Update or a Commit added has no
    /// lifetime, and OpenMLS's check refuses its source. Stored under its own
    /// reference it passes every lookup guard, so the list's lifetime step
    /// sees it: it is left out with no bound, not unwrapped (mdk#3273).
    #[test]
    fn a_stored_bundle_without_a_key_package_leaf_is_left_out_without_a_bound() {
        use cgka_traits::storage::KeyPackageBundleStorage as _;
        fn set_leaf_source(value: &mut serde_json::Value, source: &serde_json::Value) -> usize {
            match value {
                serde_json::Value::Object(map) => map
                    .iter_mut()
                    .map(|(key, child)| {
                        if key == "leaf_node_source" {
                            *child = source.clone();
                            1
                        } else {
                            set_leaf_source(child, source)
                        }
                    })
                    .sum(),
                serde_json::Value::Array(items) => items
                    .iter_mut()
                    .map(|child| set_leaf_source(child, source))
                    .sum(),
                _ => 0,
            }
        }
        let storage = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
        let engine =
            crate::distributed_convergence::tests::test_engine_with_storage(storage.clone());
        let generated = engine
            .build_fresh_key_package_for_ciphersuite(&storage, crate::DEFAULT_CIPHERSUITE)
            .unwrap();
        let lifetime = key_package_metadata(&generated).unwrap();
        let stored = storage
            .stored_key_package_bundles::<KeyPackageBundle>()
            .unwrap();
        let mut value: serde_json::Value =
            serde_json::to_value(stored[0].bundle.as_ref().unwrap()).unwrap();
        assert_eq!(set_leaf_source(&mut value, &serde_json::json!("Update")), 1);
        let rejected: KeyPackageBundle = serde_json::from_value(value).unwrap();
        let reference = validation_crypto::hash_ref(rejected.key_package()).unwrap();
        OpenMlsStorageProvider::write_key_package(storage.mls_storage(), &reference, &rejected)
            .unwrap();
        assert_eq!(
            storage
                .stored_key_package_bundles::<KeyPackageBundle>()
                .unwrap()
                .len(),
            2
        );

        let owned = owned_key_packages_judged_at(
            &storage,
            engine.new_protocol_profile,
            lifetime_clock_now(),
        )
        .unwrap();
        assert_eq!(owned.key_packages, vec![generated]);
        assert_eq!(owned.changes_at, Some(Timestamp(lifetime.not_after)));
        assert!(!owned.clock_moved);
        assert!(!owned.skipped_undecodable);
    }

    /// A lifetime is judged by OpenMLS's rule: valid from `not_before` up to,
    /// not including, `not_after`, and next changing at the bound ahead.
    #[test]
    fn a_lifetime_is_valid_from_not_before_until_not_after() {
        let lifetime = Lifetime::init(100, 200);
        assert_eq!(lifetime_at(&lifetime, 99), (false, Some(100)));
        assert_eq!(lifetime_at(&lifetime, 100), (true, Some(200)));
        assert_eq!(lifetime_at(&lifetime, 199), (true, Some(200)));
        assert_eq!(lifetime_at(&lifetime, 200), (false, None));
    }

    /// The owned list judges every lifetime at one clock reading
    /// (mdk#3273). A check that agrees with it gives the bound ahead; one
    /// made at a reading on the other side of a bound, after the clock
    /// stepped either way, is caught; a failure that does not depend on the
    /// time gives no bound.
    #[test]
    fn a_bundles_check_must_agree_with_its_lifetime_at_the_lists_reading() {
        let lifetime = Lifetime::init(100, 200);
        assert_eq!(lifetime_change(&Ok(()), &lifetime, 150), Ok(Some(200)));
        assert_eq!(
            lifetime_change(&lifetime_failure(), &lifetime, 50),
            Ok(Some(100))
        );
        assert_eq!(
            lifetime_change(&lifetime_failure(), &lifetime, 250),
            Ok(None)
        );
        // Listed by a check whose clock read inside the lifetime, judged at a
        // reading before or after it.
        assert_eq!(lifetime_change(&Ok(()), &lifetime, 50), Err(ClockMoved));
        assert_eq!(lifetime_change(&Ok(()), &lifetime, 250), Err(ClockMoved));
        // Left out by a check whose clock read outside the lifetime, judged
        // at a reading inside it.
        assert_eq!(
            lifetime_change(&lifetime_failure(), &lifetime, 150),
            Err(ClockMoved)
        );
        let out_of_range = Err::<(), _>(EngineError::InvalidKeyPackageLifetime {
            not_before: Some(100),
            not_after: Some(200),
        });
        assert_eq!(lifetime_change(&out_of_range, &lifetime, 150), Ok(None));
        let signature = Err::<(), _>(EngineError::Backend("signature".to_owned()));
        assert_eq!(lifetime_change(&signature, &lifetime, 150), Ok(None));
    }

    #[test]
    fn key_package_metadata_emits_48_byte_sha384_refs() {
        let suites = [
            Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
            Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
            Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
        ];
        let components = cgka_traits::app_components::AppComponentSet::from(
            cgka_traits::default_group_components(),
        );

        let build_kp = package_builder(&suites, &components, true);
        let mut expected_suite_ids: Vec<u16> = suites.iter().copied().map(u16::from).collect();
        expected_suite_ids.sort_unstable();
        for suite in suites {
            let wire_kp = build_kp(suite);
            let meta = key_package_metadata(&wire_kp).unwrap();
            assert_eq!(meta.ciphersuite, u16::from(suite));
            assert_eq!(meta.advertised_ciphersuites, expected_suite_ids);
            assert_eq!(
                meta.key_package_ref_hex.len(),
                96,
                "unexpected KeyPackageRef hex length for ciphersuite {:?}",
                suite
            );
            assert_eq!(hex::decode(&meta.key_package_ref_hex).unwrap().len(), 48);
            assert_eq!(meta.protocol_profile, ProtocolProfile::Current);
        }
    }

    #[test]
    fn validate_for_ciphersuite_ids_accepts_allowed_and_reports_incompatible_suite() {
        let suites = [
            crate::DEFAULT_CIPHERSUITE,
            Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
        ];
        let components = cgka_traits::app_components::AppComponentSet::from(
            cgka_traits::default_group_components(),
        );
        let (kp_classical, kp_pq) = {
            let build_kp = package_builder(&suites, &components, false);
            (build_kp(suites[0]), build_kp(suites[1]))
        };

        let req = KeyPackageRequirements {
            profile: ProtocolProfile::Current,
            ciphersuite: Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
            required: crate::capabilities::with_implicit_default_capabilities(
                cgka_traits::capabilities::GroupCapabilities {
                    app_components: components,
                    ..Default::default()
                },
            ),
        };
        let allowed = [
            u16::from(Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44),
            u16::from(crate::DEFAULT_CIPHERSUITE),
        ];
        assert!(
            req.validate_for_ciphersuite_ids(&kp_classical, &allowed)
                .is_ok()
        );
        assert!(req.validate_for_ciphersuite_ids(&kp_pq, &allowed).is_ok());

        let pq_only = [u16::from(
            Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
        )];
        let err = req
            .validate_for_ciphersuite_ids(&kp_classical, &pq_only)
            .unwrap_err();
        assert!(
            matches!(
                &err,
                EngineError::Other(msg) if msg == "KeyPackage does not match target group profile or ciphersuite"
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn nostr_welcome_wrap_key_0x8014_lifecycle_fail_closed_and_join_guards() {
        use crate::EngineBuilder;
        use cgka_traits::CgkaEngine as _;
        use cgka_traits::app_components::{
            GROUP_ADMIN_POLICY_COMPONENT_ID, GROUP_LIFECYCLE_COMPONENT_ID,
            GROUP_PROFILE_COMPONENT_ID, NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
        };
        use cgka_traits::engine::{CreateGroupRequest, SendResult};
        use cgka_traits::ingest::{PeeledContent, PeeledMessage, PqWelcomeProvenance};
        use cgka_traits::peeler::{PQ_WELCOME_DELIVERY_KIND_PUBLISHED, WelcomeAuthorBlockChecker};
        use cgka_traits::storage::KeyPackageBundleStorage as _;
        use cgka_traits::transport::{TransportEnvelope, TransportMessage, TransportSource};
        use cgka_traits::{MemberId, MessageId};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        struct TestClock(AtomicU64);
        impl cgka_traits::maintenance::WallClock for TestClock {
            fn now(&self) -> Timestamp {
                Timestamp(self.0.load(Ordering::Relaxed))
            }

            fn now_ms(&self) -> u64 {
                self.0.load(Ordering::Relaxed) * 1_000
            }
        }

        struct TestBlockChecker(AtomicBool);
        impl WelcomeAuthorBlockChecker for TestBlockChecker {
            fn is_welcome_author_blocked(
                &self,
                _author: &MemberId,
            ) -> cgka_traits::storage::StorageResult<bool> {
                Ok(self.0.load(Ordering::Relaxed))
            }
        }

        let build_engine =
            |clock: Arc<TestClock>, block: Arc<TestBlockChecker>, with_0x8014: bool| {
                let store = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
                let signer = TestProofSigner(Keys::generate());
                let id = signer.0.public_key().to_bytes().to_vec();
                let mut comps = vec![
                    GROUP_PROFILE_COMPONENT_ID,
                    GROUP_ADMIN_POLICY_COMPONENT_ID,
                    GROUP_LIFECYCLE_COMPONENT_ID,
                ];
                if with_0x8014 {
                    comps.push(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID);
                }
                let engine = EngineBuilder::new(store.clone())
                    .identity(id)
                    .account_identity_proof_signer(Arc::new(signer))
                    .supported_app_components(comps)
                    .peeler(Box::new(crate::engine::test_support::PassthroughPeeler))
                    .maintenance_sources(clock, Arc::new(cgka_traits::maintenance::OsEntropy))
                    .welcome_author_block_checker(block)
                    .build()
                    .unwrap();
                (engine, store)
            };

        let alice_clock = Arc::new(TestClock(AtomicU64::new(1_700_000_100)));
        let bob_clock = Arc::new(TestClock(AtomicU64::new(1_700_000_100)));
        let alice_block = Arc::new(TestBlockChecker(AtomicBool::new(false)));
        let bob_block = Arc::new(TestBlockChecker(AtomicBool::new(true)));

        let (mut alice, _alice_store) = build_engine(alice_clock, alice_block, true);
        let (mut bob, bob_store) = build_engine(bob_clock.clone(), bob_block.clone(), true);

        let published_package = |bob: &Engine<_>| {
            bob.build_key_package_for_ciphersuite(&bob_store, true, crate::DEFAULT_CIPHERSUITE)
                .unwrap()
        };
        let (kp_wire_a, kp_a) = published_package(&bob);
        let (kp_wire_b, _kp_b) = published_package(&bob);
        let (kp_wire_pre_reset, kp_pre_reset) = published_package(&bob);

        let meta_a = key_package_metadata(&kp_wire_a).unwrap();
        let meta_b = key_package_metadata(&kp_wire_b).unwrap();
        assert!(meta_a.last_resort);
        let wrap_a = meta_a
            .welcome_wrap_key
            .clone()
            .expect("published KP carries 0x8014");
        let wrap_b = meta_b
            .welcome_wrap_key
            .clone()
            .expect("published KP B carries 0x8014");
        assert_ne!(
            wrap_a.public_key, wrap_b.public_key,
            "fresh keypair required per KeyPackage"
        );
        assert_ne!(
            wrap_a.public_key.as_slice(),
            kp_a.hpke_init_key().as_slice(),
            "wrap_pk must be independent of init_key"
        );
        assert!(
            kp_a.leaf_node()
                .extensions()
                .app_data_dictionary()
                .is_none_or(|d| !d
                    .dictionary()
                    .contains(&NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID))
        );
        assert!(
            meta_a
                .app_components
                .contains(&NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)
        );
        assert!(
            bob.decoded_key_package_advertises_current_capabilities(
                &kp_a,
                &meta_a,
                crate::DEFAULT_CIPHERSUITE
            )
            .unwrap()
        );
        assert_eq!(bob_store.list_welcome_wrap_keys().unwrap().len(), 3);

        // Private sibling KeyPackage omits 0x8014 from KeyPackage.extensions.
        let (priv_wire, priv_kp) = bob
            .build_private_sibling_key_package_for_ciphersuite(
                &bob_store,
                crate::DEFAULT_CIPHERSUITE,
            )
            .unwrap();
        let (priv_decoded, priv_meta) =
            decoded_key_package_metadata_for_private(&priv_wire).unwrap();
        assert!(priv_meta.welcome_wrap_key.is_none());
        assert!(
            bob.decoded_key_package_advertises_current_capabilities_with_wrap_policy(
                &priv_decoded,
                &priv_meta,
                crate::DEFAULT_CIPHERSUITE,
                false
            )
            .unwrap()
        );
        assert!(
            alice.parse_sibling_key_package(&priv_wire).is_ok(),
            "valid sibling KP without 0x8014 wrap key passes sibling parser"
        );
        assert!(
            alice.parse_sibling_key_package(&kp_wire_a).is_err(),
            "sibling parser rejects 0x8014 wrap key in KeyPackage.extensions"
        );
        let priv_public_meta = private_key_package_metadata(&priv_wire).unwrap();
        assert!(priv_public_meta.welcome_wrap_key.is_none());
        assert!(
            priv_public_meta
                .app_components
                .contains(&NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)
        );
        assert!(
            private_key_package_metadata(&kp_wire_a).is_err(),
            "private sibling metadata helper must reject KeyPackage.extensions 0x8014"
        );
        let sibling_reqs = KeyPackageRequirements {
            profile: ProtocolProfile::Current,
            ciphersuite: crate::DEFAULT_CIPHERSUITE,
            required: crate::capabilities::with_implicit_default_capabilities(
                cgka_traits::capabilities::GroupCapabilities::default(),
            ),
        };
        assert!(
            sibling_reqs.validate(&priv_wire).is_err(),
            "published validator rejects sibling KP advertising 0x8014 without wrap key"
        );
        assert!(
            sibling_reqs.validate_private_sibling(&priv_wire).is_ok(),
            "private sibling validator accepts 460 KP advertising 0x8014 without wrap key"
        );
        assert!(
            sibling_reqs.validate_private_sibling(&kp_wire_a).is_err(),
            "private sibling validator rejects KP carrying 0x8014 wrap key"
        );
        assert!(
            alice
                .key_package_supports_ratchet_tree_reference(&priv_wire)
                .is_err(),
            "published ratchet-tree capability check rejects private sibling KP without 0x8014 ext"
        );
        assert!(
            alice
                .private_key_package_supports_ratchet_tree_reference(&priv_wire)
                .is_ok(),
            "private sibling ratchet-tree capability check accepts 460 KP without 0x8014 ext"
        );
        assert!(
            alice
                .private_key_package_supports_ratchet_tree_reference(&kp_wire_a)
                .is_err(),
            "private sibling ratchet-tree capability check rejects KP carrying 0x8014 wrap key"
        );

        // Deleting kp_wire_b deletes BOTH OpenMLS bundle and companion wrap_sk.
        let ref_b = key_package_ref(&decode_key_package(&kp_wire_b).unwrap()).unwrap();
        let stored_wrap_key = || bob_store.welcome_wrap_key(ref_b.as_slice()).unwrap();
        assert!(stored_wrap_key().is_some());
        bob.do_delete_key_package(&kp_wire_b).unwrap();
        assert!(stored_wrap_key().is_none());

        // Legacy non-0x8014 KP yields pq_wrap: None; 0x8014 KP yields pq_wrap: Some(...).
        let ref_a = key_package_ref(&kp_a).unwrap().as_slice().to_vec();
        let found_group =
            |alice: &mut Engine<storage_sqlite::SqliteAccountStorage>, name: &str, kp| {
                let (group_id, created) = alice
                    .create_group(CreateGroupRequest {
                        name: name.into(),
                        description: String::new(),
                        members: vec![kp],
                        required_features: vec![],
                        app_components: vec![],
                        initial_admins: vec![],
                    })
                    .unwrap();
                let SendResult::FoundingGroupCreated { welcomes } = created else {
                    panic!("expected FoundingGroupCreated");
                };
                (group_id, welcomes)
            };
        let (group_id, welcomes) = found_group(&mut alice, "PQ Welcome", kp_wire_a);
        assert_eq!(welcomes.len(), 1);
        let pq_wrap = welcomes[0]
            .metadata
            .as_ref()
            .and_then(|m| m.pq_wrap.as_ref())
            .expect("0x8014 invite must produce pq_wrap");
        assert_eq!(pq_wrap.key_package_ref, ref_a);
        assert_eq!(pq_wrap.wrap_pk, wrap_a.public_key);
        assert_eq!(pq_wrap.delivery_kind, PQ_WELCOME_DELIVERY_KIND_PUBLISHED);

        let welcome_bytes = &welcomes[0].payload.ciphertext;
        let bob_id = bob.identity.self_id().clone();
        let join = |bob: &mut Engine<storage_sqlite::SqliteAccountStorage>,
                    id_byte,
                    bytes: &[u8],
                    key_package_ref| {
            let msg = TransportMessage {
                id: MessageId::new(vec![id_byte; 32]),
                payload: bytes.to_vec(),
                timestamp: Timestamp(0),
                causal_deps: Vec::new(),
                source: TransportSource("nostr".into()),
                envelope: TransportEnvelope::Welcome {
                    recipient: bob.identity.self_id().clone(),
                },
            };
            let peeled = PeeledMessage {
                id: msg.id.clone(),
                group_id: None,
                sender: None,
                content: PeeledContent::Welcome {
                    bytes: bytes.to_vec(),
                    created_at: None,
                    key_package_event_id: None,
                    key_package_ref: None,
                    ratchet_tree_reference: None,
                    pq_welcome: Some(PqWelcomeProvenance {
                        delivery_kind: PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
                        key_package_ref,
                    }),
                },
                origin: msg.clone(),
            };
            bob.join_welcome(msg, peeled)
        };

        // 1. Mismatched PqWelcomeProvenance.key_package_ref fails and preserves wrap_sk.
        let err = join(&mut bob, 0x11, welcome_bytes, vec![0xFF; 32]).unwrap_err();
        assert!(matches!(err, EngineError::InvalidWelcome));
        assert!(bob_store.welcome_wrap_key(&ref_a).unwrap().is_some());

        // 2. Post-MLS WelcomeAuthorBlockChecker rejects blocked inviter and preserves wrap_sk.
        let err = join(&mut bob, 0x22, welcome_bytes, ref_a.clone()).unwrap_err();
        assert!(matches!(err, EngineError::WelcomeAuthorBlocked));
        assert!(bob_store.welcome_wrap_key(&ref_a).unwrap().is_some());

        // Unblock and join cleanly with `sender: None`.
        bob_block.0.store(false, Ordering::Relaxed);
        join(&mut bob, 0x33, welcome_bytes, ref_a).unwrap();

        // 3. `dated_reset` via `forget_group_local`: pre-cutoff `wrap_sk` is rejected,
        // while a post-cutoff rotated `0x8014` KP passes without `peeled.sender`.
        bob_clock.0.store(1_700_000_200, Ordering::Relaxed);
        assert!(bob.forget_group_local(&group_id).unwrap());
        let SendResult::GroupEvolution {
            pending: rm_pending,
            ..
        } = alice
            .send(cgka_traits::engine::SendIntent::RemoveMembers {
                group_id: group_id.clone(),
                members: vec![bob_id],
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution for RemoveMembers");
        };
        alice.confirm_published(rm_pending).unwrap();

        let ref_pre_reset = key_package_ref(&kp_pre_reset).unwrap().as_slice().to_vec();
        let SendResult::GroupEvolution {
            welcomes: stale_welcomes,
            pending: add_pending,
            ..
        } = alice
            .send(cgka_traits::engine::SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages: vec![kp_wire_pre_reset],
                initial_admins: vec![],
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution for stale Invite");
        };
        alice.confirm_published(add_pending).unwrap();
        let err = join(
            &mut bob,
            0x44,
            &stale_welcomes[0].payload.ciphertext,
            ref_pre_reset,
        )
        .unwrap_err();
        assert!(
            matches!(err, EngineError::InvalidWelcome),
            "expected InvalidWelcome after forget_group_local, got {err:?}"
        );

        bob_clock.0.store(1_700_000_205, Ordering::Relaxed);
        let (kp_wire_fresh, kp_fresh) = published_package(&bob);
        let ref_fresh = key_package_ref(&kp_fresh).unwrap().as_slice().to_vec();
        let (_, fresh_welcomes) = found_group(&mut alice, "PQ Fresh", kp_wire_fresh);
        join(
            &mut bob,
            0x55,
            &fresh_welcomes[0].payload.ciphertext,
            ref_fresh,
        )
        .unwrap();

        // Fail-closed: advertising 0x8014 in LeafNode without KeyPackage.extensions 0x8014 fails.
        let (no_ext_wire, _) = bob
            .build_key_package_for_ciphersuite_inner(
                &bob_store,
                crate::DEFAULT_CIPHERSUITE,
                WelcomeWrapKeyMode::Omit,
                KeyPackageBuildOptions {
                    last_resort: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(key_package_metadata(&no_ext_wire).is_err());
        assert!(alice.parse_key_package(&no_ext_wire).is_err());
        assert!(
            !bob.decoded_key_package_advertises_current_capabilities(
                &decode_key_package(&no_ext_wire).unwrap(),
                &decoded_key_package_metadata_for_private(&no_ext_wire)
                    .unwrap()
                    .1,
                crate::DEFAULT_CIPHERSUITE,
            )
            .unwrap()
        );
        assert!(!priv_kp.last_resort());
    }

    #[test]
    fn do_fresh_key_package_is_atomic_across_cutoff_and_wrap_key_faults() {
        use crate::EngineBuilder;
        use crate::engine::test_support::{PassthroughPeeler, SeedProofSigner, signing_key};
        use cgka_traits::app_components::NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID;
        use cgka_traits::storage::KeyPackageBundleStorage as _;
        use std::sync::Arc;

        let storage = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
        let sk = signing_key(b"atomic-kp");
        let id = sk.verifying_key().to_bytes().to_vec();
        let mut engine = EngineBuilder::new(storage.clone())
            .identity(id)
            .account_identity_proof_signer(Arc::new(SeedProofSigner(sk)))
            .supported_app_components([NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID])
            .peeler(Box::new(PassthroughPeeler))
            .build()
            .unwrap();

        let mut assert_rolled_back = |fault: &str| {
            let error = engine
                .fresh_key_package_for_ciphersuite(crate::DEFAULT_CIPHERSUITE)
                .unwrap_err();
            assert!(
                matches!(&error, EngineError::Storage(cgka_traits::storage::StorageError::Backend(reason)) if reason.contains(fault)),
                "expected {fault}, got {error:?}"
            );
            assert!(engine.durably_owned_key_packages().unwrap().is_empty());
            assert!(!storage.has_stored_key_package_bundles().unwrap());
            assert!(
                storage
                    .stored_key_package_bundles::<KeyPackageBundle>()
                    .unwrap()
                    .is_empty()
            );
            assert!(storage.list_welcome_wrap_keys().unwrap().is_empty());
        };

        // 1. Cutoff lookup error fails before/without persisting any OpenMLS bundle.
        storage
            .execute_batch_for_test("CREATE TEMP TABLE locally_forgotten_groups (broken INTEGER);")
            .unwrap();
        assert_rolled_back("no such column: forgotten_at");
        storage
            .execute_batch_for_test("DROP TABLE temp.locally_forgotten_groups;")
            .unwrap();

        // 2. Wrap-key write failure inside the transaction rolls back OpenMLS bundle persistence too.
        storage
            .execute_batch_for_test(
                "CREATE TRIGGER fail_wrap_key_insert BEFORE INSERT ON openmls_values
                 WHEN CAST(NEW.label AS TEXT) = 'MarmotWelcomeWrapKey'
                 BEGIN SELECT RAISE(ABORT, 'injected wrap key write fault'); END;",
            )
            .unwrap();
        assert_rolled_back("injected wrap key write fault");
        storage
            .execute_batch_for_test("DROP TRIGGER fail_wrap_key_insert;")
            .unwrap();

        let issued = engine
            .fresh_key_package_for_ciphersuite(crate::DEFAULT_CIPHERSUITE)
            .unwrap();
        let reference = key_package_ref(&decode_key_package(&issued).unwrap()).unwrap();
        assert_eq!(engine.durably_owned_key_packages().unwrap(), [issued]);
        assert!(storage.has_stored_key_package_bundles().unwrap());
        assert_eq!(
            storage
                .stored_key_package_bundles::<KeyPackageBundle>()
                .unwrap()
                .len(),
            1
        );
        let wraps = storage.list_welcome_wrap_keys().unwrap();
        assert_eq!(wraps.len(), 1);
        assert_eq!(wraps[0].key_package_ref, reference.as_slice());
    }

    #[test]
    fn owned_key_packages_reads_v3_and_legacy_json_and_rejects_miskeyed_or_shadowed_rows() {
        use cgka_traits::storage::KeyPackageBundleStorage as _;

        let storage = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
        let engine =
            crate::distributed_convergence::tests::test_engine_with_storage(storage.clone());

        // 1. Fresh KeyPackage written in binary v3.
        let v3_kp = engine
            .build_fresh_key_package_for_ciphersuite(&storage, crate::DEFAULT_CIPHERSUITE)
            .unwrap();

        // 2. Generate a second bundle, then rewrite its row as legacy JSON
        //    under its current storage key to simulate an upgraded database.
        let json_kp = engine
            .build_fresh_key_package_for_ciphersuite(&storage, crate::DEFAULT_CIPHERSUITE)
            .unwrap();
        let json_ref = validation_crypto::hash_ref(&decode_key_package(&json_kp).unwrap()).unwrap();
        let json_bundle: KeyPackageBundle =
            OpenMlsStorageProvider::key_package(storage.mls_storage(), &json_ref)
                .unwrap()
                .unwrap();
        let json_row_key = storage
            .stored_key_package_bundles::<KeyPackageBundle>()
            .unwrap()
            .into_iter()
            .find(|row| row.lookup_key_package_ref.as_deref() == Some(json_ref.as_slice()))
            .unwrap()
            .storage_key;
        let json_hex = hex::encode(serde_json::to_vec(&json_bundle).unwrap());
        storage
            .execute_batch_for_test(&format!(
                "UPDATE openmls_values SET value = X'{json_hex}' WHERE storage_key = X'{}';",
                hex::encode(&json_row_key)
            ))
            .unwrap();

        // 3. Generate a third bundle, move it to a legacy-format storage key
        //    (JSON value), and verify it is owned until shadowed.
        let legacy_key_kp = engine
            .build_fresh_key_package_for_ciphersuite(&storage, crate::DEFAULT_CIPHERSUITE)
            .unwrap();
        let legacy_ref =
            validation_crypto::hash_ref(&decode_key_package(&legacy_key_kp).unwrap()).unwrap();
        let legacy_bundle: KeyPackageBundle =
            OpenMlsStorageProvider::key_package(storage.mls_storage(), &legacy_ref)
                .unwrap()
                .unwrap();
        OpenMlsStorageProvider::delete_key_package(storage.mls_storage(), &legacy_ref).unwrap();
        let mut legacy_storage_key = b"KeyPackage".to_vec();
        legacy_storage_key.extend_from_slice(&serde_json::to_vec(&legacy_ref).unwrap());
        legacy_storage_key
            .extend_from_slice(&openmls_traits::storage::CURRENT_VERSION.to_be_bytes());
        storage
            .execute_batch_for_test(&format!(
                "INSERT INTO openmls_values (provider_version, label, storage_key, group_key, value)
                 VALUES (1, CAST('KeyPackage' AS BLOB), X'{}', NULL, X'{}');",
                hex::encode(&legacy_storage_key),
                hex::encode(serde_json::to_vec(&legacy_bundle).unwrap()),
            ))
            .unwrap();

        // 4. Generate a fourth bundle and store it under a mismatched key
        //    (arbitrary key): must NOT be reported as owned.
        let miskeyed_kp = engine
            .build_fresh_key_package_for_ciphersuite(&storage, crate::DEFAULT_CIPHERSUITE)
            .unwrap();
        let miskeyed_ref =
            validation_crypto::hash_ref(&decode_key_package(&miskeyed_kp).unwrap()).unwrap();
        let miskeyed_bundle: KeyPackageBundle =
            OpenMlsStorageProvider::key_package(storage.mls_storage(), &miskeyed_ref)
                .unwrap()
                .unwrap();
        OpenMlsStorageProvider::delete_key_package(storage.mls_storage(), &miskeyed_ref).unwrap();
        storage
            .execute_batch_for_test(&format!(
                "INSERT INTO openmls_values (provider_version, label, storage_key, group_key, value)
                 VALUES (1, CAST('KeyPackage' AS BLOB), X'deadbeef', NULL, X'{}');",
                hex::encode(serde_json::to_vec(&miskeyed_bundle).unwrap()),
            ))
            .unwrap();

        let owned = owned_key_packages_judged_at(
            &storage,
            engine.new_protocol_profile,
            lifetime_clock_now(),
        )
        .unwrap();
        assert_eq!(owned.key_packages.len(), 3);
        assert!(owned.key_packages.contains(&v3_kp));
        assert!(owned.key_packages.contains(&json_kp));
        assert!(owned.key_packages.contains(&legacy_key_kp));
        assert!(!owned.key_packages.contains(&miskeyed_kp));
        assert!(!owned.skipped_undecodable);

        // 5. Shadow the legacy-key row with a corrupt v3 current-key row for
        //    the same ref: OpenMLS point lookup fails on the corrupt current
        //    row, so ownership must drop `legacy_key_kp` and mark
        //    `skipped_undecodable`.
        let key_json = serde_json::to_vec(&legacy_ref).unwrap();
        let mut current_key = b"mdk.openmls.value-key.v1".to_vec();
        current_key.extend_from_slice(&(b"KeyPackage".len() as u64).to_be_bytes());
        current_key.extend_from_slice(b"KeyPackage");
        current_key.extend_from_slice(&(key_json.len() as u64).to_be_bytes());
        current_key.extend_from_slice(&key_json);
        current_key.extend_from_slice(&openmls_traits::storage::CURRENT_VERSION.to_be_bytes());
        storage
            .execute_batch_for_test(&format!(
                "INSERT INTO openmls_values (provider_version, label, storage_key, group_key, value)
                 VALUES (1, CAST('KeyPackage' AS BLOB), X'{}', NULL, X'0003ff');",
                hex::encode(&current_key),
            ))
            .unwrap();

        let shadowed = owned_key_packages_judged_at(
            &storage,
            engine.new_protocol_profile,
            lifetime_clock_now(),
        )
        .unwrap();
        assert_eq!(shadowed.key_packages.len(), 2);
        assert!(shadowed.key_packages.contains(&v3_kp));
        assert!(shadowed.key_packages.contains(&json_kp));
        assert!(!shadowed.key_packages.contains(&legacy_key_kp));
        assert!(shadowed.skipped_undecodable);
    }

    #[test]
    fn retire_non_current_key_packages_handles_v3_legacy_json_and_corrupt_rows() {
        use crate::EngineBuilder;
        use crate::engine::test_support::{PassthroughPeeler, SeedProofSigner, signing_key};
        use cgka_traits::storage::KeyPackageBundleStorage as _;
        use std::sync::Arc;

        let storage = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();

        // One legacy-profile bundle (written in binary v3) that must be retired.
        let mut legacy_engine =
            crate::distributed_convergence::tests::test_engine_with_storage(storage.clone());
        let _legacy_kp = legacy_engine.do_fresh_key_package().unwrap();

        // One fresh current-profile bundle (binary v3) and one rewritten as
        // legacy JSON; both must be retained.
        let sk = signing_key(b"retire-kp-mixed");
        let id = sk.verifying_key().to_bytes().to_vec();
        let mut engine = EngineBuilder::new(storage.clone())
            .identity(id)
            .account_identity_proof_signer(Arc::new(SeedProofSigner(sk)))
            .peeler(Box::new(PassthroughPeeler))
            .build()
            .unwrap();
        let v3_kp = engine.do_fresh_key_package().unwrap();
        let json_kp = engine.do_fresh_key_package().unwrap();
        let json_ref = validation_crypto::hash_ref(&decode_key_package(&json_kp).unwrap()).unwrap();
        let json_bundle: KeyPackageBundle =
            OpenMlsStorageProvider::key_package(storage.mls_storage(), &json_ref)
                .unwrap()
                .unwrap();
        let json_row_key = storage
            .stored_key_package_bundles::<KeyPackageBundle>()
            .unwrap()
            .into_iter()
            .find(|row| row.lookup_key_package_ref.as_deref() == Some(json_ref.as_slice()))
            .unwrap()
            .storage_key;
        storage
            .execute_batch_for_test(&format!(
                "UPDATE openmls_values SET value = X'{}' WHERE storage_key = X'{}';",
                hex::encode(serde_json::to_vec(&json_bundle).unwrap()),
                hex::encode(&json_row_key),
            ))
            .unwrap();

        // Corrupt rows in v3, v2, and JSON encodings must all be retired.
        storage
            .execute_batch_for_test(
                "INSERT INTO openmls_values (provider_version, label, storage_key, group_key, value) VALUES
                 (1, CAST('KeyPackage' AS BLOB), X'aa01', NULL, X'0003ff'),
                 (1, CAST('KeyPackage' AS BLOB), X'aa02', NULL, X'0002c1'),
                 (1, CAST('KeyPackage' AS BLOB), X'aa03', NULL, CAST('{broken' AS BLOB));",
            )
            .unwrap();

        let report = engine.retire_non_current_key_packages().unwrap();
        assert_eq!(report.current_retained, 2);
        assert_eq!(report.legacy_retired, 1);
        assert_eq!(report.invalid_retired, 3);
        let owned = engine.durably_owned_key_packages().unwrap();
        assert_eq!(owned.len(), 2);
        assert!(owned.contains(&v3_kp));
        assert!(owned.contains(&json_kp));
    }
}
