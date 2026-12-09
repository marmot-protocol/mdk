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
use cgka_traits::engine::KeyPackage;
use cgka_traits::error::EngineError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::storage::StorageProvider;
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
fn lifetime_clock_now() -> u64 {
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
/// (the issued private KeyPackages, the stored bundles and each bundle's
/// lookup by reference) share one read snapshot, so a write on another
/// connection lands wholly before or wholly after the list (mdk#3273).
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
    for stored in storage.stored_key_package_bundles()? {
        let Ok(bundle) = serde_json::from_slice::<KeyPackageBundle>(&stored.value) else {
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
        let persisted_bundle = match OpenMlsStorageProvider::key_package::<_, KeyPackageBundle>(
            storage.mls_storage(),
            &reference,
        ) {
            Ok(Some(bundle)) => bundle,
            Ok(None) => {
                skipped += 1;
                continue;
            }
            // A failed read is no fact about this bundle: answering without it
            // would report a KeyPackage this device owns as not owned. Only a
            // stored value that does not decode is skipped, as a corrupt row.
            Err(error) => match storage.mls_storage_failure(&error) {
                Some(failure) => return Err(EngineError::Storage(failure)),
                None => {
                    skipped += 1;
                    skipped_undecodable = true;
                    continue;
                }
            },
        };
        if persisted_bundle.key_package() != bundle.key_package() {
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

/// Decode a transported KeyPackage and verify its signature and structure.
fn decode_key_package(kp: &KeyPackage) -> Result<MlsKeyPackage, EngineError> {
    let msg = MlsMessageIn::tls_deserialize_exact(kp.bytes())
        .map_err(|e| EngineError::Serialize(format!("key_package deserialize: {e:?}")))?;
    let kp_in = match msg.extract() {
        MlsMessageBodyIn::KeyPackage(key_package) => key_package,
        _ => {
            return Err(EngineError::Serialize(
                "MLS message did not carry a KeyPackage".into(),
            ));
        }
    };
    validation_crypto::validate(kp_in)
}

/// Parse and validate a transported KeyPackage enough for transport-directory
/// publication/fetch checks.
pub fn key_package_metadata(kp: &KeyPackage) -> Result<KeyPackageMetadata, EngineError> {
    Ok(decoded_key_package_metadata(kp)?.1)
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
    let protocol_profile = crate::account_identity_proof::validate_leaf_account_identity_proof(
        key_package.leaf_node(),
        key_package.ciphersuite(),
    )?;
    ensure_key_package_profile(kp, protocol_profile)?;
    let advertised_ciphersuites = crate::capabilities::advertised_ciphersuites_from_caps(
        key_package.leaf_node().capabilities(),
    );
    let capabilities =
        crate::capabilities::advertised_capabilities_of_leaf(key_package.leaf_node());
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
    let protocol_profile = crate::account_identity_proof::validate_leaf_account_identity_proof(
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
        let parsed = parse_invitation_key_package(package)?;
        if package.protocol_profile != self.profile
            || !allowed_ciphersuites.contains(&u16::from(parsed.ciphersuite()))
        {
            return Err(EngineError::Other(
                "KeyPackage does not match target group profile or ciphersuite".into(),
            ));
        }
        let had = crate::capabilities::capabilities_of_key_package(&parsed);
        if !self.required.missing_from(&had).is_empty() {
            return Err(EngineError::MissingRequiredCapabilities {
                required: Box::new(self.required.clone()),
                had: Box::new(had),
            });
        }
        Ok(())
    }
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
            let mut required = record.required_capabilities.clone();
            crate::capability_manager::merge_capabilities(
                &mut required,
                &crate::capability_manager::required_role_capabilities_from_group(group),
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
        } = self.creation_key_package_capabilities(request)?;
        for id in mandatory_components.ids {
            required.app_components.insert(id);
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
        for component in &request.app_components {
            required.app_components.insert(component.component_id);
        }
        let mut mandatory_components = cgka_traits::app_components::AppComponentSet::from(
            cgka_traits::app_components::default_group_components(),
        );
        if self.new_protocol_profile == ProtocolProfile::Current {
            mandatory_components
                .insert(cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
        }
        Ok(CreationKeyPackageCapabilities {
            required,
            mandatory_components,
            required_roles:
                crate::capability_manager::required_role_capabilities_from_request_components(
                    &request.app_components,
                ),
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
            for stored in storage.stored_key_package_bundles()? {
                let bundle = match serde_json::from_slice::<KeyPackageBundle>(&stored.value) {
                    Ok(bundle) => bundle,
                    Err(_) => {
                        storage.delete_stored_key_package_bundle(&stored.storage_key)?;
                        report.invalid_retired += 1;
                        continue;
                    }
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
        self.build_fresh_key_package_for_ciphersuite(&self.storage, ciphersuite)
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
                .eq(app_components.ids))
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

    /// Build + persist a KeyPackage under `ciphersuite` with this device's
    /// current lifetime and capabilities, returning its wire bytes and the
    /// validated KeyPackage. A single-use one (`last_resort` false) is deleted
    /// by OpenMLS when a Welcome consumes it.
    pub(crate) fn build_key_package_for_ciphersuite(
        &self,
        storage: &S,
        last_resort: bool,
        ciphersuite: openmls_traits::types::Ciphersuite,
    ) -> Result<(KeyPackage, MlsKeyPackage), EngineError> {
        self.build_key_package_for_ciphersuite_inner(
            storage,
            last_resort,
            ciphersuite,
            None,
            None,
            None,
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
            false,
            ciphersuite,
            Some(supported_app_components),
            Some(lifetime),
            Some(reinit_leaf_proof),
        )
    }

    fn build_key_package_for_ciphersuite_inner(
        &self,
        storage: &S,
        last_resort: bool,
        ciphersuite: openmls_traits::types::Ciphersuite,
        supported_override: Option<cgka_traits::app_components::AppComponentSet>,
        lifetime_override: Option<Lifetime>,
        reinit_leaf_proof: Option<Vec<u8>>,
    ) -> Result<(KeyPackage, MlsKeyPackage), EngineError> {
        self.ensure_ciphersuite_supported(ciphersuite)?;
        let caps = leaf_capabilities(
            &self.registry,
            &self.supported_ciphersuites,
            ciphersuite,
            self.new_protocol_profile,
        );
        let device_tag = self
            .own_device_tag(storage)
            .ok()
            .flatten()
            .map(|own| self.seal_own_device_tag_for_ciphersuite(&own, ciphersuite))
            .transpose()?;
        let supported = supported_override
            .as_ref()
            .unwrap_or(&self.supported_app_components);
        let leaf_extensions = self.identity.leaf_extensions_for_with_options(
            ciphersuite,
            supported,
            device_tag,
            reinit_leaf_proof,
            None,
        )?;
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
        let signer = self.signer_for_ciphersuite(ciphersuite)?;
        let credential_with_key = self.credential_with_key_for_ciphersuite(ciphersuite)?;

        let mut builder = MlsKeyPackage::builder()
            .key_package_lifetime(
                lifetime_override.unwrap_or_else(|| Lifetime::new(KEY_PACKAGE_LIFETIME_SECS)),
            )
            .leaf_node_capabilities(caps)
            .leaf_node_extensions(leaf_extensions);
        if last_resort {
            builder = builder.mark_as_last_resort();
        }
        let bundle = builder
            .build(ciphersuite, &provider, &signer, credential_with_key)
            .map_err(|e| EngineError::Backend(format!("key_package build: {e:?}")))?;

        let mls_msg: MlsMessageOut = bundle.key_package().clone().into();
        let bytes = mls_msg
            .tls_serialize_detached()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        Ok((
            KeyPackage::new(bytes).with_protocol_profile(self.new_protocol_profile),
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
        let msg = MlsMessageIn::tls_deserialize_exact(kp.bytes())
            .map_err(|e| EngineError::Serialize(format!("key_package deserialize: {e:?}")))?;
        let kp_in = match msg.extract() {
            MlsMessageBodyIn::KeyPackage(key_package) => key_package,
            _ => {
                return Err(EngineError::Serialize(
                    "MLS message did not carry a KeyPackage".into(),
                ));
            }
        };
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        let key_package = validate_key_package(kp_in, provider.crypto())?;
        let hash_ref = key_package
            .hash_ref(provider.crypto())
            .map_err(|e| EngineError::Backend(format!("key_package ref: {e:?}")))?;
        // Bring the OpenMLS storage trait into scope so `delete_key_package` is
        // callable on the MLS storage side. Aliased to avoid clashing with the
        // crate's own `cgka_traits::storage::StorageProvider` bound on `S`.
        use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;
        OpenMlsStorageProvider::delete_key_package(provider.storage(), &hash_ref)
            .map_err(|e| EngineError::Backend(format!("key_package delete: {e:?}")))?;
        Ok(())
    }

    /// Parse a transported KeyPackage back into an OpenMLS
    /// [`MlsKeyPackage`], running the MLS 1.0 validation pass. Used by
    /// `create_group` and `invite`.
    pub(crate) fn parse_key_package(&self, kp: &KeyPackage) -> Result<MlsKeyPackage, EngineError> {
        parse_invitation_key_package(kp)
    }

    pub(crate) fn parse_group_key_package(
        &self,
        kp: &KeyPackage,
        profile: ProtocolProfile,
        required: &cgka_traits::capabilities::GroupCapabilities,
    ) -> Result<MlsKeyPackage, EngineError> {
        let parsed = self.parse_key_package(kp)?;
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

fn parse_invitation_key_package(kp: &KeyPackage) -> Result<MlsKeyPackage, EngineError> {
    let msg = MlsMessageIn::tls_deserialize_exact(kp.bytes())
        .map_err(|e| EngineError::Serialize(format!("key_package deserialize: {e:?}")))?;

    let kp_in = match msg.extract() {
        MlsMessageBodyIn::KeyPackage(k) => k,
        _ => {
            return Err(EngineError::Serialize(
                "MLS message did not carry a KeyPackage".into(),
            ));
        }
    };

    let key_package = validation_crypto::validate(kp_in)?;
    if crate::app_components::leaf_has_reinit_proof(key_package.leaf_node()) {
        return Err(EngineError::Serialize(
            "ordinary invitation KeyPackage cannot carry LeafNode 0x8010 reinit proof".into(),
        ));
    }
    // foundation/key-packages.md: reject a KeyPackage whose credential
    // identity is not a valid Marmot account identity. This single gate
    // covers both the create-group and invite invitee paths.
    let member = crate::identity::validated_member_id_of_leaf(key_package.leaf_node())?;
    let protocol_profile = crate::account_identity_proof::validate_leaf_account_identity_proof(
        key_package.leaf_node(),
        key_package.ciphersuite(),
    )?;
    ensure_key_package_profile(kp, protocol_profile)?;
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
    validate_key_package_lifetime_range(&key_package)?;
    Ok(key_package)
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
        let stored = storage.stored_key_package_bundles().unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&stored[0].value).unwrap();
        assert_eq!(set_leaf_source(&mut value, &serde_json::json!("Update")), 1);
        let rejected: KeyPackageBundle = serde_json::from_value(value).unwrap();
        let reference = validation_crypto::hash_ref(rejected.key_package()).unwrap();
        OpenMlsStorageProvider::write_key_package(storage.mls_storage(), &reference, &rejected)
            .unwrap();
        assert_eq!(storage.stored_key_package_bundles().unwrap().len(), 2);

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
        use crate::account_identity_proof::{
            AccountIdentityProofRequest, AccountIdentityProofSigner,
        };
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

        let store = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
        let proof_signer = TestProofSigner(Keys::generate());
        let account_bytes = proof_signer.0.public_key().to_bytes().to_vec();
        let crypto = OpenMlsRustCrypto::default();
        let suites = [
            Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
            Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
            Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
        ];
        let identity = Identity::load_or_generate_for_ciphersuites(
            crate::DEFAULT_CIPHERSUITE,
            &suites,
            account_bytes,
            &store,
            crypto.crypto(),
            ProtocolProfile::Current,
            Timestamp(1_700_000_000),
            &proof_signer,
        )
        .unwrap();
        let registry = FeatureRegistry::default();
        let components = cgka_traits::app_components::AppComponentSet::from(
            cgka_traits::default_group_components(),
        );

        let mut expected_suite_ids: Vec<u16> = suites.iter().copied().map(u16::from).collect();
        expected_suite_ids.sort_unstable();
        for suite in suites {
            let caps = leaf_capabilities(&registry, &suites, suite, ProtocolProfile::Current);
            let leaf_extensions = identity
                .leaf_extensions_for(suite, &components, None)
                .unwrap();
            let signer_pair = identity.signer_for_ciphersuite(suite).unwrap();
            let cred = identity.credential_with_key_for_ciphersuite(suite).unwrap();
            let bundle = MlsKeyPackage::builder()
                .key_package_lifetime(Lifetime::new(KEY_PACKAGE_LIFETIME_SECS))
                .leaf_node_capabilities(caps)
                .leaf_node_extensions(leaf_extensions)
                .mark_as_last_resort()
                .build(suite, &crypto, &signer_pair.signer(crypto.crypto()), cred)
                .unwrap();
            let bytes = MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .unwrap();
            let wire_kp = KeyPackage::new(bytes).with_protocol_profile(ProtocolProfile::Current);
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
        use crate::account_identity_proof::{
            AccountIdentityProofRequest, AccountIdentityProofSigner,
        };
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

        let store = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
        let proof_signer = TestProofSigner(Keys::generate());
        let account_bytes = proof_signer.0.public_key().to_bytes().to_vec();
        let crypto = OpenMlsRustCrypto::default();
        let suites = [
            crate::DEFAULT_CIPHERSUITE,
            Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
        ];
        let identity = Identity::load_or_generate_for_ciphersuites(
            crate::DEFAULT_CIPHERSUITE,
            &suites,
            account_bytes,
            &store,
            crypto.crypto(),
            ProtocolProfile::Current,
            Timestamp(1_700_000_000),
            &proof_signer,
        )
        .unwrap();
        let registry = FeatureRegistry::default();
        let components = cgka_traits::app_components::AppComponentSet::from(
            cgka_traits::default_group_components(),
        );
        let build_kp = |suite| {
            let caps = leaf_capabilities(&registry, &suites, suite, ProtocolProfile::Current);
            let leaf_extensions = identity
                .leaf_extensions_for(suite, &components, None)
                .unwrap();
            let signer_pair = identity.signer_for_ciphersuite(suite).unwrap();
            let cred = identity.credential_with_key_for_ciphersuite(suite).unwrap();
            let bundle = MlsKeyPackage::builder()
                .key_package_lifetime(Lifetime::new(KEY_PACKAGE_LIFETIME_SECS))
                .leaf_node_capabilities(caps)
                .leaf_node_extensions(leaf_extensions)
                .build(suite, &crypto, &signer_pair.signer(crypto.crypto()), cred)
                .unwrap();
            let bytes = MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .unwrap();
            KeyPackage::new(bytes).with_protocol_profile(ProtocolProfile::Current)
        };

        let kp_classical = build_kp(crate::DEFAULT_CIPHERSUITE);
        let kp_pq = build_kp(Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44);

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
}
