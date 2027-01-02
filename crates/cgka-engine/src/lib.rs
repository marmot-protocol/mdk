//! # cgka-engine
//!
//! OpenMLS-backed implementation of [`cgka_traits::CgkaEngine`].
//!
//! The engine is generic over any `S: StorageProvider`; storage dispatch is
//! static. OpenMLS owns MLS validation and key schedule state. Marmot owns the
//! application-facing state machine, durable message records, convergence
//! policy, feature negotiation, and transport wrapping boundary.
//!
//! The state machine lives above OpenMLS; MLS semantics stay inside OpenMLS.
//!
//! ## Module layout
//!
//! - [`engine`] — the [`Engine<S>`] struct + its [`EngineBuilder`].
//! - [`engine_metrics`] — diagnostic post-settle reorg telemetry.
//! - [`identity`] — local signer + credential bundle.
//! - [`account_identity_proof`] — account-key proof binding credentials to MLS leaves.
//! - [`feature_registry`] — runtime feature registry (replaces static constants).
//! - [`wire_format`] - `PURE_PLAINTEXT_WIRE_FORMAT_POLICY` and review marker.
//! - [`provider`] - `OpenMlsProvider` adapter composed from crypto + storage.
//! - [`group_lifecycle`] - `create_group`, `join_welcome`, group records.
//! - [`message_processor`] - inbound `ingest` and outbound `send`.
//! - [`distributed_convergence`] - stored-message convergence entry points.
//! - `convergence_input` - role-aware convergence scheduling classification.
//! - [`canonicalization`] and [`convergence`] - executable policy model.
//! - [`openmls_projection`] - bytes-first bridge between OpenMLS and the model.
//! - [`epoch_manager`] - per-group state transitions and pending references.
//! - [`publish`] - publish-confirm and publish-failed lifecycle.
//! - [`capability_manager`], [`capabilities`], [`upgrade`] - capability policy.
//! - [`auto_committer`] - SelfRemove auto-commit eligibility policy.
//! - [`app_components`] - Marmot app-component state in `app_data_dictionary`.
//! - [`commit_class`] - the one class that decides a Commit's authority and priority.

// Packaging sets this requirement. Cargo can unify features from other crates,
// and conformance builds can use the same optimization profile as shipping builds.
#[cfg(feature = "test-policy-overrides")]
const _: () = assert!(
    option_env!("MDK_REQUIRE_PINNED_CONVERGENCE_POLICY").is_none(),
    "shipping builds require the pinned convergence policy; remove cgka-engine/test-policy-overrides from the dependency graph"
);

mod account_devices_activation;
pub mod account_identity_proof;
pub mod app_components;

pub(crate) mod app_payload;
pub(crate) mod audit_helpers;
pub mod auto_committer;
pub(crate) mod bounded_id_set;
pub mod canonicalization;
pub mod capabilities;
pub mod capability_manager;
pub mod change_generation;
pub mod commit_class;
#[cfg(feature = "test-conformance-snapshot")]
pub mod conformance_snapshot;
pub mod convergence;
pub mod convergence_clock;
pub(crate) mod convergence_input;
mod device_roster_departures;
pub mod device_tag;
pub mod disband;
pub mod distributed_convergence;
pub mod engine;
pub mod engine_metrics;
pub mod epoch_manager;
pub mod feature_registry;
pub mod group_authority;
pub mod group_context_view;
pub mod group_lifecycle;
pub mod group_state_changes;
pub mod history_key;
pub mod identity;
mod interrupted_rewinds;
mod invitation_admission;
pub mod key_package;
pub mod leaf_advertisement;
mod leave_retry;
mod link_device;
pub mod maintenance;
mod membership_effects;
pub(crate) mod message_disposition;
pub mod message_processor;
pub(crate) mod mls_group_cache;
pub mod openmls_projection;
mod outbound_welcomes;
pub(crate) mod overlay_storage;
mod own_account_devices;
pub mod own_commit_intent;
pub mod pending_commit_guard;
pub mod private_key_packages;
pub mod provider;
pub mod publish;
pub mod push_v2;
mod queued_intent_refusal;
pub mod ratchet_tree_blob;
pub mod ratchet_tree_custody;
pub mod recovery_key;
pub mod reinit;
mod roster_key_binding;
mod roster_tag_keys;
pub mod self_update;
pub mod sibling_recovery;
pub(crate) mod test_crash_hooks;
pub mod update_group_data;
pub mod upgrade;
mod welcome_content;
mod welcome_deadline;
mod welcome_split;
pub mod wire_format;

pub use account_identity_proof::{
    ACCOUNT_IDENTITY_PROOF_V3_EVENT_KIND, AccountIdentityProofV3ClassicalSigner,
    AccountIdentityProofV3Request, AccountIdentityProofV3Signer, MlDsa44ProofKeyPair,
    account_identity_proof_v3_component, validate_v3_proof_for_key, verify_ml_dsa_44_v3_signature,
};
pub use convergence_clock::{
    ConvergenceClock, ConvergenceTime, ManualConvergenceClock, SystemConvergenceClock,
};
pub use engine::{
    Ciphersuite, DEFAULT_CIPHERSUITE, Engine, EngineBuilder, GroupLeafPqKeyInfo, OsEntropy,
    OwedSiblingWelcome, OwedSiblingWelcomePeek, PendingPostLinkSiblingWelcome,
    PendingPostLinkSiblingWelcomes, SiblingWelcomeResendOutcome, SystemMonotonicClock,
    SystemWallClock,
};
pub use engine_metrics::{
    EngineMetrics, EngineMetricsSnapshot, HistogramBucket, HistogramSnapshot,
};
pub use feature_registry::FeatureRegistry;
pub use group_lifecycle::RatchetTreeFetchInspection;
pub use key_package::{
    KeyPackageMetadata, KeyPackageRetirementReport, key_package_member_id, key_package_metadata,
    private_key_package_metadata,
};
pub use provider::{
    ciphersuite_security_rank, is_post_quantum_ciphersuite, is_post_quantum_ciphersuite_id,
    known_secondary_ciphersuite_ids,
};
pub use publish::RollbackPass;
pub use push_v2::{
    CanonicalPushLeafV2, GroupPushV2Context, PushRecordV2VerificationInput, SignedPushRecordV2,
    VerifiedPushRecordV2, leaf_advertises_push_v2, leaf_instance_id_of_leaf, sign_push_record_v2,
    verify_push_record_v2, verify_push_record_v2_in_tree,
};
pub use ratchet_tree_blob::{
    RatchetTreeBlobError, RatchetTreeBlobKey, decrypt_and_verify_ratchet_tree_blob,
    encrypt_ratchet_tree_blob, padded_len,
};
pub use reinit::ReInitAccountProofTransition;
pub use sibling_recovery::{
    ActiveSiblingRecoveryGrant, ExpectedSiblingRecoveryGrant, KIND_SIBLING_RECOVERY,
    MAX_RETAINED_SIBLING_RECOVERY_KPS, MAX_RETAINED_SIBLING_RECOVERY_KPS_PER_GROUP_SLOT,
    MAX_RETAINED_SIBLING_RECOVERY_SUPERSEDED_PAIRS, MAX_SIBLING_RECOVERY_BODY_BYTES,
    MAX_SIBLING_RECOVERY_CONTROL_BODY_BYTES, MAX_SIBLING_RECOVERY_GROUP_ID_BYTES,
    MAX_SIBLING_RECOVERY_JSON_INTEGER, MAX_SIBLING_RECOVERY_KEY_PACKAGE_BYTES,
    MAX_SIBLING_RECOVERY_KEY_PACKAGE_LIFETIME_SECS, RetainedSiblingRecoveryPair,
    SIBLING_RECOVERY_GRANT_TBS_DOMAIN, SIBLING_RECOVERY_KEY_PACKAGE_MIN_MARGIN_SECS,
    SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS, SIBLING_RECOVERY_MAX_SEND_TTL_SECS,
    SIBLING_RECOVERY_WIRE_VERSION, SiblingRecoveryGrant, SiblingRecoveryGrantOptions,
    SiblingRecoveryIneligibleReason, SiblingRecoveryJoinOutcome, SiblingRecoveryMessage,
    SiblingRecoveryOffer, SiblingRecoveryProbe, SiblingRecoveryProbeEvaluation,
    SiblingRecoveryProbeTip, SiblingRecoveryStageOutcome, SiblingRecoveryWelcome,
    sibling_recovery_grant_tbs, sibling_recovery_welcome_id,
};
pub use wire_format::{
    DEFAULT_MAX_PAST_EPOCHS, PURE_PLAINTEXT_WIRE_FORMAT_POLICY, WIRE_FORMAT_POLICY_REVIEW_REQUIRED,
    application_message_len, default_join_config, join_config,
};
