//! `HarnessClient` — wraps an `Engine<SqliteAccountStorage>` + Nostr peeler + bus
//! attachment. Provides scenario-level affordances: `send`, `tick`,
//! `confirm_all_pending`, `assert_at_epoch`.

use nostr::prelude::FinalizeEvent;

use crate::audit_capture::{AuditCapture, CapturingRecorder};
use crate::bus::{ClientId, TransportBus};
use crate::decryptability::DecryptabilityProbeSendStatus;
use crate::pending_work::{ClientStructuralProgress, PendingWorkObservation};
use crate::scenario_input_ledger::{
    ScenarioInputKind, ScenarioInputLedgerEntry, ScenarioInputMetadata, ScenarioInputTracker,
};
use cgka_engine::Ciphersuite;
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner, AccountIdentityProofV3Request,
    AccountIdentityProofV3Signer, MlDsa44ProofKeyPair,
};
use cgka_engine::canonicalization::{CanonicalizationPolicy, CanonicalizationResult};
use cgka_engine::conformance_snapshot::ConformanceStructuralProgressSnapshot;
use cgka_engine::engine_metrics::{EngineMetricsSnapshot, HistogramSnapshot};
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::{ConvergenceClock, Engine, EngineBuilder};
use cgka_traits::app_components::{
    ACCOUNT_DEVICES_COMPONENT_ID, AppComponentData, DEVICE_ROSTER_COMPONENT_ID,
    GROUP_ADMIN_POLICY_COMPONENT_ID, GROUP_REINIT_COMPONENT_ID, ML_DSA_44_PUBLIC_KEY_LEN,
    ML_DSA_44_SIGNATURE_LEN, NOSTR_ROUTING_COMPONENT_ID, NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
    NostrRoutingV1, default_group_components, encode_nostr_routing_v1,
};
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::engine::{
    CgkaEngine, CreateGroupRequest, GroupEvent, KeyPackage, OutboundWelcome, SealedWelcome,
    SendIntent, SendResult,
};
use cgka_traits::engine_state::PendingStateRef;
use cgka_traits::error::EngineError;
use cgka_traits::error::PeelerError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::group_context::GroupContextSnapshot;
#[cfg(test)]
use cgka_traits::ingest::PeeledMessage;
use cgka_traits::ingest::{IngestOutcome, PeeledContent};
#[cfg(test)]
use cgka_traits::peeler::GroupMessageMetadata;
use cgka_traits::peeler::{InboxSealer, TransportPeeler};
use cgka_traits::storage::{ConvergencePassStorage, MessageStorage, StorageProvider};
#[cfg(test)]
use cgka_traits::transport::EncryptedPayload;
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use cgka_traits::{ConvergenceCutoffCause, ConvergencePassPhase, DurableConvergencePass};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage, SqliteStorageOptions};
use transport_nostr_peeler::{NostrInboxSealer, NostrMlsPeeler};

/// Marmot's post-quantum MLS ciphersuite (`0x0020`, X-Wing + ML-DSA-44).
pub const POST_QUANTUM_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

const STORAGE_MODE_ENV: &str = "MDK_CONFORMANCE_SQLITE_STORAGE";
const TEMP_FILE_KEY: [u8; 32] = [0x61; 32];
const HARNESS_CONVERGENCE_SETTLED_AT_MS: u64 = 1_000_000;
const HARNESS_CONVERGENCE_DRAIN_PASSES: usize = 8;
const MISSING_DEFAULT_GROUP: &str = "must create or join a group first";
#[cfg(test)]
pub(crate) const WELCOME_WRAP_REFUSAL_MARKER: &str =
    "cgka-conformance-synthetic-welcome-wrap-refusal";

pub struct HarnessClient {
    engine: Option<Engine<SqliteAccountStorage>>,
    pub bus_id: ClientId,
    bus: TransportBus,
    storage: Option<SqliteAccountStorage>,
    storage_backing: HarnessStorageBacking,
    identity: Vec<u8>,
    signer: nostr::prelude::Keys,
    registry: FeatureRegistry,
    protocol_profile: ProtocolProfile,
    convergence_clock: Option<Arc<dyn ConvergenceClock>>,
    disable_app_witnesses_for_tests: bool,
    replay_probe_budget_override: Option<u64>,
    deferred_peel_limits_override: Option<(usize, usize, usize)>,
    /// Whether this client's build advertises `marmot.group.account-devices.v1`.
    account_devices_supported: bool,
    /// Whether this client's build advertises `marmot.account.device-roster.v1`.
    device_roster_supported: bool,
    /// Whether this client's build advertises `marmot.group.reinit.v1`.
    reinit_supported: bool,
    /// Whether this client's build advertises `marmot.transport.nostr.welcome-wrap-key.v1`.
    welcome_wrap_key_supported: bool,
    /// Whether this client wires a hybrid `0x8011` (`account-identity-proof-v3`) signer.
    account_identity_proof_v3_supported: bool,
    /// Optional primary MLS ciphersuite configured on the wrapped engine.
    ciphersuite: Option<Ciphersuite>,
    /// Optional explicit ciphersuite list configured on the wrapped engine.
    supported_ciphersuites: Option<Vec<Ciphersuite>>,
    completed_replay_probe_count: u64,
    completed_engine_metrics: EngineMetricsSnapshot,
    virtual_time_tick_enabled: bool,
    pending_events: Vec<GroupEvent>,
    /// Default MLS group id used by single-group scenarios. Set
    /// automatically after the first create/join.
    default_group: Option<GroupId>,
    app_event_counter: u64,
    scenario_input_counter: u64,
    next_scenario_input_id: Option<String>,
    scenario_input_tracker: ScenarioInputTracker,
    pending_scenario_inputs: HashMap<PendingStateRef, String>,
    pending_publication_artifacts: HashMap<PendingStateRef, PendingPublication>,
    pending_confirmation_artifacts: HashMap<PendingStateRef, Vec<MessageId>>,
    regenerated_queued_intents: HashMap<MessageId, (GroupId, MessageId)>,
    /// Shared in-memory capture of the engine's forensic audit events, used to
    /// observe decisions no `GroupEvent` exposes (e.g. `convergence_decision`).
    audit_capture: AuditCapture,
    convergence_checkpoints: HashMap<String, (GroupId, DurableConvergencePass)>,
    #[cfg(test)]
    scripted_convergence_drain: Option<ScriptedConvergenceDrain>,
    #[cfg(test)]
    welcome_wrap_refusal: Option<Arc<AtomicBool>>,
}

#[derive(Default)]
struct PendingPublication {
    message_ids: Vec<MessageId>,
    /// Hydrated evolutions retain staged Welcomes until their commit is accepted.
    deferred_welcomes: Vec<TransportMessage>,
}

#[cfg(test)]
struct ScriptedConvergenceDrain {
    group_id: GroupId,
    remaining_retained_messages: usize,
    remaining_passes: usize,
    attempted_passes: usize,
    generation: u64,
    scheduled: bool,
    advance_generation: bool,
    fail_on_attempt: Option<usize>,
    progress_captures: usize,
    fail_progress_capture: Option<usize>,
}

#[cfg(test)]
impl ScriptedConvergenceDrain {
    /// Builds bounded retained-history work for harness-level tick tests.
    fn retained_history(retained_messages: usize, passes: usize) -> Self {
        Self {
            group_id: GroupId::new(b"scripted-convergence-drain".to_vec()),
            remaining_retained_messages: retained_messages,
            remaining_passes: passes,
            attempted_passes: 0,
            generation: 1,
            scheduled: passes > 0,
            advance_generation: true,
            fail_on_attempt: None,
            progress_captures: 0,
            fail_progress_capture: None,
        }
    }

    /// Builds a scheduler that re-arms forever without changing durable state.
    fn stalled() -> Self {
        Self {
            advance_generation: false,
            ..Self::retained_history(0, usize::MAX)
        }
    }

    /// Builds a drain whose underlying convergence operation fails verbatim.
    fn failing(attempt: usize) -> Self {
        Self {
            fail_on_attempt: Some(attempt),
            ..Self::retained_history(attempt, attempt)
        }
    }

    /// Makes one structural assessment unavailable without failing work.
    fn with_progress_failure(mut self, capture: usize) -> Self {
        self.fail_progress_capture = Some(capture);
        self
    }

    /// Drains the scripted one-shot schedule edge.
    fn drain_pending_groups(&mut self) -> Vec<GroupId> {
        if !self.scheduled {
            return Vec::new();
        }
        self.scheduled = false;
        vec![self.group_id.clone()]
    }

    /// Captures the same privacy-safe fields used by the real engine seam.
    fn progress(&mut self) -> Result<ConformanceStructuralProgressSnapshot, EngineError> {
        self.progress_captures = self.progress_captures.saturating_add(1);
        if self.fail_progress_capture == Some(self.progress_captures) {
            return Err(EngineError::Backend(
                "scripted progress assessment failure".into(),
            ));
        }
        let pending_work = cgka_engine::conformance_snapshot::ConformancePendingWorkSnapshot {
            scheduled_convergence_groups: usize::from(self.scheduled),
            ..Default::default()
        };
        Ok(ConformanceStructuralProgressSnapshot {
            current_epoch: self.generation,
            current_monotonic_ms: HARNESS_CONVERGENCE_SETTLED_AT_MS,
            lifecycle: cgka_traits::engine_state::GroupLifecycleState::Stable,
            pending_work,
            deferred_peel_completed_context_attempts: 0,
            confirmation_replay_completed_rows: 0,
            pass_generation: Some(self.generation),
            pass_phase: Some(ConvergencePassPhase::Resolving),
            earliest_next_wake_monotonic_ms: None,
            runnable_work: 1,
            terminal_unrecoverable: false,
        })
    }

    /// Executes one scripted convergence round and re-arms when work remains.
    fn converge(&mut self) -> Result<Vec<SendResult>, EngineError> {
        self.attempted_passes = self.attempted_passes.saturating_add(1);
        if self.fail_on_attempt == Some(self.attempted_passes) {
            return Err(EngineError::Backend(
                "scripted underlying convergence failure".into(),
            ));
        }
        if self.advance_generation {
            let messages_this_pass = self
                .remaining_retained_messages
                .div_ceil(self.remaining_passes);
            self.remaining_retained_messages = self
                .remaining_retained_messages
                .saturating_sub(messages_this_pass);
            self.remaining_passes = self.remaining_passes.saturating_sub(1);
            self.generation = self.generation.saturating_add(1);
            self.scheduled = self.remaining_passes > 0;
        } else {
            self.scheduled = true;
        }
        Ok(Vec::new())
    }
}

/// Saturating-merge one engine metrics snapshot into the harness aggregate.
pub(crate) fn merge_engine_metrics(
    target: &mut EngineMetricsSnapshot,
    source: &EngineMetricsSnapshot,
) {
    target.settles = target.settles.saturating_add(source.settles);
    target.post_settle_reorgs = target
        .post_settle_reorgs
        .saturating_add(source.post_settle_reorgs);
    merge_histogram(&mut target.reorg_rewind_depth, &source.reorg_rewind_depth);
    merge_histogram(&mut target.reorg_lateness_ms, &source.reorg_lateness_ms);
    merge_histogram(
        &mut target.pass_apply_latency_ms,
        &source.pass_apply_latency_ms,
    );
    merge_histogram(&mut target.generation_gap_ms, &source.generation_gap_ms);
    merge_histogram(&mut target.freeze_overdue_ms, &source.freeze_overdue_ms);
    target.admin_reservation_hold_observations = target
        .admin_reservation_hold_observations
        .saturating_add(source.admin_reservation_hold_observations);
    target.admin_reservation_prepared = target
        .admin_reservation_prepared
        .saturating_add(source.admin_reservation_prepared);
    target.admin_reservation_failed = target
        .admin_reservation_failed
        .saturating_add(source.admin_reservation_failed);
    merge_histogram(
        &mut target.outbound_required_convergence_ms,
        &source.outbound_required_convergence_ms,
    );
    merge_histogram(
        &mut target.outbound_deferred_peel_ms,
        &source.outbound_deferred_peel_ms,
    );
    merge_histogram(
        &mut target.outbound_queue_accept_ms,
        &source.outbound_queue_accept_ms,
    );
    merge_histogram(
        &mut target.outbound_wire_prepare_ms,
        &source.outbound_wire_prepare_ms,
    );
    merge_histogram(
        &mut target.foreground_deferred_rows_attempted,
        &source.foreground_deferred_rows_attempted,
    );
    merge_histogram(
        &mut target.foreground_deferred_backlog,
        &source.foreground_deferred_backlog,
    );
    target.foreground_deferred_completed = target
        .foreground_deferred_completed
        .saturating_add(source.foreground_deferred_completed);
    target.foreground_deferred_budget_exhausted = target
        .foreground_deferred_budget_exhausted
        .saturating_add(source.foreground_deferred_budget_exhausted);
    target.foreground_deferred_normalization_pending = target
        .foreground_deferred_normalization_pending
        .saturating_add(source.foreground_deferred_normalization_pending);
    target.foreground_deferred_unchanged = target
        .foreground_deferred_unchanged
        .saturating_add(source.foreground_deferred_unchanged);
    target.foreground_deferred_errors = target
        .foreground_deferred_errors
        .saturating_add(source.foreground_deferred_errors);
    merge_histogram(
        &mut target.foreground_deferred_budget_overrun_ms,
        &source.foreground_deferred_budget_overrun_ms,
    );
    target.deferred_peel_sweeps = target
        .deferred_peel_sweeps
        .saturating_add(source.deferred_peel_sweeps);
    target.deferred_lineage_classifications = target
        .deferred_lineage_classifications
        .saturating_add(source.deferred_lineage_classifications);
    target.deferred_peel_candidate_enumerations = target
        .deferred_peel_candidate_enumerations
        .saturating_add(source.deferred_peel_candidate_enumerations);
    target.deferred_peel_candidate_contexts = target
        .deferred_peel_candidate_contexts
        .saturating_add(source.deferred_peel_candidate_contexts);
    merge_histogram(
        &mut target.deferred_peel_candidate_context_depth,
        &source.deferred_peel_candidate_context_depth,
    );
    target.deferred_peel_candidate_replay_probes = target
        .deferred_peel_candidate_replay_probes
        .saturating_add(source.deferred_peel_candidate_replay_probes);
    target.deferred_peel_candidate_cache_hits = target
        .deferred_peel_candidate_cache_hits
        .saturating_add(source.deferred_peel_candidate_cache_hits);
    target.deferred_peel_candidate_cache_misses = target
        .deferred_peel_candidate_cache_misses
        .saturating_add(source.deferred_peel_candidate_cache_misses);
    target.deferred_peel_candidate_cache_invalidations = target
        .deferred_peel_candidate_cache_invalidations
        .saturating_add(source.deferred_peel_candidate_cache_invalidations);
    target.past_peel_context_derivations = target
        .past_peel_context_derivations
        .saturating_add(source.past_peel_context_derivations);
    merge_histogram(
        &mut target.deferred_peel_candidate_enumeration_ms,
        &source.deferred_peel_candidate_enumeration_ms,
    );
    target.deferred_peel_row_capacity_refusals = target
        .deferred_peel_row_capacity_refusals
        .saturating_add(source.deferred_peel_row_capacity_refusals);
    target.deferred_peel_group_byte_capacity_refusals = target
        .deferred_peel_group_byte_capacity_refusals
        .saturating_add(source.deferred_peel_group_byte_capacity_refusals);
    target.deferred_peel_account_byte_capacity_refusals = target
        .deferred_peel_account_byte_capacity_refusals
        .saturating_add(source.deferred_peel_account_byte_capacity_refusals);
    target.deferred_peel_peak_rows_per_group = target
        .deferred_peel_peak_rows_per_group
        .max(source.deferred_peel_peak_rows_per_group);
    target.deferred_peel_peak_bytes_per_group = target
        .deferred_peel_peak_bytes_per_group
        .max(source.deferred_peel_peak_bytes_per_group);
    target.deferred_peel_peak_bytes_per_account = target
        .deferred_peel_peak_bytes_per_account
        .max(source.deferred_peel_peak_bytes_per_account);
    merge_histogram(
        &mut target.queued_outbound_wait_ms,
        &source.queued_outbound_wait_ms,
    );
}

/// Saturating-merge histogram buckets while retaining upper-bound order.
fn merge_histogram(target: &mut HistogramSnapshot, source: &HistogramSnapshot) {
    for source_bucket in &source.buckets {
        if let Some(target_bucket) = target
            .buckets
            .iter_mut()
            .find(|bucket| bucket.upper_bound == source_bucket.upper_bound)
        {
            target_bucket.count = target_bucket.count.saturating_add(source_bucket.count);
        } else {
            target.buckets.push(source_bucket.clone());
        }
    }
    target.buckets.sort_by_key(|bucket| bucket.upper_bound);
    target.overflow_count = target.overflow_count.saturating_add(source.overflow_count);
}

/// Rejects only an exact full-slice repeat of scheduled structural state.
///
/// A durable pass-generation, retained-row context-attempt, or process-local
/// confirmation replay completion change counts as progress. More complex cycles
/// remain the scenario fixed-point driver's responsibility; this local guard
/// exists to catch a scheduler that repeatedly re-arms the same state without
/// turning the per-tick work bound into a convergence deadline.
fn ensure_convergence_drain_progress(
    attempts: usize,
    continuation_scheduled: bool,
    initial: &ConformanceStructuralProgressSnapshot,
    current: &ConformanceStructuralProgressSnapshot,
) -> Result<(), EngineError> {
    if attempts == HARNESS_CONVERGENCE_DRAIN_PASSES
        && continuation_scheduled
        && convergence_drain_progress_key(initial) == convergence_drain_progress_key(current)
    {
        return Err(EngineError::Backend(
            "convergence scheduler repeated a drain without structural progress".into(),
        ));
    }
    Ok(())
}

/// Projects a snapshot onto work-state fields that are stable across clocks.
///
/// Clock readings, derived wake/runnable values, and the one-shot schedule
/// edge are observations of when work runs, not whether the drain changed its
/// durable state or process-local confirmation replay cursor.
fn convergence_drain_progress_key(
    snapshot: &ConformanceStructuralProgressSnapshot,
) -> ConvergenceDrainProgressKey {
    let mut pending_work = snapshot.pending_work.clone();
    pending_work.scheduled_convergence_groups = 0;
    ConvergenceDrainProgressKey {
        current_epoch: snapshot.current_epoch,
        lifecycle: snapshot.lifecycle,
        pending_work,
        deferred_peel_completed_context_attempts: snapshot.deferred_peel_completed_context_attempts,
        confirmation_replay_completed_rows: snapshot.confirmation_replay_completed_rows,
        pass_generation: snapshot.pass_generation,
        pass_phase: snapshot.pass_phase,
        terminal_unrecoverable: snapshot.terminal_unrecoverable,
    }
}

/// Durable convergence state and replay completion used by the local no-progress guard.
#[derive(PartialEq, Eq)]
struct ConvergenceDrainProgressKey {
    current_epoch: u64,
    lifecycle: cgka_traits::engine_state::GroupLifecycleState,
    pending_work: cgka_engine::conformance_snapshot::ConformancePendingWorkSnapshot,
    deferred_peel_completed_context_attempts: u64,
    confirmation_replay_completed_rows: usize,
    pass_generation: Option<u64>,
    pass_phase: Option<ConvergencePassPhase>,
    terminal_unrecoverable: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_engine::conformance_snapshot::ConformancePendingWorkSnapshot;
    use cgka_engine::engine_metrics::HistogramBucket;
    use cgka_traits::engine_state::GroupLifecycleState;
    use cgka_traits::storage::GroupStorage;

    struct CountedNostrPeeler {
        inner: transport_nostr_peeler::NostrMlsPeeler,
        preparations: std::sync::Arc<std::sync::atomic::AtomicU64>,
        decryptions: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    impl TransportPeeler for CountedNostrPeeler {
        fn prepare_group_message<'a>(
            &self,
            msg: &'a TransportMessage,
        ) -> Result<cgka_traits::peeler::PreparedGroupMessage<'a>, cgka_traits::PeelerError>
        {
            self.preparations
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Alternate direct-engine admission must verify signatures too.
            transport_nostr_peeler::NostrTransportEvent::from_transport_message(msg)
                .and_then(|event| event.to_verified_nostr_event())
                .map_err(|_| cgka_traits::PeelerError::InvalidSignature)?;
            self.inner.prepare_group_message(msg)
        }

        fn peel_group_message(
            &self,
            prepared: &cgka_traits::peeler::PreparedGroupMessage<'_>,
            ctx: &GroupContextSnapshot,
        ) -> Result<cgka_traits::PeeledMessage, cgka_traits::PeelerError> {
            self.decryptions
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.peel_group_message(prepared, ctx)
        }

        fn wrap_group_message(
            &self,
            payload: &EncryptedPayload,
            ctx: &GroupContextSnapshot,
        ) -> Result<TransportMessage, cgka_traits::PeelerError> {
            self.inner.wrap_group_message(payload, ctx)
        }
    }

    #[tokio::test]
    async fn signed_live_peel_work_bounds() {
        use cgka_traits::engine::{GroupEvent, SendIntent, SendResult};
        use std::sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        };

        let bus = TransportBus::ordered();
        let mut alice = ClientBuilder::new(b"alice".to_vec())
            .protocol_profile(ProtocolProfile::Current)
            .attach(&bus);
        let mut bob = ClientBuilder::new(b"bob".to_vec())
            .protocol_profile(ProtocolProfile::Current)
            .attach(&bus);
        let bob_kp = bob.fresh_key_package().await;
        let (group_id, pending) = alice
            .create_group_with_admins_maybe_pending("live-peel-reuse", vec![bob_kp], vec![], vec![])
            .await;
        assert!(pending.is_none());
        bus.deliver_all();
        assert!(bob.tick().await.iter().all(Result::is_ok));
        let delayed = alice
            .send_app_capture(b"delayed before updates".to_vec())
            .await;
        // Keep the application out of Bob's receive ratchet until historical recovery.
        assert!(bus.drop_queued(0));
        for _ in 0..5 {
            let pending = alice.self_update().await;
            alice.confirm(pending).await;
            bus.deliver_all();
            assert!(bob.tick().await.iter().all(Result::is_ok));
        }
        let preparations = Arc::new(AtomicU64::new(0));
        let decryptions = Arc::new(AtomicU64::new(0));
        let clock = cgka_engine::ManualConvergenceClock::new(0, 10_000);
        let mut receiver = cgka_engine::EngineBuilder::new(bob.storage().clone())
            .identity(bob.member_id().as_slice().to_vec())
            .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
                keys: bob.signer.clone(),
            }))
            .convergence_clock(Arc::new(clock.clone()))
            .peeler(Box::new(CountedNostrPeeler {
                inner: transport_nostr_peeler::NostrMlsPeeler::default(),
                preparations: preparations.clone(),
                decryptions: decryptions.clone(),
            }))
            .build()
            .unwrap();
        receiver.hydrate_all_stored_groups().unwrap();
        let epoch = receiver.epoch(&group_id).unwrap();
        let unrelated = GroupContextSnapshot::new(
            epoch,
            std::collections::HashMap::from([(
                transport_nostr_peeler::DEFAULT_EXPORTER_LABEL.to_string(),
                vec![0xa7; 32],
            )]),
            Some(match &delayed.envelope {
                TransportEnvelope::GroupMessage { transport_group_id } => {
                    transport_group_id.clone()
                }
                _ => panic!("expected group envelope"),
            }),
        );
        let before = receiver.engine_metrics().past_peel_context_derivations;
        let mut first_derivations = 0;
        for index in 0..16 {
            let message = transport_nostr_peeler::NostrMlsPeeler::default()
                .wrap_group_message(
                    &EncryptedPayload {
                        ciphertext: vec![index; 32],
                        aad: vec![],
                    },
                    &unrelated,
                )
                .unwrap();
            assert!(matches!(
                receiver.ingest(message).unwrap(),
                IngestOutcome::TransportDeferred { .. }
            ));
            let derived = receiver.engine_metrics().past_peel_context_derivations - before;
            if index == 0 {
                first_derivations = derived;
                assert_eq!(first_derivations, 5);
            }
            assert_eq!(
                derived, first_derivations,
                "fresh inputs cannot reconstruct the same anchors"
            );
        }
        assert_eq!(
            preparations.load(Ordering::Relaxed),
            16,
            "verification and decoding run once per ingest"
        );
        assert_eq!(
            decryptions.load(Ordering::Relaxed),
            16 * 6,
            "every context still gets its own AEAD attempt"
        );
        assert_eq!(receiver.retry_deferred_peels(&group_id).unwrap(), 0);
        assert!(matches!(
            receiver.ingest(delayed).unwrap(),
            IngestOutcome::Processed
        ));
        assert!(receiver.drain_events().iter().any(|event| matches!(event,
    GroupEvent::MessageReceived { payload, .. }
        if serde_json::from_slice::<cgka_traits::MarmotAppEvent>(payload).unwrap().content == "delayed before updates"
        )));

        let SendResult::GroupEvolution {
            msg: missing_commit,
            pending,
            ..
        } = alice
            .engine_mut()
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .unwrap()
        else {
            panic!("expected self-update");
        };
        alice.engine_mut().confirm_published(pending).unwrap();
        let future = alice
            .send_app_capture(b"future after missing commit".to_vec())
            .await;
        assert!(matches!(
            receiver.ingest(future).unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ));
        assert!(matches!(
            receiver.ingest(missing_commit).unwrap(),
            IngestOutcome::Processed | IngestOutcome::Buffered { .. }
        ));
        for _ in 0..8 {
            clock.advance_ms(1_000);
            receiver.advance_convergence(&group_id).unwrap();
        }
        assert_eq!(receiver.epoch(&group_id).unwrap(), alice.epoch());
        let events = receiver.drain_events();
        assert_eq!(events.iter().filter(|event| matches!(event,
    GroupEvent::MessageReceived { payload, .. }
        if serde_json::from_slice::<cgka_traits::MarmotAppEvent>(payload).unwrap().content == "future after missing commit"
        )).count(), 1);
    }

    /// Builds a single-bucket histogram fixture.
    fn histogram(upper_bound: u64, count: u64, overflow_count: u64) -> HistogramSnapshot {
        HistogramSnapshot {
            buckets: vec![HistogramBucket { upper_bound, count }],
            overflow_count,
        }
    }

    /// Every engine metric participates in the aggregate merge.
    #[test]
    fn merge_engine_metrics_covers_every_snapshot_field() {
        let snapshot = |scale: u64| EngineMetricsSnapshot {
            settles: scale,
            post_settle_reorgs: 2 * scale,
            reorg_rewind_depth: histogram(3, 4 * scale, 5 * scale),
            reorg_lateness_ms: histogram(6, 7 * scale, 8 * scale),
            pass_apply_latency_ms: histogram(9, 10 * scale, 11 * scale),
            generation_gap_ms: histogram(12, 13 * scale, 14 * scale),
            freeze_overdue_ms: histogram(15, 16 * scale, 17 * scale),
            admin_reservation_hold_observations: 18 * scale,
            admin_reservation_prepared: 19 * scale,
            admin_reservation_failed: 20 * scale,
            outbound_required_convergence_ms: histogram(21, 22 * scale, 23 * scale),
            outbound_deferred_peel_ms: histogram(24, 25 * scale, 26 * scale),
            outbound_queue_accept_ms: histogram(27, 28 * scale, 29 * scale),
            outbound_wire_prepare_ms: histogram(30, 31 * scale, 32 * scale),
            foreground_deferred_rows_attempted: histogram(33, 34 * scale, 35 * scale),
            foreground_deferred_backlog: histogram(36, 37 * scale, 38 * scale),
            foreground_deferred_completed: 39 * scale,
            foreground_deferred_budget_exhausted: 40 * scale,
            foreground_deferred_normalization_pending: 41 * scale,
            foreground_deferred_unchanged: 42 * scale,
            foreground_deferred_errors: 43 * scale,
            foreground_deferred_budget_overrun_ms: histogram(44, 45 * scale, 46 * scale),
            deferred_peel_sweeps: 47 * scale,
            deferred_lineage_classifications: 69 * scale,
            deferred_peel_candidate_enumerations: 48 * scale,
            deferred_peel_candidate_contexts: 49 * scale,
            deferred_peel_candidate_context_depth: histogram(50, 51 * scale, 52 * scale),
            deferred_peel_candidate_replay_probes: 53 * scale,
            deferred_peel_candidate_cache_hits: 54 * scale,
            deferred_peel_candidate_cache_misses: 55 * scale,
            deferred_peel_candidate_cache_invalidations: 56 * scale,
            past_peel_context_derivations: 70 * scale,
            deferred_peel_candidate_enumeration_ms: histogram(57, 58 * scale, 59 * scale),
            deferred_peel_row_capacity_refusals: 60 * scale,
            deferred_peel_group_byte_capacity_refusals: 61 * scale,
            deferred_peel_account_byte_capacity_refusals: 62 * scale,
            deferred_peel_peak_rows_per_group: 63,
            deferred_peel_peak_bytes_per_group: 64,
            deferred_peel_peak_bytes_per_account: 65,
            queued_outbound_wait_ms: histogram(66, 67 * scale, 68 * scale),
        };
        let source = snapshot(1);
        let mut target = EngineMetricsSnapshot::default();

        merge_engine_metrics(&mut target, &source);

        assert_eq!(target, source);

        target.deferred_peel_peak_rows_per_group = 10;
        target.deferred_peel_peak_bytes_per_group = 20;
        target.deferred_peel_peak_bytes_per_account = 30;
        merge_engine_metrics(&mut target, &source);
        assert_eq!(target, snapshot(2));

        let mut previous = EngineMetricsSnapshot {
            settles: 10,
            post_settle_reorgs: u64::MAX - 1,
            reorg_rewind_depth: histogram(3, 10, 20),
            reorg_lateness_ms: histogram(12, 1, 2),
            deferred_peel_peak_rows_per_group: 90,
            deferred_peel_peak_bytes_per_group: 91,
            deferred_peel_peak_bytes_per_account: 100,
            ..target
        };
        merge_engine_metrics(&mut previous, &source);
        assert_eq!(
            previous,
            EngineMetricsSnapshot {
                settles: 11,
                post_settle_reorgs: u64::MAX,
                reorg_rewind_depth: histogram(3, 14, 25),
                reorg_lateness_ms: HistogramSnapshot {
                    buckets: vec![
                        HistogramBucket {
                            upper_bound: 6,
                            count: 7
                        },
                        HistogramBucket {
                            upper_bound: 12,
                            count: 1
                        },
                    ],
                    overflow_count: 10,
                },
                deferred_peel_peak_rows_per_group: 90,
                deferred_peel_peak_bytes_per_group: 91,
                deferred_peel_peak_bytes_per_account: 100,
                ..snapshot(3)
            }
        );
    }

    /// Clock-only observation changes do not hide an unchanged durable spin.
    #[test]
    fn clock_deltas_do_not_count_as_convergence_drain_progress() {
        let initial = structural_progress(7);
        let mut current = initial.clone();
        current.current_monotonic_ms = current.current_monotonic_ms.saturating_add(1);
        current.earliest_next_wake_monotonic_ms = Some(current.current_monotonic_ms);
        current.runnable_work = current.runnable_work.saturating_add(1);

        let error = ensure_convergence_drain_progress(
            HARNESS_CONVERGENCE_DRAIN_PASSES,
            true,
            &initial,
            &current,
        )
        .expect_err("clock-derived deltas must not make a scheduler spin productive");

        assert!(
            matches!(error, EngineError::Backend(message) if message.contains("without structural progress"))
        );
    }

    /// Seven unchanged attempts remain below the deterministic slice bound.
    #[test]
    fn seven_repeated_convergence_drain_states_can_continue() {
        let progress = structural_progress(7);

        ensure_convergence_drain_progress(
            HARNESS_CONVERGENCE_DRAIN_PASSES - 1,
            true,
            &progress,
            &progress,
        )
        .expect("the deterministic slice still has one attempt left");
    }

    /// Advancing the durable pass generation permits cross-tick continuation.
    #[test]
    fn changed_convergence_drain_state_can_continue_after_eight_attempts() {
        let previous = structural_progress(7);
        let mut current = previous.clone();
        current.pass_generation = Some(8);

        ensure_convergence_drain_progress(
            HARNESS_CONVERGENCE_DRAIN_PASSES,
            true,
            &previous,
            &current,
        )
        .expect("a later pass generation is structural progress");
    }

    /// Trying more rows under the current context is durable progress even
    /// when all of them remain opaque and the backlog count is unchanged.
    #[test]
    fn completed_deferred_context_attempts_count_as_convergence_drain_progress() {
        let mut previous = structural_progress(7);
        previous.pending_work.stored_transport_deferred_messages = 1_024;
        previous.deferred_peel_completed_context_attempts = 1_086;
        let mut current = previous.clone();
        current.deferred_peel_completed_context_attempts = 1_598;
        ensure_convergence_drain_progress(
            HARNESS_CONVERGENCE_DRAIN_PASSES,
            true,
            &previous,
            &current,
        )
        .expect("512 completed distinct-context attempts are useful work");
        ensure_convergence_drain_progress(
            HARNESS_CONVERGENCE_DRAIN_PASSES,
            true,
            &current,
            &current,
        )
        .expect_err("retained rows without new attempts still cannot spin");
    }

    /// Confirmation replay visits opaque rows without durable disposition changes.
    #[tokio::test]
    async fn opaque_replay_keeps_progress() {
        use cgka_traits::message::{MessageRecord, MessageState, StoredMessagePayload};
        use cgka_traits::transport::{Timestamp, TransportSource};

        // The peeler models opaque ciphertext, not scheduler output. All
        // replay, snapshots, scheduling and guard assessment use the real engine.
        struct OpaquePeeler(NostrMlsPeeler);
        impl TransportPeeler for OpaquePeeler {
            fn peel_group_message(
                &self,
                _: &cgka_traits::peeler::PreparedGroupMessage<'_>,
                _: &GroupContextSnapshot,
            ) -> Result<PeeledMessage, PeelerError> {
                Err(PeelerError::DecryptFailed)
            }
            fn wrap_group_message(
                &self,
                payload: &EncryptedPayload,
                context: &GroupContextSnapshot,
            ) -> Result<TransportMessage, PeelerError> {
                self.0.wrap_group_message(payload, context)
            }
            fn wrap_group_message_with_metadata(
                &self,
                payload: &EncryptedPayload,
                context: &GroupContextSnapshot,
                metadata: &GroupMessageMetadata,
            ) -> Result<TransportMessage, PeelerError> {
                self.0
                    .wrap_group_message_with_metadata(payload, context, metadata)
            }
        }
        let bus = TransportBus::ordered();
        let mut client = ClientBuilder::new(b"opaque-confirmation-guard".to_vec())
            .protocol_profile(ProtocolProfile::Current)
            .storage_mode(HarnessStorageMode::InMemorySqlite)
            .attach(&bus);
        client.engine = Some(
            EngineBuilder::new(client.storage().clone())
                .identity(client.member_id().as_slice().to_vec())
                .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
                    keys: client.signer.clone(),
                }))
                .protocol_profile(ProtocolProfile::Current)
                .supported_app_components(harness_supported_app_components(
                    false, false, false, false,
                ))
                .peeler(Box::new(OpaquePeeler(NostrMlsPeeler::default())))
                .build()
                .unwrap(),
        );
        let (group_id, founding_pending) = client
            .create_group_with_admins_maybe_pending(
                "opaque replay",
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .await;
        assert!(founding_pending.is_none());
        let pending = client.self_update().await;
        // A malformed retained payload fails the synchronous replay after
        // confirmation is durable. Repair it terminally before background retry.
        let mut broken = MessageRecord {
            id: MessageId::new(vec![0xff; 32]),
            group_id: group_id.clone(),
            epoch: EpochId(0),
            state: MessageState::Retryable,
            payload: vec![0xff],
            deferred_peel: None,
        };
        client.storage().put_message(&broken).unwrap();
        for index in 0..1_024u32 {
            let id = MessageId::new(index.to_be_bytes().to_vec());
            let msg = TransportMessage {
                id: id.clone(),
                payload: vec![0x42],
                timestamp: Timestamp(1),
                causal_deps: vec![],
                source: TransportSource("test".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: deterministic_nostr_group_id(
                        &client.identity,
                        "opaque replay",
                    )
                    .to_vec(),
                },
            };
            client
                .storage()
                .put_message(&MessageRecord {
                    id,
                    group_id: group_id.clone(),
                    epoch: EpochId(0),
                    state: MessageState::PeelDeferred,
                    payload: StoredMessagePayload::raw_transport(msg).encode().unwrap(),
                    deferred_peel: None,
                })
                .unwrap();
        }
        client.confirm(pending).await;
        broken.state = MessageState::Failed;
        client.storage().put_message(&broken).unwrap();
        client.capture_engine_events();
        let initial = client.harness_convergence_progress(&group_id).unwrap();
        assert_eq!(initial.confirmation_replay_completed_rows, 0);
        assert_eq!(
            initial.pending_work.stored_transport_deferred_messages,
            1_024
        );
        let mut outcomes = Vec::new();
        client.drive_due_convergence(&mut outcomes).await;
        assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
        let current = client.harness_convergence_progress(&group_id).unwrap();
        assert_eq!(current.confirmation_replay_completed_rows, 512);
        assert!(current.pending_work.scheduled_convergence_groups > 0);
        let mut without_replay_witness = current.clone();
        without_replay_witness.confirmation_replay_completed_rows = 0;
        assert!(
            convergence_drain_progress_key(&initial)
                == convergence_drain_progress_key(&without_replay_witness),
            "only the confirmation replay witness explains these eight productive rounds"
        );
        ensure_convergence_drain_progress(
            HARNESS_CONVERGENCE_DRAIN_PASSES,
            true,
            &current,
            &current,
        )
        .expect_err("a truly unchanged runnable replay still cannot spin");
    }

    /// Seven and eight scheduled passes both complete in one harness tick.
    #[tokio::test]
    async fn harness_tick_covers_seven_and_eight_pass_boundaries() {
        for passes in [
            HARNESS_CONVERGENCE_DRAIN_PASSES - 1,
            HARNESS_CONVERGENCE_DRAIN_PASSES,
        ] {
            let mut client =
                scripted_client(ScriptedConvergenceDrain::retained_history(passes, passes));

            let outcomes = client.tick().await;

            assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
            let script = client.scripted_convergence_drain.as_ref().unwrap();
            assert_eq!(script.attempted_passes, passes);
            assert_eq!(script.remaining_passes, 0);
            assert_eq!(script.remaining_retained_messages, 0);
            assert!(!script.scheduled);
        }
    }

    /// A 384-message, twelve-round drain continues on a second harness tick.
    #[tokio::test]
    async fn harness_tick_continues_large_retained_history_after_eight_passes() {
        let mut client = scripted_client(ScriptedConvergenceDrain::retained_history(384, 12));

        let first = client.tick().await;

        assert!(first.iter().all(Result::is_ok), "{first:?}");
        let script = client.scripted_convergence_drain.as_ref().unwrap();
        assert_eq!(script.attempted_passes, HARNESS_CONVERGENCE_DRAIN_PASSES);
        assert_eq!(script.remaining_passes, 4);
        assert_eq!(script.remaining_retained_messages, 128);
        assert!(script.scheduled);

        let second = client.tick().await;

        assert!(second.iter().all(Result::is_ok), "{second:?}");
        let script = client.scripted_convergence_drain.as_ref().unwrap();
        assert_eq!(script.attempted_passes, 12);
        assert_eq!(script.remaining_passes, 0);
        assert_eq!(script.remaining_retained_messages, 0);
        assert!(!script.scheduled);
    }

    /// The same tick path retains a typed failure for an unchanged re-arm loop.
    #[tokio::test]
    async fn harness_tick_rejects_a_true_scheduler_spin() {
        let mut client = scripted_client(ScriptedConvergenceDrain::stalled());

        let outcomes = client.tick().await;

        assert!(matches!(
            outcomes.as_slice(),
            [Err(EngineError::Backend(message))]
                if message.contains("without structural progress")
        ));
        assert_eq!(
            client
                .scripted_convergence_drain
                .as_ref()
                .unwrap()
                .attempted_passes,
            HARNESS_CONVERGENCE_DRAIN_PASSES
        );
    }

    /// A real convergence error is not replaced by the slice guard.
    #[tokio::test]
    async fn harness_tick_preserves_underlying_convergence_error() {
        let mut client = scripted_client(ScriptedConvergenceDrain::failing(8));

        let outcomes = client.tick().await;

        assert!(matches!(
            outcomes.as_slice(),
            [Err(EngineError::Backend(message))]
                if message == "scripted underlying convergence failure"
        ));
    }

    /// An unavailable diagnostic snapshot does not synthesize a tick failure.
    #[tokio::test]
    async fn harness_tick_skips_an_unavailable_progress_assessment() {
        for failed_capture in [1, 2] {
            let script = ScriptedConvergenceDrain::retained_history(384, 12)
                .with_progress_failure(failed_capture);
            let mut client = scripted_client(script);

            let outcomes = client.tick().await;

            assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
            let script = client.scripted_convergence_drain.as_ref().unwrap();
            assert_eq!(script.attempted_passes, HARNESS_CONVERGENCE_DRAIN_PASSES);
            assert_eq!(script.remaining_passes, 4);
            assert!(script.scheduled);
            assert_eq!(script.progress_captures, failed_capture);
        }
    }

    fn pad32(name: &[u8]) -> Vec<u8> {
        let mut out = vec![0; 32];
        out[..name.len()].copy_from_slice(name);
        out
    }

    #[tokio::test]
    async fn missing_group_preconditions_release_named_reservations() {
        let bus = TransportBus::ordered();
        let mut alice = ClientBuilder::new(pad32(b"alice")).attach(&bus);
        alice.name_next_scenario_input("missing-group-invite");
        alice
            .try_invite(Vec::new())
            .await
            .expect_err("invite without a group is refused");
        alice.name_next_scenario_input("missing-group-profile");
        alice
            .try_update_group_profile(Some("name".into()), None)
            .await
            .expect_err("profile update without a group is refused");
        alice.name_next_scenario_input("missing-group-remove");
        alice
            .try_remove_members(Vec::new())
            .await
            .expect_err("remove without a group is refused");
        alice.name_next_scenario_input("missing-group-self-update");
        alice
            .try_self_update()
            .await
            .expect_err("self-update without a group is refused");
        alice.name_next_scenario_input("missing-group-admin");
        alice
            .update_admin_policy(Vec::new())
            .await
            .expect_err("admin policy without a group is refused");
        alice.name_next_scenario_input("missing-group-send");
        alice
            .try_send_app(b"no-group".to_vec())
            .await
            .expect_err("application send without a group is refused");
        alice.name_next_scenario_input("post-missing-group");
    }

    #[tokio::test]
    async fn successful_create_forms_and_invite_refusal_preserve_action_ids() {
        let refuse = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let bus = TransportBus::ordered();
        let mut alice = ClientBuilder::new(pad32(b"alice"))
            .protocol_profile(ProtocolProfile::Current)
            .welcome_wrap_refusal(refuse.clone())
            .attach(&bus);
        let mut bob = ClientBuilder::new(pad32(b"bob"))
            .protocol_profile(ProtocolProfile::Current)
            .attach(&bus);
        let bob_kp = bob.fresh_key_package().await;
        alice.name_next_scenario_input("refused-create");
        alice
            .try_create_group_with_admins_maybe_pending("room", vec![bob_kp], vec![], vec![])
            .await
            .expect_err("Welcome wrap refusal must surface");
        assert!(alice.default_group.is_none());
        assert!(alice.pending_publication_artifacts.is_empty());
        refuse.store(false, std::sync::atomic::Ordering::SeqCst);
        let mut carol = ClientBuilder::new(pad32(b"carol"))
            .protocol_profile(ProtocolProfile::Current)
            .attach(&bus);
        let carol_kp = carol.fresh_key_package().await;
        alice.name_next_scenario_input("recovered-create");
        let (group_id, pending) = alice
            .try_create_group_with_admins_maybe_pending("room-2", vec![carol_kp], vec![], vec![])
            .await
            .expect("later create succeeds");
        assert!(pending.is_none(), "current founding create has no pending");
        assert_eq!(alice.default_group.as_ref(), Some(&group_id));

        let mut dave = ClientBuilder::new(pad32(b"dave"))
            .protocol_profile(ProtocolProfile::Current)
            .attach(&bus);
        let dave_kp = dave.fresh_key_package().await;
        refuse.store(true, std::sync::atomic::Ordering::SeqCst);
        alice.name_next_scenario_input("refused-invite");
        alice
            .try_invite(vec![dave_kp])
            .await
            .expect_err("invite Welcome wrap refusal is typed");

        let unknown = MemberId::new(vec![0x11; 32]);
        alice.name_next_scenario_input("refused-remove");
        alice
            .try_remove_members(vec![unknown.clone()])
            .await
            .expect_err("unknown-member remove is a typed refusal");
        alice.name_next_scenario_input("profile-after-remove");
        let profile = alice
            .try_update_group_profile(Some("renamed".into()), None)
            .await
            .expect("named profile update succeeds after refused remove");
        alice.confirm(profile).await;

        alice.name_next_scenario_input("refused-admin");
        alice
            .update_admin_policy(vec![unknown])
            .await
            .expect_err("admin policy naming a non-member is a typed refusal");
        alice.name_next_scenario_input("self-update-after-admin");
        let self_update = alice
            .try_self_update()
            .await
            .expect("named self-update succeeds after refused admin policy");
        alice.confirm(self_update).await;

        let ids = alice
            .scenario_input_ledger()
            .into_iter()
            .map(|entry| entry.scenario_id)
            .collect::<Vec<_>>();
        assert!(
            !ids.iter()
                .any(|id| id == "refused-remove" || id == "refused-admin"),
            "refused mutations must not overwrite later action ids"
        );
        for expected in ["profile-after-remove", "self-update-after-admin"] {
            assert!(
                ids.iter().any(|id| id == expected),
                "later named success must keep action id {expected}: {ids:?}"
            );
        }
    }

    fn native_group(client: &HarnessClient) -> openmls::group::MlsGroup {
        openmls::group::MlsGroup::load(
            client.storage().mls_storage(),
            &openmls::group::GroupId::from_slice(client.group_id().as_slice()),
        )
        .unwrap()
        .unwrap()
    }

    async fn auto_recovery_fixture() -> (
        TransportBus,
        HarnessClient,
        HarnessClient,
        PendingStateRef,
        MessageId,
    ) {
        use cgka_traits::group_recovery::{
            GroupMemberRecovery, GroupRecoveryBody, GroupRecoveryMessage,
        };

        let bus = TransportBus::ordered();
        let mut coordinator = ClientBuilder::new(b"auto-recovery-coordinator".to_vec())
            .protocol_profile(ProtocolProfile::Current)
            .storage_mode(HarnessStorageMode::InMemorySqlite)
            .attach(&bus);
        let mut target = ClientBuilder::new(b"auto-recovery-target".to_vec())
            .protocol_profile(ProtocolProfile::Current)
            .storage_mode(HarnessStorageMode::InMemorySqlite)
            .attach(&bus);
        let kp = target.fresh_key_package().await;
        let (group_id, pending) = coordinator
            .create_group_with_admins_maybe_pending("auto recovery", vec![kp], vec![], vec![])
            .await;
        assert!(pending.is_none());
        bus.deliver_all();
        assert!(target.tick_ingest_only().await.iter().all(Result::is_ok));
        for (_, welcome) in coordinator.engine().outstanding_sent_welcomes().unwrap() {
            coordinator
                .engine()
                .mark_sent_welcome_delivered(&welcome.id)
                .unwrap();
        }
        let source = coordinator
            .engine()
            .group_recovery_source(
                &group_id,
                &target.member_id(),
                &target.engine().own_recovery_key_hash(&group_id).unwrap(),
            )
            .unwrap();
        // Model the durable halt that authorizes the target's recovery grant;
        // the staged evolution and its resumed publication remain real MLS.
        let mut halted = target.storage().get_group(&group_id).unwrap();
        halted.unrecoverable = true;
        target.storage().put_group(&halted).unwrap();
        target.restart();
        let key_package = target.fresh_key_package().await;
        let grant = GroupRecoveryMessage {
            group_id: group_id.clone(),
            request_id: [19; 32],
            expires_at: u64::MAX,
            body: GroupRecoveryBody::Grant {
                source: source.clone(),
                key_package: key_package.clone(),
                device_signature: Vec::new(),
            },
        };
        let signature = target
            .engine()
            .sign_group_recovery(&group_id, &coordinator.member_id(), &grant)
            .unwrap();
        let SendResult::GroupEvolution { welcomes, .. } = coordinator
            .engine_mut()
            .send(SendIntent::RecoverMembers {
                group_id,
                members: vec![GroupMemberRecovery {
                    member: target.member_id(),
                    source,
                    key_package,
                    request_id: grant.request_id,
                    expires_at: grant.expires_at,
                    device_signature: signature,
                }],
            })
            .unwrap()
        else {
            panic!("recovery must stage a real MLS evolution");
        };
        assert_eq!(welcomes.len(), 1);
        let local_id = welcomes[0].local_id.clone();
        coordinator.restart();
        assert!(native_group(&coordinator).pending_commit().is_some());
        assert!(
            coordinator
                .engine()
                .outstanding_sent_welcomes()
                .unwrap()
                .is_empty()
        );
        coordinator.drain_auto_publish().await;
        let pending = coordinator.pending_publication_refs();
        assert_eq!(pending.len(), 1);
        let welcomes = &coordinator.pending_publication_artifacts[&pending[0]].deferred_welcomes;
        assert_eq!(welcomes.len(), 1);
        let welcome_id = welcomes[0].id.clone();
        assert_ne!(welcome_id, local_id);
        (bus, coordinator, target, pending[0], welcome_id)
    }

    #[tokio::test]
    async fn auto_recovery_waits_for_ack() {
        let (bus, mut coordinator, mut target, pending, welcome_id) = auto_recovery_fixture().await;
        let source_epoch = native_group(&coordinator).epoch();
        assert!(
            bus.queued_messages()
                .iter()
                .all(|message| message.id != welcome_id),
            "staged recovery Welcome must remain inaccessible until commit acknowledgement"
        );
        assert_eq!(native_group(&target).epoch(), source_epoch);
        // A failed acknowledgement must not release the staged artifact.
        let invalid = PendingStateRef::new(pending.as_u64() + 1);
        assert!(coordinator.try_confirm(invalid).await.is_err());
        assert!(
            bus.queued_messages()
                .iter()
                .all(|message| message.id != welcome_id)
        );
        coordinator.confirm(pending).await;
        let committed = native_group(&coordinator);
        assert_eq!(committed.epoch().as_u64(), source_epoch.as_u64() + 1);
        assert_eq!(
            bus.queued_messages()
                .iter()
                .filter(|message| message.id == welcome_id)
                .count(),
            1
        );
        assert!(coordinator.try_confirm(pending).await.is_err());
        coordinator.drain_auto_publish().await;
        assert_eq!(
            bus.queued_messages()
                .iter()
                .filter(|message| message.id == welcome_id)
                .count(),
            1
        );
        bus.deliver_all();
        target.tick_ingest_only().await;
        let repaired = native_group(&target);
        assert!(repaired.is_active());
        assert_eq!(repaired.epoch(), committed.epoch());
        assert_eq!(
            repaired.epoch_authenticator().as_slice(),
            committed.epoch_authenticator().as_slice()
        );
        assert!(
            !target
                .storage()
                .get_group(&target.group_id())
                .unwrap()
                .unrecoverable
        );
    }

    #[tokio::test]
    async fn auto_recovery_rollback_hides() {
        let (bus, mut coordinator, mut target, pending, welcome_id) = auto_recovery_fixture().await;
        let source_epoch = native_group(&coordinator).epoch();
        assert!(
            bus.queued_messages()
                .iter()
                .all(|message| message.id != welcome_id),
            "rollback must never have a recipient-visible staged recovery Welcome"
        );
        coordinator.fail(pending).await;
        assert_eq!(native_group(&coordinator).epoch(), source_epoch);
        assert!(native_group(&coordinator).pending_commit().is_none());
        coordinator.restart();
        coordinator.drain_auto_publish().await;
        bus.deliver_all();
        assert!(bus.mailbox_snapshot(target.bus_id).is_empty());
        assert!(target.tick_ingest_only().await.is_empty());
        assert_eq!(native_group(&target).epoch(), source_epoch);
        assert!(
            coordinator
                .engine()
                .stored_sent_welcome(&welcome_id)
                .is_err()
        );
    }

    /// Wraps a scripted drain in a real `HarnessClient` tick surface.
    fn scripted_client(script: ScriptedConvergenceDrain) -> HarnessClient {
        let bus = TransportBus::ordered();
        let mut client = ClientBuilder::new(b"scripted-drain-client".to_vec()).attach(&bus);
        client.scripted_convergence_drain = Some(script);
        client
    }

    /// Builds a privacy-safe structural state for drain-boundary tests.
    fn structural_progress(pass_generation: u64) -> ConformanceStructuralProgressSnapshot {
        ConformanceStructuralProgressSnapshot {
            current_epoch: pass_generation,
            current_monotonic_ms: HARNESS_CONVERGENCE_SETTLED_AT_MS,
            lifecycle: GroupLifecycleState::Stable,
            pending_work: ConformancePendingWorkSnapshot::default(),
            deferred_peel_completed_context_attempts: 0,
            confirmation_replay_completed_rows: 0,
            pass_generation: Some(pass_generation),
            pass_phase: Some(ConvergencePassPhase::Resolving),
            earliest_next_wake_monotonic_ms: None,
            runnable_work: 1,
            terminal_unrecoverable: false,
        }
    }
}

pub struct ClientBuilder {
    identity: Vec<u8>,
    signer: nostr::prelude::Keys,
    registry: FeatureRegistry,
    protocol_profile: ProtocolProfile,
    storage_mode: HarnessStorageMode,
    storage_options: SqliteStorageOptions,
    explicit_file_storage: Option<ExplicitFileStorage>,
    convergence_clock: Option<Arc<dyn ConvergenceClock>>,
    disable_app_witnesses_for_tests: bool,
    replay_probe_budget_override: Option<u64>,
    deferred_peel_limits_override: Option<(usize, usize, usize)>,
    account_devices_supported: bool,
    device_roster_supported: bool,
    reinit_supported: bool,
    welcome_wrap_key_supported: bool,
    account_identity_proof_v3_supported: bool,
    ciphersuite: Option<Ciphersuite>,
    supported_ciphersuites: Option<Vec<Ciphersuite>>,
    #[cfg(test)]
    welcome_wrap_refusal: Option<Arc<AtomicBool>>,
}

pub(crate) enum HarnessPublicationError {
    AlreadyExposed { recipient_exposures: usize },
    Engine(EngineError),
}

impl From<EngineError> for HarnessPublicationError {
    fn from(error: EngineError) -> Self {
        Self::Engine(error)
    }
}

impl HarnessPublicationError {
    fn into_engine_error(self) -> EngineError {
        match self {
            Self::AlreadyExposed {
                recipient_exposures,
            } => EngineError::Other(format!(
                "cannot report definite publication failure after {recipient_exposures} matching artifact(s) reached a recipient mailbox"
            )),
            Self::Engine(error) => error,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HarnessStorageMode {
    InMemorySqlite,
    TempFileBackedSqlite,
}

impl HarnessStorageMode {
    pub fn from_env() -> Self {
        match std::env::var(STORAGE_MODE_ENV) {
            Ok(value) => Self::parse(&value).unwrap_or_else(|err| panic!("{err}")),
            Err(_) => Self::InMemorySqlite,
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "file" | "file-backed" | "tempfile" => Ok(Self::TempFileBackedSqlite),
            "memory" | "in-memory" | "sqlite-memory" => Ok(Self::InMemorySqlite),
            _ => Err(format!(
                "{STORAGE_MODE_ENV} and --storage must be one of memory, in-memory, sqlite-memory, file, file-backed, or tempfile; got {value:?}"
            )),
        }
    }

    pub fn report_label(self) -> &'static str {
        match self {
            Self::InMemorySqlite => "in-memory-sqlite",
            Self::TempFileBackedSqlite => "encrypted-file-sqlite",
        }
    }
}

struct ExplicitFileStorage {
    path: PathBuf,
    key: SqlCipherKey,
    options: SqliteStorageOptions,
}

enum HarnessStorageBacking {
    InMemory,
    FileBacked {
        _storage_dir: Option<tempfile::TempDir>,
        path: PathBuf,
        key: SqlCipherKey,
        options: SqliteStorageOptions,
    },
}

impl HarnessStorageBacking {
    fn from_mode(mode: HarnessStorageMode, options: SqliteStorageOptions) -> Result<Self, String> {
        match mode {
            HarnessStorageMode::InMemorySqlite => Ok(Self::InMemory),
            HarnessStorageMode::TempFileBackedSqlite => {
                let storage_dir = tempfile::tempdir().map_err(|err| err.to_string())?;
                let path = storage_dir.path().join("client.sqlite3");
                let key = SqlCipherKey::raw(TEMP_FILE_KEY);
                Ok(Self::FileBacked {
                    _storage_dir: Some(storage_dir),
                    path,
                    key,
                    options,
                })
            }
        }
    }

    fn from_explicit(explicit: ExplicitFileStorage) -> Self {
        Self::FileBacked {
            _storage_dir: None,
            path: explicit.path,
            key: explicit.key,
            options: explicit.options,
        }
    }

    fn open(&self) -> Result<SqliteAccountStorage, String> {
        match self {
            // Proptests open thousands of these unencrypted databases. Copy
            // the migrated schema instead of replaying every migration, and
            // skip SQLCipher's per-allocation mlock and wipe: there is no key
            // material to protect.
            Self::InMemory => {
                SqliteAccountStorage::in_memory_for_test().map_err(|err| err.to_string())
            }
            Self::FileBacked {
                path, key, options, ..
            } => SqliteAccountStorage::open_encrypted_with_options(path, key, options.clone())
                .map_err(|err| err.to_string()),
        }
    }

    fn is_file_backed(&self) -> bool {
        matches!(self, Self::FileBacked { .. })
    }

    fn database_path(&self) -> Option<&Path> {
        match self {
            Self::InMemory => None,
            Self::FileBacked { path, .. } => Some(path),
        }
    }
}

impl ClientBuilder {
    pub fn new(identity: impl Into<Vec<u8>>) -> Self {
        let seed = identity.into();
        let signer = deterministic_nostr_keys(&seed);
        let identity = signer.public_key().to_bytes().to_vec();
        register_logical_identity(&seed, &identity);
        Self {
            identity,
            signer,
            registry: FeatureRegistry::new(),
            protocol_profile: ProtocolProfile::Legacy,
            storage_mode: HarnessStorageMode::from_env(),
            storage_options: SqliteStorageOptions::default(),
            explicit_file_storage: None,
            convergence_clock: None,
            disable_app_witnesses_for_tests: false,
            replay_probe_budget_override: None,
            deferred_peel_limits_override: None,
            account_devices_supported: false,
            device_roster_supported: false,
            reinit_supported: false,
            welcome_wrap_key_supported: false,
            account_identity_proof_v3_supported: false,
            ciphersuite: None,
            supported_ciphersuites: None,
            #[cfg(test)]
            welcome_wrap_refusal: None,
        }
    }

    pub fn registry(mut self, r: FeatureRegistry) -> Self {
        self.registry = r;
        self
    }

    pub fn storage_mode(mut self, mode: HarnessStorageMode) -> Self {
        self.storage_mode = mode;
        self.explicit_file_storage = None;
        self
    }

    pub fn storage_options(mut self, options: SqliteStorageOptions) -> Self {
        self.storage_options = options;
        self
    }

    pub fn file_backed_storage(
        mut self,
        path: impl Into<PathBuf>,
        key: SqlCipherKey,
        options: SqliteStorageOptions,
    ) -> Self {
        self.storage_mode = HarnessStorageMode::TempFileBackedSqlite;
        self.explicit_file_storage = Some(ExplicitFileStorage {
            path: path.into(),
            key,
            options,
        });
        self
    }

    pub fn protocol_profile(mut self, profile: ProtocolProfile) -> Self {
        self.protocol_profile = profile;
        self
    }

    pub fn convergence_clock(mut self, clock: Arc<dyn ConvergenceClock>) -> Self {
        self.convergence_clock = Some(clock);
        self
    }

    /// Advertise `marmot.group.account-devices.v1` (0x800d). Clients start
    /// without it, so scenarios can model devices on either side of an
    /// upgrade.
    pub fn account_devices_supported(mut self, supported: bool) -> Self {
        self.account_devices_supported = supported;
        self
    }

    /// Advertise `marmot.account.device-roster.v1` (`0x800e`).
    pub fn device_roster_supported(mut self, supported: bool) -> Self {
        self.device_roster_supported = supported;
        self
    }

    /// Advertise `marmot.group.reinit.v1` (`0x8010`).
    pub fn reinit_supported(mut self, supported: bool) -> Self {
        self.reinit_supported = supported;
        self
    }

    /// Advertise `marmot.transport.nostr.welcome-wrap-key.v1` (`0x8014`).
    pub fn welcome_wrap_key_supported(mut self, supported: bool) -> Self {
        self.welcome_wrap_key_supported = supported;
        self
    }

    /// Wire a deterministic hybrid `0x8011` (`account-identity-proof-v3`) signer
    /// for this client's KeyPackages and leaves.
    pub fn account_identity_proof_v3_supported(mut self, supported: bool) -> Self {
        self.account_identity_proof_v3_supported = supported;
        self
    }

    /// Select the primary/default MLS ciphersuite passed to `EngineBuilder`.
    pub fn ciphersuite(mut self, cs: Ciphersuite) -> Self {
        self.ciphersuite = Some(cs);
        self
    }

    /// Override the supported MLS ciphersuite list passed to `EngineBuilder`.
    pub fn supported_ciphersuites(mut self, suites: Vec<Ciphersuite>) -> Self {
        self.supported_ciphersuites = Some(suites);
        self
    }

    /// Configure the native post-quantum `Current` profile defaults:
    /// primary `0x0020`, supported `[0x0001, 0x0020]`, `0x8010` ReInit,
    /// `0x8014` Welcome wrap key, and hybrid `0x8011` account-identity proofs.
    pub fn current_pq_defaults(self) -> Self {
        self.protocol_profile(ProtocolProfile::Current)
            .ciphersuite(POST_QUANTUM_CIPHERSUITE)
            .supported_ciphersuites(vec![
                cgka_engine::DEFAULT_CIPHERSUITE,
                POST_QUANTUM_CIPHERSUITE,
            ])
            .reinit_supported(true)
            .welcome_wrap_key_supported(true)
            .account_identity_proof_v3_supported(true)
    }

    #[cfg(feature = "test-policy-overrides")]
    pub fn without_app_witnesses_for_tests(mut self) -> Self {
        self.disable_app_witnesses_for_tests = true;
        self
    }

    #[cfg(feature = "test-policy-overrides")]
    pub fn replay_probe_budget_for_tests(mut self, limit: Option<u64>) -> Self {
        self.replay_probe_budget_override = limit;
        self
    }

    #[cfg(feature = "test-policy-overrides")]
    pub fn deferred_peel_limits_for_tests(
        mut self,
        rows_per_group: usize,
        bytes_per_group: usize,
        bytes_per_account: usize,
    ) -> Self {
        self.deferred_peel_limits_override =
            Some((rows_per_group, bytes_per_group, bytes_per_account));
        self
    }

    /// Test-only Welcome wrap refusal. The flag is per-instance and can be
    /// cleared after a refused create so the same client can create again.
    #[cfg(test)]
    pub(crate) fn welcome_wrap_refusal(mut self, refuse: Arc<AtomicBool>) -> Self {
        self.welcome_wrap_refusal = Some(refuse);
        self
    }

    pub fn attach(self, bus: &TransportBus) -> HarnessClient {
        let storage_backing = match self.explicit_file_storage {
            Some(explicit) => HarnessStorageBacking::from_explicit(explicit),
            None => HarnessStorageBacking::from_mode(self.storage_mode, self.storage_options)
                .expect("storage backing opens"),
        };
        let storage = storage_backing.open().expect("storage opens");
        let audit_capture = AuditCapture::default();
        let engine = build_harness_engine(
            &storage,
            &self.identity,
            &self.signer,
            &self.registry,
            self.protocol_profile,
            &audit_capture,
            HarnessEngineOptions {
                convergence_clock: self.convergence_clock.as_ref(),
                disable_app_witnesses_for_tests: self.disable_app_witnesses_for_tests,
                replay_probe_budget_override: self.replay_probe_budget_override,
                deferred_peel_limits_override: self.deferred_peel_limits_override,
                account_devices_supported: self.account_devices_supported,
                device_roster_supported: self.device_roster_supported,
                reinit_supported: self.reinit_supported,
                welcome_wrap_key_supported: self.welcome_wrap_key_supported,
                account_identity_proof_v3_supported: self.account_identity_proof_v3_supported,
                ciphersuite: self.ciphersuite,
                supported_ciphersuites: self.supported_ciphersuites.as_deref(),
            },
        );
        let bus_id = bus.attach(MemberId::new(self.identity.clone()));
        bus.capture_outbound_for(bus_id);
        HarnessClient {
            engine: Some(engine),
            bus_id,
            bus: bus.clone(),
            storage: Some(storage),
            storage_backing,
            identity: self.identity,
            signer: self.signer,
            registry: self.registry,
            protocol_profile: self.protocol_profile,
            convergence_clock: self.convergence_clock,
            disable_app_witnesses_for_tests: self.disable_app_witnesses_for_tests,
            replay_probe_budget_override: self.replay_probe_budget_override,
            deferred_peel_limits_override: self.deferred_peel_limits_override,
            account_devices_supported: self.account_devices_supported,
            device_roster_supported: self.device_roster_supported,
            reinit_supported: self.reinit_supported,
            welcome_wrap_key_supported: self.welcome_wrap_key_supported,
            account_identity_proof_v3_supported: self.account_identity_proof_v3_supported,
            ciphersuite: self.ciphersuite,
            supported_ciphersuites: self.supported_ciphersuites,
            completed_replay_probe_count: 0,
            completed_engine_metrics: EngineMetricsSnapshot::default(),
            virtual_time_tick_enabled: false,
            pending_events: Vec::new(),
            default_group: None,
            app_event_counter: 0,
            scenario_input_counter: 0,
            next_scenario_input_id: None,
            scenario_input_tracker: ScenarioInputTracker::default(),
            pending_scenario_inputs: HashMap::new(),
            pending_publication_artifacts: HashMap::new(),
            pending_confirmation_artifacts: HashMap::new(),
            regenerated_queued_intents: HashMap::new(),
            audit_capture,
            convergence_checkpoints: HashMap::new(),
            #[cfg(test)]
            scripted_convergence_drain: None,
            #[cfg(test)]
            welcome_wrap_refusal: self.welcome_wrap_refusal,
        }
    }
}

/// Build an engine wired the way every harness client needs it, including the
/// [`CapturingRecorder`] that retains forensic events. `attach` and `restart`
/// both go through here so a rebuilt engine keeps recording into the same shared
/// buffer — otherwise a restart would silently drop captured decisions.
struct HarnessEngineOptions<'a> {
    convergence_clock: Option<&'a Arc<dyn ConvergenceClock>>,
    disable_app_witnesses_for_tests: bool,
    replay_probe_budget_override: Option<u64>,
    deferred_peel_limits_override: Option<(usize, usize, usize)>,
    account_devices_supported: bool,
    device_roster_supported: bool,
    reinit_supported: bool,
    welcome_wrap_key_supported: bool,
    account_identity_proof_v3_supported: bool,
    ciphersuite: Option<Ciphersuite>,
    supported_ciphersuites: Option<&'a [Ciphersuite]>,
}

fn build_harness_engine(
    storage: &SqliteAccountStorage,
    identity: &[u8],
    signer: &nostr::prelude::Keys,
    registry: &FeatureRegistry,
    protocol_profile: ProtocolProfile,
    audit_capture: &AuditCapture,
    options: HarnessEngineOptions<'_>,
) -> Engine<SqliteAccountStorage> {
    // The engine's legacy compatibility switch is deliberately debug-only.
    // A release-built harness must fail loudly instead of claiming it ran a
    // legacy profile while silently exercising current compatibility rules.
    #[cfg(not(debug_assertions))]
    assert_ne!(
        protocol_profile,
        ProtocolProfile::Legacy,
        "the legacy harness protocol profile is unavailable in release builds"
    );
    let entropy = Arc::new(cgka_traits::OsEntropy);
    let clock = Arc::new(cgka_traits::SystemWallClock);
    let peeler: Box<dyn TransportPeeler> =
        Box::new(NostrMlsPeeler::new(entropy.clone(), clock.clone()));
    let mut builder = EngineBuilder::new(storage.clone())
        .identity(identity.to_vec())
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
            keys: signer.clone(),
        }))
        .protocol_profile(protocol_profile)
        .feature_registry(registry.clone())
        .supported_app_components(harness_supported_app_components(
            options.account_devices_supported,
            options.device_roster_supported,
            options.reinit_supported,
            options.welcome_wrap_key_supported,
        ))
        .peeler(peeler)
        .maintenance_sources(clock, entropy)
        .recorder(Box::new(CapturingRecorder::new(audit_capture.clone())));
    if options.account_identity_proof_v3_supported {
        builder = builder.account_identity_proof_v3_signer(Arc::new(
            NostrAccountIdentityProofV3Signer::from_keys(signer),
        ));
    }
    if let Some(ciphersuite) = options.ciphersuite {
        builder = builder.ciphersuite(ciphersuite);
    }
    if let Some(suites) = options.supported_ciphersuites {
        builder = builder.supported_ciphersuites(suites.iter().copied());
    }
    #[cfg(debug_assertions)]
    if protocol_profile == ProtocolProfile::Legacy {
        builder = builder.legacy_compatibility_profile();
    }
    if let Some(clock) = options.convergence_clock {
        builder = builder.convergence_clock(clock.clone());
    }
    #[cfg(feature = "test-policy-overrides")]
    if options.disable_app_witnesses_for_tests {
        builder = builder.without_app_witnesses_for_tests();
    }
    #[cfg(feature = "test-policy-overrides")]
    if options.replay_probe_budget_override.is_some() {
        builder = builder.replay_probe_budget_for_tests(options.replay_probe_budget_override);
    }
    #[cfg(feature = "test-policy-overrides")]
    if let Some((rows_per_group, bytes_per_group, bytes_per_account)) =
        options.deferred_peel_limits_override
    {
        builder = builder.deferred_peel_limits_for_tests(
            rows_per_group,
            bytes_per_group,
            bytes_per_account,
        );
    }
    #[cfg(not(feature = "test-policy-overrides"))]
    let _ = (
        options.disable_app_witnesses_for_tests,
        options.replay_probe_budget_override,
        options.deferred_peel_limits_override,
    );
    builder.build().expect("engine builds")
}

fn deterministic_nostr_keys(seed: &[u8]) -> nostr::prelude::Keys {
    let mut counter = 0_u64;
    loop {
        let mut hasher = Sha256::new();
        hasher.update(b"marmot-cgka-conformance-nostr-key-v1");
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        let secret = hasher.finalize();
        if let Ok(keys) = nostr::prelude::Keys::parse(&hex::encode(secret)) {
            return keys;
        }
        counter = counter
            .checked_add(1)
            .expect("deterministic Nostr key search exhausted");
    }
}

fn harness_supported_app_components(
    account_devices_supported: bool,
    device_roster_supported: bool,
    reinit_supported: bool,
    welcome_wrap_key_supported: bool,
) -> Vec<u16> {
    let mut components = default_group_components();
    components.insert(NOSTR_ROUTING_COMPONENT_ID);
    if account_devices_supported {
        components.insert(ACCOUNT_DEVICES_COMPONENT_ID);
    }
    if device_roster_supported {
        components.insert(DEVICE_ROSTER_COMPONENT_ID);
    }
    if reinit_supported {
        components.insert(GROUP_REINIT_COMPONENT_ID);
    }
    if welcome_wrap_key_supported {
        components.insert(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID);
    }
    components.into_iter().collect()
}

fn harness_nostr_routing_component(creator_identity: &[u8], name: &str) -> AppComponentData {
    let routing = NostrRoutingV1::new(
        deterministic_nostr_group_id(creator_identity, name),
        vec!["wss://group.example".to_owned()],
    )
    .expect("harness Nostr routing is valid");
    AppComponentData {
        component_id: NOSTR_ROUTING_COMPONENT_ID,
        data: encode_nostr_routing_v1(&routing).expect("harness Nostr routing encodes"),
    }
}

fn deterministic_nostr_group_id(creator_identity: &[u8], name: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot-cgka-conformance-nostr-group-id-v1");
    hasher.update(creator_identity);
    hasher.update(name.as_bytes());
    hasher.finalize().into()
}

fn key_package_with_harness_source(key_package: KeyPackage) -> KeyPackage {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot-cgka-conformance-key-package-event-id-v1");
    hasher.update(key_package.bytes());
    let protocol_profile = key_package.protocol_profile;
    KeyPackage::with_source_event_id(
        key_package.bytes().to_vec(),
        MessageId::new(hasher.finalize().to_vec()),
    )
    .with_protocol_profile(protocol_profile)
}

/// Stable variant name for unexpected-result errors. Debug-formatting a
/// [`SendResult`] would embed transport payload bytes in the error string.
fn send_result_kind(res: &SendResult) -> &'static str {
    match res {
        SendResult::NoChange { .. } => "NoChange",
        SendResult::DisbandRequested { .. } => "DisbandRequested",
        SendResult::LeaveRequested { .. } => "LeaveRequested",
        SendResult::ApplicationMessage { .. } => "ApplicationMessage",
        SendResult::Queued { .. } => "Queued",
        SendResult::Proposal { .. } => "Proposal",
        SendResult::GroupEvolution { .. } => "GroupEvolution",
        SendResult::GroupCreated { .. } => "GroupCreated",
        SendResult::FoundingGroupCreated { .. } => "FoundingGroupCreated",
    }
}

#[derive(Clone)]
struct NostrAccountIdentityProofSigner {
    keys: nostr::prelude::Keys,
}

impl AccountIdentityProofSigner for NostrAccountIdentityProofSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        if self.keys.public_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("request account identity does not match harness Nostr key".into());
        }
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

#[derive(Clone)]
struct NostrAccountIdentityProofV3Signer {
    keys: nostr::prelude::Keys,
    pq: MlDsa44ProofKeyPair,
}

impl NostrAccountIdentityProofV3Signer {
    fn from_keys(keys: &nostr::prelude::Keys) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"marmot-cgka-conformance-mldsa44-v1");
        hasher.update(keys.secret_key().as_secret_bytes());
        let seed: [u8; 32] = hasher.finalize().into();
        Self {
            keys: keys.clone(),
            pq: MlDsa44ProofKeyPair::from_seed(seed),
        }
    }
}

impl AccountIdentityProofV3Signer for NostrAccountIdentityProofV3Signer {
    fn pq_public_key(&self) -> [u8; ML_DSA_44_PUBLIC_KEY_LEN] {
        self.pq.public_key()
    }

    fn sign_classical_v3_proof(
        &self,
        request: &AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        if self.keys.public_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("request account identity does not match harness Nostr key".into());
        }
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }

    fn sign_pq_v3_proof(&self, tbs: &[u8]) -> Result<[u8; ML_DSA_44_SIGNATURE_LEN], String> {
        self.pq.sign_hedged(tbs, &cgka_traits::OsEntropy)
    }
}

pub(crate) fn logical_label_for_member_id(bytes: &[u8]) -> Option<String> {
    logical_identity_labels()
        .lock()
        .expect("logical identity label registry lock")
        .get(bytes)
        .cloned()
}

fn register_logical_identity(seed: &[u8], identity: &[u8]) {
    let Some(label) = logical_label_from_seed(seed) else {
        return;
    };
    logical_identity_labels()
        .lock()
        .expect("logical identity label registry lock")
        .insert(identity.to_vec(), label);
}

fn logical_identity_labels() -> &'static Mutex<HashMap<Vec<u8>, String>> {
    static LABELS: OnceLock<Mutex<HashMap<Vec<u8>, String>>> = OnceLock::new();
    LABELS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn logical_label_from_seed(seed: &[u8]) -> Option<String> {
    let end = seed
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |i| i + 1);
    if end == 0 {
        return None;
    }
    std::str::from_utf8(&seed[..end])
        .ok()
        .filter(|label| !label.is_empty())
        .map(str::to_owned)
}

impl HarnessClient {
    pub fn select_default_group(&mut self, group_id: GroupId) {
        self.default_group = Some(group_id);
    }
    pub fn engine(&self) -> &Engine<SqliteAccountStorage> {
        self.engine.as_ref().expect("harness engine is available")
    }

    pub fn engine_mut(&mut self) -> &mut Engine<SqliteAccountStorage> {
        self.engine.as_mut().expect("harness engine is available")
    }

    pub fn storage(&self) -> &SqliteAccountStorage {
        self.storage.as_ref().expect("harness storage is available")
    }

    pub fn database_path(&self) -> Option<&Path> {
        self.storage_backing.database_path()
    }

    /// Export the sensitive engine/OpenMLS state needed to replay captured
    /// transport bytes without regenerating MLS messages.
    pub fn export_conformance_replay_checkpoint(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<u8>, EngineError> {
        self.storage()
            .export_conformance_replay_snapshot(group_id)
            .map_err(EngineError::Storage)
    }

    /// Restore a sensitive replay checkpoint and rebuild the engine over it.
    pub fn restore_conformance_replay_checkpoint(
        &mut self,
        group_id: &GroupId,
        checkpoint: &[u8],
    ) -> Result<(), EngineError> {
        self.storage()
            .import_conformance_replay_snapshot(group_id, checkpoint)
            .map_err(EngineError::Storage)?;
        self.default_group = Some(group_id.clone());
        self.restart();
        Ok(())
    }

    /// Deliver one exact captured transport object directly to this client.
    pub fn inject_captured_transport(&self, message: TransportMessage) {
        self.bus.inject(self.bus_id, message);
    }

    pub(crate) fn replay_group_id(&self) -> Option<&GroupId> {
        self.default_group.as_ref()
    }

    pub(crate) fn replay_protocol_profile(&self) -> ProtocolProfile {
        self.protocol_profile
    }

    pub(crate) fn replay_uses_virtual_time(&self) -> bool {
        self.virtual_time_tick_enabled
    }

    pub(crate) fn enable_virtual_time_tick(&mut self) {
        self.virtual_time_tick_enabled = true;
    }

    pub(crate) fn pending_publication_for_message(
        &self,
        message_id: &MessageId,
    ) -> Option<PendingStateRef> {
        self.pending_publication_artifacts
            .iter()
            .find_map(|(pending, publication)| {
                publication
                    .message_ids
                    .contains(message_id)
                    .then_some(*pending)
            })
    }

    /// Pending publication handles currently awaiting a transport outcome.
    ///
    /// This is a low-level harness probe for focused engine tests. Portable
    /// scenarios must drive opaque outbound artifacts through
    /// `ConvergenceSubject::poll_outbound` and `acknowledge_outbound` instead.
    pub fn pending_publication_refs(&self) -> Vec<PendingStateRef> {
        let mut pending = self
            .pending_publication_artifacts
            .keys()
            .copied()
            .collect::<Vec<_>>();
        pending.sort_by_key(|pending| pending.as_u64());
        pending
    }

    pub(crate) fn message_confirms_pending(
        &self,
        pending: PendingStateRef,
        message_id: &MessageId,
    ) -> bool {
        self.pending_confirmation_artifacts
            .get(&pending)
            .is_some_and(|message_ids| message_ids.contains(message_id))
    }

    pub(crate) fn regenerated_queued_intent_for_message(
        &self,
        message_id: &MessageId,
    ) -> Option<(GroupId, MessageId)> {
        self.regenerated_queued_intents.get(message_id).cloned()
    }

    pub(crate) fn confirm_regenerated_queued_intent(
        &mut self,
        intent_id: &MessageId,
    ) -> Result<(), EngineError> {
        self.engine_mut().confirm_queued_outbound_intent(intent_id)
    }

    pub(crate) fn retry_regenerated_queued_intent(
        &mut self,
        group_id: &GroupId,
        intent_id: &MessageId,
    ) {
        self.engine_mut()
            .retry_queued_outbound_intent(group_id, intent_id);
    }

    pub(crate) fn forget_regenerated_queued_intent(&mut self, message_id: &MessageId) {
        self.regenerated_queued_intents.remove(message_id);
    }

    pub fn restart(&mut self) {
        self.completed_replay_probe_count = self
            .completed_replay_probe_count
            .saturating_add(self.engine().conformance_replay_probe_count());
        let completed_metrics = self.engine().engine_metrics();
        merge_engine_metrics(&mut self.completed_engine_metrics, &completed_metrics);
        drop(self.engine.take());
        let storage = if self.storage_backing.is_file_backed() {
            drop(self.storage.take());
            self.storage_backing.open().expect("file storage reopens")
        } else {
            self.storage().clone()
        };
        let mut engine = build_harness_engine(
            &storage,
            &self.identity,
            &self.signer,
            &self.registry,
            self.protocol_profile,
            &self.audit_capture,
            HarnessEngineOptions {
                convergence_clock: self.convergence_clock.as_ref(),
                disable_app_witnesses_for_tests: self.disable_app_witnesses_for_tests,
                replay_probe_budget_override: self.replay_probe_budget_override,
                deferred_peel_limits_override: self.deferred_peel_limits_override,
                account_devices_supported: self.account_devices_supported,
                device_roster_supported: self.device_roster_supported,
                reinit_supported: self.reinit_supported,
                welcome_wrap_key_supported: self.welcome_wrap_key_supported,
                account_identity_proof_v3_supported: self.account_identity_proof_v3_supported,
                ciphersuite: self.ciphersuite,
                supported_ciphersuites: self.supported_ciphersuites.as_deref(),
            },
        );
        engine
            .hydrate_all_stored_groups()
            .expect("engine hydrates from storage");
        self.storage = Some(storage);
        self.engine = Some(engine);
        self.pending_events.clear();
    }

    /// Each stored group whose committed roster disagrees with its stored
    /// committed membership (mdk#3273 B), as id-free messages. A client
    /// whose engine is closed reports none.
    pub(crate) fn committed_roster_divergences(&self) -> Result<Vec<String>, crate::SubjectError> {
        use cgka_traits::storage::GroupStorage;
        let (Some(engine), Some(storage)) = (self.engine.as_ref(), self.storage.as_ref()) else {
            return Ok(Vec::new());
        };
        let read_error =
            |error: String| crate::SubjectError::new("committed_roster_oracle_read_failed", error);
        let mut divergences = Vec::new();
        for group in storage
            .list_groups()
            .map_err(|error| read_error(error.to_string()))?
        {
            if let Some(divergence) = engine
                .committed_roster_divergence(&group)
                .map_err(|error| read_error(error.to_string()))?
            {
                divergences.push(divergence);
            }
        }
        Ok(divergences)
    }

    pub fn replay_probe_count(&self) -> u64 {
        self.completed_replay_probe_count
            .saturating_add(self.engine().conformance_replay_probe_count())
    }

    pub fn engine_metrics(&self) -> EngineMetricsSnapshot {
        let mut metrics = self.completed_engine_metrics.clone();
        merge_engine_metrics(&mut metrics, &self.engine().engine_metrics());
        metrics
    }

    /// Change the full-engine replay ceiling without changing durable state.
    /// Clearing the override is the repair step after an intentional
    /// `ReplayBudgetExceeded` campaign result.
    #[cfg(feature = "test-policy-overrides")]
    pub fn set_replay_probe_budget_for_tests(&mut self, limit: Option<u64>) {
        self.replay_probe_budget_override = limit;
        self.engine_mut().set_replay_probe_budget_for_tests(limit);
    }

    #[cfg(feature = "test-policy-overrides")]
    pub fn set_deferred_peel_limits_for_tests(
        &mut self,
        rows_per_group: usize,
        bytes_per_group: usize,
        bytes_per_account: usize,
    ) {
        self.deferred_peel_limits_override =
            Some((rows_per_group, bytes_per_group, bytes_per_account));
        self.engine_mut().set_deferred_peel_limits_for_tests(
            rows_per_group,
            bytes_per_group,
            bytes_per_account,
        );
    }

    /// Freeze the current durable pass at its quiescence boundary. This is a
    /// harness-level restart fault operation; scenarios should not reach into
    /// engine storage to manufacture the boundary themselves.
    pub fn freeze_convergence_pass(&mut self, group_id: &GroupId) {
        let mut pass = self
            .storage()
            .convergence_pass(group_id)
            .expect("load durable convergence pass")
            .expect("durable convergence pass exists");
        pass.phase = ConvergencePassPhase::Frozen;
        pass.cutoff_cause = Some(ConvergenceCutoffCause::Quiescence);
        pass.frozen_at_wall_ms = Some(pass.quiescence_deadline_wall_ms);
        self.storage()
            .put_convergence_pass(&pass)
            .expect("persist frozen convergence pass");
    }

    /// Snapshot group state and separately retain the pass row, which group
    /// epoch snapshots intentionally exclude.
    pub fn checkpoint_convergence(&mut self, group_id: &GroupId, name: &str) {
        let pass = self
            .storage()
            .convergence_pass(group_id)
            .expect("load convergence pass for checkpoint")
            .expect("checkpoint requires a convergence pass");
        self.storage()
            .create_group_snapshot(group_id, name)
            .expect("create convergence group snapshot");
        self.convergence_checkpoints
            .insert(name.to_owned(), (group_id.clone(), pass));
    }

    /// Restore a harness convergence checkpoint, including the pass row omitted
    /// from the group epoch snapshot, then rebuild the engine over the restored
    /// durable state.
    pub fn restore_convergence_checkpoint(&mut self, name: &str) {
        let (group_id, pass) = self
            .convergence_checkpoints
            .get(name)
            .cloned()
            .expect("convergence checkpoint exists");
        self.storage()
            .with_transaction(|storage| {
                storage.rollback_group_to_snapshot(&group_id, name)?;
                storage.put_convergence_pass(&pass)
            })
            .expect("atomically restore convergence checkpoint");
        self.restart();
    }

    pub fn converge_stored_at(
        &mut self,
        group_id: &GroupId,
        now_ms: u64,
    ) -> CanonicalizationResult {
        self.try_converge_stored_at(group_id, now_ms)
            .expect("stored convergence succeeds")
    }

    pub fn try_converge_stored_at(
        &mut self,
        group_id: &GroupId,
        now_ms: u64,
    ) -> Result<CanonicalizationResult, cgka_engine::openmls_projection::OpenMlsProjectionError>
    {
        self.engine_mut()
            .converge_stored_openmls_messages_at(group_id, now_ms)
    }

    /// Drain the `convergence_decision` events the engine has emitted since the
    /// last call.
    ///
    /// The engine surfaces these only through its forensic recorder, so — unlike
    /// fork recoveries — no `GroupEvent` carries them and [`Self::drain_events`]
    /// never sees them. Returns them oldest-first; other captured audit records
    /// are left in place.
    pub fn drain_convergence_decisions(&mut self) -> Vec<marmot_forensics::AuditEventKind> {
        crate::audit_capture::drain_convergence_decisions(&self.audit_capture)
    }

    /// Discard captured convergence decisions, resetting the observation window.
    /// Mirrors what `ScenarioStep::ClearEvents` does for `GroupEvent`s so a
    /// scenario can isolate a decision that happens after setup.
    pub fn clear_audit_capture(&mut self) {
        crate::audit_capture::clear(&self.audit_capture);
    }

    pub fn member_id(&self) -> MemberId {
        self.engine().self_id()
    }

    /// Assign the stable synthetic id consumed by the next commit, proposal, or
    /// application input this client produces.
    pub fn name_next_scenario_input(&mut self, scenario_id: impl Into<String>) {
        assert!(
            self.next_scenario_input_id.is_none(),
            "previous scenario input id was not consumed"
        );
        self.next_scenario_input_id = Some(scenario_id.into());
    }

    fn release_unconsumed_scenario_input_on_err<T>(
        &mut self,
        result: Result<T, EngineError>,
    ) -> Result<T, EngineError> {
        if result.is_err() {
            self.next_scenario_input_id = None;
        }
        result
    }

    fn missing_default_group() -> EngineError {
        EngineError::Other(MISSING_DEFAULT_GROUP.into())
    }

    pub async fn fresh_key_package(&mut self) -> KeyPackage {
        self.try_fresh_key_package().await.expect("kp")
    }

    pub(crate) async fn try_fresh_key_package(&mut self) -> Result<KeyPackage, EngineError> {
        let result = self
            .engine_mut()
            .fresh_key_package()
            .map(key_package_with_harness_source);
        self.release_unconsumed_scenario_input_on_err(result)
    }

    pub async fn fresh_key_package_for_ciphersuite(
        &mut self,
        ciphersuite: Ciphersuite,
    ) -> KeyPackage {
        self.try_fresh_key_package_for_ciphersuite(ciphersuite)
            .await
            .expect("kp for ciphersuite")
    }

    pub(crate) async fn try_fresh_key_package_for_ciphersuite(
        &mut self,
        ciphersuite: Ciphersuite,
    ) -> Result<KeyPackage, EngineError> {
        let result = self
            .engine_mut()
            .fresh_key_package_for_ciphersuite(ciphersuite)
            .map(key_package_with_harness_source);
        self.release_unconsumed_scenario_input_on_err(result)
    }

    /// Create a group explicitly under `ciphersuite` (for founding native
    /// `0x0020` groups without changing the engine's default ciphersuite).
    pub async fn create_group_with_ciphersuite(
        &mut self,
        name: &str,
        invitees: Vec<KeyPackage>,
        required_features: Vec<cgka_traits::capabilities::Feature>,
        initial_admins: Vec<MemberId>,
        ciphersuite: Ciphersuite,
    ) -> (GroupId, Option<PendingStateRef>) {
        self.try_create_group_with_ciphersuite(
            name,
            invitees,
            required_features,
            initial_admins,
            ciphersuite,
        )
        .await
        .expect("create_group_with_ciphersuite")
    }

    pub(crate) async fn try_create_group_with_ciphersuite(
        &mut self,
        name: &str,
        invitees: Vec<KeyPackage>,
        required_features: Vec<cgka_traits::capabilities::Feature>,
        initial_admins: Vec<MemberId>,
        ciphersuite: Ciphersuite,
    ) -> Result<(GroupId, Option<PendingStateRef>), EngineError> {
        let result = self
            .try_create_group_inner(
                name,
                invitees,
                required_features,
                initial_admins,
                Some(ciphersuite),
            )
            .await;
        self.release_unconsumed_scenario_input_on_err(result)
    }

    /// Live MLS ciphersuite for the default group.
    pub fn group_ciphersuite(&self) -> Result<Ciphersuite, EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        self.engine().group_ciphersuite(&gid)
    }

    /// Create a new group with the given members + features.
    pub async fn create_group(
        &mut self,
        name: &str,
        invitees: Vec<KeyPackage>,
        required_features: Vec<cgka_traits::capabilities::Feature>,
    ) -> (GroupId, PendingStateRef) {
        self.create_group_with_admins(name, invitees, required_features, vec![])
            .await
    }

    /// Variant of `create_group` that lets the test bootstrap a multi-admin
    /// group. The creator is always implicitly an admin; pass additional
    /// member ids in `initial_admins`.
    pub async fn create_group_with_admins(
        &mut self,
        name: &str,
        invitees: Vec<KeyPackage>,
        required_features: Vec<cgka_traits::capabilities::Feature>,
        initial_admins: Vec<MemberId>,
    ) -> (GroupId, PendingStateRef) {
        self.try_create_group_with_admins(name, invitees, required_features, initial_admins)
            .await
            .expect("create_group")
    }

    pub async fn try_create_group_with_admins(
        &mut self,
        name: &str,
        invitees: Vec<KeyPackage>,
        required_features: Vec<cgka_traits::capabilities::Feature>,
        initial_admins: Vec<MemberId>,
    ) -> Result<(GroupId, PendingStateRef), EngineError> {
        let (group_id, pending) = self
            .try_create_group_with_admins_maybe_pending(
                name,
                invitees,
                required_features,
                initial_admins,
            )
            .await?;
        pending.map(|pending| (group_id, pending)).ok_or_else(|| {
            EngineError::Other("current founding creation has no pending state".into())
        })
    }

    pub async fn create_group_with_admins_maybe_pending(
        &mut self,
        name: &str,
        invitees: Vec<KeyPackage>,
        required_features: Vec<cgka_traits::capabilities::Feature>,
        initial_admins: Vec<MemberId>,
    ) -> (GroupId, Option<PendingStateRef>) {
        self.try_create_group_with_admins_maybe_pending(
            name,
            invitees,
            required_features,
            initial_admins,
        )
        .await
        .expect("create_group")
    }

    pub(crate) async fn try_create_group_with_admins_maybe_pending(
        &mut self,
        name: &str,
        invitees: Vec<KeyPackage>,
        required_features: Vec<cgka_traits::capabilities::Feature>,
        initial_admins: Vec<MemberId>,
    ) -> Result<(GroupId, Option<PendingStateRef>), EngineError> {
        let result = self
            .try_create_group_with_admins_maybe_pending_inner(
                name,
                invitees,
                required_features,
                initial_admins,
            )
            .await;
        self.release_unconsumed_scenario_input_on_err(result)
    }

    async fn try_create_group_with_admins_maybe_pending_inner(
        &mut self,
        name: &str,
        invitees: Vec<KeyPackage>,
        required_features: Vec<cgka_traits::capabilities::Feature>,
        initial_admins: Vec<MemberId>,
    ) -> Result<(GroupId, Option<PendingStateRef>), EngineError> {
        self.try_create_group_inner(name, invitees, required_features, initial_admins, None)
            .await
    }

    async fn try_create_group_inner(
        &mut self,
        name: &str,
        invitees: Vec<KeyPackage>,
        required_features: Vec<cgka_traits::capabilities::Feature>,
        initial_admins: Vec<MemberId>,
        explicit_ciphersuite: Option<Ciphersuite>,
    ) -> Result<(GroupId, Option<PendingStateRef>), EngineError> {
        let routing_component = harness_nostr_routing_component(&self.identity, name);
        let req = CreateGroupRequest {
            name: name.into(),
            description: "".into(),
            members: invitees,
            required_features,
            app_components: vec![routing_component],
            initial_admins,
        };
        let res = match explicit_ciphersuite {
            Some(ciphersuite) => self
                .engine_mut()
                .create_group_with_ciphersuite(req, ciphersuite)?,
            None => self.engine_mut().create_group(req)?,
        };
        let (gid, pending, welcomes) = match res {
            (gid, SendResult::GroupCreated { pending, welcomes }) => (gid, Some(pending), welcomes),
            (gid, SendResult::FoundingGroupCreated { welcomes }) => (gid, None, welcomes),
            (_, other) => {
                return Err(EngineError::Other(format!(
                    "expected group creation result, got {}",
                    send_result_kind(&other)
                )));
            }
        };
        // A seal failure fails the harness create. A founding create's group
        // is already canonical then, but the harness never references it.
        let welcomes = self.seal_and_bind(&welcomes, pending).await?;
        if let Some(action_id) = self.next_scenario_input_id.take()
            && pending.is_some()
        {
            for welcome in &welcomes {
                self.bus
                    .register_scenario_action(welcome.id.clone(), action_id.clone());
            }
        }
        if let Some(pending) = pending {
            self.remember_pending_publication(
                pending,
                welcomes.iter().map(|welcome| welcome.id.clone()),
            );
            self.remember_pending_confirmation(
                pending,
                welcomes.iter().map(|welcome| welcome.id.clone()),
            );
        }
        for w in welcomes {
            self.bus.send(self.bus_id, w);
        }
        self.default_group = Some(gid.clone());
        if pending.is_none() {
            self.capture_engine_events();
        }
        Ok((gid, pending))
    }

    /// Confirm a pending publish. Required after every commit-producing
    /// action (create, invite, upgrade) when the simulated transport
    /// "succeeds."
    pub async fn confirm(&mut self, pending: PendingStateRef) {
        self.try_confirm(pending).await.expect("confirm_published");
    }

    /// Seal `welcomes` with this client's account key, as its session would,
    /// and bind their stored rows. A seal failure first rolls back `pending`.
    async fn seal_and_bind(
        &mut self,
        welcomes: &[OutboundWelcome],
        pending: Option<PendingStateRef>,
    ) -> Result<Vec<TransportMessage>, EngineError> {
        let sealer = self.sealer();
        let mut sealed = Vec::with_capacity(welcomes.len());
        for welcome in welcomes {
            let message = match self.seal_welcome(&sealer, welcome).await {
                Ok(message) => message,
                Err(error) => return self.unstage(pending, EngineError::Peeler(error)),
            };
            sealed.push(SealedWelcome {
                local_id: welcome.local_id.clone(),
                rewrap_material: None,
                message,
            });
        }
        if let Err(error) = self.engine_mut().bind_sealed_welcomes(&sealed, None) {
            return self.unstage(pending, error);
        }
        Ok(sealed.into_iter().map(|sealed| sealed.message).collect())
    }

    /// Roll back `pending`, which published nothing, and fail with `error`.
    fn unstage<T>(
        &mut self,
        pending: Option<PendingStateRef>,
        error: EngineError,
    ) -> Result<T, EngineError> {
        if let Some(pending) = pending {
            self.engine_mut().publish_failed(pending)?;
        }
        Err(error)
    }

    async fn seal_welcome(
        &self,
        sealer: &NostrInboxSealer,
        welcome: &OutboundWelcome,
    ) -> Result<TransportMessage, PeelerError> {
        #[cfg(test)]
        if self
            .welcome_wrap_refusal
            .as_ref()
            .is_some_and(|refuse| refuse.load(Ordering::SeqCst))
        {
            return Err(PeelerError::WrapFailed(
                WELCOME_WRAP_REFUSAL_MARKER.to_owned(),
            ));
        }
        sealer.seal_welcome(welcome).await
    }

    /// This client's account-inbox sealer, over its account key.
    fn sealer(&self) -> NostrInboxSealer {
        NostrInboxSealer::new(
            Arc::new(self.signer.clone()),
            Arc::new(cgka_traits::SystemWallClock),
        )
        .with_welcome_wrap_key_source(Arc::new(self.storage().clone()))
    }

    pub(crate) async fn try_confirm(
        &mut self,
        pending: PendingStateRef,
    ) -> Result<(), EngineError> {
        self.engine_mut().confirm_published(pending)?;
        if let Some(publication) = self.pending_publication_artifacts.remove(&pending) {
            for welcome in publication.deferred_welcomes {
                self.bus.send(self.bus_id, welcome);
            }
        }
        self.pending_confirmation_artifacts.remove(&pending);
        if let Some(scenario_id) = self.pending_scenario_inputs.remove(&pending) {
            self.scenario_input_tracker.record_confirmed(&scenario_id);
        }
        Ok(())
    }

    /// Confirm a pending transition only when it produced no transport
    /// artifacts. Both direct subject actions and engine-generated creation
    /// results use this helper so the no-op publication rule has one predicate.
    pub(crate) async fn confirm_empty_publication(
        &mut self,
        pending: PendingStateRef,
    ) -> Result<bool, EngineError> {
        let artifact_ids = self
            .pending_publication_artifacts
            .get(&pending)
            .ok_or_else(|| EngineError::Other("missing pending publication bookkeeping".into()))?;
        if !artifact_ids.message_ids.is_empty() {
            return Ok(false);
        }
        self.try_confirm(pending).await?;
        self.capture_engine_events();
        Ok(true)
    }

    /// Report a publish failure for a pending operation. The engine
    /// discards the staged commit and rewinds to `Stable` at the prior
    /// epoch. Used by the rollback proptest property.
    pub async fn fail(&mut self, pending: PendingStateRef) {
        self.try_fail(pending).await.expect("publish_failed");
    }

    pub async fn try_fail(&mut self, pending: PendingStateRef) -> Result<(), EngineError> {
        self.try_fail_publication(pending)
            .await
            .map_err(HarnessPublicationError::into_engine_error)
    }

    pub(crate) async fn try_fail_publication(
        &mut self,
        pending: PendingStateRef,
    ) -> Result<(), HarnessPublicationError> {
        let message_ids = self
            .pending_publication_artifacts
            .get(&pending)
            .map(|publication| publication.message_ids.as_slice())
            .unwrap_or_default();
        self.bus
            .retract_undelivered_publication(self.bus_id, message_ids)
            .map_err(
                |recipient_exposures| HarnessPublicationError::AlreadyExposed {
                    recipient_exposures,
                },
            )?;
        self.engine_mut().publish_failed(pending)?;
        self.pending_publication_artifacts.remove(&pending);
        self.pending_confirmation_artifacts.remove(&pending);
        if let Some(scenario_id) = self.pending_scenario_inputs.remove(&pending) {
            self.scenario_input_tracker.record_rolled_back(&scenario_id);
        }
        Ok(())
    }

    /// Issue a `SendIntent::UpgradeCapabilities` for the default group
    /// and bus-broadcast the resulting commit. Returns the
    /// `PendingStateRef` so the test can confirm or fail it.
    pub async fn upgrade(&mut self) -> PendingStateRef {
        let gid = self.default_group.clone().expect("group");
        let res = self
            .engine_mut()
            .upgrade_group_capabilities(&gid)
            .expect("upgrade");
        match res {
            SendResult::GroupEvolution {
                msg,
                welcomes,
                pending,
            } => {
                let routed = route(msg, &gid);
                let welcomes = self
                    .seal_and_bind(&welcomes, Some(pending))
                    .await
                    .expect("upgrade Welcomes seal");
                self.remember_pending_publication(
                    pending,
                    welcomes
                        .iter()
                        .map(|welcome| welcome.id.clone())
                        .chain(std::iter::once(routed.id.clone())),
                );
                self.remember_pending_confirmation(pending, std::iter::once(routed.id.clone()));
                for w in welcomes {
                    self.bus.send(self.bus_id, w);
                }
                self.publish_commit_scenario_input(&routed, pending).await;
                self.bus.send(self.bus_id, routed);
                pending
            }
            other => panic!("expected GroupEvolution from upgrade, got {other:?}"),
        }
    }

    pub async fn update_group_data(&mut self, name: impl Into<String>) -> PendingStateRef {
        self.update_group_profile(Some(name.into()), None).await
    }

    pub async fn update_group_profile(
        &mut self,
        name: Option<String>,
        description: Option<String>,
    ) -> PendingStateRef {
        self.try_update_group_profile(name, description)
            .await
            .expect("update group profile")
    }

    pub async fn try_update_group_profile(
        &mut self,
        name: Option<String>,
        description: Option<String>,
    ) -> Result<PendingStateRef, EngineError> {
        let result = self.try_update_group_profile_inner(name, description).await;
        self.release_unconsumed_scenario_input_on_err(result)
    }

    async fn try_update_group_profile_inner(
        &mut self,
        name: Option<String>,
        description: Option<String>,
    ) -> Result<PendingStateRef, EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        let res = self.engine_mut().send(SendIntent::UpdateGroupData {
            group_id: gid.clone(),
            name,
            description,
        })?;
        self.publish_group_evolution(res, &gid, "update_group_profile")
            .await
    }

    pub async fn remove_members(&mut self, members: Vec<MemberId>) -> PendingStateRef {
        self.try_remove_members(members)
            .await
            .expect("remove members")
    }

    pub async fn try_remove_members(
        &mut self,
        members: Vec<MemberId>,
    ) -> Result<PendingStateRef, EngineError> {
        let result = self.try_remove_members_inner(members).await;
        self.release_unconsumed_scenario_input_on_err(result)
    }

    async fn try_remove_members_inner(
        &mut self,
        members: Vec<MemberId>,
    ) -> Result<PendingStateRef, EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        let result = self.engine_mut().send(SendIntent::RemoveMembers {
            group_id: gid.clone(),
            members,
        })?;
        self.publish_group_evolution(result, &gid, "remove_members")
            .await
    }

    pub async fn self_update(&mut self) -> PendingStateRef {
        self.try_self_update().await.expect("self update")
    }

    pub async fn try_self_update(&mut self) -> Result<PendingStateRef, EngineError> {
        let result = self.try_self_update_inner().await;
        self.release_unconsumed_scenario_input_on_err(result)
    }

    async fn try_self_update_inner(&mut self) -> Result<PendingStateRef, EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        let result = self.engine_mut().send(SendIntent::SelfUpdate {
            group_id: gid.clone(),
        })?;
        self.publish_group_evolution(result, &gid, "self_update")
            .await
    }

    async fn publish_group_evolution(
        &mut self,
        result: SendResult,
        group_id: &GroupId,
        operation: &str,
    ) -> Result<PendingStateRef, EngineError> {
        match result {
            SendResult::GroupEvolution {
                msg,
                welcomes,
                pending,
            } => {
                if !welcomes.is_empty() {
                    return Err(EngineError::Other(format!(
                        "{operation} should not create welcomes"
                    )));
                }
                let routed = route(msg, group_id);
                self.remember_pending_publication(pending, std::iter::once(routed.id.clone()));
                self.remember_pending_confirmation(pending, std::iter::once(routed.id.clone()));
                self.publish_commit_scenario_input(&routed, pending).await;
                self.bus.send(self.bus_id, routed);
                Ok(pending)
            }
            other => Err(EngineError::Other(format!(
                "expected GroupEvolution from {operation}, got {}",
                send_result_kind(&other)
            ))),
        }
    }

    pub async fn update_admin_policy(
        &mut self,
        admins: Vec<MemberId>,
    ) -> Result<PendingStateRef, EngineError> {
        let result = self.update_admin_policy_inner(admins).await;
        self.release_unconsumed_scenario_input_on_err(result)
    }

    async fn update_admin_policy_inner(
        &mut self,
        admins: Vec<MemberId>,
    ) -> Result<PendingStateRef, EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        let data = encode_admin_policy(admins)?;
        let res = self.engine_mut().send(SendIntent::UpdateAppComponents {
            group_id: gid.clone(),
            updates: vec![AppComponentData {
                component_id: GROUP_ADMIN_POLICY_COMPONENT_ID,
                data,
            }],
        })?;
        match res {
            SendResult::GroupEvolution {
                msg,
                welcomes,
                pending,
            } => {
                if !welcomes.is_empty() {
                    return Err(EngineError::Backend(
                        "admin policy update should not create welcomes".into(),
                    ));
                }
                let routed = route(msg, &gid);
                self.remember_pending_publication(pending, std::iter::once(routed.id.clone()));
                self.remember_pending_confirmation(pending, std::iter::once(routed.id.clone()));
                self.publish_commit_scenario_input(&routed, pending).await;
                self.bus.send(self.bus_id, routed);
                Ok(pending)
            }
            other => Err(EngineError::Backend(format!(
                "expected GroupEvolution from update_admin_policy, got {}",
                send_result_kind(&other)
            ))),
        }
    }

    /// Switch the build this client runs to one that does or does not
    /// advertise `marmot.group.account-devices.v1`. It takes effect when the
    /// engine is next built, so callers restart the client.
    pub fn set_account_devices_supported(&mut self, supported: bool) {
        self.account_devices_supported = supported;
    }

    /// Update PQ/ReInit/0x8011/0x8014 capability configuration for the next
    /// `restart()`.
    pub fn configure_pq_capabilities(
        &mut self,
        ciphersuite: Option<Ciphersuite>,
        supported_ciphersuites: Option<Vec<Ciphersuite>>,
        reinit_supported: Option<bool>,
        welcome_wrap_key_supported: Option<bool>,
        account_identity_proof_v3_supported: Option<bool>,
    ) {
        if let Some(ciphersuite) = ciphersuite {
            self.ciphersuite = Some(ciphersuite);
        }
        if let Some(supported) = supported_ciphersuites {
            self.supported_ciphersuites = Some(supported);
        }
        if let Some(supported) = reinit_supported {
            self.reinit_supported = supported;
        }
        if let Some(supported) = welcome_wrap_key_supported {
            self.welcome_wrap_key_supported = supported;
        }
        if let Some(supported) = account_identity_proof_v3_supported {
            self.account_identity_proof_v3_supported = supported;
        }
    }

    /// Broadcast a `kind 462` ReInit KeyPackage request on the default group.
    pub fn try_send_reinit_key_package_request(
        &mut self,
        target_ciphersuite: Ciphersuite,
    ) -> Result<(), EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        match self
            .engine_mut()
            .send_reinit_key_package_request(&gid, target_ciphersuite, None)?
        {
            SendResult::ApplicationMessage { msg, .. } => {
                self.broadcast_transport(msg);
                Ok(())
            }
            other => Err(EngineError::Backend(format!(
                "expected ApplicationMessage from send_reinit_key_package_request, got {}",
                send_result_kind(&other)
            ))),
        }
    }

    /// Respond with `kind 463` ReInit KeyPackage offers for any `kind 462`
    /// requests observed in pending events on the default group.
    pub fn try_respond_to_reinit_requests(&mut self) -> Result<usize, EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        let mut responded = 0usize;
        let mut kept = Vec::with_capacity(self.pending_events.len());
        let mut events = std::mem::take(&mut self.pending_events).into_iter();
        while let Some(event) = events.next() {
            let reinit_req = match &event {
                GroupEvent::MessageReceived {
                    group_id,
                    sender,
                    sender_leaf_index: Some(leaf_index),
                    payload,
                    ..
                } if *group_id == gid => MarmotAppEvent::decode(payload)
                    .ok()
                    .filter(|app| app.kind == cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST)
                    .map(|app| (sender.clone(), *leaf_index, app)),
                _ => None,
            };
            if let Some((sender, leaf_index, app)) = reinit_req {
                match self
                    .engine_mut()
                    .respond_to_reinit_request(&gid, leaf_index, &sender, &app)
                {
                    Ok(Some(SendResult::ApplicationMessage { msg, .. })) => {
                        self.broadcast_transport(msg);
                        responded += 1;
                    }
                    Ok(_) => {
                        kept.push(event);
                    }
                    Err(err) => {
                        kept.push(event);
                        kept.extend(events);
                        self.pending_events = kept;
                        return Err(err);
                    }
                }
            } else {
                kept.push(event);
            }
        }
        self.pending_events = kept;
        Ok(responded)
    }

    /// Stage a Phase-1 `ReInit` Commit on the default group, registering its
    /// pending publication and scenario input like any other group evolution.
    pub async fn try_prepare_reinit_commit(
        &mut self,
        target_ciphersuite: Ciphersuite,
    ) -> Result<PendingStateRef, EngineError> {
        let result = self
            .try_prepare_reinit_commit_inner(target_ciphersuite)
            .await;
        self.release_unconsumed_scenario_input_on_err(result)
    }

    async fn try_prepare_reinit_commit_inner(
        &mut self,
        target_ciphersuite: Ciphersuite,
    ) -> Result<PendingStateRef, EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        let result = self
            .engine_mut()
            .prepare_reinit_commit(&gid, target_ciphersuite, None)?;
        self.publish_group_evolution(result, &gid, "prepare_reinit_commit")
            .await
    }

    /// Stage the Commit that adds `marmot.group.account-devices.v1` to the
    /// default group's required app components.
    pub async fn try_require_account_devices(&mut self) -> Result<PendingStateRef, EngineError> {
        let result = self.require_account_devices_inner().await;
        self.release_unconsumed_scenario_input_on_err(result)
    }

    async fn require_account_devices_inner(&mut self) -> Result<PendingStateRef, EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        let res = self.engine_mut().send(SendIntent::EnableAccountDevices {
            group_id: gid.clone(),
        })?;
        match res {
            SendResult::GroupEvolution {
                msg,
                welcomes,
                pending,
            } => {
                if !welcomes.is_empty() {
                    return Err(EngineError::Backend(
                        "account-devices activation should not create welcomes".into(),
                    ));
                }
                let routed = route(msg, &gid);
                self.remember_pending_publication(pending, std::iter::once(routed.id.clone()));
                self.remember_pending_confirmation(pending, std::iter::once(routed.id.clone()));
                self.publish_commit_scenario_input(&routed, pending).await;
                self.bus.send(self.bus_id, routed);
                Ok(pending)
            }
            other => Err(EngineError::Backend(format!(
                "expected GroupEvolution from account-devices activation, got {}",
                send_result_kind(&other)
            ))),
        }
    }

    /// This client's leaf signature key in the default group, which names
    /// this device to a same-account Remove.
    pub fn own_leaf_signature_key(&self) -> Result<Vec<u8>, EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        let group = openmls::group::MlsGroup::load(
            self.storage().mls_storage(),
            &openmls::group::GroupId::from_slice(gid.as_slice()),
        )
        .map_err(|error| EngineError::Backend(format!("load MLS group: {error:?}")))?
        .ok_or_else(|| EngineError::UnknownGroup(gid.clone()))?;
        let leaf = group
            .own_leaf_node()
            .ok_or_else(|| EngineError::Backend("no own leaf in the MLS group".into()))?;
        Ok(leaf.signature_key().as_slice().to_vec())
    }

    /// Send a same-account Commit that removes the devices with
    /// `leaf_signature_keys`, other devices of this client's account
    /// (`SendIntent::RemoveOwnAccountDevices`).
    pub async fn try_remove_own_account_devices(
        &mut self,
        leaf_signature_keys: Vec<Vec<u8>>,
    ) -> Result<PendingStateRef, EngineError> {
        let result = self
            .try_remove_own_account_devices_inner(leaf_signature_keys)
            .await;
        self.release_unconsumed_scenario_input_on_err(result)
    }

    async fn try_remove_own_account_devices_inner(
        &mut self,
        leaf_signature_keys: Vec<Vec<u8>>,
    ) -> Result<PendingStateRef, EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        let result = self
            .engine_mut()
            .send(SendIntent::RemoveOwnAccountDevices {
                group_id: gid.clone(),
                leaf_signature_keys,
            })?;
        self.publish_group_evolution(result, &gid, "remove_own_account_devices")
            .await
    }

    pub fn admin_labels(&self) -> Vec<String> {
        let gid = self.default_group.clone().expect("group");
        self.engine()
            .admin_pubkeys(&gid)
            .expect("admin pubkeys")
            .into_iter()
            .map(|admin| logical_label_for_member_id(&admin).unwrap_or_else(|| hex::encode(admin)))
            .collect()
    }

    /// Send an application message and return the wrapped TransportMessage
    /// that was put on the bus. Useful for the same-id-replay proptest
    /// property which needs to re-inject that exact message.
    pub async fn send_app_capture(&mut self, payload: impl Into<Vec<u8>>) -> TransportMessage {
        let gid = self
            .default_group
            .clone()
            .expect("must create or join a group first");
        let payload = self.next_app_payload(payload.into());
        let (logical_id, logical_payload) = logical_message_fields(&payload);
        let scenario_input = self.next_scenario_input_metadata(
            ScenarioInputKind::Application,
            Some(logical_id),
            Some(logical_payload),
        );
        self.scenario_input_tracker
            .record_send_attempt(&scenario_input);
        let res = self
            .engine_mut()
            .send(SendIntent::AppMessage {
                group_id: gid.clone(),
                payload,
                expected_epoch: None,
                only_to_members: None,
            })
            .expect("send app");
        match res {
            SendResult::ApplicationMessage { msg, .. } => {
                self.scenario_input_tracker
                    .record_send_accepted(&scenario_input, false);
                let routed = route(msg, &gid);
                self.register_published_scenario_input(&routed, scenario_input)
                    .await;
                self.bus.send(self.bus_id, routed.clone());
                routed
            }
            _ => panic!("expected ApplicationMessage"),
        }
    }

    /// Send an application message to the default group.
    pub async fn send_app(&mut self, payload: impl Into<Vec<u8>>) {
        let _ = self
            .try_send_app(payload)
            .await
            .expect("send app message through harness");
    }

    pub async fn request_disband(&mut self) -> Result<(), EngineError> {
        let group_id = self.default_group.clone().expect("group");
        match self.engine_mut().send(SendIntent::Disband { group_id })? {
            SendResult::DisbandRequested { .. } => Ok(()),
            other => Err(EngineError::Backend(format!(
                "expected DisbandRequested, got {other:?}"
            ))),
        }
    }

    pub(crate) async fn try_send_app(
        &mut self,
        payload: impl Into<Vec<u8>>,
    ) -> Result<(DecryptabilityProbeSendStatus, String), EngineError> {
        let result = self.try_send_app_inner(payload).await;
        self.release_unconsumed_scenario_input_on_err(result)
    }

    async fn try_send_app_inner(
        &mut self,
        payload: impl Into<Vec<u8>>,
    ) -> Result<(DecryptabilityProbeSendStatus, String), EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        let payload = self.next_app_payload(payload.into());
        let (logical_id, logical_payload) = logical_message_fields(&payload);
        let scenario_input = self.next_scenario_input_metadata(
            ScenarioInputKind::Application,
            Some(logical_id.clone()),
            Some(logical_payload),
        );
        self.scenario_input_tracker
            .record_send_attempt(&scenario_input);
        let res = self.engine_mut().send(SendIntent::AppMessage {
            group_id: gid.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })?;
        match res {
            SendResult::ApplicationMessage { msg, .. } => {
                self.scenario_input_tracker
                    .record_send_accepted(&scenario_input, false);
                let routed = route(msg, &gid);
                self.register_published_scenario_input(&routed, scenario_input)
                    .await;
                self.bus.send(self.bus_id, routed);
                Ok((DecryptabilityProbeSendStatus::Published, logical_id))
            }
            SendResult::Queued { .. } => {
                self.scenario_input_tracker
                    .record_send_accepted(&scenario_input, true);
                Ok((DecryptabilityProbeSendStatus::Queued, logical_id))
            }
            other => Err(EngineError::Backend(format!(
                "expected ApplicationMessage or Queued, got {}",
                send_result_kind(&other)
            ))),
        }
    }

    /// Invite new members to the default group.
    pub async fn invite(&mut self, kps: Vec<KeyPackage>) -> PendingStateRef {
        self.try_invite(kps).await.expect("send invite")
    }

    /// Invite new members to the default group, surfacing the engine error
    /// instead of panicking. Nothing reaches the bus on failure. Used by
    /// scenarios that deliberately fail an invite during commit staging
    /// (e.g. the phantom committed-from regression).
    pub async fn try_invite(
        &mut self,
        kps: Vec<KeyPackage>,
    ) -> Result<PendingStateRef, EngineError> {
        let result = self.try_invite_inner(kps).await;
        self.release_unconsumed_scenario_input_on_err(result)
    }

    async fn try_invite_inner(
        &mut self,
        kps: Vec<KeyPackage>,
    ) -> Result<PendingStateRef, EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        let res = self.engine_mut().send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: kps,
            initial_admins: vec![],
        })?;
        match res {
            SendResult::GroupEvolution {
                msg,
                welcomes,
                pending,
            } => {
                // Send welcomes before the commit so new members join via
                // welcome and only then classify the commit echo as
                // AlreadyAtEpoch.
                let routed = route(msg, &gid);
                let welcomes = self.seal_and_bind(&welcomes, Some(pending)).await?;
                self.remember_pending_publication(
                    pending,
                    welcomes
                        .iter()
                        .map(|welcome| welcome.id.clone())
                        .chain(std::iter::once(routed.id.clone())),
                );
                self.remember_pending_confirmation(pending, std::iter::once(routed.id.clone()));
                for w in welcomes {
                    self.bus.send(self.bus_id, w);
                }
                self.publish_commit_scenario_input(&routed, pending).await;
                self.bus.send(self.bus_id, routed);
                Ok(pending)
            }
            other => Err(EngineError::Other(format!(
                "expected GroupEvolution, got {}",
                send_result_kind(&other)
            ))),
        }
    }

    /// Send a SelfRemove proposal (Leave intent).
    pub async fn leave(&mut self) -> Result<(), EngineError> {
        self.leave_capture().await.map(|_| ())
    }

    /// Send a SelfRemove proposal and return the wrapped transport message.
    ///
    /// A refused leave releases any id reserved via
    /// [`Self::name_next_scenario_input`]; only a sent proposal consumes it,
    /// so the next named action neither trips the unconsumed-id assertion nor
    /// inherits the failed leave's id.
    pub async fn leave_capture(&mut self) -> Result<TransportMessage, EngineError> {
        let result = self.leave_capture_inner().await;
        if result.is_err() {
            self.next_scenario_input_id = None;
        }
        result
    }

    async fn leave_capture_inner(&mut self) -> Result<TransportMessage, EngineError> {
        let gid = self
            .default_group
            .clone()
            .ok_or_else(Self::missing_default_group)?;
        let res = self.engine_mut().send(SendIntent::Leave {
            group_id: gid.clone(),
        })?;
        if let SendResult::Proposal { msg } = res {
            let scenario_input =
                self.next_scenario_input_metadata(ScenarioInputKind::Proposal, None, None);
            self.scenario_input_tracker
                .record_send_attempt(&scenario_input);
            self.scenario_input_tracker
                .record_send_accepted(&scenario_input, false);
            let routed = route(msg, &gid);
            self.register_published_scenario_input(&routed, scenario_input)
                .await;
            self.bus.send(self.bus_id, routed.clone());
            Ok(routed)
        } else {
            Err(EngineError::Other(format!(
                "expected Proposal, got {}",
                send_result_kind(&res)
            )))
        }
    }

    /// Drain the bus mailbox into the engine and simulate due convergence
    /// timer work. Returns ingest outcomes for each message in order.
    pub async fn tick(&mut self) -> Vec<Result<IngestOutcome, EngineError>> {
        self.tick_with_transport_redelivery(false).await
    }

    /// A retained transport owns capacity-refused inputs and retries them on
    /// its next turn. Do not spend that turn repeatedly advancing the engine
    /// before the transport can offer the missing history again.
    pub(crate) async fn tick_with_transport_redelivery(
        &mut self,
        redelivery_available: bool,
    ) -> Vec<Result<IngestOutcome, EngineError>> {
        let mut outcomes = self.tick_ingest_only().await;
        let needs_redelivery = redelivery_available
            && outcomes.iter().any(|outcome| {
                matches!(
                    outcome,
                    Ok(IngestOutcome::ResourceRefused {
                        resource:
                            cgka_traits::ingest::InboundResourceLimit::TransportDeferredCapacity,
                        ..
                    })
                )
            });
        // A multi-group scenario selects the same group for every client,
        // including clients outside its membership. Ingest still drains their
        // other groups, but there is no selected group state to settle here.
        if let Some(gid) = self.default_group.clone()
            && self.has_active_group()
        {
            let now_ms = match self.harness_convergence_now_ms() {
                Ok(now_ms) => now_ms,
                Err(error) => {
                    outcomes.push(Err(error));
                    return outcomes;
                }
            };
            let initial_epoch = self.engine().epoch(&gid).ok();
            // The legacy harness shortcut represents both sides of a timer
            // boundary in one tick. Give newly peeled inputs an explicit
            // pre-cutoff admission point before the far-future settlement
            // point; production and virtual-time subjects use their real
            // single clock instant and never take this compatibility prepass.
            if !self.virtual_time_tick_enabled
                && let Err(e) = self
                    .engine_mut()
                    .advance_convergence_inputs_until_settled(&gid, 0)
            {
                outcomes.push(Err(EngineError::Backend(format!(
                    "prepare buffered group: {e}"
                ))));
                return outcomes;
            }
            if needs_redelivery && self.engine().epoch(&gid).ok() != initial_epoch {
                self.capture_engine_events();
                self.drain_auto_publish().await;
                return outcomes;
            }
            match self
                .engine_mut()
                .advance_convergence_inputs_until_settled(&gid, now_ms)
            {
                Ok(_) => {}
                Err(e) => {
                    outcomes.push(Err(EngineError::Backend(format!(
                        "converge buffered group: {e}"
                    ))));
                    return outcomes;
                }
            }
            self.capture_engine_events();
        }
        if !needs_redelivery {
            self.drive_due_convergence(&mut outcomes).await;
        }
        self.drain_auto_publish().await;
        outcomes
    }

    /// Broadcast an engine-produced [`TransportMessage`] over the attached bus.
    pub fn broadcast_transport(&self, msg: TransportMessage) {
        self.bus.send(self.bus_id, msg);
    }

    /// Seal and bind `ReInit` Phase-2 `OutboundWelcome` bundles and broadcast them on the bus.
    /// Welcomes that carry the ratchet tree by reference release its blob, as
    /// a session's founding seal does; receivers here take the tree out of
    /// band ([`Self::tick_ingest_only_with_ratchet_tree`]).
    pub async fn publish_reinit_welcomes(
        &mut self,
        phase2: &cgka_engine::reinit::ReInitPhase2Output,
    ) -> Result<Vec<TransportMessage>, EngineError> {
        use cgka_traits::maintenance::WallClock as _;
        let now = cgka_traits::SystemWallClock.now().0;
        let blobs = self
            .engine()
            .unsealed_owed_welcomes_with_refs_for_group(&phase2.new_group_id)?
            .into_iter()
            .filter_map(|(_, pending)| pending.map(|pending| pending.blob_sha256))
            .collect::<BTreeSet<_>>();
        let releases = blobs
            .into_iter()
            .map(|blob| (blob, now, now.saturating_add(86_400)))
            .collect::<Vec<_>>();
        let sealer = self.sealer();
        let mut sealed = Vec::with_capacity(phase2.welcomes.len());
        for welcome in &phase2.welcomes {
            sealed.push(SealedWelcome {
                local_id: welcome.local_id.clone(),
                rewrap_material: None,
                message: self
                    .seal_welcome(&sealer, welcome)
                    .await
                    .map_err(EngineError::Peeler)?,
            });
        }
        self.engine_mut()
            .bind_sealed_ratchet_tree_welcomes(&sealed, &releases, None)?;
        let messages: Vec<TransportMessage> =
            sealed.into_iter().map(|sealed| sealed.message).collect();
        for msg in &messages {
            self.bus.send(self.bus_id, msg.clone());
        }
        Ok(messages)
    }

    /// Phase 2 of `old_group_id` as its primary creator, with the ratchet tree
    /// inline, or by reference to a blob whose Blossom upload this stands in
    /// for.
    pub fn complete_reinit_phase2(
        &mut self,
        old_group_id: &GroupId,
        inline_ratchet_tree: bool,
    ) -> Result<cgka_engine::reinit::ReInitPhase2Output, EngineError> {
        if inline_ratchet_tree {
            return self.engine_mut().complete_reinit_phase2(old_group_id);
        }
        let prepared = self
            .engine_mut()
            .prepare_reinit_phase2_reference(old_group_id)?;
        let blob_sha256 = *prepared.blob_sha256();
        let locator =
            cgka_traits::ratchet_tree_reference::RatchetTreeLocator::canonical_blossom_v1(
                "https://blossom.simulator.test",
                &blob_sha256,
            )
            .map_err(|error| EngineError::Other(error.into()))?;
        self.engine()
            .attach_staged_ratchet_tree_locators(&blob_sha256, &[locator])?;
        self.engine_mut()
            .commit_prepared_reinit_phase2(prepared, None)
    }

    /// Ingest every message in the mailbox without running convergence.
    ///
    /// Production clients defer commit application to a scheduled convergence
    /// pass; this helper models that ingest-only boundary.
    pub async fn tick_ingest_only(&mut self) -> Vec<Result<IngestOutcome, EngineError>> {
        self.tick_ingest_only_with_ratchet_tree(None).await
    }

    /// Ingest every message in the mailbox without running convergence, attaching
    /// an optional out-of-band ratchet tree to sealed Welcome deliveries.
    pub async fn tick_ingest_only_with_ratchet_tree(
        &mut self,
        ratchet_tree: Option<&[u8]>,
    ) -> Vec<Result<IngestOutcome, EngineError>> {
        let inbound = self.bus.mailbox(self.bus_id);
        let mut outcomes = Vec::with_capacity(inbound.len());
        for msg in inbound {
            let scenario_input = self.bus.scenario_input_for_transport(&msg.id);
            let result = match self.engine_mut().ingest(msg.clone()) {
                Ok(IngestOutcome::InboxSealed) => {
                    let unsealed = self.sealer().unseal(&msg).await;
                    self.engine_mut()
                        .ingest_unsealed_with_ratchet_tree(msg, unsealed, ratchet_tree)
                }
                result => result,
            };
            if let Some(scenario_input) = scenario_input {
                self.scenario_input_tracker
                    .record_ingest(&scenario_input, result.as_ref().map_err(|_| ()));
            }
            if result.is_ok() {
                self.capture_engine_events();
            }
            outcomes.push(result);
        }
        outcomes
    }

    /// Override the engine-wide convergence policy (quiescence window, etc.).
    ///
    /// Debug/test harness escape hatch; release builds reject non-v1 policies.
    pub fn set_convergence_policy(&mut self, policy: CanonicalizationPolicy) {
        self.engine_mut()
            .set_convergence_policy(policy)
            .expect("convergence policy accepted");
    }

    /// Run the same convergence entry point the app uses after a scheduled
    /// timer (`CgkaEngine::advance_convergence`), then capture emitted events.
    pub async fn advance_convergence(&mut self) -> Result<(), EngineError> {
        let gid = self.default_group.clone().expect("group");
        let results = self.engine_mut().advance_convergence(&gid)?;
        self.capture_engine_events();
        for result in results {
            self.publish_send_result(result).await?;
        }
        self.drain_auto_publish().await;
        Ok(())
    }

    /// Model the fixed marmot-app account worker: if a scheduled pass did not
    /// settle stored convergence inputs, wait for the quiescence window (+ the
    /// same schedule margin production uses) and run one retry pass.
    ///
    /// Production re-arms repeatedly until inputs settle; this helper models only
    /// the first re-arm after a premature tick.
    pub async fn advance_convergence_with_app_retry(
        &mut self,
        quiescence_ms: u64,
    ) -> Result<(), EngineError> {
        const SCHEDULE_MARGIN_MS: u64 = 100;
        self.advance_convergence().await?;
        if !self.has_pending_convergence_inputs() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(
            quiescence_ms.saturating_add(SCHEDULE_MARGIN_MS),
        ))
        .await;
        self.advance_convergence().await
    }

    pub fn has_pending_convergence_inputs(&self) -> bool {
        let gid = self.default_group.clone().expect("group");
        self.engine()
            .has_pending_convergence_inputs(&gid)
            .expect("pending convergence probe")
    }

    pub fn received_app_payloads(&mut self) -> Vec<Vec<u8>> {
        self.capture_engine_events();
        self.pending_events
            .iter()
            .filter_map(|event| match event {
                GroupEvent::MessageReceived { payload, .. } => {
                    Some(decode_harness_app_payload(payload))
                }
                _ => None,
            })
            .collect()
    }

    /// Drains the next one-shot convergence schedule batch.
    fn drain_harness_convergence_groups(&mut self) -> Vec<GroupId> {
        #[cfg(test)]
        if let Some(script) = self.scripted_convergence_drain.as_mut() {
            return script.drain_pending_groups();
        }
        self.engine_mut().drain_pending_convergence_groups()
    }

    /// Captures structural progress through the production or scripted seam.
    fn harness_convergence_progress(
        &mut self,
        group_id: &GroupId,
    ) -> Result<ConformanceStructuralProgressSnapshot, EngineError> {
        #[cfg(test)]
        if let Some(script) = self.scripted_convergence_drain.as_mut() {
            assert_eq!(&script.group_id, group_id, "scripted convergence group");
            return script.progress();
        }
        self.engine()
            .conformance_structural_progress_snapshot(group_id)
    }

    /// Runs one convergence attempt through the production or scripted seam.
    fn harness_converge_and_drain(
        &mut self,
        group_id: &GroupId,
        now_ms: u64,
    ) -> Result<Vec<SendResult>, EngineError> {
        #[cfg(test)]
        if let Some(script) = self.scripted_convergence_drain.as_mut() {
            assert_eq!(&script.group_id, group_id, "scripted convergence group");
            return script.converge();
        }
        self.engine_mut()
            .converge_and_drain_queued_outbound_intents(group_id, now_ms)
    }

    /// Executes one deterministic convergence-work slice for this harness tick.
    async fn drive_due_convergence(
        &mut self,
        outcomes: &mut Vec<Result<IngestOutcome, EngineError>>,
    ) {
        let now_ms = match self.harness_convergence_now_ms() {
            Ok(now_ms) => now_ms,
            Err(error) => {
                outcomes.push(Err(error));
                return;
            }
        };
        let mut successful_attempts =
            HashMap::<GroupId, (usize, Option<ConformanceStructuralProgressSnapshot>)>::new();
        let mut encountered_error = false;
        for _ in 0..HARNESS_CONVERGENCE_DRAIN_PASSES {
            let mut groups = self.drain_harness_convergence_groups();
            if groups.is_empty() {
                return;
            }
            groups.sort_by(|left, right| left.as_slice().cmp(right.as_slice()));
            for group_id in groups {
                let initial_progress = if successful_attempts.contains_key(&group_id) {
                    None
                } else {
                    self.harness_convergence_progress(&group_id).ok()
                };
                let results = match self.harness_converge_and_drain(&group_id, now_ms) {
                    Ok(results) => results,
                    Err(e) => {
                        outcomes.push(Err(e));
                        encountered_error = true;
                        continue;
                    }
                };
                self.capture_engine_events();
                for result in results {
                    if let Err(e) = self.publish_send_result(result).await {
                        outcomes.push(Err(e));
                        encountered_error = true;
                    }
                }
                self.drain_auto_publish().await;
                successful_attempts
                    .entry(group_id)
                    .and_modify(|(attempts, _)| {
                        *attempts = attempts.saturating_add(1);
                    })
                    .or_insert_with(|| (1, initial_progress));
            }
        }
        if encountered_error {
            return;
        }
        let mut successful_attempts = successful_attempts.into_iter().collect::<Vec<_>>();
        successful_attempts.sort_by(|(left, _), (right, _)| left.as_slice().cmp(right.as_slice()));
        for (group_id, (attempts, initial)) in successful_attempts {
            // Guard assessment is diagnostic: only a group that consumed the
            // complete slice needs it, and an unavailable snapshot must not
            // turn otherwise successful convergence work into a tick error.
            if attempts != HARNESS_CONVERGENCE_DRAIN_PASSES {
                continue;
            }
            let Some(initial) = initial else {
                continue;
            };
            let current = match self.harness_convergence_progress(&group_id) {
                Ok(progress) => progress,
                Err(_) => continue,
            };
            let continuation_scheduled = current.pending_work.scheduled_convergence_groups > 0;
            if let Err(error) = ensure_convergence_drain_progress(
                attempts,
                continuation_scheduled,
                &initial,
                &current,
            ) {
                outcomes.push(Err(error));
                return;
            }
        }
    }

    /// A subject switches to its injected clock on the first virtual-time
    /// advance. Other harness clients retain the historical far-future
    /// settlement shortcut.
    fn harness_convergence_now_ms(&self) -> Result<u64, EngineError> {
        if self.virtual_time_tick_enabled {
            return Ok(self
                .convergence_clock
                .as_ref()
                .map(|clock| clock.now().monotonic_ms)
                .unwrap_or(HARNESS_CONVERGENCE_SETTLED_AT_MS));
        }
        // A bounded catch-up can open another collection pass after the
        // original far-future point. Reusing that fixed timestamp forever
        // strands its later cutoff. Legacy ticks model due convergence,
        // so include pending pass cutoffs, never retention/residence timers.
        let mut now_ms = HARNESS_CONVERGENCE_SETTLED_AT_MS;
        for group_id in self.engine().live_group_ids()? {
            if let Some(pass) = self.storage().convergence_pass(&group_id)?
                && pass.phase == ConvergencePassPhase::Collecting
            {
                now_ms = now_ms.max(pass.cutoff_monotonic_ms());
            }
        }
        Ok(now_ms)
    }

    async fn publish_send_result(&mut self, result: SendResult) -> Result<(), EngineError> {
        let gid = self.default_group.clone();
        match result {
            SendResult::ApplicationMessage {
                msg, app_event_id, ..
            } => {
                let queued_intent = self
                    .engine_mut()
                    .regenerated_queued_intent_for_message(&msg.id);
                let routed = if let Some(gid) = &gid {
                    route(msg, gid)
                } else {
                    msg
                };
                if let Some(queued_intent) = queued_intent {
                    self.regenerated_queued_intents
                        .insert(routed.id.clone(), queued_intent);
                }
                let scenario_input = self
                    .scenario_input_tracker
                    .metadata_for_logical(&app_event_id)
                    .ok_or_else(|| {
                        EngineError::Backend(format!(
                            "missing scenario-input metadata for regenerated app event {app_event_id}"
                        ))
                    })?;
                self.register_published_scenario_input(&routed, scenario_input)
                    .await;
                self.bus.send(self.bus_id, routed);
            }
            SendResult::Proposal { msg } => {
                let queued_intent = self
                    .engine_mut()
                    .regenerated_queued_intent_for_message(&msg.id);
                let routed = if let Some(gid) = &gid {
                    route(msg, gid)
                } else {
                    msg
                };
                if let Some(queued_intent) = queued_intent {
                    self.regenerated_queued_intents
                        .insert(routed.id.clone(), queued_intent);
                }
                let scenario_input =
                    self.next_scenario_input_metadata(ScenarioInputKind::Proposal, None, None);
                self.scenario_input_tracker
                    .record_send_attempt(&scenario_input);
                self.scenario_input_tracker
                    .record_send_accepted(&scenario_input, false);
                self.register_published_scenario_input(&routed, scenario_input)
                    .await;
                self.bus.send(self.bus_id, routed);
            }
            SendResult::GroupEvolution {
                msg,
                welcomes,
                pending,
            } => {
                let routed = if let Some(gid) = &gid {
                    route(msg, gid)
                } else {
                    msg
                };
                let welcomes = self.seal_and_bind(&welcomes, Some(pending)).await?;
                self.remember_pending_publication(
                    pending,
                    welcomes
                        .iter()
                        .map(|welcome| welcome.id.clone())
                        .chain(std::iter::once(routed.id.clone())),
                );
                self.remember_pending_confirmation(pending, std::iter::once(routed.id.clone()));
                for welcome in welcomes {
                    self.bus.send(self.bus_id, welcome);
                }
                self.publish_commit_scenario_input(&routed, pending).await;
                self.bus.send(self.bus_id, routed);
            }
            SendResult::GroupCreated { welcomes, pending } => {
                let welcomes = self.seal_and_bind(&welcomes, Some(pending)).await?;
                self.remember_pending_publication(
                    pending,
                    welcomes.iter().map(|welcome| welcome.id.clone()),
                );
                self.remember_pending_confirmation(
                    pending,
                    welcomes.iter().map(|welcome| welcome.id.clone()),
                );
                for welcome in welcomes {
                    self.bus.send(self.bus_id, welcome);
                }
                self.confirm_empty_publication(pending).await?;
            }
            SendResult::FoundingGroupCreated { welcomes } => {
                let welcomes = self.seal_and_bind(&welcomes, None).await?;
                for welcome in welcomes {
                    self.bus.send(self.bus_id, welcome);
                }
                self.capture_engine_events();
            }
            SendResult::NoChange { .. }
            | SendResult::DisbandRequested { .. }
            | SendResult::LeaveRequested { .. }
            | SendResult::Queued { .. } => {}
        }
        Ok(())
    }

    async fn drain_auto_publish(&mut self) {
        let auto = self.engine_mut().drain_auto_publish();
        let gid = self.default_group.clone();
        for auto in auto {
            let routed = if let Some(gid) = &gid {
                route(auto.msg, gid)
            } else {
                auto.msg
            };
            self.publish_commit_scenario_input(&routed, auto.pending)
                .await;
            let welcomes = self
                .seal_and_bind(&auto.welcomes, Some(auto.pending))
                .await
                .expect("automatic Welcomes seal");
            self.remember_pending_publication(
                auto.pending,
                welcomes
                    .iter()
                    .map(|welcome| welcome.id.clone())
                    .chain(std::iter::once(routed.id.clone())),
            );
            self.remember_pending_confirmation(auto.pending, std::iter::once(routed.id.clone()));
            self.pending_publication_artifacts
                .get_mut(&auto.pending)
                .expect("auto publication was registered")
                .deferred_welcomes = welcomes;
            self.bus.send(self.bus_id, routed);
        }
        let proposals = self.engine_mut().drain_auto_proposals();
        for msg in proposals {
            let queued_intent = self
                .engine_mut()
                .regenerated_queued_intent_for_message(&msg.id);
            let routed = if let Some(gid) = &gid {
                route(msg, gid)
            } else {
                msg
            };
            if let Some(queued_intent) = queued_intent {
                self.regenerated_queued_intents
                    .insert(routed.id.clone(), queued_intent);
            }
            let scenario_input =
                self.next_scenario_input_metadata(ScenarioInputKind::Proposal, None, None);
            self.scenario_input_tracker
                .record_send_attempt(&scenario_input);
            self.scenario_input_tracker
                .record_send_accepted(&scenario_input, false);
            self.register_published_scenario_input(&routed, scenario_input)
                .await;
            self.bus.send(self.bus_id, routed);
        }
    }

    pub fn drain_events(&mut self) -> Vec<GroupEvent> {
        self.capture_engine_events();
        std::mem::take(&mut self.pending_events)
    }

    /// Count matching application payloads in the current observation window
    /// without consuming the events that a later report observation must see.
    pub(crate) fn pending_payload_count(&mut self, expected: &str) -> usize {
        self.capture_engine_events();
        self.pending_events
            .iter()
            .filter_map(|event| match event {
                GroupEvent::MessageReceived { payload, .. } => {
                    Some(decode_harness_app_payload(payload))
                }
                _ => None,
            })
            .filter(|payload| payload.as_slice() == expected.as_bytes())
            .count()
    }

    pub fn epoch(&self) -> EpochId {
        let gid = self.default_group.clone().expect("group");
        self.engine().epoch(&gid).expect("epoch")
    }

    pub fn has_active_group(&self) -> bool {
        self.default_group
            .as_ref()
            .is_some_and(|group_id| self.engine().epoch(group_id).is_ok())
    }

    pub fn members(&self) -> Vec<cgka_traits::group::Member> {
        let gid = self.default_group.clone().expect("group");
        match self.engine().members(&gid) {
            Ok(members) => members,
            Err(error) => {
                let record = self.engine().group_record(&gid).unwrap_or_else(|_| {
                    panic!("members unavailable without terminal group record: {error}")
                });
                assert!(
                    record.disbanded.is_some(),
                    "members unavailable for non-disbanded group: {error}"
                );
                record.members
            }
        }
    }

    /// Current app-facing group name mirrored from signed group-profile state.
    ///
    /// This is a branch-sensitive observable: a `marmot.group.profile.v1`
    /// (`UpdateGroupData`) commit changes only the group name/description, which
    /// epoch and member-count observations cannot distinguish. Two clients stuck
    /// on different competing group-data branches share the same epoch and member
    /// count but observe different names, so convergence oracles compare this to
    /// catch a permanent fork that epoch/member equality alone would miss.
    pub fn group_name(&self) -> String {
        let gid = self.default_group.clone().expect("group");
        self.engine().group_record(&gid).expect("group record").name
    }

    /// Current app-facing group description mirrored from signed group-profile state.
    pub fn group_description(&self) -> String {
        let gid = self.default_group.clone().expect("group");
        self.engine()
            .group_record(&gid)
            .expect("group record")
            .description
    }

    pub fn group_id(&self) -> GroupId {
        self.default_group.clone().expect("group")
    }

    /// Capture the conformance-only canonical state projection for the default
    /// group without exposing the wrapped engine to scenario code.
    pub fn canonical_group_snapshot(
        &self,
    ) -> cgka_engine::conformance_snapshot::ConformanceGroupSnapshot {
        let group_id = self.default_group.clone().expect("group");
        self.engine()
            .conformance_group_snapshot(&group_id)
            .expect("capture canonical group snapshot")
    }

    pub fn canonical_state_snapshot(
        &self,
    ) -> cgka_engine::conformance_snapshot::ConformanceCanonicalStateSnapshot {
        self.try_canonical_state_snapshot()
            .expect("capture canonical state snapshot")
    }

    pub(crate) fn try_canonical_state_snapshot(
        &self,
    ) -> Result<cgka_engine::conformance_snapshot::ConformanceCanonicalStateSnapshot, EngineError>
    {
        let group_id = self
            .default_group
            .clone()
            .ok_or_else(|| EngineError::Other("no default group to snapshot".into()))?;
        self.engine()
            .conformance_canonical_state_snapshot(&group_id)
    }

    pub fn scenario_input_ledger(&mut self) -> Vec<ScenarioInputLedgerEntry> {
        let observed_states = self
            .scenario_input_tracker
            .state_queries()
            .into_iter()
            .map(|(scenario_id, kind, aliases)| {
                let state = self
                    .engine()
                    .conformance_message_state(&aliases)
                    .expect("capture conformance message state");
                (scenario_id, kind, state)
            })
            .collect::<Vec<_>>();
        for (scenario_id, kind, state) in observed_states {
            match state {
                Some(state) => {
                    self.scenario_input_tracker
                        .record_storage_state(&scenario_id, kind, state)
                }
                None => self
                    .scenario_input_tracker
                    .record_storage_absence(&scenario_id),
            }
        }
        self.scenario_input_tracker.snapshot()
    }

    pub fn pending_work_observation(&self) -> PendingWorkObservation {
        let group_id = self.default_group.clone().expect("group");
        let engine = self
            .engine()
            .conformance_pending_work_snapshot(&group_id)
            .expect("capture conformance pending work");
        let bus = self.bus.pending_work_snapshot(self.bus_id);
        PendingWorkObservation {
            engine,
            bus_queued_messages: bus.queued_messages,
            bus_delayed_messages: bus.delayed_messages,
            bus_mailbox_messages: bus.mailbox_messages,
            scenario_inputs_pending: self.scenario_input_tracker.pending_count(),
        }
    }

    pub(crate) fn structural_progress_observation(
        &self,
        client: String,
    ) -> Result<ClientStructuralProgress, EngineError> {
        Ok(ClientStructuralProgress {
            client,
            engine: self
                .default_group
                .as_ref()
                .map(|group_id| {
                    self.engine()
                        .conformance_structural_progress_snapshot(group_id)
                })
                .transpose()?,
            scenario_inputs_pending: self.scenario_input_tracker.pending_count(),
        })
    }

    fn next_app_payload(&mut self, payload: Vec<u8>) -> Vec<u8> {
        let seq = self.app_event_counter;
        self.app_event_counter = self
            .app_event_counter
            .checked_add(1)
            .expect("app event counter exhausted");
        encode_harness_app_payload(&self.engine().self_id(), seq, payload)
    }

    async fn publish_commit_scenario_input(
        &mut self,
        message: &TransportMessage,
        pending: PendingStateRef,
    ) {
        let scenario_input =
            self.next_scenario_input_metadata(ScenarioInputKind::Commit, None, None);
        self.scenario_input_tracker
            .record_send_attempt(&scenario_input);
        self.scenario_input_tracker
            .record_send_accepted(&scenario_input, false);
        let scenario_input = self
            .register_published_scenario_input(message, scenario_input)
            .await;
        self.remember_pending_scenario_input(pending, &scenario_input);
    }

    async fn register_published_scenario_input(
        &mut self,
        message: &TransportMessage,
        mut metadata: ScenarioInputMetadata,
    ) -> ScenarioInputMetadata {
        metadata.aliases = self
            .engine()
            .conformance_message_aliases(&message.id)
            .expect("sender exposes durable scenario-input aliases");
        let content_id = metadata
            .aliases
            .iter()
            .find(|alias| **alias != message.id)
            .cloned()
            .unwrap_or_else(|| message.id.clone());
        self.bus
            .register_scenario_input(message.id.clone(), content_id, metadata.clone());
        self.scenario_input_tracker.record_published(&metadata);
        metadata
    }

    fn next_scenario_input_metadata(
        &mut self,
        kind: ScenarioInputKind,
        logical_id: Option<String>,
        payload: Option<String>,
    ) -> ScenarioInputMetadata {
        let sequence = self.scenario_input_counter;
        self.scenario_input_counter = self
            .scenario_input_counter
            .checked_add(1)
            .expect("scenario input counter exhausted");
        let sender = logical_label_for_member_id(&self.identity)
            .unwrap_or_else(|| hex::encode(&self.identity));
        let scenario_id = self
            .next_scenario_input_id
            .take()
            .unwrap_or_else(|| format!("{sender}/{}-{sequence}", kind.label()));
        ScenarioInputMetadata {
            scenario_id,
            kind,
            sender,
            logical_id,
            payload,
            aliases: Vec::new(),
        }
    }

    fn remember_pending_scenario_input(
        &mut self,
        pending: PendingStateRef,
        metadata: &ScenarioInputMetadata,
    ) {
        self.pending_scenario_inputs
            .insert(pending, metadata.scenario_id.clone());
    }

    fn remember_pending_publication(
        &mut self,
        pending: PendingStateRef,
        message_ids: impl IntoIterator<Item = MessageId>,
    ) {
        self.pending_publication_artifacts
            .entry(pending)
            .or_default()
            .message_ids
            .extend(message_ids);
    }

    fn remember_pending_confirmation(
        &mut self,
        pending: PendingStateRef,
        message_ids: impl IntoIterator<Item = MessageId>,
    ) {
        self.pending_confirmation_artifacts
            .entry(pending)
            .or_default()
            .extend(message_ids);
    }

    /// Return a clone of `msg` whose payload is the peeled MLS wire bytes.
    ///
    /// This keeps replay/projection tests honest about the transport boundary:
    /// harness delivery still uses Nostr-shaped events, while OpenMLS probes
    /// receive the same bytes the engine sees after peeling.
    pub async fn openmls_projection_message(
        &self,
        msg: &TransportMessage,
    ) -> Result<TransportMessage, String> {
        let group_id = match &msg.envelope {
            TransportEnvelope::GroupMessage { .. } => self
                .default_group
                .clone()
                .ok_or_else(|| "must create or join a group first".to_owned())?,
            TransportEnvelope::Welcome { .. } => {
                return Err("welcomes do not carry MLS group-message bytes".into());
            }
        };
        let ctx = self
            .engine()
            .group_context(&group_id)
            .map_err(|e| format!("group context: {e}"))?;
        let snapshot = GroupContextSnapshot::from_context(
            ctx.as_ref(),
            &[transport_nostr_peeler::DEFAULT_EXPORTER_LABEL],
        );
        let peeler = NostrMlsPeeler::default();
        let prepared = peeler
            .prepare_group_message(msg)
            .map_err(|e| format!("peel group message: {e}"))?;
        let peeled = peeler
            .peel_group_message(&prepared, &snapshot)
            .map_err(|e| format!("peel group message: {e}"))?;
        match peeled.content {
            PeeledContent::MlsMessage { bytes } => Ok(TransportMessage {
                payload: bytes,
                ..msg.clone()
            }),
            PeeledContent::Welcome { .. } | PeeledContent::GroupRecovery { .. } => {
                Err("group peeler returned account-inbox content".into())
            }
        }
    }
}

impl HarnessClient {
    pub(crate) fn capture_engine_events(&mut self) {
        let events = self.engine_mut().drain_events();
        let mut delivered_application_events = Vec::new();
        for event in events {
            match &event {
                GroupEvent::GroupJoined {
                    group_id,
                    via_welcome,
                    ..
                } => {
                    let supersedes_default = self.default_group.as_ref().is_some_and(|current| {
                        self.engine()
                            .group_record(group_id)
                            .ok()
                            .and_then(|record| record.reinit_origin)
                            .is_some_and(|origin| origin.old_group_id == *current)
                    });
                    if self.default_group.is_none() || supersedes_default {
                        self.default_group = Some(group_id.clone());
                    }
                    delivered_application_events.push(via_welcome.clone());
                }
                GroupEvent::TransportObjectResourceRefused { message_id, .. } => {
                    // Deferred-peel storage is keyed by the raw transport id,
                    // but alternate peelers and migrated rows may report the
                    // content-derived alias. Treat both durable aliases as the
                    // same scenario input so a released row cannot remain
                    // falsely pending in the black-box ledger.
                    if let Some(scenario_input) = self
                        .bus
                        .scenario_input_for_transport(message_id)
                        .or_else(|| self.bus.scenario_input_for_content(message_id))
                    {
                        self.scenario_input_tracker
                            .record_resource_refused(&scenario_input);
                    }
                }
                GroupEvent::MessageReceived {
                    message_id,
                    payload,
                    ..
                } => {
                    let (logical_id, _) = logical_message_fields(payload);
                    self.scenario_input_tracker
                        .record_delivered_logical(&logical_id);
                    delivered_application_events.push(message_id.clone());
                }
                GroupEvent::AppMessageInvalidated {
                    message_id, reason, ..
                } => {
                    if let Some(scenario_input) = self.bus.scenario_input_for_content(message_id) {
                        self.scenario_input_tracker
                            .record_app_invalidated(&scenario_input, *reason);
                    }
                }
                GroupEvent::CommitRolledBack {
                    invalidated_commit_id,
                    ..
                } => {
                    if let Some(scenario_input) = self
                        .bus
                        .scenario_input_for_transport(invalidated_commit_id)
                        .or_else(|| self.bus.scenario_input_for_content(invalidated_commit_id))
                    {
                        self.scenario_input_tracker
                            .record_commit_invalidated(&scenario_input, "commit_rolled_back");
                    }
                }
                GroupEvent::GroupStateInvalidated {
                    invalidated_commit_id,
                    ..
                } => {
                    if let Some(scenario_input) = self
                        .bus
                        .scenario_input_for_transport(invalidated_commit_id)
                        .or_else(|| self.bus.scenario_input_for_content(invalidated_commit_id))
                    {
                        self.scenario_input_tracker.record_commit_invalidated(
                            &scenario_input,
                            "group_state_invalidated_superseded",
                        );
                    }
                }
                _ => {}
            }
            self.pending_events.push(event);
        }
        self.storage()
            .delete_pending_application_events(&delivered_application_events)
            .expect("captured application events are durably acknowledged");
    }
}

fn logical_message_fields(payload: &[u8]) -> (String, String) {
    let event = MarmotAppEvent::decode(payload).expect("harness application payload decodes");
    (
        event.id,
        String::from_utf8_lossy(&decode_harness_app_payload(payload)).into_owned(),
    )
}

/// Wall-clock second the harness authors its application events from.
///
/// The harness has exactly one clock, and it is the system clock: welcomes are
/// minted by the real `NostrMlsPeeler`, whose rumor `created_at` is
/// `SystemTime::now()`. Application events must be authored on that same clock,
/// because the engine compares an unopenable message's envelope time against
/// the Welcome that installed the local copy (`Group::local_copy_welcome_created_at`).
/// A fixed fixture epoch put every harness application event years behind every
/// harness Welcome, which is not a world any deployment can be in. Captured once
/// per process so a run's events stay mutually ordered by `sequence` alone.
fn harness_clock_base() -> u64 {
    static BASE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *BASE.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or_default()
    })
}

pub fn encode_harness_app_payload(sender: &MemberId, sequence: u64, payload: Vec<u8>) -> Vec<u8> {
    let (content, tags) = match String::from_utf8(payload) {
        Ok(content) => (content, Vec::new()),
        Err(err) => (
            hex::encode(err.into_bytes()),
            vec![vec![
                "harness-payload-encoding".to_owned(),
                "hex".to_owned(),
            ]],
        ),
    };
    MarmotAppEvent::new(
        hex::encode(sender.as_slice()),
        harness_clock_base() + sequence,
        MARMOT_APP_EVENT_KIND_CHAT,
        tags,
        content,
    )
    .encode()
    .expect("harness app event encodes")
}

pub fn decode_harness_app_payload(payload: &[u8]) -> Vec<u8> {
    let Ok(event) = MarmotAppEvent::decode(payload) else {
        return payload.to_vec();
    };
    if event
        .tags
        .iter()
        .any(|tag| tag.as_slice() == ["harness-payload-encoding", "hex"])
        && let Ok(bytes) = hex::decode(&event.content)
    {
        return bytes;
    }
    event.content.into_bytes()
}

fn route(msg: TransportMessage, _gid: &GroupId) -> TransportMessage {
    msg
}

fn encode_admin_policy(admins: Vec<MemberId>) -> Result<Vec<u8>, EngineError> {
    let mut admins = admins
        .into_iter()
        .map(|admin| {
            let bytes = admin.as_slice();
            let admin: [u8; 32] = bytes.try_into().map_err(|_| {
                EngineError::Other(format!(
                    "admin policy requires 32-byte member identities; got {}",
                    bytes.len()
                ))
            })?;
            Ok(admin)
        })
        .collect::<Result<Vec<_>, EngineError>>()?;
    admins.sort();
    admins.dedup();

    let mut admin_bytes = Vec::with_capacity(admins.len() * 32);
    for admin in admins {
        admin_bytes.extend_from_slice(&admin);
    }
    let mut out = Vec::new();
    cgka_traits::app_components::encode_quic_varint(admin_bytes.len() as u64, &mut out)
        .map_err(EngineError::Serialize)?;
    out.extend_from_slice(&admin_bytes);
    Ok(out)
}
