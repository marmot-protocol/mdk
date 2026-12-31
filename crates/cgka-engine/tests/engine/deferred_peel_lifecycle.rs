//! Deferred-peel retry lifecycle (mdk#339): event-driven retries via
//! the peel-context fingerprint gate, the per-row retry budget, the per-group
//! flood cap on retained `PeelDeferred` rows, and post-peel pre-membership
//! classification against `Group::join_epoch`.

#![expect(
    clippy::disallowed_methods,
    reason = "tests read stored records directly to assert what the engine persisted"
)]

use crate::support;
use crate::support::{
    EpochGatePeeler, ManualMonotonicClock, app_payload_for, commit_and_confirm, evolution, hash_id,
    pad32, route, welcome_for,
};
use cgka_engine::canonicalization::CanonicalizationPolicy;
use cgka_engine::message_processor::MAX_PEEL_DEFERRED_ROWS_PER_GROUP;
use cgka_engine::{Engine, EngineBuilder, ManualConvergenceClock, SystemMonotonicClock};
use cgka_traits::app_components::{
    AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, default_group_components,
    encode_nostr_routing_v1,
};
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::engine::GroupHydrationQuarantineReason;
use cgka_traits::engine::{
    CgkaEngine, CreateGroupRequest, GroupEvent, KeyPackage, SendIntent, SendResult,
};
use cgka_traits::error::PeelerError;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{
    DeferralLineage, InboundResourceLimit, IngestOutcome, PeeledMessage, StaleReason,
};
use cgka_traits::maintenance::MonotonicClock;
use cgka_traits::message::{MessageRecord, MessageState};
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::storage::GroupStorage;
use cgka_traits::storage::{
    ConvergencePassStorage, DeferredPeelGeneration, DeferredPeelGenerationStorage, MessageStorage,
    OutboundIntentStorage, StorageError, StorageProvider,
};
use cgka_traits::transport::{EncryptedPayload, TransportEnvelope, TransportMessage};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use storage_sqlite::SqliteAccountStorage;
use support::epoch_sealed_peeler::EpochSealedPeeler;
use support::proof_signer;
use support::raw_inbox::{join_raw, seal_and_bind};

fn content_id(msg: &TransportMessage) -> MessageId {
    MessageId::new(Sha256::digest(&msg.payload).to_vec())
}

/// Pass-through peeler that fails `DecryptFailed` for messages wrapped at an
/// epoch beyond the receiver's context — the same gate as the
/// shared `EpochGatePeeler` — while counting every
/// peel attempt per raw transport message id, so tests can assert exactly
/// when the engine re-peels a deferred row.
#[derive(Clone, Default)]
struct CountingEpochGatePeeler {
    peel_attempts: Arc<Mutex<HashMap<MessageId, u64>>>,
    withheld: Arc<Mutex<Option<MessageId>>>,
}

impl CountingEpochGatePeeler {
    fn attempts_for(&self, id: &MessageId) -> u64 {
        self.peel_attempts
            .lock()
            .unwrap()
            .get(id)
            .copied()
            .unwrap_or(0)
    }
}

impl TransportPeeler for CountingEpochGatePeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        *self
            .peel_attempts
            .lock()
            .unwrap()
            .entry(msg.message.id.clone())
            .or_insert(0) += 1;
        if self.withheld.lock().unwrap().as_ref() == Some(&msg.message.id) {
            return Err(PeelerError::DecryptFailed);
        }
        EpochGatePeeler.peel_group_message(msg, ctx)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        EpochGatePeeler.wrap_group_message(payload, ctx)
    }
}

/// Supplies only a returned infrastructure fault. Message bytes, epoch
/// readability, and all application delivery still use the ordinary fixture.
#[derive(Clone, Default)]
struct UnavailableEpochGatePeeler {
    unavailable: Arc<AtomicBool>,
}

impl TransportPeeler for UnavailableEpochGatePeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(PeelerError::Backend("injected peeler unavailable".into()));
        }
        EpochGatePeeler.peel_group_message(msg, ctx)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        EpochGatePeeler.wrap_group_message(payload, ctx)
    }
}

/// Epoch-gated peeler that advances the clock on a selected foreground attempt.
#[derive(Clone)]
struct BudgetedEpochGatePeeler {
    gated: Arc<AtomicBool>,
    gated_attempts: Arc<AtomicU64>,
    exhaust_budget_on_attempt: Arc<AtomicU64>,
    clock: Arc<ManualMonotonicClock>,
}

/// Epoch-faithful peeler that charges each peel to the injected monotonic clock.
#[derive(Clone)]
struct ClockedEpochSealedPeeler {
    clock: Arc<ManualMonotonicClock>,
    peel_cost_ms: Arc<AtomicU64>,
    first_peels: Arc<Mutex<HashMap<MessageId, Duration>>>,
}

impl ClockedEpochSealedPeeler {
    fn new() -> Self {
        Self {
            clock: Arc::new(ManualMonotonicClock::default()),
            peel_cost_ms: Arc::new(AtomicU64::new(0)),
            first_peels: Arc::default(),
        }
    }
}

impl TransportPeeler for ClockedEpochSealedPeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        let cost_ms = self.peel_cost_ms.load(Ordering::SeqCst);
        if cost_ms != 0 {
            self.first_peels
                .lock()
                .unwrap()
                .entry(msg.message.id.clone())
                .or_insert_with(|| self.clock.elapsed());
            self.clock.advance_ms(cost_ms);
        }
        EpochSealedPeeler.peel_group_message(msg, ctx)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        EpochSealedPeeler.wrap_group_message(payload, ctx)
    }
}

impl BudgetedEpochGatePeeler {
    fn new() -> Self {
        Self {
            gated: Arc::new(AtomicBool::new(false)),
            gated_attempts: Arc::new(AtomicU64::new(0)),
            exhaust_budget_on_attempt: Arc::new(AtomicU64::new(u64::MAX)),
            clock: Arc::new(ManualMonotonicClock::default()),
        }
    }

    fn exhaust_budget_on_attempt(&self, attempt: u64) {
        self.gated_attempts.store(0, Ordering::SeqCst);
        self.exhaust_budget_on_attempt
            .store(attempt, Ordering::SeqCst);
        self.gated.store(true, Ordering::SeqCst);
    }

    fn gated_attempts(&self) -> u64 {
        self.gated_attempts.load(Ordering::SeqCst)
    }

    fn unblock(&self) {
        self.gated.store(false, Ordering::SeqCst);
    }
}

impl TransportPeeler for BudgetedEpochGatePeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        if self.gated.load(Ordering::SeqCst) {
            let attempt = self.gated_attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if attempt == self.exhaust_budget_on_attempt.load(Ordering::SeqCst) {
                self.clock.advance_ms(25);
            }
        }
        EpochGatePeeler.peel_group_message(msg, ctx)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        EpochGatePeeler.wrap_group_message(payload, ctx)
    }
}

fn legacy_builder(
    name: &[u8],
    storage: SqliteAccountStorage,
) -> EngineBuilder<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .legacy_compatibility_profile()
        .identity(pad32(name))
        .account_identity_proof_signer(proof_signer(name))
}

fn build_client(name: &[u8]) -> Engine<SqliteAccountStorage> {
    legacy_builder(name, SqliteAccountStorage::in_memory_for_test().unwrap())
        .peeler(Box::new(CountingEpochGatePeeler::default()))
        .build()
        .unwrap()
}

fn build_without_quiescence(
    builder: EngineBuilder<SqliteAccountStorage>,
) -> Engine<SqliteAccountStorage> {
    let mut engine = builder.build().unwrap();
    engine
        .set_convergence_policy(CanonicalizationPolicy {
            settlement_quiescence_ms: 0,
            ..CanonicalizationPolicy::default()
        })
        .expect("convergence policy accepted");
    engine
}

fn build_counting_client(
    name: &[u8],
) -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    CountingEpochGatePeeler,
) {
    let peeler = CountingEpochGatePeeler::default();
    build_gated_client(name, peeler, Arc::new(SystemMonotonicClock::default()))
}

fn build_gated_client<P>(
    name: &[u8],
    peeler: P,
    clock: Arc<dyn MonotonicClock>,
) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage, P)
where
    P: TransportPeeler + Clone + 'static,
{
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let engine = build_without_quiescence(
        legacy_builder(name, storage.clone())
            .peeler(Box::new(peeler.clone()))
            .monotonic_clock(clock),
    );
    (engine, storage, peeler)
}

fn clocked_carol(
    storage: SqliteAccountStorage,
    clock: ManualConvergenceClock,
) -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    CountingEpochGatePeeler,
) {
    let peeler = CountingEpochGatePeeler::default();
    let engine = build_without_quiescence(
        legacy_builder(b"carol", storage.clone())
            .peeler(Box::new(peeler.clone()))
            .convergence_clock(Arc::new(clock)),
    );
    (engine, storage, peeler)
}

fn build_budgeted_client(
    name: &[u8],
) -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    BudgetedEpochGatePeeler,
) {
    let peeler = BudgetedEpochGatePeeler::new();
    build_gated_client(name, peeler.clone(), peeler.clock.clone())
}

fn build_epoch_sealed_client_with_storage(
    name: &[u8],
    storage: SqliteAccountStorage,
) -> Engine<SqliteAccountStorage> {
    build_epoch_sealed_client_with_storage_and_peeler(
        name,
        storage,
        EpochSealedPeeler,
        Arc::new(SystemMonotonicClock::default()),
    )
}

fn build_epoch_sealed_client_with_storage_and_peeler<P>(
    name: &[u8],
    storage: SqliteAccountStorage,
    peeler: P,
    monotonic: Arc<dyn MonotonicClock>,
) -> Engine<SqliteAccountStorage>
where
    P: TransportPeeler + 'static,
{
    let mut supported_components: Vec<_> = default_group_components().into_iter().collect();
    supported_components.push(NOSTR_ROUTING_COMPONENT_ID);
    build_without_quiescence(
        legacy_builder(name, storage)
            .supported_app_components(supported_components)
            .peeler(Box::new(peeler))
            .monotonic_clock(monotonic),
    )
}

fn build_epoch_sealed_client(name: &[u8]) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let engine = build_epoch_sealed_client_with_storage(name, storage.clone());
    (engine, storage)
}

fn clocked_sealed_carol(
    name: &[u8],
) -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    ManualConvergenceClock,
) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let clock = ManualConvergenceClock::new(0, 1_700_000_000_000);
    let engine = legacy_builder(name, storage.clone())
        .peeler(Box::new(EpochSealedPeeler))
        .convergence_clock(Arc::new(clock.clone()))
        .build()
        .unwrap();
    (engine, storage, clock)
}

fn create_legacy_group(
    creator: &mut Engine<SqliteAccountStorage>,
    name: &str,
    members: Vec<KeyPackage>,
    initial_admins: Vec<MemberId>,
    app_components: Vec<AppComponentData>,
) -> (GroupId, Vec<TransportMessage>) {
    let (group_id, create) = creator
        .create_group(CreateGroupRequest {
            name: name.into(),
            description: String::new(),
            members,
            required_features: vec![],
            app_components,
            initial_admins,
        })
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = create else {
        panic!("expected GroupCreated, got {create:?}");
    };
    let welcomes = seal_and_bind(creator, &welcomes);
    creator.confirm_published(pending).unwrap();
    (group_id, welcomes)
}

fn create_owned_group(
    creator: &mut Engine<SqliteAccountStorage>,
    name: &str,
    members: Vec<KeyPackage>,
) -> (GroupId, Vec<TransportMessage>) {
    let admins = vec![creator.self_id()];
    create_legacy_group(creator, name, members, admins, vec![])
}

fn invite(group_id: &GroupId, key_package: KeyPackage) -> SendIntent {
    SendIntent::Invite {
        group_id: group_id.clone(),
        key_packages: vec![key_package],
        initial_admins: vec![],
    }
}

fn invite_with_welcomes(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    key_package: KeyPackage,
) -> (TransportMessage, Vec<TransportMessage>) {
    match engine.send(invite(group_id, key_package)).unwrap() {
        SendResult::GroupEvolution {
            msg,
            pending,
            welcomes,
        } => {
            let welcomes = seal_and_bind(engine, &welcomes);
            engine.confirm_published(pending).unwrap();
            (msg, welcomes)
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    }
}

fn self_update(engine: &mut Engine<SqliteAccountStorage>, group_id: &GroupId) -> TransportMessage {
    commit_and_confirm(
        engine,
        SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        },
    )
}

fn remove_member(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    member: MemberId,
) -> TransportMessage {
    commit_and_confirm(
        engine,
        SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![member],
        },
    )
}

fn rename(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    name: impl Into<String>,
) -> TransportMessage {
    commit_and_confirm(
        engine,
        SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some(name.into()),
            description: None,
        },
    )
}

fn app_intent(
    engine: &Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    content: &str,
) -> SendIntent {
    SendIntent::AppMessage {
        group_id: group_id.clone(),
        payload: app_payload_for(engine, content),
        expected_epoch: None,
        only_to_members: None,
    }
}

fn send_app(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    content: &str,
) -> TransportMessage {
    let result = engine
        .send(app_intent(engine, group_id, content))
        .expect("send app");
    match result {
        SendResult::ApplicationMessage { msg, .. } => route(msg, group_id),
        other => panic!("expected app message, got {other:?}"),
    }
}

fn deferred_rows(storage: &SqliteAccountStorage, group_id: &GroupId) -> Vec<MessageRecord> {
    storage
        .list_messages_in_states(group_id, &[MessageState::PeelDeferred], EpochId(0))
        .unwrap()
}

#[track_caller]
fn assert_deferred(outcome: IngestOutcome) {
    assert!(
        matches!(outcome, IngestOutcome::TransportDeferred { .. }),
        "expected TransportDeferred, got {outcome:?}"
    );
}

fn capacity_refused(outcome: IngestOutcome) -> bool {
    matches!(
        outcome,
        IngestOutcome::ResourceRefused {
            resource: InboundResourceLimit::TransportDeferredCapacity,
            ..
        }
    )
}

fn rewrap(template: TransportMessage, id: impl Into<Vec<u8>>) -> TransportMessage {
    TransportMessage {
        id: MessageId::new(id.into()),
        ..template
    }
}

fn defer_and_measure(
    engine: &mut Engine<SqliteAccountStorage>,
    storage: &SqliteAccountStorage,
    msg: TransportMessage,
) -> usize {
    let id = msg.id.clone();
    assert_deferred(engine.ingest(msg).unwrap());
    storage.get_message(&id).unwrap().payload.len()
}

#[track_caller]
fn assert_group_b_cost(
    engine: &mut Engine<SqliteAccountStorage>,
    storage: &SqliteAccountStorage,
    msg: TransportMessage,
    bytes_b: usize,
) {
    assert_eq!(
        defer_and_measure(engine, storage, msg),
        bytes_b,
        "every group-B row must cost the same, or the budget arithmetic below is wrong"
    );
}

/// Common scaffold: alice owns the group; carol (counting epoch-gate peeler)
/// joins at epoch 1. Alice then advances to epoch 2 (invite david) and 3
/// (invite eve) without delivering those commits. Returns the two withheld
/// commits so tests choose what carol sees.
fn carol_behind_two_epochs() -> (
    Engine<SqliteAccountStorage>,
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    CountingEpochGatePeeler,
    GroupId,
    TransportMessage,
    TransportMessage,
) {
    carol_behind_two_epochs_with(build_counting_client(b"carol"))
}

fn carol_behind_two_epochs_with<P>(
    carol: (Engine<SqliteAccountStorage>, SqliteAccountStorage, P),
) -> (
    Engine<SqliteAccountStorage>,
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    P,
    GroupId,
    TransportMessage,
    TransportMessage,
) {
    let mut alice = build_client(b"alice");
    let (mut carol, carol_storage, carol_peeler) = carol;
    let mut david = build_client(b"david");
    let mut eve = build_client(b"eve");

    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, welcomes) =
        create_owned_group(&mut alice, "deferred-peel-lifecycle", vec![carol_kp]);
    join_raw(&mut carol, welcome_for(&welcomes, b"carol")).unwrap();
    carol.drain_events();

    let david_kp = david.fresh_key_package().unwrap();
    let (commit_to_epoch2, pending) = evolution(alice.send(invite(&group_id, david_kp)).unwrap());
    let commit_to_epoch2 = route(commit_to_epoch2, &group_id);
    alice.confirm_published(pending).unwrap();

    let eve_kp = eve.fresh_key_package().unwrap();
    let (commit_to_epoch3, pending) = evolution(alice.send(invite(&group_id, eve_kp)).unwrap());
    let commit_to_epoch3 = route(commit_to_epoch3, &group_id);
    alice.confirm_published(pending).unwrap();

    (
        alice,
        carol,
        carol_storage,
        carol_peeler,
        group_id,
        commit_to_epoch2,
        commit_to_epoch3,
    )
}

fn add_group_two_epochs_ahead(
    alice: &mut Engine<SqliteAccountStorage>,
    carol: &mut Engine<SqliteAccountStorage>,
) -> GroupId {
    let mut david = build_client(b"david-second-group");
    let mut eve = build_client(b"eve-second-group");
    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, welcomes) =
        create_owned_group(alice, "second-deferred-peel-group", vec![carol_kp]);
    join_raw(carol, welcome_for(&welcomes, b"carol")).unwrap();
    carol.drain_events();

    for key_package in [
        david.fresh_key_package().unwrap(),
        eve.fresh_key_package().unwrap(),
    ] {
        commit_and_confirm(alice, invite(&group_id, key_package));
    }

    group_id
}

/// Build a deterministic two-branch graph and retain `backlog` wrappers of one
/// rival-branch application message. Peeling any wrapper adds no commit digest,
/// so every background slice observes the exact same context fingerprint.
fn contested_rival_app_backlog(
    backlog: usize,
) -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    GroupId,
    Engine<SqliteAccountStorage>,
) {
    contested_rival_app_backlog_with_peeler(
        backlog,
        EpochSealedPeeler,
        Arc::new(SystemMonotonicClock::default()),
    )
}

/// The incumbent, whose engine the tests drive, peels with `incumbent_peeler`
/// and reads `incumbent_monotonic`.
fn contested_rival_app_backlog_with_peeler<P>(
    backlog: usize,
    incumbent_peeler: P,
    incumbent_monotonic: Arc<dyn MonotonicClock>,
) -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    GroupId,
    Engine<SqliteAccountStorage>,
)
where
    P: TransportPeeler + 'static,
{
    let incumbent_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut incumbent = build_epoch_sealed_client_with_storage_and_peeler(
        b"candidate-cache-incumbent",
        incumbent_storage.clone(),
        incumbent_peeler,
        incumbent_monotonic,
    );
    let (mut rival, _rival_storage) = build_epoch_sealed_client(b"candidate-cache-rival");
    let (mut david, _david_storage) = build_epoch_sealed_client(b"candidate-cache-david");
    let (mut eve, _eve_storage) = build_epoch_sealed_client(b"candidate-cache-eve");

    let rival_kp = rival.fresh_key_package().unwrap();
    let routing = NostrRoutingV1::new([0x43; 32], vec!["wss://relay.example".into()]).unwrap();
    let (group_id, welcomes) = create_legacy_group(
        &mut incumbent,
        "candidate-cache",
        vec![rival_kp],
        vec![rival.self_id()],
        vec![AppComponentData {
            component_id: NOSTR_ROUTING_COMPONENT_ID,
            data: encode_nostr_routing_v1(&routing).unwrap(),
        }],
    );
    join_raw(&mut rival, welcome_for(&welcomes, b"candidate-cache-rival")).unwrap();

    let david_kp = david.fresh_key_package().unwrap();
    let (incumbent_commit, incumbent_welcomes) =
        invite_with_welcomes(&mut incumbent, &group_id, david_kp);
    join_raw(
        &mut david,
        welcome_for(&incumbent_welcomes, b"candidate-cache-david"),
    )
    .unwrap();

    let eve_kp = eve.fresh_key_package().unwrap();
    let rival_root = commit_and_confirm(&mut rival, invite(&group_id, eve_kp));

    // The own commit is already durably stamped by confirm. Retain its wire
    // value too so the setup is explicit about both sides of the contested
    // graph and cannot be optimized into an unused local evolution.
    let _ = incumbent_commit;
    let TransportEnvelope::GroupMessage {
        transport_group_id: rival_route,
    } = &rival_root.envelope
    else {
        panic!("rival root must be a routed group message");
    };
    assert_ne!(
        rival_route.as_slice(),
        group_id.as_slice(),
        "transport routing id must stay distinct from the MLS group id"
    );
    assert!(matches!(
        incumbent.ingest(rival_root).unwrap(),
        IngestOutcome::Buffered { .. }
    ));

    let rival_app = send_app(&mut rival, &group_id, "rival branch witness");
    for index in 0..backlog {
        let wrapper = rewrap(
            rival_app.clone(),
            format!("candidate-cache-wrapper-{index}"),
        );
        assert_deferred(incumbent.ingest(wrapper).unwrap());
    }
    assert_eq!(deferred_rows(&incumbent_storage, &group_id).len(), backlog);

    (incumbent, incumbent_storage, group_id, david)
}

#[test]
fn sliced_candidate_peeling_retains_engine_progress_until_delivery() {
    use cgka_traits::storage::{ConvergencePassStorage, StorageProvider};

    let (mut incumbent, storage, group_id, _same_branch_peer) = contested_rival_app_backlog(1);
    incumbent.set_replay_slice_probe_limit_for_tests(1);
    incumbent.drain_events();
    let raw_id = deferred_rows(&storage, &group_id)[0].id.clone();
    let expected_sender = MemberId::new(pad32(b"candidate-cache-rival"));
    let expected_payload = MarmotAppEvent::new(
        hex::encode(expected_sender.as_slice()),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "rival branch witness",
    )
    .encode()
    .unwrap();
    let mut events = Vec::new();
    let mut pending_peel_slices = 0;
    let mut restored_peel_slices = 0;
    let mut complete = false;
    for _ in 0..128 {
        let before_metrics = incumbent.engine_metrics();
        let canonical_complete = storage
            .convergence_pass(&group_id)
            .unwrap()
            .is_some_and(|pass| pass.phase == cgka_traits::ConvergencePassPhase::Completed);
        let before_group = storage.get_group(&group_id).unwrap();
        let before_mls = storage.group_replay_state_fingerprint(&group_id).unwrap();
        let before_rows = deferred_rows(&storage, &group_id);
        let settled = incumbent.advance_convergence_inputs(&group_id).unwrap();
        let after_metrics = incumbent.engine_metrics();
        // A miss without a completed enumeration identifies the engine's
        // peel continuation, separately from earlier canonical replay slices.
        let peel_pending = after_metrics.deferred_peel_candidate_cache_misses
            > before_metrics.deferred_peel_candidate_cache_misses
            && after_metrics.deferred_peel_candidate_enumerations
                == before_metrics.deferred_peel_candidate_enumerations;
        if peel_pending {
            pending_peel_slices += 1;
            assert!(!settled, "a partial context set cannot report completion");
            assert_eq!(
                deferred_rows(&storage, &group_id),
                before_rows,
                "enumeration does not mark an unattempted raw row"
            );
            if canonical_complete {
                // Once canonical selection finished, subsequent pending peel
                // slices have no legitimate durable canonical mutation.
                assert_eq!(storage.get_group(&group_id).unwrap(), before_group);
                assert!(storage.group_replay_state_fingerprint(&group_id).unwrap() == before_mls);
                assert_eq!(
                    incumbent.group_context(&group_id).unwrap().epoch(),
                    before_group.epoch
                );
                restored_peel_slices += 1;
            }
        }
        let emitted = incumbent.drain_events();
        if peel_pending {
            assert!(
                !emitted
                    .iter()
                    .any(|event| matches!(event, GroupEvent::MessageReceived { .. })),
                "partial enumeration cannot publish application output"
            );
        }
        events.extend(emitted);
        if settled
            && storage
                .list_deferred_message_metadata(&group_id)
                .unwrap()
                .is_empty()
            && events.iter().any(|event| {
                matches!(event,
                    GroupEvent::MessageReceived { sender, payload, .. }
                        if sender == &expected_sender && payload == &expected_payload
                )
            })
        {
            complete = true;
            break;
        }
    }
    assert!(
        pending_peel_slices > 0,
        "exercise the engine peel continuation"
    );
    assert!(
        restored_peel_slices > 0,
        "observe restored state between peel slices"
    );
    eprintln!(
        "engine peel continuation: pending_slices={pending_peel_slices}, restored_slices={restored_peel_slices}"
    );
    assert!(
        complete,
        "one-probe turns must eventually finish the retained rival application"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        storage.get_message(&raw_id).unwrap().state,
        MessageState::Processed
    );
    for _ in 0..2 {
        incumbent.advance_convergence_inputs(&group_id).unwrap();
        events.extend(incumbent.drain_events());
    }
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event,
                GroupEvent::MessageReceived { group_id: id, sender, payload, .. }
                    if id == &group_id && sender == &expected_sender && payload == &expected_payload
            ))
            .count(),
        1,
        "resuming and draining again must not duplicate delivery"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, GroupEvent::AppMessageInvalidated { .. }))
    );
    assert_eq!(
        storage
            .list_pending_application_events()
            .unwrap()
            .iter()
            .filter(|event| matches!(event,
                GroupEvent::MessageReceived { sender, payload, .. }
                    if sender == &expected_sender && payload == &expected_payload
            ))
            .count(),
        1
    );
}

#[test]
fn unchanged_192_row_contested_backlog_enumerates_candidates_once() {
    let (mut incumbent, storage, group_id, _same_branch_peer) = contested_rival_app_backlog(192);

    let mut handled = 0usize;
    for _ in 0..3 {
        let progressed = incumbent.retry_deferred_peels(&group_id).unwrap();
        assert_eq!(progressed, 64, "background work must stay slice-bounded");
        handled += progressed;
    }

    assert_eq!(handled, 192);
    assert!(
        deferred_rows(&storage, &group_id).is_empty(),
        "every raw wrapper must leave the deferred lifecycle"
    );
    let metrics = incumbent.engine_metrics();
    assert_eq!(metrics.deferred_peel_candidate_enumerations, 1);
    assert_eq!(metrics.deferred_peel_candidate_cache_misses, 1);
    assert_eq!(metrics.deferred_peel_candidate_cache_hits, 2);
    assert_eq!(metrics.deferred_peel_candidate_cache_invalidations, 1);
    assert_eq!(metrics.deferred_peel_candidate_contexts, 2);
    assert_eq!(
        metrics.deferred_peel_candidate_context_depth.sample_count(),
        2
    );
    assert_eq!(
        metrics
            .deferred_peel_candidate_context_depth
            .approx_percentile(1.0),
        Some(1)
    );
    assert_eq!(
        metrics.deferred_peel_candidate_replay_probes, 4,
        "candidate replay work must be independent of the number of slices"
    );
    assert_eq!(
        metrics
            .deferred_peel_candidate_enumeration_ms
            .sample_count(),
        1
    );
    assert_eq!(
        metrics.deferred_peel_sweeps, 4,
        "three work slices plus the generation-completion empty sweep"
    );
}

#[test]
fn changed_fingerprint_enumerates_exactly_one_new_candidate_generation() {
    let (mut incumbent, storage, group_id, mut same_branch_peer) = contested_rival_app_backlog(256);

    assert_eq!(incumbent.retry_deferred_peels(&group_id).unwrap(), 64);
    assert_eq!(incumbent.retry_deferred_peels(&group_id).unwrap(), 64);
    let before_change = incumbent.engine_metrics();
    assert_eq!(before_change.deferred_peel_candidate_enumerations, 1);
    assert_eq!(before_change.deferred_peel_candidate_cache_hits, 1);

    // A valid commit on the incumbent lineage adds one stored convergence
    // input without adopting the rival branch. The commit digest is part of
    // the existing fingerprint semantics, so the remaining rows form one new
    // exact generation.
    let new_input = self_update(&mut same_branch_peer, &group_id);
    assert!(matches!(
        incumbent.ingest(new_input).unwrap(),
        IngestOutcome::Buffered { .. }
    ));

    assert_eq!(incumbent.retry_deferred_peels(&group_id).unwrap(), 64);
    assert_eq!(incumbent.retry_deferred_peels(&group_id).unwrap(), 64);
    assert!(deferred_rows(&storage, &group_id).is_empty());
    let after_change = incumbent.engine_metrics();
    assert_eq!(
        after_change.deferred_peel_candidate_enumerations,
        before_change.deferred_peel_candidate_enumerations + 1,
        "one changed fingerprint must cause exactly one new enumeration"
    );
    assert_eq!(after_change.deferred_peel_candidate_cache_misses, 2);
    assert_eq!(after_change.deferred_peel_candidate_cache_hits, 2);
    assert!(after_change.deferred_peel_candidate_cache_invalidations >= 2);
}

#[test]
fn restart_discards_candidate_context_cache_and_recomputes_once() {
    let (mut incumbent, storage, group_id, _same_branch_peer) = contested_rival_app_backlog(192);
    assert_eq!(incumbent.retry_deferred_peels(&group_id).unwrap(), 64);
    assert_eq!(
        incumbent
            .engine_metrics()
            .deferred_peel_candidate_enumerations,
        1
    );
    drop(incumbent);

    let mut restarted =
        build_epoch_sealed_client_with_storage(b"candidate-cache-incumbent", storage.clone());
    restarted.hydrate_all_stored_groups().unwrap();
    let mut progressed = 0usize;
    for _ in 0..3 {
        progressed += restarted.retry_deferred_peels(&group_id).unwrap();
        if restarted
            .engine_metrics()
            .deferred_peel_candidate_enumerations
            > 0
        {
            break;
        }
    }
    assert_eq!(progressed, 64);
    let metrics = restarted.engine_metrics();
    assert_eq!(
        metrics.deferred_peel_candidate_enumerations, 1,
        "a restarted engine must enumerate instead of loading secret contexts"
    );
    assert_eq!(metrics.deferred_peel_candidate_cache_misses, 1);
    assert_eq!(metrics.deferred_peel_candidate_cache_hits, 0);
}

#[test]
fn foreground_send_budget_queues_47_and_64_row_backlogs() {
    assert_eq!(
        cgka_engine::message_processor::FOREGROUND_DEFERRED_PEEL_BUDGET_MS,
        250
    );
    assert_eq!(
        cgka_engine::message_processor::MAX_FOREGROUND_DEFERRED_ROWS,
        4
    );

    for backlog in [47_usize, 64] {
        let client = build_budgeted_client(b"carol");
        let (mut alice, mut carol, storage, peeler, group_id, _commit2, _commit3) =
            carol_behind_two_epochs_with(client);

        let template = send_app(&mut alice, &group_id, "foreground deferred backlog");
        for index in 0..backlog {
            let wrapped = rewrap(template.clone(), format!("foreground-{backlog}-{index}"));
            assert_deferred(carol.ingest(wrapped).unwrap());
        }
        let before = storage.list_deferred_message_metadata(&group_id).unwrap();
        assert_eq!(before.len(), backlog);

        carol.set_foreground_deferred_peel_budget(25, 4);
        peeler.exhaust_budget_on_attempt(1);

        let result = carol
            .send(app_intent(&carol, &group_id, "queued application"))
            .unwrap();
        let app_intent_id = match result {
            SendResult::Queued { intent_id, .. } => intent_id,
            other => panic!("expected queued application, got {other:?}"),
        };
        assert_eq!(peeler.gated_attempts(), 1);
        let after = storage.list_deferred_message_metadata(&group_id).unwrap();
        assert_eq!(
            after[0]
                .deferred_peel
                .as_ref()
                .unwrap()
                .distinct_context_attempts,
            1,
            "the row that uses up the budget still completes its attempt"
        );
        assert_eq!(
            after[1..],
            before[1..],
            "the budget must leave all later rows untouched"
        );
        assert_eq!(
            storage
                .list_queued_outbound_intents(&group_id)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(1));
        // Isolate each intent class while retaining the same deferred backlog.
        storage
            .delete_queued_outbound_intent(&app_intent_id)
            .unwrap();

        // The same shared preflight queues proposal- and commit-producing
        // requests without constructing either wire artifact.
        peeler.exhaust_budget_on_attempt(1);
        let leave = carol
            .send(SendIntent::Leave {
                group_id: group_id.clone(),
            })
            .unwrap();
        let leave_intent_id = match leave {
            SendResult::Queued { intent_id, .. } => intent_id,
            other => panic!("expected queued proposal, got {other:?}"),
        };
        let resumed = storage.list_deferred_message_metadata(&group_id).unwrap();
        assert_eq!(resumed[0], after[0]);
        assert_eq!(
            resumed[1]
                .deferred_peel
                .as_ref()
                .unwrap()
                .distinct_context_attempts,
            1,
            "the next sweep attempts the row the budget left behind"
        );
        storage
            .delete_queued_outbound_intent(&leave_intent_id)
            .unwrap();
        peeler.exhaust_budget_on_attempt(1);
        assert!(matches!(
            carol
                .send(SendIntent::SelfUpdate {
                    group_id: group_id.clone(),
                })
                .unwrap(),
            SendResult::Queued { .. }
        ));
        assert_eq!(
            storage
                .list_queued_outbound_intents(&group_id)
                .unwrap()
                .len(),
            1
        );

        let metrics = carol.engine_metrics();
        assert_eq!(metrics.foreground_deferred_budget_exhausted, 3);
        assert_eq!(metrics.outbound_wire_prepare_ms.sample_count(), 0);
        assert_eq!(metrics.outbound_queue_accept_ms.sample_count(), 3);
    }
}

#[test]
fn deferred_peel_scheduler_wakes_for_new_context_before_residence_expiry() {
    let (_alice, mut carol, _storage, _peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs();
    assert_deferred(carol.ingest(commit3).unwrap());
    assert_eq!(
        carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
        Some(0)
    );
    carol.retry_deferred_peels(&group_id).unwrap();
    assert!(
        carol
            .deferred_peel_cutoff_delay_ms(&group_id)
            .unwrap()
            .is_some_and(|delay| delay > 0),
        "unchanged context sleeps until expiry rather than spinning"
    );
    carol.ingest(commit2).unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    assert_eq!(
        carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
        Some(0),
        "the newly available decryption context needs an immediate scheduler wake"
    );
    carol.advance_convergence_inputs(&group_id).unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(3));
    assert_eq!(
        carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
        None
    );
}

/// The core #339 fix: a deferred row is not re-peeled while the
/// (epoch, snapshot-set) peel context is unchanged — after one unproductive
/// full cycle over the backlog, whole sweeps are skipped.
#[test]
fn deferred_peel_new_row_invalidates_unchanged_fast_path() {
    let (_alice, mut carol, carol_storage, carol_peeler, group_id, _commit2, commit3) =
        carol_behind_two_epochs();

    // The epoch-3 commit does not peel at carol's epoch 1: deferred.
    assert_deferred(carol.ingest(commit3.clone()).unwrap());
    assert_eq!(
        carol_storage.get_message(&commit3.id).unwrap().state,
        MessageState::PeelDeferred
    );

    // First drain performs one sweep (one re-peel attempt), makes no
    // progress, and arms the context gate.
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    let attempts_after_first_sweep = carol_peeler.attempts_for(&commit3.id);

    // Nothing changed: subsequent drains must not re-peel the row at all.
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_001)
        .unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_002)
        .unwrap();

    assert_eq!(
        carol_peeler.attempts_for(&commit3.id),
        attempts_after_first_sweep,
        "unchanged peel context must skip deferred-peel sweeps entirely"
    );
    assert_eq!(
        carol_storage.get_message(&commit3.id).unwrap().state,
        MessageState::PeelDeferred,
        "row stays retained while the context is unchanged"
    );

    // A newly retained wrapper has not been examined with candidate branch
    // contexts merely because older rows completed this fingerprint. It must
    // invalidate the historical-only fast path and receive one sweep attempt.
    let new_wrapper = rewrap(commit3.clone(), "new-wrapper-same-context");
    assert_deferred(carol.ingest(new_wrapper.clone()).unwrap());
    let after_live_attempt = carol_peeler.attempts_for(&new_wrapper.id);
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_003)
        .unwrap();
    assert_eq!(
        carol_peeler.attempts_for(&new_wrapper.id),
        after_live_attempt + 1,
        "new row must be examined under the current full peel context"
    );
}

#[test]
fn deferred_lifecycle_normalization_is_pending_not_budget_exhaustion() {
    let (_alice, mut carol, storage, _peeler, group_id, _commit2, commit3) =
        carol_behind_two_epochs();
    for index in 0..5 {
        let wrapper = rewrap(commit3.clone(), format!("legacy-lifecycle-{index}"));
        assert_deferred(carol.ingest(wrapper.clone()).unwrap());
        let mut legacy = storage.get_message(&wrapper.id).unwrap();
        legacy.deferred_peel = None;
        storage.put_message(&legacy).unwrap();
    }
    assert!(matches!(
        carol
            .send(app_intent(
                &carol,
                &group_id,
                "send after lifecycle normalization"
            ))
            .unwrap(),
        SendResult::Queued { .. }
    ));
    let metrics = carol.engine_metrics();
    assert_eq!(metrics.foreground_deferred_normalization_pending, 1);
    assert_eq!(
        metrics.foreground_deferred_budget_exhausted, 1,
        "the later four-attempt slice, not normalization, exhausts the budget"
    );
    assert_eq!(
        metrics
            .foreground_deferred_rows_attempted
            .approx_percentile(1.0),
        Some(4)
    );
}

#[test]
fn queued_intent_drains_before_historical_only_maintenance() {
    let (_alice, mut carol, storage, peeler, group_id, _commit2, commit3) =
        carol_behind_two_epochs();

    assert_deferred(carol.ingest(commit3.clone()).unwrap());
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    let historical_attempts = peeler.attempts_for(&commit3.id);

    // The existing row is historical-only under an unchanged fingerprint, so
    // it neither blocks a direct send nor repeats ahead of queued work.
    assert!(matches!(
        carol
            .send(app_intent(&carol, &group_id, "direct send"))
            .unwrap(),
        SendResult::ApplicationMessage { .. }
    ));
    assert_eq!(peeler.attempts_for(&commit3.id), historical_attempts);

    assert!(matches!(
        carol
            .queue_app_message(
                group_id.clone(),
                app_payload_for(&carol, "queued before historical maintenance"),
            )
            .unwrap(),
        SendResult::Queued { .. }
    ));
    assert_eq!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .len(),
        1
    );

    // A newly retained row is current-generation work, even with a queue. It
    // receives a definitive foreground attempt before the send is accepted;
    // the send then queues behind the earlier one (mdk#2842).
    let fresh = TransportMessage {
        id: MessageId::new(b"fresh-row-ahead-of-queue".to_vec()),
        ..commit3
    };
    assert_deferred(carol.ingest(fresh.clone()).unwrap());
    let fresh_attempts = peeler.attempts_for(&fresh.id);
    assert!(matches!(
        carol
            .send(app_intent(&carol, &group_id, "send after fresh row"))
            .unwrap(),
        SendResult::Queued { .. }
    ));
    assert_eq!(peeler.attempts_for(&fresh.id), fresh_attempts + 1);

    let completed_attempts = peeler.attempts_for(&fresh.id);
    let drained = carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_001)
        .unwrap();
    assert!(matches!(
        drained.as_slice(),
        [
            SendResult::ApplicationMessage { .. },
            SendResult::ApplicationMessage { .. }
        ]
    ));
    assert_eq!(
        peeler.attempts_for(&fresh.id),
        completed_attempts,
        "the queued drain skips rows now historical under the same fingerprint"
    );
    assert_eq!(peeler.attempts_for(&commit3.id), historical_attempts);
}

#[test]
fn deferred_peel_restart_resumes_first_uncompleted_row_not_numeric_offset() {
    let client = build_budgeted_client(b"carol");
    let (mut alice, mut carol, storage, peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(client);
    let template = send_app(&mut alice, &group_id, "restart resume backlog");
    let mut ids = Vec::new();
    for index in 0..64 {
        let id = MessageId::new(format!("restart-resume-{index}").into_bytes());
        ids.push(id.clone());
        assert_deferred(
            carol
                .ingest(TransportMessage {
                    id,
                    ..template.clone()
                })
                .unwrap(),
        );
    }
    // Finish a prefix, then exhaust the injected time budget between rows.
    carol.set_foreground_deferred_peel_budget(25, 4);
    peeler.exhaust_budget_on_attempt(3);
    assert!(matches!(
        carol
            .send(app_intent(&carol, &group_id, "restart queued"))
            .unwrap(),
        SendResult::Queued { .. }
    ));
    assert!((1..=4).contains(&peeler.gated_attempts()));
    let deferred_after_send = storage
        .list_messages(&group_id, EpochId(0))
        .unwrap()
        .into_iter()
        .filter(|record| record.state == MessageState::PeelDeferred)
        .collect::<Vec<_>>();
    let completed_ids = deferred_after_send
        .iter()
        .take_while(|record| {
            record
                .deferred_peel
                .as_ref()
                .and_then(|lifecycle| lifecycle.last_context_fingerprint)
                .is_some()
        })
        .map(|record| record.id.clone())
        .collect::<Vec<_>>();
    assert!(
        !completed_ids.is_empty(),
        "the budget fixture must complete a prefix before testing that restart skips it"
    );
    let first_uncompleted_id = deferred_after_send
        .get(completed_ids.len())
        .expect("foreground slice leaves an uncompleted row")
        .id
        .clone();
    drop(carol);

    let clock = ManualConvergenceClock::new(2_000, 20_000);
    let (mut restarted, _, restarted_peeler) = clocked_carol(storage.clone(), clock);
    restarted.hydrate_all_stored_groups().unwrap();
    restarted.retry_deferred_peels(&group_id).unwrap();

    for id in &completed_ids {
        assert_eq!(
            restarted_peeler.attempts_for(id),
            0,
            "definitively completed rows must not repeat after restart"
        );
    }
    assert_eq!(
        restarted_peeler.attempts_for(&first_uncompleted_id),
        1,
        "the first unexamined row must be the first resumed attempt"
    );
    assert_eq!(
        restarted_peeler.attempts_for(ids.last().unwrap()),
        1,
        "later rows must not be stranded behind an in-memory cursor"
    );
    assert_eq!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .len(),
        1,
        "accepted-pending intent survives the same restart"
    );
}

#[test]
fn contested_generation_barrier_survives_restart_and_blocks_prefix_convergence() {
    let (_alice, mut carol, storage, _peeler, group_id, commit2, _commit3) =
        carol_behind_two_epochs();
    storage
        .put_deferred_peel_generation(&DeferredPeelGeneration {
            group_id: group_id.clone(),
            context_fingerprint: [9; 32],
        })
        .unwrap();

    assert!(matches!(
        carol.ingest(commit2).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(1));
    drop(carol);

    let clock = ManualConvergenceClock::new(3_000, 30_000);
    let (mut restarted, _, _) = clocked_carol(storage.clone(), clock);
    restarted.hydrate_all_stored_groups().unwrap();
    let blocked = restarted
        .converge_stored_openmls_messages(&group_id)
        .unwrap();
    assert_eq!(
        blocked.convergence_status,
        cgka_engine::canonicalization::ConvergenceStatus::Syncing
    );
    assert_eq!(restarted.epoch(&group_id).unwrap(), EpochId(1));
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_some(),
        "restart must retain the prefix-adjudication barrier"
    );

    // With no raw rows remaining, deferred maintenance closes the generation
    // and drains the complete durable content set.
    restarted.retry_deferred_peels(&group_id).unwrap();
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(restarted.epoch(&group_id).unwrap(), EpochId(2));
}

#[test]
fn uncontested_partial_sweep_blocks_commit_replay_across_restart() {
    let client = build_budgeted_client(b"carol");
    let (mut alice, mut carol, storage, peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs_with(client);
    let template = send_app(&mut alice, &group_id, "uncontested restart backlog");
    for index in 0..65 {
        assert_deferred(
            carol
                .ingest(rewrap(
                    template.clone(),
                    format!("uncontested-restart-{index}"),
                ))
                .unwrap(),
        );
    }

    // Finish just one foreground row, leaving a real partially examined
    // generation rather than injecting its storage marker.
    carol.set_foreground_deferred_peel_budget(25, 4);
    peeler.exhaust_budget_on_attempt(1);
    assert!(matches!(
        carol
            .send(app_intent(&carol, &group_id, "queued during catch-up"))
            .unwrap(),
        SendResult::Queued { .. }
    ));
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_some()
    );

    assert_eq!(
        peeler.gated_attempts(),
        1,
        "the sweep must finish only the first row"
    );
    peeler.unblock();
    assert!(matches!(
        carol.ingest(commit2).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(1));
    drop(carol);

    let (mut restarted, _, _) =
        clocked_carol(storage.clone(), ManualConvergenceClock::new(3_000, 30_000));
    restarted.hydrate_all_stored_groups().unwrap();
    assert_eq!(
        restarted
            .converge_stored_openmls_messages(&group_id)
            .unwrap()
            .convergence_status,
        cgka_engine::canonicalization::ConvergenceStatus::Syncing
    );
    assert_eq!(restarted.epoch(&group_id).unwrap(), EpochId(1));

    // Maintenance resumes in bounded background slices; an outbound preflight
    // intentionally attempts only four rows and cannot finish this backlog.
    for _ in 0..8 {
        restarted.retry_deferred_peels(&group_id).unwrap();
        if restarted.epoch(&group_id).unwrap() == EpochId(2) {
            break;
        }
    }
    assert_eq!(restarted.epoch(&group_id).unwrap(), EpochId(2));
    restarted.ingest(commit3).unwrap();
    for _ in 0..8 {
        restarted.retry_deferred_peels(&group_id).unwrap();
    }
    assert_eq!(restarted.epoch(&group_id).unwrap(), EpochId(3));
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none()
    );
    assert!(
        !storage
            .list_messages(&group_id, EpochId(0))
            .unwrap()
            .iter()
            .any(|record| record.state == MessageState::PeelDeferred)
    );
}

/// The gate must not block legitimate retries: once the epoch advances, the
/// deferred row is re-attempted and applies.
#[test]
fn deferred_peel_retries_after_epoch_advance() {
    let (_alice, mut carol, carol_storage, carol_peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs();

    carol.ingest(commit3.clone()).unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    let gated_attempts = carol_peeler.attempts_for(&commit3.id);

    // The epoch-2 commit arrives: the peel context changes, the gate opens,
    // and the deferred epoch-3 commit replays to the tip.
    carol.ingest(commit2.clone()).unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_001)
        .unwrap();

    assert!(
        carol_peeler.attempts_for(&commit3.id) > gated_attempts,
        "changed peel context must re-attempt the deferred row"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(3));
    assert_eq!(
        carol_storage.get_message(&commit3.id).unwrap().state,
        MessageState::Processed
    );
}

/// A sweep retry that still cannot peel restamps the row at the new epoch;
/// that rewrite must not reach the forensic trail as a
/// `peel_deferred -> peel_deferred` transition. Every stuck row would
/// otherwise log one such row per epoch advance.
#[test]
fn deferred_peel_redeferral_records_no_self_transition() {
    let dir = tempfile::TempDir::new().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let recorder = crate::support::open_test_audit_recorder(&audit_path, "carol");
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let peeler = CountingEpochGatePeeler::default();
    let carol = build_without_quiescence(
        legacy_builder(b"carol", storage.clone())
            .peeler(Box::new(peeler.clone()))
            .recorder(Box::new(recorder)),
    );
    let (mut alice, mut carol, carol_storage, carol_peeler, group_id, commit2, _commit3) =
        carol_behind_two_epochs_with((carol, storage, peeler));

    // Epoch-3 content stays unpeelable while carol never sees commit3.
    let stuck_app = send_app(&mut alice, &group_id, "forever ahead");
    assert_deferred(carol.ingest(stuck_app.clone()).unwrap());
    let attempts_before = carol_peeler.attempts_for(&stuck_app.id);

    // commit2 advances carol to epoch 2; the sweep re-defers the row there.
    carol.ingest(commit2).unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    assert!(carol_peeler.attempts_for(&stuck_app.id) > attempts_before);
    let record = carol_storage.get_message(&stuck_app.id).unwrap();
    assert_eq!(record.state, MessageState::PeelDeferred);
    assert_eq!(
        record.epoch,
        EpochId(1),
        "re-deferral preserves the arrival epoch"
    );
    let at_tip = carol.deferred_stall_evidence(&group_id, 8).unwrap();
    assert_eq!(at_tip.epoch, EpochId(2));
    assert!(
        at_tip.rows.is_empty(),
        "prior-epoch deferred rows must not look like fresh stall evidence at epoch 2"
    );
    let since_arrival = carol
        .deferred_stall_evidence_since(&group_id, EpochId(1), 8)
        .unwrap();
    assert_eq!(since_arrival.epoch, EpochId(2));
    assert_eq!(since_arrival.rows.len(), 1);
    assert_eq!(since_arrival.rows[0].message_id, stuck_app.id);
    assert!(
        carol
            .deferred_stall_evidence_since(&group_id, EpochId(2), 8)
            .unwrap()
            .rows
            .is_empty(),
        "deferred_stall_evidence_since excludes rows older than min_epoch"
    );

    drop(carol);
    let stuck_hex = crate::support::v5_msg_ref(&stuck_app.id);
    let mut persisted_deferrals = 0;
    for event in crate::support::read_operational_audit_rows(&audit_path) {
        if let marmot_forensics::AuditEventKind::MessageStateChanged {
            msg_id,
            previous_state,
            new_state,
            reason,
            ..
        } = event.kind
            && msg_id == stuck_hex
        {
            assert_ne!(previous_state.as_ref(), Some(&new_state));
            if new_state == "peel_deferred" && reason == "persist" {
                assert_eq!(previous_state, None);
                persisted_deferrals += 1;
            }
        }
    }
    assert_eq!(
        persisted_deferrals, 1,
        "only the first deferral should record a storage transition"
    );
}

/// A row that exhausts its retry budget is resource-refused and released
/// without poisoning same-id redelivery as a terminal duplicate.
#[test]
fn deferred_peel_retry_budget_refuses_without_terminal_dedup() {
    let (mut alice, mut carol, carol_storage, carol_peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs();
    carol.set_deferred_peel_retry_budget(1);

    // An application message at epoch 3 can never peel while carol never
    // sees the epoch-3 commit.
    let stuck_app = send_app(&mut alice, &group_id, "forever ahead");
    assert_deferred(carol.ingest(stuck_app.clone()).unwrap());

    // Sweep 1 (context: epoch 1) consumes the single budgeted attempt.
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    assert_eq!(
        carol_storage.get_message(&stuck_app.id).unwrap().state,
        MessageState::PeelDeferred
    );

    // The epoch-2 commit changes the context; the next sweep gives the new
    // context one final attempt and, when it still cannot peel, releases the
    // over-budget row.
    carol.ingest(commit2.clone()).unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_001)
        .unwrap();
    assert!(
        matches!(
            carol_storage.get_message(&stuck_app.id),
            Err(StorageError::NotFound)
        ),
        "budget-exhausted deferred row must be released, not terminally retained"
    );

    // The same transport id remains eligible and is retained again rather
    // than short-circuiting as a duplicate.
    let attempts_at_refusal = carol_peeler.attempts_for(&stuck_app.id);
    assert_deferred(carol.ingest(stuck_app.clone()).unwrap());
    assert!(
        carol_peeler.attempts_for(&stuck_app.id) > attempts_at_refusal,
        "same-id redelivery must reach the peeler again"
    );

    // Once the missing commit arrives, the redelivered row peels and applies.
    carol.ingest(commit3).unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_002)
        .unwrap();
    assert_eq!(
        carol_storage.get_message(&stuck_app.id).unwrap().state,
        MessageState::Processed
    );
}

/// The residence budget is durable across engine reconstruction, distinct
/// context attempts do not reset, and a backwards wall-clock jump cannot make
/// the row expire before its rebased monotonic remainder.
#[test]
fn deferred_peel_residence_survives_restart_and_backward_clock() {
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let carol_client = clocked_carol(storage.clone(), clock.clone());
    let (mut alice, mut carol, carol_storage, _peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs_with(carol_client);
    carol.set_deferred_peel_residence_ms(1_000);

    let stuck_app = send_app(&mut alice, &group_id, "durable residence");
    assert_deferred(carol.ingest(stuck_app.clone()).unwrap());
    assert!(
        carol.drain_pending_convergence_groups().contains(&group_id),
        "first deferral must arm the scheduler even if peel context stays stable"
    );
    assert_eq!(
        carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
        Some(0)
    );
    carol.retry_deferred_peels(&group_id).unwrap();
    assert_eq!(
        carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
        Some(1_000),
        "after its first context attempt, the original residence budget is unchanged"
    );
    let before_restart = carol_storage.get_message(&stuck_app.id).unwrap();
    let lifecycle = before_restart
        .deferred_peel
        .as_ref()
        .expect("deferred lifecycle persisted");
    assert_eq!(lifecycle.distinct_context_attempts, 1);
    assert!(lifecycle.last_context_fingerprint.is_some());

    clock.advance_ms(400);
    drop(carol);
    let (mut restarted, _, _) = clocked_carol(carol_storage.clone(), clock.clone());
    restarted.hydrate_stable_groups_from_storage().unwrap();
    assert!(restarted.unhydrated_group_ids().contains(&group_id));
    let readiness = restarted.deferred_peel_cutoff_delay_ms(&group_id);
    assert!(
        matches!(readiness, Ok(None)),
        "an unhydrated retained row must advertise no cutoff, got {readiness:?}"
    );
    assert_eq!(
        carol_storage.get_message(&stuck_app.id).unwrap(),
        before_restart
    );
    restarted.hydrate_all_stored_groups().unwrap();
    restarted.set_deferred_peel_residence_ms(1_000);
    assert_eq!(
        restarted.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
        Some(600)
    );
    assert_eq!(
        carol_storage
            .get_message(&stuck_app.id)
            .unwrap()
            .deferred_peel
            .unwrap()
            .distinct_context_attempts,
        1,
        "restart must preserve the consumed distinct-context budget"
    );

    // Reconstruct once more in a wall-clock domain that moved backwards.
    clock.set_wall_ms(9_000);
    drop(restarted);
    let (mut backwards, _, _) = clocked_carol(carol_storage.clone(), clock.clone());
    backwards.hydrate_all_stored_groups().unwrap();
    backwards.set_deferred_peel_residence_ms(1_000);
    assert_eq!(
        backwards.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
        Some(600),
        "backwards wall movement must preserve, not shorten, the remainder"
    );

    clock.advance_monotonic_ms(599);
    backwards.retry_deferred_peels(&group_id).unwrap();
    assert_eq!(
        carol_storage.get_message(&stuck_app.id).unwrap().state,
        MessageState::PeelDeferred
    );

    // Only the older row expires at the next millisecond. A partial expiry
    // must preserve the younger input and re-arm work independently of the
    // wake that admitting the younger row already produced.
    let younger_payload = app_payload_for(&alice, "younger residence control");
    let younger = send_app(&mut alice, &group_id, "younger residence control");
    let younger_content = content_id(&younger);
    assert_deferred(backwards.ingest(younger.clone()).unwrap());
    let younger_before_expiry = carol_storage.get_message(&younger.id).unwrap();
    backwards.drain_pending_convergence_groups();

    clock.advance_monotonic_ms(1);
    backwards.retry_deferred_peels(&group_id).unwrap();
    assert!(matches!(
        carol_storage.get_message(&stuck_app.id),
        Err(StorageError::NotFound)
    ));
    assert_eq!(
        carol_storage.get_message(&younger.id).unwrap(),
        younger_before_expiry
    );
    assert!(
        backwards
            .drain_pending_convergence_groups()
            .contains(&group_id),
        "partial residence expiry must re-arm the remaining row"
    );
    let expiry_events = backwards.drain_events();
    assert!(expiry_events.iter().any(|event| {
        matches!(
            event,
            GroupEvent::TransportObjectResourceRefused {
                message_id,
                resource:
                    cgka_traits::ingest::InboundResourceLimit::TransportDeferredResidenceBudget,
                ..
            } if message_id == &stuck_app.id
        )
    }));
    assert!(!expiry_events.iter().any(|event| matches!(event,
        GroupEvent::TransportObjectResourceRefused { message_id, .. }
            if message_id == &younger.id
    )));

    // Resource release is not terminal dedup: the same exact transport id
    // reaches the peeler and becomes locally retryable again.
    assert_deferred(backwards.ingest(stuck_app.clone()).unwrap());
    backwards.ingest(commit2).unwrap();
    backwards.ingest(commit3).unwrap();
    backwards.retry_deferred_peels(&group_id).unwrap();
    assert_eq!(
        carol_storage.get_message(&stuck_app.id).unwrap().state,
        MessageState::Processed,
        "same-id redelivery must process once the missing commits arrive"
    );
    assert_eq!(
        carol_storage.get_message(&younger.id).unwrap().state,
        MessageState::Processed
    );
    let younger_deliveries: Vec<_> = backwards
        .drain_events()
        .into_iter()
        .filter_map(|event| match event {
            GroupEvent::MessageReceived {
                message_id,
                sender,
                payload,
                ..
            } if message_id == younger_content => Some((sender, payload)),
            _ => None,
        })
        .collect();
    assert_eq!(younger_deliveries, vec![(alice.self_id(), younger_payload)]);
}

/// A flood of undecryptable group-routed input (fresh transport id per
/// re-wrap is attacker-controllable) must not grow the durable store past
/// the per-group cap. Overflow remains retryable by same-id redelivery once
/// the retained backlog drains.
#[test]
fn peel_deferred_rows_capped_per_group_under_flood() {
    let (mut alice, mut carol, carol_storage, carol_peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs();

    // One real epoch-3 app message, re-wrapped under distinct transport ids —
    // exactly the re-wrap flood a malicious peer can produce for free.
    let template = send_app(&mut alice, &group_id, "flood payload");
    let flood = MAX_PEEL_DEFERRED_ROWS_PER_GROUP;
    for i in 0..flood {
        let wrapped = rewrap(template.clone(), format!("flood-{i}"));
        let outcome = carol.ingest(wrapped.clone()).unwrap();
        assert!(
            matches!(outcome, IngestOutcome::TransportDeferred { .. }),
            "flood message {i} classified unexpectedly: {outcome:?}"
        );
    }

    let legitimate_template = send_app(&mut alice, &group_id, "cap overflow legitimate");
    let overflow = rewrap(legitimate_template.clone(), "cap-overflow-legitimate");
    assert!(capacity_refused(carol.ingest(overflow.clone()).unwrap()));
    let capacity_metrics = carol.engine_metrics();
    assert_eq!(capacity_metrics.deferred_peel_row_capacity_refusals, 1);
    assert_eq!(
        capacity_metrics.deferred_peel_peak_rows_per_group,
        MAX_PEEL_DEFERRED_ROWS_PER_GROUP as u64
    );

    let retained = rows_in_state(&carol_storage, &group_id, MessageState::PeelDeferred);
    assert_eq!(
        retained, MAX_PEEL_DEFERRED_ROWS_PER_GROUP,
        "durable PeelDeferred rows must be capped per group"
    );
    assert!(
        matches!(
            carol_storage.get_message(&overflow.id),
            Err(StorageError::NotFound)
        ),
        "overflow input must not be persisted"
    );

    // While the cap remains full under unchanged state, same-id redelivery
    // skips re-peeling and is cap-refused again; it is not poisoned as terminal
    // AlreadySeen (mdk#3591).
    let attempts_before_redelivery = carol_peeler.attempts_for(&overflow.id);
    assert!(capacity_refused(carol.ingest(overflow.clone()).unwrap()));
    assert!(carol.last_ingest_left_object_unpersisted());
    assert_eq!(
        carol_peeler.attempts_for(&overflow.id),
        attempts_before_redelivery
    );

    // Catch up to the sender epoch and drain the retained backlog. The exact
    // same overflow id can then be redelivered and processed successfully.
    carol.ingest(commit2).unwrap();
    carol.ingest(commit3).unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    assert!(matches!(
        carol.ingest(overflow).unwrap(),
        IngestOutcome::Processed
    ));
}

/// Stage a local publish, which halts carol's ingest: while it is unresolved
/// every inbound group message is retained as a raw `Retryable` row for the
/// replay the publish outcome runs — the same shape a re-join's replay sees.
fn stage_publish_halting_ingest(
    carol: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
) -> cgka_traits::engine_state::PendingStateRef {
    evolution(
        carol
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .expect("self-update stages"),
    )
    .1
}

/// Count this group's stored rows in `state`.
fn rows_in_state(storage: &SqliteAccountStorage, group_id: &GroupId, state: MessageState) -> usize {
    storage
        .list_messages(group_id, EpochId(0))
        .unwrap()
        .into_iter()
        .filter(|record| record.state == state)
        .count()
}

/// A replayed row the group has no room to park is refused for lack of room —
/// a local resource bound, not a verdict on the message. Such a row must stay
/// retained and redeliverable: retiring it `Processed` would answer `Duplicate`
/// to every later redelivery of an id this device never opened, permanently.
#[test]
fn replay_keeps_a_row_refused_for_lack_of_room_redeliverable() {
    let (mut alice, mut carol, carol_storage, _peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs();

    let mut buffered = Vec::new();
    for index in 0..3 {
        buffered.push(send_app(&mut alice, &group_id, &format!("ahead-{index}")));
    }
    let pending = stage_publish_halting_ingest(&mut carol, &group_id);
    for msg in &buffered {
        assert!(
            matches!(
                carol.ingest(msg.clone()).unwrap(),
                IngestOutcome::Buffered { .. }
            ),
            "a staged publish halts ingest, so inbound traffic is buffered"
        );
        assert_eq!(
            carol_storage.get_message(&msg.id).unwrap().state,
            MessageState::Retryable
        );
    }

    // Room for exactly one deferred row, so the replay parks one and is refused
    // for the rest.
    carol.set_deferred_peel_limits_for_tests(1, usize::MAX, usize::MAX);
    carol.publish_failed(pending).unwrap();

    assert_eq!(
        rows_in_state(&carol_storage, &group_id, MessageState::PeelDeferred),
        1,
        "the cap admits exactly one row"
    );
    let refused: Vec<_> = buffered
        .iter()
        .filter(|msg| carol_storage.get_message(&msg.id).unwrap().state == MessageState::Retryable)
        .cloned()
        .collect();
    assert_eq!(
        refused.len(),
        2,
        "every row the cap refused stays awaiting retry, not retired"
    );
    for msg in refused {
        assert!(
            matches!(carol.ingest(msg).unwrap(), IngestOutcome::Buffered { .. }),
            "a refusal for lack of room must not poison same-id redelivery"
        );
    }

    // Once the group has room, a later replay parks what the refusal retained.
    carol.set_deferred_peel_limits_for_tests(
        MAX_PEEL_DEFERRED_ROWS_PER_GROUP,
        usize::MAX,
        usize::MAX,
    );
    let pending = stage_publish_halting_ingest(&mut carol, &group_id);
    carol.publish_failed(pending).unwrap();
    assert_eq!(
        rows_in_state(&carol_storage, &group_id, MessageState::PeelDeferred),
        buffered.len(),
        "with room restored every retained row parks for the deferred-peel sweep"
    );
}

/// The other half of the same rule: a replayed row that really does earn a
/// verdict is still retired. A commit that applies leaves its raw wrapper
/// `Processed`, and redelivery of that id is a duplicate.
#[test]
fn replay_still_retires_a_row_that_applies() {
    let (_alice, mut carol, carol_storage, _peeler, group_id, commit2, _commit3) =
        carol_behind_two_epochs();

    let pending = stage_publish_halting_ingest(&mut carol, &group_id);
    assert!(matches!(
        carol.ingest(commit2.clone()).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    assert_eq!(
        carol_storage.get_message(&commit2.id).unwrap().state,
        MessageState::Retryable
    );

    carol.publish_failed(pending).unwrap();

    assert_eq!(
        carol_storage.get_message(&commit2.id).unwrap().state,
        MessageState::Processed,
        "a replayed commit that applies retires its raw wrapper"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    assert!(matches!(
        carol.ingest(commit2).unwrap(),
        IngestOutcome::Ignored {
            category: cgka_traits::ingest::InputRejectionCategory::Duplicate
        }
    ));
}

/// A `Buffered` outcome is not the caller's to retire. The pre-peel halt gate
/// reports `Buffered` for a row NOBODY OPENED — it only parked the bytes until
/// the group can ingest again — so stamping that row `Processed` would make
/// `recorded_message_outcome` answer `Duplicate` to every later redelivery of an
/// id this device never peeled, and redelivery is the only way those bytes
/// arrive again. The groups that reach this gate mid-replay are the halted and
/// forked ones, which is where the deferred backlogs are.
#[test]
fn replay_keeps_a_row_the_halt_gate_never_peeled_redeliverable() {
    let (mut alice, mut carol, carol_storage, _peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs();

    // Sealed two epochs ahead of carol, so it parks for the deferred-peel sweep.
    let unpeelable = send_app(&mut alice, &group_id, "sealed beyond carol's epoch");
    assert_deferred(carol.ingest(unpeelable.clone()).unwrap());
    assert_eq!(
        carol_storage.get_message(&unpeelable.id).unwrap().state,
        MessageState::PeelDeferred
    );

    // The group halts while a publish is staged, so the replay `publish_failed`
    // runs meets a group that can no longer ingest anything.
    let pending = stage_publish_halting_ingest(&mut carol, &group_id);
    halt_group_durably(&carol_storage, &group_id);
    carol.publish_failed(pending).unwrap();

    assert_eq!(
        carol_storage.get_message(&unpeelable.id).unwrap().state,
        MessageState::PeelDeferred,
        "a row the halt gate buffered before any peel keeps its deferred-peel \
         lifecycle, and its flood-cap slot with it"
    );
    assert_eq!(
        rows_in_state(&carol_storage, &group_id, MessageState::PeelDeferred),
        1,
        "the per-group deferred count must still match the rows actually parked"
    );
    assert!(
        matches!(
            carol.ingest(unpeelable).unwrap(),
            IngestOutcome::Buffered { .. }
        ),
        "a halt-gated row must stay redeliverable, never answer Duplicate"
    );
}

/// The half of the rule that must NOT change: a `PeelDeferred` row the replay
/// really does resolve still leaves the retry lifecycle exactly once, releases
/// its flood-cap slot, and answers `Duplicate` on redelivery. Deleting the
/// caller's blanket retirement must not cost a resolved wrapper its retirement.
#[test]
fn replay_still_retires_a_deferred_row_it_resolves() {
    let (mut alice, mut carol, carol_storage, peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs();

    // Room for exactly one parked row, so the slot release is observable.
    carol.set_deferred_peel_limits_for_tests(1, usize::MAX, usize::MAX);

    // The epoch-3 commit is sealed a whole epoch beyond carol, so it parks.
    assert_deferred(carol.ingest(commit3.clone()).unwrap());
    assert_eq!(
        carol_storage.get_message(&commit3.id).unwrap().state,
        MessageState::PeelDeferred
    );

    *peeler.withheld.lock().unwrap() = Some(commit3.id.clone());
    carol.ingest(commit2).unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    let pending = stage_publish_halting_ingest(&mut carol, &group_id);
    assert_eq!(
        carol_storage.get_message(&commit3.id).unwrap().state,
        MessageState::PeelDeferred
    );
    *peeler.withheld.lock().unwrap() = None;
    carol.publish_failed(pending).unwrap();

    assert_eq!(
        carol_storage.get_message(&commit3.id).unwrap().state,
        MessageState::Processed,
        "a replayed deferred row that resolves still retires its wrapper"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(3));
    assert_eq!(
        rows_in_state(&carol_storage, &group_id, MessageState::PeelDeferred),
        0,
        "the retired wrapper leaves the deferred-peel lifecycle"
    );
    assert!(matches!(
        carol.ingest(commit3).unwrap(),
        IngestOutcome::Ignored {
            category: cgka_traits::ingest::InputRejectionCategory::Duplicate
        }
    ));

    // The slot came back: the single-row cap admits a fresh unpeelable row
    // again, which it could not do while the retired row still held it.
    rename(&mut alice, &group_id, "alice moves on alone");
    let ahead = send_app(&mut alice, &group_id, "sealed a fresh epoch ahead");
    assert_deferred(carol.ingest(ahead).unwrap());
}

#[test]
fn retained_peeler_failure_preserves_bytes_capacity_and_confirmation_retry() {
    use cgka_traits::storage::StorageProvider;

    let client = build_gated_client(
        b"carol",
        UnavailableEpochGatePeeler::default(),
        Arc::new(SystemMonotonicClock::default()),
    );
    let (mut alice, mut carol, storage, peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs_with(client);
    carol.set_deferred_peel_limits_for_tests(1, usize::MAX, usize::MAX);
    let original_payload = app_payload_for(&alice, "retained through peeler failure");
    let original = send_app(&mut alice, &group_id, "retained through peeler failure");
    let original_content = content_id(&original);
    assert_deferred(carol.ingest(original.clone()).unwrap());
    let mut expected = storage.get_message(&original.id).unwrap();
    assert_eq!(expected.state, MessageState::PeelDeferred);
    assert!(expected.deferred_peel.is_some());
    assert_eq!(
        cgka_traits::message::StoredMessagePayload::decode(&expected.payload)
            .unwrap()
            .as_raw_transport(),
        Some(&original)
    );
    let before_group = storage.get_group(&group_id).unwrap();
    let before_mls = storage.group_replay_state_fingerprint(&group_id).unwrap();

    peeler.unavailable.store(true, Ordering::SeqCst);
    let failed = carol.retry_deferred_peels(&group_id);
    assert!(matches!(failed,
        Err(cgka_traits::error::EngineError::Peeler(PeelerError::Backend(detail)))
            if detail == "injected peeler unavailable"
    ));
    expected.state = MessageState::Retryable;
    expected.deferred_peel = None;
    assert_eq!(storage.get_message(&original.id).unwrap(), expected);
    assert_eq!(storage.get_group(&group_id).unwrap(), before_group);
    assert!(storage.group_replay_state_fingerprint(&group_id).unwrap() == before_mls);
    assert!(!storage.has_processed_transport_id(&original.id).unwrap());
    assert!(matches!(
        carol.ingest(original.clone()).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    let mut events = carol.drain_events();

    peeler.unavailable.store(false, Ordering::SeqCst);
    let fresh = send_app(&mut alice, &group_id, "fresh deferred slot control");
    assert!(
        matches!(
            carol.ingest(fresh.clone()).unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ),
        "the failed row left the deferred lifecycle and returned its only slot"
    );
    let deferred = deferred_rows(&storage, &group_id);
    assert_eq!(deferred.len(), 1);
    assert_eq!(deferred[0].id, fresh.id);
    assert_eq!(storage.get_message(&original.id).unwrap(), expected);

    assert!(matches!(
        carol.ingest(commit2).unwrap(),
        IngestOutcome::Processed | IngestOutcome::Buffered { .. }
    ));
    for _ in 0..8 {
        carol.advance_convergence(&group_id).unwrap();
    }
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    // Deliver the next dependency once its source context is readable. The
    // single deferred slot intentionally still belongs to the fresh control.
    assert!(matches!(
        carol.ingest(commit3).unwrap(),
        IngestOutcome::Processed | IngestOutcome::Buffered { .. }
    ));
    for _ in 0..8 {
        carol.advance_convergence(&group_id).unwrap();
    }
    assert_eq!(
        carol.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap()
    );
    events.extend(carol.drain_events());

    let pending = stage_publish_halting_ingest(&mut carol, &group_id);
    // A real input behind this publish gate guarantees confirmation replay
    // work even if background recovery already delivered the original.
    let confirmation_payload = app_payload_for(&alice, "queued behind the confirmation gate");
    let confirmation = send_app(&mut alice, &group_id, "queued behind the confirmation gate");
    let confirmation_content = content_id(&confirmation);
    assert!(matches!(
        carol.ingest(confirmation.clone()).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    let before_confirmation = storage.get_message(&confirmation.id).unwrap();
    assert_eq!(
        cgka_traits::message::StoredMessagePayload::decode(&before_confirmation.payload)
            .unwrap()
            .as_raw_transport(),
        Some(&confirmation)
    );
    let original_before_confirmation = storage.get_message(&original.id).unwrap();
    peeler.unavailable.store(true, Ordering::SeqCst);
    carol
        .confirm_published(pending)
        .expect("durable confirmation succeeds while failed replay remains pending");
    assert_eq!(
        storage.get_message(&original.id).unwrap(),
        original_before_confirmation
    );
    assert_eq!(
        storage.get_message(&confirmation.id).unwrap(),
        before_confirmation
    );
    assert!(carol.drain_pending_convergence_groups().contains(&group_id));
    let confirmed_mls = storage.group_replay_state_fingerprint(&group_id).unwrap();
    let failed = carol.advance_convergence(&group_id);
    assert!(matches!(failed,
        Err(cgka_traits::error::EngineError::Peeler(PeelerError::Backend(detail)))
            if detail == "injected peeler unavailable"
    ));
    assert_eq!(
        storage.get_message(&original.id).unwrap(),
        original_before_confirmation
    );
    assert_eq!(
        storage.get_message(&confirmation.id).unwrap(),
        before_confirmation
    );
    assert!(storage.group_replay_state_fingerprint(&group_id).unwrap() == confirmed_mls);
    assert!(carol.drain_pending_convergence_groups().contains(&group_id));
    events.extend(carol.drain_events());

    peeler.unavailable.store(false, Ordering::SeqCst);
    for _ in 0..2 {
        carol.advance_convergence(&group_id).unwrap();
        events.extend(carol.drain_events());
    }
    let pending_outputs = storage.list_pending_application_events().unwrap();
    for (message, content, expected_payload) in [
        (&original, &original_content, &original_payload),
        (&confirmation, &confirmation_content, &confirmation_payload),
    ] {
        for observed in [&events, &pending_outputs] {
            let delivered: Vec<_> = observed
                .iter()
                .filter(|event| {
                    matches!(event,
                        GroupEvent::MessageReceived { message_id, .. } if message_id == content
                    )
                })
                .collect();
            assert_eq!(
                delivered.len(),
                1,
                "each actual application must recover once"
            );
            let GroupEvent::MessageReceived {
                group_id: id,
                sender,
                payload,
                ..
            } = delivered[0]
            else {
                unreachable!()
            };
            assert_eq!(id, &group_id);
            assert_eq!(sender, &alice.self_id());
            assert_eq!(payload, expected_payload);
        }
        assert!(!events.iter().any(|event| matches!(event,
            GroupEvent::AppMessageInvalidated { message_id, .. } if message_id == content
        )));
        assert_eq!(
            storage.get_message(&message.id).unwrap().state,
            MessageState::Processed
        );
        assert!(storage.has_processed_transport_id(&message.id).unwrap());
    }
}

#[test]
fn transient_peeler_error_during_deferred_peel_sweep_replays_retryable_row_on_convergence() {
    let client = build_gated_client(
        b"carol",
        UnavailableEpochGatePeeler::default(),
        Arc::new(SystemMonotonicClock::default()),
    );
    let (mut alice, mut carol, storage, peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs_with(client);
    let original_payload = app_payload_for(&alice, "recovered via convergence replay alone");
    let original = send_app(
        &mut alice,
        &group_id,
        "recovered via convergence replay alone",
    );
    let original_content = content_id(&original);
    assert_deferred(carol.ingest(original.clone()).unwrap());
    assert_eq!(
        storage.get_message(&original.id).unwrap().state,
        MessageState::PeelDeferred
    );

    // Reach Alice's epoch first, leaving only the deferred peel sweep to resolve `original`.
    carol.ingest(commit2).unwrap();
    for _ in 0..8 {
        carol.advance_convergence(&group_id).unwrap();
    }
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));

    // Ingest `commit3` while peeler is still healthy (`Buffered` -> `Retryable`), drain prior
    // wakeups, then inject a transient peeler failure right before `advance_convergence` sweeps.
    carol.ingest(commit3).unwrap();
    let _ = carol.drain_pending_convergence_groups();
    peeler.unavailable.store(true, Ordering::SeqCst);
    let mut observed_transient_err = false;
    for _ in 0..8 {
        match carol.advance_convergence(&group_id) {
            Ok(_) => {}
            Err(cgka_traits::error::EngineError::Peeler(PeelerError::Backend(detail)))
                if detail == "injected peeler unavailable" =>
            {
                observed_transient_err = true;
                break;
            }
            Err(other) => panic!("unexpected convergence error: {other:?}"),
        }
    }
    assert!(
        observed_transient_err,
        "expected deferred-peel sweep to hit transient peeler error once commit3 unlocked epoch 3"
    );
    assert_eq!(
        carol.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap()
    );
    assert_eq!(
        storage.get_message(&original.id).unwrap().state,
        MessageState::Retryable
    );
    assert!(
        carol.drain_pending_convergence_groups().contains(&group_id),
        "transient sweep error must schedule the group for confirmation/convergence replay"
    );

    // Recover the peeler and run `advance_convergence` without any unrelated local publish.
    peeler.unavailable.store(false, Ordering::SeqCst);
    carol.advance_convergence(&group_id).unwrap();
    let events = carol.drain_events();
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::MessageReceived {
                group_id: id,
                message_id,
                payload,
                ..
            } if id == &group_id && message_id == &original_content && payload == &original_payload
        )),
        "convergence replay must deliver the Retryable row once the peeler recovers: {events:?}"
    );
    assert_eq!(
        storage.get_message(&original.id).unwrap().state,
        MessageState::Processed
    );
    assert!(storage.has_processed_transport_id(&original.id).unwrap());
}

/// Carol follows alice to epoch 3, retaining the anchors of the epochs she
/// left, then alice moves on `withheld_epochs` epochs without her and sends
/// `backlog` application messages carol cannot read under any state she holds.
fn carol_parked_behind_withheld_epochs(
    backlog: usize,
    withheld_epochs: usize,
) -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    GroupId,
    Vec<TransportMessage>,
    CountingEpochGatePeeler,
) {
    let (mut alice, mut carol, carol_storage, peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs();
    carol.ingest(commit2).unwrap();
    carol.ingest(commit3).unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(3));

    for withheld in 0..withheld_epochs {
        let _withheld_commit = rename(
            &mut alice,
            &group_id,
            format!("alice moves on alone {withheld}"),
        );
    }

    let mut parked = Vec::with_capacity(backlog);
    for index in 0..backlog {
        let message = send_app(&mut alice, &group_id, &format!("sealed ahead {index}"));
        assert_deferred(carol.ingest(message.clone()).unwrap());
        parked.push(message);
    }
    // The background sweep tries the whole backlog under this context, as it
    // would long before the user next sends.
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    (carol, carol_storage, group_id, parked, peeler)
}

fn replay_parked(
    carol: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    parked: &[TransportMessage],
    peeler: &CountingEpochGatePeeler,
) -> cgka_engine::EngineMetricsSnapshot {
    let pending = stage_publish_halting_ingest(carol, group_id);
    let attempts: Vec<_> = parked
        .iter()
        .map(|message| peeler.attempts_for(&message.id))
        .collect();
    let before = carol.engine_metrics();
    carol.publish_failed(pending).unwrap();
    for (message, prior) in parked.iter().zip(attempts) {
        assert!(
            peeler.attempts_for(&message.id) >= prior + 2,
            "replay must try live and historical contexts for {:?}",
            message.id
        );
    }
    before
}

/// A publish-cycle replay only keeps an unreadable row's retry lifecycle; it
/// reports no verdict on the row. Classifying each row that stays parked
/// would rescan the stored commit graph once per row for an answer nobody
/// reads, on every publish.
#[test]
fn publish_cycle_replay_does_not_classify_rows_that_stay_parked() {
    let (mut carol, carol_storage, group_id, parked, peeler) =
        carol_parked_behind_withheld_epochs(8, 1);

    assert_eq!(parked.len(), 8);
    let before = replay_parked(&mut carol, &group_id, &parked, &peeler);
    let after = carol.engine_metrics();

    assert_eq!(
        after.deferred_lineage_classifications, before.deferred_lineage_classifications,
        "the replay must not classify rows it only keeps parked"
    );
    for message in &parked {
        assert_eq!(
            carol_storage.get_message(&message.id).unwrap().state,
            MessageState::PeelDeferred,
            "an unreadable row stays parked for a later context"
        );
    }
}

/// Retained-anchor contexts the fixture's warming sweep derived, and those one
/// publish-cycle replay then derives over a backlog of `backlog` unreadable
/// rows.
fn replay_context_derivations(backlog: usize) -> (u64, u64) {
    let (mut carol, _carol_storage, group_id, parked, peeler) =
        carol_parked_behind_withheld_epochs(backlog, 1);
    assert_eq!(parked.len(), backlog);
    let before = replay_parked(&mut carol, &group_id, &parked, &peeler);
    (
        before.past_peel_context_derivations,
        carol.engine_metrics().past_peel_context_derivations - before.past_peel_context_derivations,
    )
}

/// A replay leaves the retained anchors' bytes unchanged, so it reuses the
/// contexts the earlier sweep derived for every row it retries, however long
/// the backlog.
#[test]
fn publish_cycle_replay_reuses_unchanged_anchor_contexts() {
    for backlog in [1, 8] {
        let (warmed, replayed) = replay_context_derivations(backlog);
        assert!(
            warmed > 0,
            "the fixture must leave anchors below the tip for the replay to try"
        );
        assert_eq!(
            replayed, 0,
            "a replay over {backlog} rows must not re-derive unchanged anchors"
        );
    }
}

/// Fresh unreadable live input pays one derivation per retained anchor, not per
/// input or unchanged sweep. Replacing an anchor invalidates its secrets even
/// when the live epoch and the anchor's name remain unchanged, and only its
/// own: the other anchors' bytes, and so their contexts, still hold.
#[test]
fn live_peel_cache_invalidation() {
    let (mut carol, storage, group_id, parked, _) = carol_parked_behind_withheld_epochs(1, 1);
    let epoch = carol.epoch(&group_id).unwrap();
    let anchors: Vec<_> = storage
        .list_group_snapshots(&group_id)
        .unwrap()
        .into_iter()
        .filter(|name| {
            name.strip_prefix("openmls-retained-anchor-")
                .and_then(|suffix| suffix.parse::<u64>().ok())
                .is_some_and(|anchor_epoch| anchor_epoch < epoch.0)
        })
        .collect();
    assert!(!anchors.is_empty());
    let warmed = carol.engine_metrics().past_peel_context_derivations;
    assert!(warmed >= anchors.len() as u64);

    for index in 0..4 {
        let mut fresh = parked[0].clone();
        fresh.id = hash_id(format!("fresh live cache input {index}").as_bytes());
        assert_deferred(carol.ingest(fresh.clone()).unwrap());
        carol.retry_deferred_peels(&group_id).unwrap();
        carol.retry_deferred_peels(&group_id).unwrap();
        assert_eq!(
            carol.engine_metrics().past_peel_context_derivations,
            warmed,
            "fresh ids and unchanged sweeps must not rederive retained contexts"
        );
        assert_eq!(
            storage.get_message(&fresh.id).unwrap().state,
            MessageState::PeelDeferred
        );
    }

    // Replacing an existing name changes its fingerprint even though neither
    // the canonical epoch nor the anchor-name set moves.
    storage
        .create_group_state_snapshot(&group_id, &anchors[0])
        .unwrap();
    let mut after_replacement = parked[0].clone();
    after_replacement.id = hash_id(b"after same-name anchor replacement");
    assert_deferred(carol.ingest(after_replacement).unwrap());
    let replaced = carol.engine_metrics().past_peel_context_derivations;
    assert_eq!(
        replaced - warmed,
        1,
        "only the replaced anchor is derived again"
    );

    storage
        .release_group_snapshot(&group_id, &anchors[0])
        .unwrap();
    let mut after_pruning = parked[0].clone();
    after_pruning.id = hash_id(b"after retained anchor pruning");
    assert_deferred(carol.ingest(after_pruning).unwrap());
    assert_eq!(
        carol.engine_metrics().past_peel_context_derivations,
        replaced,
        "pruning drops the released anchor's context and keeps the others"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), epoch);
    assert_eq!(carol.group_context(&group_id).unwrap().epoch(), epoch);

    // Same-name anchor replacement (with genuinely different bytes: replacing a
    // past-epoch anchor with the current live state) and anchor pruning must
    // invalidate the per-group capacity-refusal cache for the exact same
    // refused transport id while capacity stays full (mdk#3591).
    let (mut carol, storage, group_id, parked, _) = carol_parked_behind_withheld_epochs(1, 1);
    let epoch = carol.epoch(&group_id).unwrap();
    let anchors: Vec<_> = storage
        .list_group_snapshots(&group_id)
        .unwrap()
        .into_iter()
        .filter(|name| {
            name.strip_prefix("openmls-retained-anchor-")
                .and_then(|suffix| suffix.parse::<u64>().ok())
                .is_some_and(|anchor_epoch| anchor_epoch < epoch.0)
        })
        .collect();
    assert!(!anchors.is_empty());

    let retained_rows = deferred_rows(&storage, &group_id).len();
    carol.set_deferred_peel_limits_for_tests(retained_rows, usize::MAX, usize::MAX);

    let mut refused = parked[0].clone();
    refused.id = hash_id(b"same-refused-id-across-anchor-mutations");
    assert!(capacity_refused(carol.ingest(refused.clone()).unwrap()));
    let after_first_refusal = carol.engine_metrics().past_peel_context_derivations;

    // Unchanged state: redelivering the exact same id skips peeling.
    assert!(capacity_refused(carol.ingest(refused.clone()).unwrap()));
    assert_eq!(
        carol.engine_metrics().past_peel_context_derivations,
        after_first_refusal
    );

    // Replace the past-epoch anchor under the SAME name with the current epoch's
    // bytes while capacity stays full: the exact same refused id must re-peel
    // and re-derive the replaced anchor.
    storage
        .create_group_state_snapshot(&group_id, &anchors[0])
        .unwrap();
    assert!(capacity_refused(carol.ingest(refused.clone()).unwrap()));
    let after_refused_replacement = carol.engine_metrics().past_peel_context_derivations;
    assert_eq!(
        after_refused_replacement - after_first_refusal,
        1,
        "same-name anchor replacement must re-peel and re-derive for the exact same refused id"
    );

    // Pruning the anchor while full must also invalidate the cached refusal.
    storage
        .release_group_snapshot(&group_id, &anchors[0])
        .unwrap();
    assert!(capacity_refused(carol.ingest(refused.clone()).unwrap()));
    assert_eq!(
        carol.engine_metrics().past_peel_context_derivations,
        after_refused_replacement,
        "pruning drops the released anchor without re-deriving it"
    );

    // Re-adding the anchor under the same name proves the pruned-state refusal
    // was re-stamped against the pruned anchor set and re-peels on change.
    storage
        .create_group_state_snapshot(&group_id, &anchors[0])
        .unwrap();
    assert!(capacity_refused(carol.ingest(refused).unwrap()));
    assert_eq!(
        carol.engine_metrics().past_peel_context_derivations,
        after_refused_replacement + 1,
        "re-adding an anchor must invalidate the pruned-state refusal cache"
    );
}

/// Advancing the canonical epoch captures one new retained anchor and leaves
/// the older anchors' bytes untouched. The retry of an unreadable backlog
/// under the new context derives only that new anchor's peel context: the
/// others are still the same secrets. Re-deriving every anchor on each epoch
/// is what made a 50-member PQ group's members spend seconds per epoch
/// rewinding snapshots of history they can never read.
#[test]
fn canonical_advance_derives_only_the_new_anchor_context() {
    // Sealed three epochs ahead, so carol's own next epoch cannot read it.
    let (mut carol, storage, group_id, parked, _) = carol_parked_behind_withheld_epochs(3, 3);
    let anchors_before = storage.list_group_snapshots(&group_id).unwrap();

    // The confirmation replay and the following sweep both retry the backlog.
    let before = carol.engine_metrics().past_peel_context_derivations;
    self_update(&mut carol, &group_id);
    let new_anchors = storage
        .list_group_snapshots(&group_id)
        .unwrap()
        .into_iter()
        .filter(|name| {
            name.starts_with("openmls-retained-anchor-") && !anchors_before.contains(name)
        })
        .count() as u64;
    assert_eq!(new_anchors, 1, "the self-update must retain one new anchor");

    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    for message in &parked {
        assert_eq!(
            storage.get_message(&message.id).unwrap().state,
            MessageState::PeelDeferred,
            "the backlog stays sealed ahead of carol's new epoch"
        );
    }
    assert_eq!(
        carol.engine_metrics().past_peel_context_derivations - before,
        new_anchors,
        "only the newly retained anchor needs a rewind"
    );
}

/// If account accounting was initialized by group A, a later deferral in
/// group B is charged incrementally. Group B's first sweep must reconcile that
/// contribution rather than adding the same durable bytes again.
#[test]
fn later_deferring_group_first_sweep_keeps_exact_account_byte_total() {
    let (mut alice, mut carol, storage, _peeler, group_a, _commit2, _commit3) =
        carol_behind_two_epochs();

    let deferred_a = send_app(&mut alice, &group_a, "group A deferred bytes");
    let bytes_a = defer_and_measure(&mut carol, &storage, deferred_a);

    // Account reconstruction has now run without group B in storage. Creating
    // B after that boundary is what exercises the original double-count path.
    let group_b = add_group_two_epochs_ahead(&mut alice, &mut carol);
    let deferred_b = send_app(&mut alice, &group_b, "group B deferred bytes");
    let bytes_b = defer_and_measure(&mut carol, &storage, deferred_b.clone());

    carol.retry_deferred_peels(&group_b).unwrap();
    assert_eq!(
        carol.engine_metrics().deferred_peel_peak_bytes_per_account,
        (bytes_a + bytes_b) as u64
    );
    let overflow = rewrap(deferred_b, "overflow");
    let exact_limit = bytes_a + 2 * bytes_b;
    carol.set_deferred_peel_limits_for_tests(512, usize::MAX, exact_limit - 1);
    assert!(capacity_refused(carol.ingest(overflow.clone()).unwrap()));
    assert!(matches!(
        storage.get_message(&overflow.id),
        Err(StorageError::NotFound)
    ));
    assert_eq!(
        carol
            .engine_metrics()
            .deferred_peel_account_byte_capacity_refusals,
        1
    );
    carol.set_deferred_peel_limits_for_tests(512, usize::MAX, exact_limit);
    assert_group_b_cost(&mut carol, &storage, overflow, bytes_b);
}

/// Carol ends up removed from group A while still live in group B, holding one
/// deferred row in each. Returns her (pre-restart), her storage, the two
/// groups, group A's deferred row id, and a group-B wrap template plus the
/// exact byte size one of its rows charges.
fn carol_removed_from_group_a_and_live_in_group_b() -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    GroupId,
    MessageId,
    GroupId,
    TransportMessage,
    usize,
) {
    let (mut alice, mut carol, storage, _peeler, group_a, commit2, commit3) =
        carol_behind_two_epochs();
    let carol_id = carol.self_id().clone();
    // Catch carol up so alice's removing commit is one she can actually apply.
    carol.ingest(commit2).unwrap();
    carol.ingest(commit3).unwrap();

    let removal = remove_member(&mut alice, &group_a, carol_id);

    // One group-A row carol defers and, once removed, can never release.
    let deferred_a = send_app(&mut alice, &group_a, "group A deferred bytes");
    assert_deferred(carol.ingest(deferred_a.clone()).unwrap());
    assert!(
        !storage
            .get_message(&deferred_a.id)
            .unwrap()
            .payload
            .is_empty(),
        "the group-A row must actually charge the account budget"
    );

    let group_b = add_group_two_epochs_ahead(&mut alice, &mut carol);
    let template_b = send_app(&mut alice, &group_b, "group B deferred bytes");
    let first_b = rewrap(template_b.clone(), "terminal-release-b-0001");
    let bytes_b = defer_and_measure(&mut carol, &storage, first_b);

    carol.ingest(route(removal, &group_a)).unwrap();
    assert!(
        carol.group_record(&group_a).unwrap().removed,
        "the removing commit must have made carol's copy of group A terminal"
    );

    (
        carol,
        storage,
        group_a,
        deferred_a.id,
        group_b,
        template_b,
        bytes_b,
    )
}

/// Restart carol with the given account byte budget and hand back the engine.
fn restart_carol_with_account_budget(
    storage: SqliteAccountStorage,
    account_byte_limit: usize,
) -> Engine<SqliteAccountStorage> {
    let mut restarted = restart_carol_unhydrated(storage, account_byte_limit);
    restarted.hydrate_all_stored_groups().unwrap();
    restarted
}

/// [`restart_carol_with_account_budget`] without the hydration call, for tests
/// that need the production ordering where per-group hydration runs in the
/// background while inbound ingest is already flowing (`defer_group_hydration`).
fn restart_carol_unhydrated(
    storage: SqliteAccountStorage,
    account_byte_limit: usize,
) -> Engine<SqliteAccountStorage> {
    let clock = ManualConvergenceClock::new(2_000, 20_000);
    let (mut restarted, _, _) = clocked_carol(storage, clock);
    restarted.set_deferred_peel_limits_for_tests(512, usize::MAX, account_byte_limit);
    restarted
}

/// Account-wide byte accounting is reconstructed from durable deferred rows on
/// every open, so a terminal group's retired backlog must not keep charging the
/// account across a restart: a live group has to be able to admit the whole
/// budget afterwards.
#[test]
fn terminal_group_releases_its_account_byte_budget_across_restart() {
    let (carol, storage, _group_a, _deferred_a, _group_b, template_b, bytes_b) =
        carol_removed_from_group_a_and_live_in_group_b();
    drop(carol);

    // Exactly two group-B rows worth of account budget.
    let mut restarted = restart_carol_with_account_budget(storage, bytes_b.saturating_mul(2));

    let second_b = rewrap(template_b.clone(), "terminal-release-b-0002");
    assert!(
        matches!(
            restarted.ingest(second_b).unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ),
        "a live group must be able to spend the whole account byte budget once \
         the terminal group's rows are retired"
    );

    let overflow_b = rewrap(template_b, "terminal-release-b-0003");
    assert!(
        capacity_refused(restarted.ingest(overflow_b).unwrap()),
        "the account budget is still enforced past that point"
    );
}

/// Carol holds one deferred row in group A and one in group B, both still
/// live. Returns her (pre-restart), her storage, group A plus a wrap template
/// whose first row is already retained and the exact byte size one of its rows
/// charges, and group B plus the same pair.
///
/// Group A's payload is deliberately the shorter of the two, so a budget sized
/// in group-B rows always has room to admit one more group-A row.
fn carol_deferring_in_two_live_groups() -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    GroupId,
    TransportMessage,
    usize,
    GroupId,
    TransportMessage,
    usize,
) {
    let (mut alice, mut carol, storage, _peeler, group_a, _commit2, _commit3) =
        carol_behind_two_epochs();

    let template_a = send_app(&mut alice, &group_a, "a");
    assert_deferred(carol.ingest(template_a.clone()).unwrap());
    let bytes_a = storage.get_message(&template_a.id).unwrap().payload.len();
    assert!(
        bytes_a > 0,
        "group A must hold real bytes for the account budget to notice it"
    );

    let group_b = add_group_two_epochs_ahead(&mut alice, &mut carol);
    let template_b = send_app(&mut alice, &group_b, "group B deferred bytes");
    let first_b = rewrap(template_b.clone(), "unsweepable-b-0001");
    let bytes_b = defer_and_measure(&mut carol, &storage, first_b);

    (
        carol, storage, group_a, template_a, bytes_a, group_b, template_b, bytes_b,
    )
}

/// Spend an account budget of exactly two group-B rows: the second row must be
/// admitted and the third refused. Group A's rows are the variable under test —
/// whatever they cost, they must not come out of this budget.
fn assert_group_b_owns_the_whole_account_budget(
    restarted: &mut Engine<SqliteAccountStorage>,
    template_b: TransportMessage,
    why: &str,
) {
    let second_b = rewrap(template_b.clone(), "unsweepable-b-0002");
    assert!(
        matches!(
            restarted.ingest(second_b).unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ),
        "{why}"
    );

    let overflow_b = rewrap(template_b, "unsweepable-b-0003");
    assert!(
        capacity_refused(restarted.ingest(overflow_b).unwrap()),
        "the account budget is still enforced past that point"
    );
}

/// The account byte budget bounds rows *awaiting a sweep*. A durably halted
/// group is one the deferred-peel sweep refuses at the door, so its rows are
/// parked rather than queued and must not spend budget every healthy group on
/// the device needs — otherwise one stuck group refuses inbound traffic
/// account-wide for as long as the halt lasts, which the field shows is days
/// across many restarts.
///
/// The durable `unrecoverable` marker is written here directly, exactly as
/// `distributed_convergence.rs` does for its own halt gates: the real
/// fail-closed path that writes it (`MissingRetainedAnchor`) is covered there,
/// and the state every later open reads is what this test is about.
#[test]
fn unrecoverable_group_does_not_charge_the_account_byte_budget() {
    let (mut carol, storage, group_a, template_a, bytes_a, _group_b, template_b, bytes_b) =
        carol_deferring_in_two_live_groups();

    // The per-group peak metric is a maximum across groups, and group B admits
    // two rows below. Only a group-A backlog strictly larger than that makes
    // the metric assertion at the end speak about group A at all.
    let mut bytes_a_total = bytes_a;
    for id in ["unsweepable-a-0002", "unsweepable-a-0003"] {
        let row = rewrap(template_a.clone(), id);
        bytes_a_total += defer_and_measure(&mut carol, &storage, row);
    }
    assert!(
        bytes_a_total > bytes_b.saturating_mul(2),
        "group A's backlog must exceed group B's two admitted rows for the peak to distinguish it"
    );
    drop(carol);

    halt_group_durably(&storage, &group_a);

    let mut restarted =
        restart_carol_with_account_budget(storage.clone(), bytes_b.saturating_mul(2));
    assert_group_b_owns_the_whole_account_budget(
        &mut restarted,
        template_b,
        "a halted group's parked rows must not spend the account byte budget a live group needs",
    );

    assert_eq!(
        storage.get_message(&template_a.id).unwrap().state,
        MessageState::PeelDeferred,
        "the halted group keeps every retained row for a verified repair path"
    );
    assert!(
        restarted
            .engine_metrics()
            .deferred_peel_peak_bytes_per_group
            >= bytes_a_total as u64,
        "the halted group's rows are still real per-group usage and stay visible as such"
    );
}

/// Corrupt one group's stored wire profile so reopening classifies it
/// `MemberValidationFailed` and quarantines it, the way `hydration_quarantine.rs`
/// does. Every other stored group stays live.
fn quarantine_group_on_next_open(storage: &SqliteAccountStorage, group_id: &GroupId) {
    let mut mismatched = storage.get_group(group_id).unwrap();
    mismatched.protocol_profile = cgka_traits::group::ProtocolProfile::Current;
    storage.put_group(&mismatched).unwrap();
}

/// A hydration-quarantined group is the other shape the sweep refuses at the
/// door: it vanishes from every live surface until an explicit repair, so its
/// retained rows can never drain and must not hold the account budget hostage
/// either.
///
/// The quarantine is reached the way `hydration_quarantine.rs` reaches it —
/// flipping the stored wire profile so reopening classifies group A as
/// `MemberValidationFailed` — which leaves group B untouched and live.
#[test]
fn quarantined_group_does_not_charge_the_account_byte_budget() {
    let (carol, storage, group_a, template_a, _bytes_a, _group_b, template_b, bytes_b) =
        carol_deferring_in_two_live_groups();
    drop(carol);

    quarantine_group_on_next_open(&storage, &group_a);

    let mut restarted =
        restart_carol_with_account_budget(storage.clone(), bytes_b.saturating_mul(2));
    assert_group_b_owns_the_whole_account_budget(
        &mut restarted,
        template_b,
        "a quarantined group's parked rows must not spend the account byte budget a live \
         group needs",
    );

    let before_readiness = storage.get_message(&template_a.id).unwrap();
    let readiness = restarted.deferred_peel_cutoff_delay_ms(&group_a);
    assert!(
        matches!(readiness, Ok(None)),
        "a quarantined retained row must advertise no cutoff, got {readiness:?}"
    );
    assert_eq!(
        storage.get_message(&template_a.id).unwrap(),
        before_readiness
    );

    assert_eq!(
        restarted.quarantined_groups(),
        vec![(
            group_a,
            GroupHydrationQuarantineReason::MemberValidationFailed
        )],
        "only group A may be quarantined; group B has to stay live"
    );
    assert_eq!(
        storage.get_message(&template_a.id).unwrap().state,
        MessageState::PeelDeferred,
        "the quarantined group keeps every retained row for post-repair replay"
    );
}

/// Excluding a blocked group at open is only half the definition: the quarantine
/// retention path in `ingest_group_message` keeps persisting new `PeelDeferred`
/// rows for that group, so the per-row add has to agree with the reconstruction.
/// Otherwise the account creeps back up one retained row at a time and the
/// account-wide refusal returns by a slower route.
///
/// The per-group state must still move — the per-group cap is the only thing
/// bounding a blocked group's backlog.
#[test]
fn rows_retained_for_a_blocked_group_do_not_accrue_account_bytes() {
    let (carol, storage, group_a, template_a, bytes_a, _group_b, template_b, bytes_b) =
        carol_deferring_in_two_live_groups();
    drop(carol);

    quarantine_group_on_next_open(&storage, &group_a);

    let account_byte_limit = bytes_b.saturating_mul(2);
    assert!(
        bytes_b.saturating_add(bytes_a) <= account_byte_limit,
        "the budget must have room to admit one more group-A row, or this test would \
         measure the refusal rather than the accrual"
    );
    let mut restarted = restart_carol_with_account_budget(storage.clone(), account_byte_limit);

    // New traffic for the quarantined group, retained exactly as before.
    let second_a = rewrap(template_a, "unsweepable-a-0002");
    restarted.ingest(second_a.clone()).unwrap();
    assert_eq!(
        storage.get_message(&second_a.id).unwrap().state,
        MessageState::PeelDeferred,
        "the quarantine retention path must still retain the row"
    );
    assert!(
        restarted.engine_metrics().deferred_peel_peak_rows_per_group >= 2,
        "the per-group state must still count it: the per-group cap is what bounds a \
         blocked group's backlog"
    );

    assert_group_b_owns_the_whole_account_budget(
        &mut restarted,
        template_b,
        "rows retained for a blocked group must not accrue against the account budget",
    );
}

/// Mint a copy of a wrap template under a fresh id of fixed width. The encoded
/// `PeelDeferred` payload carries the message id, so only same-width ids cost
/// the same number of bytes — which is what lets these budgets be expressed as
/// a row count.
fn row_with_id(template: &TransportMessage, tag: &str) -> TransportMessage {
    let id = format!("{tag:-<18}").into_bytes();
    assert_eq!(
        id.len(),
        18,
        "row tag {tag} does not fit the fixture's id width"
    );
    TransportMessage {
        id: MessageId::new(id),
        ..template.clone()
    }
}

/// Write the durable `unrecoverable` marker a `MissingRetainedAnchor` halt
/// leaves behind, so reopening restores the halt.
fn halt_group_durably(storage: &SqliteAccountStorage, group_id: &GroupId) {
    let mut halted = storage.get_group(group_id).unwrap();
    halted.unrecoverable = true;
    storage.put_group(&halted).unwrap();
}

/// Undo [`quarantine_group_on_next_open`] so `retry_hydrate_quarantined_group`
/// can actually recover the group: the quarantine reason is the stored record,
/// so restoring the record is the repair.
fn repair_quarantined_group(storage: &SqliteAccountStorage, group_id: &GroupId) {
    let mut repaired = storage.get_group(group_id).unwrap();
    repaired.protocol_profile = cgka_traits::group::ProtocolProfile::Legacy;
    storage.put_group(&repaired).unwrap();
}

/// The account reconstruction is one-shot per incarnation and runs lazily on
/// the first capacity-sensitive ingest, but a hydration quarantine is only
/// established inside per-group hydration. Under `defer_group_hydration` that
/// hydration is not guaranteed to have run first, so a group about to be
/// quarantined can be charged by the reconstruction — and without an explicit
/// adjustment nothing ever takes the charge back, for the whole session.
///
/// Unlike every other test here, this one reopens WITHOUT hydrating, so the
/// reconstruction genuinely observes group A as live.
#[test]
fn quarantine_established_after_reconstruction_releases_its_account_bytes() {
    let (carol, storage, group_a, _template_a, bytes_a, _group_b, template_b, bytes_b) =
        carol_deferring_in_two_live_groups();
    drop(carol);

    quarantine_group_on_next_open(&storage, &group_a);

    let account_byte_limit = bytes_b.saturating_mul(3);
    assert!(
        bytes_a > 0 && bytes_a <= bytes_b,
        "group A must hold real bytes, and fewer than a group-B row, for the budget \
         arithmetic below to isolate the charge"
    );
    let mut restarted = restart_carol_unhydrated(storage.clone(), account_byte_limit);

    // Reconstruction runs here, with group A not yet hydrated and therefore not
    // yet quarantined: its bytes are charged.
    let second_b = row_with_id(&template_b, "defhyd-b-2");
    assert_group_b_cost(&mut restarted, &storage, second_b, bytes_b);

    // Now hydration catches up and quarantines group A.
    restarted.hydrate_all_stored_groups().unwrap();
    assert_eq!(
        restarted.quarantined_groups(),
        vec![(
            group_a,
            GroupHydrationQuarantineReason::MemberValidationFailed
        )],
        "group A must be the one and only quarantined group"
    );

    let third_b = row_with_id(&template_b, "defhyd-b-3");
    assert!(
        matches!(
            restarted.ingest(third_b).unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ),
        "quarantining a group must release the account bytes the reconstruction \
         charged it, whatever order hydration and ingest ran in"
    );

    let overflow_b = row_with_id(&template_b, "defhyd-b-4");
    assert!(
        capacity_refused(restarted.ingest(overflow_b).unwrap()),
        "the account budget is still enforced past that point"
    );
}

/// The inverse: lifting a quarantine puts the group's retained rows back in the
/// account total, because the sweep can reach them again. Without this the
/// account would read low until the next open, and the repaired group's own
/// drain would decrement bytes that were never added.
#[test]
fn lifting_a_quarantine_restores_its_account_bytes() {
    let (carol, storage, group_a, _template_a, bytes_a, _group_b, template_b, bytes_b) =
        carol_deferring_in_two_live_groups();
    drop(carol);

    quarantine_group_on_next_open(&storage, &group_a);
    let mut restarted =
        restart_carol_with_account_budget(storage.clone(), bytes_b.saturating_mul(3));
    assert!(bytes_a > 0);

    // Force the (lazy) reconstruction to run while group A is still
    // quarantined, so its bytes are genuinely absent from the total the repair
    // below has to restore. Without this the test would pass on the
    // reconstruction alone.
    let second_b = row_with_id(&template_b, "qlift-b-2");
    assert_group_b_cost(&mut restarted, &storage, second_b, bytes_b);

    repair_quarantined_group(&storage, &group_a);
    assert!(
        restarted.retry_hydrate_quarantined_group(&group_a).unwrap(),
        "restoring the stored record must let the retry recover the group"
    );

    // Group A is sweepable again, so its rows are charged again and group B can
    // no longer spend the rest of the budget.
    let third_b = row_with_id(&template_b, "qlift-b-3");
    assert!(
        capacity_refused(restarted.ingest(third_b).unwrap()),
        "a repaired group's rows must charge the account budget again"
    );
}

/// A group can be both halted and quarantined (the halt comes first — a
/// quarantined group cannot converge, so it cannot newly halt). Lifting the
/// quarantine then leaves the group blocked by the halt, so the sweep still
/// refuses it and its bytes must stay out of the account total.
#[test]
fn lifting_a_quarantine_on_a_halted_group_restores_nothing() {
    let (carol, storage, group_a, _template_a, bytes_a, _group_b, template_b, bytes_b) =
        carol_deferring_in_two_live_groups();
    drop(carol);

    halt_group_durably(&storage, &group_a);
    quarantine_group_on_next_open(&storage, &group_a);
    let mut restarted =
        restart_carol_with_account_budget(storage.clone(), bytes_b.saturating_mul(3));
    assert!(bytes_a > 0 && bytes_a <= bytes_b);
    assert!(
        !restarted.quarantined_groups().is_empty(),
        "group A must be quarantined on top of its halt"
    );

    // Reconstruction runs here, with group A blocked and therefore excluded.
    let second_b = row_with_id(&template_b, "hqlift-b-2");
    assert_group_b_cost(&mut restarted, &storage, second_b, bytes_b);

    repair_quarantined_group(&storage, &group_a);
    assert!(restarted.retry_hydrate_quarantined_group(&group_a).unwrap());
    assert!(
        restarted.quarantined_groups().is_empty(),
        "the quarantine must have lifted"
    );
    assert!(
        storage.get_group(&group_a).unwrap().unrecoverable,
        "the halt must outlive the quarantine — it is the precondition of this test"
    );

    let third_b = row_with_id(&template_b, "hqlift-b-3");
    assert!(
        matches!(
            restarted.ingest(third_b).unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ),
        "lifting a quarantine on a still-halted group must recharge nothing: the sweep \
         refuses it exactly as before"
    );

    let overflow_b = row_with_id(&template_b, "hqlift-b-4");
    assert!(
        capacity_refused(restarted.ingest(overflow_b).unwrap()),
        "the account budget is still enforced past that point"
    );
}

/// The entry side of the same pairing. A halted group is already excluded by
/// the reconstruction, so quarantining it later must discharge nothing —
/// otherwise the account is credited bytes it never charged and the budget
/// silently grows.
///
/// The budget is sized so the correct total refuses the last row and an
/// under-counted one would admit it.
#[test]
fn quarantining_an_already_halted_group_discharges_nothing() {
    let (carol, storage, group_a, _template_a, bytes_a, _group_b, template_b, bytes_b) =
        carol_deferring_in_two_live_groups();
    drop(carol);

    halt_group_durably(&storage, &group_a);
    quarantine_group_on_next_open(&storage, &group_a);
    assert!(bytes_a > 0 && bytes_a <= bytes_b);
    let account_byte_limit = bytes_b.saturating_mul(3).saturating_sub(bytes_a);
    let mut restarted = restart_carol_unhydrated(storage.clone(), account_byte_limit);

    // Cheap pass only: group A's halt is restored, but per-group hydration has
    // not run, so it is not quarantined yet.
    restarted.hydrate_stable_groups_from_storage().unwrap();
    assert!(restarted.quarantined_groups().is_empty());

    // Reconstruction runs here and excludes group A via the halt.
    let second_b = row_with_id(&template_b, "hqentr-b-2");
    assert_group_b_cost(&mut restarted, &storage, second_b, bytes_b);

    // Per-group hydration now quarantines the already-halted group.
    restarted.hydrate_all_stored_groups().unwrap();
    assert_eq!(
        restarted.quarantined_groups(),
        vec![(
            group_a,
            GroupHydrationQuarantineReason::MemberValidationFailed
        )]
    );

    let third_b = row_with_id(&template_b, "hqentr-b-3");
    assert!(
        capacity_refused(restarted.ingest(third_b).unwrap()),
        "quarantining an already-halted group must discharge nothing: its bytes were \
         never in the total to begin with"
    );
}

/// Admission has to agree with the definition too. A blocked group's rows never
/// enter the account total, so measuring its new inbound against that total
/// lets live groups' backlog decide whether a parked group may retain anything
/// — the account-wide refusal this PR removed, reintroduced from the admission
/// side. Its per-group cap is its only bound.
#[test]
fn blocked_group_is_admitted_while_live_groups_fill_the_account_budget() {
    let (carol, storage, group_a, template_a, _bytes_a, _group_b, template_b, bytes_b) =
        carol_deferring_in_two_live_groups();
    drop(carol);

    quarantine_group_on_next_open(&storage, &group_a);
    let mut restarted =
        restart_carol_with_account_budget(storage.clone(), bytes_b.saturating_mul(2));

    // Live group B spends the account budget down to nothing.
    assert_group_b_owns_the_whole_account_budget(
        &mut restarted,
        template_b,
        "a quarantined group's parked rows must not spend the account byte budget",
    );

    // New traffic for the blocked group, with the account budget now full.
    let second_a = row_with_id(&template_a, "admit-a-2");
    let outcome = restarted.ingest(second_a.clone()).unwrap();
    assert!(
        !matches!(
            outcome,
            IngestOutcome::ResourceRefused {
                resource: InboundResourceLimit::TransportDeferredCapacity,
                ..
            }
        ),
        "a blocked group must not be refused against an account total it does not \
         contribute to, got {outcome:?}"
    );
    assert_eq!(
        storage.get_message(&second_a.id).unwrap().state,
        MessageState::PeelDeferred,
        "the row must be parked for post-repair replay"
    );
}

/// The bound the two exclusions above must not weaken: a group the sweep CAN
/// enter keeps charging the shared account budget, so one live group's backlog
/// still refuses another live group. Same fixture and same budget as those two
/// tests — the only variable is whether group A is durably blocked.
#[test]
fn live_group_still_charges_the_account_byte_budget_of_another_group() {
    let (carol, storage, _group_a, _template_a, _bytes_a, _group_b, template_b, bytes_b) =
        carol_deferring_in_two_live_groups();
    drop(carol);

    let mut restarted = restart_carol_with_account_budget(storage, bytes_b.saturating_mul(2));
    let second_b = rewrap(template_b, "unsweepable-b-0002");
    assert!(
        capacity_refused(restarted.ingest(second_b).unwrap()),
        "a live group's retained rows must still be charged account-wide"
    );
}

/// The terminal gate in `prepare_convergence_input_advance` is the only
/// recovery for a crash between a marker site's `removed` record write and its
/// own deferred-row purge — every marker site writes the record first, and
/// `realize_self_eviction` early-returns on an already-`removed` record, so
/// nothing else revisits those rows.
///
/// The precondition is reached by running the real removal and then putting
/// group A's row back to `PeelDeferred`: the single inverse of the step a
/// crash would have skipped. That is a *state* a crash genuinely leaves — a
/// retained row behind a `removed` record — not a stubbed mechanism, and the
/// recovery under test is driven entirely through `advance_convergence`.
#[test]
fn terminal_gate_retires_a_deferred_row_a_crash_left_behind() {
    let (carol, storage, group_a, deferred_a, _group_b, template_b, bytes_b) =
        carol_removed_from_group_a_and_live_in_group_b();
    drop(carol);
    storage
        .update_message_state(&deferred_a, MessageState::PeelDeferred)
        .unwrap();

    // Restart so the account budget is recounted from durable rows: group A's
    // row is charged again, exactly as it would be after the crash.
    let mut restarted =
        restart_carol_with_account_budget(storage.clone(), bytes_b.saturating_mul(2));
    restarted.drain_events();

    restarted.advance_convergence(&group_a).unwrap();

    assert_eq!(
        storage.get_message(&deferred_a).unwrap().state,
        MessageState::Failed,
        "one advance through the terminal gate must retire the row a crash \
         stranded behind the removed marker"
    );
    assert!(
        !restarted
            .drain_events()
            .iter()
            .any(|event| matches!(event, GroupEvent::TransportObjectResourceRefused { .. })),
        "the crash-window recovery is as silent as the marker sites"
    );

    // The budget is really back: group B, already holding one row, can spend
    // the rest of the two-row account budget. It could not while group A's
    // stranded row was still charged.
    let second_b = rewrap(template_b, "crash-window-b-0002");
    assert!(
        matches!(
            restarted.ingest(second_b).unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ),
        "the retired row's account bytes must be released, not just its \
         durable state flipped"
    );
}

/// A transport object outside the bounded stored-message representation is a
/// typed, same-id-retryable resource refusal. It must not abort a relay drain
/// as an internal serialization error.
#[test]
fn unencodable_deferred_transport_is_resource_refused() {
    let (mut alice, mut carol, storage, carol_peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs();
    let template = send_app(&mut alice, &group_id, "unencodable deferred payload");
    let oversized = TransportMessage {
        id: MessageId::new(b"unencodable-deferred".to_vec()),
        // StoredMessagePayload bounds causal dependency lists at 2^20 items.
        // The codec rejects this before encoding individual entries.
        causal_deps: vec![MessageId::new(Vec::new()); (1 << 20) + 1],
        ..template
    };

    assert!(capacity_refused(carol.ingest(oversized.clone()).unwrap()));
    assert!(matches!(
        storage.get_message(&oversized.id),
        Err(StorageError::NotFound)
    ));

    let attempts = carol_peeler.attempts_for(&oversized.id);
    assert!(capacity_refused(carol.ingest(oversized.clone()).unwrap()));
    assert_eq!(carol_peeler.attempts_for(&oversized.id), attempts + 1);
}

/// The test-only override can isolate the per-group byte budget independently
/// of the row and account bounds.
#[test]
fn peel_deferred_group_byte_budget_refuses_growth_without_persisting_it() {
    let (mut alice, mut carol, storage, _peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs();
    carol.set_deferred_peel_limits_for_tests(512, usize::MAX, usize::MAX);

    let template = send_app(&mut alice, &group_id, "group byte budget");
    let first = rewrap(template.clone(), "group-byte-0001");
    let first_bytes = defer_and_measure(&mut carol, &storage, first);
    carol.set_deferred_peel_limits_for_tests(512, first_bytes.saturating_mul(2), usize::MAX);

    let second = rewrap(template.clone(), "group-byte-0002");
    assert_deferred(carol.ingest(second).unwrap());

    let overflow = rewrap(template, "group-byte-0003");
    assert!(capacity_refused(carol.ingest(overflow.clone()).unwrap()));
    assert!(matches!(
        storage.get_message(&overflow.id),
        Err(StorageError::NotFound)
    ));
    let metrics = carol.engine_metrics();
    assert_eq!(metrics.deferred_peel_row_capacity_refusals, 0);
    assert_eq!(metrics.deferred_peel_group_byte_capacity_refusals, 1);
    assert_eq!(metrics.deferred_peel_account_byte_capacity_refusals, 0);
    assert_eq!(
        metrics.deferred_peel_peak_bytes_per_group,
        first_bytes.saturating_mul(2) as u64
    );
}

/// Account-wide byte accounting is reconstructed from durable deferred rows
/// after restart before a new row can be admitted.
#[test]
fn peel_deferred_account_byte_budget_is_restart_safe() {
    let (mut alice, mut carol, storage, _peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs();
    let template = send_app(&mut alice, &group_id, "account byte budget");
    let first = rewrap(template.clone(), "account-byte-0001");
    let first_bytes = defer_and_measure(&mut carol, &storage, first);
    drop(carol);

    let clock = ManualConvergenceClock::new(2_000, 20_000);
    let (mut restarted, _, _) = clocked_carol(storage.clone(), clock);
    restarted.hydrate_all_stored_groups().unwrap();
    restarted.set_deferred_peel_limits_for_tests(512, usize::MAX, first_bytes.saturating_mul(2));

    let second = rewrap(template.clone(), "account-byte-0002");
    assert_deferred(restarted.ingest(second).unwrap());

    let overflow = rewrap(template, "account-byte-0003");
    assert!(capacity_refused(
        restarted.ingest(overflow.clone()).unwrap()
    ));
    assert!(matches!(
        storage.get_message(&overflow.id),
        Err(StorageError::NotFound)
    ));
    let metrics = restarted.engine_metrics();
    assert_eq!(metrics.deferred_peel_row_capacity_refusals, 0);
    assert_eq!(metrics.deferred_peel_group_byte_capacity_refusals, 0);
    assert_eq!(metrics.deferred_peel_account_byte_capacity_refusals, 1);
    assert_eq!(
        metrics.deferred_peel_peak_bytes_per_account,
        first_bytes.saturating_mul(2) as u64
    );
}

/// An application message from before this device joined is terminal on
/// first classification — no deferral, no retry (mdk#339 acceptance
/// criterion).
#[test]
fn pre_membership_application_message_is_terminal_not_deferred() {
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let (mut carol, carol_storage, carol_peeler) = build_counting_client(b"carol");

    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "pre-membership-terminal".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![alice.self_id()],
        })
        .unwrap();
    let (pending, _welcomes) = match create {
        SendResult::GroupCreated { pending, welcomes } => (pending, welcomes),
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    alice.confirm_published(pending).unwrap();

    // History carol can never decrypt: sent before she was invited.
    let pre_membership_app = send_app(&mut alice, &group_id, "before carol");

    let carol_kp = carol.fresh_key_package().unwrap();
    let (_, welcomes) = invite_with_welcomes(&mut alice, &group_id, carol_kp);

    join_raw(&mut carol, welcome_for(&welcomes, b"carol")).unwrap();
    let join_epoch = carol.epoch(&group_id).unwrap();
    assert_eq!(
        carol.group_record(&group_id).unwrap().join_epoch,
        join_epoch,
        "welcome join must record the join epoch"
    );

    // The pre-membership message peels (pass-through) but classifies
    // terminal before any OpenMLS processing or deferral.
    let outcome = carol.ingest(pre_membership_app.clone()).unwrap();
    assert!(matches!(
        outcome,
        IngestOutcome::Stale {
            reason: StaleReason::PreMembership
        }
    ));
    let record = carol_storage
        .get_message(&content_id(&pre_membership_app))
        .expect("terminal classification persists the content row");
    assert_eq!(record.state, MessageState::Failed);
    assert!(
        matches!(
            carol_storage.get_message(&pre_membership_app.id),
            Err(StorageError::NotFound)
        ),
        "a peelable pre-membership message must not leave a PeelDeferred row"
    );

    // Terminal means terminal: convergence drains never re-peel it.
    let attempts = carol_peeler.attempts_for(&pre_membership_app.id);
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    assert_eq!(carol_peeler.attempts_for(&pre_membership_app.id), attempts);
}

/// A rejoin replaces a prior local membership interval. Without durable
/// interval history, the latest Welcome epoch must not be used as a blanket
/// lower bound that terminalizes messages authored while the earlier interval
/// was active.
#[test]
fn rejoin_does_not_generalize_latest_welcome_into_pre_membership() {
    let mut alice = build_client(b"alice-rejoin-history");
    let (mut bob, _bob_storage, _bob_peeler) = build_counting_client(b"bob-rejoin-history");
    let bob_id = bob.self_id().clone();

    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, welcomes) = create_owned_group(&mut alice, "rejoin-history", vec![bob_kp]);
    join_raw(&mut bob, welcome_for(&welcomes, b"bob-rejoin-history")).unwrap();

    let prior_membership_app = send_app(&mut alice, &group_id, "earlier membership");

    let remove = remove_member(&mut alice, &group_id, bob_id);
    bob.ingest(route(remove, &group_id)).unwrap();

    let rejoin_kp = bob.fresh_key_package().unwrap();
    let (_, welcomes) = invite_with_welcomes(&mut alice, &group_id, rejoin_kp);
    join_raw(&mut bob, welcome_for(&welcomes, b"bob-rejoin-history")).unwrap();
    assert_eq!(
        bob.group_record(&group_id).unwrap().join_epoch,
        EpochId(0),
        "a single lower bound cannot safely represent multiple membership intervals"
    );

    let outcome = bob.ingest(prior_membership_app).unwrap();
    assert!(
        !matches!(
            outcome,
            IngestOutcome::Stale {
                reason: StaleReason::PreMembership
            }
        ),
        "earlier-membership traffic must not be terminalized from the latest Welcome alone"
    );
}

/// `join_epoch` bookkeeping: welcome joins record the join epoch; a group's
/// creator records `EpochId(0)` — no bound, nothing predates the creator.
#[test]
fn join_epoch_recorded_on_welcome_join() {
    let mut alice = build_client(b"alice");
    let (mut carol, _carol_storage, _peeler) = build_counting_client(b"carol");

    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, welcomes) =
        create_owned_group(&mut alice, "join-epoch-recorded", vec![carol_kp]);
    join_raw(&mut carol, welcome_for(&welcomes, b"carol")).unwrap();

    assert_eq!(
        carol.group_record(&group_id).unwrap().join_epoch,
        carol.epoch(&group_id).unwrap(),
        "welcome join records the post-welcome epoch"
    );
    assert_eq!(
        alice.group_record(&group_id).unwrap().join_epoch,
        EpochId(0),
        "creator records no pre-membership bound"
    );
}

/// Carol holds one future-epoch `PeelDeferred` commit and is then removed by
/// alice's commit, which she applies through the ordinary ingest seam. Returns
/// carol, her storage, the group, and the retained future commit.
fn carol_removed_while_holding_a_future_epoch_deferred_row() -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    GroupId,
    TransportMessage,
) {
    // alice (admin) removes carol; bob keeps the group non-trivial afterwards.
    let mut alice = build_client(b"alice-deferred-self-evict");
    let mut bob = build_client(b"bob-deferred-self-evict");
    let (mut carol, carol_storage, _carol_peeler) =
        build_counting_client(b"carol-deferred-self-evict");
    let carol_id = carol.self_id().clone();

    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, welcomes) =
        create_owned_group(&mut alice, "deferred-self-evict", vec![bob_kp, carol_kp]);
    join_raw(&mut bob, welcome_for(&welcomes, b"bob-deferred-self-evict")).unwrap();
    join_raw(
        &mut carol,
        welcome_for(&welcomes, b"carol-deferred-self-evict"),
    )
    .unwrap();
    carol.drain_events();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(1));

    // Alice removes carol at epoch 1 (source epoch 1) → advances to epoch 2.
    // Carol can peel & apply this at epoch 1; hold it back for now.
    let msg = remove_member(&mut alice, &group_id, carol_id.clone());
    let remove_carol = route(msg, &group_id);

    // Alice, now at epoch 2, produces a future commit (source epoch 2) that
    // carol at epoch 1 cannot peel — it is retained `PeelDeferred`.
    let msg = rename(&mut alice, &group_id, "post-remove");
    let future_commit = route(msg, &group_id);

    // Carol (epoch 1) ingests the future commit: undecryptable → PeelDeferred.
    assert_deferred(carol.ingest(future_commit.clone()).unwrap());
    assert_eq!(
        carol_storage.get_message(&future_commit.id).unwrap().state,
        MessageState::PeelDeferred,
        "the future-epoch commit is retained pending a later peel"
    );

    // Carol applies the removal: her leaf is gone and the group goes inactive
    // (still `Stable`, not quarantined), so the deferred row will re-ingest
    // against an inactive group.
    carol.ingest(remove_carol).unwrap();
    assert!(
        !carol
            .members(&group_id)
            .unwrap()
            .iter()
            .any(|member| member.id == carol_id),
        "carol must have been evicted by the removal"
    );

    (carol, carol_storage, group_id, future_commit)
}

/// A removed copy holds no deferred-peel backlog. The commit that evicted this
/// device's leaf is the last moment a sweep can ever run for the group, so the
/// removal itself owes the retirement — with no `retry_deferred_peels` call and
/// no refusal event.
#[test]
fn removal_retires_deferred_peel_rows_without_refusal() {
    let (mut carol, carol_storage, group_id, future_commit) =
        carol_removed_while_holding_a_future_epoch_deferred_row();

    assert!(
        deferred_rows(&carol_storage, &group_id).is_empty(),
        "a removed copy must leave no deferred-peel row holding account byte \
         budget and row slots nothing can ever release"
    );
    assert_eq!(
        carol_storage.get_message(&future_commit.id).unwrap().state,
        MessageState::Failed,
        "the retired row leaves the retry lifecycle"
    );
    assert!(
        !carol
            .drain_events()
            .iter()
            .any(|event| matches!(event, GroupEvent::TransportObjectResourceRefused { .. })),
        "retiring a terminal group's backlog must be silent"
    );
}

/// Seam parity with `replay_buffered_messages` (5ae9a440): the deferred-peel
/// sweep must NOT relabel `Processed` a row that `ingest_group_message`
/// terminalized *during* the sweep. The group here stays live and
/// non-terminal, so the sweep really does enumerate and re-ingest the row —
/// the reachable terminal verdict is app-message retention: the row was
/// retained while its epoch was in the future, and by the time a changed peel
/// context makes it readable the group has moved more than
/// `max_past_epochs` beyond it, so OpenMLS reports it too distant in the past
/// and ingest persists `Failed`. That ingest-committed verdict is
/// authoritative — sweeping it back to `Processed` would feed an
/// unauthenticated row into canonicalization (`openmls_projection` /
/// `distributed_convergence` select on `Processed`).
#[test]
fn deferred_peel_row_terminalized_by_ingest_stays_failed_not_swept_processed() {
    let mut alice = build_client(b"alice-sweep-terminal");
    let (mut carol, carol_storage, _carol_peeler) = build_counting_client(b"carol-sweep-terminal");

    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, welcomes) = create_owned_group(&mut alice, "sweep-terminal", vec![carol_kp]);
    join_raw(&mut carol, welcome_for(&welcomes, b"carol-sweep-terminal")).unwrap();
    carol.drain_events();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(1));

    let commit = |alice: &mut Engine<SqliteAccountStorage>, label: &str| {
        route(rename(alice, &group_id, label), &group_id)
    };

    // One commit takes alice to epoch 2; the app message is sealed there —
    // inside carol's membership, so this is app retention, not the
    // pre-membership classification. Carol, still at epoch 1, cannot peel it.
    let mut commits = vec![commit(&mut alice, "alice-edit-0")];
    let deferred_app = send_app(&mut alice, &group_id, "readable only far too late");
    assert_deferred(carol.ingest(deferred_app.clone()).unwrap());

    // Eight more commits carry the group `max_past_epochs` (5) and then some
    // beyond the app message's epoch before carol catches up.
    for index in 1..9 {
        commits.push(commit(&mut alice, &format!("alice-edit-{index}")));
    }
    for commit in commits {
        carol.ingest(commit).unwrap();
    }
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(10));
    assert_eq!(
        carol_storage.get_message(&deferred_app.id).unwrap().state,
        MessageState::PeelDeferred,
        "precondition: the sweep must have a row to enumerate and re-ingest"
    );

    carol.drain_events();
    carol.retry_deferred_peels(&group_id).unwrap();
    assert_eq!(
        carol_storage.get_message(&deferred_app.id).unwrap().state,
        MessageState::Failed,
        "a row ingest terminalized inside the sweep must stay Failed, not be \
         swept into canonicalization as Processed"
    );
    assert!(
        !carol
            .drain_events()
            .iter()
            .any(|event| matches!(event, GroupEvent::TransportObjectResourceRefused { .. })),
        "the Failed verdict came from ingest's classification, not from a \
         residence or retry-budget refusal"
    );
    assert!(
        !carol.group_record(&group_id).unwrap().is_terminal(),
        "the guard only means something on a live, non-terminal group"
    );
}

/// The public background advance used to multiply the 64-row sweep allowance
/// by its outer reprocessing loop. One call must now return with a durable
/// partial generation, and restart must be able to finish every retained row.
#[test]
fn background_advance_bounds_work_across_sweeps_and_resumes_after_restart() {
    let (mut engine, storage, group_id, _peer) = contested_rival_app_backlog(192);
    engine.advance_convergence(&group_id).unwrap();
    let remaining = deferred_rows(&storage, &group_id).len();
    assert!(
        (128..192).contains(&remaining),
        "one background call must process at most 64 rows and make progress: {remaining}"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_some()
    );
    drop(engine);
    let mut restarted =
        build_epoch_sealed_client_with_storage(b"candidate-cache-incumbent", storage.clone());
    restarted.hydrate_all_stored_groups().unwrap();
    for _ in 0..12 {
        restarted.advance_convergence(&group_id).unwrap();
        if deferred_rows(&storage, &group_id).is_empty() {
            return;
        }
    }
    panic!("bounded calls must eventually finish the durable backlog after restart");
}

/// A slow but finite peeler must finish its current row and then give control
/// back to the host, rather than using the whole 64-row allowance past deadline.
/// Each peel moves the engine's clock 40 ms, so the 500 ms background budget
/// runs out with nothing sleeping.
#[test]
fn background_advance_yields_on_elapsed_budget_without_abandoning_rows() {
    let peeler = ClockedEpochSealedPeeler::new();
    let (mut engine, storage, group_id, _peer) =
        contested_rival_app_backlog_with_peeler(64, peeler.clone(), peeler.clock.clone());
    let backlog = deferred_rows(&storage, &group_id);
    // Setup peels cost nothing, so the clock still reads zero here.
    peeler.peel_cost_ms.store(40, Ordering::SeqCst);
    engine.advance_convergence(&group_id).unwrap();
    let remaining = deferred_rows(&storage, &group_id).len();
    assert!(
        (1..64).contains(&remaining),
        "elapsed budget must return with partial durable progress: {remaining}"
    );

    // A row may try several contexts. Only its first peel measures when it started.
    let budget = Duration::from_millis(500);
    let spent = peeler.clock.elapsed();
    let last_row_started = {
        let first_peels = peeler.first_peels.lock().unwrap();
        backlog
            .iter()
            .filter_map(|row| first_peels.get(&row.id).copied())
            .max()
            .expect("at least one deferred row must start")
    };
    assert!(
        spent >= budget,
        "the slice stopped {spent:?} in, before its budget ran out"
    );
    assert!(
        last_row_started < budget,
        "a row started {last_row_started:?} in, after the budget ran out"
    );

    peeler.peel_cost_ms.store(0, Ordering::SeqCst);
    for _ in 0..8 {
        engine.advance_convergence(&group_id).unwrap();
        if deferred_rows(&storage, &group_id).is_empty() {
            return;
        }
    }
    panic!("budget yield must not abandon remaining rows");
}

/// Explicit-time callers must finish the same row slice even when peels take
/// longer than the production budget: here every peel moves the engine's clock
/// a second, twice the budget. The next slice remains row-bounded.
#[test]
fn explicit_time_advance_ignores_wall_budget_but_keeps_row_bound() {
    let peeler = ClockedEpochSealedPeeler::new();
    let (mut engine, storage, group_id, _peer) =
        contested_rival_app_backlog_with_peeler(96, peeler.clone(), peeler.clock.clone());
    peeler.peel_cost_ms.store(1_000, Ordering::SeqCst);
    engine
        .advance_convergence_inputs_until_settled(&group_id, 1_000_000)
        .unwrap();
    let remaining = deferred_rows(&storage, &group_id).len();
    assert_eq!(
        remaining, 32,
        "elapsed time must not change the 64-row slice"
    );
    peeler.peel_cost_ms.store(0, Ordering::SeqCst);
    for _ in 0..8 {
        engine
            .advance_convergence_inputs_until_settled(&group_id, 1_000_000)
            .unwrap();
        if deferred_rows(&storage, &group_id).is_empty() {
            return;
        }
    }
    panic!("deterministic slices must finish retained work");
}

/// Opaque future messages warm retained-anchor contexts during live ingest.
/// A later sweep reuses those contexts without another durable rewind.
#[test]
fn historical_peel_context_materialization_is_amortized_within_a_sweep() {
    use cgka_traits::storage::{GroupStorage, StorageProvider};
    let mut write_counts = Vec::new();
    for backlog in [1, 32] {
        let (mut alice, mut carol, storage, peeler, group_id, commit2, _commit3) =
            carol_behind_two_epochs();
        carol.ingest(commit2).unwrap();
        assert_eq!(storage.get_group(&group_id).unwrap().epoch, EpochId(2));
        let template = send_app(&mut alice, &group_id, "future opaque workload");
        let mut ids = Vec::new();
        for index in 0..backlog {
            let wrapped = rewrap(template.clone(), format!("past-cache-{index}"));
            ids.push((wrapped.id.clone(), 0));
            assert_deferred(carol.ingest(wrapped).unwrap());
        }
        for (id, attempts) in &mut ids {
            *attempts = peeler.attempts_for(id);
        }
        let mut snapshots_before = storage.list_group_snapshots(&group_id).unwrap();
        snapshots_before.sort();
        let before = storage.mls_write_generation().unwrap();
        carol.retry_deferred_peels(&group_id).unwrap();
        let writes = storage.mls_write_generation().unwrap() - before;
        assert_eq!(
            writes, 0,
            "the sweep reuses contexts derived by live ingest"
        );
        for (id, attempts) in ids {
            assert!(
                peeler.attempts_for(&id) >= attempts + 2,
                "each row must try live and historical contexts"
            );
        }
        assert_eq!(storage.get_group(&group_id).unwrap().epoch, EpochId(2));
        let mut snapshots_after = storage.list_group_snapshots(&group_id).unwrap();
        snapshots_after.sort();
        assert_eq!(
            snapshots_after, snapshots_before,
            "temporary restore guards must be released"
        );
        assert_eq!(deferred_rows(&storage, &group_id).len(), backlog);
        write_counts.push(writes);
    }
    assert_eq!(
        write_counts[0], write_counts[1],
        "sweep reuse must not depend on backlog length"
    );
}

/// A failed opaque sweep must do real decryption work and persist attempts,
/// without repeating the group-history classification only live ingest reports.
#[test]
fn opaque_retry_batch_does_not_repeat_live_lineage_classification() {
    let (mut alice, mut carol, storage, peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs();
    let template = send_app(&mut alice, &group_id, "future opaque batch");
    let classifications_before = carol.engine_metrics().deferred_lineage_classifications;
    let mut rows = Vec::new();
    for index in 0..32 {
        let wrapped = rewrap(template.clone(), format!("lineage-scan-{index}"));
        assert_deferred(carol.ingest(wrapped.clone()).unwrap());
        rows.push((wrapped.id.clone(), peeler.attempts_for(&wrapped.id)));
    }
    let classifications = carol.engine_metrics().deferred_lineage_classifications;
    assert_eq!(classifications - classifications_before, 32);
    assert_eq!(carol.retry_deferred_peels(&group_id).unwrap(), 0);
    for (id, attempts) in rows {
        assert!(peeler.attempts_for(&id) > attempts, "each row was retried");
        let retained = storage.get_message(&id).unwrap();
        assert_eq!(retained.state, MessageState::PeelDeferred);
        assert_eq!(retained.deferred_peel.unwrap().distinct_context_attempts, 1);
    }
    assert_eq!(
        carol.engine_metrics().deferred_lineage_classifications,
        classifications,
        "the sweep must not rescan the stored graph for each discarded lineage"
    );
}

/// Current-profile client on caller-supplied storage and clock, so terminal
/// group lifecycles (disband) can be driven under an epoch-gated peeler.
fn build_current_gated_client<P>(
    name: &[u8],
    peeler: P,
    storage: SqliteAccountStorage,
    clock: ManualConvergenceClock,
) -> Engine<SqliteAccountStorage>
where
    P: TransportPeeler + 'static,
{
    build_without_quiescence(
        EngineBuilder::new(storage)
            .identity(pad32(name))
            .account_identity_proof_signer(proof_signer(name))
            .protocol_profile(cgka_traits::group::ProtocolProfile::Current)
            .peeler(Box::new(peeler))
            .convergence_clock(Arc::new(clock)),
    )
}

/// Alice (admin) holds one future-epoch `PeelDeferred` row plus a durable
/// disband request. Bob runs five epochs ahead of her, so the retained row
/// stays unpeelable at every epoch alice reaches — including the epoch her own
/// disband commit lands in. The returned catch-up commits are the two bob
/// commits alice can still apply.
fn alice_disbanding_with_future_epoch_deferred_row() -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    CountingEpochGatePeeler,
    ManualConvergenceClock,
    GroupId,
    TransportMessage,
    Vec<TransportMessage>,
) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let clock = ManualConvergenceClock::new(0, 10_000);
    let peeler = CountingEpochGatePeeler::default();
    let mut alice = build_current_gated_client(
        b"alice-disband-deferred",
        peeler.clone(),
        storage.clone(),
        clock.clone(),
    );
    let mut bob = build_current_gated_client(
        b"bob-disband-deferred",
        CountingEpochGatePeeler::default(),
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        ManualConvergenceClock::new(0, 10_000),
    );

    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "disband-deferred".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![alice.self_id(), bob.self_id()],
        })
        .unwrap();
    let welcomes = match created {
        SendResult::FoundingGroupCreated { welcomes } => welcomes,
        other => panic!("expected FoundingGroupCreated, got {other:?}"),
    };
    let welcomes = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut bob, welcome_for(&welcomes, b"bob-disband-deferred")).unwrap();
    alice.drain_events();

    // Five bob commits at source epochs 0..=4. Alice applies the first two
    // and never sees the rest, so the fifth is four epochs beyond her.
    let mut commits = Vec::new();
    for index in 0..5 {
        let msg = rename(&mut bob, &group_id, format!("bob-edit-{index}"));
        commits.push(route(msg, &group_id));
    }
    let deferred = commits.pop().expect("five bob commits");
    let catchup = vec![commits[0].clone(), commits[1].clone()];

    assert_deferred(alice.ingest(deferred.clone()).unwrap());
    assert_eq!(
        storage.get_message(&deferred.id).unwrap().state,
        MessageState::PeelDeferred,
        "the future-epoch commit is retained pending a later peel"
    );

    alice
        .send(SendIntent::Disband {
            group_id: group_id.clone(),
        })
        .unwrap();
    assert!(alice.disbanding_in_progress(&group_id).unwrap());
    alice.drain_events();

    (alice, storage, peeler, clock, group_id, deferred, catchup)
}

/// The retirement is keyed on the tombstone, never on the disbanding window.
/// Before the tombstone the group is still live — a peer's own disband commit
/// can itself be one of these retained rows — so the rows must keep their
/// retry slots through a peer commit and a full advance inside that window.
#[test]
fn deferred_peel_row_in_the_disbanding_window_keeps_its_retry_slot() {
    let (mut alice, storage, _peeler, _clock, group_id, deferred, catchup) =
        alice_disbanding_with_future_epoch_deferred_row();

    // A peer commit alice can apply, then a full advance: still inside the
    // disbanding window, which prepares the terminal commit but writes no
    // tombstone.
    alice.ingest(catchup[0].clone()).unwrap();
    alice.advance_convergence(&group_id).unwrap();

    assert_eq!(
        storage.get_message(&deferred.id).unwrap().state,
        MessageState::PeelDeferred,
        "a row must keep its retry slot until the tombstone is written"
    );
    assert!(alice.disbanding_in_progress(&group_id).unwrap());
    assert!(
        alice.group_record(&group_id).unwrap().disbanded.is_none(),
        "no tombstone yet: this is the pre-terminal window"
    );
}

/// A disbanded copy holds no deferred-peel backlog. The sweep that releases
/// those rows only runs for a live `Stable` group, so the settle transaction
/// that writes the tombstone owes their retirement — silently: the row leaves
/// the retry lifecycle, it is not refused.
#[test]
fn disband_settle_retires_deferred_peel_rows_without_refusal() {
    let (mut alice, storage, _peeler, clock, group_id, deferred, catchup) =
        alice_disbanding_with_future_epoch_deferred_row();

    for commit in catchup {
        alice.ingest(commit).unwrap();
    }
    let prepared = alice.advance_convergence(&group_id).unwrap();
    let pending = match prepared.as_slice() {
        [SendResult::GroupEvolution { pending, .. }] => *pending,
        other => panic!("expected one prepared disband commit, got {other:?}"),
    };
    alice.confirm_published(pending).unwrap();
    for _ in 0..3 {
        alice.advance_convergence(&group_id).unwrap();
        clock.advance_ms(1_000);
    }
    assert!(
        matches!(
            alice.epoch_state(&group_id),
            Some(cgka_traits::EpochState::Disbanded(_))
        ),
        "disband did not settle within the bounded convergence passes"
    );

    assert!(
        deferred_rows(&storage, &group_id).is_empty(),
        "the settled tombstone must leave no deferred-peel row holding account \
         byte budget and row slots nothing can ever release"
    );
    assert_eq!(
        storage.get_message(&deferred.id).unwrap().state,
        MessageState::Failed,
        "the retired row leaves the retry lifecycle"
    );

    // Past the residence deadline the row would have been refused had it
    // survived; a terminal group must go quiet instead.
    clock.advance_ms(cgka_engine::message_processor::MAX_DEFERRED_PEEL_RESIDENCE_MS * 2);
    alice.advance_convergence(&group_id).unwrap();
    assert!(
        !alice
            .drain_events()
            .iter()
            .any(|event| matches!(event, GroupEvent::TransportObjectResourceRefused { .. })),
        "retiring a terminal group's backlog must be silent"
    );
}

/// A split-brain victim wedged on its own branch. Its own branch stays the
/// deepest one it can see, so its live peel context never moves, while each
/// sweep recovers exactly one more rival commit through the rival branch tip
/// context — the crawl the field sees on a device pinned at its own epoch for
/// weeks. Returns the deepest rival artifact, readable only once the crawl
/// reaches the tip that sealed it.
fn wedged_victim_crawling_a_rival_branch() -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    GroupId,
    TransportMessage,
) {
    let victim_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut victim =
        build_epoch_sealed_client_with_storage(b"crawl-victim", victim_storage.clone());
    let (mut rival, _rival_storage) = build_epoch_sealed_client(b"crawl-rival");

    let rival_kp = rival.fresh_key_package().unwrap();
    let routing = NostrRoutingV1::new([0x44; 32], vec!["wss://relay.example".into()]).unwrap();
    let (group_id, welcomes) = create_legacy_group(
        &mut victim,
        "rival-branch-crawl",
        vec![rival_kp],
        vec![rival.self_id()],
        vec![AppComponentData {
            component_id: NOSTR_ROUTING_COMPONENT_ID,
            data: encode_nostr_routing_v1(&routing).unwrap(),
        }],
    );
    join_raw(&mut rival, welcome_for(&welcomes, b"crawl-rival")).unwrap();

    // The victim's own branch: four self-updates from the shared epoch keep it
    // the deepest branch this device can see for the whole crawl, so branch
    // selection never moves its live epoch.
    for _ in 0..4 {
        self_update(&mut victim, &group_id);
    }

    // The rival branch forks from the same epoch and runs three commits deep.
    let mut rival_commits = Vec::new();
    for _ in 0..3 {
        rival_commits.push(self_update(&mut rival, &group_id));
    }
    let deep_app = send_app(&mut rival, &group_id, "deepest rival witness");

    // Only the fork root is sealed under the shared epoch secret. Retain the
    // deepest artifact first so every sweep offers it a context before the
    // commit that would deepen the crawl.
    let mut commits = rival_commits.into_iter();
    let rival_root = commits.next().expect("rival fork root");
    assert_deferred(victim.ingest(deep_app.clone()).unwrap());
    assert!(matches!(
        victim.ingest(rival_root).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    for commit in commits {
        assert_deferred(victim.ingest(commit).unwrap());
    }

    (victim, victim_storage, group_id, deep_app)
}

/// The retry budget counts distinct *live* peel contexts. A wedged victim's
/// live epoch and retained anchors never move, so the rival commits it
/// recovers one per sweep must not spend the budget of the deeper rows that
/// crawl has not reached yet.
#[test]
fn wedged_victim_crawl_outlives_the_retry_budget() {
    let (mut victim, storage, group_id, deep_app) = wedged_victim_crawling_a_rival_branch();
    victim.set_deferred_peel_retry_budget(2);
    let wedged_epoch = victim.epoch(&group_id).unwrap();

    for _ in 0..4 {
        victim.retry_deferred_peels(&group_id).unwrap();
        assert_eq!(
            victim.epoch(&group_id).unwrap(),
            wedged_epoch,
            "the victim must stay wedged on its own branch for this crawl"
        );
    }

    let retained = storage
        .get_message(&deep_app.id)
        .expect("the deepest rival row must survive the crawl, not be budget-refused");
    assert_eq!(
        retained.state,
        MessageState::Processed,
        "the crawl must reach the deepest rival row and peel it"
    );
}

/// The half of the budget that must not move: on a group whose LIVE peel
/// context advances, a row that can never peel is charged once per live
/// context and refused at the budget. `TransportDeferredRetryBudget` is the
/// public projection of the `RetryBudgetRefused` disposition, so it pins the
/// release reason, not just the release.
#[test]
fn advancing_live_epoch_spends_the_retry_budget_once_per_epoch() {
    let (mut alice, mut carol, carol_storage, _peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs();

    // A message from epoch 3 (which `commit3` will unlock at the cutoff sweep).
    let readable_at_cutoff = send_app(&mut alice, &group_id, "unlocks-at-cutoff");

    // One more alice-only epoch, so the stuck row stays unreadable at every
    // epoch carol reaches.
    let mut frank = build_client(b"frank-beyond-every-epoch");
    let frank_kp = frank.fresh_key_package().unwrap();
    let _withheld = commit_and_confirm(&mut alice, invite(&group_id, frank_kp));

    carol.set_deferred_peel_retry_budget(2);
    let stuck_app = send_app(&mut alice, &group_id, "ahead of every epoch carol reaches");
    for msg in [&readable_at_cutoff, &stuck_app] {
        assert_deferred(carol.ingest(msg.clone()).unwrap());
    }

    let attempts = |storage: &SqliteAccountStorage, id: &MessageId| {
        storage
            .get_message(id)
            .unwrap()
            .deferred_peel
            .expect("deferred lifecycle persisted")
            .live_context_attempts
    };

    // Live context 1: epoch 1.
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(1));
    assert_eq!(attempts(&carol_storage, &stuck_app.id), 1);
    assert_eq!(attempts(&carol_storage, &readable_at_cutoff.id), 1);

    // Live context 2: epoch 2.
    carol.ingest(commit2).unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_001)
        .unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    assert_eq!(attempts(&carol_storage, &stuck_app.id), 2);
    assert_eq!(attempts(&carol_storage, &readable_at_cutoff.id), 2);

    // Live context 3: epoch 3 — both rows are at the retry cutoff, so each
    // gets one bounded attempt in the new context: `readable_at_cutoff`
    // decrypts while `stuck_app` still fails and is refused.
    carol.drain_events();
    carol.ingest(commit3).unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_002)
        .unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(3));
    assert_eq!(
        carol_storage
            .get_message(&readable_at_cutoff.id)
            .unwrap()
            .state,
        MessageState::Processed,
        "a row unlocked by the cutoff commit must decrypt instead of being discarded"
    );
    assert!(
        matches!(
            carol_storage.get_message(&stuck_app.id),
            Err(StorageError::NotFound)
        ),
        "a row a live-context advance can never open must still be refused"
    );
    let events = carol.drain_events();
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::MessageReceived { payload, .. }
                if String::from_utf8_lossy(payload).contains("unlocks-at-cutoff")
        )),
        "the unlocked row must deliver its application message"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::TransportObjectResourceRefused {
                message_id,
                resource: InboundResourceLimit::TransportDeferredRetryBudget,
                ..
            } if *message_id == stuck_app.id
        )),
        "the refusal must name the retry budget, not residence or capacity"
    );
}

/// If a commit unlocks a deferred row right as its residence deadline elapses,
/// the sweep gives the newly arrived peel context one bounded attempt so the
/// readable message decrypts while an unreadable row at the same deadline is
/// still released with `TransportDeferredResidenceBudget`.
#[test]
fn deferred_peel_residence_expiry_tries_new_context_before_releasing() {
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let carol_client = clocked_carol(storage.clone(), clock.clone());
    let (mut alice, mut carol, carol_storage, _peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs_with(carol_client);

    // Epoch-3 message unlocked once `commit2` and `commit3` apply.
    let readable_at_deadline = send_app(&mut alice, &group_id, "unlocks-at-residence");

    // Advance Alice to epoch 4 so `stuck_app` remains unreadable at epoch 3.
    let mut frank = build_client(b"frank-res-cutoff");
    let frank_kp = frank.fresh_key_package().unwrap();
    let _withheld = commit_and_confirm(&mut alice, invite(&group_id, frank_kp));
    let stuck_app = send_app(&mut alice, &group_id, "still-unreadable-at-residence");

    carol.set_deferred_peel_residence_ms(1_000);
    for msg in [&readable_at_deadline, &stuck_app] {
        assert_deferred(carol.ingest(msg.clone()).unwrap());
    }

    // First sweep at epoch 1 records `last_context_fingerprint` before expiry.
    carol.retry_deferred_peels(&group_id).unwrap();
    assert_eq!(
        carol_storage
            .get_message(&readable_at_deadline.id)
            .unwrap()
            .state,
        MessageState::PeelDeferred
    );
    assert_eq!(
        carol_storage.get_message(&stuck_app.id).unwrap().state,
        MessageState::PeelDeferred
    );

    // Advance past the residence deadline right as the unlocking commits land.
    clock.advance_ms(1_500);
    carol.drain_events();
    carol.ingest(commit2).unwrap();
    carol.ingest(commit3).unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_005)
        .unwrap();

    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(3));
    assert_eq!(
        carol_storage
            .get_message(&readable_at_deadline.id)
            .unwrap()
            .state,
        MessageState::Processed,
        "a row unlocked right as its residence deadline elapses must decrypt"
    );
    assert!(
        matches!(
            carol_storage.get_message(&stuck_app.id),
            Err(StorageError::NotFound)
        ),
        "an unreadable row at the residence deadline must still be released"
    );
    let events = carol.drain_events();
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::MessageReceived { payload, .. }
                if String::from_utf8_lossy(payload).contains("unlocks-at-residence")
        )),
        "the unlocked row must deliver its application message"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::TransportObjectResourceRefused {
                message_id,
                resource: InboundResourceLimit::TransportDeferredResidenceBudget,
                ..
            } if *message_id == stuck_app.id
        )),
        "the still-unreadable row must be refused under the residence budget"
    );
}

/// A completed sweep's generation remains the retry owner if deleting its
/// barrier fails after recovered content was durably retained (mdk#3074).
#[test]
fn generation_close_failure_keeps_recovered_content_retryable_after_reopen() {
    use cgka_traits::message::StoredMessagePayload;
    use storage_sqlite::{SqlCipherHardening, SqlCipherKey, open_hardened_sqlcipher};

    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("generation-close.sqlite");
    let key = SqlCipherKey::raw([0x74; 32]);
    let clock = ManualConvergenceClock::new(1_000_000, 1_700_000_000_000);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let client = clocked_carol(storage, clock.clone());
    let (mut alice, mut carol, storage, _, group_id, commit2, commit3) =
        carol_behind_two_epochs_with(client);
    let application = send_app(
        &mut alice,
        &group_id,
        "retained through generation close failure",
    );
    let expected_payload = app_payload_for(&alice, "retained through generation close failure");
    let application_id = content_id(&application);
    let recovered_id = content_id(&commit3);
    let pending_before = storage.list_pending_application_events().unwrap();
    for input in [&commit3, &application] {
        assert_deferred(carol.ingest(input.clone()).unwrap());
    }
    let open_observer = || {
        let connection = rusqlite::Connection::open(&database).unwrap();
        open_hardened_sqlcipher(&connection, &key, SqlCipherHardening::live_cache()).unwrap();
        connection
    };
    let observer = open_observer();
    observer
        .execute_batch(&format!(
            "CREATE TRIGGER fail_generation_close BEFORE DELETE ON cgka_deferred_peel_generations
         WHEN (SELECT epoch FROM cgka_groups WHERE id = OLD.group_id) = 2
          AND EXISTS(SELECT 1 FROM cgka_messages WHERE id = X'{}' AND deferred_peel IS NULL)
         BEGIN SELECT RAISE(ABORT, 'generation-close-fault'); END;",
            hex::encode(recovered_id.as_slice()),
        ))
        .unwrap();
    carol.ingest(commit2).unwrap();
    // Model a host consuming the existing wake before driving this quantum.
    // Drive it at the frozen clock's explicit time: the host entry point's
    // wall-clock slice can expire on a loaded runner before the sweep
    // completes and reaches the generation close (mdk#3293).
    carol.drain_pending_convergence_groups();
    let failed = carol.converge_and_drain_queued_outbound_intents(&group_id, 1_000_000);
    assert!(
        matches!(&failed, Err(cgka_traits::EngineError::Storage(StorageError::Backend(detail)))
            if detail.contains("generation-close-fault")),
        "the completed sweep must surface the actual delete failure: {failed:?}"
    );
    assert!(carol.drain_pending_convergence_groups().contains(&group_id));
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    let generation = storage
        .deferred_peel_generation(&group_id)
        .unwrap()
        .unwrap();
    let recovered = storage.get_message(&recovered_id).unwrap();
    assert_eq!(recovered.state, MessageState::Created);
    assert_eq!(
        StoredMessagePayload::decode(&recovered.payload)
            .unwrap()
            .as_openmls_wire(),
        Some(&TransportMessage {
            id: recovered_id.clone(),
            ..commit3.clone()
        })
    );
    let held = storage.get_message(&application.id).unwrap();
    assert_eq!(held.state, MessageState::PeelDeferred);
    assert_eq!(
        StoredMessagePayload::decode(&held.payload)
            .unwrap()
            .as_raw_transport(),
        Some(&application)
    );
    assert_eq!(
        storage.list_pending_application_events().unwrap(),
        pending_before
    );
    let mut events = carol.drain_events();
    assert!(!events.iter().any(|event| matches!(event, GroupEvent::MessageReceived { message_id, .. } if message_id == &application_id)));

    drop(carol);
    drop(observer);
    storage.close().unwrap();
    drop(storage);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    assert_eq!(
        storage.deferred_peel_generation(&group_id).unwrap(),
        Some(generation.clone())
    );
    assert_eq!(storage.get_message(&recovered_id).unwrap(), recovered);
    assert_eq!(storage.get_message(&application.id).unwrap(), held);
    let (mut carol, storage, _) = clocked_carol(storage, clock);
    carol.hydrate_all_stored_groups().unwrap();
    assert!(carol.drain_pending_convergence_groups().contains(&group_id));
    let failed_again = carol.retry_deferred_peels(&group_id);
    assert!(
        matches!(&failed_again, Err(cgka_traits::EngineError::Storage(StorageError::Backend(detail)))
            if detail.contains("generation-close-fault")),
        "restart must preserve the failed close as retryable: {failed_again:?}"
    );
    assert_eq!(
        storage.deferred_peel_generation(&group_id).unwrap(),
        Some(generation)
    );
    assert_eq!(storage.get_message(&recovered_id).unwrap(), recovered);
    // With this frozen manual clock, rebasing rewrites the residence deadline
    // and high-water to the same values; only the incarnation id differs.
    // The existing residence/restart owner separately covers a moving clock.
    let rebound = storage.get_message(&application.id).unwrap();
    let mut expected_held = held.clone();
    let old_clock = expected_held
        .deferred_peel
        .as_ref()
        .unwrap()
        .clock_instance_id;
    let new_clock = rebound.deferred_peel.as_ref().unwrap().clock_instance_id;
    assert_ne!(new_clock, old_clock);
    expected_held
        .deferred_peel
        .as_mut()
        .unwrap()
        .clock_instance_id = new_clock;
    assert_eq!(rebound, expected_held);
    let observer = open_observer();
    observer
        .execute_batch("DROP TRIGGER fail_generation_close")
        .unwrap();
    for _ in 0..8 {
        carol.advance_convergence(&group_id).unwrap();
        events.extend(carol.drain_events());
        if carol.epoch(&group_id).unwrap() == EpochId(3)
            && storage.get_message(&application.id).unwrap().state == MessageState::Processed
        {
            break;
        }
    }
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(3));
    assert_eq!(storage.deferred_peel_generation(&group_id).unwrap(), None);
    assert_eq!(
        storage.get_message(&recovered_id).unwrap().state,
        MessageState::Processed
    );
    assert_eq!(
        storage.get_message(&application.id).unwrap().state,
        MessageState::Processed
    );
    let durable_events = storage.list_pending_application_events().unwrap();
    for observed in [&events, &durable_events] {
        let actual = observed
            .iter()
            .filter_map(|event| match event {
                GroupEvent::MessageReceived {
                    message_id,
                    sender,
                    payload,
                    ..
                } if message_id == &application_id => Some((sender, payload)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(actual, vec![(&alice.self_id(), &expected_payload)]);
    }
    assert!(matches!(
        carol.ingest(application).unwrap(),
        IngestOutcome::Ignored {
            category: cgka_traits::ingest::InputRejectionCategory::Duplicate
        }
    ));
    assert!(carol.drain_events().is_empty());
}

/// Simulates `MarmotApp`'s two-connection layout (`engine_storage` +
/// `app_storage`) ingesting a burst of undecryptable messages while the app
/// connection commits app-table state after every message. Past peel contexts
/// must be derived once for the retained snapshots, not re-derived on every
/// message due to cross-connection `PRAGMA data_version` invalidation.
#[test]
fn sibling_app_writes_during_undecryptable_ingest_keep_past_peel_contexts_warm() {
    use cgka_traits::storage::StorageProvider;
    use storage_sqlite::{SqlCipherKey, TransportReconciliationRoute};

    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("two-conn-peel-cache.sqlite");
    let key = SqlCipherKey::raw([0x75; 32]);
    let engine_storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let app_storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let app = app_storage.app_storage();

    let (mut alice, _) = build_epoch_sealed_client(b"alice");
    let mut bob = build_epoch_sealed_client_with_storage(b"bob", engine_storage.clone());
    let bob_kp = bob.fresh_key_package().unwrap();

    let admins = vec![alice.self_id()];
    let (group_id, welcomes) = create_legacy_group(
        &mut alice,
        "two-conn-peel-cache",
        vec![bob_kp],
        admins,
        vec![AppComponentData {
            component_id: NOSTR_ROUTING_COMPONENT_ID,
            data: encode_nostr_routing_v1(&NostrRoutingV1 {
                nostr_group_id: [0x5au8; 32],
                relays: vec!["wss://relay.example".to_owned()],
            })
            .unwrap(),
        }],
    );
    join_raw(&mut bob, welcome_for(&welcomes, b"bob")).unwrap();
    bob.drain_events();

    let recon_route = TransportReconciliationRoute::Group([0x5au8; 32]);

    // Advance three epochs on both Alice and Bob so Bob retains multiple past
    // epoch snapshots that must be checked on undecryptable ingests.
    for _ in 0..3 {
        let commit = route(self_update(&mut alice, &group_id), &group_id);
        assert!(matches!(
            bob.ingest(commit).unwrap(),
            IngestOutcome::Processed
        ));
    }
    let retained_snapshots = engine_storage
        .list_group_snapshots(&group_id)
        .unwrap()
        .len();
    assert!(
        retained_snapshots >= 2,
        "expected retained past snapshots to exercise PastPeelContextCache, got {retained_snapshots}"
    );

    // Advance Alice one more epoch without delivering the commit to Bob so
    // Alice's subsequent app messages fail to peel on Bob and probe every
    // retained snapshot.
    let _unseen_commit = self_update(&mut alice, &group_id);

    let before_derivations = bob.engine_metrics().past_peel_context_derivations;
    let before_mls_gen = engine_storage
        .mls_group_write_generation(&group_id)
        .unwrap();

    let mut derivations_after_first = 0;
    let mut mls_gen_after_first = 0;
    for i in 0..15u64 {
        let msg = route(
            send_app(&mut alice, &group_id, &format!("undecryptable-{i}")),
            &group_id,
        );
        assert_deferred(bob.ingest(msg).unwrap());
        if i == 0 {
            derivations_after_first =
                bob.engine_metrics().past_peel_context_derivations - before_derivations;
            assert!(
                derivations_after_first >= 2,
                "first undecryptable ingest must derive past peel contexts (got {derivations_after_first})"
            );
            mls_gen_after_first = engine_storage
                .mls_group_write_generation(&group_id)
                .unwrap();
            assert_eq!(
                mls_gen_after_first >> 32,
                before_mls_gen >> 32,
                "deriving past peel contexts on own connection must not move the foreign half"
            );
        }
        // Interleave a committed app-table write on the sibling connection
        // after every single event, matching `MarmotApp`'s sync loop.
        app.begin_recovery_unit_attempt(&recon_route, "wss://relay.example", None, 1_000 + i)
            .unwrap();
    }

    let derived = bob.engine_metrics().past_peel_context_derivations - before_derivations;
    assert_eq!(
        derived, derivations_after_first,
        "past peel contexts must be derived once on the first undecryptable ingest and reused across messages #2..#15 despite interleaved sibling app-table writes (got {derived} total vs {derivations_after_first} after first)"
    );
    assert_eq!(
        engine_storage
            .mls_group_write_generation(&group_id)
            .unwrap(),
        mls_gen_after_first,
        "sibling app writes and subsequent undecryptable ingests must keep MlsGroupCache generation stable"
    );
}

/// Post-restart deferred-peel lifecycle normalization must persist its bounded
/// rewrite slice inside one transaction rather than executing separate
/// autocommit fsyncs per deferred row.
#[test]
fn restart_deferred_peel_normalization_commits_slice_in_one_transaction() {
    use storage_sqlite::{SqlCipherHardening, SqlCipherKey, open_hardened_sqlcipher};

    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("normalize-tx.sqlite");
    let key = SqlCipherKey::raw([0x76; 32]);
    let clock = ManualConvergenceClock::new(1_000_000, 1_700_000_000_000);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let client = clocked_carol(storage, clock.clone());
    let (mut alice, mut carol, storage, _, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(client);

    let mut deferred_ids = Vec::new();
    for i in 0..6u32 {
        let msg = send_app(&mut alice, &group_id, &format!("deferred-row-{i}"));
        deferred_ids.push(msg.id.clone());
        assert_deferred(carol.ingest(msg).unwrap());
    }
    let old_clock_instance_id = storage
        .get_message(&deferred_ids[0])
        .unwrap()
        .deferred_peel
        .unwrap()
        .clock_instance_id;
    assert!(deferred_ids.iter().all(|id| {
        storage
            .get_message(id)
            .unwrap()
            .deferred_peel
            .unwrap()
            .clock_instance_id
            == old_clock_instance_id
    }));

    // Simulate a process restart by closing storage and constructing a fresh
    // engine (which mints a new `convergence_clock_instance_id`).
    drop(carol);
    storage.close().unwrap();
    drop(storage);

    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let open_observer = || {
        let connection = rusqlite::Connection::open(&database).unwrap();
        open_hardened_sqlcipher(&connection, &key, SqlCipherHardening::live_cache()).unwrap();
        connection
    };

    // Fault the 4th row's UPDATE during normalization. Because the whole slice
    // runs inside one transaction, none of the earlier rows may commit a
    // partial rebase when a later row in the same slice fails.
    let fault_target = deferred_ids[3].clone();
    let observer = open_observer();
    observer
        .execute_batch(&format!(
            "CREATE TRIGGER fail_mid_normalize BEFORE UPDATE ON cgka_messages
             WHEN OLD.id = X'{}'
             BEGIN SELECT RAISE(ABORT, 'normalize-mid-slice-fault'); END;",
            hex::encode(fault_target.as_slice()),
        ))
        .unwrap();

    let (mut restarted, storage, _) = clocked_carol(storage, clock.clone());
    restarted.hydrate_all_stored_groups().unwrap();

    let failed = restarted.retry_deferred_peels(&group_id);
    assert!(
        matches!(&failed, Err(cgka_traits::EngineError::Storage(StorageError::Backend(detail)))
            if detail.contains("normalize-mid-slice-fault")),
        "expected injected mid-slice fault during normalization, got {failed:?}"
    );
    for id in &deferred_ids {
        let row = storage.get_message(id).unwrap();
        assert_eq!(
            row.deferred_peel.unwrap().clock_instance_id,
            old_clock_instance_id,
            "normalization failure on row 4 must roll back earlier rows in the same slice atomically"
        );
    }

    // Remove the fault trigger and confirm the full slice rebases cleanly once
    // the transaction is allowed to commit.
    observer
        .execute_batch("DROP TRIGGER fail_mid_normalize")
        .unwrap();
    drop(observer);

    restarted.retry_deferred_peels(&group_id).unwrap();

    let new_clock_instance_id = storage
        .get_message(&deferred_ids[0])
        .unwrap()
        .deferred_peel
        .unwrap()
        .clock_instance_id;
    assert_ne!(new_clock_instance_id, old_clock_instance_id);
    for id in &deferred_ids {
        let row = storage.get_message(id).unwrap();
        assert_eq!(
            row.deferred_peel.unwrap().clock_instance_id,
            new_clock_instance_id,
            "every deferred row in the slice must be rebased to the restarted clock instance"
        );
    }
}

#[track_caller]
fn assert_witness_delivered(events: &[GroupEvent], witness: &str) {
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::MessageReceived { payload, .. }
                if MarmotAppEvent::decode(payload).is_ok_and(|ev| ev.content == witness)
        )),
        "expected decrypted rival-branch witness message in events, got {events:?}"
    );
}

#[track_caller]
fn assert_syncing_before_sweep(
    carol: &mut Engine<SqliteAccountStorage>,
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
) {
    let direct = carol.converge_stored_openmls_messages(group_id).unwrap();
    assert_eq!(
        direct.convergence_status,
        cgka_engine::canonicalization::ConvergenceStatus::Syncing
    );
    assert_eq!(
        storage
            .convergence_pass(group_id)
            .unwrap()
            .expect("collecting pass")
            .phase,
        cgka_traits::ConvergencePassPhase::Collecting
    );
    assert!(!storage.get_group(group_id).unwrap().removed);
}

/// Regression for #4049: on a contested commit graph, an unattempted
/// `PeelDeferred` application message witnessing a rival branch (`SelfUpdate`
/// at ordinary priority) must be peeled before convergence freezes and applies
/// a competing privileged `RemoveMembers` branch that would permanently evict
/// the local member and fail the still-unpeeled witness row.
#[test]
fn contested_remove_does_not_fail_rival_deferred_witness_before_peeling() {
    let (mut alice, _alice_storage) = build_epoch_sealed_client(b"contested-remove-alice");
    let (mut bob, _bob_storage) = build_epoch_sealed_client(b"contested-remove-bob");
    let (mut carol, carol_storage, carol_clock) = clocked_sealed_carol(b"contested-remove-carol");

    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, welcomes) = create_legacy_group(
        &mut alice,
        "contested-remove-peel-order",
        vec![bob_kp, carol_kp],
        vec![],
        vec![],
    );
    join_raw(&mut bob, welcome_for(&welcomes, b"contested-remove-bob")).unwrap();
    join_raw(
        &mut carol,
        welcome_for(&welcomes, b"contested-remove-carol"),
    )
    .unwrap();
    carol.drain_events();

    let remove_commit = remove_member(&mut alice, &group_id, carol.self_id());

    let self_update_commit = self_update(&mut bob, &group_id);
    let witness_payload_text = "rival-branch-witness";
    let bob_app = send_app(&mut bob, &group_id, witness_payload_text);

    let remove_outcome = carol.ingest(route(remove_commit, &group_id)).unwrap();
    assert!(
        matches!(remove_outcome, IngestOutcome::Buffered { .. }),
        "expected Buffered for remove_commit, got {remove_outcome:?}"
    );
    let update_outcome = carol.ingest(route(self_update_commit, &group_id)).unwrap();
    assert!(
        matches!(update_outcome, IngestOutcome::Buffered { .. }),
        "expected Buffered for self_update_commit, got {update_outcome:?}"
    );
    let app_outcome = carol.ingest(bob_app).unwrap();
    assert!(
        matches!(
            app_outcome,
            IngestOutcome::TransportDeferred {
                lineage: DeferralLineage::ContestedFork,
                ..
            }
        ),
        "expected TransportDeferred ContestedFork for bob_app, got {app_outcome:?}"
    );
    carol.drain_events();

    carol_clock.advance_ms(1_500);
    let settled = carol
        .advance_convergence_inputs_until_settled(&group_id, 1_500)
        .unwrap();
    assert!(
        settled,
        "contested deferred peel + branch convergence must settle"
    );

    let record = carol_storage.get_group(&group_id).unwrap();
    assert!(
        !record.removed,
        "witnessed rival self-update must supersede un-witnessed removal on carol"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    let members = carol.members(&group_id).unwrap();
    assert_eq!(members.len(), 3);
    assert!(members.iter().any(|m| m.id == carol.self_id()));
    let events = carol.drain_events();
    assert_witness_delivered(&events, witness_payload_text);
    let reply = carol.send(app_intent(&carol, &group_id, "carol-still-active"));
    assert!(
        reply.is_ok(),
        "carol's send gate must remain open after surviving contested pass: {reply:?}"
    );
}

/// Regression for #4049 live-ingest bypass: if the quiescence cutoff elapses
/// while Carol holds competing contested commits plus an unattempted
/// `PeelDeferred` rival-branch witness, a post-cutoff live `ingest` or direct
/// `converge_stored_openmls_messages` call must keep the pass `Collecting`
/// rather than freezing on a blind prefix and removing Carol before the sweep.
#[test]
fn live_ingest_past_cutoff_does_not_freeze_contested_pass_before_deferred_witness_peels() {
    let (mut alice, _alice_storage) = build_epoch_sealed_client(b"live-ingest-cutoff-alice");
    let (mut bob, _bob_storage) = build_epoch_sealed_client(b"live-ingest-cutoff-bob");
    let (mut dave, _dave_storage) = build_epoch_sealed_client(b"live-ingest-cutoff-dave");
    let (mut carol, carol_storage, carol_clock) = clocked_sealed_carol(b"live-ingest-cutoff-carol");

    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();
    let dave_kp = dave.fresh_key_package().unwrap();
    let (group_id, welcomes) = create_legacy_group(
        &mut alice,
        "live-ingest-cutoff-contested",
        vec![bob_kp, carol_kp, dave_kp],
        vec![],
        vec![],
    );
    join_raw(&mut bob, welcome_for(&welcomes, b"live-ingest-cutoff-bob")).unwrap();
    join_raw(
        &mut carol,
        welcome_for(&welcomes, b"live-ingest-cutoff-carol"),
    )
    .unwrap();
    join_raw(
        &mut dave,
        welcome_for(&welcomes, b"live-ingest-cutoff-dave"),
    )
    .unwrap();
    carol.drain_events();

    let remove_commit = remove_member(&mut alice, &group_id, carol.self_id());

    let bob_self_update = self_update(&mut bob, &group_id);
    let witness_payload_text = "live-ingest-rival-witness";
    let bob_app = send_app(&mut bob, &group_id, witness_payload_text);
    let bob_app_id = bob_app.id.clone();

    let dave_self_update = self_update(&mut dave, &group_id);

    assert!(matches!(
        carol.ingest(route(remove_commit, &group_id)).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    assert!(matches!(
        carol.ingest(route(bob_self_update, &group_id)).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    assert!(matches!(
        carol.ingest(bob_app).unwrap(),
        IngestOutcome::TransportDeferred {
            lineage: DeferralLineage::ContestedFork,
            ..
        }
    ));
    carol.drain_events();

    // Advance past settlement_quiescence_ms (1_000 ms) BEFORE any scheduled
    // advance runs, then ingest a third readable epoch-1 commit via live ingest.
    carol_clock.advance_ms(1_500);
    let late_outcome = carol.ingest(route(dave_self_update, &group_id)).unwrap();
    assert!(
        matches!(late_outcome, IngestOutcome::Buffered { .. }),
        "post-cutoff live ingest with unattempted contested peel must stay Buffered, got {late_outcome:?}"
    );
    let pass_after_ingest = carol_storage
        .convergence_pass(&group_id)
        .unwrap()
        .expect("collecting pass remains present");
    assert_eq!(
        pass_after_ingest.phase,
        cgka_traits::ConvergencePassPhase::Collecting,
        "live ingest must not freeze contested pass before deferred witness peels"
    );
    assert_eq!(
        pass_after_ingest.quiescence_deadline_monotonic_ms, 1_000,
        "admitting a commit past cutoff must not push an elapsed cutoff forward"
    );
    assert!(
        !carol_storage.get_group(&group_id).unwrap().removed,
        "carol must not be removed by blind live-ingest convergence"
    );
    assert_eq!(
        carol_storage.get_message(&bob_app_id).unwrap().state,
        MessageState::PeelDeferred,
        "deferred rival witness must stay retryable until the sweep runs"
    );

    // Direct convergence before the sweep must also hold as Syncing without
    // freezing or removing carol.
    assert_syncing_before_sweep(&mut carol, &carol_storage, &group_id);

    let settled = carol
        .advance_convergence_inputs_until_settled(&group_id, 1_500)
        .unwrap();
    assert!(settled, "scheduled advance must peel witness and settle");
    assert!(
        !carol_storage.get_group(&group_id).unwrap().removed,
        "witnessed rival branch must supersede un-witnessed removal after late ingest"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    assert_eq!(carol.members(&group_id).unwrap().len(), 4);
    let events = carol.drain_events();
    assert_witness_delivered(&events, witness_payload_text);
    let reply = carol.send(app_intent(
        &carol,
        &group_id,
        "carol-still-active-after-late-ingest",
    ));
    assert!(
        reply.is_ok(),
        "carol's send gate must stay open after surviving contested pass: {reply:?}"
    );
}

/// Regression for #4049 pre-contest live-ingest bypass: Carol stores only
/// Alice's removal commit and Bob's `PeelDeferred` rival witness before
/// cutoff (uncontested, even after a pre-cutoff peel sweep stamps the old
/// context fingerprint). Once the cutoff elapses, Bob's rival `SelfUpdate`
/// arrives via live ingest; the ingest guard must evaluate contestedness and
/// the peel context INCLUDING the incoming commit so it does not freeze the
/// removal-only pass before Bob's commit and deferred witness can compete.
#[test]
fn late_rival_commit_past_cutoff_does_not_freeze_pre_contest_pass_before_deferred_witness_peels() {
    let (mut alice, _alice_storage) = build_epoch_sealed_client(b"late-rival-alice");
    let (mut bob, _bob_storage) = build_epoch_sealed_client(b"late-rival-bob");
    let (mut carol, carol_storage, carol_clock) = clocked_sealed_carol(b"late-rival-carol");

    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, welcomes) = create_legacy_group(
        &mut alice,
        "late-rival-commit-past-cutoff",
        vec![bob_kp, carol_kp],
        vec![],
        vec![],
    );
    join_raw(&mut bob, welcome_for(&welcomes, b"late-rival-bob")).unwrap();
    join_raw(&mut carol, welcome_for(&welcomes, b"late-rival-carol")).unwrap();
    carol.drain_events();

    let remove_commit = remove_member(&mut alice, &group_id, carol.self_id());

    let bob_self_update = self_update(&mut bob, &group_id);
    let witness_payload_text = "late-rival-commit-witness";
    let bob_app = send_app(&mut bob, &group_id, witness_payload_text);
    let bob_app_id = bob_app.id.clone();

    // At t = 0 (before cutoff): Carol receives only Alice's removal commit and
    // Bob's opaque witness (1 commit stored => graph is not yet contested).
    assert!(matches!(
        carol.ingest(route(remove_commit, &group_id)).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    assert!(matches!(
        carol.ingest(bob_app).unwrap(),
        IngestOutcome::TransportDeferred {
            lineage: DeferralLineage::Uncontested,
            ..
        }
    ));
    carol.drain_events();

    // At t = 500 (still before cutoff): run an uncontested deferred peel sweep
    // so the witness is stamped with the pre-contest context fingerprint.
    carol_clock.advance_ms(500);
    carol.retry_deferred_peels(&group_id).unwrap();
    let witness_mid = carol_storage.get_message(&bob_app_id).unwrap();
    assert_eq!(witness_mid.state, MessageState::PeelDeferred);
    assert!(
        witness_mid
            .deferred_peel
            .as_ref()
            .and_then(|d| d.last_context_fingerprint)
            .is_some(),
        "pre-contest peel sweep must stamp pre-contest context fingerprint"
    );
    let pass_mid = carol_storage
        .convergence_pass(&group_id)
        .unwrap()
        .expect("collecting pass remains present");
    assert_eq!(
        pass_mid.phase,
        cgka_traits::ConvergencePassPhase::Collecting
    );
    assert_eq!(pass_mid.members.len(), 1);

    // Advance past settlement_quiescence_ms (1_000 ms) BEFORE any scheduled
    // advance runs, then deliver Bob's rival SelfUpdate via live ingest.
    carol_clock.advance_ms(1_000);
    let late_outcome = carol.ingest(route(bob_self_update, &group_id)).unwrap();
    assert!(
        matches!(late_outcome, IngestOutcome::Buffered { .. }),
        "late rival commit creating contest with deferred witness must buffer cleanly, got {late_outcome:?}"
    );
    let pass_after_ingest = carol_storage
        .convergence_pass(&group_id)
        .unwrap()
        .expect("collecting pass remains present");
    assert_eq!(
        pass_after_ingest.phase,
        cgka_traits::ConvergencePassPhase::Collecting,
        "live ingest of late rival commit must not freeze pre-contest pass before deferred witness peels"
    );
    assert_eq!(
        pass_after_ingest.members.len(),
        2,
        "both removal commit and late rival commit must be admitted to collecting pass"
    );
    assert_eq!(
        pass_after_ingest.quiescence_deadline_monotonic_ms, 1_000,
        "admitting a rival commit past cutoff must not push an elapsed cutoff forward"
    );
    assert!(
        !carol_storage.get_group(&group_id).unwrap().removed,
        "carol must not be removed by freezing a removal-only prefix"
    );
    assert_eq!(
        carol_storage.get_message(&bob_app_id).unwrap().state,
        MessageState::PeelDeferred,
        "deferred rival witness must remain retryable until the sweep runs"
    );

    // Direct convergence before the sweep must also hold as Syncing without
    // freezing or removing carol.
    assert_syncing_before_sweep(&mut carol, &carol_storage, &group_id);

    let settled = carol
        .advance_convergence_inputs_until_settled(&group_id, 1_500)
        .unwrap();
    assert!(settled, "scheduled advance must peel witness and settle");
    assert!(
        !carol_storage.get_group(&group_id).unwrap().removed,
        "witnessed rival branch must supersede un-witnessed removal after late rival commit"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    assert_eq!(carol.members(&group_id).unwrap().len(), 3);
    let events = carol.drain_events();
    assert_witness_delivered(&events, witness_payload_text);
    let reply = carol.send(app_intent(
        &carol,
        &group_id,
        "carol-still-active-after-late-rival-commit",
    ));
    assert!(
        reply.is_ok(),
        "carol's send gate must stay open after surviving contested pass: {reply:?}"
    );
}

/// Pins `admit_stored_message_to_convergence_pass` against two regressions under
/// an active `DeferredPeelGeneration`: (1) recovered inputs arriving past the
/// quiescence cutoff do not prematurely freeze the pass on a prefix, and
/// (2) admitting them past an already-elapsed cutoff does not extend
/// `quiescence_deadline_monotonic_ms`.
#[test]
fn active_peel_generation_admits_recovered_input_past_cutoff_without_freezing_or_extending_deadline()
 {
    let (mut alice, _alice_storage) = build_epoch_sealed_client(b"peel-gen-admit-alice");
    let (mut bob, _bob_storage) = build_epoch_sealed_client(b"peel-gen-admit-bob");
    let (mut carol, carol_storage, carol_clock) = clocked_sealed_carol(b"peel-gen-admit-carol");

    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, welcomes) = create_legacy_group(
        &mut alice,
        "peel-gen-admit-cutoff",
        vec![bob_kp, carol_kp],
        vec![],
        vec![],
    );
    join_raw(&mut bob, welcome_for(&welcomes, b"peel-gen-admit-bob")).unwrap();
    join_raw(&mut carol, welcome_for(&welcomes, b"peel-gen-admit-carol")).unwrap();
    carol.drain_events();

    let alice_commit = self_update(&mut alice, &group_id);
    let bob_commit = self_update(&mut bob, &group_id);

    assert!(matches!(
        carol.ingest(route(alice_commit, &group_id)).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    let opened = carol_storage
        .convergence_pass(&group_id)
        .unwrap()
        .expect("collecting pass opened");
    assert_eq!(opened.phase, cgka_traits::ConvergencePassPhase::Collecting);
    assert_eq!(opened.quiescence_deadline_monotonic_ms, 1_000);
    assert_eq!(opened.members.len(), 1);

    carol_storage
        .put_deferred_peel_generation(&DeferredPeelGeneration {
            group_id: group_id.clone(),
            context_fingerprint: [7; 32],
        })
        .unwrap();
    carol_clock.advance_ms(1_500);
    assert!(matches!(
        carol.ingest(route(bob_commit, &group_id)).unwrap(),
        IngestOutcome::Buffered { .. }
    ));

    let after_admit = carol_storage
        .convergence_pass(&group_id)
        .unwrap()
        .expect("collecting pass kept under active generation");
    assert_eq!(
        after_admit.phase,
        cgka_traits::ConvergencePassPhase::Collecting,
        "active DeferredPeelGeneration must prevent early freeze past cutoff"
    );
    assert_eq!(
        after_admit.quiescence_deadline_monotonic_ms, 1_000,
        "admitting recovered input past cutoff must not extend quiescence_deadline"
    );
    assert_eq!(
        after_admit.members.len(),
        2,
        "recovered input must still be admitted into the collecting batch"
    );

    carol_storage
        .delete_deferred_peel_generation(&group_id)
        .unwrap();
    let settled = carol.converge_stored_openmls_messages(&group_id).unwrap();
    assert_eq!(
        settled.convergence_status,
        cgka_engine::canonicalization::ConvergenceStatus::Settled
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
}

/// Regression test for mdk#4079: an expired `PeelDeferred` row stored at an
/// earlier epoch that already failed peeling in the current epoch must be
/// evicted by `advance_convergence` instead of leaving `deferred_peel_cutoff_delay_ms`
/// permanently at `Some(0)`.
#[test]
fn deferred_peel_expired_after_epoch_advance_evicts_and_clears_readiness() {
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let carol_client = clocked_carol(storage.clone(), clock.clone());
    let (mut alice, mut carol, carol_storage, _peeler, group_id, commit2, _commit3) =
        carol_behind_two_epochs_with(carol_client);

    // Advance Alice to epoch 4 so `stuck_app` stays unreadable at epochs 1 and 2.
    let mut frank = build_client(b"frank-expired-later-epoch");
    let frank_kp = frank.fresh_key_package().unwrap();
    let _withheld = commit_and_confirm(&mut alice, invite(&group_id, frank_kp));
    let stuck_app = send_app(&mut alice, &group_id, "stuck-across-epoch-advance");

    carol.set_deferred_peel_residence_ms(1_000);
    assert_deferred(carol.ingest(stuck_app.clone()).unwrap());

    // Advance Carol from epoch 1 to epoch 2; the sweep records
    // `last_context_fingerprint = Some(context_e2.full)` while `record.epoch` stays 1.
    carol.ingest(commit2).unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_005)
        .unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));

    let retained = carol_storage.get_message(&stuck_app.id).unwrap();
    assert_eq!(retained.state, MessageState::PeelDeferred);
    assert_eq!(retained.epoch, EpochId(1));
    assert!(
        retained
            .deferred_peel
            .as_ref()
            .and_then(|lifecycle| lifecycle.last_context_fingerprint)
            .is_some(),
        "sweep at epoch 2 must record last_context_fingerprint"
    );

    // Advance past the residence deadline in epoch 2.
    clock.advance_ms(1_500);
    assert_eq!(
        carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
        Some(0),
        "expired row must report immediate readiness"
    );

    carol.drain_events();
    carol.advance_convergence(&group_id).unwrap();

    assert!(
        matches!(
            carol_storage.get_message(&stuck_app.id),
            Err(StorageError::NotFound)
        ),
        "expired row already tried in current epoch must be evicted"
    );
    assert_eq!(
        carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
        None,
        "readiness must clear after evicting the only expired deferred row"
    );
    let events = carol.drain_events();
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::TransportObjectResourceRefused {
                message_id,
                resource: InboundResourceLimit::TransportDeferredResidenceBudget,
                ..
            } if *message_id == stuck_app.id
        )),
        "eviction must emit TransportDeferredResidenceBudget refusal"
    );
}

/// Regression test for mdk#4079: an expired `PeelDeferred` row that has never
/// been swept (`last_context_fingerprint == None`) at its original ingest epoch
/// must still get one bounded peel attempt before residence eviction.
#[test]
fn deferred_peel_unattempted_row_at_same_epoch_tries_peel_before_residence_eviction() {
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let carol_client = clocked_carol(storage.clone(), clock.clone());
    let (mut alice, mut carol, carol_storage, peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(carol_client);

    let stuck_app = send_app(&mut alice, &group_id, "never-swept-before-expiry");
    carol.set_deferred_peel_residence_ms(1_000);
    assert_deferred(carol.ingest(stuck_app.clone()).unwrap());

    let retained = carol_storage.get_message(&stuck_app.id).unwrap();
    assert_eq!(retained.epoch, carol.epoch(&group_id).unwrap());
    assert_eq!(
        retained
            .deferred_peel
            .as_ref()
            .and_then(|lifecycle| lifecycle.last_context_fingerprint),
        None,
        "freshly retained row has not yet been swept"
    );

    // Expire the row without running an earlier sweep.
    clock.advance_ms(1_500);
    let peels_before = peeler.attempts_for(&stuck_app.id);
    carol.drain_events();
    carol.retry_deferred_peels(&group_id).unwrap();

    assert!(
        peeler.attempts_for(&stuck_app.id) > peels_before,
        "an unattempted expired row must receive one peel attempt before eviction"
    );
    assert!(
        matches!(
            carol_storage.get_message(&stuck_app.id),
            Err(StorageError::NotFound)
        ),
        "still-unreadable expired row must be evicted after its peel attempt"
    );
    assert_eq!(
        carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
        None
    );
}

/// Regression test for mdk#3591: while a stalled group sits at deferred-peel
/// capacity under unchanged group state, redelivering an already-refused event
/// returns `ResourceRefused` with `last_ingest_left_object_unpersisted() == true`
/// without calling the peeler again. Unseen events (such as the missing
/// unlocking commit) still peel normally, and a changed recovery context or an
/// epoch advance re-enables peeling for the refused id.
#[test]
fn capacity_refused_redelivery_skips_peeler_until_epoch_or_recovery_context_changes() {
    let (mut alice, mut carol, carol_storage, carol_peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs();
    carol.set_deferred_peel_limits_for_tests(1, usize::MAX, usize::MAX);

    let first = send_app(&mut alice, &group_id, "fills-row-cap");
    assert_deferred(carol.ingest(first).unwrap());

    let overflow = send_app(&mut alice, &group_id, "refused-at-cap");
    for attempt in 0..10 {
        let outcome = carol.ingest(overflow.clone()).unwrap();
        assert!(
            capacity_refused(outcome),
            "delivery {attempt} at full cap must return ResourceRefused"
        );
        assert!(
            carol.last_ingest_left_object_unpersisted(),
            "delivery {attempt} must preserve retryable-unpersisted contract"
        );
        assert!(matches!(
            carol_storage.get_message(&overflow.id),
            Err(StorageError::NotFound)
        ));
    }
    assert_eq!(
        carol_peeler.attempts_for(&overflow.id),
        1,
        "10 deliveries under unchanged state must peel the refused event only once"
    );

    // Adding and pruning a retained anchor without touching
    // `invalidate_deferred_peel_candidate_cache` must invalidate the refusal
    // cache and re-peel the exact same refused id (same-name byte replacement
    // is covered in `live_peel_cache_invalidation`).
    let anchor_name = "openmls-retained-anchor-0";
    carol_storage
        .create_group_state_snapshot(&group_id, anchor_name)
        .unwrap();
    let attempts_before_anchor_add = carol_peeler.attempts_for(&overflow.id);
    assert!(capacity_refused(carol.ingest(overflow.clone()).unwrap()));
    let attempts_after_anchor_add = carol_peeler.attempts_for(&overflow.id);
    assert!(
        attempts_after_anchor_add > attempts_before_anchor_add,
        "adding a retained anchor must re-peel the exact same refused id"
    );
    // Re-cached with the new anchor set.
    assert!(capacity_refused(carol.ingest(overflow.clone()).unwrap()));
    assert_eq!(
        carol_peeler.attempts_for(&overflow.id),
        attempts_after_anchor_add
    );

    // Prune the anchor while still at capacity.
    carol_storage
        .release_group_snapshot(&group_id, anchor_name)
        .unwrap();
    assert!(capacity_refused(carol.ingest(overflow.clone()).unwrap()));
    let attempts_after_anchor_prune = carol_peeler.attempts_for(&overflow.id);
    assert!(
        attempts_after_anchor_prune > attempts_after_anchor_add,
        "pruning a retained anchor must re-peel the exact same refused id"
    );

    // Moving `mls_group_write_generation` out of band (e.g. via a rolled-back
    // transaction without explicit invalidation) must also invalidate the cache.
    let _: Result<(), StorageError> = carol_storage
        .with_transaction(|_| Err(StorageError::Backend("force mls generation bump".into())));
    assert!(capacity_refused(carol.ingest(overflow.clone()).unwrap()));
    let attempts_after_gen_bump = carol_peeler.attempts_for(&overflow.id);
    assert_eq!(
        attempts_after_gen_bump,
        attempts_after_anchor_prune + 1,
        "moving mls_group_write_generation must re-peel the refused id"
    );

    // While the group is still at capacity with `overflow` cached, an unseen
    // unlocking commit must still be peeled and applied normally.
    assert!(matches!(
        carol.ingest(commit2.clone()).unwrap(),
        IngestOutcome::Processed
    ));
    assert_eq!(carol_peeler.attempts_for(&commit2.id), 1);

    // Advancing to epoch 3 invalidates the refusal cache and lets the exact
    // previously refused event peel and process normally.
    assert!(matches!(
        carol.ingest(commit3).unwrap(),
        IngestOutcome::Processed
    ));
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    assert!(matches!(
        carol.ingest(overflow.clone()).unwrap(),
        IngestOutcome::Processed
    ));
    assert!(!carol.last_ingest_left_object_unpersisted());
    assert_eq!(
        carol_peeler.attempts_for(&overflow.id),
        attempts_after_gen_bump + 1,
        "epoch advance must allow the previously refused id to peel again"
    );
}

/// Regression test for mdk#3591: releasing a deferred row — either in the same
/// group or in another group that frees shared account-wide byte capacity —
/// invalidates cached capacity refusals so the refused event peels again,
/// while ordinary traffic in an unrelated healthy group leaves the cache hot.
#[test]
fn capacity_refused_cache_clears_when_local_or_account_deferred_row_releases() {
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let (mut alice, mut carol, carol_storage, carol_peeler, group_a, _commit2, _commit3) =
        carol_behind_two_epochs_with(clocked_carol(storage, clock.clone()));
    carol.set_deferred_peel_residence_ms(1_000);
    carol.set_deferred_peel_limits_for_tests(1, usize::MAX, usize::MAX);

    // Part 1: local deferred-row release via residence expiry.
    let template_a = send_app(&mut alice, &group_a, "group-a-traffic");
    let first_a = rewrap(template_a.clone(), "group-a-first");
    assert_deferred(carol.ingest(first_a).unwrap());

    let overflow_a = rewrap(template_a.clone(), "group-a-overflow");
    assert!(capacity_refused(carol.ingest(overflow_a.clone()).unwrap()));
    assert!(capacity_refused(carol.ingest(overflow_a.clone()).unwrap()));
    assert_eq!(
        carol_peeler.attempts_for(&overflow_a.id),
        1,
        "cached local-cap refusal must skip the peeler on redelivery"
    );

    clock.advance_ms(1_500);
    carol.retry_deferred_peels(&group_a).unwrap();
    assert_deferred(carol.ingest(overflow_a.clone()).unwrap());
    assert_eq!(
        carol_peeler.attempts_for(&overflow_a.id),
        2,
        "retiring a local deferred row must re-enable peeling for the refused id"
    );

    // Part 2: another group releasing shared account-wide byte capacity.
    let bytes_a = carol_storage
        .get_message(&overflow_a.id)
        .unwrap()
        .payload
        .len();
    let group_b = add_group_two_epochs_ahead(&mut alice, &mut carol);
    let template_b = send_app(&mut alice, &group_b, "group-b-traffic");
    let first_b = rewrap(template_b.clone(), "group-b-first");
    carol.set_deferred_peel_limits_for_tests(64, usize::MAX, usize::MAX);
    let bytes_b = defer_and_measure(&mut carol, &carol_storage, first_b);

    // Also create a healthy group C at current epoch so we can verify that
    // unrelated traffic in another group does not thrash group B's refusal cache.
    let carol_kp_c = carol.fresh_key_package().unwrap();
    let (group_c, welcomes_c) = create_owned_group(&mut alice, "healthy-group-c", vec![carol_kp_c]);
    join_raw(&mut carol, welcome_for(&welcomes_c, b"carol")).unwrap();
    carol.drain_events();

    // Tight account byte cap: group A + group B fill it, while group B still
    // has ample local row and group-byte headroom.
    carol.set_deferred_peel_limits_for_tests(64, usize::MAX, bytes_a + bytes_b);

    let overflow_b = rewrap(template_b, "group-b-overflow");
    assert!(capacity_refused(carol.ingest(overflow_b.clone()).unwrap()));
    assert!(carol.last_ingest_left_object_unpersisted());
    assert!(capacity_refused(carol.ingest(overflow_b.clone()).unwrap()));
    assert!(carol.last_ingest_left_object_unpersisted());
    assert_eq!(
        carol_peeler.attempts_for(&overflow_b.id),
        1,
        "cached account-cap refusal must skip the peeler on redelivery"
    );

    // Normal message in unrelated healthy group C AND another group deferring
    // a row (growing account_bytes without freeing capacity) must NOT evict
    // group B's refusal cache.
    let healthy_msg = send_app(&mut alice, &group_c, "unrelated-healthy-message");
    assert!(matches!(
        carol.ingest(healthy_msg).unwrap(),
        IngestOutcome::Processed
    ));
    assert!(capacity_refused(carol.ingest(overflow_b.clone()).unwrap()));
    assert_eq!(
        carol_peeler.attempts_for(&overflow_b.id),
        1,
        "unrelated traffic in another group must not thrash a stalled group's refusal cache"
    );

    // Group D defers a row while group B is pinned at its local row cap:
    // account-wide byte growth cannot make group B's refused id fit, and
    // retiring a deferred row in an unrelated group (group D) also must NOT
    // flush group B's local `RowsPerGroup` refusal cache.
    let group_d = add_group_two_epochs_ahead(&mut alice, &mut carol);
    let deferred_d = send_app(
        &mut alice,
        &group_d,
        "group-d-deferred-padding-so-forgetting-group-d-frees-enough-bytes-for-overflow-b",
    );
    let group_b_rows = deferred_rows(&carol_storage, &group_b).len();
    carol.set_deferred_peel_limits_for_tests(group_b_rows, usize::MAX, usize::MAX);
    assert!(capacity_refused(carol.ingest(overflow_b.clone()).unwrap()));
    assert_eq!(carol_peeler.attempts_for(&overflow_b.id), 2);
    assert_deferred(carol.ingest(deferred_d.clone()).unwrap());
    assert!(capacity_refused(carol.ingest(overflow_b.clone()).unwrap()));
    assert_eq!(
        carol_peeler.attempts_for(&overflow_b.id),
        2,
        "another group deferring a row must not flush a stalled group's refusal cache"
    );

    // Expire and retire group D's deferred row while group B is still refused
    // only on its local `RowsPerGroup` limit: group B's refusal cache must
    // stay hot (0 extra peels).
    clock.advance_ms(1_500);
    carol.retry_deferred_peels(&group_d).unwrap();
    assert!(matches!(
        carol_storage.get_message(&deferred_d.id),
        Err(StorageError::NotFound)
    ));
    assert!(capacity_refused(carol.ingest(overflow_b.clone()).unwrap()));
    assert_eq!(
        carol_peeler.attempts_for(&overflow_b.id),
        2,
        "another group retiring a deferred row must not flush a RowsPerGroup refusal cache"
    );

    // Re-defer `deferred_d` in group D (with fresh residence deadline) so we
    // can test cross-group `BytesPerAccount` invalidation below.
    assert_deferred(carol.ingest(deferred_d).unwrap());

    // Restore tight account byte cap: group A + group B + group D fill it while
    // group B has ample local row and byte headroom.
    let bytes_d = deferred_rows(&carol_storage, &group_d)[0].payload.len();
    carol.set_deferred_peel_limits_for_tests(64, usize::MAX, bytes_a + bytes_b + bytes_d);
    assert!(capacity_refused(carol.ingest(overflow_b.clone()).unwrap()));
    assert_eq!(carol_peeler.attempts_for(&overflow_b.id), 3);
    assert!(capacity_refused(carol.ingest(overflow_b.clone()).unwrap()));
    assert_eq!(carol_peeler.attempts_for(&overflow_b.id), 3);

    // Forgetting group D frees its account-wide bytes without changing limits
    // and must invalidate group B's refusal cache so `overflow_b` peels and is
    // admitted (`reset_for_recount` is also isolated directly in unit tests).
    carol.forget_group_local(&group_d).unwrap();
    assert_deferred(carol.ingest(overflow_b.clone()).unwrap());
    assert_eq!(
        carol_peeler.attempts_for(&overflow_b.id),
        4,
        "forgetting another group holding deferred bytes must invalidate group B's refusal cache"
    );

    // Now fill the account cap again with group A + group B (2 rows) and
    // verify retiring group A's deferred row via residence expiry also
    // invalidates group B's refusal cache without changing limits.
    let overflow_b2 = rewrap(overflow_b, "group-b-overflow-2");
    assert!(capacity_refused(carol.ingest(overflow_b2.clone()).unwrap()));
    assert!(capacity_refused(carol.ingest(overflow_b2.clone()).unwrap()));
    assert_eq!(carol_peeler.attempts_for(&overflow_b2.id), 1);

    clock.advance_ms(1_500);
    carol.retry_deferred_peels(&group_a).unwrap();
    assert!(matches!(
        carol_storage.get_message(&overflow_a.id),
        Err(StorageError::NotFound)
    ));

    // Group B's previously refused id must now peel again and be admitted.
    assert_deferred(carol.ingest(overflow_b2.clone()).unwrap());
    assert_eq!(
        carol_peeler.attempts_for(&overflow_b2.id),
        2,
        "another group releasing account-wide bytes must invalidate group B's refusal cache"
    );

    // Part 3: replacing an existing deferred row in group A with a smaller
    // encoded payload frees account-wide bytes without retiring any row and
    // must invalidate group B's refusal cache so its refused event is admitted.
    let mut padded_a = rewrap(template_a, "group-a-shrinkable");
    padded_a.causal_deps = (0..64)
        .map(|i| hash_id(format!("shrink-dep-{i}").as_bytes()))
        .collect();
    carol.set_deferred_peel_limits_for_tests(64, usize::MAX, usize::MAX);
    let padded_a_bytes = defer_and_measure(&mut carol, &carol_storage, padded_a.clone());
    let group_b_total_bytes: usize = deferred_rows(&carol_storage, &group_b)
        .iter()
        .map(|row| row.payload.len())
        .sum();
    carol.set_deferred_peel_limits_for_tests(64, usize::MAX, padded_a_bytes + group_b_total_bytes);

    let overflow_b3 = rewrap(overflow_b2, "group-b-overflow-3");
    assert!(capacity_refused(carol.ingest(overflow_b3.clone()).unwrap()));
    assert!(capacity_refused(carol.ingest(overflow_b3.clone()).unwrap()));
    assert_eq!(carol_peeler.attempts_for(&overflow_b3.id), 1);

    // Same transport id with fewer causal_deps encodes smaller, freeing
    // account-wide bytes while keeping the row in PeelDeferred.
    let mut shrunk_a = padded_a;
    shrunk_a.causal_deps.clear();
    assert_deferred(carol.ingest(shrunk_a.clone()).unwrap());
    let shrunk_a_bytes = carol_storage
        .get_message(&shrunk_a.id)
        .unwrap()
        .payload
        .len();
    assert!(
        shrunk_a_bytes < padded_a_bytes,
        "replacement row must encode strictly smaller"
    );

    // Group B's previously refused id must now peel again and be admitted.
    assert_deferred(carol.ingest(overflow_b3.clone()).unwrap());
    assert_eq!(
        carol_peeler.attempts_for(&overflow_b3.id),
        2,
        "shrinking a deferred row replacement must invalidate other groups' refusal caches"
    );
}

/// Regression test for mdk#3591 TOCTOU protection: if a retained anchor is
/// mutated concurrently during the peel of a capacity-refused event, the
/// ingest path must not associate the stale refusal with the new generation,
/// so the next redelivery of the exact same id peels again.
#[test]
fn capacity_refused_peel_does_not_cache_when_anchor_changes_mid_peel() {
    #[derive(Clone)]
    struct MidPeelAnchorMutatingPeeler {
        storage: SqliteAccountStorage,
        group_id: Arc<Mutex<Option<GroupId>>>,
        target_id: Arc<Mutex<Option<MessageId>>>,
        mutated: Arc<AtomicBool>,
        attempts: Arc<Mutex<HashMap<MessageId, u64>>>,
    }

    impl TransportPeeler for MidPeelAnchorMutatingPeeler {
        fn peel_group_message(
            &self,
            msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
            ctx: &GroupContextSnapshot,
        ) -> Result<PeeledMessage, PeelerError> {
            *self
                .attempts
                .lock()
                .unwrap()
                .entry(msg.message.id.clone())
                .or_insert(0) += 1;
            if self.target_id.lock().unwrap().as_ref() == Some(&msg.message.id)
                && !self.mutated.swap(true, Ordering::SeqCst)
                && let Some(group_id) = self.group_id.lock().unwrap().as_ref()
            {
                self.storage
                    .create_group_state_snapshot(group_id, "openmls-retained-anchor-0")
                    .unwrap();
            }
            EpochGatePeeler.peel_group_message(msg, ctx)
        }

        fn wrap_group_message(
            &self,
            payload: &EncryptedPayload,
            ctx: &GroupContextSnapshot,
        ) -> Result<TransportMessage, PeelerError> {
            EpochGatePeeler.wrap_group_message(payload, ctx)
        }
    }

    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let peeler = MidPeelAnchorMutatingPeeler {
        storage: storage.clone(),
        group_id: Arc::default(),
        target_id: Arc::default(),
        mutated: Arc::new(AtomicBool::new(false)),
        attempts: Arc::default(),
    };
    let carol = build_without_quiescence(
        legacy_builder(b"carol", storage.clone()).peeler(Box::new(peeler.clone())),
    );
    let (mut alice, mut carol, _storage, peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with((carol, storage, peeler));
    carol.set_deferred_peel_limits_for_tests(1, usize::MAX, usize::MAX);

    let first = send_app(&mut alice, &group_id, "fills-cap-before-race");
    assert_deferred(carol.ingest(first).unwrap());

    let overflow = send_app(&mut alice, &group_id, "raced-during-peel");
    *peeler.group_id.lock().unwrap() = Some(group_id.clone());
    *peeler.target_id.lock().unwrap() = Some(overflow.id.clone());

    // First delivery mutates a retained anchor mid-peel, so pre/post
    // generations disagree and the refusal must NOT be cached.
    assert!(capacity_refused(carol.ingest(overflow.clone()).unwrap()));
    assert!(peeler.mutated.load(Ordering::SeqCst));
    let attempts_after_first = peeler
        .attempts
        .lock()
        .unwrap()
        .get(&overflow.id)
        .copied()
        .unwrap_or(0);
    assert!(attempts_after_first >= 1);

    // Second delivery must peel again against the new anchor state (and then
    // caches cleanly once generations are stable).
    assert!(capacity_refused(carol.ingest(overflow.clone()).unwrap()));
    let attempts_after_second = peeler
        .attempts
        .lock()
        .unwrap()
        .get(&overflow.id)
        .copied()
        .unwrap_or(0);
    assert!(
        attempts_after_second > attempts_after_first,
        "a refusal raced by a mid-peel anchor mutation must not be cached"
    );

    // Third delivery with stable state hits the cache.
    assert!(capacity_refused(carol.ingest(overflow.clone()).unwrap()));
    assert_eq!(
        peeler
            .attempts
            .lock()
            .unwrap()
            .get(&overflow.id)
            .copied()
            .unwrap_or(0),
        attempts_after_second,
        "once stable, the second refusal must cache normally"
    );
}

/// Regression test for mdk#3591: keying the refusal cache on the full delivery
/// digest (not bare `msg.id`) guarantees that a smaller, byte-eligible delivery
/// sharing the same `msg.id` (e.g. fewer `causal_deps` under an unchanged byte
/// limit) is NOT short-circuited by an earlier refusal of a larger delivery.
#[test]
fn capacity_refused_smaller_same_id_redelivery_is_admitted_normally() {
    let (mut alice, mut carol, carol_storage, carol_peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs();

    let template = send_app(&mut alice, &group_id, "same-id-size-sensitive");
    let first = rewrap(template.clone(), "occupies-baseline-bytes");
    let first_bytes = defer_and_measure(&mut carol, &carol_storage, first);

    // Measure the exact encoded size of a compact delivery and a padded
    // delivery sharing the same transport id.
    let compact = rewrap(template, "same-id-compact-vs-padded");
    let mut padded = compact.clone();
    padded.causal_deps = (0..64)
        .map(|i| hash_id(format!("same-id-dep-{i}").as_bytes()))
        .collect();

    // Set the group byte budget to fit `first + compact` (with modest slack)
    // while refusing `first + padded`.
    let group_byte_limit = first_bytes.saturating_mul(2).saturating_add(128);
    carol.set_deferred_peel_limits_for_tests(64, group_byte_limit, usize::MAX);

    // Larger delivery is refused at the byte limit and cached; identical
    // redelivery hits the cache without calling the peeler again.
    assert!(capacity_refused(carol.ingest(padded.clone()).unwrap()));
    assert!(carol.last_ingest_left_object_unpersisted());
    assert!(capacity_refused(carol.ingest(padded).unwrap()));
    assert!(carol.last_ingest_left_object_unpersisted());
    assert_eq!(
        carol_peeler.attempts_for(&compact.id),
        1,
        "identical larger redelivery must hit the refusal cache"
    );

    // Under the exact same group state and limits, a smaller delivery with the
    // SAME `msg.id` must miss the refusal cache, peel, and be admitted.
    assert_deferred(carol.ingest(compact.clone()).unwrap());
    assert_eq!(
        carol_peeler.attempts_for(&compact.id),
        2,
        "smaller byte-eligible delivery with the same id must not be short-circuited"
    );
    assert_eq!(
        carol_storage.get_message(&compact.id).unwrap().state,
        MessageState::PeelDeferred
    );
}

#[test]
fn deferred_peel_retry_slices_bound_metadata_and_payload_io_across_restarts_and_arrivals() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static METADATA_PAGE_QUERIES: AtomicUsize = AtomicUsize::new(0);
    static FULL_LIST_QUERIES: AtomicUsize = AtomicUsize::new(0);
    static GET_MESSAGE_QUERIES: AtomicUsize = AtomicUsize::new(0);
    static PUT_MESSAGE_QUERIES: AtomicUsize = AtomicUsize::new(0);
    static LIFECYCLE_UPDATE_QUERIES: AtomicUsize = AtomicUsize::new(0);

    fn trace_sql(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(_, sql) = event {
            if (sql.contains("epoch = ?3 AND insert_order > ?4") && sql.contains("LIMIT ?5"))
                || (sql.contains("epoch > ?3") && sql.contains("LIMIT ?4"))
            {
                METADATA_PAGE_QUERIES.fetch_add(1, Ordering::Relaxed);
            } else if sql.contains("id, group_id, epoch, storage_format")
                && sql.contains("ORDER BY insert_order")
                && !sql.contains("LIMIT")
            {
                FULL_LIST_QUERIES.fetch_add(1, Ordering::Relaxed);
            } else if sql.contains("FROM cgka_messages WHERE id = ?1") {
                GET_MESSAGE_QUERIES.fetch_add(1, Ordering::Relaxed);
            } else if sql.contains("INSERT INTO cgka_messages") {
                PUT_MESSAGE_QUERIES.fetch_add(1, Ordering::Relaxed);
            } else if sql.contains("UPDATE cgka_messages") && sql.contains("SET deferred_peel = ?1")
            {
                LIFECYCLE_UPDATE_QUERIES.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    for backlog_size in [512usize, 1_024usize] {
        let (mut alice, mut carol, storage, _peeler, group_id, _commit2, _commit3) =
            carol_behind_two_epochs();
        let template = send_app(&mut alice, &group_id, "bounded-io-opaque-row");
        let mut ids = Vec::with_capacity(backlog_size);
        for index in 0..backlog_size {
            let wrapped = rewrap(
                template.clone(),
                format!("bounded-io-{backlog_size}-{index}"),
            );
            assert_deferred(carol.ingest(wrapped.clone()).unwrap());
            ids.push(wrapped.id);
        }

        METADATA_PAGE_QUERIES.store(0, Ordering::Relaxed);
        FULL_LIST_QUERIES.store(0, Ordering::Relaxed);
        GET_MESSAGE_QUERIES.store(0, Ordering::Relaxed);
        PUT_MESSAGE_QUERIES.store(0, Ordering::Relaxed);
        LIFECYCLE_UPDATE_QUERIES.store(0, Ordering::Relaxed);
        storage
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace_sql))
            .unwrap();

        let slices = backlog_size.div_ceil(64);
        for slice in 0..slices {
            assert!(
                carol
                    .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000 + slice as u64)
                    .unwrap()
                    .is_empty()
            );
        }

        storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();

        let page_queries = METADATA_PAGE_QUERIES.load(Ordering::Relaxed);
        let full_list_queries = FULL_LIST_QUERIES.load(Ordering::Relaxed);
        let get_queries = GET_MESSAGE_QUERIES.load(Ordering::Relaxed);
        let put_queries = PUT_MESSAGE_QUERIES.load(Ordering::Relaxed);
        let lifecycle_updates = LIFECYCLE_UPDATE_QUERIES.load(Ordering::Relaxed);

        // #5205: one bounded page query per slice plus one LIMIT 1 tail check
        // on the final slice (instead of 2 full-backlog scans per slice), and
        // at most one post-sweep wake-delay check (never O(slices) full scans).
        assert!(
            full_list_queries <= 1,
            "expected <= 1 full-list query across {slices} slices for {backlog_size} rows, got {full_list_queries}"
        );
        // #5205: one bounded same-epoch page query per slice plus at most two
        // next-epoch probes on the final slice and LIMIT 1 tail check (instead
        // of 2 full-backlog scans per slice).
        assert!(
            page_queries <= slices + 4,
            "expected <= {} bounded metadata queries for {backlog_size} rows, got {page_queries}",
            slices + 4
        );
        // #5206: exactly 1 full-body read per row (down from 5) and 0 broad
        // upserts (down from N), using guarded lifecycle-only updates instead.
        assert_eq!(
            get_queries, backlog_size,
            "expected 1 full-body read per row for {backlog_size} rows, got {get_queries}"
        );
        assert_eq!(
            put_queries, 0,
            "expected 0 broad put_message upserts for lifecycle-only retries, got {put_queries}"
        );
        assert_eq!(
            lifecycle_updates, backlog_size,
            "expected 1 guarded lifecycle-only update per row, got {lifecycle_updates}"
        );

        for id in &ids {
            let row = storage.get_message(id).unwrap();
            assert_eq!(row.state, MessageState::PeelDeferred);
            assert_eq!(row.deferred_peel.unwrap().distinct_context_attempts, 1);
        }
        assert!(
            storage
                .deferred_peel_generation(&group_id)
                .unwrap()
                .is_none(),
            "generation barrier must clear once all {backlog_size} rows are attempted"
        );
    }

    // Restart + new arrivals while a scheduled remainder is pending: every
    // older row and newly arrived row is attempted once, and the generation
    // completes cleanly.
    let (mut alice, mut carol, storage, peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs();
    let template = send_app(&mut alice, &group_id, "restart-and-arrival");
    let mut ids = Vec::new();
    for index in 0..96 {
        let wrapped = rewrap(template.clone(), format!("restart-initial-{index}"));
        assert_deferred(carol.ingest(wrapped.clone()).unwrap());
        ids.push(wrapped.id);
    }
    // Run one 64-row slice, leaving 32 rows pending.
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 2_000_000)
        .unwrap();
    // Arrive 16 new rows while the remainder is pending.
    for index in 0..16 {
        let wrapped = rewrap(template.clone(), format!("restart-arrival-{index}"));
        assert_deferred(carol.ingest(wrapped.clone()).unwrap());
        ids.push(wrapped.id);
    }
    // Reopen a fresh engine on the same storage (simulated restart).
    drop(carol);
    let mut reopened = build_without_quiescence(
        legacy_builder(b"carol", storage.clone()).peeler(Box::new(peeler)),
    );
    reopened.hydrate_all_stored_groups().unwrap();
    for step in 0..4 {
        reopened
            .converge_and_drain_queued_outbound_intents(&group_id, 2_000_100 + step)
            .unwrap();
    }
    for (idx, id) in ids.iter().enumerate() {
        let row = storage.get_message(id).unwrap();
        assert_eq!(row.state, MessageState::PeelDeferred);
        assert_eq!(
            row.deferred_peel.unwrap().distinct_context_attempts,
            1,
            "row {idx}/{} must be attempted once after restart",
            ids.len()
        );
    }
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none(),
        "generation barrier must clear once remainder and new arrivals finish"
    );

    // Mid-slice overwrite invalidation: overwriting an already-scanned row via
    // `put_message` resets `retry_continuation` so the overwritten row is
    // re-evaluated rather than skipped.
    let (mut alice, mut carol, storage, _peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs();
    let template = send_app(&mut alice, &group_id, "mid-slice-overwrite");
    let mut ids = Vec::new();
    for index in 0..96 {
        let wrapped = rewrap(template.clone(), format!("overwrite-row-{index}"));
        assert_deferred(carol.ingest(wrapped.clone()).unwrap());
        ids.push(wrapped.id);
    }
    // Slice 1 scans rows 0..64 and parks a continuation cursor after row 63.
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 3_000_000)
        .unwrap();
    assert_eq!(
        storage
            .get_message(&ids[0])
            .unwrap()
            .deferred_peel
            .unwrap()
            .distinct_context_attempts,
        1
    );
    // Overwrite row 0 with a reset lifecycle (0 attempts, no fingerprint) as
    // if replaced in place while the continuation cursor is past it.
    let mut reset_row = storage.get_message(&ids[0]).unwrap();
    let mut reset_lc = reset_row.deferred_peel.clone().unwrap();
    reset_lc.distinct_context_attempts = 0;
    reset_lc.last_context_fingerprint = None;
    reset_row.deferred_peel = Some(reset_lc);
    storage.put_message(&reset_row).unwrap();
    // Subsequent drains must detect the overwrite generation change, reset the
    // cursor, and re-attempt row 0 along with rows 64..96.
    for step in 0..3 {
        carol
            .converge_and_drain_queued_outbound_intents(&group_id, 3_000_010 + step)
            .unwrap();
    }
    assert_eq!(
        storage
            .get_message(&ids[0])
            .unwrap()
            .deferred_peel
            .unwrap()
            .distinct_context_attempts,
        1,
        "overwritten earlier row must be re-evaluated after cursor invalidation"
    );

    // Drained empty backlog: once all deferred rows are peeled, a follow-up
    // drain issues zero deferred metadata page queries.
    let (mut alice, mut carol, storage, _peeler, group_id, commit2, commit3) =
        carol_behind_two_epochs();
    let wrapped = send_app(&mut alice, &group_id, "drain-to-empty");
    assert_deferred(carol.ingest(wrapped.clone()).unwrap());
    // Catch Carol up to Alice's epoch so the deferred row peels and empties the
    // deferred backlog.
    carol.ingest(commit2).unwrap();
    carol.ingest(commit3).unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 4_000_000)
        .unwrap();
    assert_eq!(
        storage.get_message(&wrapped.id).unwrap().state,
        MessageState::Processed
    );
    METADATA_PAGE_QUERIES.store(0, Ordering::Relaxed);
    GET_MESSAGE_QUERIES.store(0, Ordering::Relaxed);
    storage
        .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace_sql))
        .unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 4_000_001)
        .unwrap();
    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    assert!(
        METADATA_PAGE_QUERIES.load(Ordering::Relaxed) <= 1,
        "second drain after emptying deferred backlog must do at most one empty-check probe"
    );
    assert_eq!(
        GET_MESSAGE_QUERIES.load(Ordering::Relaxed),
        0,
        "second drain after emptying deferred backlog must read zero message bodies"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn normalization_cas_miss_preserves_concurrent_replacement_and_rescans() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::Mutex;
    use storage_sqlite::SqlCipherKey;

    struct HookState {
        fired: bool,
        sibling: SqliteAccountStorage,
        replacement: MessageRecord,
    }

    static HOOK: Mutex<Option<HookState>> = Mutex::new(None);

    fn trace_replace_on_metadata_read(event: TraceEvent<'_>) {
        if let TraceEvent::Profile(stmt, _) = event
            && stmt
                .sql()
                .contains("SELECT insert_order, id, group_id, epoch, storage_format")
        {
            let mut guard = HOOK.lock().unwrap();
            if let Some(state) = guard.as_mut()
                && !state.fired
            {
                state.fired = true;
                state.sibling.put_message(&state.replacement).unwrap();
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("cas-miss-normalize.sqlite");
    let key = SqlCipherKey::raw([0x63; 32]);
    let clock = ManualConvergenceClock::new(1_000_000, 1_700_000_000_000);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let client = clocked_carol(storage, clock.clone());
    let (mut alice, mut carol, storage, peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(client);

    let msg = send_app(&mut alice, &group_id, "cas-miss-expired-row");
    let msg_id = msg.id.clone();
    assert_deferred(carol.ingest(msg).unwrap());
    // Sweep once so the row has `last_context_fingerprint = Some(...)`.
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_100)
        .unwrap();
    let before_restart = storage.get_message(&msg_id).unwrap();
    assert_eq!(
        before_restart
            .deferred_peel
            .as_ref()
            .unwrap()
            .distinct_context_attempts,
        1
    );

    // Restart Carol (new `clock_instance_id`) well past the row's residence
    // deadline so normalization sees it as expired.
    drop(carol);
    storage.close().unwrap();
    drop(storage);

    let expired_wall = 1_700_000_000_000 + 30 * 24 * 60 * 60 * 1_000;
    let restarted_clock = ManualConvergenceClock::new(5_000_000, expired_wall);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let sibling = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let mut carol = build_without_quiescence(
        legacy_builder(b"carol", storage.clone())
            .peeler(Box::new(peeler))
            .convergence_clock(Arc::new(restarted_clock)),
    );
    carol.hydrate_all_stored_groups().unwrap();

    // Prepare a fresh, non-expired replacement written by the sibling right
    // after primary reads the stale metadata page and before normalization CAS.
    let mut replacement = before_restart;
    replacement.deferred_peel = Some(cgka_traits::message::DeferredPeelLifecycle {
        clock_instance_id: 999_999,
        first_observed_wall_ms: expired_wall,
        residence_deadline_wall_ms: expired_wall + 7 * 24 * 60 * 60 * 1_000,
        residence_deadline_monotonic_ms: 5_000_000 + 7 * 24 * 60 * 60 * 1_000,
        wall_high_water_ms: expired_wall,
        distinct_context_attempts: 0,
        live_context_attempts: 0,
        last_context_fingerprint: None,
        last_live_context_fingerprint: None,
    });

    *HOOK.lock().unwrap() = Some(HookState {
        fired: false,
        sibling,
        replacement: replacement.clone(),
    });
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(trace_replace_on_metadata_read),
        )
        .unwrap();

    // `converge_and_drain_queued_outbound_intents` loops on Pending: pass 1
    // hits the normalization CAS miss and returns Pending without releasing
    // the replacement row; pass 2 rescans fresh metadata and attempts the
    // replacement once.
    carol
        .converge_and_drain_queued_outbound_intents(&group_id, 5_000_100)
        .unwrap();

    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    let fired = HOOK.lock().unwrap().take().unwrap().fired;
    assert!(
        fired,
        "sibling overwrite hook must have fired during metadata read"
    );

    let survived = storage
        .get_message(&msg_id)
        .expect("replacement row must survive normalization CAS miss instead of being released");
    assert_eq!(survived.state, MessageState::PeelDeferred);
    assert_eq!(
        survived
            .deferred_peel
            .as_ref()
            .unwrap()
            .distinct_context_attempts,
        1,
        "rescan after normalization CAS miss must preserve and attempt the replacement row once"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn residence_expiry_sweep_stays_pending_when_sibling_replaces_row_after_payload_read() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::Mutex;
    use storage_sqlite::SqlCipherKey;

    struct HookState {
        fired: bool,
        sibling: SqliteAccountStorage,
        replacement: MessageRecord,
    }

    static HOOK: Mutex<Option<HookState>> = Mutex::new(None);

    fn trace_replace_after_payload_read(event: TraceEvent<'_>) {
        if let TraceEvent::Profile(stmt, _) = event
            && stmt.sql().contains("FROM cgka_messages WHERE id = ?1")
        {
            let mut guard = HOOK.lock().unwrap();
            if let Some(state) = guard.as_mut()
                && !state.fired
            {
                state.fired = true;
                state.sibling.put_message(&state.replacement).unwrap();
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("residence-expiry-sibling-replace.sqlite");
    let key = SqlCipherKey::raw([0x64; 32]);
    let clock = ManualConvergenceClock::new(1_000_000, 1_700_000_000_000);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let sibling = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let client = clocked_carol(storage, clock.clone());
    let (mut alice, mut carol, storage, _peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(client);

    let msg = send_app(&mut alice, &group_id, "residence-expiry-replaced-row");
    let msg_id = msg.id.clone();
    assert_deferred(carol.ingest(msg).unwrap());

    // First sweep stamps `last_context_fingerprint = Some(context.full)`.
    carol.retry_deferred_peels(&group_id).unwrap();
    let _ = carol.drain_pending_convergence_groups();
    let stamped = storage.get_message(&msg_id).unwrap();
    let stamped_lifecycle = stamped.deferred_peel.as_ref().unwrap().clone();
    assert_eq!(stamped_lifecycle.distinct_context_attempts, 1);

    // Advance past the residence deadline on the same clock instance so the
    // fast-path residence-expiry sweep selects this row for release.
    let delta_ms = 30 * 24 * 60 * 60 * 1_000;
    clock.advance_ms(delta_ms);
    let expired_mono = 1_000_000 + delta_ms;
    let expired_wall = 1_700_000_000_000 + delta_ms;

    let mut replacement = stamped;
    replacement.deferred_peel = Some(cgka_traits::message::DeferredPeelLifecycle {
        clock_instance_id: stamped_lifecycle.clock_instance_id,
        first_observed_wall_ms: expired_wall,
        residence_deadline_wall_ms: expired_wall + 7 * 24 * 60 * 60 * 1_000,
        residence_deadline_monotonic_ms: expired_mono + 7 * 24 * 60 * 60 * 1_000,
        wall_high_water_ms: expired_wall,
        distinct_context_attempts: 0,
        live_context_attempts: 0,
        last_context_fingerprint: None,
        last_live_context_fingerprint: None,
    });

    *HOOK.lock().unwrap() = Some(HookState {
        fired: false,
        sibling,
        replacement: replacement.clone(),
    });
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(trace_replace_after_payload_read),
        )
        .unwrap();

    let progressed = carol.retry_deferred_peels(&group_id).unwrap();

    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    let fired = HOOK.lock().unwrap().take().unwrap().fired;
    assert!(
        fired,
        "sibling overwrite hook must have fired after payload read"
    );

    assert_eq!(
        progressed, 0,
        "failed conditional delete must not be counted as released"
    );
    assert!(
        carol.drain_pending_convergence_groups().contains(&group_id),
        "residence-expiry sweep must schedule another pass when conditional delete preserves a sibling replacement"
    );

    let survived = storage
        .get_message(&msg_id)
        .expect("replacement row must survive residence-expiry CAS miss");
    assert_eq!(survived.state, MessageState::PeelDeferred);
    assert_eq!(
        survived
            .deferred_peel
            .as_ref()
            .unwrap()
            .distinct_context_attempts,
        0
    );

    // Follow-up pass retries the preserved replacement row cleanly.
    carol.retry_deferred_peels(&group_id).unwrap();
    let retried = storage.get_message(&msg_id).unwrap();
    assert_eq!(
        retried
            .deferred_peel
            .as_ref()
            .unwrap()
            .distinct_context_attempts,
        1
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn foreground_budget_exhaustion_after_paging_records_full_group_backlog() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static CLOCK_HOOK: Mutex<Option<Arc<ManualMonotonicClock>>> = Mutex::new(None);
    static PAGE_QUERIES: AtomicUsize = AtomicUsize::new(0);
    fn advance_on_second_metadata_page(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(_, sql) = event
            && (sql.contains("epoch = ?3 AND insert_order > ?4") || sql.contains("epoch > ?3"))
            && sql.contains("LIMIT")
        {
            let count = PAGE_QUERIES.fetch_add(1, Ordering::SeqCst) + 1;
            if count == 2
                && let Some(clock) = CLOCK_HOOK.lock().unwrap().as_ref()
            {
                clock.advance_ms(50);
            }
        }
    }

    let client = build_budgeted_client(b"carol");
    let (mut alice, mut carol, storage, peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(client);
    let template = send_app(&mut alice, &group_id, "multi-page-backlog");
    // Two full already-attempted pages (128 rows) plus 10 unattempted rows on
    // page 3 (138 total), all on the same warm engine so tracked group usage
    // (`deferred_rows`) is initialized and tested directly.
    let attempted_rows = 128usize;
    let unattempted_rows = 10usize;
    let total_rows = attempted_rows + unattempted_rows;
    let mut first_id = None;
    for index in 0..attempted_rows {
        let wrapped = rewrap(template.clone(), format!("multi-page-backlog-{index}"));
        if first_id.is_none() {
            first_id = Some(wrapped.id.clone());
        }
        assert_deferred(carol.ingest(wrapped).unwrap());
    }
    // Sweep both full pages so rows 0..128 are marked attempted under the
    // current context.
    carol.retry_deferred_peels(&group_id).unwrap();
    carol.retry_deferred_peels(&group_id).unwrap();
    for index in attempted_rows..total_rows {
        assert_deferred(
            carol
                .ingest(rewrap(
                    template.clone(),
                    format!("multi-page-backlog-{index}"),
                ))
                .unwrap(),
        );
    }

    // Invalidate the saved `retry_continuation` on the SAME warm engine by
    // bumping metadata generation without reopening, so `send` starts from
    // page 1 (all attempted), advances into the paging loop for page 2 (all
    // attempted), and hits the foreground timeout exit inside the paging loop
    // before reading page 3 or attempting any row.
    let row0 = storage.get_message(first_id.as_ref().unwrap()).unwrap();
    storage.put_message(&row0).unwrap();

    peeler.exhaust_budget_on_attempt(u64::MAX);
    peeler.gated_attempts.store(0, Ordering::SeqCst);
    PAGE_QUERIES.store(0, Ordering::SeqCst);
    *CLOCK_HOOK.lock().unwrap() = Some(peeler.clock.clone());
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(advance_on_second_metadata_page),
        )
        .unwrap();

    carol.set_foreground_deferred_peel_budget(10, 4);
    assert!(matches!(
        carol
            .send(app_intent(&carol, &group_id, "queued foreground send"))
            .unwrap(),
        SendResult::Queued { .. }
    ));

    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    *CLOCK_HOOK.lock().unwrap() = None;

    assert_eq!(
        PAGE_QUERIES.load(Ordering::SeqCst),
        2,
        "foreground send must read page 1, enter the paging loop for page 2, and exit before page 3"
    );
    assert_eq!(
        peeler.gated_attempts.load(Ordering::SeqCst),
        0,
        "foreground sweep must exit via paged timeout before attempting any row"
    );
    let snap = carol.engine_metrics();
    assert!(
        snap.foreground_deferred_backlog.sample_count() >= 1,
        "foreground deferred sweep must record backlog metric"
    );
    assert!(
        snap.foreground_deferred_backlog.approx_percentile(1.0) >= Some(total_rows as u64),
        "expected recorded foreground backlog >= {total_rows}, got {:?}",
        snap.foreground_deferred_backlog
    );
}

#[test]
fn foreground_send_after_restart_records_full_group_backlog_before_any_new_row() {
    let client = build_budgeted_client(b"carol");
    let (mut alice, mut carol, storage, peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(client);
    let template = send_app(&mut alice, &group_id, "restart-backlog");
    let total_rows = 100usize;
    for index in 0..total_rows {
        assert_deferred(
            carol
                .ingest(rewrap(template.clone(), format!("restart-backlog-{index}")))
                .unwrap(),
        );
    }

    // Reopen `carol` cleanly without ingesting any new row: tracked usage is
    // uninitialized (`deferred_rows == 0`) and page 1 (64 rows) needs restart
    // lifecycle rebasing (`NormalizationPending`). The foreground metric must
    // still report the full 100-row group backlog, not 64.
    drop(carol);
    let mut carol = build_epoch_sealed_client_with_storage_and_peeler(
        b"carol",
        storage,
        peeler.clone(),
        peeler.clock.clone(),
    );
    carol.hydrate_all_stored_groups().unwrap();

    assert!(matches!(
        carol
            .send(app_intent(
                &carol,
                &group_id,
                "foreground send right after restart"
            ))
            .unwrap(),
        SendResult::Queued { .. }
    ));

    let snap = carol.engine_metrics();
    assert!(
        snap.foreground_deferred_backlog.sample_count() >= 1,
        "foreground deferred sweep after restart must record backlog metric"
    );
    assert!(
        snap.foreground_deferred_backlog.approx_percentile(1.0) >= Some(total_rows as u64),
        "expected recorded foreground backlog >= {total_rows} after restart, got {:?}",
        snap.foreground_deferred_backlog
    );
}

#[test]
fn foreground_send_after_restart_and_partial_background_retry_records_full_backlog() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static RESUME_CLOCK_HOOK: Mutex<Option<Arc<ManualMonotonicClock>>> = Mutex::new(None);
    static RESUME_CURSOR_QUERIES: AtomicUsize = AtomicUsize::new(0);
    static RESUME_INITIAL_QUERIES: AtomicUsize = AtomicUsize::new(0);
    fn expire_on_resumed_norm_page(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(_, sql) = event
            && sql.contains("LIMIT")
        {
            if sql.contains("epoch = ?3 AND insert_order > ?4") {
                let count = RESUME_CURSOR_QUERIES.fetch_add(1, Ordering::SeqCst) + 1;
                if count == 1
                    && let Some(clock) = RESUME_CLOCK_HOOK.lock().unwrap().as_ref()
                {
                    clock.advance_ms(50);
                }
            } else if sql.contains("epoch > ?3") {
                RESUME_INITIAL_QUERIES.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    let client = build_budgeted_client(b"carol");
    let (mut alice, mut carol, storage, peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(client);
    let template = send_app(&mut alice, &group_id, "restart-partial-bg");
    let total_rows = 140usize;
    for index in 0..total_rows {
        assert_deferred(
            carol
                .ingest(rewrap(
                    template.clone(),
                    format!("restart-partial-bg-{index}"),
                ))
                .unwrap(),
        );
    }

    // Reopen `carol` so account usage is uninitialized, then run one partial
    // background sweep that normalizes page 1 (64 rows) and saves a
    // `normalization_continuation` at page 1's tail while
    // `deferred_peel_account.counted` is still false.
    drop(carol);
    let mut carol = build_epoch_sealed_client_with_storage_and_peeler(
        b"carol",
        storage.clone(),
        peeler.clone(),
        peeler.clock.clone(),
    );
    carol.hydrate_all_stored_groups().unwrap();
    carol.retry_deferred_peels(&group_id).unwrap();

    // Advance the manual clock past the 10 ms foreground budget on the resumed
    // normalization page so `send` must return `BudgetExhausted` immediately
    // (no extra convergence pass), preserve the cursor, and still record the
    // full 140-row backlog.
    RESUME_CURSOR_QUERIES.store(0, Ordering::SeqCst);
    RESUME_INITIAL_QUERIES.store(0, Ordering::SeqCst);
    *RESUME_CLOCK_HOOK.lock().unwrap() = Some(peeler.clock.clone());
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(expire_on_resumed_norm_page),
        )
        .unwrap();
    carol.set_foreground_deferred_peel_budget(10, 4);
    assert!(matches!(
        carol
            .send(app_intent(
                &carol,
                &group_id,
                "foreground send after partial background retry"
            ))
            .unwrap(),
        SendResult::Queued { .. }
    ));
    assert_eq!(
        RESUME_CURSOR_QUERIES.load(Ordering::SeqCst),
        1,
        "foreground send must resume from the saved cursor and stop after one page"
    );
    assert_eq!(
        RESUME_INITIAL_QUERIES.load(Ordering::SeqCst),
        0,
        "foreground send must not restart from page 1"
    );

    // A follow-up retry slice must still resume via the preserved cursor rather
    // than rescanning from page 1.
    *RESUME_CLOCK_HOOK.lock().unwrap() = None;
    RESUME_CURSOR_QUERIES.store(0, Ordering::SeqCst);
    RESUME_INITIAL_QUERIES.store(0, Ordering::SeqCst);
    carol.retry_deferred_peels(&group_id).unwrap();
    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    assert!(
        RESUME_CURSOR_QUERIES.load(Ordering::SeqCst) >= 1,
        "follow-up retry must resume from the cursor preserved across foreground timeout"
    );

    let snap = carol.engine_metrics();
    assert_eq!(
        snap.foreground_deferred_backlog.sample_count(),
        1,
        "foreground deferred sweep must run exactly one pass before yielding"
    );
    assert_eq!(
        snap.foreground_deferred_budget_exhausted, 1,
        "expired foreground normalization must record BudgetExhausted"
    );
    assert_eq!(
        snap.foreground_deferred_normalization_pending, 0,
        "expired foreground normalization must not report NormalizationPending"
    );
    assert!(
        snap.foreground_deferred_backlog.approx_percentile(1.0) >= Some(total_rows as u64),
        "expected recorded foreground backlog >= {total_rows} after partial background retry, got {:?}",
        snap.foreground_deferred_backlog
    );
}

#[test]
fn foreground_send_already_attempted_loop_normalization_timeout_returns_budget_exhausted() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static LOOP_CLOCK_HOOK: Mutex<Option<Arc<ManualMonotonicClock>>> = Mutex::new(None);
    static LOOP_CURSOR_QUERIES: AtomicUsize = AtomicUsize::new(0);
    fn expire_on_second_page_cursor_read(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(_, sql) = event
            && sql.contains("epoch = ?3 AND insert_order > ?4")
            && sql.contains("LIMIT")
        {
            let count = LOOP_CURSOR_QUERIES.fetch_add(1, Ordering::SeqCst) + 1;
            if count == 1
                && let Some(clock) = LOOP_CLOCK_HOOK.lock().unwrap().as_ref()
            {
                clock.advance_ms(50);
            }
        }
    }

    let client = build_budgeted_client(b"carol");
    let (mut alice, mut carol, storage, peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(client);
    let template = send_app(&mut alice, &group_id, "loop-norm-timeout");
    // Page 1 (64 rows) will be attempted and normalized; page 2 (20 rows) will
    // be left unnormalized across a restart with no normalization continuation.
    let total_rows = 84usize;
    for index in 0..total_rows {
        assert_deferred(
            carol
                .ingest(rewrap(
                    template.clone(),
                    format!("loop-norm-timeout-{index}"),
                ))
                .unwrap(),
        );
    }
    // Attempt page 1 (64 rows) so page 1 has the current peel context
    // fingerprint, while page 2 remains unattempted.
    carol.retry_deferred_peels(&group_id).unwrap();

    // Reopen `carol` cleanly so all rows need restart rebasing, then run
    // `deferred_peel_cutoff_delay_ms` which normalizes page 1 (64 rows) without
    // setting `normalization_continuation`. Page 1 is now normalized + already
    // attempted; page 2 still has 20 unnormalized rows (> foreground row limit 4).
    drop(carol);
    let mut carol = build_epoch_sealed_client_with_storage_and_peeler(
        b"carol",
        storage.clone(),
        peeler.clone(),
        peeler.clock.clone(),
    );
    carol.hydrate_all_stored_groups().unwrap();
    let _ = carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap();

    // Expire the 10 ms foreground budget when the already-attempted paging loop
    // reads page 2. `send` must return `BudgetExhausted` on that single pass
    // instead of returning `Pending` and starting a second convergence pass.
    LOOP_CURSOR_QUERIES.store(0, Ordering::SeqCst);
    *LOOP_CLOCK_HOOK.lock().unwrap() = Some(peeler.clock.clone());
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(expire_on_second_page_cursor_read),
        )
        .unwrap();
    carol.set_foreground_deferred_peel_budget(10, 4);
    assert!(matches!(
        carol
            .send(app_intent(
                &carol,
                &group_id,
                "foreground send hitting already-attempted loop normalization timeout"
            ))
            .unwrap(),
        SendResult::Queued { .. }
    ));
    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    *LOOP_CLOCK_HOOK.lock().unwrap() = None;

    assert_eq!(
        LOOP_CURSOR_QUERIES.load(Ordering::SeqCst),
        1,
        "already-attempted paging loop must stop after the expired page-2 read with no extra pass"
    );
    let snap = carol.engine_metrics();
    assert_eq!(
        snap.foreground_deferred_backlog.sample_count(),
        1,
        "foreground deferred sweep must run exactly one pass"
    );
    assert_eq!(
        snap.foreground_deferred_budget_exhausted, 1,
        "expired already-attempted loop normalization must record BudgetExhausted"
    );
    assert_eq!(
        snap.foreground_deferred_normalization_pending, 0,
        "expired already-attempted loop normalization must not record NormalizationPending"
    );
}

#[test]
fn deferred_peel_cutoff_delay_bounds_metadata_io_across_draining_slices_and_idle() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static PAGE_QUERIES: AtomicUsize = AtomicUsize::new(0);
    static FULL_LIST_QUERIES: AtomicUsize = AtomicUsize::new(0);

    fn trace_scheduler_sql(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(_, sql) = event {
            if (sql.contains("epoch = ?3 AND insert_order > ?4") && sql.contains("LIMIT ?5"))
                || (sql.contains("epoch > ?3") && sql.contains("LIMIT ?4"))
            {
                PAGE_QUERIES.fetch_add(1, Ordering::Relaxed);
            } else if sql.contains("id, group_id, epoch, storage_format")
                && sql.contains("ORDER BY insert_order")
                && !sql.contains("LIMIT")
            {
                FULL_LIST_QUERIES.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    let (mut alice, mut carol, storage, _peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs();
    let template = send_app(&mut alice, &group_id, "cutoff-delay-bounded");
    let backlog_size = 512usize;
    for index in 0..backlog_size {
        assert_deferred(
            carol
                .ingest(rewrap(
                    template.clone(),
                    format!("cutoff-delay-bounded-{index}"),
                ))
                .unwrap(),
        );
    }

    PAGE_QUERIES.store(0, Ordering::Relaxed);
    FULL_LIST_QUERIES.store(0, Ordering::Relaxed);
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(trace_scheduler_sql),
        )
        .unwrap();

    // Alternate background draining slices with `deferred_peel_cutoff_delay_ms`,
    // mirroring the account worker's `convergence_schedule_state` wake loop.
    let slices = backlog_size.div_ceil(64);
    for slice in 0..slices {
        let _ = carol.advance_convergence_inputs(&group_id).unwrap();
        let delay = carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap();
        if slice + 1 < slices {
            assert_eq!(
                delay,
                Some(0),
                "mid-drain readiness must stay immediately ready on slice {slice}"
            );
        } else {
            assert!(
                delay.is_some_and(|ms| ms > 0),
                "settled group readiness must report positive residence delay, got {delay:?}"
            );
        }
    }

    // Repeated idle readiness checks must hit EOF in a single bounded probe
    // using the saved continuation.
    let before_idle_pages = PAGE_QUERIES.load(Ordering::Relaxed);
    for _ in 0..3 {
        let delay = carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap();
        assert!(delay.is_some_and(|ms| ms > 0));
    }
    let idle_pages = PAGE_QUERIES.load(Ordering::Relaxed) - before_idle_pages;

    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();

    assert_eq!(
        FULL_LIST_QUERIES.load(Ordering::Relaxed),
        0,
        "draining + cutoff-delay scheduling must never issue full unpaged metadata scans"
    );
    assert!(
        idle_pages <= 6,
        "3 idle cutoff-delay checks should use at most 2 probes each via continuation, got {idle_pages}"
    );
    let total_pages = PAGE_QUERIES.load(Ordering::Relaxed);
    assert!(
        total_pages <= slices * 4 + 8,
        "draining + cutoff-delay scheduling should stay linear in slices, got {total_pages} page queries for {slices} slices"
    );
}

#[test]
fn residence_expiry_releasing_all_rows_under_barrier_reschedules_and_clears_barrier() {
    let clock = ManualConvergenceClock::new(1_000_000, 1_700_000_000_000);
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let client = clocked_carol(storage, clock.clone());
    let (mut alice, mut carol, storage, _peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(client);

    let msg = send_app(&mut alice, &group_id, "barrier-residence-expiry");
    let msg_id = msg.id.clone();
    assert_deferred(carol.ingest(msg).unwrap());

    // First sweep stamps `last_context_fingerprint = Some(context.full)`.
    carol.retry_deferred_peels(&group_id).unwrap();
    let _ = carol.drain_pending_convergence_groups();
    let fingerprint = storage
        .get_message(&msg_id)
        .unwrap()
        .deferred_peel
        .unwrap()
        .last_context_fingerprint
        .unwrap();

    // Arm a durable deferred-peel generation barrier, then expire the lone
    // row's residence deadline so the residence-expiry fast path releases every
    // listed row while the barrier is still armed.
    storage
        .put_deferred_peel_generation(&cgka_traits::storage::DeferredPeelGeneration {
            group_id: group_id.clone(),
            context_fingerprint: fingerprint,
        })
        .unwrap();
    clock.advance_ms(30 * 24 * 60 * 60 * 1_000);

    let released = carol.retry_deferred_peels(&group_id).unwrap();
    assert_eq!(released, 1, "expired row must be released");
    assert!(
        carol.drain_pending_convergence_groups().contains(&group_id),
        "releasing the final row under an active generation barrier must reschedule the group"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_some(),
        "generation barrier remains armed until the follow-up empty sweep clears it"
    );

    // Follow-up sweep sees the empty backlog and clears the barrier cleanly.
    carol.retry_deferred_peels(&group_id).unwrap();
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none(),
        "follow-up sweep must clear the generation barrier once no deferred rows remain"
    );
}

#[test]
fn background_paging_loops_honor_expired_deadline_without_scanning_to_eof() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static BG_HOOK: Mutex<Option<Arc<ManualMonotonicClock>>> = Mutex::new(None);
    static BG_PAGE_QUERIES: AtomicUsize = AtomicUsize::new(0);
    fn count_and_expire_on_page(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(_, sql) = event
            && (sql.contains("epoch = ?3 AND insert_order > ?4") || sql.contains("epoch > ?3"))
            && sql.contains("LIMIT")
        {
            let count = BG_PAGE_QUERIES.fetch_add(1, Ordering::SeqCst) + 1;
            if count == 1
                && let Some(clock) = BG_HOOK.lock().unwrap().as_ref()
            {
                // Advance past the background slice deadline right after page 1.
                clock.advance_ms(60_000);
            }
        }
    }

    let client = build_budgeted_client(b"carol");
    let (mut alice, mut carol, storage, peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(client);
    let template = send_app(&mut alice, &group_id, "bg-deadline-bound");
    // 5 full pages (320 rows) so an unbounded scan to EOF would issue >= 5 page queries.
    let total_rows = 320usize;
    let mut ids = Vec::with_capacity(total_rows);
    for index in 0..total_rows {
        let wrapped = rewrap(template.clone(), format!("bg-deadline-bound-{index}"));
        ids.push(wrapped.id.clone());
        assert_deferred(carol.ingest(wrapped).unwrap());
    }
    // Sweep all 5 pages so every row is normalized and marked attempted under
    // the current context.
    for _ in 0..8 {
        carol.retry_deferred_peels(&group_id).unwrap();
    }

    // 1. Normalization lookahead loop: clear `deferred_peel` on row 0 only
    //    (so page 1 has 1 unnormalized row and pages 2..5 are already
    //    normalized). Expiring the deadline after page 1 must stop the
    //    lookahead immediately instead of scanning pages 2..5.
    let mut row0 = storage.get_message(&ids[0]).unwrap();
    row0.deferred_peel = None;
    storage.put_message(&row0).unwrap();

    BG_PAGE_QUERIES.store(0, Ordering::SeqCst);
    *BG_HOOK.lock().unwrap() = Some(peeler.clock.clone());
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(count_and_expire_on_page),
        )
        .unwrap();
    let _ = carol.advance_convergence_inputs(&group_id).unwrap();
    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    *BG_HOOK.lock().unwrap() = None;
    let norm_pages = BG_PAGE_QUERIES.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&norm_pages),
        "normalization lookahead must read page 1 and honor expired background deadline (got {norm_pages} page queries for 5-page backlog)"
    );

    // 1b. Resumed normalization continuation: pages 2..5 are already normalized
    //     (`to_persist` stays empty), so expiring the deadline right after the
    //     first resumed page (page 2) must still stop via `read_any_page` and
    //     advance the cursor rather than scanning pages 3..5 to EOF.
    BG_PAGE_QUERIES.store(0, Ordering::SeqCst);
    *BG_HOOK.lock().unwrap() = Some(peeler.clock.clone());
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(count_and_expire_on_page),
        )
        .unwrap();
    let _ = carol.advance_convergence_inputs(&group_id).unwrap();
    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    *BG_HOOK.lock().unwrap() = None;
    let resumed_norm_pages = BG_PAGE_QUERIES.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&resumed_norm_pages),
        "resumed normalization slice must honor expired deadline even when trailing pages need no writes (got {resumed_norm_pages} page queries)"
    );

    // 2. Already-attempted scan loop: after re-normalizing row 0 above, drop
    //    continuation so the next background slice starts at page 1 (all
    //    already normalized & attempted on pages 1..5) and expires after page
    //    1. Saving the continuation at page 1's tail must stop the scan instead
    //    of paging to EOF, and the following slice must resume past page 1.
    carol.retry_deferred_peels(&group_id).unwrap();
    let row0_again = storage.get_message(&ids[0]).unwrap();
    storage.put_message(&row0_again).unwrap();

    BG_PAGE_QUERIES.store(0, Ordering::SeqCst);
    *BG_HOOK.lock().unwrap() = Some(peeler.clock.clone());
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(count_and_expire_on_page),
        )
        .unwrap();
    let _ = carol.advance_convergence_inputs(&group_id).unwrap();
    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    *BG_HOOK.lock().unwrap() = None;
    let scan_pages = BG_PAGE_QUERIES.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&scan_pages),
        "already-attempted background scan must read page 1 and honor expired deadline once continuation can be saved (got {scan_pages} page queries for 5-page backlog)"
    );

    // Follow-up slice without deadline expiration resumes from the saved
    // continuation past page 1: its very first page query uses the same-epoch
    // cursor (`epoch = ?3 AND insert_order > ?4`) rather than scanning from the
    // start (`epoch > ?3`), and finishes the remaining 4 pages (pages 2..5)
    // with exactly 4 cursor page queries instead of restarting from page 1.
    static FIRST_QUERY_WAS_CURSOR_RESUME: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    static CURSOR_PAGE_QUERIES: AtomicUsize = AtomicUsize::new(0);
    fn record_resume_queries(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(_, sql) = event
            && (sql.contains("epoch = ?3 AND insert_order > ?4") || sql.contains("epoch > ?3"))
            && sql.contains("LIMIT")
        {
            let prev = BG_PAGE_QUERIES.fetch_add(1, Ordering::SeqCst);
            if sql.contains("epoch = ?3 AND insert_order > ?4") {
                CURSOR_PAGE_QUERIES.fetch_add(1, Ordering::SeqCst);
                if prev == 0 {
                    FIRST_QUERY_WAS_CURSOR_RESUME.store(true, Ordering::SeqCst);
                }
            }
        }
    }
    BG_PAGE_QUERIES.store(0, Ordering::SeqCst);
    CURSOR_PAGE_QUERIES.store(0, Ordering::SeqCst);
    FIRST_QUERY_WAS_CURSOR_RESUME.store(false, Ordering::SeqCst);
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(record_resume_queries),
        )
        .unwrap();
    let _ = carol.advance_convergence_inputs(&group_id).unwrap();
    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    let cursor_pages = CURSOR_PAGE_QUERIES.load(Ordering::SeqCst);
    assert!(
        FIRST_QUERY_WAS_CURSOR_RESUME.load(Ordering::SeqCst),
        "follow-up slice must resume from saved cursor instead of restarting from page 1"
    );
    assert_eq!(
        cursor_pages, 4,
        "follow-up slice must read only remaining pages 2..5 via cursor (got {cursor_pages})"
    );
}

#[test]
fn deferred_peel_sweep_handles_concurrent_sibling_delete_and_transition() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::Mutex;
    use storage_sqlite::SqlCipherKey;

    struct SiblingMutationHook {
        fired: bool,
        sibling: SqliteAccountStorage,
        processed_row: MessageRecord,
        deleted_id: MessageId,
    }

    static HOOK: Mutex<Option<SiblingMutationHook>> = Mutex::new(None);

    fn mutate_after_metadata_page_read(event: TraceEvent<'_>) {
        if let TraceEvent::Profile(stmt, _) = event
            && stmt.sql().contains("epoch > ?3")
            && stmt.sql().contains("LIMIT")
        {
            let mut guard = HOOK.lock().unwrap();
            if let Some(state) = guard.as_mut()
                && !state.fired
            {
                state.fired = true;
                state.sibling.put_message(&state.processed_row).unwrap();
                state.sibling.delete_message(&state.deleted_id).unwrap();
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("concurrent-sibling-sweep.sqlite");
    let key = SqlCipherKey::raw([0x65; 32]);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let sibling = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let carol_peeler = CountingEpochGatePeeler::default();
    let carol_client = build_without_quiescence(
        legacy_builder(b"carol", storage.clone()).peeler(Box::new(carol_peeler.clone())),
    );
    let (mut alice, mut carol, storage, _peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with((carol_client, storage, carol_peeler));

    let template = send_app(&mut alice, &group_id, "sibling-race");
    let msg_processed = rewrap(template.clone(), "sibling-transitioned-processed");
    let msg_deleted = rewrap(template.clone(), "sibling-deleted");
    let msg_surviving = rewrap(template, "surviving-deferred");
    for msg in [&msg_processed, &msg_deleted, &msg_surviving] {
        assert_deferred(carol.ingest(msg.clone()).unwrap());
    }

    let mut processed_row = storage.get_message(&msg_processed.id).unwrap();
    processed_row.state = MessageState::Processed;
    processed_row.deferred_peel = None;

    *HOOK.lock().unwrap() = Some(SiblingMutationHook {
        fired: false,
        sibling,
        processed_row,
        deleted_id: msg_deleted.id.clone(),
    });
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(mutate_after_metadata_page_read),
        )
        .unwrap();

    // Must not abort with StorageError::NotFound or panic on deferred_peel == None.
    carol.retry_deferred_peels(&group_id).unwrap();

    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    let fired = HOOK.lock().unwrap().take().unwrap().fired;
    assert!(fired, "sibling mutation hook must have fired");

    let after_processed = storage.get_message(&msg_processed.id).unwrap();
    assert_eq!(after_processed.state, MessageState::Processed);
    assert_eq!(after_processed.deferred_peel, None);
    assert!(matches!(
        storage.get_message(&msg_deleted.id),
        Err(StorageError::NotFound)
    ));
    assert_eq!(
        storage
            .get_message(&msg_surviving.id)
            .unwrap()
            .deferred_peel
            .as_ref()
            .unwrap()
            .distinct_context_attempts,
        1,
        "surviving deferred row must still be attempted in the same sweep"
    );
    assert!(
        carol.drain_pending_convergence_groups().contains(&group_id),
        "concurrent metadata change must schedule a follow-up sweep"
    );

    carol.retry_deferred_peels(&group_id).unwrap();
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none(),
        "follow-up sweep must settle and clear the generation barrier"
    );
}

#[test]
fn deferred_peel_sweep_skips_reingest_when_sibling_consumes_final_allowance() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::Mutex;
    use storage_sqlite::SqlCipherKey;

    struct SiblingAttemptHook {
        fired: bool,
        sibling: SqliteAccountStorage,
        target_id: MessageId,
        expected_budget: u32,
        context_fp: [u8; 32],
    }

    static HOOK: Mutex<Option<SiblingAttemptHook>> = Mutex::new(None);

    fn sibling_completes_attempt_after_page_read(event: TraceEvent<'_>) {
        if let TraceEvent::Profile(stmt, _) = event
            && stmt.sql().contains("epoch > ?3")
            && stmt.sql().contains("LIMIT")
        {
            let mut guard = HOOK.lock().unwrap();
            if let Some(state) = guard.as_mut()
                && !state.fired
            {
                state.fired = true;
                let mut record = state.sibling.get_message(&state.target_id).unwrap();
                let mut lc = record.deferred_peel.clone().unwrap();
                lc.distinct_context_attempts = state.expected_budget;
                lc.live_context_attempts = state.expected_budget;
                lc.last_context_fingerprint = Some(state.context_fp);
                lc.last_live_context_fingerprint = Some(state.context_fp);
                record.deferred_peel = Some(lc);
                state.sibling.put_message(&record).unwrap();
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("sibling-final-allowance.sqlite");
    let key = SqlCipherKey::raw([0x66; 32]);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let sibling = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let carol_peeler = CountingEpochGatePeeler::default();
    let carol_client = build_without_quiescence(
        legacy_builder(b"carol", storage.clone()).peeler(Box::new(carol_peeler.clone())),
    );
    let (mut alice, mut carol, storage, _peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with((carol_client, storage, carol_peeler));
    carol.set_deferred_peel_retry_budget(2);

    let template = send_app(&mut alice, &group_id, "sibling-final-budget");
    let msg = rewrap(template, "sibling-final-budget-row");
    assert_deferred(carol.ingest(msg.clone()).unwrap());

    // First sweep consumes attempt 1 of 2 and records the initial context
    // fingerprint; advance the context so the next sweep selects the row with
    // `live_context_attempts == 1` (one attempt remaining).
    carol.retry_deferred_peels(&group_id).unwrap();
    let first_fp = storage
        .get_message(&msg.id)
        .unwrap()
        .deferred_peel
        .unwrap()
        .last_context_fingerprint
        .unwrap();

    // Create a genuinely new context by advancing alice one commit and
    // delivering a different context fingerprint to carol, OR reset the stored
    // fingerprint to None while leaving live_context_attempts == 1 so the sweep
    // treats the current context as unattempted for this row.
    let mut pre = storage.get_message(&msg.id).unwrap();
    let mut pre_lc = pre.deferred_peel.clone().unwrap();
    assert_eq!(pre_lc.live_context_attempts, 1);
    pre_lc.last_context_fingerprint = None;
    pre_lc.last_live_context_fingerprint = None;
    pre.deferred_peel = Some(pre_lc);
    storage.put_message(&pre).unwrap();

    *HOOK.lock().unwrap() = Some(SiblingAttemptHook {
        fired: false,
        sibling,
        target_id: msg.id.clone(),
        expected_budget: 2,
        context_fp: first_fp,
    });
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(sibling_completes_attempt_after_page_read),
        )
        .unwrap();

    carol.retry_deferred_peels(&group_id).unwrap();

    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    let fired = HOOK.lock().unwrap().take().unwrap().fired;
    assert!(fired, "sibling attempt hook must have fired");

    // The sibling consumed attempt 2/2 for `first_fp` between the page read
    // and payload reread. This sweep must treat the lifecycle mismatch as a
    // CAS miss rather than reingesting and deleting the row as over budget.
    let survived = storage.get_message(&msg.id).expect(
        "row must survive when sibling already consumed the final allowance for this context",
    );
    assert_eq!(survived.state, MessageState::PeelDeferred);
    let survived_lc = survived.deferred_peel.unwrap();
    assert_eq!(survived_lc.live_context_attempts, 2);
    assert_eq!(survived_lc.last_context_fingerprint, Some(first_fp));

    // A follow-up sweep under the same context must still keep the row alive
    // (already attempted in `first_fp`) until a genuinely new context arrives.
    carol.retry_deferred_peels(&group_id).unwrap();
    assert_eq!(
        storage.get_message(&msg.id).unwrap().state,
        MessageState::PeelDeferred
    );
}

mod no_generation_storage {
    use cgka_traits::group::Group;
    use cgka_traits::message::{MessageRecord, MessageState};
    use cgka_traits::storage::{
        CommittedMembers, DisbandCandidate, DisbandCandidateStorage, DisbandRequest,
        DisbandRequestStorage, DisbandTombstoneStorage, GroupStateCheckpointRef, GroupStorage,
        KeyPackageBundleStorage, LeaveRequest, LeaveRequestStorage, MessageStorage,
        OpenMlsContentFilter, OutboundIntentStorage, QueuedOutboundIntent, StorageError,
        StorageProvider, StorageResult, StoredKeyPackageBundle,
    };
    use cgka_traits::types::{Backend, EpochId, GroupId, MessageId};
    use storage_sqlite::SqliteAccountStorage;

    #[derive(Clone)]
    pub struct NoGenerationStorage {
        pub inner: SqliteAccountStorage,
    }

    type FaultStorage = NoGenerationStorage;
    include!("../support/sqlite_forward.rs");

    impl GroupStorage for NoGenerationStorage {
        forward_group_records!();
        forward_sqlite! {
            fn put_group_with_roster(
                &self,
                group: &Group,
                committed: &CommittedMembers,
            ) -> StorageResult<()>;
            fn put_group_keeping_roster(&self, group: &Group) -> StorageResult<()>;
            fn get_group(&self, id: &GroupId) -> StorageResult<Group>;
            fn list_group_records(&self) -> StorageResult<Vec<Group>>;
        }
    }

    impl MessageStorage for NoGenerationStorage {
        forward_message_records!(deferred_metadata);
        forward_sqlite! {
            fn put_message(&self, record: &MessageRecord) -> StorageResult<()>;
            fn get_message(&self, id: &MessageId) -> StorageResult<MessageRecord>;
            fn get_messages(
                &self,
                ids: &[MessageId],
            ) -> StorageResult<std::collections::HashMap<MessageId, MessageRecord>>;
            fn delete_message(&self, id: &MessageId) -> StorageResult<()>;
            fn release_message_for_replay(&self, record: &MessageRecord) -> StorageResult<()>;
            fn update_message_state(
                &self,
                id: &MessageId,
                new_state: MessageState,
            ) -> StorageResult<()>;
            fn list_messages(
                &self,
                group_id: &GroupId,
                at_or_after_epoch: EpochId,
            ) -> StorageResult<Vec<MessageRecord>>;
            fn has_messages_in_states(
                &self,
                group_id: &GroupId,
                states: &[MessageState],
                at_or_after_epoch: EpochId,
            ) -> StorageResult<bool>;
            fn list_messages_in_states(
                &self,
                group_id: &GroupId,
                states: &[MessageState],
                at_or_after_epoch: EpochId,
            ) -> StorageResult<Vec<MessageRecord>>;
            fn list_openmls_messages_in_states(
                &self,
                group_id: &GroupId,
                states: &[MessageState],
                at_or_after_epoch: EpochId,
                filter: OpenMlsContentFilter,
            ) -> StorageResult<Vec<MessageRecord>>;
            fn load_group_hydration_messages(
                &self,
                group_id: &GroupId,
                scan_floor: EpochId,
                ceiling: EpochId,
            ) -> StorageResult<cgka_traits::storage::HydrationMessages>;
            fn visit_messages_in_states(
                &self,
                group_id: &GroupId,
                states: &[MessageState],
                at_or_after_epoch: EpochId,
                visitor: &mut dyn FnMut(MessageRecord) -> bool,
            ) -> StorageResult<()>;
            fn count_deferred_messages(&self, group_id: &GroupId) -> StorageResult<usize>;
            fn update_deferred_peel_lifecycle(
                &self,
                id: &MessageId,
                group_id: &GroupId,
                expected_epoch: EpochId,
                expected_payload: Option<&[u8]>,
                expected_previous: Option<&cgka_traits::message::DeferredPeelLifecycle>,
                lifecycle: &cgka_traits::message::DeferredPeelLifecycle,
            ) -> StorageResult<bool>;
            fn delete_deferred_peel_message_if_matches(
                &self,
                id: &MessageId,
                group_id: &GroupId,
                expected_epoch: EpochId,
                expected_payload: &[u8],
                expected_previous: Option<&cgka_traits::message::DeferredPeelLifecycle>,
            ) -> StorageResult<bool>;
            fn put_pending_application_event(
                &self,
                event: &cgka_traits::engine::GroupEvent,
            ) -> StorageResult<()>;
            fn list_pending_application_events(
                &self,
            ) -> StorageResult<Vec<cgka_traits::engine::GroupEvent>>;
            fn pending_application_authority_batch(
                &self,
                after: Option<&MessageId>,
                limit: usize,
            ) -> StorageResult<Vec<cgka_traits::app_event::PendingAppMessageAuthority>>;
            fn put_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<()>;
            fn has_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<bool>;
            fn put_processed_transport_id(
                &self,
                group_id: &GroupId,
                transport_id: &MessageId,
            ) -> StorageResult<()>;
            fn has_processed_transport_id(&self, transport_id: &MessageId) -> StorageResult<bool>;
            fn create_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()>;
            fn create_group_state_snapshot(
                &self,
                group_id: &GroupId,
                name: &str,
            ) -> StorageResult<()>;
            fn list_group_snapshots(&self, group_id: &GroupId) -> StorageResult<Vec<String>>;
            fn group_snapshot_fingerprint(
                &self,
                group_id: &GroupId,
                name: &str,
            ) -> StorageResult<Option<[u8; 32]>>;
            fn rollback_group_to_snapshot(
                &self,
                group_id: &GroupId,
                name: &str,
            ) -> StorageResult<()>;
            fn rollback_group_state_to_snapshot(
                &self,
                group_id: &GroupId,
                name: &str,
            ) -> StorageResult<()>;
            fn release_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()>;
            fn create_group_state_checkpoint(
                &self,
                group_id: &GroupId,
                checkpoint: &GroupStateCheckpointRef,
            ) -> StorageResult<()>;
            fn restore_group_state_checkpoint(
                &self,
                group_id: &GroupId,
                checkpoint_id: &str,
            ) -> StorageResult<()>;
            fn list_group_state_checkpoints(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<GroupStateCheckpointRef>>;
            fn release_group_state_checkpoint(
                &self,
                group_id: &GroupId,
                checkpoint_id: &str,
            ) -> StorageResult<()>;
        }

        fn deferred_peel_metadata_generation(&self) -> StorageResult<Option<(u64, u64)>> {
            Ok(None)
        }
    }

    impl OutboundIntentStorage for NoGenerationStorage {
        forward_intent_records!();
        forward_intent_records!(writes);
        forward_sqlite! {
            fn list_queued_outbound_intents(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<QueuedOutboundIntent>>;
        }
    }

    impl LeaveRequestStorage for NoGenerationStorage {
        forward_sqlite! {
            fn put_leave_request(&self, request: &LeaveRequest) -> StorageResult<()>;
            fn leave_request(&self, group_id: &GroupId) -> StorageResult<Option<LeaveRequest>>;
            fn clear_leave_request(&self, group_id: &GroupId) -> StorageResult<()>;
        }
    }

    impl DisbandRequestStorage for NoGenerationStorage {
        forward_sqlite! {
            fn put_disband_request(&self, request: &DisbandRequest) -> StorageResult<()>;
            fn disband_request(&self, group_id: &GroupId) -> StorageResult<Option<DisbandRequest>>;
            fn clear_disband_request(&self, group_id: &GroupId) -> StorageResult<()>;
        }
    }

    impl DisbandCandidateStorage for NoGenerationStorage {
        forward_disband_candidates!();
        forward_sqlite! {
            fn list_disband_candidates(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<DisbandCandidate>>;
        }
    }

    impl DisbandTombstoneStorage for NoGenerationStorage {
        forward_disband_tombstones!();
        forward_sqlite! {
            fn disband_tombstone(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Option<cgka_traits::DisbandTombstone>>;
            fn mark_disband_tombstone_announced(&self, group_id: &GroupId) -> StorageResult<()>;
        }
    }

    impl KeyPackageBundleStorage for NoGenerationStorage {
        forward_key_package_keys!();

        fn stored_key_package_bundles<
            B: openmls_traits::storage::traits::KeyPackage<
                    { openmls_traits::storage::CURRENT_VERSION },
                >,
        >(
            &self,
        ) -> StorageResult<Vec<StoredKeyPackageBundle<B>>> {
            self.inner.stored_key_package_bundles()
        }
    }

    impl StorageProvider for NoGenerationStorage {
        type Mls = <SqliteAccountStorage as StorageProvider>::Mls;

        forward_provider!();
        forward_provider!(snapshot_loader);
        forward_provider!(transactions);
        forward_sqlite! {
            fn maintenance_storage(
                &self,
            ) -> Option<&dyn cgka_traits::storage::MaintenanceStorage>;
            fn private_key_package_storage(
                &self,
            ) -> Option<&dyn cgka_traits::storage::PrivateKeyPackageStorage>;
        }
    }
}

#[test]
fn non_generation_backend_does_not_falsely_exhaust_budget_after_attempting_all_rows() {
    use no_generation_storage::NoGenerationStorage;

    let mut alice = build_client(b"alice");
    let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
    let carol_storage = NoGenerationStorage {
        inner: inner.clone(),
    };
    let carol_peeler = CountingEpochGatePeeler::default();
    let mut carol = EngineBuilder::new(carol_storage)
        .legacy_compatibility_profile()
        .identity(pad32(b"carol"))
        .account_identity_proof_signer(proof_signer(b"carol"))
        .peeler(Box::new(carol_peeler))
        .build()
        .unwrap();
    carol
        .set_convergence_policy(CanonicalizationPolicy {
            settlement_quiescence_ms: 0,
            ..CanonicalizationPolicy::default()
        })
        .expect("convergence policy accepted");
    let mut david = build_client(b"david");
    let mut eve = build_client(b"eve");

    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, welcomes) =
        create_owned_group(&mut alice, "non-gen-deferred-peel", vec![carol_kp]);
    join_raw(&mut carol, welcome_for(&welcomes, b"carol")).unwrap();
    carol.drain_events();

    let david_kp = david.fresh_key_package().unwrap();
    let (_, pending) = evolution(alice.send(invite(&group_id, david_kp)).unwrap());
    alice.confirm_published(pending).unwrap();

    let eve_kp = eve.fresh_key_package().unwrap();
    let (_, pending) = evolution(alice.send(invite(&group_id, eve_kp)).unwrap());
    alice.confirm_published(pending).unwrap();

    let template = send_app(&mut alice, &group_id, "non-gen-deferred");
    let mut ids = Vec::new();
    for idx in 0..2 {
        let wrapped = rewrap(template.clone(), format!("non-gen-row-{idx}"));
        ids.push(wrapped.id.clone());
        assert_deferred(carol.ingest(wrapped).unwrap());
    }

    // All 2 rows fit within `MAX_FOREGROUND_DEFERRED_ROWS` (4), so foreground
    // `send()` must complete the sweep and send directly rather than falsely
    // returning `SendResult::Queued` due to `deferred_peel_metadata_generation() == None`.
    let send_result = carol
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&carol, "direct send on non-generation backend"),
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap();
    assert!(
        matches!(send_result, SendResult::ApplicationMessage { .. }),
        "foreground send after attempting all deferred rows must not queue: got {send_result:?}"
    );
    assert_eq!(
        carol.engine_metrics().foreground_deferred_budget_exhausted,
        0
    );
    for id in &ids {
        assert_eq!(
            inner
                .get_message(id)
                .unwrap()
                .deferred_peel
                .as_ref()
                .unwrap()
                .distinct_context_attempts,
            1
        );
    }
    assert!(
        inner.deferred_peel_generation(&group_id).unwrap().is_none(),
        "generation barrier must clear once every deferred row was attempted"
    );

    // When >MAX_FOREGROUND_DEFERRED_ROWS (5 > 4) unattempted rows are present,
    // foreground `send()` legitimately queues after 4 attempts, and a single
    // background drain sweeps the remaining row and drains the queued message.
    for idx in 2..7 {
        let wrapped = rewrap(template.clone(), format!("non-gen-row-{idx}"));
        assert_deferred(carol.ingest(wrapped).unwrap());
    }
    let queued = carol
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&carol, "queued send on non-generation backend"),
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap();
    assert!(
        matches!(queued, SendResult::Queued { .. }),
        "foreground send with >4 deferred rows must queue: got {queued:?}"
    );
    let drained = carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    assert!(
        matches!(drained.as_slice(), [SendResult::ApplicationMessage { .. }]),
        "background drain on non-generation backend must settle and drain queued send: got {drained:?}"
    );
    assert!(
        inner.deferred_peel_generation(&group_id).unwrap().is_none(),
        "generation barrier must clear after background drain on non-generation backend"
    );
}

#[test]
fn foreground_send_completes_when_only_first_page_needs_work_and_tail_pages_attempted() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static FINAL_PAGE_CLOCK_HOOK: Mutex<Option<Arc<ManualMonotonicClock>>> = Mutex::new(None);
    static FINAL_PAGE_CURSOR_QUERIES: AtomicUsize = AtomicUsize::new(0);
    fn expire_on_final_tail_page(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(_, sql) = event
            && sql.contains("epoch = ?3 AND insert_order > ?4")
            && sql.contains("LIMIT")
        {
            let count = FINAL_PAGE_CURSOR_QUERIES.fetch_add(1, Ordering::SeqCst) + 1;
            if count == 1
                && let Some(clock) = FINAL_PAGE_CLOCK_HOOK.lock().unwrap().as_ref()
            {
                clock.advance_ms(50);
            }
        }
    }

    let client = build_budgeted_client(b"carol");
    let (mut alice, mut carol, storage, peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(client);
    let template = send_app(&mut alice, &group_id, "fg-first-page-only");

    // Retain > 64 deferred rows (2 pages: 64 + 16) and sweep them once so
    // every row is normalized and marked attempted in the current context.
    let total_rows = 80usize;
    let mut ids = Vec::with_capacity(total_rows);
    for idx in 0..total_rows {
        let wrapped = rewrap(template.clone(), format!("fg-first-page-only-{idx}"));
        ids.push(wrapped.id.clone());
        assert_deferred(carol.ingest(wrapped).unwrap());
    }
    for _ in 0..2 {
        carol.retry_deferred_peels(&group_id).unwrap();
    }
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none(),
        "initial sweep must clear generation barrier once all 80 rows are attempted"
    );

    // Make only row 0 on page 1 need a retry in the unchanged context while
    // every row on page 2 remains already attempted.
    let mut row0 = storage.get_message(&ids[0]).unwrap();
    row0.deferred_peel
        .as_mut()
        .expect("row 0 lifecycle present")
        .last_context_fingerprint = None;
    storage.put_message(&row0).unwrap();

    peeler.exhaust_budget_on_attempt(u64::MAX);
    carol.set_foreground_deferred_peel_budget(1_000, 4);
    let send_result = carol
        .send(app_intent(
            &carol,
            &group_id,
            "direct send when only page 1 needs work",
        ))
        .unwrap();
    assert!(
        matches!(send_result, SendResult::ApplicationMessage { .. }),
        "foreground send must complete directly when only page 1 needs work and trailing pages are already attempted: got {send_result:?}"
    );
    assert_eq!(
        carol.engine_metrics().foreground_deferred_budget_exhausted,
        0,
        "foreground send must not record ForegroundBudgetExhausted when trailing pages need no work"
    );
    assert_eq!(
        peeler.gated_attempts(),
        1,
        "only the single unattempted row on page 1 must be peeled"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none(),
        "generation barrier must clear once trailing pages are verified already attempted"
    );
    assert_eq!(
        storage
            .get_message(&ids[0])
            .unwrap()
            .deferred_peel
            .as_ref()
            .unwrap()
            .distinct_context_attempts,
        2
    );
    assert_eq!(
        storage
            .get_message(&ids[79])
            .unwrap()
            .deferred_peel
            .as_ref()
            .unwrap()
            .distinct_context_attempts,
        1
    );

    // Exact row-limit boundary: when exactly `row_limit` (4) rows on page 1
    // need work and every remaining row on pages 1 and 2 is already attempted,
    // foreground send must still run the tail scan (not bail on `attempted ==
    // row_limit`) and complete directly without queueing.
    for target in &ids[0..4] {
        let mut row = storage.get_message(target).unwrap();
        row.deferred_peel
            .as_mut()
            .expect("lifecycle present")
            .last_context_fingerprint = None;
        storage.put_message(&row).unwrap();
    }
    peeler.exhaust_budget_on_attempt(u64::MAX);
    let exact_limit_send = carol
        .send(app_intent(
            &carol,
            &group_id,
            "direct send when exact row_limit on page 1 needs work",
        ))
        .unwrap();
    assert!(
        matches!(exact_limit_send, SendResult::ApplicationMessage { .. }),
        "foreground send must complete directly when exactly row_limit rows on page 1 need work and trailing pages are already attempted: got {exact_limit_send:?}"
    );
    assert_eq!(
        carol.engine_metrics().foreground_deferred_budget_exhausted,
        0,
        "foreground send at exact row_limit with attempted tail must not record ForegroundBudgetExhausted"
    );
    assert_eq!(
        peeler.gated_attempts(),
        4,
        "exact row_limit (4) rows on page 1 must be peeled"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none(),
        "generation barrier must clear once trailing pages are verified already attempted at exact row_limit"
    );

    // Negative check: when page 2 also contains an unattempted row, foreground
    // must stop at page 2, keep the generation barrier armed, and queue the
    // send rather than skipping page 2's work.
    for target in [&ids[0], &ids[70]] {
        let mut row = storage.get_message(target).unwrap();
        row.deferred_peel
            .as_mut()
            .expect("lifecycle present")
            .last_context_fingerprint = None;
        storage.put_message(&row).unwrap();
    }
    peeler.exhaust_budget_on_attempt(u64::MAX);
    let queued = carol
        .send(app_intent(
            &carol,
            &group_id,
            "queued send when page 2 also has unattempted work",
        ))
        .unwrap();
    assert!(
        matches!(queued, SendResult::Queued { .. }),
        "foreground send must defer when page 2 still has unattempted work: got {queued:?}"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_some(),
        "generation barrier must stay armed while page 2 has unattempted work"
    );
    let drained = carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    assert!(
        matches!(drained.as_slice(), [SendResult::ApplicationMessage { .. }]),
        "background drain must finish page 2 and drain queued send: got {drained:?}"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none(),
        "generation barrier must clear after background drain finishes page 2"
    );

    // Deadline expiry during the final tail-scan page read: even when every
    // row on page 2 is already attempted, advancing the manual clock past the
    // foreground budget while reading that final metadata page must keep the
    // durable generation barrier armed, record `ForegroundBudgetExhausted`,
    // and queue the intent instead of preparing wire bytes.
    let mut row0 = storage.get_message(&ids[0]).unwrap();
    row0.deferred_peel
        .as_mut()
        .expect("row 0 lifecycle present")
        .last_context_fingerprint = None;
    storage.put_message(&row0).unwrap();

    peeler.exhaust_budget_on_attempt(u64::MAX);
    carol.set_foreground_deferred_peel_budget(10, 4);
    let queued_before = storage
        .list_queued_outbound_intents(&group_id)
        .unwrap()
        .len();
    let budget_exhausted_before = carol.engine_metrics().foreground_deferred_budget_exhausted;
    FINAL_PAGE_CURSOR_QUERIES.store(0, Ordering::SeqCst);
    *FINAL_PAGE_CLOCK_HOOK.lock().unwrap() = Some(peeler.clock.clone());
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(expire_on_final_tail_page),
        )
        .unwrap();
    let expired_tail_send = carol
        .send(app_intent(
            &carol,
            &group_id,
            "queued send when budget expires during final tail page read",
        ))
        .unwrap();
    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    *FINAL_PAGE_CLOCK_HOOK.lock().unwrap() = None;

    let SendResult::Queued {
        intent_id: tail_intent_id,
        ..
    } = expired_tail_send
    else {
        panic!(
            "foreground send must queue when budget expires during the final tail metadata page read: got {expired_tail_send:?}"
        );
    };
    assert_eq!(
        FINAL_PAGE_CURSOR_QUERIES.load(Ordering::SeqCst),
        1,
        "sweep must stop after the expired final tail page read without running a follow-up tail probe"
    );
    assert_eq!(
        peeler.gated_attempts(),
        1,
        "only row 0 on page 1 must be peeled before the tail scan runs"
    );
    assert_eq!(
        carol.engine_metrics().foreground_deferred_budget_exhausted,
        budget_exhausted_before + 1,
        "expiring during the final tail metadata page read must record ForegroundBudgetExhausted"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_some(),
        "generation barrier must remain armed when budget expires during the final tail page read"
    );
    let queued_after_tail = storage.list_queued_outbound_intents(&group_id).unwrap();
    assert_eq!(
        queued_after_tail.len(),
        queued_before + 1,
        "expired foreground send must be durably queued"
    );
    assert!(
        queued_after_tail
            .iter()
            .any(|intent| intent.id == tail_intent_id),
        "expired foreground send intent_id must be present in queued outbound intents"
    );

    // Same invariant on the all-already-attempted paging path (`!any_unattempted`):
    // all 80 rows are now attempted while the barrier remains armed; bump the
    // metadata generation so the foreground sweep rescans from page 1 and
    // expires the budget during page 2's read before completion work.
    let row0 = storage.get_message(&ids[0]).unwrap();
    storage.put_message(&row0).unwrap();
    peeler.exhaust_budget_on_attempt(u64::MAX);
    let budget_exhausted_before_all_attempted =
        carol.engine_metrics().foreground_deferred_budget_exhausted;
    FINAL_PAGE_CURSOR_QUERIES.store(0, Ordering::SeqCst);
    *FINAL_PAGE_CLOCK_HOOK.lock().unwrap() = Some(peeler.clock.clone());
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(expire_on_final_tail_page),
        )
        .unwrap();
    let expired_all_attempted_send = carol
        .send(app_intent(
            &carol,
            &group_id,
            "queued send when budget expires on final already-attempted page read",
        ))
        .unwrap();
    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    *FINAL_PAGE_CLOCK_HOOK.lock().unwrap() = None;

    let SendResult::Queued {
        intent_id: all_attempted_intent_id,
        ..
    } = expired_all_attempted_send
    else {
        panic!(
            "foreground send must queue when budget expires on the final already-attempted page read: got {expired_all_attempted_send:?}"
        );
    };
    assert_eq!(
        FINAL_PAGE_CURSOR_QUERIES.load(Ordering::SeqCst),
        1,
        "already-attempted paging path must stop after the expired final page read"
    );
    assert_eq!(
        carol.engine_metrics().foreground_deferred_budget_exhausted,
        budget_exhausted_before_all_attempted + 1,
        "expiring on the final already-attempted page read must record ForegroundBudgetExhausted"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_some(),
        "generation barrier must remain armed when budget expires on the final already-attempted page read"
    );
    let queued_after_all_attempted = storage.list_queued_outbound_intents(&group_id).unwrap();
    assert_eq!(
        queued_after_all_attempted.len(),
        queued_before + 2,
        "second expired foreground send must also be durably queued"
    );
    assert!(
        queued_after_all_attempted
            .iter()
            .any(|intent| intent.id == all_attempted_intent_id),
        "second expired foreground send intent_id must be present in queued outbound intents"
    );

    let drained_after_expiry = carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    assert!(
        matches!(
            drained_after_expiry.as_slice(),
            [
                SendResult::ApplicationMessage { .. },
                SendResult::ApplicationMessage { .. }
            ]
        ),
        "background drain must finish the armed generation and drain both queued sends: got {drained_after_expiry:?}"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none(),
        "generation barrier must clear after background drain completes"
    );
}

#[test]
fn deferred_peel_cutoff_delay_saves_continuation_after_rebasing_attempted_backlog() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static REBASE_PAGE_QUERIES: AtomicUsize = AtomicUsize::new(0);
    fn count_page_queries(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(_, sql) = event
            && (sql.contains("epoch = ?3 AND insert_order > ?4") || sql.contains("epoch > ?3"))
            && sql.contains("LIMIT")
        {
            REBASE_PAGE_QUERIES.fetch_add(1, Ordering::SeqCst);
        }
    }

    let clock = ManualConvergenceClock::new(1_000_000, 1_700_000_000_000);
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let client = clocked_carol(storage, clock.clone());
    let (mut alice, mut carol, storage, _peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(client);
    carol.set_deferred_peel_residence_ms(10_000);

    // 4 pages (200 rows) all attempted in the unchanged context.
    let template = send_app(&mut alice, &group_id, "cutoff-rebase-cont");
    let total_rows = 200usize;
    let mut ids = Vec::with_capacity(total_rows);
    for idx in 0..total_rows {
        let wrapped = rewrap(template.clone(), format!("cutoff-rebase-cont-{idx}"));
        ids.push(wrapped.id.clone());
        assert_deferred(carol.ingest(wrapped).unwrap());
    }
    for _ in 0..4 {
        carol.retry_deferred_peels(&group_id).unwrap();
    }

    // Mark only row 0 as needing clock rebasing while preserving its current
    // `last_context_fingerprint`.
    let current_clock_id = storage
        .get_message(&ids[1])
        .unwrap()
        .deferred_peel
        .as_ref()
        .unwrap()
        .clock_instance_id;
    let mut row0 = storage.get_message(&ids[0]).unwrap();
    row0.deferred_peel
        .as_mut()
        .expect("row 0 lifecycle present")
        .clock_instance_id = current_clock_id.wrapping_add(1);
    storage.put_message(&row0).unwrap();

    clock.advance_ms(500);
    let first_delay = carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap();
    assert!(
        first_delay.is_some_and(|ms| ms > 0),
        "rebasing an already-attempted row must preserve positive remaining delay, got {first_delay:?}"
    );
    assert_eq!(
        storage
            .get_message(&ids[0])
            .unwrap()
            .deferred_peel
            .as_ref()
            .unwrap()
            .clock_instance_id,
        current_clock_id,
        "readiness call must persist the rebased clock instance id"
    );

    // The next readiness call must reuse the saved continuation and hit EOF in
    // at most 2 seek probes rather than rescanning all 4 attempted pages.
    REBASE_PAGE_QUERIES.store(0, Ordering::SeqCst);
    storage
        .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_page_queries))
        .unwrap();
    let second_delay = carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap();
    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    assert_eq!(second_delay, first_delay);
    let second_queries = REBASE_PAGE_QUERIES.load(Ordering::SeqCst);
    assert!(
        second_queries <= 2,
        "follow-up readiness call after rebasing must hit EOF via saved continuation (got {second_queries} page queries for 4-page backlog)"
    );
}

mod default_pagination_storage {
    use cgka_traits::group::Group;
    use cgka_traits::message::{MessageRecord, MessageState};
    use cgka_traits::storage::{
        CommittedMembers, DeferredPeelGenerationStorage, DisbandCandidate, DisbandCandidateStorage,
        DisbandRequest, DisbandRequestStorage, DisbandTombstoneStorage, GroupStateCheckpointRef,
        GroupStorage, KeyPackageBundleStorage, LeaveRequest, LeaveRequestStorage, MessageStorage,
        OpenMlsContentFilter, OutboundIntentStorage, QueuedOutboundIntent, StorageError,
        StorageProvider, StorageResult, StoredKeyPackageBundle,
    };
    use cgka_traits::types::{Backend, EpochId, GroupId, MessageId};
    use std::ops::Deref;
    use storage_sqlite::SqliteAccountStorage;

    /// Delegates SQLite storage while preserving the trait's default
    /// `delete_deferred_peel_generation_if_tail_empty` so cursor coordinate
    /// systems match the trait's default index-based
    /// `list_deferred_message_metadata_page`.
    #[derive(Clone)]
    pub struct DefaultTailDeleteSqlite(pub SqliteAccountStorage);

    impl Deref for DefaultTailDeleteSqlite {
        type Target = SqliteAccountStorage;

        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl DefaultTailDeleteSqlite {
        pub fn delete_deferred_peel_generation_if_tail_empty(
            &self,
            group_id: &GroupId,
            _expected_generation: Option<(u64, u64)>,
            _after_cursor: Option<(u64, u64)>,
        ) -> StorageResult<bool> {
            self.0.delete_deferred_peel_generation(group_id)?;
            Ok(true)
        }
    }

    #[derive(Clone)]
    pub struct DefaultPaginationStorage {
        pub inner: DefaultTailDeleteSqlite,
    }

    type FaultStorage = DefaultPaginationStorage;
    include!("../support/sqlite_forward.rs");

    impl GroupStorage for DefaultPaginationStorage {
        forward_group_records!();
        forward_sqlite! {
            fn put_group_with_roster(
                &self,
                group: &Group,
                committed: &CommittedMembers,
            ) -> StorageResult<()>;
            fn put_group_keeping_roster(&self, group: &Group) -> StorageResult<()>;
            fn get_group(&self, id: &GroupId) -> StorageResult<Group>;
            fn list_group_records(&self) -> StorageResult<Vec<Group>>;
        }
    }

    impl MessageStorage for DefaultPaginationStorage {
        // Deliberately do NOT override `list_deferred_message_metadata_page` or
        // `deferred_peel_metadata_generation` so this backend exercises the
        // actual trait defaults in `crates/traits/src/storage.rs`.
        forward_message_records!(deferred_metadata_unpaged);
        forward_sqlite! {
            fn put_message(&self, record: &MessageRecord) -> StorageResult<()>;
            fn get_message(&self, id: &MessageId) -> StorageResult<MessageRecord>;
            fn get_messages(
                &self,
                ids: &[MessageId],
            ) -> StorageResult<std::collections::HashMap<MessageId, MessageRecord>>;
            fn delete_message(&self, id: &MessageId) -> StorageResult<()>;
            fn release_message_for_replay(&self, record: &MessageRecord) -> StorageResult<()>;
            fn update_message_state(
                &self,
                id: &MessageId,
                new_state: MessageState,
            ) -> StorageResult<()>;
            fn list_messages(
                &self,
                group_id: &GroupId,
                at_or_after_epoch: EpochId,
            ) -> StorageResult<Vec<MessageRecord>>;
            fn has_messages_in_states(
                &self,
                group_id: &GroupId,
                states: &[MessageState],
                at_or_after_epoch: EpochId,
            ) -> StorageResult<bool>;
            fn list_messages_in_states(
                &self,
                group_id: &GroupId,
                states: &[MessageState],
                at_or_after_epoch: EpochId,
            ) -> StorageResult<Vec<MessageRecord>>;
            fn list_openmls_messages_in_states(
                &self,
                group_id: &GroupId,
                states: &[MessageState],
                at_or_after_epoch: EpochId,
                filter: OpenMlsContentFilter,
            ) -> StorageResult<Vec<MessageRecord>>;
            fn load_group_hydration_messages(
                &self,
                group_id: &GroupId,
                scan_floor: EpochId,
                ceiling: EpochId,
            ) -> StorageResult<cgka_traits::storage::HydrationMessages>;
            fn visit_messages_in_states(
                &self,
                group_id: &GroupId,
                states: &[MessageState],
                at_or_after_epoch: EpochId,
                visitor: &mut dyn FnMut(MessageRecord) -> bool,
            ) -> StorageResult<()>;
            fn count_deferred_messages(&self, group_id: &GroupId) -> StorageResult<usize>;
            fn update_deferred_peel_lifecycle(
                &self,
                id: &MessageId,
                group_id: &GroupId,
                expected_epoch: EpochId,
                expected_payload: Option<&[u8]>,
                expected_previous: Option<&cgka_traits::message::DeferredPeelLifecycle>,
                lifecycle: &cgka_traits::message::DeferredPeelLifecycle,
            ) -> StorageResult<bool>;
            fn delete_deferred_peel_message_if_matches(
                &self,
                id: &MessageId,
                group_id: &GroupId,
                expected_epoch: EpochId,
                expected_payload: &[u8],
                expected_previous: Option<&cgka_traits::message::DeferredPeelLifecycle>,
            ) -> StorageResult<bool>;
            fn put_pending_application_event(
                &self,
                event: &cgka_traits::engine::GroupEvent,
            ) -> StorageResult<()>;
            fn list_pending_application_events(
                &self,
            ) -> StorageResult<Vec<cgka_traits::engine::GroupEvent>>;
            fn pending_application_authority_batch(
                &self,
                after: Option<&MessageId>,
                limit: usize,
            ) -> StorageResult<Vec<cgka_traits::app_event::PendingAppMessageAuthority>>;
            fn put_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<()>;
            fn has_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<bool>;
            fn put_processed_transport_id(
                &self,
                group_id: &GroupId,
                transport_id: &MessageId,
            ) -> StorageResult<()>;
            fn has_processed_transport_id(&self, transport_id: &MessageId) -> StorageResult<bool>;
            fn create_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()>;
            fn create_group_state_snapshot(
                &self,
                group_id: &GroupId,
                name: &str,
            ) -> StorageResult<()>;
            fn list_group_snapshots(&self, group_id: &GroupId) -> StorageResult<Vec<String>>;
            fn group_snapshot_fingerprint(
                &self,
                group_id: &GroupId,
                name: &str,
            ) -> StorageResult<Option<[u8; 32]>>;
            fn rollback_group_to_snapshot(
                &self,
                group_id: &GroupId,
                name: &str,
            ) -> StorageResult<()>;
            fn rollback_group_state_to_snapshot(
                &self,
                group_id: &GroupId,
                name: &str,
            ) -> StorageResult<()>;
            fn release_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()>;
            fn create_group_state_checkpoint(
                &self,
                group_id: &GroupId,
                checkpoint: &GroupStateCheckpointRef,
            ) -> StorageResult<()>;
            fn restore_group_state_checkpoint(
                &self,
                group_id: &GroupId,
                checkpoint_id: &str,
            ) -> StorageResult<()>;
            fn list_group_state_checkpoints(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<GroupStateCheckpointRef>>;
            fn release_group_state_checkpoint(
                &self,
                group_id: &GroupId,
                checkpoint_id: &str,
            ) -> StorageResult<()>;
        }
    }

    impl OutboundIntentStorage for DefaultPaginationStorage {
        forward_intent_records!();
        forward_intent_records!(writes);
        forward_sqlite! {
            fn list_queued_outbound_intents(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<QueuedOutboundIntent>>;
        }
    }

    impl LeaveRequestStorage for DefaultPaginationStorage {
        forward_sqlite! {
            fn put_leave_request(&self, request: &LeaveRequest) -> StorageResult<()>;
            fn leave_request(&self, group_id: &GroupId) -> StorageResult<Option<LeaveRequest>>;
            fn clear_leave_request(&self, group_id: &GroupId) -> StorageResult<()>;
        }
    }

    impl DisbandRequestStorage for DefaultPaginationStorage {
        forward_sqlite! {
            fn put_disband_request(&self, request: &DisbandRequest) -> StorageResult<()>;
            fn disband_request(&self, group_id: &GroupId) -> StorageResult<Option<DisbandRequest>>;
            fn clear_disband_request(&self, group_id: &GroupId) -> StorageResult<()>;
        }
    }

    impl DisbandCandidateStorage for DefaultPaginationStorage {
        forward_disband_candidates!();
        forward_sqlite! {
            fn list_disband_candidates(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<DisbandCandidate>>;
        }
    }

    impl DisbandTombstoneStorage for DefaultPaginationStorage {
        forward_disband_tombstones!();
        forward_sqlite! {
            fn disband_tombstone(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Option<cgka_traits::DisbandTombstone>>;
            fn mark_disband_tombstone_announced(&self, group_id: &GroupId) -> StorageResult<()>;
        }
    }

    impl KeyPackageBundleStorage for DefaultPaginationStorage {
        forward_key_package_keys!();

        fn stored_key_package_bundles<
            B: openmls_traits::storage::traits::KeyPackage<
                    { openmls_traits::storage::CURRENT_VERSION },
                >,
        >(
            &self,
        ) -> StorageResult<Vec<StoredKeyPackageBundle<B>>> {
            self.inner.stored_key_package_bundles()
        }
    }

    impl StorageProvider for DefaultPaginationStorage {
        type Mls = <SqliteAccountStorage as StorageProvider>::Mls;

        forward_provider!();
        forward_provider!(snapshot_loader);
        forward_provider!(transactions);
        forward_sqlite! {
            fn maintenance_storage(
                &self,
            ) -> Option<&dyn cgka_traits::storage::MaintenanceStorage>;
            fn private_key_package_storage(
                &self,
            ) -> Option<&dyn cgka_traits::storage::PrivateKeyPackageStorage>;
        }
    }
}

#[test]
fn default_pagination_tail_scan_does_not_skip_shifted_row_after_cutoff_deletion() {
    use default_pagination_storage::{DefaultPaginationStorage, DefaultTailDeleteSqlite};

    let mut alice = build_client(b"alice");
    let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
    let carol_storage = DefaultPaginationStorage {
        inner: DefaultTailDeleteSqlite(inner.clone()),
    };
    assert!(
        carol_storage
            .deferred_peel_metadata_generation()
            .unwrap()
            .is_none(),
        "default pagination backend must report no stable metadata generation"
    );
    let carol_peeler = CountingEpochGatePeeler::default();
    let mut carol = EngineBuilder::new(carol_storage.clone())
        .legacy_compatibility_profile()
        .identity(pad32(b"carol"))
        .account_identity_proof_signer(proof_signer(b"carol"))
        .peeler(Box::new(carol_peeler))
        .build()
        .unwrap();
    carol
        .set_convergence_policy(CanonicalizationPolicy {
            settlement_quiescence_ms: 0,
            ..CanonicalizationPolicy::default()
        })
        .expect("convergence policy accepted");
    carol.set_deferred_peel_retry_budget(1);

    let mut david = build_client(b"david");
    let mut eve = build_client(b"eve");

    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, welcomes) =
        create_owned_group(&mut alice, "default-pagination-shift", vec![carol_kp]);
    join_raw(&mut carol, welcome_for(&welcomes, b"carol")).unwrap();
    carol.drain_events();

    let david_kp = david.fresh_key_package().unwrap();
    let (_, pending) = evolution(alice.send(invite(&group_id, david_kp)).unwrap());
    alice.confirm_published(pending).unwrap();

    let eve_kp = eve.fresh_key_package().unwrap();
    let (_, pending) = evolution(alice.send(invite(&group_id, eve_kp)).unwrap());
    alice.confirm_published(pending).unwrap();

    // Retain 65 same-epoch deferred rows and sweep them once so every row is
    // normalized and attempted in the current context (`live_context_attempts == 1`).
    let template = send_app(&mut alice, &group_id, "default-pagination-shift");
    let mut ids = Vec::with_capacity(65);
    for idx in 0..65 {
        let wrapped = rewrap(template.clone(), format!("default-pagination-row-{idx}"));
        ids.push(wrapped.id.clone());
        assert_deferred(carol.ingest(wrapped).unwrap());
    }
    for _ in 0..2 {
        carol.retry_deferred_peels(&group_id).unwrap();
    }
    assert!(
        inner.deferred_peel_generation(&group_id).unwrap().is_none(),
        "initial sweep must clear generation barrier once all 65 rows are attempted"
    );

    // Confirm the wrapper actually uses the trait's default 1-based index
    // pagination (`(epoch, 1..=65)`).
    let default_page = carol_storage
        .list_deferred_message_metadata_page(&group_id, None, 65)
        .unwrap();
    assert_eq!(default_page.len(), 65);
    assert_eq!(default_page[64].0.1, 65);

    // Row 0 reaches its retry cutoff (`live_context_attempts == 1 >= budget 1`)
    // and will be deleted on the foreground slice; rows 1..=63 stay attempted;
    // row 64 (position 65) needs work and shifts to position 64 once row 0 is
    // deleted.
    let mut row0 = inner.get_message(&ids[0]).unwrap();
    row0.deferred_peel
        .as_mut()
        .expect("row 0 lifecycle present")
        .last_context_fingerprint = None;
    inner.put_message(&row0).unwrap();

    let mut row64 = inner.get_message(&ids[64]).unwrap();
    let row64_lc = row64
        .deferred_peel
        .as_mut()
        .expect("row 64 lifecycle present");
    row64_lc.last_context_fingerprint = None;
    row64_lc.live_context_attempts = 0;
    inner.put_message(&row64).unwrap();

    // Foreground send deletes row 0, shifting row 64 from index 65 to 64. The
    // restarted completion check from `None` must detect unattempted row 64,
    // keep the generation barrier armed, and queue the send instead of
    // clearing the barrier on a shifted cursor EOF.
    let queued = carol
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&carol, "must wait for shifted row 65"),
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap();
    assert!(
        matches!(inner.get_message(&ids[0]), Err(StorageError::NotFound)),
        "row 0 must have been released at its retry cutoff"
    );
    assert!(
        matches!(queued, SendResult::Queued { .. }),
        "foreground send must queue while shifted row 65 still needs work: got {queued:?}"
    );
    assert!(
        inner.deferred_peel_generation(&group_id).unwrap().is_some(),
        "generation barrier must stay armed while shifted row 65 remains unattempted"
    );
    assert_eq!(
        inner
            .get_message(&ids[64])
            .unwrap()
            .deferred_peel
            .as_ref()
            .unwrap()
            .distinct_context_attempts,
        1,
        "row 65 must remain unattempted in this sweep until background drain runs"
    );

    // Background drain processes the shifted row 65, clears the barrier, and
    // drains the queued send.
    let drained = carol
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    assert!(
        matches!(drained.as_slice(), [SendResult::ApplicationMessage { .. }]),
        "background drain must finish shifted row 65 and drain queued send: got {drained:?}"
    );
    assert_eq!(
        inner
            .get_message(&ids[64])
            .unwrap()
            .deferred_peel
            .as_ref()
            .unwrap()
            .distinct_context_attempts,
        2,
        "shifted row 65 must be attempted rather than skipped"
    );
    assert!(
        inner.deferred_peel_generation(&group_id).unwrap().is_none(),
        "generation barrier must clear after shifted row 65 is attempted"
    );
}

#[test]
fn update_message_state_to_peel_deferred_reopens_settled_cursor_on_local_and_sibling_connections() {
    use storage_sqlite::SqlCipherKey;

    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("update-state-reopens-cursor.sqlite");
    let key = SqlCipherKey::raw([0x67; 32]);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let sibling = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();

    let clock = ManualConvergenceClock::new(1_000_000, 1_700_000_000_000);
    let client = clocked_carol(storage, clock.clone());
    let (mut alice, mut carol, storage, _peeler, group_id, _commit2, _commit3) =
        carol_behind_two_epochs_with(client);
    carol.set_deferred_peel_residence_ms(10_000);

    let template = send_app(&mut alice, &group_id, "update-state-reopen");
    let older_local = rewrap(template.clone(), "older-local");
    let older_sibling = rewrap(template.clone(), "older-sibling");
    let newer_deferred = rewrap(template, "newer-deferred");

    // Ingest older rows first so their `insert_order` strictly precedes
    // `newer_deferred`, then move them out of `PeelDeferred` before settling
    // the deferred-peel cursor on `newer_deferred`.
    assert_deferred(carol.ingest(older_local.clone()).unwrap());
    storage
        .update_message_state(&older_local.id, MessageState::Processed)
        .unwrap();
    assert_deferred(carol.ingest(older_sibling.clone()).unwrap());
    storage
        .update_message_state(&older_sibling.id, MessageState::Processed)
        .unwrap();
    assert_deferred(carol.ingest(newer_deferred.clone()).unwrap());

    // Settle the cursor past `newer_deferred` under an unchanged peel context.
    carol.retry_deferred_peels(&group_id).unwrap();
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none()
    );
    let settled_delay = carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap();
    assert!(
        settled_delay.is_some_and(|ms| ms > 0),
        "cursor must be settled with positive delay before state transitions: got {settled_delay:?}"
    );
    assert!(
        storage
            .get_message(&older_local.id)
            .unwrap()
            .deferred_peel
            .is_none()
    );
    assert!(
        storage
            .get_message(&older_sibling.id)
            .unwrap()
            .deferred_peel
            .is_none()
    );

    // 1. Original connection transitions older `older_local` into PeelDeferred:
    //    both readiness and retry must see it rather than skipping behind the
    //    settled cursor.
    storage
        .update_message_state(&older_local.id, MessageState::PeelDeferred)
        .unwrap();
    assert_eq!(
        carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
        Some(0),
        "readiness must report immediate work after local update_message_state -> PeelDeferred"
    );
    carol.retry_deferred_peels(&group_id).unwrap();
    assert_eq!(
        storage
            .get_message(&older_local.id)
            .unwrap()
            .deferred_peel
            .as_ref()
            .expect("older_local must be normalized and attempted")
            .distinct_context_attempts,
        1
    );
    assert!(
        carol
            .deferred_peel_cutoff_delay_ms(&group_id)
            .unwrap()
            .is_some_and(|ms| ms > 0),
        "cursor must settle again after older_local is attempted"
    );

    // 2. Sibling connection transitions older `older_sibling` into
    //    PeelDeferred: the original engine's readiness and retry must still
    //    invalidate its settled cursor and process `older_sibling`.
    sibling
        .update_message_state(&older_sibling.id, MessageState::PeelDeferred)
        .unwrap();
    assert_eq!(
        carol.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
        Some(0),
        "readiness must report immediate work after sibling update_message_state -> PeelDeferred"
    );
    carol.retry_deferred_peels(&group_id).unwrap();
    assert_eq!(
        storage
            .get_message(&older_sibling.id)
            .unwrap()
            .deferred_peel
            .as_ref()
            .expect("older_sibling must be normalized and attempted")
            .distinct_context_attempts,
        1
    );
    assert!(
        carol
            .deferred_peel_cutoff_delay_ms(&group_id)
            .unwrap()
            .is_some_and(|ms| ms > 0),
        "cursor must settle cleanly after older_sibling is attempted"
    );
}

#[test]
fn background_budget_exhaustion_before_attempted_page_schedules_immediate_completion_pass() {
    use cgka_traits::message::StoredMessagePayload;

    let clock = ManualConvergenceClock::new(1_000_000, 1_700_000_000_000);
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut supported_components: Vec<_> = default_group_components().into_iter().collect();
    supported_components.push(NOSTR_ROUTING_COMPONENT_ID);
    let mut incumbent = build_without_quiescence(
        legacy_builder(b"candidate-cache-incumbent", storage.clone())
            .supported_app_components(supported_components)
            .peeler(Box::new(EpochSealedPeeler))
            .convergence_clock(Arc::new(clock)),
    );
    incumbent.set_deferred_peel_residence_ms(10_000);

    let (mut rival, _rival_storage) = build_epoch_sealed_client(b"candidate-cache-rival");
    let (mut david, _david_storage) = build_epoch_sealed_client(b"candidate-cache-david");
    let (mut eve, _eve_storage) = build_epoch_sealed_client(b"candidate-cache-eve");

    let rival_kp = rival.fresh_key_package().unwrap();
    let routing = NostrRoutingV1::new([0x43; 32], vec!["wss://relay.example".into()]).unwrap();
    let (group_id, welcomes) = create_legacy_group(
        &mut incumbent,
        "bg-budget-attempted-tail",
        vec![rival_kp],
        vec![rival.self_id()],
        vec![AppComponentData {
            component_id: NOSTR_ROUTING_COMPONENT_ID,
            data: encode_nostr_routing_v1(&routing).unwrap(),
        }],
    );
    join_raw(&mut rival, welcome_for(&welcomes, b"candidate-cache-rival")).unwrap();

    let david_kp = david.fresh_key_package().unwrap();
    let (_incumbent_commit, incumbent_welcomes) =
        invite_with_welcomes(&mut incumbent, &group_id, david_kp);
    join_raw(
        &mut david,
        welcome_for(&incumbent_welcomes, b"candidate-cache-david"),
    )
    .unwrap();

    let eve_kp = eve.fresh_key_package().unwrap();
    let rival_root = commit_and_confirm(&mut rival, invite(&group_id, eve_kp));
    assert!(matches!(
        incumbent.ingest(rival_root).unwrap(),
        IngestOutcome::Buffered { .. }
    ));

    // `recovered_app` is readable on incumbent's adopted epoch-2 branch,
    // while `future_template` (rival epoch 3) stays undecryptable under both
    // live and rival epoch-2 contexts.
    let recovered_text = "recovered-behind-generation-barrier";
    let recovered_app = send_app(&mut david, &group_id, recovered_text);
    let expected_payload = app_payload_for(&david, recovered_text);
    let expected_sender = david.self_id();
    let _rival_epoch3 = self_update(&mut rival, &group_id);
    let future_template = send_app(&mut rival, &group_id, "undecryptable-epoch-3");

    // Retain 80 undecryptable rows (page 1 = 64 rows, page 2 = 16 rows) and
    // sweep them once so every row is normalized and stamped with the
    // current contested peel context fingerprint.
    let total_rows = 80usize;
    let mut ids = Vec::with_capacity(total_rows);
    for idx in 0..total_rows {
        let wrapped = rewrap(future_template.clone(), format!("bg-budget-tail-{idx}"));
        ids.push(wrapped.id.clone());
        assert_deferred(incumbent.ingest(wrapped).unwrap());
    }
    for _ in 0..2 {
        incumbent.retry_deferred_peels(&group_id).unwrap();
    }
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none(),
        "initial sweep must clear generation barrier once all 80 rows are attempted"
    );
    let attempted_fp = storage
        .get_message(&ids[64])
        .unwrap()
        .deferred_peel
        .as_ref()
        .expect("page 2 row lifecycle present")
        .last_context_fingerprint
        .expect("page 2 row must have current context fingerprint");

    // Make page 1 (all 64 rows) unattempted — placing the recoverable
    // application message at row 0 and 63 undecryptable rows behind it —
    // while every row on page 2 remains already attempted under `attempted_fp`.
    let recovered_wrapper = rewrap(recovered_app, ids[0].as_slice().to_vec());
    let mut row0 = storage.get_message(&ids[0]).unwrap();
    row0.payload = StoredMessagePayload::raw_transport(recovered_wrapper)
        .encode()
        .unwrap();
    let row0_lc = row0
        .deferred_peel
        .as_mut()
        .expect("row 0 lifecycle present");
    row0_lc.last_context_fingerprint = None;
    row0_lc.distinct_context_attempts = 0;
    row0_lc.live_context_attempts = 0;
    storage.put_message(&row0).unwrap();
    for id in &ids[1..64] {
        let mut row = storage.get_message(id).unwrap();
        row.deferred_peel
            .as_mut()
            .expect("page 1 row lifecycle present")
            .last_context_fingerprint = None;
        storage.put_message(&row).unwrap();
    }

    // Verify exact page layout: 64 unattempted rows on page 1 immediately
    // followed by an already-attempted page 2.
    let page1 = storage
        .list_deferred_message_metadata_page(&group_id, None, 65)
        .unwrap();
    assert_eq!(page1.len(), 65);
    assert_eq!(page1[0].1.id, ids[0]);
    assert!(page1[..64].iter().all(|(_, meta)| {
        meta.deferred_peel
            .as_ref()
            .and_then(|lc| lc.last_context_fingerprint)
            .is_none()
    }));
    assert_eq!(
        page1[64]
            .1
            .deferred_peel
            .as_ref()
            .and_then(|lc| lc.last_context_fingerprint),
        Some(attempted_fp)
    );

    // Run one background sweep: it spends all 64 units of its budget on
    // page 1 (recovering row 0 into convergence behind the active barrier
    // and attempting rows 1..64), stopping right before already-attempted
    // page 2.
    incumbent.drain_events();
    let settled = incumbent.advance_convergence_inputs(&group_id).unwrap();
    assert!(
        !settled,
        "background sweep spending its 64-row budget before page 2 must yield pending"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_some(),
        "generation barrier must remain active while page 2 has not been verified"
    );
    assert!(
        !incumbent
            .drain_events()
            .iter()
            .any(|event| matches!(event, GroupEvent::MessageReceived { .. })),
        "recovered message must stay hidden while the generation barrier is active"
    );
    for id in &ids[1..64] {
        let lc = storage
            .get_message(id)
            .unwrap()
            .deferred_peel
            .expect("page 1 row lifecycle present");
        assert_eq!(lc.last_context_fingerprint, Some(attempted_fp));
        assert_eq!(lc.distinct_context_attempts, 2);
    }
    for id in &ids[64..total_rows] {
        let lc = storage
            .get_message(id)
            .unwrap()
            .deferred_peel
            .expect("page 2 row lifecycle present");
        assert_eq!(lc.last_context_fingerprint, Some(attempted_fp));
        assert_eq!(lc.distinct_context_attempts, 1);
    }
    let _ = incumbent.drain_pending_convergence_groups();

    // Even though no unattempted retries remain on page 2, the readiness
    // check must schedule an immediate completion pass (`Some(0)`) instead
    // of sleeping until the 10s residence deadline, while leaving the atomic
    // barrier release to the sweep itself.
    assert_eq!(
        incumbent.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
        Some(0),
        "active generation with only already-attempted trailing rows must schedule an immediate completion pass"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_some(),
        "readiness check must keep the generation barrier armed for the sweep's atomic tail check"
    );

    // Running the scheduled completion pass atomically clears the barrier
    // and resumes delivery of the recovered message without re-peeling the
    // already-attempted tail page.
    let completed = incumbent.advance_convergence_inputs(&group_id).unwrap();
    assert!(
        completed,
        "scheduled completion pass must settle the group and deliver recovered messages"
    );
    assert!(
        storage
            .deferred_peel_generation(&group_id)
            .unwrap()
            .is_none(),
        "completion pass must clear the generation barrier"
    );
    let delivered = incumbent.drain_events();
    assert!(
        delivered.iter().any(|event| matches!(
            event,
            GroupEvent::MessageReceived {
                group_id: ev_gid,
                sender,
                payload,
                ..
            } if ev_gid == &group_id
                && sender == &expected_sender
                && payload == &expected_payload
        )),
        "recovered message must be delivered once the generation barrier clears: got {delivered:?}"
    );
    for id in &ids[64..total_rows] {
        assert_eq!(
            storage
                .get_message(id)
                .unwrap()
                .deferred_peel
                .as_ref()
                .expect("page 2 row lifecycle present")
                .distinct_context_attempts,
            1,
            "already-attempted page 2 must not be redundantly re-peeled"
        );
    }

    // Once the barrier is cleared, readiness must return the positive
    // residence deadline rather than spinning.
    let settled_delay = incumbent.deferred_peel_cutoff_delay_ms(&group_id).unwrap();
    assert!(
        settled_delay.is_some_and(|ms| ms > 0),
        "settled readiness must return positive residence delay after barrier clears: got {settled_delay:?}"
    );
}
