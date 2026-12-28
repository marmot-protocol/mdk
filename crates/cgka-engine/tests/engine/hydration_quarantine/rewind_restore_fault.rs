//! A rewind that an older version left unfinished (mdk#3272).
//!
//! Older versions read a past state by writing it over the stored group and
//! putting the live state back from a snapshot afterwards. An open that finds
//! such a snapshot restores it before anything reads the group. When that
//! fails, the group is refused for the session with its input retained, and
//! the next open tries again.
//!
//! A past state is read in memory now. The tests at the end check that a read
//! that fails changes nothing, and that none leaves a snapshot behind.

use super::*;
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::engine::GroupHydrationQuarantineReason;
use cgka_traits::ingest::{IngestOutcome, LocalIngestState};
use cgka_traits::storage::{DeferredPeelGeneration, DeferredPeelGenerationStorage};
use std::sync::atomic::AtomicUsize;
use storage_sqlite::{SqlCipherHardening, open_hardened_sqlcipher};
use support::raw_inbox::raw_unseal;

/// Carol observes a group Alice and Bob administer.
struct Fork {
    alice: Engine<SqliteAccountStorage>,
    carol: Engine<SqliteAccountStorage>,
    storage: SqliteAccountStorage,
    group: GroupId,
    alice_commit: TransportMessage,
    alice_pending: cgka_traits::engine_state::PendingStateRef,
    bob_commit: TransportMessage,
}

const CAROL: &[u8] = b"carol-rewind-fault";

/// Carol's convergence clock stands still. The rival commits arrive at 1,000 and
/// 1,100 ms, so on a real clock a slow run would settle them mid-test.
fn carol_builder(storage: SqliteAccountStorage) -> EngineBuilder<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .legacy_compatibility_profile()
        .convergence_clock(Arc::new(cgka_engine::ManualConvergenceClock::new(
            1_100, 1_100,
        )))
        .identity(pad32(CAROL))
        .account_identity_proof_signer(proof_signer(CAROL))
}

fn build_carol(storage: SqliteAccountStorage) -> Engine<SqliteAccountStorage> {
    carol_builder(storage)
        .peeler(Box::new(MockPeeler::DEFAULT))
        .build()
        .expect("build carol")
}

/// Reads no group message with any context, so a sweep goes on to the contexts
/// of its retained anchors.
#[derive(Default)]
struct UnreadablePeeler {
    epochs: Option<Arc<Mutex<Vec<EpochId>>>>,
}

impl TransportPeeler for UnreadablePeeler {
    fn peel_group_message(
        &self,
        _msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        if let Some(epochs) = &self.epochs {
            epochs.lock().unwrap().push(ctx.epoch());
        }
        Err(PeelerError::DecryptFailed)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        MockPeeler::DEFAULT.wrap_group_message(payload, ctx)
    }
}

fn invite(
    admin: &mut Engine<SqliteAccountStorage>,
    group: &GroupId,
    name: &[u8],
) -> (TransportMessage, cgka_traits::engine_state::PendingStateRef) {
    let (mut invitee, _) = build_named_client(name);
    let kp = invitee.fresh_key_package().expect("invitee key package");
    let (commit, pending) = evolution(
        admin
            .send(SendIntent::Invite {
                group_id: group.clone(),
                key_packages: vec![kp],
                initial_admins: vec![],
            })
            .expect("invite"),
    );
    (route(commit, group), pending)
}

/// Alice and Bob each invite someone from epoch 1; Carol holds neither yet.
fn rival_invites() -> Fork {
    rival_invites_with_storage(SqliteAccountStorage::in_memory_for_test().expect("carol storage"))
}

fn rival_invites_with_storage(storage: SqliteAccountStorage) -> Fork {
    let (mut alice, _) = build_named_client(b"alice-rewind-fault");
    let (mut bob, _) = build_named_client(b"bob-rewind-fault");
    let mut carol = build_carol(storage.clone());
    let bob_kp = bob.fresh_key_package().expect("bob key package");
    let carol_kp = carol.fresh_key_package().expect("carol key package");
    let (group, created) = alice
        .create_group(CreateGroupRequest {
            name: "rewind fault".into(),
            description: String::new(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id()],
        })
        .expect("create group");
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("legacy fixture creates through a pending publish");
    };
    let welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).expect("confirm create");
    join_raw(&mut bob, welcome_for(&welcomes, b"bob-rewind-fault")).expect("bob joins");
    join_raw(&mut carol, welcome_for(&welcomes, CAROL)).expect("carol joins");
    let (alice_commit, alice_pending) = invite(&mut alice, &group, b"david-rewind-fault");
    let (bob_commit, _) = invite(&mut bob, &group, b"eve-rewind-fault");
    Fork {
        alice,
        carol,
        storage,
        group,
        alice_commit,
        alice_pending,
        bob_commit,
    }
}

/// Carol has applied Alice's invite (epoch 1 to 2) and holds Bob's rival
/// from epoch 1, so her next pass or sweep rewinds onto her epoch-1 anchor.
fn carol_with_a_late_rival() -> Fork {
    let mut fork = rival_invites();
    fork.carol
        .buffer_openmls_convergence_message_at(&fork.group, fork.alice_commit.clone(), 1_000)
        .expect("buffer incumbent");
    fork.carol
        .converge_stored_openmls_messages_at(&fork.group, 1_000_000)
        .expect("settle incumbent");
    assert_eq!(
        fork.storage.get_group(&fork.group).unwrap().epoch,
        EpochId(2)
    );
    fork.carol
        .buffer_openmls_convergence_message_at(&fork.group, fork.bob_commit.clone(), 2_000)
        .expect("buffer late rival");
    fork
}

fn defer_unreadable_row(fork: &Fork) {
    let deferred = TransportMessage {
        id: MessageId::new(b"rewind-fault-deferred".to_vec()),
        payload: b"opaque post-fork traffic".to_vec(),
        timestamp: Timestamp(2_200),
        causal_deps: vec![],
        source: TransportSource("rewind-fault".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: fork.group.as_slice().to_vec(),
        },
    };
    fork.storage
        .put_message(&MessageRecord {
            id: deferred.id.clone(),
            group_id: fork.group.clone(),
            epoch: EpochId(2),
            state: MessageState::PeelDeferred,
            payload: cgka_traits::message::StoredMessagePayload::raw_transport(deferred)
                .encode()
                .unwrap(),
            deferred_peel: None,
        })
        .unwrap();
    fork.storage
        .put_deferred_peel_generation(&DeferredPeelGeneration {
            group_id: fork.group.clone(),
            context_fingerprint: [0; 32],
        })
        .unwrap();
}

fn opaque_input(group: &GroupId, id: &[u8]) -> TransportMessage {
    TransportMessage {
        id: MessageId::new(id.to_vec()),
        payload: b"opaque historical traffic".to_vec(),
        timestamp: Timestamp(2_200),
        causal_deps: vec![],
        source: TransportSource("rewind-fault".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group.as_slice().to_vec(),
        },
    }
}

/// Carol with a late rival, reopened with `peeler`. The open settles
/// hydration's own writes, so the image taken next is the one a later open must
/// reproduce. Its clock is past the cutoff of the pass, which is due.
fn carol_with_a_due_pass(peeler: impl TransportPeeler + 'static) -> Fork {
    let mut fork = carol_with_a_late_rival();
    defer_unreadable_row(&fork);
    fork.carol = carol_builder(fork.storage.clone())
        .peeler(Box::new(peeler))
        .convergence_clock(Arc::new(
            cgka_engine::convergence_clock::ManualConvergenceClock::new(
                3_000_000,
                1_800_000_000_000,
            ),
        ))
        .build()
        .expect("reopen carol");
    fork.carol.hydrate_all_stored_groups().expect("hydrate");
    fork
}

/// The durable state a reopen must reproduce.
#[derive(Debug, PartialEq)]
struct Image {
    group: Group,
    /// Group record, OpenMLS state, policy and every retained snapshot.
    state: [u8; 32],
    ledger: Vec<(MessageId, EpochId, MessageState)>,
}

fn image(storage: &SqliteAccountStorage, group: &GroupId) -> Image {
    Image {
        group: storage.get_group(group).unwrap(),
        state: storage.group_replay_state_fingerprint(group).unwrap(),
        ledger: ledger(storage, group),
    }
}

fn guard_snapshots(storage: &SqliteAccountStorage, group: &GroupId) -> Vec<String> {
    storage
        .list_group_snapshots(group)
        .expect("list snapshots")
        .into_iter()
        .filter(|name| !name.starts_with("openmls-retained-anchor-"))
        .collect()
}

fn ledger(
    storage: &SqliteAccountStorage,
    group: &GroupId,
) -> Vec<(MessageId, EpochId, MessageState)> {
    let mut rows: Vec<_> = storage
        .list_messages(group, EpochId(0))
        .unwrap()
        .into_iter()
        .map(|record| (record.id, record.epoch, record.state))
        .collect();
    rows.sort_by(|a, b| a.0.as_slice().cmp(b.0.as_slice()));
    rows
}

fn alice_app_message(fork: &mut Fork) -> TransportMessage {
    fork.alice
        .confirm_published(fork.alice_pending)
        .expect("alice confirms her invite");
    let payload = MarmotAppEvent::new(
        hex::encode(fork.alice.self_id().as_slice()),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "after the fault",
    )
    .encode()
    .unwrap();
    match fork
        .alice
        .send(SendIntent::AppMessage {
            group_id: fork.group.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .expect("alice sends")
    {
        SendResult::ApplicationMessage { msg, .. } => route(msg, &fork.group),
        other => panic!("expected app message, got {other:?}"),
    }
}

fn unknown<T: std::fmt::Debug>(result: Result<T, EngineError>, surface: &str, group: &GroupId) {
    assert!(
        matches!(&result, Err(EngineError::UnknownGroup(id)) if id == group),
        "{surface} must refuse the group, got {result:?}"
    );
}

/// The snapshot of Carol's live state that a pass of an older version took.
const LIVE_STATE: &str = "openmls-retained-probe-crash";

/// What an older version leaves when it dies inside a pass: Carol's group
/// stored on her epoch-1 anchor, and her live state in [`LIVE_STATE`]. The
/// anchor's record reads removed (a copy removed at that epoch) while her live
/// copy is a member. Returns the live image.
fn die_inside_a_pass(fork: &Fork) -> Image {
    let live = image(&fork.storage, &fork.group);
    fork.storage
        .create_group_state_snapshot(&fork.group, LIVE_STATE)
        .unwrap();
    fork.storage
        .rollback_group_state_to_snapshot(&fork.group, "openmls-retained-anchor-1")
        .unwrap();
    let mut anchor = fork.storage.get_group(&fork.group).unwrap();
    assert_eq!(anchor.epoch, EpochId(1), "stored on the anchor");
    anchor.removed = true;
    anchor
        .members
        .retain(|member| member.id != fork.carol.self_id());
    fork.storage.put_group(&anchor).unwrap();
    live
}

/// Fail every restore of a snapshot whose name starts with `prefix`.
fn fail_restores(storage: &SqliteAccountStorage, prefix: &'static str) {
    storage.fail_snapshot_restores_for_test(Some(Arc::new(move |_, name, _| {
        if name.starts_with(prefix) {
            return Err(StorageError::Busy("injected restore fault".into()));
        }
        Ok(())
    })));
}

fn restore_failed(fork: &Fork) -> Vec<(GroupId, GroupHydrationQuarantineReason)> {
    vec![(
        fork.group.clone(),
        GroupHydrationQuarantineReason::RewindRestoreFailed,
    )]
}

/// Reopen Carol while the restore of her live state fails.
fn open_without_restoring(fork: &mut Fork) {
    fail_restores(&fork.storage, LIVE_STATE);
    fork.carol = build_carol(fork.storage.clone());
    fork.storage.fail_snapshot_restores_for_test(None);
    fork.carol.hydrate_all_stored_groups().expect("hydrate");
    assert_eq!(fork.carol.quarantined_groups(), restore_failed(fork));
}

#[test]
fn a_group_whose_restore_failed_is_refused_until_the_next_open() {
    let mut fork = carol_with_a_due_pass(MockPeeler::DEFAULT);
    let mut live = die_inside_a_pass(&fork);
    let mut stored = image(&fork.storage, &fork.group);
    open_without_restoring(&mut fork);
    let quarantines = |carol: &mut Engine<SqliteAccountStorage>| {
        carol
            .drain_events()
            .into_iter()
            .filter(|event| matches!(event, GroupEvent::GroupHydrationQuarantined { .. }))
            .count()
    };
    assert_eq!(quarantines(&mut fork.carol), 1, "announced");

    // Reads, sends and the live listing treat the group as unknown, and a
    // retry leaves it quarantined.
    unknown(fork.carol.epoch(&fork.group), "epoch", &fork.group);
    unknown(
        fork.carol.group_context(&fork.group).map(drop),
        "group_context",
        &fork.group,
    );
    assert!(
        !fork
            .carol
            .retry_hydrate_quarantined_group(&fork.group)
            .expect("retry answers")
    );
    assert_eq!(fork.carol.quarantined_groups(), restore_failed(&fork));
    assert!(!fork.carol.live_group_ids().unwrap().contains(&fork.group));
    let payload = MarmotAppEvent::new(
        hex::encode(pad32(CAROL)),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "from carol",
    )
    .encode()
    .unwrap();
    unknown(
        fork.carol.send(SendIntent::AppMessage {
            group_id: fork.group.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        }),
        "send",
        &fork.group,
    );

    // Ingest retains its input for the next open, as for any quarantined group:
    // not in the ring of a removed copy, as the anchor's record would have it.
    let app = alice_app_message(&mut fork);
    let retained = app.id.clone();
    let outcome = fork.carol.ingest(app).expect("ingest classifies");
    assert!(
        matches!(
            outcome,
            IngestOutcome::LocalState {
                state: LocalIngestState::Quarantined
            }
        ),
        "ingest retains, got {outcome:?}"
    );
    // A host's scheduler still gets an answer for the group.
    assert!(
        fork.carol
            .has_pending_convergence_inputs(&fork.group)
            .is_ok()
    );

    // The pass, its slices and the sweep run nothing.
    let _ = fork
        .carol
        .converge_stored_openmls_messages_at(&fork.group, 4_000_000);
    unknown(
        fork.carol.advance_convergence_inputs(&fork.group),
        "advance_convergence_inputs",
        &fork.group,
    );
    unknown(
        fork.carol
            .advance_convergence_inputs_until_settled(&fork.group, 4_000_000),
        "advance_convergence_inputs_until_settled",
        &fork.group,
    );
    let _ = fork.carol.retry_deferred_peels(&fork.group);
    for image in [&mut stored, &mut live] {
        image
            .ledger
            .push((retained.clone(), EpochId(0), MessageState::PeelDeferred));
        image
            .ledger
            .sort_by(|a, b| a.0.as_slice().cmp(b.0.as_slice()));
    }
    assert_eq!(
        image(&fork.storage, &fork.group),
        stored,
        "only the input was added"
    );
    assert_eq!(quarantines(&mut fork.carol), 0, "announced once");

    // The next open restores the live state, and the retained input replays.
    let mut reopened = build_carol(fork.storage.clone());
    reopened.hydrate_all_stored_groups().expect("hydrate");
    assert!(reopened.quarantined_groups().is_empty());
    assert_eq!(reopened.epoch(&fork.group).unwrap(), live.group.epoch);
    assert_eq!(image(&fork.storage, &fork.group), live);
    reopened
        .retry_deferred_peels(&fork.group)
        .expect("sweep after reopen");
    assert_ne!(
        fork.storage.get_message(&retained).unwrap().state,
        MessageState::PeelDeferred,
        "the retained input replays"
    );
}

/// Alice removes Carol and adds her back: the Welcome a re-join answers.
fn readd_welcome(fork: &mut Fork) -> TransportMessage {
    fork.alice
        .confirm_published(fork.alice_pending)
        .expect("alice confirms her invite");
    let (_, removal) = evolution(
        fork.alice
            .send(SendIntent::RemoveMembers {
                group_id: fork.group.clone(),
                members: vec![MemberId::new(pad32(CAROL))],
            })
            .expect("alice removes carol"),
    );
    fork.alice
        .confirm_published(removal)
        .expect("alice confirms the removal");
    let kp = fork.carol.fresh_key_package().expect("key package");
    let readd = fork
        .alice
        .send(SendIntent::Invite {
            group_id: fork.group.clone(),
            key_packages: vec![kp],
            initial_admins: vec![],
        })
        .expect("alice adds carol back");
    let SendResult::GroupEvolution {
        pending, welcomes, ..
    } = readd
    else {
        panic!("expected a staged evolution, got {readd:?}");
    };
    let welcomes = seal_and_bind(&mut fork.alice, &welcomes);
    fork.alice
        .confirm_published(pending)
        .expect("alice confirms the re-add");
    welcome_for(&welcomes, CAROL)
}

// A re-join would build on anchor state the next open replaces, so the
// Welcome is refused and stays joinable.
#[test]
fn a_failed_restore_refuses_a_rejoin_until_the_next_open() {
    let mut fork = carol_with_a_due_pass(MockPeeler::DEFAULT);
    die_inside_a_pass(&fork);
    open_without_restoring(&mut fork);
    let welcome = readd_welcome(&mut fork);
    let stored = image(&fork.storage, &fork.group);
    let joined = join_raw(&mut fork.carol, welcome);
    assert!(
        matches!(&joined, Err(EngineError::InvalidTransition(refused))
            if refused.from == "RewindRestoreFailed"),
        "a re-join is refused, got {joined:?}"
    );
    assert_eq!(image(&fork.storage, &fork.group), stored);
    assert_eq!(fork.carol.quarantined_groups(), restore_failed(&fork));
}

// An offer stored before the crash carries a consent token for the local
// branch, and the stored one is the anchor's. The offer is hidden and its
// confirm refused until the next open, which offers it again against live
// state.
#[test]
fn a_failed_restore_hides_a_rejoin_offer_until_the_next_open() {
    let mut fork = carol_with_a_due_pass(MockPeeler::DEFAULT);
    let welcome = readd_welcome(&mut fork);
    let held = join_raw(&mut fork.carol, welcome);
    assert!(
        matches!(&held, Err(EngineError::InvalidTransition(refused))
            if refused.from == "ActiveMember"),
        "a re-add over a live member copy is an offer, got {held:?}"
    );
    let offer = fork
        .carol
        .pending_group_rejoins_for(Some(&fork.group))
        .unwrap()
        .remove(0);
    let live_token = offer.rejoin.expect("a rejoin offer").local_state_token;

    die_inside_a_pass(&fork);
    open_without_restoring(&mut fork);
    assert!(
        fork.carol
            .pending_group_rejoins_for(None)
            .unwrap()
            .is_empty(),
        "no offer carries an anchor token"
    );
    let read = fork
        .carol
        .rejoin_offers(fork.carol.stored_rejoin_welcomes().unwrap());
    assert!(read.offers.is_empty());
    assert!(
        read.every_offer_read,
        "the refusal is a fact the group's change generation holds"
    );
    let stored = image(&fork.storage, &fork.group);
    // The load that refuses the confirmation also refuses `stored_welcome`,
    // so the offer's own bytes stand in for what the session would unseal.
    let offered: TransportMessage = serde_json::from_slice(&offer.welcome_bytes).unwrap();
    unknown(
        fork.carol
            .confirm_group_rejoin(&offer.message_id, &live_token, raw_unseal(&offered)),
        "confirm_group_rejoin",
        &fork.group,
    );
    assert_eq!(image(&fork.storage, &fork.group), stored);

    let mut reopened = build_carol(fork.storage.clone());
    reopened.hydrate_all_stored_groups().expect("hydrate");
    let offers = reopened
        .pending_group_rejoins_for(Some(&fork.group))
        .unwrap();
    assert_eq!(offers.len(), 1);
    assert_eq!(
        offers[0].rejoin.as_ref().unwrap().local_state_token,
        live_token,
        "the next open offers the live branch again"
    );
}

/// Reopen as the app does, seeding without hydrating, so entry points run
/// before any group's full hydration.
fn reopen_without_hydrating(fork: &Fork) -> Engine<SqliteAccountStorage> {
    let mut reopened = build_carol(fork.storage.clone());
    reopened
        .hydrate_stable_groups_from_storage()
        .expect("seed stored groups");
    reopened
}

// The first input after a reopen must meet live state. Read from the anchor's
// record, it would be kept in a removed copy's ring and stamped at the
// anchor's epoch, rows the restore would never undo.
#[test]
fn ingest_before_hydration_after_a_crash_in_a_rewind_reads_live_state() {
    let mut fork = carol_with_a_due_pass(MockPeeler::DEFAULT);
    let live = die_inside_a_pass(&fork);
    let app = alice_app_message(&mut fork);
    let mut reopened = reopen_without_hydrating(&fork);
    let outcome = reopened.ingest(app).expect("ingest");
    assert!(
        matches!(outcome, IngestOutcome::Processed),
        "ingest on live state, got {outcome:?}"
    );
    reopened.hydrate_all_stored_groups().expect("hydrate");
    assert!(reopened.quarantined_groups().is_empty());
    assert!(guard_snapshots(&fork.storage, &fork.group).is_empty());
    let after = image(&fork.storage, &fork.group);
    assert_eq!(after.group.epoch, live.group.epoch);
    assert!(!after.group.removed);
    let added: Vec<_> = after
        .ledger
        .iter()
        .filter(|row| !live.ledger.iter().any(|was| was.0 == row.0))
        .map(|(_, epoch, state)| (*epoch, *state))
        .collect();
    assert_eq!(
        added,
        vec![(live.group.epoch, MessageState::Processed)],
        "the input's one row agrees with the live image"
    );
}

// A Welcome after a reopen must meet live state too. Read from the anchor's
// record, a copy this device was removed from, the re-join would commit on
// the anchor, release the snapshot and leave the live state lost. Against the
// live copy, still a member, it is an offer that changes nothing.
#[test]
fn a_welcome_before_hydration_after_a_crash_in_a_rewind_reads_live_state() {
    let mut fork = carol_with_a_due_pass(MockPeeler::DEFAULT);
    let live = die_inside_a_pass(&fork);
    let welcome = readd_welcome(&mut fork);
    let mut reopened = reopen_without_hydrating(&fork);
    let joined = join_raw(&mut reopened, welcome);
    assert!(
        matches!(&joined, Err(EngineError::InvalidTransition(refused))
            if refused.from == "ActiveMember"),
        "the live copy is a member, got {joined:?}"
    );
    reopened.hydrate_all_stored_groups().expect("hydrate");
    assert!(reopened.quarantined_groups().is_empty());
    assert!(guard_snapshots(&fork.storage, &fork.group).is_empty());
    let after = image(&fork.storage, &fork.group);
    assert_eq!(after.group, live.group, "group record");
    assert_eq!(after.state, live.state, "OpenMLS state");
}

#[test]
fn past_peel_failure_is_atomic() {
    let mut fork = carol_with_a_due_pass(UnreadablePeeler::default());
    let before = image(&fork.storage, &fork.group);
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = hits.clone();
    fork.storage
        .fail_snapshot_restores_for_test(Some(Arc::new(move |_, name, in_transaction| {
            if name.starts_with("openmls-retained-anchor-") {
                assert!(in_transaction, "a context is derived in one transaction");
                counted.fetch_add(1, Ordering::SeqCst);
                return Err(StorageError::Busy("injected past peel fault".into()));
            }
            Ok(())
        })));
    let result = fork
        .carol
        .ingest(opaque_input(&fork.group, b"faulted-past-peel"));
    assert!(
        matches!(&result, Err(EngineError::Storage(StorageError::Busy(detail)))
            if detail == "injected past peel fault"),
        "surface the fault, got {result:?}"
    );
    fork.storage.fail_snapshot_restores_for_test(None);
    assert!(hits.load(Ordering::SeqCst) > 0, "the anchor was read");
    let after = image(&fork.storage, &fork.group);
    assert_eq!(after.group, before.group, "exact live group record");
    assert_eq!(
        after.state, before.state,
        "exact native state and retained snapshots"
    );
    assert!(fork.carol.quarantined_groups().is_empty());
    assert_eq!(fork.carol.epoch(&fork.group).unwrap(), EpochId(2));

    // A healed derive must run again, rather than reuse a context from the one
    // that failed.
    let retries = Arc::new(AtomicUsize::new(0));
    let counted = retries.clone();
    fork.storage
        .fail_snapshot_restores_for_test(Some(Arc::new(move |_, name, in_transaction| {
            if name.starts_with("openmls-retained-anchor-") {
                assert!(in_transaction);
                counted.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        })));
    fork.carol
        .ingest(opaque_input(&fork.group, b"healed-past-peel"))
        .expect("retry historical peel");
    fork.storage.fail_snapshot_restores_for_test(None);
    assert!(retries.load(Ordering::SeqCst) > 0);
    fork.carol = build_carol(fork.storage.clone());
    fork.carol
        .hydrate_all_stored_groups()
        .expect("reopen after the fault");
    let app = alice_app_message(&mut fork);
    assert!(matches!(
        fork.carol.ingest(app).unwrap(),
        IngestOutcome::Processed
    ));
}

#[test]
fn past_peel_excludes_writers() {
    use std::sync::mpsc;
    use std::time::Duration;
    use storage_sqlite::SqlCipherKey;

    static BUSY_CALLS: AtomicUsize = AtomicUsize::new(0);
    fn on_busy(_: i32) -> bool {
        BUSY_CALLS.fetch_add(1, Ordering::SeqCst);
        false
    }

    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("atomic-historical-peel.sqlite");
    let key = SqlCipherKey::raw([0x49; 32]);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let mut fork = rival_invites_with_storage(storage);
    fork.carol
        .buffer_openmls_convergence_message_at(&fork.group, fork.alice_commit.clone(), 1_000)
        .unwrap();
    fork.carol
        .converge_stored_openmls_messages_at(&fork.group, 1_000_000)
        .unwrap();
    let epochs = Arc::new(Mutex::new(Vec::new()));
    fork.carol = carol_builder(fork.storage.clone())
        .peeler(Box::new(UnreadablePeeler {
            epochs: Some(epochs.clone()),
        }))
        .build()
        .unwrap();
    fork.carol.hydrate_all_stored_groups().unwrap();
    let before = image(&fork.storage, &fork.group);
    let writer = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let mut observer = rusqlite::Connection::open(&database).unwrap();
    open_hardened_sqlcipher(&observer, &key, SqlCipherHardening::live_cache()).unwrap();
    observer.busy_handler(Some(on_busy)).unwrap();
    let (attempt, start) = mpsc::channel();
    let (completed, completion) = mpsc::channel();
    let completion = Mutex::new(completion);
    let group = fork.group.clone();
    let worker = std::thread::spawn(move || {
        start
            .recv_timeout(Duration::from_secs(30))
            .expect("the derive reads its anchor");
        for sql in [
            "UPDATE openmls_values SET value = zeroblob(length(value))",
            "UPDATE cgka_group_snapshots SET snapshot = zeroblob(length(snapshot)) WHERE group_id = ?1",
        ] {
            let result = if sql.contains("?1") {
                observer.execute(sql, [group.as_slice()])
            } else {
                observer.execute(sql, [])
            };
            assert!(
                matches!(&result, Err(rusqlite::Error::SqliteFailure(error, _))
            if error.code == rusqlite::ErrorCode::DatabaseBusy),
                "foreign writes must contend, got {result:?}"
            );
        }
        assert_eq!(
            BUSY_CALLS.load(Ordering::SeqCst),
            2,
            "both writes reached SQLite's busy handler"
        );
        completed.send(()).unwrap();
    });
    let armed = AtomicBool::new(true);
    let derives = Arc::new(AtomicUsize::new(0));
    let counted = derives.clone();
    fork.storage
        .fail_snapshot_restores_for_test(Some(Arc::new(move |_, name, in_transaction| {
            if name.starts_with("openmls-retained-anchor-") {
                assert!(in_transaction, "the derive holds the write lock");
                counted.fetch_add(1, Ordering::SeqCst);
                if armed.swap(false, Ordering::SeqCst) {
                    attempt.send(()).unwrap();
                    completion
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(30))
                        .expect("foreign writes finish while the derive is paused");
                }
            }
            Ok(())
        })));

    fork.carol
        .ingest(opaque_input(&fork.group, b"atomic-cache-fill"))
        .unwrap();
    worker.join().unwrap();
    assert_eq!(*epochs.lock().unwrap(), vec![EpochId(2), EpochId(1)]);
    assert_eq!(derives.load(Ordering::SeqCst), 1);
    assert_eq!(image(&fork.storage, &fork.group).state, before.state);
    assert_eq!(fork.storage.get_group(&fork.group).unwrap(), before.group);
    epochs.lock().unwrap().clear();
    fork.carol
        .ingest(opaque_input(&fork.group, b"atomic-cache-hit"))
        .unwrap();
    assert_eq!(*epochs.lock().unwrap(), vec![EpochId(2), EpochId(1)]);
    assert_eq!(
        derives.load(Ordering::SeqCst),
        1,
        "the retained context is warm"
    );

    // Replacement from a second connection must invalidate the old epoch-1 context.
    writer
        .create_group_state_snapshot(&fork.group, "openmls-retained-anchor-1")
        .unwrap();
    epochs.lock().unwrap().clear();
    fork.carol
        .ingest(opaque_input(&fork.group, b"atomic-cache-replaced"))
        .unwrap();
    fork.storage.fail_snapshot_restores_for_test(None);
    assert_eq!(*epochs.lock().unwrap(), vec![EpochId(2), EpochId(2)]);
    assert_eq!(derives.load(Ordering::SeqCst), 2);
    assert!(fork.carol.quarantined_groups().is_empty());
}

#[test]
fn an_unreadable_anchor_leaves_the_group_live() {
    let mut fork = carol_with_a_late_rival();
    let before = image(&fork.storage, &fork.group);
    fail_restores(&fork.storage, "openmls-retained-anchor-");
    assert!(
        fork.carol
            .converge_stored_openmls_messages_at(&fork.group, 3_000_000)
            .is_err()
    );
    fork.storage.fail_snapshot_restores_for_test(None);
    assert_eq!(image(&fork.storage, &fork.group), before);
    assert_eq!(fork.carol.epoch(&fork.group).unwrap(), before.group.epoch);
    fork.carol
        .converge_stored_openmls_messages_at(&fork.group, 3_000_000)
        .expect("the next pass runs");
}

/// Carol holds both rival commits unsettled at epoch 1 and a row no live
/// context reads, so the sweep replays both branches from the live epoch.
#[test]
fn a_sweep_over_unsettled_rivals_writes_no_snapshot() {
    let mut fork = rival_invites();
    fork.carol
        .buffer_openmls_convergence_message_at(&fork.group, fork.alice_commit.clone(), 1_000)
        .expect("buffer alice");
    fork.carol
        .buffer_openmls_convergence_message_at(&fork.group, fork.bob_commit.clone(), 1_100)
        .expect("buffer bob");
    defer_unreadable_row(&fork);
    let before = image(&fork.storage, &fork.group);
    fork.storage
        .app_storage()
        .execute_batch_for_test(
            "CREATE TRIGGER forbid_probe_snap_ins BEFORE INSERT ON cgka_group_snapshots
             BEGIN SELECT RAISE(ABORT, 'unexpected probe snapshot insert'); END;
             CREATE TRIGGER forbid_probe_snap_del BEFORE DELETE ON cgka_group_snapshots
             BEGIN SELECT RAISE(ABORT, 'unexpected probe snapshot delete'); END;",
        )
        .unwrap();
    // The first sweep may only normalize its rows; the second enumerates.
    for _ in 0..2 {
        fork.carol
            .retry_deferred_peels(&fork.group)
            .expect("sweep unsettled rivals");
    }
    assert_eq!(image(&fork.storage, &fork.group).state, before.state);
    assert_eq!(fork.carol.epoch(&fork.group).unwrap(), EpochId(1));
}
