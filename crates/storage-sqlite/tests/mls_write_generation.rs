//! `StorageProvider::mls_write_generation` must move on every write the
//! engine's cached `MlsGroup`s could be stale against, including commits made
//! through another connection to the same database, and
//! `StorageProvider::mls_group_write_generation` on every such write that can
//! reach one group's loadable state.

use cgka_traits::group::{Group, ProtocolProfile};
use cgka_traits::storage::{GroupStorage, MessageStorage, StorageError, StorageProvider};
use cgka_traits::types::{EpochId, GroupId};
use openmls_traits::storage::{CURRENT_VERSION, Entity, Key, StorageProvider as _, traits};
use serde::{Deserialize, Serialize};
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};

fn sample_group() -> Group {
    sample_group_with_id(GroupId::new(vec![7u8; 16]))
}

fn sample_group_with_id(id: GroupId) -> Group {
    Group {
        id,
        name: "generation".into(),
        description: String::new(),
        epoch: EpochId(1),
        members: vec![],
        required_capabilities: Default::default(),
        protocol_profile: ProtocolProfile::Current,
        removed: false,
        unrecoverable: false,
        disbanded: None,
        join_epoch: EpochId(0),
        local_copy_install_epoch: EpochId(0),
        self_removed_sibling_slots: Default::default(),
        local_copy_welcome_created_at: None,
        device_roster_departures: Vec::new(),
    }
}

#[test]
fn a_commit_from_another_connection_moves_the_generation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = SqlCipherKey::new("generation-test-key").unwrap();
    let engine_side = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let other_side = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();

    let before = engine_side.mls_write_generation().unwrap();
    assert_eq!(
        engine_side.mls_write_generation().unwrap(),
        before,
        "an idle database reports a stable generation"
    );

    other_side
        .put_group_keeping_roster(&sample_group())
        .unwrap();
    assert_ne!(
        engine_side.mls_write_generation().unwrap(),
        before,
        "a commit on another connection must invalidate cached groups"
    );
}

#[test]
fn a_closed_store_reports_no_generation() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    assert!(store.mls_write_generation().is_some());
    store.close().unwrap();
    assert!(
        store.mls_write_generation().is_none(),
        "closed storage must disable cache reuse"
    );
    assert!(
        store
            .mls_group_write_generation(&sample_group().id)
            .is_none(),
        "closed storage must disable per-group cache reuse"
    );
}

/// One OpenMLS value of any kind the writes below need.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct TestValue(Vec<u8>);

impl Entity<CURRENT_VERSION> for TestValue {}
impl Key<CURRENT_VERSION> for TestValue {}
impl traits::GroupState<CURRENT_VERSION> for TestValue {}
impl traits::SignaturePublicKey<CURRENT_VERSION> for TestValue {}
impl traits::SignatureKeyPair<CURRENT_VERSION> for TestValue {}

#[test]
fn a_group_generation_moves_for_its_own_writes_and_for_writes_that_reach_every_group() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = SqlCipherKey::raw([0x47; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let foreign = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let (a, b) = (GroupId::new(vec![1; 16]), GroupId::new(vec![2; 16]));
    for id in [&a, &b] {
        store
            .put_group_keeping_roster(&sample_group_with_id(id.clone()))
            .unwrap();
    }
    let mls_id = |id: &GroupId| openmls::group::GroupId::from_slice(id.as_slice());
    let write_state = |store: &SqliteAccountStorage, id: &GroupId, value: u8| {
        store
            .mls_storage()
            .write_group_state(&mls_id(id), &TestValue(vec![value]))
            .unwrap();
    };
    let generations = || [&a, &b].map(|id| store.mls_group_write_generation(id).unwrap());
    let assert_moved = |before: [u64; 2], moved: [bool; 2], step: &str| {
        let after = generations();
        for (index, group) in ["A", "B"].iter().enumerate() {
            assert_eq!(
                before[index] != after[index],
                moved[index],
                "{step}: group {group} generation moved = {}",
                before[index] != after[index]
            );
        }
    };

    write_state(&store, &a, 1);
    let before = generations();
    assert_eq!(
        before,
        generations(),
        "an idle store reports stable generations"
    );
    let whole_store = store.mls_write_generation();
    write_state(&store, &a, 2);
    assert_moved(before, [true, false], "a write to A's OpenMLS state");
    assert_ne!(whole_store, store.mls_write_generation());

    let before = generations();
    store
        .mls_storage()
        .write_signature_key_pair(&TestValue(vec![9]), &TestValue(vec![9]))
        .unwrap();
    store.create_group_state_snapshot(&a, "anchor").unwrap();
    assert_moved(
        before,
        [false, false],
        "a row no group owns and a snapshot capture",
    );

    let before = generations();
    let rolled_back: Result<(), StorageError> = store.with_transaction(|store| {
        write_state(store, &b, 3);
        Err(StorageError::Backend("roll back".into()))
    });
    assert!(matches!(rolled_back, Err(StorageError::Backend(reason)) if reason == "roll back"));
    assert_moved(before, [true, true], "a rolled-back transaction");

    write_state(&store, &a, 4);
    let before = generations();
    store
        .rollback_group_state_to_snapshot(&a, "anchor")
        .unwrap();
    assert_moved(before, [true, true], "a snapshot restore");

    let before = generations();
    store.delete_group(&b).unwrap();
    assert_moved(before, [false, true], "deleting B");

    let before = generations();
    write_state(&foreign, &GroupId::new(vec![3; 16]), 5);
    assert_moved(before, [true, true], "a commit from another connection");
}

#[test]
fn app_writes_on_sibling_connection_keep_mls_and_past_peel_generations_stable() {
    use storage_sqlite::{
        RecoveryCoverageProof, RecoveryCoverageSlice, TransportReconciliationRoute,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = SqlCipherKey::raw([0x49; 32]);
    let engine_side = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app_side = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let group_id = GroupId::new(vec![9u8; 16]);
    engine_side
        .put_group_keeping_roster(&sample_group_with_id(group_id.clone()))
        .unwrap();

    let before_whole = engine_side.mls_write_generation().unwrap();
    let before_group = engine_side.mls_group_write_generation(&group_id).unwrap();
    let before_peel = engine_side.past_peel_context_generation().unwrap();

    // App-side writes on the sibling connection (just like `MarmotApp`'s
    // `app_storage` saving seen_events / recovery coverage alongside
    // `engine_storage`) must NOT invalidate cached MlsGroups or past peel
    // contexts.
    let app = app_side.app_storage();
    let route = TransportReconciliationRoute::Group([9u8; 32]);
    let mark = app.recovery_coverage_mark().unwrap();
    app.record_recovery_coverage_since(
        &[RecoveryCoverageSlice {
            route: &route,
            relay: "wss://relay.example",
            since_seconds: 100,
            until_seconds: 200,
            proof: RecoveryCoverageProof::LiveBoundary,
        }],
        201,
        mark,
    )
    .unwrap();
    app.begin_recovery_unit_attempt(&route, "wss://relay.example", None, 201)
        .unwrap();

    assert_eq!(
        engine_side.mls_write_generation().unwrap(),
        before_whole,
        "app-table writes on a sibling connection must not move mls_write_generation"
    );
    assert_eq!(
        engine_side.mls_group_write_generation(&group_id).unwrap(),
        before_group,
        "app-table writes on a sibling connection must not move mls_group_write_generation"
    );
    assert_eq!(
        engine_side.past_peel_context_generation().unwrap(),
        before_peel,
        "app-table writes on a sibling connection must not move past_peel_context_generation"
    );

    // A protocol write on the sibling connection MUST still move every
    // generation.
    app_side
        .put_group_keeping_roster(&sample_group_with_id(GroupId::new(vec![10u8; 16])))
        .unwrap();
    assert_ne!(engine_side.mls_write_generation().unwrap(), before_whole);
    assert_ne!(
        engine_side.mls_group_write_generation(&group_id).unwrap(),
        before_group
    );
    assert_ne!(
        engine_side.past_peel_context_generation().unwrap(),
        before_peel
    );

    // An engine-side write inside a transaction and savepoint rollback must
    // keep the foreign half stable across subsequent sibling app writes.
    let after_sibling_proto = engine_side.mls_write_generation().unwrap();
    let _: Result<(), StorageError> = engine_side.with_transaction(|s| {
        let _: Result<(), StorageError> = s.with_group_savepoint(&group_id, "sp", |s| {
            s.mls_storage()
                .write_group_state(
                    &openmls::group::GroupId::from_slice(group_id.as_slice()),
                    &TestValue(vec![42]),
                )
                .unwrap();
            Err(StorageError::Backend("rollback savepoint".into()))
        });
        Ok(())
    });
    let after_savepoint = engine_side.mls_write_generation().unwrap();
    assert_ne!(after_savepoint, after_sibling_proto);
    assert_eq!(
        after_savepoint >> 32,
        after_sibling_proto >> 32,
        "own savepoint rollback must move only the own half, not the foreign half"
    );
    app.begin_recovery_unit_attempt(&route, "wss://relay2.example", None, 202)
        .unwrap();
    assert_eq!(
        engine_side.mls_write_generation().unwrap(),
        after_savepoint,
        "sibling app write after own savepoint rollback must keep generation stable"
    );

    // An own protocol write that commits must also leave the foreign half
    // unchanged, even when followed by another sibling app-table write.
    let before_own_write = engine_side.mls_write_generation().unwrap();
    engine_side
        .mls_storage()
        .write_group_state(
            &openmls::group::GroupId::from_slice(group_id.as_slice()),
            &TestValue(vec![99]),
        )
        .unwrap();
    let after_own_write = engine_side.mls_write_generation().unwrap();
    assert_eq!(
        after_own_write >> 32,
        before_own_write >> 32,
        "own committed protocol write must not move the foreign half"
    );
    app.begin_recovery_unit_attempt(&route, "wss://relay3.example", None, 203)
        .unwrap();
    assert_eq!(
        engine_side.mls_write_generation().unwrap(),
        after_own_write,
        "sibling app write after own committed protocol write must keep generation stable"
    );

    // A rolled-back outer transaction after an own protocol write must roll
    // back both the persistent epoch bump and this connection's TEMP bump
    // together so no drift occurs.
    let before_rollback = engine_side.mls_write_generation().unwrap();
    let rolled_back: Result<(), StorageError> = engine_side.with_transaction(|s| {
        s.mls_storage()
            .write_group_state(
                &openmls::group::GroupId::from_slice(group_id.as_slice()),
                &TestValue(vec![100]),
            )
            .unwrap();
        Err(StorageError::Backend("rollback outer tx".into()))
    });
    assert!(rolled_back.is_err());
    app.begin_recovery_unit_attempt(&route, "wss://relay4.example", None, 204)
        .unwrap();
    let after_rollback = engine_side.mls_write_generation().unwrap();
    assert_eq!(
        after_rollback >> 32,
        before_rollback >> 32,
        "rolled-back outer transaction must not drift the foreign half"
    );
}
