mod capture;
mod checkpoints;
mod format;
mod lifecycle;
mod restore;
mod rows;

pub(crate) use capture::replay_fingerprint;

use crate::SqliteAccountStorage;
use cgka_traits::storage::StorageResult;
use cgka_traits::types::GroupId;

pub(super) fn create(
    store: &SqliteAccountStorage,
    group_id: &GroupId,
    name: &str,
) -> StorageResult<()> {
    capture::create(store, group_id, name, capture::SnapshotScope::Full)
}

pub(super) fn create_state_scoped(
    store: &SqliteAccountStorage,
    group_id: &GroupId,
    name: &str,
) -> StorageResult<()> {
    capture::create(store, group_id, name, capture::SnapshotScope::GroupState)
}

pub(super) fn list(store: &SqliteAccountStorage, group_id: &GroupId) -> StorageResult<Vec<String>> {
    lifecycle::list(store, group_id)
}

pub(crate) fn list_with_prefixes(
    store: &SqliteAccountStorage,
    prefixes: &[&str],
) -> StorageResult<Vec<(GroupId, String)>> {
    lifecycle::list_with_prefixes(store, prefixes)
}

pub(super) fn rollback(
    store: &SqliteAccountStorage,
    group_id: &GroupId,
    name: &str,
) -> StorageResult<()> {
    restore::rollback(store, group_id, name)
}

pub(super) fn rollback_group_state(
    store: &SqliteAccountStorage,
    group_id: &GroupId,
    name: &str,
) -> StorageResult<()> {
    restore::rollback_group_state(store, group_id, name)
}

pub(crate) fn load_group_state_readonly(
    store: &SqliteAccountStorage,
    group_id: &GroupId,
    name: &str,
) -> StorageResult<
    cgka_traits::storage::GroupStateImage<crate::protocol::openmls_storage::SqliteOpenMlsStorage>,
> {
    restore::load_group_state_readonly(store, group_id, name)
}

pub(crate) fn load_group_state_checkpoint_readonly(
    store: &SqliteAccountStorage,
    group_id: &GroupId,
    checkpoint_id: &str,
) -> StorageResult<
    cgka_traits::storage::GroupCheckpointImage<
        crate::protocol::openmls_storage::SqliteOpenMlsStorage,
    >,
> {
    checkpoints::load_group_state_checkpoint_readonly(store, group_id, checkpoint_id)
}

pub(super) fn release(
    store: &SqliteAccountStorage,
    group_id: &GroupId,
    name: &str,
) -> StorageResult<()> {
    lifecycle::release(store, group_id, name)
}

pub(super) fn create_group_state_checkpoint(
    store: &SqliteAccountStorage,
    group_id: &GroupId,
    checkpoint: &cgka_traits::storage::GroupStateCheckpointRef,
) -> StorageResult<()> {
    checkpoints::create_group_state_checkpoint(store, group_id, checkpoint)
}

pub(super) fn restore_group_state_checkpoint(
    store: &SqliteAccountStorage,
    group_id: &GroupId,
    checkpoint_id: &str,
) -> StorageResult<()> {
    checkpoints::restore_group_state_checkpoint(store, group_id, checkpoint_id)
}

pub(super) fn list_group_state_checkpoints(
    store: &SqliteAccountStorage,
    group_id: &GroupId,
) -> StorageResult<Vec<cgka_traits::storage::GroupStateCheckpointRef>> {
    checkpoints::list_group_state_checkpoints(store, group_id)
}

pub(super) fn release_group_state_checkpoint(
    store: &SqliteAccountStorage,
    group_id: &GroupId,
    checkpoint_id: &str,
) -> StorageResult<()> {
    checkpoints::release_group_state_checkpoint(store, group_id, checkpoint_id)
}

#[cfg(feature = "test-conformance-replay")]
pub(crate) fn export_replay(
    store: &SqliteAccountStorage,
    group_id: &GroupId,
) -> StorageResult<Vec<u8>> {
    capture::export(store, group_id)
}

#[cfg(feature = "test-conformance-replay")]
pub(crate) fn import_replay(
    store: &SqliteAccountStorage,
    group_id: &GroupId,
    snapshot: &[u8],
) -> StorageResult<()> {
    restore::import(store, group_id, snapshot)
}

#[cfg(test)]
mod tests {
    use crate::SqliteAccountStorage;
    use crate::base::test_support::{
        TestGroupState, gid, mid, sample_group, sample_message, sample_queued_intent,
    };
    use cgka_traits::engine::GroupEvent;
    use cgka_traits::storage::{
        ConvergencePolicyStorage, GroupStateCheckpointRef, GroupStorage,
        MemberValidationCacheStorage, MessageStorage, OutboundIntentStorage, StorageError,
        StorageProvider,
    };
    use cgka_traits::types::{EpochId, MemberId};
    use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;

    #[test]
    fn replay_fingerprint_ignores_foreign_work_writes_but_tracks_secret_state() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state.sqlite");
        let key = crate::SqlCipherKey::new("replay fingerprint fixture").unwrap();
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let writer = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let group = sample_group(gid(1), 1, 1);
        store.put_group(&group).unwrap();
        let mls_id = openmls::group::GroupId::from_slice(group.id.as_slice());
        store
            .mls_storage()
            .write_group_state(&mls_id, &TestGroupState(vec![1]))
            .unwrap();
        store
            .create_group_state_snapshot(&group.id, "anchor")
            .unwrap();
        let fingerprint = store.group_replay_state_fingerprint(&group.id).unwrap();
        let generation = store.mls_write_generation();
        writer
            .put_message(&sample_message(mid(1), group.id.clone(), 1))
            .unwrap();
        writer
            .put_queued_outbound_intent(&sample_queued_intent(mid(2), group.id.clone()))
            .unwrap();
        assert_eq!(generation, store.mls_write_generation());
        assert!(fingerprint == store.group_replay_state_fingerprint(&group.id).unwrap());
        // An unrelated group's protocol write moves the database-wide
        // generation while leaving this group's replay fingerprint unchanged.
        writer.put_group(&sample_group(gid(2), 1, 1)).unwrap();
        assert_ne!(generation, store.mls_write_generation());
        assert!(fingerprint == store.group_replay_state_fingerprint(&group.id).unwrap());
        writer
            .mls_storage()
            .write_group_state(&mls_id, &TestGroupState(vec![2]))
            .unwrap();
        assert!(fingerprint != store.group_replay_state_fingerprint(&group.id).unwrap());
        store
            .rollback_group_state_to_snapshot(&group.id, "anchor")
            .unwrap();
        assert!(fingerprint == store.group_replay_state_fingerprint(&group.id).unwrap());
        let generation = store.mls_write_generation();
        store
            .with_transaction(|store| {
                assert!(fingerprint == store.group_replay_state_fingerprint(&group.id)?);
                Ok::<(), StorageError>(())
            })
            .unwrap();
        assert_eq!(
            generation,
            store.mls_write_generation(),
            "fingerprinting must be read-only"
        );
    }

    #[test]
    fn replay_fingerprint_tracks_retained_snapshot_and_checkpoint_contents() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 1, 1);
        store.put_group(&group).unwrap();
        let before_capture = store.past_peel_context_generation();
        store
            .create_group_state_snapshot(&group.id, "anchor")
            .unwrap();
        let captured = store.past_peel_context_generation();
        assert!(captured.is_some());
        assert_ne!(before_capture, captured);
        store
            .create_group_state_snapshot(&group.id, "anchor")
            .unwrap();
        let replaced = store.past_peel_context_generation();
        assert_ne!(
            captured, replaced,
            "same-name replacement invalidates peel contexts"
        );
        store.release_group_snapshot(&group.id, "anchor").unwrap();
        assert_ne!(replaced, store.past_peel_context_generation());
        store
            .create_group_state_snapshot(&group.id, "anchor")
            .unwrap();
        let checkpoint = GroupStateCheckpointRef {
            id: "own-commit".into(),
            resulting_epoch: EpochId(1),
        };
        store
            .create_group_state_checkpoint(&group.id, &checkpoint)
            .unwrap();
        let baseline = store.group_replay_state_fingerprint(&group.id).unwrap();
        store
            .lock()
            .unwrap()
            .execute("UPDATE cgka_group_snapshots SET snapshot = x'01'", [])
            .unwrap();
        let changed_anchor = store.group_replay_state_fingerprint(&group.id).unwrap();
        assert!(
            baseline != changed_anchor,
            "same snapshot name must not hide replacement bytes"
        );
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE cgka_group_state_checkpoints SET resulting_epoch = 2",
                [],
            )
            .unwrap();
        let changed_epoch = store.group_replay_state_fingerprint(&group.id).unwrap();
        assert!(changed_anchor != changed_epoch);
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE cgka_group_state_checkpoints SET checkpoint = x'02'",
                [],
            )
            .unwrap();
        assert!(changed_epoch != store.group_replay_state_fingerprint(&group.id).unwrap());
    }

    #[test]
    fn replay_fingerprint_reads_one_consistent_cross_connection_snapshot() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state.sqlite");
        let key = crate::SqlCipherKey::new("replay fingerprint atomic fixture").unwrap();
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let writer = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let group_id = gid(1);
        let set_state = |storage: &SqliteAccountStorage, value: u8| {
            storage
                .with_transaction(|storage| {
                    let mut group = sample_group(gid(1), 1, 1);
                    group.name = value.to_string();
                    storage.put_group(&group)?;
                    storage
                        .mls_storage()
                        .write_group_state(
                            &openmls::group::GroupId::from_slice(group.id.as_slice()),
                            &TestGroupState(vec![value]),
                        )
                        .unwrap();
                    storage.create_group_state_snapshot(&group.id, "anchor")?;
                    Ok::<(), StorageError>(())
                })
                .unwrap();
        };
        set_state(&writer, 0);
        let a = store.group_replay_state_fingerprint(&group_id).unwrap();
        set_state(&writer, 1);
        let b = store.group_replay_state_fingerprint(&group_id).unwrap();
        assert!(a != b);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for i in 0..100 {
                    set_state(&writer, i % 2);
                }
            });
            for _ in 0..200 {
                let observed = store.group_replay_state_fingerprint(&group_id).unwrap();
                assert!(
                    observed == a || observed == b,
                    "fingerprint mixed two committed states"
                );
            }
        });
    }

    #[test]
    fn snapshot_rollback_restores_group_messages_queue_and_openmls_group_state() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g0 = sample_group(gid(1), 0, 1);
        let other = sample_group(gid(2), 0, 0);
        store.put_group(&g0).unwrap();
        store.put_group(&other).unwrap();
        assert_eq!(store.validated_tree_marker(&g0.id).unwrap(), None);
        store.put_convergence_policy(&g0.id, b"policy-v1").unwrap();
        store
            .put_convergence_policy(&other.id, b"other-policy")
            .unwrap();
        store
            .put_validated_tree_marker(&g0.id, b"marker-v1")
            .unwrap();
        store
            .put_validated_tree_marker(&other.id, b"other-marker")
            .unwrap();
        store
            .put_message(&sample_message(mid(1), g0.id.clone(), 0))
            .unwrap();
        store
            .put_queued_outbound_intent(&sample_queued_intent(mid(10), g0.id.clone()))
            .unwrap();
        let mls_group_id = openmls::group::GroupId::from_slice(g0.id.as_slice());
        store
            .mls_storage()
            .write_group_state(&mls_group_id, &TestGroupState(b"epoch-0".to_vec()))
            .unwrap();

        store.create_group_snapshot(&g0.id, "pre-commit").unwrap();

        let g1 = sample_group(gid(1), 1, 2);
        store.put_group(&g1).unwrap();
        store
            .put_message(&sample_message(mid(2), g0.id.clone(), 1))
            .unwrap();
        for message_id in [mid(1), mid(2)] {
            store
                .put_pending_application_event(&GroupEvent::MessageReceived {
                    authority: None,
                    group_id: g0.id.clone(),
                    message_id,
                    sender: MemberId::new(vec![7; 32]),
                    sender_leaf_index: None,
                    epoch: EpochId(0),
                    payload: b"authenticated chat".to_vec(),
                    retention: None,
                    encrypted_media_secret: None,
                })
                .unwrap();
        }
        store.delete_queued_outbound_intent(&mid(10)).unwrap();
        store
            .mls_storage()
            .write_group_state(&mls_group_id, &TestGroupState(b"epoch-1".to_vec()))
            .unwrap();
        store.put_convergence_policy(&g0.id, b"policy-v2").unwrap();
        store
            .put_validated_tree_marker(&g0.id, b"marker-v2")
            .unwrap();

        store
            .rollback_group_to_snapshot(&g0.id, "pre-commit")
            .unwrap();

        assert_eq!(store.get_group(&g0.id).unwrap(), g0);
        let msgs = store.list_messages(&g0.id, EpochId(0)).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].id, mid(1));
        let pending = store.list_pending_application_events().unwrap();
        assert_eq!(pending.len(), 1);
        assert!(matches!(
            &pending[0],
            GroupEvent::MessageReceived { message_id, .. } if *message_id == mid(1)
        ));
        let queued = store.list_queued_outbound_intents(&g0.id).unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].id, mid(10));
        let state: Option<TestGroupState> = store.mls_storage().group_state(&mls_group_id).unwrap();
        assert_eq!(state, Some(TestGroupState(b"epoch-0".to_vec())));
        // Convergence policy and the validated-tree marker are per group and
        // ride in the snapshot; the other group's rows are left alone.
        assert_eq!(
            store.convergence_policy(&g0.id).unwrap(),
            Some(b"policy-v1".to_vec())
        );
        assert_eq!(
            store.validated_tree_marker(&g0.id).unwrap(),
            Some(b"marker-v1".to_vec())
        );
        assert_eq!(
            store.convergence_policy(&other.id).unwrap(),
            Some(b"other-policy".to_vec())
        );
        assert_eq!(
            store.validated_tree_marker(&other.id).unwrap(),
            Some(b"other-marker".to_vec())
        );
    }

    #[test]
    fn new_snapshots_are_versioned_binary_and_unknown_versions_fail_closed() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 0, 1);
        store.put_group(&group).unwrap();
        let mut message = sample_message(mid(1), group.id.clone(), 0);
        message.payload = vec![0xA5; 16_727];
        store.put_message(&message).unwrap();
        store.create_group_snapshot(&group.id, "v2").unwrap();

        let mut blob: Vec<u8> = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT snapshot FROM cgka_group_snapshots
                 WHERE group_id = ?1 AND name = 'v2'",
                rusqlite::params![group.id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(blob.starts_with(b"MDKS\0\x03"));
        assert!(
            blob.len() < 20_000,
            "raw message bytes must not expand back into a JSON number array: {}",
            blob.len()
        );

        blob[4..6].copy_from_slice(&4_u16.to_be_bytes());
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE cgka_group_snapshots SET snapshot = ?1
                 WHERE group_id = ?2 AND name = 'v2'",
                rusqlite::params![blob, group.id.as_slice()],
            )
            .unwrap();
        let error = store
            .rollback_group_to_snapshot(&group.id, "v2")
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unsupported group snapshot version 4")
        );
        assert_eq!(store.get_group(&group.id).unwrap(), group);
        assert_eq!(store.get_message(&message.id).unwrap(), message);
    }

    // Engine construction runs this listing on every account open, so its
    // cost must not grow with snapshot bodies: it finds each group's matching
    // names in one scan of the key index.
    #[test]
    fn listing_snapshots_by_prefix_finds_every_group_from_the_key_index() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        for n in 1..=3 {
            store.put_group(&sample_group(gid(n), 0, 1)).unwrap();
        }
        for (group, name) in [
            (gid(1), "guard-a"),
            (gid(1), "anchor-0"),
            (gid(3), "other-b"),
            (gid(3), "anchor-0"),
        ] {
            store.create_group_state_snapshot(&group, name).unwrap();
        }

        let mut found = store
            .list_snapshots_with_prefixes(&["guard-", "other-"])
            .unwrap();
        found.sort_by(|a, b| (a.0.as_slice(), &a.1).cmp(&(b.0.as_slice(), &b.1)));
        assert_eq!(
            found,
            vec![
                (gid(1), "guard-a".to_string()),
                (gid(3), "other-b".to_string())
            ]
        );
        assert!(store.list_snapshots_with_prefixes(&[]).unwrap().is_empty());

        let plan: String = store
            .lock()
            .unwrap()
            .query_row(
                &format!("EXPLAIN QUERY PLAN {}", super::lifecycle::SNAPSHOT_KEYS),
                [],
                |row| row.get(3),
            )
            .unwrap();
        assert!(plan.contains("USING COVERING INDEX"), "{plan}");
    }

    #[test]
    fn state_scoped_snapshot_rolls_back_group_state_without_touching_messages_or_queue() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g0 = sample_group(gid(1), 0, 1);
        store.put_group(&g0).unwrap();
        store
            .put_message(&sample_message(mid(1), g0.id.clone(), 0))
            .unwrap();
        store
            .put_queued_outbound_intent(&sample_queued_intent(mid(10), g0.id.clone()))
            .unwrap();
        let mls_group_id = openmls::group::GroupId::from_slice(g0.id.as_slice());
        store
            .mls_storage()
            .write_group_state(&mls_group_id, &TestGroupState(b"epoch-0".to_vec()))
            .unwrap();

        store
            .create_group_state_snapshot(&g0.id, "retained-anchor")
            .unwrap();

        let g1 = sample_group(gid(1), 1, 2);
        store.put_group(&g1).unwrap();
        store
            .put_message(&sample_message(mid(2), g0.id.clone(), 1))
            .unwrap();
        store.delete_queued_outbound_intent(&mid(10)).unwrap();
        let live_queued = sample_queued_intent(mid(11), g0.id.clone());
        store.put_queued_outbound_intent(&live_queued).unwrap();
        store
            .mls_storage()
            .write_group_state(&mls_group_id, &TestGroupState(b"epoch-1".to_vec()))
            .unwrap();

        store
            .rollback_group_to_snapshot(&g0.id, "retained-anchor")
            .unwrap();

        // Canonical state rewinds to capture time...
        assert_eq!(store.get_group(&g0.id).unwrap(), g0);
        let state: Option<TestGroupState> = store.mls_storage().group_state(&mls_group_id).unwrap();
        assert_eq!(state, Some(TestGroupState(b"epoch-0".to_vec())));
        // ...while the live message ledger and outbound queue are untouched.
        let ids: Vec<_> = store
            .list_messages(&g0.id, EpochId(0))
            .unwrap()
            .into_iter()
            .map(|m| m.id)
            .collect();
        assert_eq!(ids, vec![mid(1), mid(2)]);
        assert_eq!(
            store.list_queued_outbound_intents(&g0.id).unwrap(),
            vec![live_queued]
        );
    }

    #[test]
    fn group_state_rollback_ignores_work_rows_captured_by_a_full_snapshot() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g0 = sample_group(gid(1), 0, 1);
        let original_message = sample_message(mid(1), g0.id.clone(), 0);
        let original_queued = sample_queued_intent(mid(10), g0.id.clone());
        store.put_group(&g0).unwrap();
        store.put_message(&original_message).unwrap();
        store.put_queued_outbound_intent(&original_queued).unwrap();
        store
            .create_group_snapshot(&g0.id, "legacy-full-anchor")
            .unwrap();

        let g1 = sample_group(gid(1), 1, 2);
        let live_message = sample_message(mid(2), g0.id.clone(), 1);
        let live_queued = sample_queued_intent(mid(11), g0.id.clone());
        store.put_group(&g1).unwrap();
        store.put_message(&live_message).unwrap();
        store
            .delete_queued_outbound_intent(&original_queued.id)
            .unwrap();
        store.put_queued_outbound_intent(&live_queued).unwrap();

        store
            .rollback_group_state_to_snapshot(&g0.id, "legacy-full-anchor")
            .unwrap();

        assert_eq!(store.get_group(&g0.id).unwrap(), g0);
        assert_eq!(
            store.list_messages(&g0.id, EpochId(0)).unwrap(),
            vec![original_message, live_message]
        );
        assert_eq!(
            store.list_queued_outbound_intents(&g0.id).unwrap(),
            vec![live_queued]
        );
    }

    /// mdk#2330: a historical apply rewinds to its retained anchor with
    /// `rollback_group_state_keeping_live_records`. SQLite restores canonical
    /// state only, from a state-scoped or a legacy full anchor, so the rewind's
    /// work does not grow with the live ledger, pending outputs or queue.
    #[test]
    fn rewind_keeping_live_records_does_not_grow_with_history() {
        use crate::base::query_work_test_support::{QUERY_MEASUREMENT, measure};
        use cgka_traits::types::MessageId;

        let _measurement = QUERY_MEASUREMENT.lock().unwrap();
        let anchors = ["state-scoped-anchor", "legacy-full-anchor"];
        let mut steps_by_anchor = [None, None];
        for history in [256u32, 4_096] {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let g0 = sample_group(gid(1), 0, 1);
            let mls_group_id = openmls::group::GroupId::from_slice(g0.id.as_slice());
            store.put_group(&g0).unwrap();
            store
                .put_message(&sample_message(mid(1), g0.id.clone(), 0))
                .unwrap();
            store
                .put_queued_outbound_intent(&sample_queued_intent(mid(10), g0.id.clone()))
                .unwrap();
            store
                .mls_storage()
                .write_group_state(&mls_group_id, &TestGroupState(b"epoch-0".to_vec()))
                .unwrap();
            store
                .create_group_state_snapshot(&g0.id, anchors[0])
                .unwrap();
            store.create_group_snapshot(&g0.id, anchors[1]).unwrap();

            store.put_group(&sample_group(gid(1), 1, 2)).unwrap();
            store
                .mls_storage()
                .write_group_state(&mls_group_id, &TestGroupState(b"epoch-1".to_vec()))
                .unwrap();
            for n in 0..history {
                let message =
                    sample_message(MessageId::new(n.to_be_bytes().to_vec()), g0.id.clone(), 1);
                store.put_message(&message).unwrap();
                store
                    .put_pending_application_event(&GroupEvent::MessageReceived {
                        authority: None,
                        group_id: g0.id.clone(),
                        message_id: message.id,
                        sender: MemberId::new(vec![7; 32]),
                        sender_leaf_index: None,
                        epoch: EpochId(1),
                        payload: b"authenticated chat".to_vec(),
                        retention: None,
                        encrypted_media_secret: None,
                    })
                    .unwrap();
            }
            store.delete_queued_outbound_intent(&mid(10)).unwrap();
            store
                .put_queued_outbound_intent(&sample_queued_intent(mid(11), g0.id.clone()))
                .unwrap();
            let messages = store.list_messages(&g0.id, EpochId(0)).unwrap();
            let pending = store.list_pending_application_events().unwrap();
            let queued = store.list_queued_outbound_intents(&g0.id).unwrap();

            for (anchor, previous) in anchors.into_iter().zip(&mut steps_by_anchor) {
                let ((), steps) = measure(&store, || {
                    store
                        .rollback_group_state_keeping_live_records(&g0.id, anchor)
                        .unwrap()
                });
                assert_eq!(store.get_group(&g0.id).unwrap(), g0, "{anchor}");
                let state: Option<TestGroupState> =
                    store.mls_storage().group_state(&mls_group_id).unwrap();
                assert_eq!(state, Some(TestGroupState(b"epoch-0".to_vec())));
                assert_eq!(store.list_messages(&g0.id, EpochId(0)).unwrap(), messages);
                assert_eq!(store.list_pending_application_events().unwrap(), pending);
                assert_eq!(store.list_queued_outbound_intents(&g0.id).unwrap(), queued);
                if let Some(previous) = previous.replace(steps) {
                    assert_eq!(
                        steps, previous,
                        "{anchor}: rewind VM work must not grow with history"
                    );
                }
            }
        }
    }

    #[test]
    fn legacy_full_snapshot_blob_with_plain_array_fields_still_restores() {
        // Blobs written before state-scoped snapshots serialized `messages`
        // and `queued_outbound` as plain JSON arrays (the fields were `Vec`,
        // not `Option<Vec>`). Serde decodes those arrays as `Some(..)`, so a
        // pre-change anchor keeps its capture-time restore semantics. This
        // builds such a blob from scratch — no `Option` involved — and locks
        // that compatibility in.
        let store = SqliteAccountStorage::in_memory().unwrap();
        let anchor_group = sample_group(gid(1), 0, 1);
        let anchor_message = sample_message(mid(1), anchor_group.id.clone(), 0);
        store.put_group(&anchor_group).unwrap();

        let legacy_blob = serde_json::to_vec(&serde_json::json!({
            "group": serde_json::to_value(&anchor_group).unwrap(),
            "messages": [{
                "insert_order": 1,
                "record": serde_json::to_value(&anchor_message).unwrap(),
            }],
            "queued_outbound": [],
            "member_caps": [retired_member_caps_row()],
            "convergence_policy": null,
            "validated_tree_marker": null,
            "openmls_values": [],
        }))
        .unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_group_snapshots (group_id, name, snapshot)
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    anchor_group.id.as_slice(),
                    "legacy-full",
                    legacy_blob.as_slice()
                ],
            )
            .unwrap();

        let live_group = sample_group(gid(1), 1, 2);
        store.put_group(&live_group).unwrap();
        store
            .put_message(&sample_message(mid(2), live_group.id.clone(), 1))
            .unwrap();

        store
            .rollback_group_to_snapshot(&live_group.id, "legacy-full")
            .unwrap();

        // Full-image semantics preserved: the legacy blob's ledger replaces
        // the live rows, exactly as before the Option change.
        assert_eq!(store.get_group(&anchor_group.id).unwrap(), anchor_group);
        assert_eq!(
            store.list_messages(&anchor_group.id, EpochId(0)).unwrap(),
            vec![anchor_message]
        );
        assert!(
            store
                .list_queued_outbound_intents(&anchor_group.id)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn group_state_checkpoint_restores_canonical_state_without_rewinding_live_work() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g1 = sample_group(gid(1), 1, 1);
        store.put_group(&g1).unwrap();
        let mls_group_id = openmls::group::GroupId::from_slice(g1.id.as_slice());
        store
            .mls_storage()
            .write_group_state(&mls_group_id, &TestGroupState(b"branch-a".to_vec()))
            .unwrap();
        store
            .put_validated_tree_marker(&g1.id, b"branch-a-marker")
            .unwrap();
        let checkpoint = GroupStateCheckpointRef {
            id: "own-commit-a".into(),
            resulting_epoch: EpochId(1),
        };
        store
            .create_group_state_checkpoint(&g1.id, &checkpoint)
            .unwrap();
        let checkpoint_blob: Vec<u8> = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT checkpoint FROM cgka_group_state_checkpoints
                 WHERE group_id = ?1 AND checkpoint_id = ?2",
                rusqlite::params![g1.id.as_slice(), checkpoint.id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(checkpoint_blob.starts_with(b"MDKS\0\x03"));
        // Exact retry is idempotent.
        store
            .create_group_state_checkpoint(&g1.id, &checkpoint)
            .unwrap();

        let g2 = sample_group(gid(1), 2, 2);
        store.put_group(&g2).unwrap();
        let live_message = sample_message(mid(2), g2.id.clone(), 2);
        let live_queue = sample_queued_intent(mid(10), g2.id.clone());
        store.put_message(&live_message).unwrap();
        store.put_queued_outbound_intent(&live_queue).unwrap();
        store
            .mls_storage()
            .write_group_state(&mls_group_id, &TestGroupState(b"branch-b".to_vec()))
            .unwrap();
        store
            .put_validated_tree_marker(&g2.id, b"branch-b-marker")
            .unwrap();

        store
            .restore_group_state_checkpoint(&g2.id, &checkpoint.id)
            .unwrap();

        assert_eq!(store.get_group(&g1.id).unwrap(), g1);
        let state: Option<TestGroupState> = store.mls_storage().group_state(&mls_group_id).unwrap();
        assert_eq!(state, Some(TestGroupState(b"branch-a".to_vec())));
        assert_eq!(
            store.validated_tree_marker(&g1.id).unwrap(),
            Some(b"branch-a-marker".to_vec())
        );
        assert_eq!(
            store.list_messages(&g1.id, EpochId(0)).unwrap(),
            vec![live_message]
        );
        assert_eq!(
            store.list_queued_outbound_intents(&g1.id).unwrap(),
            vec![live_queue]
        );
    }

    #[test]
    fn group_state_checkpoint_id_is_immutable() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g1 = sample_group(gid(1), 1, 1);
        store.put_group(&g1).unwrap();
        let checkpoint = GroupStateCheckpointRef {
            id: "own-commit-a".into(),
            resulting_epoch: EpochId(1),
        };
        store
            .create_group_state_checkpoint(&g1.id, &checkpoint)
            .unwrap();

        let g2 = sample_group(gid(1), 2, 2);
        store.put_group(&g2).unwrap();
        assert!(matches!(
            store.create_group_state_checkpoint(&g2.id, &checkpoint),
            Err(StorageError::AlreadyExists)
        ));
        assert_eq!(
            store.list_group_state_checkpoints(&g2.id).unwrap(),
            vec![checkpoint]
        );
    }

    /// A row of the retired member-capability cache, as blobs written before
    /// its removal carry it.
    fn retired_member_caps_row() -> serde_json::Value {
        serde_json::json!({
            "member_id": [7, 7, 7, 7],
            "capabilities": {"proposals": [10], "extensions": [], "app_components": {"ids": []}},
        })
    }

    fn legacy_json_checkpoint(group: &cgka_traits::group::Group) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "group": serde_json::to_value(group).unwrap(),
            "member_caps": [retired_member_caps_row()],
            "validated_tree_marker": null,
            "openmls_values": [],
        }))
        .unwrap()
    }

    #[test]
    fn legacy_json_group_state_checkpoint_remains_restorable() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let anchor = sample_group(gid(1), 1, 1);
        store.put_group(&anchor).unwrap();
        let legacy = legacy_json_checkpoint(&anchor);
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_group_state_checkpoints
                    (group_id, checkpoint_id, resulting_epoch, checkpoint)
                 VALUES (?1, 'legacy-json', 1, ?2)",
                rusqlite::params![anchor.id.as_slice(), legacy],
            )
            .unwrap();

        store
            .put_group(&sample_group(anchor.id.clone(), 2, 2))
            .unwrap();
        store
            .restore_group_state_checkpoint(&anchor.id, "legacy-json")
            .unwrap();

        assert_eq!(store.get_group(&anchor.id).unwrap(), anchor);
    }

    #[test]
    fn identical_legacy_json_group_state_checkpoint_retry_is_idempotent() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let anchor = sample_group(gid(1), 1, 1);
        store.put_group(&anchor).unwrap();
        let legacy = legacy_json_checkpoint(&anchor);
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_group_state_checkpoints
                    (group_id, checkpoint_id, resulting_epoch, checkpoint)
                 VALUES (?1, 'legacy-json', 1, ?2)",
                rusqlite::params![anchor.id.as_slice(), legacy],
            )
            .unwrap();

        store
            .create_group_state_checkpoint(
                &anchor.id,
                &GroupStateCheckpointRef {
                    id: "legacy-json".into(),
                    resulting_epoch: EpochId(1),
                },
            )
            .expect("logical equality must be format-independent");
    }

    #[test]
    fn releasing_missing_group_state_checkpoint_reports_snapshot_missing() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 1, 1);
        store.put_group(&group).unwrap();
        let checkpoint = GroupStateCheckpointRef {
            id: "own-commit-a".into(),
            resulting_epoch: EpochId(1),
        };
        store
            .create_group_state_checkpoint(&group.id, &checkpoint)
            .unwrap();

        store
            .release_group_state_checkpoint(&group.id, &checkpoint.id)
            .unwrap();
        assert!(matches!(
            store.release_group_state_checkpoint(&group.id, &checkpoint.id),
            Err(StorageError::SnapshotMissing(id)) if id == checkpoint.id
        ));
    }

    #[test]
    fn snapshot_rollback_joins_outer_transaction() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let anchor_group = sample_group(gid(1), 0, 1);
        let anchor_message = sample_message(mid(1), anchor_group.id.clone(), 0);
        let anchor_queued = sample_queued_intent(mid(10), anchor_group.id.clone());
        store.put_group(&anchor_group).unwrap();
        store.put_message(&anchor_message).unwrap();
        store.put_queued_outbound_intent(&anchor_queued).unwrap();
        store
            .create_group_snapshot(&anchor_group.id, "historical-anchor")
            .unwrap();

        let live_group = sample_group(gid(1), 1, 2);
        let live_message = sample_message(mid(2), live_group.id.clone(), 1);
        let live_queued = sample_queued_intent(mid(11), live_group.id.clone());
        store.put_group(&live_group).unwrap();
        store.put_message(&live_message).unwrap();
        store.put_queued_outbound_intent(&live_queued).unwrap();

        let result: cgka_traits::storage::StorageResult<()> = store.with_transaction(|storage| {
            storage.rollback_group_to_snapshot(&live_group.id, "historical-anchor")?;
            // Simulate restoring only part of the live record set before a
            // process/error boundary interrupts the operation.
            storage.put_message(&live_message)?;
            Err(cgka_traits::storage::StorageError::Backend(
                "injected after partial live restore".into(),
            ))
        });
        // Only the injected error proves the rollback ran inside the
        // transaction: a nested-transaction failure is also `Backend`.
        assert!(
            matches!(
                &result,
                Err(StorageError::Backend(message)) if message == "injected after partial live restore"
            ),
            "{result:?}"
        );

        assert_eq!(store.get_group(&live_group.id).unwrap(), live_group);
        assert_eq!(
            store.list_messages(&live_group.id, EpochId(0)).unwrap(),
            vec![anchor_message, live_message]
        );
        assert_eq!(
            store.list_queued_outbound_intents(&live_group.id).unwrap(),
            vec![anchor_queued, live_queued]
        );
    }

    #[test]
    fn malformed_snapshot_is_rejected_before_restore_mutates_live_state() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let live_group = sample_group(gid(1), 1, 2);
        store.put_group(&live_group).unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_group_snapshots (group_id, name, snapshot)
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    live_group.id.as_slice(),
                    "malformed",
                    b"{\"openmls_values\":[[1,2,3]".as_slice()
                ],
            )
            .unwrap();

        let error = store
            .rollback_group_to_snapshot(&live_group.id, "malformed")
            .unwrap_err();

        assert!(matches!(error, StorageError::Serialization(_)));
        assert_eq!(store.get_group(&live_group.id).unwrap(), live_group);
    }

    #[test]
    fn snapshot_create_joins_outer_transaction() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 0, 1);
        store.put_group(&group).unwrap();

        let result: cgka_traits::storage::StorageResult<()> = store.with_transaction(|storage| {
            storage.create_group_snapshot(&group.id, "nested")?;
            Err(StorageError::Backend("force rollback".to_owned()))
        });

        assert!(matches!(
            result,
            Err(StorageError::Backend(message)) if message == "force rollback"
        ));
        assert!(store.list_group_snapshots(&group.id).unwrap().is_empty());
    }

    #[test]
    fn snapshot_create_and_rollback_retry_writer_contention() {
        use crate::protocol::storage::write_contention::{Release, SharedDatabase};

        let db = SharedDatabase::new();
        let store = db.open();
        let original = sample_group(gid(1), 0, 1);
        store.put_group(&original).unwrap();

        let blocker = db.hold_write_lock(Release::AfterAFailedAttempt, |_| {});
        store
            .create_group_snapshot(&original.id, "contended")
            .expect("snapshot capture retries after transient contention");
        blocker.join();

        let changed = sample_group(gid(1), 1, 1);
        store.put_group(&changed).unwrap();
        let blocker = db.hold_write_lock(Release::AfterAFailedAttempt, |_| {});
        store
            .rollback_group_to_snapshot(&original.id, "contended")
            .expect("snapshot rollback retries after transient contention");
        blocker.join();
        assert_eq!(store.get_group(&original.id).unwrap(), original);
    }

    #[test]
    fn snapshot_listing_and_release_are_group_scoped() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g1 = sample_group(gid(1), 0, 0);
        let g2 = sample_group(gid(2), 0, 0);
        store.put_group(&g1).unwrap();
        store.put_group(&g2).unwrap();

        store.create_group_snapshot(&g1.id, "z-after").unwrap();
        store.create_group_snapshot(&g2.id, "other-group").unwrap();
        store.create_group_snapshot(&g1.id, "a-before").unwrap();
        assert_eq!(
            store.list_group_snapshots(&g1.id).unwrap(),
            vec!["a-before".to_string(), "z-after".to_string()]
        );

        store.release_group_snapshot(&g1.id, "a-before").unwrap();
        assert_eq!(
            store.list_group_snapshots(&g1.id).unwrap(),
            vec!["z-after".to_string()]
        );
        assert!(matches!(
            store.rollback_group_to_snapshot(&g1.id, "a-before"),
            Err(StorageError::SnapshotMissing(_))
        ));
        assert!(matches!(
            store.release_group_snapshot(&g1.id, "a-before"),
            Err(StorageError::SnapshotMissing(name)) if name == "a-before"
        ));
    }

    #[cfg(feature = "test-conformance-replay")]
    #[test]
    fn conformance_replay_snapshot_round_trips_into_a_fresh_database() {
        use cgka_traits::convergence_pass::{
            ConvergenceCutoffCause, ConvergencePassMember, ConvergencePassMemberRole,
            ConvergencePassPhase, DurableConvergencePass,
        };
        use cgka_traits::storage::ConvergencePassStorage;

        let source = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 3, 2);
        source.put_group(&group).unwrap();
        source
            .put_message(&sample_message(mid(7), group.id.clone(), 3))
            .unwrap();
        let mls_group_id = openmls::group::GroupId::from_slice(group.id.as_slice());
        source
            .mls_storage()
            .write_group_state(&mls_group_id, &TestGroupState(b"captured-state".to_vec()))
            .unwrap();
        let pass = DurableConvergencePass {
            group_id: group.id.clone(),
            generation: 9,
            phase: ConvergencePassPhase::Frozen,
            base_epoch: EpochId(3),
            clock_instance_id: 42,
            opened_monotonic_ms: 100,
            quiescence_deadline_monotonic_ms: 1_100,
            absolute_deadline_monotonic_ms: 5_100,
            opened_wall_ms: 200,
            quiescence_deadline_wall_ms: 1_200,
            absolute_deadline_wall_ms: 5_200,
            members: vec![ConvergencePassMember {
                message_id: mid(7),
                payload_digest: [8; 32],
                role: ConvergencePassMemberRole::CommitEdge,
                source_epoch: 3,
            }],
            frozen_at_wall_ms: Some(1_200),
            cutoff_cause: Some(ConvergenceCutoffCause::Quiescence),
            fairness_slot_available: false,
            retry: None,
        };
        source.put_convergence_pass(&pass).unwrap();

        let snapshot = source
            .export_conformance_replay_snapshot(&group.id)
            .unwrap();
        let restored = SqliteAccountStorage::in_memory().unwrap();
        restored
            .import_conformance_replay_snapshot(&group.id, &snapshot)
            .unwrap();

        assert_eq!(restored.get_group(&group.id).unwrap(), group);
        assert_eq!(
            restored
                .list_messages(&group.id, cgka_traits::types::EpochId(0))
                .unwrap(),
            source
                .list_messages(&group.id, cgka_traits::types::EpochId(0))
                .unwrap()
        );
        let state: Option<TestGroupState> =
            restored.mls_storage().group_state(&mls_group_id).unwrap();
        assert_eq!(state, Some(TestGroupState(b"captured-state".to_vec())));
        assert_eq!(restored.convergence_pass(&group.id).unwrap(), Some(pass));

        assert!(matches!(
            restored.import_conformance_replay_snapshot(&gid(2), &snapshot),
            Err(StorageError::Serialization(message))
                if message == "conformance replay snapshot group id mismatch"
        ));
    }

    #[test]
    fn create_group_state_snapshot_skips_disk_write_when_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snapshot-dedup.sqlite3");
        let key = crate::SqlCipherKey::new("snapshot-dedup-key").unwrap();
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let group = sample_group(gid(1), 2, 1);
        store.put_group(&group).unwrap();
        let mls_id = openmls::group::GroupId::from_slice(group.id.as_slice());
        store
            .mls_storage()
            .write_group_state(&mls_id, &TestGroupState(vec![1, 2, 3]))
            .unwrap();

        let observer = rusqlite::Connection::open(&path).unwrap();
        crate::open_hardened_sqlcipher(&observer, &key, crate::SqlCipherHardening::live_cache())
            .unwrap();
        observer
            .execute_batch(
                "CREATE TABLE _snap_writes (op TEXT NOT NULL, name TEXT NOT NULL);
                 CREATE TRIGGER _snap_ins AFTER INSERT ON cgka_group_snapshots
                 BEGIN INSERT INTO _snap_writes(op, name) VALUES ('INSERT', NEW.name); END;
                 CREATE TRIGGER _snap_upd AFTER UPDATE ON cgka_group_snapshots
                 BEGIN INSERT INTO _snap_writes(op, name) VALUES ('UPDATE', NEW.name); END;",
            )
            .unwrap();
        let drain_writes = || -> Vec<(String, String)> {
            let mut stmt = observer
                .prepare("SELECT op, name FROM _snap_writes")
                .unwrap();
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            observer.execute("DELETE FROM _snap_writes", []).unwrap();
            rows
        };
        let data_version = || -> i64 {
            observer
                .query_row("PRAGMA data_version", [], |row| row.get(0))
                .unwrap()
        };

        // 1. First capture writes the row once.
        store
            .create_group_state_snapshot(&group.id, "openmls-retained-anchor-2")
            .unwrap();
        assert_eq!(
            drain_writes(),
            vec![("INSERT".into(), "openmls-retained-anchor-2".into())]
        );

        // 2. Identical state skips INSERT OR REPLACE completely (0 SQLite commits).
        let ver_before = data_version();
        store
            .create_group_state_snapshot(&group.id, "openmls-retained-anchor-2")
            .unwrap();
        assert_eq!(
            data_version(),
            ver_before,
            "byte-identical snapshot must not commit a write transaction"
        );
        assert!(
            drain_writes().is_empty(),
            "byte-identical snapshot must not fire INSERT/UPDATE on cgka_group_snapshots"
        );

        // 3. Any OpenMLS state change causes the snapshot to refresh.
        store
            .mls_storage()
            .write_group_state(&mls_id, &TestGroupState(vec![1, 2, 4]))
            .unwrap();
        store
            .create_group_state_snapshot(&group.id, "openmls-retained-anchor-2")
            .unwrap();
        assert_eq!(
            drain_writes(),
            vec![("INSERT".into(), "openmls-retained-anchor-2".into())]
        );
    }
}
