//! Real compared pairing, native Join, local Made cut and old membership
//! cleanup compose here. Native tag/branch and storage-only rollback contracts
//! remain in their cheaper owners; this owns App scheduling and reopen.
use super::*;
use crate::tests::device_group::history_delivery::{local_blossom, send_text, use_blossom};

fn drive_moves(device: &mut Device) -> impl std::future::Future<Output = ()> {
    boxed(move || async move {
        device
            .client
            .drive_device_group_moves(unix_now_seconds())
            .await
            .unwrap();
    })
}

fn stored_move(
    store: &storage_sqlite::SqliteAccountStorage,
    target: &GroupId,
) -> storage_sqlite::DeviceGroupMoveRecord {
    store
        .app_storage()
        .device_group_move(target)
        .unwrap()
        .unwrap()
}

fn assert_old_leaf_active(device: &Device, group: &GroupId) {
    assert!(
        device
            .client
            .runtime
            .canonical_group_membership(group)
            .unwrap()
            .local_leaf_active
    );
}

#[test]
fn a_move_keeps_old_trust_until_made_and_retries_its_atomic_cut_after_reopen() {
    run_composed_app_runtime_test("device-group-move", || async {
        let (
            relay,
            [
                mut original,
                mut moving,
                mut destination,
                mut destination_sibling,
            ],
        ) = alice_devices::<4>().await;
        // Only this real loopback media fixture needs the existing dev dial opt-in.
        moving.app.inner_mut().config.allow_loopback_blob_endpoints = true;
        original
            .app
            .inner_mut()
            .config
            .allow_loopback_blob_endpoints = true;
        // Construct each real HTTP transport with that existing configuration.
        moving = reopen(moving).await;
        original = reopen(original).await;
        // A real old-chat gap Add (not a founding sibling) owes D76 history.
        let chat = create_chat(&mut moving.client, "Keep this chat", &[]).await;
        let blossom = local_blossom();
        use_blossom(
            &mut moving.client,
            &chat,
            cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1,
            &blossom.url,
        )
        .await;
        let long = "x".repeat(15_000);
        for index in 0..=crate::history_delivery::MAX_INLINE_BUNDLES {
            send_text(&mut moving.client, &chat, &format!("{index}{long}")).await;
        }
        let received_chat = create_chat(&mut original.client, "Receive old history", &[]).await;
        use_blossom(
            &mut original.client,
            &received_chat,
            cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1,
            &blossom.url,
        )
        .await;
        let mut historical = Vec::new();
        for index in 0..=crate::history_delivery::MAX_INLINE_BUNDLES {
            historical.push(
                send_text(
                    &mut original.client,
                    &received_chat,
                    &format!("receive{index}{long}"),
                )
                .await,
            );
        }
        let old = link(&relay, &mut original, &mut moving, "Moving").await;
        // The moving device takes its linker's account seed, which it waits
        // for before it issues stock (mdk#4174).
        boxed(|| original.client.account_pq_seed_upkeep(&[])).await;
        boxed(|| deliver_new(&mut moving.client, &relay, &mut moving.cursor)).await;
        let target = link(
            &relay,
            &mut destination,
            &mut destination_sibling,
            "Destination sibling",
        )
        .await;
        assert_ne!(old, target);
        use cgka_traits::app_components::{RejectedSlotReasonV1, RejectedSlotV1};
        let collision_slot = destination_sibling.slot();
        let imported_slot = [91; 32];
        let destination_rejected_slot = [92; 32];
        let expired_slot = [93; 32];
        let removed_slot = [94; 32];
        let rejected_at = unix_now_seconds().saturating_sub(10);
        let not_me = |at| RejectedSlotV1 {
            reason: RejectedSlotReasonV1::NotMe,
            rejected_at: at,
            tag_signature_key: None,
        };
        let effects = moving
            .client
            .runtime
            .reject_device_slots(
                &old,
                &[],
                vec![
                    (imported_slot, not_me(rejected_at)),
                    (collision_slot, not_me(rejected_at)),
                    (destination_rejected_slot, not_me(rejected_at)),
                ],
                Default::default(),
            )
            .await
            .unwrap();
        moving
            .client
            .observe_drained_session_events(&effects)
            .await
            .unwrap();
        let effects = moving
            .client
            .runtime
            .record_removed_slot(
                &old,
                &[],
                expired_slot,
                RejectedSlotV1 {
                    reason: RejectedSlotReasonV1::Removed,
                    rejected_at: unix_now_seconds().saturating_sub(30 * 24 * 60 * 60),
                    tag_signature_key: None,
                },
                Default::default(),
            )
            .await
            .unwrap();
        moving
            .client
            .observe_drained_session_events(&effects)
            .await
            .unwrap();
        // A lone `removed` record keeps no key (marmot#521).
        let removed = |tag_signature_key| RejectedSlotV1 {
            reason: RejectedSlotReasonV1::Removed,
            rejected_at,
            tag_signature_key,
        };
        crate::tests::sign_ins::commit_roster(
            &mut moving.client,
            &old,
            vec![DeviceRosterOperationV1::SetRejectedSlot(
                removed_slot,
                removed(None),
            )],
        )
        .await;
        let destination_rejection = not_me(rejected_at.saturating_sub(1));
        let effects = destination
            .client
            .runtime
            .reject_device_slots(
                &target,
                &[],
                vec![(destination_rejected_slot, destination_rejection.clone())],
                Default::default(),
            )
            .await
            .unwrap();
        destination
            .client
            .observe_drained_session_events(&effects)
            .await
            .unwrap();
        deliver_new(&mut original.client, &relay, &mut original.cursor).await;
        deliver_new(
            &mut destination_sibling.client,
            &relay,
            &mut destination_sibling.cursor,
        )
        .await;
        assert_eq!(
            moving.roster(&old).rejected_slots[&imported_slot],
            not_me(rejected_at)
        );
        assert_eq!(
            destination.roster(&target).rejected_slots[&destination_rejected_slot],
            destination_rejection
        );
        let slot = moving.slot();
        let original_slot = original.slot();
        moving.client.sibling_key_package_upkeep(&[]).await;
        let issued = moving.client.runtime.issued_private_key_packages().unwrap();
        assert!(
            !issued.is_empty(),
            "actual old-namespace issued keys must participate in the Made rollback"
        );
        original.client.sibling_key_package_upkeep(&[]).await;
        deliver_new(&mut original.client, &relay, &mut original.cursor).await;
        deliver_new(&mut moving.client, &relay, &mut moving.cursor).await;
        for _ in 0..3 {
            moving.client.run_due_maintenance().await.unwrap();
            deliver_new(&mut original.client, &relay, &mut original.cursor).await;
            original.client.run_due_maintenance().await.unwrap();
            deliver_new(&mut moving.client, &relay, &mut moving.cursor).await;
        }
        assert!(
            original.client.state_group_record(&chat).is_some(),
            "actual sibling Welcome joined the ordinary chat"
        );
        let old_history = moving
            .client
            .prepare_history_upload()
            .unwrap()
            .expect("the real old-chat Add owes Blossom history");
        blossom
            .refuse_uploads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let old_history = old_history.run().await;
        blossom
            .refuse_uploads
            .store(false, std::sync::atomic::Ordering::SeqCst);
        // The opposite direction is a real D76 delivery too. Its prepared
        // receiver work must not survive the same source cut as the upload.
        assert!(
            moving.client.state_group_record(&received_chat).is_some(),
            "the authentic reverse-direction Welcome joined before preparing fetch work"
        );
        original.client.drive_history_deliveries().await;
        assert!(
            original
                .app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .unsent_history_deliveries()
                .unwrap()
                .iter()
                .any(
                    |owed| owed.group_id_hex == hex::encode(received_chat.as_slice())
                        && owed.receiver_slot_hex == hex::encode(slot)
                ),
            "the actual reverse Add owes history before Blossom runs"
        );
        original.client.drive_history_blobs().await;
        deliver_new(&mut moving.client, &relay, &mut moving.cursor).await;
        let old_fetch = moving
            .client
            .prepare_history_fetch()
            .unwrap()
            .expect("a real old-source Blossom delivery");
        assert!(!blossom.blobs.lock().unwrap().is_empty());
        blossom.blobs.lock().unwrap().clear(); // an actual server can forget its blob
        let before_reads = blossom.reads.lock().unwrap().len();
        let old_fetch = old_fetch.run().await;
        assert!(
            blossom.reads.lock().unwrap().len() > before_reads,
            "the real HTTP fetch reached the now-empty server"
        );
        let received_chat_hex = hex::encode(received_chat.as_slice());
        let moving_storage = moving.storage();
        assert!(historical.iter().all(|id| {
            moving_storage
                .timeline_message(&received_chat_hex, id)
                .unwrap()
                .is_none()
        }));
        let before_chat_epoch = original.client.runtime.group_record(&chat).unwrap().epoch;
        let old_roster = original.roster(&old);
        assert!(
            original
                .client
                .runtime
                .own_account_leaf_claims(&chat, &old_roster)
                .unwrap()
                .iter()
                .any(|(_, claim)| *claim
                    == cgka_traits::app_components::DeviceTagClaim::Device(slot))
        );
        published_key_package(&mut moving.client, &relay).await;
        found_before_welcome(&relay, &mut destination, &mut moving).await;
        // Use the same actual App ingress as step, without driving pairing:
        // the validated Welcome must record Joined while old trust remains.
        deliver_new(&mut moving.client, &relay, &mut moving.cursor).await;
        let store = moving.account_storage();
        let joined = stored_move(&store, &target);
        assert_eq!(joined.phase, storage_sqlite::DeviceGroupMovePhase::Joined);
        assert_eq!(moving.trusted_group(), Some(old.clone()));
        assert_eq!(
            moving.trust(&target),
            Some(DeviceGroupTrust::AwaitingWelcome)
        );
        let reset = moving
            .client
            .device_link(DeviceLinkOp::ResetForRepair)
            .await;
        assert!(matches!(
            reset,
            Err(AppError::DeviceGroupRefused("device_group_busy"))
        ));
        assert!(moving.trusted_group() == Some(old.clone()));
        assert_eq!(
            store.app_storage().device_group_move(&target).unwrap(),
            Some(joined.clone())
        );
        let issued = moving.client.runtime.issued_private_key_packages().unwrap();
        assert!(!issued.is_empty());
        let fault = linked_device_chats::account_database(&moving.app);
        let taken_before: i64 = fault
            .query_row(
                "SELECT count(*) FROM private_key_packages_received WHERE taken_at IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            taken_before > 0,
            "the ordinary gap Add consumed real private stock"
        );
        fault.execute_batch("CREATE TRIGGER fail_app_move_made BEFORE UPDATE OF phase ON device_group_moves WHEN NEW.phase = 2 BEGIN SELECT RAISE(ABORT, 'app move Made checkpoint failed'); END;").unwrap();
        // Reopening loses the in-memory new-device pairing session, not the
        // joined move. A real new request must still stay unanswered until Made.
        moving = reopen(moving).await;
        published_key_package(&mut destination.client, &relay).await;
        assert_eq!(
            destination.op(DeviceLinkOp::Start).await.new_device,
            Some(NewDeviceLinkState::WaitingForAnswer)
        );
        let waiting = moving.step(&relay).await;
        let requesting = destination.step(&relay).await;
        assert_eq!(
            requesting.new_device,
            Some(NewDeviceLinkState::WaitingForAnswer),
            "the real requester must receive no Answer from the reopened Joined mover"
        );
        assert_eq!(
            waiting
                .prompt_for_slot(&destination.slot_hex())
                .expect("the actual new request reached the reopened mover")
                .state,
            DeviceLinkPromptState::Preparing,
            "a reopened Joined mover must not answer a pairing request"
        );
        assert_eq!(moving.trusted_group(), Some(old.clone()));
        let error = moving
            .client
            .drive_device_group_moves(unix_now_seconds())
            .await
            .unwrap_err();
        assert!(
            matches!(error.as_engine_error(), Some(cgka_traits::EngineError::Storage(cgka_traits::storage::StorageError::Backend(message))) if message.contains("app move Made checkpoint failed")),
            "{error:?}"
        );
        assert_eq!(moving.trusted_group(), Some(old.clone()));
        assert_eq!(
            moving.trust(&target),
            Some(DeviceGroupTrust::AwaitingWelcome)
        );
        assert_eq!(stored_move(&store, &target), joined);
        assert_eq!(
            moving.client.runtime.issued_private_key_packages().unwrap(),
            issued,
            "native key retirement rolled back with Made"
        );
        let target_roster = moving.roster(&target);
        assert_eq!(
            target_roster.devices[&slot].tag_signature_key.as_ref(),
            Some(&crate::tests::own_signature_key_in(&moving.client, &target)),
            "actual first own Commit preceded the failed local checkpoint"
        );
        fault
            .execute_batch("DROP TRIGGER fail_app_move_made")
            .unwrap();
        drop(fault);
        moving = reopen(moving).await;
        assert_eq!(moving.trusted_group(), Some(old.clone()));
        let made = moving.op(DeviceLinkOp::Read).await;
        assert_eq!(moving.trusted_group(), Some(target.clone()));
        assert_eq!(
            made.moves.last().unwrap().state,
            crate::DeviceGroupMoveState::Made
        );
        assert!(
            made.moves
                .last()
                .unwrap()
                .old_siblings
                .iter()
                .any(|sibling| sibling.slot_id_hex == hex::encode(original_slot)
                    && sibling.question_suppressed)
        );
        assert!(
            moving
                .client
                .runtime
                .issued_private_key_packages()
                .unwrap()
                .is_empty()
        );
        assert!(!moving.client.device_unlinked);
        let before_old_history = relay.published_event_ids().len();
        assert!(
            moving.client.finish_history_upload(old_history).await,
            "a failed old-source upload is discarded after Made, not deferred into the destination"
        );
        assert_eq!(relay.published_event_ids().len(), before_old_history);
        assert!(
            store
                .app_storage()
                .unsent_history_deliveries()
                .unwrap()
                .is_empty()
        );
        assert!(
            moving.client.finish_history_fetch(old_fetch),
            "a failed old-source fetch is discarded without rearming or importing after Made"
        );
        assert!(
            moving_storage
                .parked_history_delivery_chats()
                .unwrap()
                .is_empty()
        );
        assert!(historical.iter().all(|id| {
            moving_storage
                .timeline_message(&received_chat_hex, id)
                .unwrap()
                .is_none()
        }));
        // A destination that cannot be read must not keep the old copy. Use
        // the same real hydration-quarantine boundary as the gap-recovery
        // owner, then repair it.
        deliver_new(&mut original.client, &relay, &mut original.cursor).await;
        let old_epoch = original.client.runtime.group_record(&old).unwrap().epoch;
        let old_entry = original.roster(&old).devices[&slot].clone();
        {
            use cgka_traits::storage::GroupStorage;
            deliver_new(&mut moving.client, &relay, &mut moving.cursor).await;
            let target_record = store.get_group(&target).unwrap();
            let mut damaged = target_record.clone();
            damaged.protocol_profile = cgka_traits::group::ProtocolProfile::Legacy;
            store.put_group(&damaged).unwrap();
            moving = reopen(moving).await;
            assert!(
                moving
                    .client
                    .runtime
                    .quarantined_groups()
                    .iter()
                    .any(|(group, _)| group == &target)
            );
            assert!(matches!(
                moving.client.trusted_device_roster(),
                Err(AppError::DeviceGroupRefused("roster_unavailable"))
            ));
            assert!(!store.is_group_forgotten(&old).unwrap());
            moving
                .client
                .drive_device_pairing_at(unix_now_seconds())
                .await;
            let forgotten = store.is_group_forgotten(&old).unwrap();
            store.put_group(&target_record).unwrap();
            assert!(
                moving
                    .client
                    .retry_hydrate_quarantined_group(&target)
                    .unwrap()
            );
            moving.client.drain_pending_session_events().await.unwrap();
            // Leaving sent nothing to the old group, so its devices still
            // list this one as it was and have nothing to clean up.
            original.step(&relay).await;
            assert_eq!(original.roster(&old).devices[&slot], old_entry);
            assert!(
                forgotten,
                "destination quarantine must not keep the old copy"
            );
        }
        original.client.drive_device_removals().await;
        assert_eq!(original.roster(&old).devices[&slot], old_entry);
        assert_eq!(
            original.client.runtime.group_record(&old).unwrap().epoch,
            old_epoch
        );
        moving.step(&relay).await;
        destination.step(&relay).await;
        assert!(store.is_group_forgotten(&old).unwrap());
        assert_eq!(
            stored_move(&store, &target).phase,
            storage_sqlite::DeviceGroupMovePhase::Finished
        );
        assert_eq!(moving.trusted_group(), Some(target.clone()));
        let target_roster = moving.roster(&target);
        assert_eq!(
            target_roster.rejected_slots[&imported_slot],
            not_me(rejected_at),
            "the carried fact keeps its original age"
        );
        assert_eq!(
            target_roster.rejected_slots[&destination_rejected_slot], destination_rejection,
            "the destination's existing rejection wins"
        );
        assert!(!target_roster.rejected_slots.contains_key(&expired_slot));
        assert_eq!(
            target_roster.rejected_slots[&removed_slot],
            removed(None),
            "a carried `removed` record keeps its reason and age"
        );
        // The next pass finds the carried records in place and settles them,
        // with no second import.
        let epoch = moving.client.runtime.group_record(&target).unwrap().epoch;
        drive_moves(&mut moving).await;
        assert_eq!(
            moving.client.runtime.group_record(&target).unwrap().epoch,
            epoch
        );
        let carried = stored_move(&store, &target).rejected_slots.unwrap();
        for slot in [imported_slot, removed_slot] {
            assert_eq!(
                carried
                    .iter()
                    .find(|fact| fact.slot == slot)
                    .and_then(|fact| fact.outcome),
                Some(storage_sqlite::MoveCarryOutcome::Imported)
            );
        }
        assert!(target_roster.devices.contains_key(&collision_slot));
        assert!(!target_roster.rejected_slots.contains_key(&collision_slot));
        let view = moving.op(DeviceLinkOp::Read).await;
        let movement = view.moves.last().unwrap();
        assert_eq!(
            movement.overridden_rejection_slots,
            vec![hex::encode(collision_slot)]
        );
        let move_id = movement.move_id.clone();
        let dismissed = moving
            .op(DeviceLinkOp::DismissMoveSibling {
                move_id,
                slot_id_hex: hex::encode(original_slot),
            })
            .await;
        assert!(
            !dismissed
                .moves
                .last()
                .unwrap()
                .old_siblings
                .iter()
                .find(|sibling| sibling.slot_id_hex == hex::encode(original_slot))
                .unwrap()
                .question_suppressed
        );
        assert!(
            !moving.roster(&target).devices.contains_key(&original_slot),
            "dismissing recognition neither links nor removes a device"
        );
        assert_eq!(
            original.client.runtime.group_record(&chat).unwrap().epoch,
            before_chat_epoch,
            "leaving the old group makes no ordinary-chat Remove"
        );
        assert!(
            moving
                .client
                .runtime
                .canonical_group_membership(&chat)
                .unwrap()
                .local_leaf_active
        );
        assert!(
            original
                .client
                .runtime
                .own_account_leaf_claims(&chat, &old_roster)
                .unwrap()
                .iter()
                .any(|(_, claim)| *claim
                    == cgka_traits::app_components::DeviceTagClaim::Device(slot)),
            "the old-tagged chat leaf stayed"
        );
        let query = linked_device_chats::account_database(&moving.app);
        let taken_after: i64 = query
            .query_row(
                "SELECT count(*) FROM private_key_packages_received WHERE taken_at IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            taken_after, taken_before,
            "Made keeps consumed-reference tombstones"
        );
        drop(query);
        assert!(store.app_storage().device_removals().unwrap().is_empty());
    });
}

/// The mover makes the move, then the destination's deadline undo of the
/// link supersedes its first destination commit. A destination removal after
/// Made is ordinary unlinking, even one whose roster reads as a failed link's
/// undo: the moved device is unlinked rather than told linking failed
/// (mdk#3011).
#[test]
fn a_destination_undo_after_made_unlinks_the_moved_device() {
    run_composed_app_runtime_test("device-group-move-undo-after-made", || async {
        let (relay, [mut original, mut moving, mut destination]) = alice_devices::<3>().await;
        let old = link(&relay, &mut original, &mut moving, "Moving").await;
        published_key_package(&mut moving.client, &relay).await;
        let (target, slot) = found_before_welcome(&relay, &mut destination, &mut moving).await;
        assert_ne!(target, old);
        deliver_new(&mut moving.client, &relay, &mut moving.cursor).await;
        drive_moves(&mut moving).await;
        assert_eq!(
            moving.trusted_group(),
            Some(target.clone()),
            "the move is made on the mover's first destination commit"
        );

        // The destination reads none of that, commits once more and undoes
        // the link at its deadline: its deeper branch supersedes the mover's
        // first commit, and the roster it leaves has no entry for the slot.
        destination.self_update(&target).await;
        destination.expire_link().await;
        assert_link_failed(&destination, &target, &slot);
        crate::tests::device_group::converge_device_group(
            &mut moving.client,
            &relay,
            &mut moving.cursor,
            &target,
            2,
        )
        .await;
        assert!(moving.client.runtime.group_record(&target).unwrap().removed);
        let slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();
        let left = moving.roster(&target);
        assert!(!left.devices.contains_key(&slot) && !left.rejected_slots.contains_key(&slot));
        assert!(moving.client.device_unlinked());
        let account = moving.app.account_home().account("alice").unwrap();
        assert!(account.unlinked && account.signed_out);
    });
}

/// A real approver deadline undo can arrive with the authentic Welcome.
/// That admitted-but-not-Made destination alone is forgotten; old trust is
/// neither reconstructed nor passed through another trust transition.
#[test]
fn a_failed_move_forgets_only_the_destination_without_restoring_old_trust() {
    run_composed_app_runtime_test("device-group-move-failure", || async {
        let (relay, [mut original, mut moving, mut destination]) = alice_devices::<3>().await;
        let old = link(&relay, &mut original, &mut moving, "Moving").await;
        let store = moving.account_storage();
        let original_provenance = store
            .app_storage()
            .device_group(&hex::encode(old.as_slice()))
            .unwrap()
            .unwrap();
        published_key_package(&mut moving.client, &relay).await;
        let (target, slot) = found_before_welcome(&relay, &mut destination, &mut moving).await;
        assert_ne!(target, old);
        destination.expire_link().await;
        destination.step(&relay).await;
        assert_link_failed(&destination, &target, &slot);
        deliver_new(&mut moving.client, &relay, &mut moving.cursor).await;
        let joined = stored_move(&store, &target);
        assert_eq!(
            joined.phase,
            storage_sqlite::DeviceGroupMovePhase::Joined,
            "actual native join preceded its authenticated removal"
        );
        assert!(moving.client.runtime.group_record(&target).unwrap().removed);
        let fault = linked_device_chats::account_database(&moving.app);
        fault.execute_batch("CREATE TRIGGER fail_move_end AFTER UPDATE OF phase ON device_group_moves WHEN NEW.phase = 3 BEGIN SELECT RAISE(ABORT, 'move end after forget failed'); END;").unwrap();
        let failed = moving
            .client
            .drive_device_group_moves(unix_now_seconds())
            .await;
        assert!(
            matches!(failed, Err(ref error) if error.to_string().contains("move end after forget failed")),
            "{failed:?}"
        );
        assert!(
            store.is_group_forgotten(&target).unwrap(),
            "real native forget committed before the later phase-end fault"
        );
        assert_eq!(
            stored_move(&store, &target).phase,
            storage_sqlite::DeviceGroupMovePhase::Joined
        );
        fault.execute_batch("DROP TRIGGER fail_move_end").unwrap();
        drop(fault);
        moving = reopen(moving).await;
        drive_moves(&mut moving).await;
        let view = moving.op(DeviceLinkOp::Read).await;
        assert_eq!(
            view.moves.last().unwrap().state,
            crate::DeviceGroupMoveState::Failed
        );
        assert_eq!(moving.trusted_group(), Some(old.clone()));
        assert_eq!(
            store
                .app_storage()
                .device_group(&hex::encode(old.as_slice()))
                .unwrap(),
            Some(original_provenance.clone())
        );
        assert!(store.is_group_forgotten(&target).unwrap());
        assert!(!store.is_group_forgotten(&old).unwrap());
        assert_old_leaf_active(&moving, &old);
        assert!(!moving.client.device_unlinked);
        moving = reopen(moving).await;
        assert_eq!(moving.trusted_group(), Some(old.clone()));
        assert_eq!(
            store
                .app_storage()
                .device_group(&hex::encode(old.as_slice()))
                .unwrap(),
            Some(original_provenance)
        );
        assert!(store.is_group_forgotten(&target).unwrap());
        assert_eq!(
            moving
                .op(DeviceLinkOp::Read)
                .await
                .moves
                .last()
                .unwrap()
                .state,
            crate::DeviceGroupMoveState::Failed
        );
    });
}

struct MadeMove {
    relay: Arc<ScriptedPushRelayClient>,
    original: Device,
    moving: Device,
    _destination: Device,
    old: GroupId,
    target: GroupId,
    /// A chat of `moving` and `original`, founded while both were in the old
    /// group.
    chat: GroupId,
}

/// A device that made its move, while its old group is still held.
async fn made_move(clock: Option<ManualSessionClock>) -> MadeMove {
    let (relay, [mut original, mut moving, mut destination]) =
        alice_devices_with_options::<3>(0, false, false, None, clock).await;
    let old = link(&relay, &mut original, &mut moving, "Moving").await;
    let chat = create_chat(&mut moving.client, "Keep this chat", &[]).await;
    for _ in 0..8 {
        linked_device_chats::pass_once(&relay, &mut [&mut original, &mut moving]).await;
        if original.client.state_group_record(&chat).is_some() {
            break;
        }
    }
    assert!(original.client.state_group_record(&chat).is_some());
    published_key_package(&mut moving.client, &relay).await;
    let (target, _) = found_before_welcome(&relay, &mut destination, &mut moving).await;
    deliver_new(&mut moving.client, &relay, &mut moving.cursor).await;
    drive_moves(&mut moving).await;
    let store = moving.account_storage();
    assert_eq!(
        stored_move(&store, &target).phase,
        storage_sqlite::DeviceGroupMovePhase::Made
    );
    assert!(!store.is_group_forgotten(&old).unwrap());
    drop(store);
    MadeMove {
        relay,
        original,
        moving,
        _destination: destination,
        old,
        target,
        chat,
    }
}

/// Before migration 0281 a made move sent the old group this device's entry
/// as `moved`. Here the last such version stopped with that Commit frozen but
/// unsent and a second copy of the change queued.
#[test]
fn an_unsent_moved_status_from_an_older_version_is_never_sent() {
    run_composed_app_runtime_test("device-group-move-old-status", || async {
        use cgka_traits::storage::{OutboundFanoutStorage as _, OutboundIntentStorage as _};
        let MadeMove {
            relay,
            mut original,
            mut moving,
            _destination,
            old,
            target,
            ..
        } = made_move(None).await;
        let slot = moving.slot();
        deliver_new(&mut original.client, &relay, &mut original.cursor).await;
        let before = original.roster(&old);
        let epoch = original.client.runtime.group_record(&old).unwrap().epoch;
        relay.fail_publishes_as_unavailable();
        moving
            .client
            .runtime
            .session()
            .write_moved_status_for_tests();
        let status = moving
            .client
            .runtime
            .edit_device_roster_entry(&old, &slot, &[], |entry| {
                entry.status = cgka_traits::app_components::DeviceStatusV1::Moved;
            })
            .await
            .unwrap();
        assert!(matches!(
            status,
            marmot_session::DeviceRosterEdit::Committed(_)
        ));
        let store = moving.account_storage();
        let [commit] = store
            .list_own_commit_intents(Some(&old))
            .unwrap()
            .into_iter()
            .filter(|commit| store.outbound_fanout(&commit.commit_id).unwrap().is_some())
            .collect::<Vec<_>>()
            .try_into()
            .expect("the one unsent Commit");
        drop(store);

        let Device {
            _dir, app, client, ..
        } = moving;
        drop(client);
        let stored = linked_device_chats::account_database(&app);
        app.close_storage().unwrap();
        drop(app);
        let mut record = serde_json::to_value(&commit).unwrap();
        let SendIntent::ReplaceDeviceEntry { expected, .. } = &commit.intent else {
            panic!("unexpected stored change: {:?}", commit.intent);
        };
        record["intent"] = serde_json::json!({ "MarkDeviceGroupMoved": {
            "group_id": old, "slot": slot, "expected": expected,
        }});
        stored
            .execute(
                "UPDATE cgka_own_commit_intents SET record = ?2 WHERE commit_id = ?1",
                rusqlite::params![
                    commit.commit_id.as_slice(),
                    serde_json::to_vec(&record).unwrap()
                ],
            )
            .unwrap();
        let queued = serde_json::json!({
            "id": cgka_traits::MessageId::new(vec![9; 32]),
            "group_id": old,
            "intent": record["intent"],
            "created_at_ms": 1,
        });
        stored
            .execute(
                "INSERT INTO cgka_queued_outbound (id, group_id, created_at_ms, record)
                 VALUES (?1, ?2, 1, ?3)",
                rusqlite::params![
                    &[9_u8; 32][..],
                    old.as_slice(),
                    serde_json::to_vec(&queued).unwrap()
                ],
            )
            .unwrap();
        stored
            .execute("DELETE FROM cgka_schema_migrations WHERE version = 281", [])
            .unwrap();
        drop(stored);

        relay.allow_publishes();
        let app = sigkill_recovery::pairing_app_at(_dir.path(), relay.clone());
        let client = app.client("alice").await.unwrap();
        let mut moving = Device {
            _dir,
            app,
            client,
            cursor: 0,
        };
        moving.retry_publish(&old).await;
        for _ in 0..3 {
            moving.step(&relay).await;
            moving.client.run_due_maintenance().await.unwrap();
        }
        original.step(&relay).await;
        assert_eq!(original.roster(&old), before);
        assert_eq!(
            original.client.runtime.group_record(&old).unwrap().epoch,
            epoch
        );
        let store = moving.account_storage();
        assert!(store.is_group_forgotten(&old).unwrap());
        assert_eq!(
            stored_move(&store, &target).phase,
            storage_sqlite::DeviceGroupMovePhase::Finished
        );
        assert_eq!(moving.trusted_group(), Some(target));
    });
}

#[test]
fn unsent_old_group_work_holds_the_old_copy_for_an_hour_at_most() {
    run_composed_app_runtime_test("device-group-move-settle", || async {
        let MadeMove {
            relay,
            mut moving,
            old,
            target,
            ..
        } = made_move(None).await;
        let store = moving.account_storage();
        let made_at = store
            .app_storage()
            .device_group(&hex::encode(target.as_slice()))
            .unwrap()
            .unwrap()
            .recorded_at;
        relay.fail_publishes_as_possibly_exposed();
        moving.self_update(&old).await;
        let limit = 60 * 60;
        for (after, forgotten) in [(limit - 1, false), (limit, true)] {
            moving
                .client
                .drive_device_group_moves(made_at + after)
                .await
                .unwrap();
            assert_eq!(
                store.is_group_forgotten(&old).unwrap(),
                forgotten,
                "{after}"
            );
        }
        assert_eq!(
            stored_move(&store, &target).phase,
            storage_sqlite::DeviceGroupMovePhase::Finished
        );
    });
}

/// The old group's devices take a device they remove out of every chat where
/// its leaf carries their group's tag, so a device that moved must not keep
/// that tag for long.
#[test]
fn a_moved_device_renews_its_chat_tags_within_half_an_hour() {
    run_composed_app_runtime_test("device-group-move-retag", || async {
        use cgka_traits::app_components::DeviceTagClaim;
        struct Elapsed(ManualSessionClock);
        impl marmot_session::MonotonicClock for Elapsed {
            fn elapsed(&self) -> std::time::Duration {
                std::time::Duration::from_millis(self.0.monotonic_ms())
            }
        }
        let clock = ManualSessionClock::from_system_now();
        let MadeMove {
            relay,
            mut original,
            mut moving,
            old,
            target,
            chat,
            ..
        } = made_move(Some(clock.clone())).await;
        let slot = moving.slot();
        let (old_roster, target_roster) = (original.roster(&old), moving.roster(&target));
        let reads_as_moving = |original: &Device, roster: &DeviceRosterV1| {
            original
                .client
                .runtime
                .own_account_leaf_claims(&chat, roster)
                .unwrap()
                .iter()
                .any(|(_, claim)| *claim == DeviceTagClaim::Device(slot))
        };
        assert!(reads_as_moving(&original, &old_roster));

        moving
            .client
            .runtime
            .set_monotonic_clock_for_test(Arc::new(Elapsed(clock.clone())));
        for _ in 0..30 {
            clock.advance_ms(60 * 1_000);
            moving.client.run_due_maintenance().await.unwrap();
        }
        deliver_new(&mut original.client, &relay, &mut original.cursor).await;
        assert!(!reads_as_moving(&original, &old_roster));
        assert!(reads_as_moving(&original, &target_roster));
    });
}
