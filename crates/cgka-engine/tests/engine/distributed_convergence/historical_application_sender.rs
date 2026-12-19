//! Delayed applications retain their authenticated source-epoch author when
//! removal or leaf reuse changes the recipient's current membership tree.

use super::*;

#[derive(Clone, Copy, Debug)]
enum Delivery {
    Direct,
    BufferedAfterRestart,
}

#[derive(Clone, Copy, Debug)]
enum MembershipChange {
    Remove,
    Replace,
    Rejoin,
}

#[test]
fn historical_sender_survives_removal() {
    for delivery in [Delivery::Direct, Delivery::BufferedAfterRestart] {
        check_historical_sender(delivery, MembershipChange::Remove, false);
    }
}

#[test]
fn historical_sender_survives_leaf_reuse() {
    for delivery in [Delivery::Direct, Delivery::BufferedAfterRestart] {
        check_historical_sender(delivery, MembershipChange::Replace, false);
        check_historical_sender(delivery, MembershipChange::Rejoin, false);
    }
}

#[test]
fn historical_sender_cannot_impersonate_replacement_member() {
    for delivery in [Delivery::Direct, Delivery::BufferedAfterRestart] {
        check_historical_sender(delivery, MembershipChange::Replace, true);
    }
}

fn check_historical_sender(
    delivery: Delivery,
    change: MembershipChange,
    forge_replacement_author: bool,
) {
    let (mut alice, storage) = client_and_storage(b"alice");
    let (mut bob, bob_storage) = client_and_storage(b"bob");
    let mut carol = client(b"carol");
    let mut david = client(b"david");
    let group = joined_group(
        "historical sender",
        vec![],
        &mut alice,
        &mut [&mut bob, &mut carol],
    );
    let source_epoch = bob.epoch(&group).unwrap();
    let old_leaf = bob.own_leaf_index(&group).unwrap();
    let content = b"sent before removal";
    let message = if forge_replacement_author {
        // Bob authenticates the MLS message, but lies about its inner author.
        // A lookup against the reused current leaf would wrongly name David.
        let payload = app_payload_for(&david, content);
        raw_app_message_with_payload(&bob_storage, &bob.self_id(), &group, &payload)
    } else {
        send_app(&mut bob, &group, content)
    };
    let (removal, pending) = evolution(
        alice
            .send(SendIntent::RemoveMembers {
                group_id: group.clone(),
                members: vec![bob.self_id()],
            })
            .unwrap(),
    );
    alice.confirm_published(pending).unwrap();
    if matches!(change, MembershipChange::Rejoin) {
        // The returning device must learn its removal before accepting a
        // replacement Welcome through the normal authenticated join path.
        apply_commit_at(&mut bob, &group, route(removal, &group), 1_000, 2_000_000);
    }
    if !matches!(change, MembershipChange::Remove) {
        let joining = if matches!(change, MembershipChange::Rejoin) {
            &mut bob
        } else {
            &mut david
        };
        let (_, mut welcomes) =
            invite_and_bind(&mut alice, &group, joining.fresh_key_package().unwrap());
        join_raw(joining, welcomes.remove(0)).unwrap();
        assert_eq!(joining.own_leaf_index(&group).unwrap(), old_leaf);
    }
    assert!(alice.epoch(&group).unwrap() > source_epoch);
    alice.drain_events();
    match delivery {
        Delivery::Direct => {
            let result = alice.ingest(message.clone()).unwrap();
            if forge_replacement_author {
                assert_eq!(
                    result,
                    IngestOutcome::Ignored {
                        category: cgka_traits::ingest::InputRejectionCategory::InvalidEncoding,
                    }
                );
            } else {
                assert!(matches!(result, IngestOutcome::Processed));
            }
        }
        Delivery::BufferedAfterRestart => {
            alice
                .buffer_openmls_convergence_message_at(&group, message.clone(), 1_000)
                .unwrap();
            drop(alice);
            alice = build_client_with_storage(b"alice", storage.clone());
            alice.hydrate_all_stored_groups().unwrap();
            alice.drain_events();
            alice
                .advance_convergence_inputs_until_settled(&group, 2_000_000)
                .unwrap();
        }
    }
    let events = alice.drain_events();
    let received: Vec<_> = events
        .iter()
        .filter(|event| matches!(event, GroupEvent::MessageReceived { .. }))
        .collect();
    let state = storage.get_message(&content_id(&message)).unwrap().state;
    if forge_replacement_author {
        assert!(received.is_empty(), "{delivery:?}: forged author escaped");
        let expected = match delivery {
            Delivery::Direct => MessageState::Failed,
            Delivery::BufferedAfterRestart => MessageState::EpochInvalidated,
        };
        assert_eq!(state, expected, "{delivery:?}: forged author disposition");
        assert!(
            storage
                .list_pending_application_events()
                .unwrap()
                .is_empty()
        );
    } else {
        assert_eq!(state, MessageState::Processed, "{delivery:?}, {change:?}");
        assert_eq!(received.len(), 1, "{delivery:?}, {change:?}");
        let GroupEvent::MessageReceived {
            sender,
            epoch,
            payload,
            ..
        } = received[0]
        else {
            unreachable!()
        };
        assert_eq!(sender, &bob.self_id());
        assert_eq!(epoch, &source_epoch);
        assert_eq!(app_content(payload), content);
        // Redelivery must not surface a second copy after consuming the ratchet.
        alice.ingest(message).unwrap();
        assert!(
            !alice
                .drain_events()
                .iter()
                .any(|event| matches!(event, GroupEvent::MessageReceived { .. }))
        );
    }
}
