//! `group_member_activity` reads one account's own copy of a group: its
//! current roster, the messages it has stored and its own history signal
//! (mdk#4089).

use super::canonical_membership::{app_at, deliver_new};
use super::*;

fn query(order: GroupMemberActivityOrder) -> GroupMemberActivityQuery {
    GroupMemberActivityQuery {
        order,
        ..GroupMemberActivityQuery::default()
    }
}

/// `(member, has a message)` rows of one full page.
fn rows(
    client: &AppClient,
    group: &GroupId,
    order: GroupMemberActivityOrder,
) -> Vec<(String, bool)> {
    let page = client.group_member_activity(group, &query(order)).unwrap();
    assert!(page.next_cursor.is_none());
    page.members
        .into_iter()
        .map(|row| {
            assert_eq!(
                row.last_message_at.is_some(),
                row.last_message_id_hex.is_some()
            );
            (row.member_id_hex, row.last_message_at.is_some())
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_activity_reads_each_accounts_copy_of_the_current_roster() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let bob_id = home.create_account("bob").unwrap().account_id_hex;
    let carol_id = home.create_account("carol").unwrap().account_id_hex;
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    for peer in [&bob_id, &carol_id] {
        remember_test_member_inbox(&app, peer, "wss://relay.example");
    }
    let mut bob = app.client("bob").await.unwrap();
    let mut carol = app.client("carol").await.unwrap();
    bob.publish_key_package().await.unwrap();
    carol.publish_key_package().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("activity", &[&bob_id, &carol_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let (mut alice_cursor, mut bob_cursor, mut carol_cursor) = (0, 0, 0);
    deliver_new(&mut bob, &relay, &mut bob_cursor).await;
    deliver_new(&mut carol, &relay, &mut carol_cursor).await;
    bob.sync().await.unwrap();
    carol.sync().await.unwrap();
    bob.accept_group_invite(&group).unwrap();
    carol.accept_group_invite(&group).unwrap();

    // Group-system rows from the create and joins are not messages.
    let silent = rows(&alice, &group, GroupMemberActivityOrder::LatestFirst);
    assert_eq!(silent.len(), 3);
    assert!(silent.iter().all(|(_, has)| !has));

    bob.send(&group, b"from bob").await.unwrap();
    deliver_new(&mut alice, &relay, &mut alice_cursor).await;
    alice.sync().await.unwrap();

    let latest = rows(&alice, &group, GroupMemberActivityOrder::LatestFirst);
    assert_eq!(latest[0], (bob_id.clone(), true));
    assert_eq!(latest.len(), 3);
    assert!(latest[1..].iter().all(|(_, has)| !has));
    let oldest = rows(&alice, &group, GroupMemberActivityOrder::OldestFirst);
    assert_eq!(oldest.last().unwrap(), &(bob_id.clone(), true));
    // Each account answers from its own copy: carol has not received it.
    assert!(
        rows(&carol, &group, GroupMemberActivityOrder::LatestFirst)
            .iter()
            .all(|(_, has)| !has)
    );
    // An accepted own send counts for its author.
    assert!(
        rows(&bob, &group, GroupMemberActivityOrder::LatestFirst).contains(&(bob_id.clone(), true))
    );

    // The founder's copy starts with the group; a joiner's at its Welcome.
    let alice_history = alice
        .group_member_activity(&group, &GroupMemberActivityQuery::default())
        .unwrap()
        .history;
    assert_eq!(alice_history.local_copy_start, GroupLocalCopyStart::Founded);
    // The flags restate the account's recovery status for this group.
    let recovery = alice.account_recovery_status().unwrap();
    assert_eq!(
        alice_history.catching_up,
        recovery
            .catching_up_group_ids_hex
            .contains(&hex::encode(group.as_slice()))
    );
    assert_eq!(
        alice_history.may_be_incomplete,
        !recovery.notices.is_empty()
    );
    assert!(matches!(
        bob.group_member_activity(&group, &GroupMemberActivityQuery::default())
            .unwrap()
            .history
            .local_copy_start,
        GroupLocalCopyStart::Joined { .. }
    ));

    // Pages chain through the cursor without repeating anyone.
    let first = alice
        .group_member_activity(
            &group,
            &GroupMemberActivityQuery {
                limit: Some(2),
                ..GroupMemberActivityQuery::default()
            },
        )
        .unwrap();
    assert_eq!(first.members.len(), 2);
    let rest = alice
        .group_member_activity(
            &group,
            &GroupMemberActivityQuery {
                limit: Some(2),
                cursor: first.next_cursor.clone(),
                ..GroupMemberActivityQuery::default()
            },
        )
        .unwrap();
    assert_eq!(rest.members.len(), 1);
    assert!(rest.next_cursor.is_none());
    let mut paged: Vec<_> = first
        .members
        .iter()
        .chain(&rest.members)
        .map(|row| row.member_id_hex.clone())
        .collect();
    paged.sort();
    let mut everyone = vec![alice_id.clone(), bob_id.clone(), carol_id.clone()];
    everyone.sort();
    assert_eq!(paged, everyone);

    // A removed member is no longer on the roster, though her messages
    // stay stored.
    carol.send(&group, b"from carol").await.unwrap();
    deliver_new(&mut alice, &relay, &mut alice_cursor).await;
    alice.sync().await.unwrap();
    assert!(
        rows(&alice, &group, GroupMemberActivityOrder::LatestFirst)
            .contains(&(carol_id.clone(), true))
    );
    alice.remove_members(&group, &[&carol_id]).await.unwrap();
    let after = rows(&alice, &group, GroupMemberActivityOrder::LatestFirst);
    assert_eq!(
        after,
        vec![(bob_id.clone(), true), (alice_id.clone(), false)]
    );
    assert!(
        app.timeline_messages_with_query(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(group.as_slice())),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap()
        .messages
        .iter()
        .any(|message| message.plaintext == "from carol"),
        "carol's message stays in the timeline after her removal"
    );

    assert!(matches!(
        alice.group_member_activity(
            &GroupId::new(vec![7; 32]),
            &GroupMemberActivityQuery::default()
        ),
        Err(AppError::UnknownGroup(_))
    ));
    for bad in [
        GroupMemberActivityQuery {
            cursor: Some("not a cursor".into()),
            ..GroupMemberActivityQuery::default()
        },
        GroupMemberActivityQuery {
            limit: Some(0),
            ..GroupMemberActivityQuery::default()
        },
        GroupMemberActivityQuery {
            limit: Some(MAX_GROUP_MEMBER_ACTIVITY_PAGE + 1),
            ..GroupMemberActivityQuery::default()
        },
    ] {
        assert!(matches!(
            alice.group_member_activity(&group, &bad),
            Err(AppError::InvalidGroupMemberActivityQuery(_))
        ));
    }

    // A copy stored before this device recorded how it started is unknown,
    // never read as founded.
    {
        use cgka_traits::storage::GroupStorage;
        app.account_storage("alice")
            .unwrap()
            .put_invitation_admission(&group, None)
            .unwrap();
    }
    assert_eq!(
        alice
            .group_member_activity(&group, &GroupMemberActivityQuery::default())
            .unwrap()
            .history
            .local_copy_start,
        GroupLocalCopyStart::Unknown
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_activity_crosses_the_account_worker() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay);
    let group = app
        .client("alice")
        .await
        .unwrap()
        .create_group("worker", &[])
        .await
        .unwrap()
        .operation
        .expect("solo group");
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime
        .send_message("alice", &group, b"hello".to_vec())
        .await
        .unwrap();

    let page = runtime
        .group_member_activity("alice", &group, GroupMemberActivityQuery::default())
        .await
        .unwrap();
    assert_eq!(page.members.len(), 1);
    assert_eq!(page.members[0].member_id_hex, alice_id);
    assert!(page.members[0].last_message_at.is_some());
    assert!(page.next_cursor.is_none());
    // Another account on the same device does not hold this group.
    assert!(matches!(
        runtime
            .group_member_activity("bob", &group, GroupMemberActivityQuery::default())
            .await,
        Err(AppError::UnknownGroup(_))
    ));
    runtime.shutdown().await;
}
