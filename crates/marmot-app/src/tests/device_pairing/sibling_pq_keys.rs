//! A contact of an account whose devices each hold their own `ML-DSA-44`
//! key, as every device in a classical device group does (mdk#4174), and
//! the same account once its devices converge on one key.

use super::*;
use cgka_traits::app_components::{ML_DSA_44_PUBLIC_KEY_LEN, pq_pubkey_hash};

/// Each device in turn reads what the relay holds and runs a maintenance
/// pass, then Bob reads, `rounds` times.
fn passes_with_bob<'a>(
    relay: &'a ScriptedPushRelayClient,
    devices: &'a mut [&'a mut Device],
    bob: &'a mut AppClient,
    bob_cursor: &'a mut usize,
    rounds: usize,
) -> impl Future<Output = ()> + 'a {
    boxed(move || async move {
        for _ in 0..rounds {
            for device in devices.iter_mut() {
                deliver_new(&mut device.client, relay, &mut device.cursor).await;
                device.client.link_chat_add_due_at = None;
                device.client.run_due_maintenance().await.unwrap();
            }
            deliver_new(bob, relay, bob_cursor).await;
            bob.run_due_maintenance().await.unwrap();
        }
    })
}

fn key_hex(key: &[u8]) -> String {
    let key: &[u8; ML_DSA_44_PUBLIC_KEY_LEN] = key.try_into().unwrap();
    hex::encode(pq_pubkey_hash(key))
}

fn own_key_hex(device: &Device) -> String {
    key_hex(
        &device
            .client
            .runtime
            .own_account_pq_pubkey(cgka_traits::DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .unwrap(),
    )
}

/// The keys `account`'s leaves in `group` carry, as Bob sees them.
fn leaf_keys(bob: &AppClient, group: &GroupId, account: &str) -> Vec<String> {
    bob.runtime
        .group_member_pq_keys(group, None)
        .unwrap()
        .into_iter()
        .filter(|leaf| hex::encode(leaf.member_id.as_slice()) == account)
        .map(|leaf| key_hex(leaf.pq_pubkey.as_deref().unwrap()))
        .collect()
}

/// The keys Bob pinned for `account`.
fn pins(bob: &AppClient, account: &str) -> Vec<String> {
    let mut pins: Vec<_> = bob
        .app
        .account_storage("bob")
        .unwrap()
        .app_storage()
        .peer_pq_key_pins(account)
        .unwrap()
        .into_iter()
        .map(hex::encode)
        .collect();
    pins.sort();
    pins
}

/// `device` sends a self-update in `group`, as its leaf-refresh upkeep does
/// within its jitter once its leaf carries a stale `0x8011` key.
fn self_update<'a>(device: &'a mut Device, group: &'a GroupId) -> impl Future<Output = ()> + 'a {
    boxed(move || async move {
        let effects = boxed(|| {
            device.client.runtime.send(SendIntent::SelfUpdate {
                group_id: group.clone(),
            })
        })
        .await
        .unwrap();
        boxed(|| device.client.observe_drained_session_events(&effects))
            .await
            .unwrap();
    })
}

/// Bob, a contact of Alice, whose phone and laptop each hold their own key
/// over a classical device group (marmot#562): the phone's invite holds on
/// the laptop's leaf until Bob confirms the laptop's key once, after which
/// every invite from either device is accepted. A declined invite drops its
/// alerts. Once the laptop takes the phone's key and refreshes its leaves,
/// Bob's set shrinks back to the one key and nothing is left flagged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_contact_of_a_multi_device_account_accepts_its_invites() {
    boxed(|| async {
        // Classical pin: the subject is a classical device group, whose
        // devices each keep their own key. A post-quantum one hands every
        // device the account key when it links.
        let (relay, [mut phone, mut laptop]) = classical_alice_devices::<2>().await;
        let alice = phone
            .app
            .account_home()
            .account("alice")
            .unwrap()
            .account_id_hex;
        link(&relay, &mut phone, &mut laptop, "Laptop").await;
        let (phone_key, laptop_key) = (own_key_hex(&phone), own_key_hex(&laptop));
        assert_ne!(phone_key, laptop_key);

        let bob_dir = tempfile::tempdir().unwrap();
        let bob_id = AccountHome::open(bob_dir.path())
            .create_account("bob")
            .unwrap()
            .account_id_hex;
        let bob_app = crate::tests::canonical_membership::app_at(&bob_dir, relay.clone());
        remember_test_member_inbox(&bob_app, &alice, "wss://relay.example");
        for device in [&phone, &laptop] {
            remember_test_member_inbox(&device.app, &bob_id, "wss://relay.example");
        }
        let mut bob = bob_app.client("bob").await.unwrap();
        let mut bob_cursor = 0;
        let members = [bob_id.as_str()];
        let invite = async |from: &mut Device, bob: &mut AppClient| {
            bob.publish_key_package().await.unwrap();
            boxed(|| from.client.create_group("Alice and Bob", &members))
                .await
                .unwrap()
                .operation
                .expect("bob is invited")
        };

        // The phone invites Bob twice; the device group adds the laptop to
        // each chat. Bob first sees the phone's key alone, then the laptop's.
        let chat = invite(&mut phone, &mut bob).await;
        let declined = invite(&mut phone, &mut bob).await;
        passes_with_bob(
            &relay,
            &mut [&mut phone, &mut laptop],
            &mut bob,
            &mut bob_cursor,
            4,
        )
        .await;
        let mut both = vec![phone_key.clone(), laptop_key.clone()];
        both.sort();
        for group in [&chat, &declined] {
            let mut seen = leaf_keys(&bob, group, &alice);
            seen.sort();
            assert_eq!(seen, both);
        }
        assert_eq!(pins(&bob, &alice), std::slice::from_ref(&phone_key));
        let alerted = |bob: &AppClient| -> Vec<(Option<String>, Option<String>)> {
            let mut alerted: Vec<_> = bob
                .peer_pq_key_alerts()
                .unwrap()
                .into_iter()
                .map(|alert| (alert.observed_pq_key_hash_hex, alert.group_id_hex))
                .collect();
            alerted.sort();
            alerted
        };
        let mut both_chats = vec![
            (Some(laptop_key.clone()), Some(hex::encode(chat.as_slice()))),
            (
                Some(laptop_key.clone()),
                Some(hex::encode(declined.as_slice())),
            ),
        ];
        both_chats.sort();
        assert_eq!(alerted(&bob), both_chats);
        assert!(matches!(
            bob.accept_group_invite(&chat),
            Err(AppError::PeerPqKeyUnconfirmed)
        ));

        // A declined invite leaves its alerts behind.
        boxed(|| bob.decline_group_invite(&declined)).await.unwrap();
        passes_with_bob(
            &relay,
            &mut [&mut phone, &mut laptop],
            &mut bob,
            &mut bob_cursor,
            4,
        )
        .await;
        tokio::time::timeout(Duration::from_secs(30), async {
            while !bob.runtime.group_record(&declined).unwrap().removed {
                passes_with_bob(
                    &relay,
                    &mut [&mut phone, &mut laptop],
                    &mut bob,
                    &mut bob_cursor,
                    1,
                )
                .await;
                // Direct clients have no worker to advance a leave request's
                // next step.
                for client in [&mut phone.client, &mut laptop.client, &mut bob] {
                    let mut groups = client.take_pending_convergence_groups();
                    if !groups.contains(&declined) {
                        groups.push(declined.clone());
                    }
                    for group in groups {
                        client
                            .advance_convergence_with_projection_progress_and_yield(
                                &group,
                                None,
                                std::future::pending(),
                            )
                            .await
                            .unwrap();
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the declined invite's leave goes through");
        let only_chat = [(Some(laptop_key.clone()), Some(hex::encode(chat.as_slice())))];
        assert_eq!(alerted(&bob), only_chat);
        // An alert an earlier build left on the ended copy goes at the next
        // client's first maintenance pass.
        let laptop_leaf = storage_sqlite::PeerPqKeyLeaf {
            leaf_index: 2,
            account_id_hex: alice.clone(),
            pq_key_hash: Some(hex::decode(&laptop_key).unwrap().try_into().unwrap()),
            incarnation_epoch: 1,
            signature_key_hash: [0; 32],
        };
        assert!(
            bob_app
                .account_storage("bob")
                .unwrap()
                .app_storage()
                .record_group_pq_keys(
                    &hex::encode(declined.as_slice()),
                    &[laptop_leaf],
                    storage_sqlite::GroupPqKeyScan::Join,
                    1,
                )
                .unwrap()
        );
        assert_eq!(alerted(&bob).len(), 2);
        drop(bob);
        let mut bob = bob_app.client("bob").await.unwrap();
        bob.run_due_maintenance().await.unwrap();
        assert_eq!(alerted(&bob), only_chat);

        // Confirming the laptop's key releases the invite, and leaves the
        // phone's key pinned too.
        bob.confirm_peer_pq_key(&alice, Some(&laptop_key)).unwrap();
        assert!(bob.peer_pq_key_alerts().unwrap().is_empty());
        bob.accept_group_invite(&chat).unwrap();
        assert_eq!(pins(&bob, &alice), both);

        // An invite from the laptop is accepted as it comes.
        let from_laptop = invite(&mut laptop, &mut bob).await;
        passes_with_bob(
            &relay,
            &mut [&mut phone, &mut laptop],
            &mut bob,
            &mut bob_cursor,
            4,
        )
        .await;
        bob.accept_group_invite(&from_laptop).unwrap();
        assert!(bob.peer_pq_key_alerts().unwrap().is_empty());

        // The laptop takes the phone's key, as a post-quantum device group
        // hands it over, and refreshes its leaves.
        drop(laptop.client);
        crate::tests::share_account_pq_key(
            &AccountHome::open(phone._dir.path()),
            &AccountHome::open(laptop._dir.path()),
            "alice",
        );
        laptop.client = boxed(|| laptop.app.client("alice")).await.unwrap();
        assert_eq!(own_key_hex(&laptop), phone_key);
        for group in [&chat, &from_laptop] {
            self_update(&mut laptop, group).await;
        }
        passes_with_bob(
            &relay,
            &mut [&mut phone, &mut laptop],
            &mut bob,
            &mut bob_cursor,
            4,
        )
        .await;
        for group in [&chat, &from_laptop] {
            assert_eq!(
                leaf_keys(&bob, group, &alice),
                [phone_key.clone(), phone_key.clone()]
            );
        }
        assert_eq!(pins(&bob, &alice), std::slice::from_ref(&phone_key));
        assert!(bob.peer_pq_key_alerts().unwrap().is_empty());
    })
    .await
}
