//! A media message sent on a branch that then loses to a longer rival: its
//! media secret is that branch's, so no member of the winning branch can open
//! it. Sender and recipient both withdraw it, and nobody sends it again.

use super::rival_branch_leave::Fork;
use super::*;

const CAPTION: &str = "photo from the losing branch";

#[test]
fn media_sent_on_a_losing_branch_is_withdrawn_everywhere_and_not_sent_again() {
    run_composed_app_runtime_test("rival-branch-media", || async {
        let mut fork = Fork::new().await;
        let start = fork.published();
        fork.clients[1]
            .update_group_profile(&fork.group, Some("losing branch"), None)
            .await
            .unwrap();
        let pin = fork.clients[1].runtime.epoch_pin(&fork.group).unwrap();
        let reference = MediaAttachmentReference {
            locators: vec![MediaLocator {
                kind: "blossom-v1".to_owned(),
                value: format!("https://media.example/{}.bin", "66".repeat(32)),
            }],
            ciphertext_sha256: "66".repeat(32),
            plaintext_sha256: "14".repeat(32),
            nonce_hex: "25".repeat(12),
            file_name: "photo.png".to_owned(),
            media_type: "image/png".to_owned(),
            version: "encrypted-media-v2".to_owned(),
            source_epoch: pin.epoch.0,
            source_epoch_identity: Some(hex::encode(pin.identity)),
            dim: None,
            thumbhash: None,
        };
        fork.clients[1]
            .send_media_attachments(&fork.group, vec![reference], Some(CAPTION.to_owned()))
            .await
            .unwrap();
        let losing = fork.published_since(start);
        deliver_events(&mut fork.clients[2], &losing).await;
        fork.advance(2).await;
        for member in [1, 2] {
            let photo = photo(&fork, member).expect("the photo is shown");
            assert!(photo.media.is_some());
            assert_eq!(photo.invalidation_status, None);
        }

        let rival = fork.longer_rival().await;
        let published = fork.published();
        for member in [1, 2] {
            deliver_events(&mut fork.clients[member], &rival).await;
        }
        fork.settle(&[1, 2]).await;
        for restarted in [false, true] {
            for member in [1, 2] {
                if restarted {
                    fork.restart(member).await;
                    fork.advance(member).await;
                }
                assert_eq!(fork.epoch(member), fork.epoch(0));
                assert_eq!(fork.name(member), fork.name(0));
                let photo = photo(&fork, member).expect("the photo stays as a tombstone");
                assert!(
                    photo.invalidation_status.is_some(),
                    "member {member}, restarted {restarted}"
                );
            }
            assert_eq!(fork.published(), published, "restarted {restarted}");
        }

        // alice never held the losing branch; its photo does not reach her.
        deliver_events(&mut fork.clients[0], &losing).await;
        fork.settle(&[0]).await;
        assert!(photo(&fork, 0).is_none_or(|photo| photo.invalidation_status.is_some()));
    });
}

fn photo(fork: &Fork, member: usize) -> Option<TimelineMessageRecord> {
    let label = fork.label(member);
    let row = fork
        .app
        .messages(label)
        .unwrap()
        .into_iter()
        .find(|row| row.plaintext == CAPTION)?;
    fork.app
        .timeline_message(label, &row.group_id_hex, &row.message_id_hex)
        .unwrap()
}
