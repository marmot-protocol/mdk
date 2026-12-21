use crate::media::attachment_resume::test_free_space;
use crate::media::tests::{
    attachment_worker_fixture_with_secret, http_ok_response, spawn_observed_http_response_on,
};
use crate::{AppClient, AttachmentLocalTarget, AttachmentTransferState, MarmotAppRuntime};
use cgka_traits::GroupId;
use cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY;
use std::path::PathBuf;
use tokio::sync::oneshot;

const BODY: &[u8] = b"attachment requested during recovery";

pub(super) struct Attachment {
    target: AttachmentLocalTarget,
    requested: oneshot::Receiver<()>,
    server: tokio::task::JoinHandle<()>,
    root: PathBuf,
}

impl Drop for Attachment {
    fn drop(&mut self) {
        self.server.abort();
        test_free_space::clear(&self.root);
    }
}

/// Seed the received message's projection. Its body exists only at the HTTP endpoint.
pub(super) fn prepare(
    client: &AppClient,
    group: &GroupId,
    listener: tokio::net::TcpListener,
) -> Attachment {
    let (epoch, secret) = client
        .runtime
        .exporter_secret_with_epoch(group, GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY, 32)
        .unwrap();
    let (mut reference, ciphertext) = attachment_worker_fixture_with_secret(BODY, secret.as_ref());
    let (url, requested, release, server) =
        spawn_observed_http_response_on(listener, http_ok_response(&ciphertext));
    release.send(()).unwrap();
    reference.source_epoch = epoch.0;
    reference.locators.push(crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("{url}/{}", reference.ciphertext_sha256),
    });
    let target = AttachmentLocalTarget {
        message_id_hex: "11".repeat(32),
        source_message_id_hex: "22".repeat(32),
        attachment_index: 0,
    };
    let now = crate::unix_now_seconds();
    client
        .app
        .account_storage(&client.state.label)
        .unwrap()
        .app_storage()
        .record_app_event(&storage_sqlite::StoredAppEvent {
            group_id_hex: hex::encode(group.as_slice()),
            message_id_hex: target.message_id_hex.clone(),
            source_message_id_hex: Some(target.source_message_id_hex.clone()),
            source_epoch: Some(epoch.0),
            direction: "received".into(),
            sender: "33".repeat(32),
            plaintext: String::new(),
            kind: 9,
            tags: vec![reference.imeta_tag()],
            recorded_at: now,
            received_at: now,
            origin_commit_id: None,
            moderation_grant: false,
            sender_signature_key: None,
        })
        .unwrap();
    let root = client.app.account_home().root().to_path_buf();
    test_free_space::set(&root, 1 << 40);
    Attachment {
        target,
        requested,
        server,
        root,
    }
}

impl Attachment {
    pub(super) async fn download(
        mut self,
        runtime: &MarmotAppRuntime,
        label: &str,
        group: &GroupId,
    ) {
        let updates = runtime
            .subscribe_attachment_transfers(label, group, vec![self.target.clone()])
            .await
            .unwrap();
        assert!(matches!(
            self.requested.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        let asset = runtime
            .request_explicit_attachment(label, group, self.target.clone())
            .await
            .unwrap()
            .expect("the host requested the projected attachment");
        (&mut self.requested)
            .await
            .expect("worker reached the blob server");
        (&mut self.server).await.unwrap();
        loop {
            let rows = updates
                .next()
                .await
                .unwrap()
                .expect("live transfer subscription");
            if let Some(row) = &rows[0] {
                match row.state {
                    AttachmentTransferState::Ready => break,
                    AttachmentTransferState::Failed | AttachmentTransferState::RetryExhausted => {
                        panic!("download ended in {:?}", row.state);
                    }
                    _ => {}
                }
            }
        }
        let bytes = runtime
            .read_attachment_asset(label, asset, 0, BODY.len() + 1)
            .await
            .unwrap()
            .expect("Ready attachment is readable");
        assert_eq!(bytes.as_slice(), BODY);
    }
}
