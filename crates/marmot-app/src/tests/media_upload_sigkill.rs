//! A process killed while it uploads a media message: the message exists
//! nowhere, and the host's retry with the same client token sends it once.

use std::path::{Path, PathBuf};

use super::device_group::history_delivery::local_blossom;
use super::sigkill_child::SigkillChild;
use super::*;

const CHILD_DIR_ENV: &str = "MDK_MEDIA_SIGKILL_DIR";
const CHILD_BLOSSOM_ENV: &str = "MDK_MEDIA_SIGKILL_BLOSSOM";
const CHILD_GROUP_ENV: &str = "MDK_MEDIA_SIGKILL_GROUP";
const CHILD_TEST_NAME: &str = "tests::media_upload_sigkill::media_upload_sigkill_child";
const TOKEN: &str = "album";

fn app_at(dir: &Path, blossom_url: &str) -> (MarmotApp, Arc<ScriptedPushRelayClient>) {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let config = MarmotAppConfig::default()
        .with_deployment(MarmotDeployment {
            new_group_media_endpoints: vec![blossom_url.to_owned()],
            ..MarmotDeployment::neutral()
        })
        .with_allow_loopback_blob_endpoints(true);
    let app = MarmotApp::with_relay_and_config(dir, "wss://relay.example", config)
        .with_test_relay_client(relay.clone());
    (app, relay)
}

/// Two attachments in one message.
fn album(blossom_url: &str) -> MediaUploadRequest {
    MediaUploadRequest {
        attachments: [1_u8, 2]
            .map(|byte| MediaUploadAttachmentRequest {
                file_name: format!("{byte}.bin"),
                media_type: "application/octet-stream".into(),
                plaintext: vec![byte; 1024],
                dim: None,
                thumbhash: None,
            })
            .into(),
        caption: Some("album".into()),
        send: true,
        blossom_server: Some(blossom_url.to_owned()),
        message_tags: Vec::new(),
    }
}

fn albums(app: &MarmotApp) -> Vec<AppMessageRecord> {
    let mut messages = app.messages("alice").unwrap();
    messages.retain(|message| message.plaintext == "album");
    messages
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "spawned by the media upload sigkill test"]
async fn media_upload_sigkill_child() {
    let Some(dir) = std::env::var_os(CHILD_DIR_ENV) else {
        return;
    };
    let url = std::env::var(CHILD_BLOSSOM_ENV).expect("child blossom url env");
    let group = std::env::var(CHILD_GROUP_ENV).expect("child group env");
    let (app, _relay) = app_at(&PathBuf::from(dir), &url);
    let outcome = MarmotAppRuntime::new(app)
        .upload_media_with_client_token(
            "alice",
            &GroupId::new(hex::decode(group).unwrap()),
            album(&url),
            TOKEN.into(),
        )
        .await;
    panic!("the child was not killed: {:?}", outcome.err());
}

/// The kill lands with one attachment stored and the other in flight.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_media_send_killed_during_its_upload_is_sent_once_by_the_retry() {
    let blossom = local_blossom();
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let (app, _relay) = app_at(dir.path(), &blossom.url);
    let mut client = app.client("alice").await.unwrap();
    let group = create_test_group(&mut client, "killed upload", &[]).await;
    drop(client);
    app.close_storage().unwrap();

    let mut first = blossom.hold_upload();
    let mut second = blossom.hold_upload();
    let group_hex = hex::encode(group.as_slice());
    let child = SigkillChild::spawn(
        CHILD_TEST_NAME,
        &[
            (CHILD_DIR_ENV, dir.path().to_str().expect("utf-8 tempdir")),
            (CHILD_BLOSSOM_ENV, &blossom.url),
            (CHILD_GROUP_ENV, &group_hex),
        ],
    );
    child
        .kill_when_notified(async {
            first.entered().await;
            first.release_and_wait_stored().await;
            second.entered().await;
        })
        .await;
    second.release_and_wait_stored().await;
    assert_eq!(blossom.blobs.lock().unwrap().len(), 2);

    let (app, relay) = app_at(dir.path(), &blossom.url);
    let storage = app.account_storage("alice").unwrap().app_storage();
    assert!(
        storage
            .local_submission(&group_hex, TOKEN)
            .unwrap()
            .is_none(),
        "nothing was queued to send"
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    // A message sent first shows the reopened queue works, and holds nothing
    // of the killed send.
    runtime
        .send_message("alice", &group, b"after".to_vec())
        .await
        .unwrap();
    assert!(albums(&app).is_empty());
    let chat_messages = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
            .count()
    };
    let published = chat_messages();

    let send = || {
        runtime.upload_media_with_client_token(
            "alice",
            &group,
            album(&blossom.url),
            TOKEN.to_owned(),
        )
    };
    let (uploaded, accepted) = send().await.unwrap();
    assert_eq!(uploaded.attachments.len(), 2);
    tokio::time::timeout(Duration::from_secs(30), async {
        while !matches!(
            runtime.local_send_status("alice", &group, TOKEN).unwrap(),
            Some(LocalSendStatus::Completed(_))
        ) {
            runtime.drain_in_flight_work().await.unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the retry is sent");
    assert_eq!(send().await.unwrap(), (uploaded, accepted.clone()));
    let sent = albums(&app);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].message_id_hex, accepted.unwrap().message_id_hex);
    assert_eq!(chat_messages(), published + 1);
    runtime.shutdown_and_close().await.unwrap();
}
