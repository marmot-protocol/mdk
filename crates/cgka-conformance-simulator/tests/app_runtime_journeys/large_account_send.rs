use std::time::{Duration, Instant};

use cgka_traits::{GroupId, SendAcceptDisposition};
use marmot_app::{
    AppCreateGroupOptions, LocalSendStatus, MarmotApp, MarmotAppConfig, MarmotAppRuntime,
};
use nostr_relay_builder::prelude::{
    BoxedFuture, Filter, PolicyResult, QueryPolicy, SingleLetterTag,
};
use nostr_relay_builder::{LocalRelay, RelayBuilder};
use tokio::sync::watch;
use tokio::time::timeout;

#[derive(Clone, Debug)]
struct GroupSweeps(watch::Sender<usize>);

impl QueryPolicy for GroupSweeps {
    fn admit_query<'a>(
        &'a self,
        query: &'a Filter,
        _: &'a std::net::SocketAddr,
    ) -> BoxedFuture<'a, PolicyResult> {
        if query.until.is_some()
            && query.ids.is_none()
            && query
                .generic_tags
                .contains_key(&SingleLetterTag::from_char('h').unwrap())
        {
            self.0.send_modify(|count| *count += 1);
        }
        Box::pin(async { PolicyResult::Accept })
    }
}

async fn publish(runtime: &MarmotAppRuntime, group: &GroupId, token: &str) {
    let receipt = runtime
        .submit_text("alice", group, token.into(), token.into())
        .await
        .unwrap();
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    loop {
        if let Some(LocalSendStatus::Completed(summary)) =
            runtime.local_send_status("alice", group, token).unwrap()
        {
            assert_eq!(summary.accept_disposition, SendAcceptDisposition::Published);
            assert_eq!(summary.message_ids, [receipt.message_id_hex]);
            return;
        }
        tick.tick().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "396-group startup and recovery acceptance case for #4091"]
async fn public_app_sends_during_large_account_startup_and_recovery() {
    let (observed, mut sweeps) = watch::channel(0);
    let mut relays = Vec::new();
    let mut urls = Vec::new();
    for _ in 0..3 {
        let relay =
            LocalRelay::new(RelayBuilder::default().query_policy(GroupSweeps(observed.clone())));
        relay.run().await.unwrap();
        urls.push(relay.url().await.to_string());
        relays.push(relay);
    }
    let dir = tempfile::tempdir().unwrap();
    let open = || {
        MarmotApp::with_relay_and_config(
            dir.path(),
            urls[0].clone(),
            MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        )
        .with_unvouched_relay_replies_for_test()
    };
    let healthy = {
        let app = open();
        marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let mut client = app.client("alice").await.unwrap();
        let mut healthy = None;
        for i in 0..396 {
            let group = client
                .create_group_with_options(
                    &format!("chat {i}"),
                    &[],
                    AppCreateGroupOptions {
                        relays: Some(vec![urls[i % urls.len()].clone()]),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .operation
                .unwrap();
            if i == 0 {
                healthy = Some(group);
            }
        }
        healthy.unwrap()
    };
    let runtime = MarmotAppRuntime::new(open());
    let initial_sweeps = *sweeps.borrow_and_update();
    let reopened = Instant::now();
    runtime.reconcile_accounts().await.unwrap();
    let ready = Instant::now();
    let first = timeout(
        Duration::from_secs(5),
        publish(&runtime, &healthy, "during startup"),
    )
    .await;
    let first_elapsed = ready.elapsed();
    let swept = timeout(
        Duration::from_secs(30),
        sweeps.wait_for(|count| *count >= initial_sweeps + 3),
    )
    .await
    .is_ok_and(|result| result.is_ok());
    let sweep_start = reopened.elapsed();
    let during = Instant::now();
    let second = timeout(
        Duration::from_secs(5),
        publish(&runtime, &healthy, "during recovery"),
    )
    .await;
    let second_elapsed = during.elapsed();
    sweeps.borrow_and_update();
    let continued = timeout(Duration::from_secs(30), sweeps.changed())
        .await
        .is_ok_and(|result| result.is_ok());
    runtime.shutdown_and_close().await.unwrap();
    eprintln!(
        "local ready {:?}; first send {first:?} in {first_elapsed:?}; observed group sweeps={swept} at {sweep_start:?}; second send {second:?} in {second_elapsed:?}; continued={continued}",
        ready - reopened
    );
    assert!(swept && continued, "no concurrent recovery observed");
    first.expect("send stalled behind unrelated group hydration");
    second.expect("send stalled during group recovery");
}
