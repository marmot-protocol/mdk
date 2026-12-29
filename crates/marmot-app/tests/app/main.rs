#[path = "../support/benchmark.rs"]
mod benchmark;
#[path = "../support/limited_relay.rs"]
mod limited_relay;

mod audit_logs;
mod configuration;
mod create_dm_scaling;
mod cursor_persistence;
mod epoch_stall_backfill_audit;
#[cfg(marmot_app_feature = "test-policy-overrides")]
mod group_activity_reactions;
mod group_image_create;
mod malformed_445_drain;
mod next_event_backfill;
#[cfg(marmot_app_feature = "test-policy-overrides")]
mod partial_sync_summary;
#[cfg(marmot_app_feature = "test-policy-overrides")]
mod startup_hydration;
mod startup_scaling;
mod stickers;
mod sync_failure_public_api;

use marmot_app::{AppClient, MarmotApp, MarmotAppConfig, MarmotAppEvent};

fn test_unix_now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn open_store(dir: &tempfile::TempDir, relay_url: &str) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        dir.path(),
        relay_url.to_owned(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    )
}

async fn wait_for_event<F>(
    events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    deadline: std::time::Duration,
    mut matches_event: F,
) -> Result<(), tokio::time::error::Elapsed>
where
    F: FnMut(&MarmotAppEvent) -> bool,
{
    tokio::time::timeout(deadline, async {
        loop {
            let event = events.recv().await.unwrap();
            if matches_event(&event) {
                return;
            }
        }
    })
    .await
}

async fn publish_bob_key_package(app: &MarmotApp) {
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
}

async fn invite_bob(alice: &mut AppClient, name: &str, bob_id: &str) -> cgka_traits::GroupId {
    alice
        .create_group(name, &[bob_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members")
}

// Composed app boots and MLS commits need larger stacks on every thread in
// debug builds. Construct the future on the large stack too.
fn run_app_benchmark<F: Future<Output = ()>>(
    name: &'static str,
    body: impl FnOnce() -> F + Send + 'static,
) {
    benchmark::run(|| {
        std::thread::Builder::new()
            .name(name.to_owned())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(8 * 1024 * 1024)
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(body());
            })
            .unwrap()
            .join()
            .unwrap();
    });
}
