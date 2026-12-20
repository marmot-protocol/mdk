#[path = "../support/limited_relay.rs"]
mod limited_relay;

mod audit_logs;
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

async fn accept_joined_invite(
    runtime: &marmot_app::MarmotAppRuntime,
    account: &str,
    group: &cgka_traits::GroupId,
    deadline: std::time::Duration,
) {
    tokio::time::timeout(deadline, async {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(10));
        loop {
            tick.tick().await;
            match runtime.accept_group_invite(account, group).await {
                Err(marmot_app::AppError::AccountWorkerBusy) => {}
                result => break result.unwrap(),
            }
        }
    })
    .await
    .expect("worker accepts the invitation");
}
