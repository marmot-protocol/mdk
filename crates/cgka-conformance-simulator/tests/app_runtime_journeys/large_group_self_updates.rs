//! Own-leaf rotations that come due together. A new member rotates its leaf
//! once after joining, so in a group formed by one bulk invite those rotations
//! can meet: each member commits against the same epoch and the group forks.

use std::time::Duration;

use cgka_conformance_simulator::{AppRuntimeHarness, ConvergenceSubject, SubjectUpdateGroupData};

use super::{
    TestResult, Timeline, close_clients, create_group, expect_timeline, finish_journey,
    journey_artifacts, push_all, save, send,
};

/// More than ten, where post-join rotations are spread out by group size.
const MEMBERS: usize = 20;
const RACERS: usize = 4;
/// Four contested rotations of a few seconds each.
const ROTATION_BUDGET: Duration = Duration::from_secs(300);

async fn race(
    subject: &mut AppRuntimeHarness,
    clients: &[String],
    out: &std::path::Path,
) -> TestResult {
    subject.hold_maintenance().await?;
    create_group(subject, "main", "race", clients, &clients[..1]).await?;
    let group = subject.scenario_group_id("main")?;
    let start = subject.probe("alice")?.epoch(&group).await?;
    let admitted = subject.relay_admitted_mls_messages(None).await?;

    // No racer is an admin, and each owes exactly one rotation. A racer counts
    // its own as done once the relay takes it, and owes it again when the group
    // settles on another branch, so only a settled group tells.
    let racers = &clients[1..=RACERS];
    let rotated = start + RACERS as u64;
    subject.release_maintenance(racers).await?;
    let deadline = tokio::time::Instant::now() + ROTATION_BUDGET;
    loop {
        subject.run_due_maintenance_together(racers).await?;
        let settled = subject
            .await_observable_settlement(clients, ROTATION_BUDGET)
            .await?;
        let epoch = settled[0].protocol.epoch;
        let mut owed = Vec::new();
        for racer in racers {
            owed.extend(subject.probe(racer)?.open_maintenance(&group).await?);
        }
        if owed.is_empty() && epoch == rotated {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            save(out, "contest.json", &settled)?;
            return Err(format!("settled at epoch {epoch}, not {rotated}; owed: {owed:?}").into());
        }
    }
    let commits = subject.relay_admitted_mls_messages(None).await? - admitted;
    if commits <= RACERS {
        return Err(
            format!("no rotation lost a race: {commits} commits for {RACERS} epochs").into(),
        );
    }

    // The group works afterwards, for a member that raced and one that did not.
    let mut expected = clients
        .iter()
        .map(|client| (client.clone(), Vec::new()))
        .collect::<Timeline>();
    for sender in [&racers[RACERS - 1], &clients[MEMBERS - 1]] {
        let payload = format!("after the race from {sender}");
        send(subject, sender, &payload).await?;
        push_all(&mut expected, &payload);
    }
    subject
        .update_group_data(SubjectUpdateGroupData {
            action_id: "rename",
            client: "alice",
            name: Some("settled"),
            description: None,
            pending: "rename",
        })
        .await?;
    expect_timeline(subject, &expected, out, "delivered.json").await?;
    let last = subject.probe("alice")?.epoch(&group).await?;
    if last != rotated + 1 {
        return Err(format!("epoch {last} after the rename: a rotation landed twice").into());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(
    not(feature = "test-policy-overrides"),
    ignore = "waits out the real-time quiet window and jitter; run under test-policy-overrides"
)]
async fn public_app_simultaneous_self_updates_each_land_once_in_a_large_group() {
    assert!(AppRuntimeHarness::honors_maintenance_timing_override());
    let artifacts = journey_artifacts("app-large-group-self-updates-");
    let clients = std::iter::once("alice".to_owned())
        .chain((1..MEMBERS).map(|index| format!("member-{index:02}")))
        .collect::<Vec<_>>();
    let mut subject = AppRuntimeHarness::new_with_immediate_maintenance(&clients)
        .await
        .expect("public runtime setup");
    let result = race(&mut subject, &clients, artifacts.path()).await;
    let close_errors = close_clients(&mut subject, &clients).await;
    subject.shutdown().await.expect("app shutdown");
    drop(subject);
    finish_journey(
        artifacts,
        "simultaneous self-updates",
        result,
        &close_errors,
        true,
    );
}
