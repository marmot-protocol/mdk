//! Post-quantum multi-device public-app acceptance journeys (Wave 2C / Tier 2 #5):
//!
//! 1. PQ device pairing + `0x0020` device group (`0x800e` + `0x8011` + `0x800d`),
//!    `kind 478` PQ seed sync (including offline/restart window), and unlinked
//!    sign-in PQ mismatch alerting (`other_pq_key`).
//! 2. Multi-device staggered `ReInit` (`0x0001 -> 0x0020`) with a PQ laptop,
//!    classical-only phone, Bob, and notes-to-self, including a restart/offline
//!    window during Phase 1 -> Phase 2 handoff (`test-policy-overrides`).
//! 3. `0x800d` same-account device removal across real separate OS processes
//!    (removal racing an admin commit + mutual-removal race).
//! 4. Multi-device peer PQ key pinning: `PeerPqKeyUnconfirmed` refusal,
//!    `PeerPqKeyAlert` on Welcome and Commit, reorg-back alert clearing, and
//!    user confirmation flow.
//! 5. Push-v2 KEM hold & anti-downgrade (`post_quantum_push_hold`): holding
//!    new groups and ReInit on `0x0001` without a server KEM key, then pinning
//!    the server KEM key to unblock native `0x0020` founding and ReInit
//!    auto-upgrade (`test-policy-overrides`).
//!
//! All journeys run strictly on loopback (local relay + loopback Blossom, zero
//! production endpoints) with outcome-only assertions.

use std::{collections::BTreeSet, error::Error, time::Duration};

use cgka_conformance_simulator::{
    AppParticipantSpec, AppRuntimeHarness, ConvergenceSubject, ScenarioMessageSelectorV2,
    SubjectInviteMembers, assert_default_protocol_projection_pq,
    expected_default_app_ciphersuite_id,
};
use cgka_traits::GroupId;
use cgka_traits::app_components::{
    ACCOUNT_DEVICES_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
    DEVICE_ROSTER_COMPONENT_ID, GROUP_REINIT_COMPONENT_ID,
};
use marmot_app::{
    AppGroupMlsState, MarmotDeployment, PeerPqKeyAlertSource, PushPlatform, ReInitAutoUpgradeTiers,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const STEP_BUDGET: Duration = Duration::from_secs(120);
const SETTLEMENT: Duration = Duration::from_secs(60);
const POLL_PACING: Duration = Duration::from_millis(100);

/// Pace cross-process convergence polling so child `cgka-conformance-node`
/// workers are not starved by tight RPC spin loops on loaded runners.
async fn pace_convergence_poll() {
    tokio::time::sleep(POLL_PACING).await;
}

fn labels(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn assert_pq_suite_configured() -> u16 {
    let expected = expected_default_app_ciphersuite_id();
    assert!(
        cgka_engine::provider::is_post_quantum_ciphersuite_id(expected),
        "PQ multi-device journeys require an operated post-quantum suite (got 0x{expected:04x})"
    );
    expected
}

async fn primary_slot_hex(subject: &AppRuntimeHarness, client: &str) -> TestResult<String> {
    let status = subject.probe(client)?.device_security_status().await?;
    status
        .key_package_slots
        .first()
        .and_then(|slot| slot.slot_id_hex.clone())
        .ok_or_else(|| format!("{client} has no primary KeyPackage slot").into())
}

async fn wait_for_unified_pq_key(
    subject: &mut AppRuntimeHarness,
    devices: &[String],
    expected_key_hash: &str,
) -> TestResult {
    let deadline = tokio::time::Instant::now() + STEP_BUDGET;
    loop {
        subject.catch_up(devices).await?;
        subject.run_due_maintenance(devices).await?;
        subject.catch_up(devices).await?;
        let mut all_matched = true;
        for device in devices {
            let status = subject.probe(device)?.device_security_status().await?;
            let own_matches = status.account_pq_key_hash_hex.as_deref() == Some(expected_key_hash);
            let slots_match = !status.key_package_slots.is_empty()
                && status.key_package_slots.iter().all(|slot| {
                    slot.published
                        && slot.account_pq_key_hash_hex.as_deref() == Some(expected_key_hash)
                });
            let roster_matches = status
                .device_group
                .as_ref()
                .is_some_and(|group| group.devices.len() == devices.len());
            if !(own_matches && slots_match && roster_matches) {
                all_matched = false;
                break;
            }
        }
        if all_matched {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("linked devices did not converge on the unified account PQ key".into());
        }
        pace_convergence_poll().await;
    }
}

async fn wait_for_group_leaf_count(
    subject: &mut AppRuntimeHarness,
    group: &GroupId,
    participants: &[String],
    expected_members: usize,
    expected_leaves: u32,
) -> TestResult<Vec<AppGroupMlsState>> {
    let deadline = tokio::time::Instant::now() + STEP_BUDGET;
    loop {
        subject.catch_up(participants).await?;
        subject.run_due_maintenance(participants).await?;
        subject.catch_up(participants).await?;
        let mut states = Vec::with_capacity(participants.len());
        let mut ready = true;
        for participant in participants {
            match subject.probe(participant)?.group_mls_state(group).await {
                Ok(state) => {
                    if state.member_count != expected_members || state.leaf_count != expected_leaves
                    {
                        ready = false;
                    }
                    states.push(state);
                }
                Err(_) => {
                    ready = false;
                }
            }
        }
        if ready
            && states.len() == participants.len()
            && states
                .first()
                .is_some_and(|first| states.iter().all(|s| s.epoch == first.epoch))
        {
            return Ok(states);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "group did not converge to member_count={expected_members}, leaf_count={expected_leaves}: {states:?}"
            )
            .into());
        }
        pace_convergence_poll().await;
    }
}

async fn wait_for_plaintexts(
    subject: &mut AppRuntimeHarness,
    group: &GroupId,
    participants: &[String],
    expected: &[&str],
) -> TestResult {
    let deadline = tokio::time::Instant::now() + SETTLEMENT;
    loop {
        subject.catch_up(participants).await?;
        let mut all_present = true;
        for participant in participants {
            let (_, texts) = subject.probe(participant)?.chat_view(group, None).await?;
            for needle in expected {
                if !texts.iter().any(|text| text == needle) {
                    all_present = false;
                    break;
                }
            }
            if !all_present {
                break;
            }
        }
        if all_present {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(
                format!("expected messages {expected:?} did not reach every device").into(),
            );
        }
        pace_convergence_poll().await;
    }
}

async fn wait_for_pending_invite_and_accept(
    subject: &mut AppRuntimeHarness,
    invitee: &str,
    group: &GroupId,
) -> TestResult {
    let deadline = tokio::time::Instant::now() + SETTLEMENT;
    let group_hex = hex::encode(group.as_slice());
    let single = vec![invitee.to_owned()];
    loop {
        subject.catch_up(&single).await?;
        let rows = subject.probe(invitee)?.chat_list().await?;
        if let Some(row) = rows.iter().find(|row| row.group_id_hex == group_hex) {
            if !row.pending_confirmation {
                return Ok(());
            }
            match subject.probe(invitee)?.accept_group_invite(group).await {
                Ok(()) => return Ok(()),
                Err(error) if error.message.contains("account_worker_busy") => {}
                Err(error) => return Err(error.into()),
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("{invitee} did not receive invite for {group_hex}").into());
        }
        pace_convergence_poll().await;
    }
}

async fn wait_for_pending_invite_only(
    subject: &mut AppRuntimeHarness,
    invitee: &str,
    group: &GroupId,
) -> TestResult {
    let deadline = tokio::time::Instant::now() + SETTLEMENT;
    let group_hex = hex::encode(group.as_slice());
    let single = vec![invitee.to_owned()];
    loop {
        subject.catch_up(&single).await?;
        let rows = subject.probe(invitee)?.chat_list().await?;
        if rows
            .iter()
            .any(|row| row.group_id_hex == group_hex && row.pending_confirmation)
        {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("{invitee} did not see pending invite for {group_hex}").into());
        }
        pace_convergence_poll().await;
    }
}

async fn shutdown_harness(mut subject: AppRuntimeHarness) -> TestResult {
    let labels = subject.participant_labels();
    for client in &labels {
        let _ = subject.set_online(client, false).await;
    }
    subject.shutdown().await?;
    Ok(())
}

/// Journey 1: PQ device pairing + `0x0020` device group (`0x800e` + `0x8011` +
/// `0x800d`) + `kind 478` PQ seed sync (including an offline/restart window) +
/// unlinked sign-in PQ mismatch alerting (`other_pq_key`).
async fn journey_01_pq_device_pairing_and_seed_sync() -> TestResult {
    let expected_pq = assert_pq_suite_configured();
    let specs = vec![
        AppParticipantSpec::pq("alice:phone", "alice"),
        AppParticipantSpec::pq("alice:laptop", "alice"),
        AppParticipantSpec::pq("bob", "bob"),
    ];
    let mut subject = AppRuntimeHarness::new_multi_device(&specs).await?;

    let result: TestResult = async {
        assert_eq!(
            subject.account_identity("alice:phone")?,
            subject.account_identity("alice:laptop")?,
            "sibling devices must share Alice's Nostr account id"
        );
        assert_ne!(
            subject.account_identity("alice:phone")?,
            subject.account_identity("bob")?
        );

        let phone_key_before = subject
            .probe("alice:phone")?
            .device_security_status()
            .await?
            .account_pq_key_hash_hex
            .ok_or("alice:phone missing initial PQ key hash")?;
        let laptop_key_before = subject
            .probe("alice:laptop")?
            .device_security_status()
            .await?
            .account_pq_key_hash_hex
            .ok_or("alice:laptop missing initial PQ key hash")?;
        assert_ne!(
            phone_key_before, laptop_key_before,
            "fresh unlinked devices must start with independent ML-DSA-44 seeds"
        );

        // Alice's phone chats with Bob first so Bob pins Alice's founding PQ key.
        let bob_account = subject.account_identity("bob")?.to_owned();
        let chat = subject
            .probe("alice:phone")?
            .create_group("pq-pairing-chat", &[bob_account])
            .await?;
        subject.register_scenario_group("chat", chat.clone());
        wait_for_pending_invite_and_accept(&mut subject, "bob", &chat).await?;
        let initial_states =
            wait_for_group_leaf_count(&mut subject, &chat, &labels(&["alice:phone", "bob"]), 2, 2)
                .await?;
        assert_eq!(initial_states[0].ciphersuite, expected_pq);
        assert!(subject.probe("bob")?.peer_pq_key_alerts().await?.is_empty());

        // Pair alice:laptop from alice:phone via the real 7-emoji code exchange.
        subject
            .link_devices("alice:phone", "alice:laptop", "Laptop", STEP_BUDGET)
            .await?;

        // Verify 0x0020 device group with 0x800e + 0x8011 + 0x800d and unified
        // PQ key after kind-478 seed sync.
        let pair = labels(&["alice:phone", "alice:laptop"]);
        wait_for_unified_pq_key(&mut subject, &pair, &phone_key_before).await?;
        for device in &pair {
            let status = subject.probe(device)?.device_security_status().await?;
            let dg = status
                .device_group
                .as_ref()
                .ok_or("device group missing after pairing")?;
            assert_eq!(dg.ciphersuite, expected_pq);
            assert!(dg.post_quantum);
            for required in [
                DEVICE_ROSTER_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
                ACCOUNT_DEVICES_COMPONENT_ID,
            ] {
                assert!(
                    dg.required_app_components.contains(&required),
                    "{device} device group missing required component 0x{required:04x}: {:?}",
                    dg.required_app_components
                );
            }
        }

        // Because SEED_HOLD_SECS held back alice:laptop's private KeyPackages
        // until it adopted phone's seed, Bob's chat gains laptop's leaf under
        // Alice's ONE unified PQ key with zero PeerPqKeyAlerts on Bob.
        let trio = labels(&["alice:phone", "alice:laptop", "bob"]);
        let trio_states = wait_for_group_leaf_count(&mut subject, &chat, &trio, 2, 3).await?;
        assert_eq!(trio_states[0].ciphersuite, expected_pq);
        assert!(
            subject.probe("bob")?.peer_pq_key_alerts().await?.is_empty(),
            "Bob must see zero PQ key alerts when sibling syncs seed before joining chat"
        );

        // Spawn an unlinked 3rd device (alice:tablet) with its own PQ seed and
        // verify unlinked sign-in PQ mismatch alerting (`other_pq_key == true`).
        subject
            .spawn_sibling_device("alice:tablet", "alice:phone", false)
            .await?;
        let tablet_slot = primary_slot_hex(&subject, "alice:tablet").await?;
        let tablet_key_initial = subject
            .probe("alice:tablet")?
            .device_security_status()
            .await?
            .account_pq_key_hash_hex
            .ok_or("alice:tablet missing initial PQ key hash")?;
        assert_ne!(tablet_key_initial, phone_key_before);

        let deadline = tokio::time::Instant::now() + SETTLEMENT;
        loop {
            subject.catch_up(&labels(&["alice:phone"])).await?;
            let sign_ins = subject.probe("alice:phone")?.check_sign_ins().await?;
            if let Some(entry) = sign_ins.iter().find(|item| item.slot_id_hex == tablet_slot) {
                assert!(
                    entry.other_pq_key,
                    "unlinked sibling with a distinct PQ key must set other_pq_key=true: {entry:?}"
                );
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("alice:phone did not detect unlinked alice:tablet sign-in".into());
            }
        }

        // Pair alice:tablet directly with alice:phone (with alice:laptop
        // offline so alice:phone deterministically answers the pairing request
        // and becomes tablet's `linked_by`), pausing alice:phone's background
        // maintenance so kind-478 seed upkeep cannot fire before alice:tablet
        // goes offline.
        subject.set_online("alice:laptop", false).await?;
        subject.probe("alice:phone")?.pause_maintenance().await?;
        let phone_and_tablet = labels(&["alice:phone", "alice:tablet"]);
        subject.probe("alice:tablet")?.start_device_link().await?;
        let prompt_id = {
            let deadline = tokio::time::Instant::now() + STEP_BUDGET;
            loop {
                subject.catch_up(&phone_and_tablet).await?;
                let phone_snap = subject.probe("alice:phone")?.device_link_snapshot().await?;
                let tablet_snap = subject
                    .probe("alice:tablet")?
                    .device_link_snapshot()
                    .await?;
                if let (Some(prompt), Some(tablet_code)) = (
                    phone_snap
                        .prompts
                        .iter()
                        .find(|p| p.state == "comparing" && p.code.is_some()),
                    tablet_snap.new_device_code.as_ref(),
                ) && tablet_snap.new_device_state.as_deref() == Some("comparing")
                {
                    assert_eq!(prompt.code.as_ref(), Some(tablet_code));
                    break prompt.prompt_id.clone();
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err("alice:tablet pairing did not reach Comparing".into());
                }
            }
        };
        subject
            .probe("alice:phone")?
            .link_device(&prompt_id, "Tablet", true, true)
            .await?;
        subject
            .probe("alice:tablet")?
            .confirm_device_link_match()
            .await?;

        // Wait until alice:tablet joins the device group AND commits its own
        // tagged leaf (and alice:phone catches up to that commit), while
        // holding off alice:phone's seed upkeep until tablet is offline.
        let before_tablet_join = subject.relay_admitted_mls_messages(None).await?;
        let mut saw_tablet_commit = false;
        let mut quiet_rounds = 0u8;
        let deadline = tokio::time::Instant::now() + STEP_BUDGET;
        loop {
            let before_round = subject.relay_admitted_mls_messages(None).await?;
            subject.catch_up(&phone_and_tablet).await?;
            subject
                .run_due_maintenance(&labels(&["alice:tablet"]))
                .await?;
            subject.catch_up(&phone_and_tablet).await?;
            let after_round = subject.relay_admitted_mls_messages(None).await?;
            let tablet_devices = subject.probe("alice:tablet")?.linked_devices().await?;
            let phone_devices = subject.probe("alice:phone")?.linked_devices().await?;
            if after_round > before_tablet_join {
                saw_tablet_commit = true;
            }
            if tablet_devices.len() == 3 && phone_devices.len() == 3 && saw_tablet_commit {
                if after_round == before_round {
                    quiet_rounds += 1;
                    if quiet_rounds >= 2 {
                        break;
                    }
                } else {
                    quiet_rounds = 0;
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(
                    "alice:tablet did not join the 3-device group and publish its tagged leaf"
                        .into(),
                );
            }
        }

        // Verify alice:tablet still holds its original unlinked PQ key (no
        // kind-478 seed adopted yet), take alice:tablet offline, resume
        // alice:phone's maintenance so kind-478 is published while tablet is
        // closed, then reopen tablet with phone offline and verify retained
        // seed adoption + persistence.
        let tablet_before_offline = subject
            .probe("alice:tablet")?
            .device_security_status()
            .await?;
        assert_eq!(
            tablet_before_offline.account_pq_key_hash_hex.as_deref(),
            Some(tablet_key_initial.as_str()),
            "alice:tablet must still hold its unlinked PQ key before the offline window"
        );
        assert_ne!(
            tablet_before_offline.account_pq_key_hash_hex.as_deref(),
            Some(phone_key_before.as_str()),
            "kind-478 seed must not be adopted before alice:tablet goes offline"
        );
        subject.set_online("alice:tablet", false).await?;
        subject.probe("alice:phone")?.resume_maintenance().await?;
        let before_seed_publish = subject.relay_admitted_mls_messages(None).await?;
        let mut seed_quiet_rounds = 0u8;
        let deadline = tokio::time::Instant::now() + STEP_BUDGET;
        loop {
            let before_round = subject.relay_admitted_mls_messages(None).await?;
            subject.catch_up(&labels(&["alice:phone"])).await?;
            subject
                .run_due_maintenance(&labels(&["alice:phone"]))
                .await?;
            let after_round = subject.relay_admitted_mls_messages(None).await?;
            if after_round > before_seed_publish {
                if after_round == before_round {
                    seed_quiet_rounds += 1;
                    if seed_quiet_rounds >= 2 {
                        break;
                    }
                } else {
                    seed_quiet_rounds = 0;
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(
                    "alice:phone did not publish kind-478 seed MLS message while alice:tablet was offline"
                        .into(),
                );
            }
        }
        // Take alice:phone offline BEFORE bringing alice:tablet back online
        // (with alice:laptop already offline) so alice:tablet can adopt the
        // kind-478 seed only from retained relay storage published during its
        // offline window, never via live retransmission after reopen.
        subject.set_online("alice:phone", false).await?;
        subject.set_online("alice:tablet", true).await?;
        let tablet_only = labels(&["alice:tablet"]);
        let deadline = tokio::time::Instant::now() + STEP_BUDGET;
        loop {
            subject.catch_up(&tablet_only).await?;
            subject.run_due_maintenance(&tablet_only).await?;
            subject.catch_up(&tablet_only).await?;
            let status = subject
                .probe("alice:tablet")?
                .device_security_status()
                .await?;
            let own_matches =
                status.account_pq_key_hash_hex.as_deref() == Some(phone_key_before.as_str());
            let slots_match = !status.key_package_slots.is_empty()
                && status.key_package_slots.iter().all(|slot| {
                    slot.published
                        && slot.account_pq_key_hash_hex.as_deref()
                            == Some(phone_key_before.as_str())
                });
            let roster_matches = status
                .device_group
                .as_ref()
                .is_some_and(|group| group.devices.len() == 3);
            if own_matches && slots_match && roster_matches {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(
                    "alice:tablet did not adopt kind-478 seed from retained relay storage while linker was offline"
                        .into(),
                );
            }
        }

        subject.set_online("alice:phone", true).await?;
        subject.set_online("alice:laptop", true).await?;

        let all_alice = labels(&["alice:phone", "alice:laptop", "alice:tablet"]);
        wait_for_unified_pq_key(&mut subject, &all_alice, &phone_key_before).await?;

        // Restart alice:tablet again and assert the adopted PQ key persists.
        subject.reopen("alice:tablet").await?;
        let tablet_after_restart = subject
            .probe("alice:tablet")?
            .device_security_status()
            .await?;
        assert_eq!(
            tablet_after_restart.account_pq_key_hash_hex.as_deref(),
            Some(phone_key_before.as_str()),
            "adopted PQ account key must persist across restart"
        );

        // Once linked, alice:tablet is no longer flagged as an unrecognized
        // other_pq_key sign-in on alice:phone.
        let remaining_sign_ins = subject.probe("alice:phone")?.check_sign_ins().await?;
        assert!(
            !remaining_sign_ins
                .iter()
                .any(|item| item.slot_id_hex == tablet_slot && item.other_pq_key),
            "linked tablet must no longer be flagged other_pq_key: {remaining_sign_ins:?}"
        );

        // Verify Bob's chat now has all 4 leaves, zero alerts, and end-to-end messaging.
        let everyone = labels(&["alice:phone", "alice:laptop", "alice:tablet", "bob"]);
        let final_states = wait_for_group_leaf_count(&mut subject, &chat, &everyone, 2, 4).await?;
        assert_eq!(final_states[0].ciphersuite, expected_pq);
        assert!(subject.probe("bob")?.peer_pq_key_alerts().await?.is_empty());

        subject
            .probe("alice:tablet")?
            .send_message(&chat, "hello-from-synced-tablet")
            .await?;
        wait_for_plaintexts(
            &mut subject,
            &chat,
            &everyone,
            &["hello-from-synced-tablet"],
        )
        .await?;
        Ok(())
    }
    .await;

    shutdown_harness(subject).await?;
    result
}

/// Journey 2: Multi-device staggered `ReInit` (`0x0001 -> 0x0020`).
/// Alice has a PQ laptop + classical-only phone chatting with Bob and sharing
/// notes-to-self; upgrade holds on `0x0001` while phone lacks `0x0020`, then
/// once phone upgrades, automatic `ReInit` moves both chats to `0x0020` +
/// `0x8010` + `0x8011` with sibling auto-accept across a Phase 1 -> Phase 2
/// offline/restart window.
async fn journey_02_staggered_reinit_upgrade_across_devices() -> TestResult {
    let expected_pq = assert_pq_suite_configured();
    let specs = vec![
        AppParticipantSpec::classical("alice:phone", "alice"),
        AppParticipantSpec::classical("alice:laptop", "alice"),
        AppParticipantSpec::pq("bob", "bob"),
    ];
    let mut subject =
        AppRuntimeHarness::new_multi_device_with_immediate_maintenance(&specs).await?;

    let result: TestResult = async {
        // Pair both classical Alice devices first into a 0x0001 device group.
        subject
            .link_devices("alice:phone", "alice:laptop", "Laptop", STEP_BUDGET)
            .await?;
        let dg = subject
            .probe("alice:phone")?
            .device_security_status()
            .await?
            .device_group
            .ok_or("classical device group missing")?;
        assert_eq!(dg.ciphersuite, cgka_traits::DEFAULT_CIPHERSUITE_ID);
        assert!(!dg.post_quantum);

        // Upgrade alice:laptop to PQ (with ReInit tiers enabled) while
        // alice:phone stays classical-only [0x0001].
        subject
            .reopen_post_quantum("alice:laptop", ReInitAutoUpgradeTiers::all())
            .await?;

        let bob_account = subject.account_identity("bob")?.to_owned();
        let alice_devices = labels(&["alice:phone", "alice:laptop"]);
        let everyone = labels(&["alice:phone", "alice:laptop", "bob"]);

        // Create both Bob's chat and Alice's notes-to-self while phone is classical.
        let chat = subject
            .probe("alice:laptop")?
            .create_group("staggered-reinit-chat", &[bob_account])
            .await?;
        wait_for_pending_invite_and_accept(&mut subject, "bob", &chat).await?;
        let notes = subject
            .probe("alice:laptop")?
            .create_group("alice-notes", &[])
            .await?;

        let chat_before = wait_for_group_leaf_count(&mut subject, &chat, &everyone, 2, 3).await?;
        let notes_before =
            wait_for_group_leaf_count(&mut subject, &notes, &alice_devices, 1, 2).await?;
        assert!(
            chat_before
                .iter()
                .all(|s| s.ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID),
            "chat must start on 0x0001 while alice:phone is classical-only"
        );
        assert!(
            notes_before
                .iter()
                .all(|s| s.ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID),
            "notes-to-self must start on 0x0001 while alice:phone is classical-only"
        );
        subject
            .probe("alice:phone")?
            .send_message(&chat, "chat-before-reinit")
            .await?;
        subject
            .probe("alice:phone")?
            .send_message(&notes, "notes-before-reinit")
            .await?;
        wait_for_plaintexts(&mut subject, &chat, &everyone, &["chat-before-reinit"]).await?;
        wait_for_plaintexts(&mut subject, &notes, &alice_devices, &["notes-before-reinit"]).await?;

        // Drive multiple maintenance rounds while alice:phone still lacks 0x0020:
        // neither chat nor notes may upgrade prematurely.
        for _ in 0..4 {
            subject.run_due_maintenance(&everyone).await?;
            subject.catch_up(&everyone).await?;
        }
        let chat_orig_hex = hex::encode(chat.as_slice());
        let notes_orig_hex = hex::encode(notes.as_slice());
        for participant in &everyone {
            let state = subject.probe(participant)?.group_mls_state(&chat).await?;
            assert_eq!(state.group_id_hex, chat_orig_hex);
            assert_eq!(
                state.ciphersuite,
                cgka_traits::DEFAULT_CIPHERSUITE_ID,
                "chat must hold on 0x0001 while alice:phone lacks 0x0020"
            );
        }
        for device in &alice_devices {
            let state = subject.probe(device)?.group_mls_state(&notes).await?;
            assert_eq!(state.group_id_hex, notes_orig_hex);
            assert_eq!(
                state.ciphersuite,
                cgka_traits::DEFAULT_CIPHERSUITE_ID,
                "notes must hold on 0x0001 while alice:phone lacks 0x0020"
            );
        }

        // Snapshot the pre-upgrade epochs BEFORE reopening alice:phone as PQ or
        // scheduling manual self-updates so background maintenance cannot race
        // ahead of the baseline reading.
        let chat_epoch_pre = subject
            .probe("alice:phone")?
            .group_mls_state(&chat)
            .await?
            .epoch;
        let notes_epoch_pre = subject
            .probe("alice:phone")?
            .group_mls_state(&notes)
            .await?
            .epoch;

        // Upgrade alice:phone to PQ (tiers off initially so we can refresh its
        // leaves cleanly, then exercise an offline/restart window during Phase 1 -> Phase 2).
        subject
            .reopen_post_quantum("alice:phone", ReInitAutoUpgradeTiers::default())
            .await?;
        subject
            .reopen_post_quantum("alice:laptop", ReInitAutoUpgradeTiers::default())
            .await?;
        subject
            .probe("alice:phone")?
            .schedule_manual_self_update(&chat)
            .await?;
        subject
            .probe("alice:phone")?
            .schedule_manual_self_update(&notes)
            .await?;
        let deadline = tokio::time::Instant::now() + STEP_BUDGET;
        loop {
            subject.run_due_maintenance(&everyone).await?;
            subject.catch_up(&everyone).await?;
            let chat_ep = subject
                .probe("alice:laptop")?
                .group_mls_state(&chat)
                .await?
                .epoch;
            let notes_ep = subject
                .probe("alice:laptop")?
                .group_mls_state(&notes)
                .await?
                .epoch;
            let phone_chat_open = subject
                .probe("alice:phone")?
                .open_maintenance(&chat)
                .await?
                .is_empty();
            let phone_notes_open = subject
                .probe("alice:phone")?
                .open_maintenance(&notes)
                .await?
                .is_empty();
            if chat_ep > chat_epoch_pre
                && notes_ep > notes_epoch_pre
                && phone_chat_open
                && phone_notes_open
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("alice:phone's PQ leaf refreshes did not settle".into());
            }
        }

        // Re-enable ReInit auto-upgrade on alice:laptop. First observe kind-462
        // requests from alice:laptop and kind-463 offers from alice:phone + bob
        // while both chats are still on their original 0x0001 group ids, then
        // take alice:phone offline so alice:laptop + bob complete Phase 1 ->
        // Phase 2 while alice:phone is closed, and finally reopen alice:phone
        // to prove offline/restart catch-up and sibling auto-accept.
        subject
            .reopen_post_quantum("alice:laptop", ReInitAutoUpgradeTiers::all())
            .await?;
        let chat_route = subject
            .probe("alice:laptop")?
            .nostr_route(&chat)
            .await?
            .ok_or("missing chat nostr route")?;
        let notes_route = subject
            .probe("alice:laptop")?
            .nostr_route(&notes)
            .await?
            .ok_or("missing notes nostr route")?;
        let before_chat_462 = subject.relay_admitted_mls_messages(Some(&chat_route)).await?;
        let before_notes_462 = subject
            .relay_admitted_mls_messages(Some(&notes_route))
            .await?;
        let deadline = tokio::time::Instant::now() + STEP_BUDGET;
        loop {
            subject
                .run_due_maintenance(&labels(&["alice:laptop"]))
                .await?;
            let chat_msgs = subject.relay_admitted_mls_messages(Some(&chat_route)).await?;
            let notes_msgs = subject
                .relay_admitted_mls_messages(Some(&notes_route))
                .await?;
            if chat_msgs > before_chat_462 && notes_msgs > before_notes_462 {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(
                    "alice:laptop did not publish kind-462 ReInit requests to both chats".into(),
                );
            }
        }
        subject.probe("alice:laptop")?.pause_maintenance().await?;
        let after_chat_462 = subject.relay_admitted_mls_messages(Some(&chat_route)).await?;
        let after_notes_462 = subject
            .relay_admitted_mls_messages(Some(&notes_route))
            .await?;
        let deadline = tokio::time::Instant::now() + STEP_BUDGET;
        loop {
            subject.catch_up(&labels(&["alice:phone", "bob"])).await?;
            subject
                .run_due_maintenance(&labels(&["alice:phone", "bob"]))
                .await?;
            let chat_msgs = subject.relay_admitted_mls_messages(Some(&chat_route)).await?;
            let notes_msgs = subject
                .relay_admitted_mls_messages(Some(&notes_route))
                .await?;
            // chat expects kind-463 offers from both alice:phone and bob;
            // notes expects a kind-463 offer from alice:phone.
            if chat_msgs >= after_chat_462 + 2 && notes_msgs > after_notes_462 {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(
                    "alice:phone and bob did not publish kind-463 ReInit offers to both chats"
                        .into(),
                );
            }
        }

        // Neither chat may have switched to its 0x0020 successor yet before
        // alice:phone goes offline.
        for label in ["alice:laptop", "alice:phone"] {
            let chat_pre = subject.probe(label)?.group_mls_state(&chat).await?;
            let notes_pre = subject.probe(label)?.group_mls_state(&notes).await?;
            assert_eq!(chat_pre.group_id_hex, chat_orig_hex);
            assert_eq!(chat_pre.ciphersuite, cgka_traits::DEFAULT_CIPHERSUITE_ID);
            assert_eq!(notes_pre.group_id_hex, notes_orig_hex);
            assert_eq!(notes_pre.ciphersuite, cgka_traits::DEFAULT_CIPHERSUITE_ID);
        }

        let is_pq_successor =
            |states: &[AppGroupMlsState], orig: &str, members: usize, leaves: u32| {
                let Some(head) = states.first() else {
                    return false;
                };
                head.group_id_hex != orig
                    && states.iter().all(|s| {
                        s.group_id_hex == head.group_id_hex
                            && s.ciphersuite == expected_pq
                            && s.required_app_components.contains(&GROUP_REINIT_COMPONENT_ID)
                            && s.required_app_components
                                .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                            && s.member_count == members
                            && s.leaf_count == leaves
                    })
            };

        // Take alice:phone offline and drive alice:laptop + bob until Phase 1 ->
        // Phase 2 finishes for both chats while alice:phone is still offline.
        subject.set_online("alice:phone", false).await?;
        subject.probe("alice:laptop")?.resume_maintenance().await?;
        let laptop_and_bob = labels(&["alice:laptop", "bob"]);
        let deadline = tokio::time::Instant::now() + STEP_BUDGET;
        let (chat_offline_successor, notes_offline_successor) = loop {
            subject.catch_up(&laptop_and_bob).await?;
            subject.run_due_maintenance(&laptop_and_bob).await?;
            subject.catch_up(&laptop_and_bob).await?;

            let chat_states = vec![
                subject.probe("alice:laptop")?.group_mls_state(&chat).await?,
                subject.probe("bob")?.group_mls_state(&chat).await?,
            ];
            let notes_states = vec![
                subject
                    .probe("alice:laptop")?
                    .group_mls_state(&notes)
                    .await?,
            ];
            if is_pq_successor(&chat_states, &chat_orig_hex, 2, 3)
                && is_pq_successor(&notes_states, &notes_orig_hex, 1, 2)
            {
                break (
                    chat_states[0].group_id_hex.clone(),
                    notes_states[0].group_id_hex.clone(),
                );
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "Phase 1 -> Phase 2 ReInit did not finish while alice:phone was offline: chat={chat_states:?}, notes={notes_states:?}"
                )
                .into());
            }
        };

        // Now reopen alice:phone across the restart/offline gap and verify it
        // catches up and auto-accepts the exact 0x0020 successors founded while
        // it was offline.
        subject
            .reopen_post_quantum("alice:phone", ReInitAutoUpgradeTiers::all())
            .await?;
        let deadline = tokio::time::Instant::now() + STEP_BUDGET;
        loop {
            subject.catch_up(&everyone).await?;
            subject.run_due_maintenance(&everyone).await?;
            subject.catch_up(&everyone).await?;

            let mut chat_states = Vec::new();
            for p in &everyone {
                chat_states.push(subject.probe(p)?.group_mls_state(&chat).await?);
            }
            let mut notes_states = Vec::new();
            for p in &alice_devices {
                notes_states.push(subject.probe(p)?.group_mls_state(&notes).await?);
            }
            if is_pq_successor(&chat_states, &chat_orig_hex, 2, 3)
                && is_pq_successor(&notes_states, &notes_orig_hex, 1, 2)
                && chat_states[0].group_id_hex == chat_offline_successor
                && notes_states[0].group_id_hex == notes_offline_successor
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "alice:phone did not converge on the offline-founded PQ successors: chat={chat_states:?}, notes={notes_states:?}"
                )
                .into());
            }
        }

        // Verify sibling auto-accept: neither alice:phone nor alice:laptop (nor bob)
        // is stuck pending_confirmation on the upgraded successors.
        let chat_successor_hex = subject
            .probe("alice:laptop")?
            .group_mls_state(&chat)
            .await?
            .group_id_hex;
        let notes_successor_hex = subject
            .probe("alice:laptop")?
            .group_mls_state(&notes)
            .await?
            .group_id_hex;
        for participant in &everyone {
            let rows = subject.probe(participant)?.chat_list().await?;
            let chat_row = rows
                .iter()
                .find(|r| r.group_id_hex == chat_successor_hex)
                .ok_or_else(|| format!("{participant} missing upgraded chat successor"))?;
            assert!(
                !chat_row.pending_confirmation,
                "{participant} must auto-accept ReInit successor without pending_confirmation"
            );
        }
        for device in &alice_devices {
            let rows = subject.probe(device)?.chat_list().await?;
            let notes_row = rows
                .iter()
                .find(|r| r.group_id_hex == notes_successor_hex)
                .ok_or_else(|| format!("{device} missing upgraded notes successor"))?;
            assert!(
                !notes_row.pending_confirmation,
                "{device} must auto-accept notes-to-self ReInit successor"
            );
        }

        // Verify post-upgrade messaging & notes continuity across all devices.
        subject
            .probe("alice:phone")?
            .send_message(&chat, "chat-after-reinit-phone")
            .await?;
        subject
            .probe("bob")?
            .send_message(&chat, "chat-after-reinit-bob")
            .await?;
        subject
            .probe("alice:laptop")?
            .send_message(&notes, "notes-after-reinit-laptop")
            .await?;
        wait_for_plaintexts(
            &mut subject,
            &chat,
            &everyone,
            &[
                "chat-before-reinit",
                "chat-after-reinit-phone",
                "chat-after-reinit-bob",
            ],
        )
        .await?;
        wait_for_plaintexts(
            &mut subject,
            &notes,
            &alice_devices,
            &["notes-before-reinit", "notes-after-reinit-laptop"],
        )
        .await?;
        Ok(())
    }
    .await;

    shutdown_harness(subject).await?;
    result
}

/// Journey 3: `0x800d` same-account device removal across separate OS processes:
/// 1. Device removal racing an admin profile-update commit (exact convergence +
///    `leaf_count` drop 4 -> 3).
/// 2. Mutual-removal race between Alice's remaining two devices (exactly one
///    survives, Bob + survivor converge at `leaf_count == 2` and keep chatting).
async fn journey_03_same_account_device_removal_races() -> TestResult {
    let expected_pq = assert_pq_suite_configured();
    let specs = vec![
        AppParticipantSpec::pq("alice:phone", "alice"),
        AppParticipantSpec::pq("alice:laptop", "alice"),
        AppParticipantSpec::pq("bob", "bob"),
    ];
    let mut subject = AppRuntimeHarness::new_multi_device(&specs).await?;

    let result: TestResult = async {
        subject
            .link_devices("alice:phone", "alice:laptop", "Laptop", STEP_BUDGET)
            .await?;
        // Spawn alice:tablet after phone<->laptop paired, and keep alice:laptop
        // offline while alice:phone pairs alice:tablet so no third sibling
        // races to answer the pairing request.
        subject.set_online("alice:laptop", false).await?;
        subject
            .spawn_sibling_device("alice:tablet", "alice:phone", false)
            .await?;
        subject
            .link_devices("alice:phone", "alice:tablet", "Tablet", STEP_BUDGET)
            .await?;
        subject.set_online("alice:laptop", true).await?;

        // Confirm every participant runs in its own separate OS process.
        let layout = subject.process_layout();
        let pids = layout["participants"]
            .as_object()
            .ok_or("missing participants layout")?
            .values()
            .map(|v| v.as_u64().ok_or("expected child OS PID"))
            .collect::<Result<BTreeSet<_>, _>>()?;
        assert_eq!(
            pids.len(),
            4,
            "all 4 participants must run as separate OS processes"
        );
        let phone_key = subject
            .probe("alice:phone")?
            .device_security_status()
            .await?
            .account_pq_key_hash_hex
            .ok_or("missing phone PQ key")?;
        let all_alice = labels(&["alice:phone", "alice:laptop", "alice:tablet"]);
        wait_for_unified_pq_key(&mut subject, &all_alice, &phone_key).await?;

        // Found a 0x0020 group with Bob as co-admin; wait for all 4 leaves.
        let bob_account = subject.account_identity("bob")?.to_owned();
        let chat = subject
            .probe("alice:phone")?
            .create_group("removal-race-chat", std::slice::from_ref(&bob_account))
            .await?;
        subject.register_scenario_group("chat", chat.clone());
        wait_for_pending_invite_and_accept(&mut subject, "bob", &chat).await?;
        subject
            .probe("alice:phone")?
            .promote_admin(&chat, &bob_account)
            .await?;
        let everyone = labels(&["alice:phone", "alice:laptop", "alice:tablet", "bob"]);
        let before = wait_for_group_leaf_count(&mut subject, &chat, &everyone, 2, 4).await?;
        assert_eq!(before[0].ciphersuite, expected_pq);
        assert!(
            before[0]
                .required_app_components
                .contains(&ACCOUNT_DEVICES_COMPONENT_ID),
            "chat must require 0x800d account-devices"
        );

        // Race 1: alice:phone removes alice:tablet while Bob concurrently commits
        // an admin profile update.
        let tablet_slot = primary_slot_hex(&subject, "alice:tablet").await?;
        let phone_probe = subject.probe("alice:phone")?;
        let bob_probe = subject.probe("bob")?;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let (remove_res, rename_res) = tokio::join!(
            {
                let barrier = barrier.clone();
                let tablet_slot = tablet_slot.clone();
                async move {
                    barrier.wait().await;
                    phone_probe.remove_linked_device(&tablet_slot).await
                }
            },
            {
                let barrier = barrier.clone();
                let chat = chat.clone();
                async move {
                    barrier.wait().await;
                    bob_probe
                        .update_group_profile(&chat, Some("renamed-during-removal".into()), None)
                        .await
                }
            }
        );
        remove_res?;
        rename_res?;

        let survivors_after_first = labels(&["alice:phone", "alice:laptop", "bob"]);
        let deadline = tokio::time::Instant::now() + STEP_BUDGET;
        loop {
            subject.catch_up(&survivors_after_first).await?;
            subject.run_due_maintenance(&survivors_after_first).await?;
            subject.catch_up(&survivors_after_first).await?;
            let states = [
                subject.probe("alice:phone")?.group_mls_state(&chat).await?,
                subject.probe("alice:laptop")?.group_mls_state(&chat).await?,
                subject.probe("bob")?.group_mls_state(&chat).await?,
            ];
            let phone_devices = subject.probe("alice:phone")?.linked_devices().await?;
            let (name, _) = subject.probe("alice:phone")?.chat_view(&chat, None).await?;
            let converged = states.iter().all(|s| {
                s.epoch == states[0].epoch
                    && s.ciphersuite == expected_pq
                    && s.member_count == 2
                    && s.leaf_count == 3
            }) && phone_devices.len() == 2
                && name.as_deref() == Some("renamed-during-removal");
            if converged {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "removal + admin commit race did not converge: states={states:?}, devices={phone_devices:?}, name={name:?}"
                )
                .into());
            }
            pace_convergence_poll().await;
        }

        // Race 2: Mutual removal race — alice:phone removes alice:laptop at the
        // exact same instant alice:laptop removes alice:phone.
        let phone_slot = primary_slot_hex(&subject, "alice:phone").await?;
        let laptop_slot = primary_slot_hex(&subject, "alice:laptop").await?;
        let phone_probe = subject.probe("alice:phone")?;
        let laptop_probe = subject.probe("alice:laptop")?;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let (phone_rm, laptop_rm) = tokio::join!(
            {
                let barrier = barrier.clone();
                let laptop_slot = laptop_slot.clone();
                async move {
                    barrier.wait().await;
                    phone_probe.remove_linked_device(&laptop_slot).await
                }
            },
            {
                let barrier = barrier.clone();
                let phone_slot = phone_slot.clone();
                async move {
                    barrier.wait().await;
                    laptop_probe.remove_linked_device(&phone_slot).await
                }
            }
        );
        assert!(
            phone_rm.is_ok() || laptop_rm.is_ok(),
            "at least one mutual removal must be accepted: phone={phone_rm:?}, laptop={laptop_rm:?}"
        );

        // Drive convergence until Bob's chat converges to leaf_count == 2 and
        // exactly one of {alice:phone, alice:laptop} remains active with 1 linked device.
        let deadline = tokio::time::Instant::now() + STEP_BUDGET;
        let survivor = loop {
            for label in ["alice:phone", "alice:laptop", "bob"] {
                let single = vec![label.to_owned()];
                let _ = subject.catch_up(&single).await;
                let _ = subject.run_due_maintenance(&single).await;
                let _ = subject.catch_up(&single).await;
            }
            let bob_state = subject.probe("bob")?.group_mls_state(&chat).await?;
            let phone_alone = subject
                .probe("alice:phone")
                .ok()
                .map(|p| async move { p.linked_devices().await });
            let phone_devs = match phone_alone {
                Some(f) => f.await.ok(),
                None => None,
            };
            let laptop_alone = subject
                .probe("alice:laptop")
                .ok()
                .map(|p| async move { p.linked_devices().await });
            let laptop_devs = match laptop_alone {
                Some(f) => f.await.ok(),
                None => None,
            };
            let phone_won = phone_devs
                .as_ref()
                .is_some_and(|d| d.len() == 1 && d[0].slot_id_hex == phone_slot);
            let laptop_won = laptop_devs
                .as_ref()
                .is_some_and(|d| d.len() == 1 && d[0].slot_id_hex == laptop_slot);
            if bob_state.member_count == 2
                && bob_state.leaf_count == 2
                && bob_state.ciphersuite == expected_pq
                && (phone_won ^ laptop_won)
            {
                let winner = if phone_won {
                    "alice:phone"
                } else {
                    "alice:laptop"
                };
                if let Ok(winner_state) = subject.probe(winner)?.group_mls_state(&chat).await
                    && winner_state.epoch == bob_state.epoch
                    && winner_state.leaf_count == 2
                    && winner_state.member_count == 2
                    && winner_state.ciphersuite == expected_pq
                {
                    break winner.to_owned();
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "mutual removal race did not settle cleanly: bob={bob_state:?}, phone_devs={phone_devs:?}, laptop_devs={laptop_devs:?}"
                )
                .into());
            }
            pace_convergence_poll().await;
        };

        // Post-removal messaging between the surviving Alice device and Bob.
        // Because the device group and the chat are independent MLS groups with
        // independent commit-id tie-breaks, a simultaneous mutual-removal race
        // can either keep the device-group survivor's leaf in the chat (normal
        // send succeeds) or pick the unlinked sibling's remove commit in the
        // chat (survivor gets ExpectedRefusal `group_removed` while Bob still
        // converges cleanly at leaf_count == 2). In the split-winner case,
        // confirm Bob can re-establish the chat with the surviving device.
        let final_pair = vec![survivor.clone(), "bob".to_owned()];
        match subject
            .probe(&survivor)?
            .send_message(&chat, "after-mutual-removal")
            .await
        {
            Ok(_) => {
                wait_for_plaintexts(&mut subject, &chat, &final_pair, &["after-mutual-removal"])
                    .await?;
            }
            Err(error) if error.message.contains("group_removed") => {
                let alice_account = subject.account_identity(&survivor)?.to_owned();
                let fresh_chat = subject
                    .probe("bob")?
                    .create_group("post-mutual-removal-chat", &[alice_account])
                    .await?;
                wait_for_pending_invite_and_accept(&mut subject, &survivor, &fresh_chat).await?;
                let fresh_states =
                    wait_for_group_leaf_count(&mut subject, &fresh_chat, &final_pair, 2, 2).await?;
                assert_eq!(fresh_states[0].ciphersuite, expected_pq);
                subject
                    .probe(&survivor)?
                    .send_message(&fresh_chat, "after-mutual-removal")
                    .await?;
                wait_for_plaintexts(
                    &mut subject,
                    &fresh_chat,
                    &final_pair,
                    &["after-mutual-removal"],
                )
                .await?;
            }
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }
    .await;

    shutdown_harness(subject).await?;
    result
}

/// Journey 4: Multi-device peer PQ key pinning — `PeerPqKeyUnconfirmed` refusal
/// on a peer's new unlinked device / rotated PQ identity, `Commit` alert raised
/// and automatically cleared on reorg-back to a deeper branch, and user
/// confirmation unblocking the held Welcome invite.
async fn journey_04_peer_pq_key_pinning_confirm_and_reorg_clear() -> TestResult {
    let expected_pq = assert_pq_suite_configured();
    let specs = vec![
        AppParticipantSpec::pq("alice:phone", "alice"),
        AppParticipantSpec::pq("alice:laptop", "alice"),
        AppParticipantSpec::pq("bob", "bob"),
        AppParticipantSpec::pq("carol", "carol"),
        AppParticipantSpec::pq("dave", "dave"),
    ];
    let mut subject = AppRuntimeHarness::new_multi_device(&specs).await?;

    let result: TestResult = async {
        let alice_account = subject.account_identity("alice:phone")?.to_owned();
        assert_eq!(alice_account, subject.account_identity("alice:laptop")?);
        let bob_account = subject.account_identity("bob")?.to_owned();
        let carol_account = subject.account_identity("carol")?.to_owned();
        let dave_account = subject.account_identity("dave")?.to_owned();

        let phone_key = subject
            .probe("alice:phone")?
            .device_security_status()
            .await?
            .account_pq_key_hash_hex
            .ok_or("alice:phone missing PQ key hash")?;
        let laptop_key = subject
            .probe("alice:laptop")?
            .device_security_status()
            .await?
            .account_pq_key_hash_hex
            .ok_or("alice:laptop missing PQ key hash")?;
        assert_ne!(phone_key, laptop_key);

        // 1. Bob pins alice:phone's PQ key on first contact.
        let pin_group = subject
            .probe("alice:phone")?
            .create_group("bob-pins-phone", std::slice::from_ref(&bob_account))
            .await?;
        wait_for_pending_invite_and_accept(&mut subject, "bob", &pin_group).await?;
        assert!(subject.probe("bob")?.peer_pq_key_alerts().await?.is_empty());

        // 2. alice:laptop (unlinked sibling / rotated PQ identity) invites Bob.
        // Bob must refuse acceptance with PeerPqKeyUnconfirmed and raise a
        // Welcome PeerPqKeyAlert naming laptop_key vs pinned phone_key.
        let held_group = subject
            .probe("alice:laptop")?
            .create_group("held-by-pinning", std::slice::from_ref(&bob_account))
            .await?;
        let held_group_hex = hex::encode(held_group.as_slice());
        wait_for_pending_invite_only(&mut subject, "bob", &held_group).await?;
        let err = subject
            .probe("bob")?
            .accept_group_invite(&held_group)
            .await
            .expect_err("accepting invite with unconfirmed peer PQ key must fail");
        assert!(
            err.message.contains("peer_pq_key_unconfirmed"),
            "expected peer_pq_key_unconfirmed refusal, got: {err}"
        );
        let alerts = subject.probe("bob")?.peer_pq_key_alerts().await?;
        assert!(
            alerts.iter().any(|alert| {
                alert.account_id_hex == alice_account
                    && alert.source == PeerPqKeyAlertSource::Welcome
                    && alert.group_id_hex.as_deref() == Some(held_group_hex.as_str())
                    && alert.observed_pq_key_hash_hex.as_deref() == Some(laptop_key.as_str())
                    && alert.pinned_pq_key_hash_hex.as_deref() == Some(phone_key.as_str())
            }),
            "expected Welcome PeerPqKeyAlert for alice:laptop: {alerts:?}"
        );

        // 3. Reorg-back alert clearing:
        // Carol first pins alice:laptop's key (so Carol will select alice:laptop's
        // KeyPackage when inviting Alice).
        let carol_pin = subject
            .probe("alice:laptop")?
            .create_group("carol-pins-laptop", std::slice::from_ref(&carol_account))
            .await?;
        wait_for_pending_invite_and_accept(&mut subject, "carol", &carol_pin).await?;

        // Carol creates reorg_group with Bob and Dave as co-admins.
        let reorg_group = subject
            .probe("carol")?
            .create_group("reorg-pin-group", &[bob_account.clone(), dave_account.clone()])
            .await?;
        let reorg_group_hex = hex::encode(reorg_group.as_slice());
        subject.register_scenario_group("reorg", reorg_group.clone());
        wait_for_pending_invite_and_accept(&mut subject, "bob", &reorg_group).await?;
        wait_for_pending_invite_and_accept(&mut subject, "dave", &reorg_group).await?;
        subject
            .probe("carol")?
            .promote_admin(&reorg_group, &bob_account)
            .await?;
        subject
            .probe("carol")?
            .promote_admin(&reorg_group, &dave_account)
            .await?;
        let reorg_admins = labels(&["carol", "bob", "dave"]);
        wait_for_group_leaf_count(&mut subject, &reorg_group, &reorg_admins, 3, 3).await?;

        // Put Dave offline so Dave stays at the pre-invite epoch while Carol
        // adds Alice (selecting alice:laptop's unpinned-by-Bob key).
        subject.set_online("dave", false).await?;
        subject.select_scenario_group("reorg", false)?;
        subject
            .invite_members(SubjectInviteMembers {
                action_id: "carol-adds-laptop",
                inviter: "carol",
                invitees: &labels(&["alice:laptop"]),
                pending: "carol-adds-laptop",
            })
            .await?;

        // Bob catches up and settles on Carol's commit -> Commit alert raised on Bob.
        let deadline = tokio::time::Instant::now() + SETTLEMENT;
        loop {
            subject.catch_up(&labels(&["carol", "bob"])).await?;
            let bob_alerts = subject.probe("bob")?.peer_pq_key_alerts().await?;
            if bob_alerts.iter().any(|alert| {
                alert.account_id_hex == alice_account
                    && alert.source == PeerPqKeyAlertSource::Commit
                    && alert.group_id_hex.as_deref() == Some(reorg_group_hex.as_str())
                    && alert.observed_pq_key_hash_hex.as_deref() == Some(laptop_key.as_str())
            }) {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "Bob did not raise Commit PeerPqKeyAlert after Carol added alice:laptop: {bob_alerts:?}"
                )
                .into());
            }
        }

        // Hide Carol's add commit on the shared relay while everyone is offline,
        // let Dave advance a deeper 2-commit branch from the pre-invite epoch,
        // then restore visibility and converge: Dave's branch rolls back Carol's
        // add commit and clears Bob's Commit alert automatically!
        let all_labels = subject.participant_labels();
        for participant in &all_labels {
            subject.set_online(participant, false).await?;
        }
        let add_selector = ScenarioMessageSelectorV2 {
            action_id: Some("carol-adds-laptop".into()),
            ..Default::default()
        };
        subject.set_relay_event_visibility(
            "relay:shared",
            &add_selector,
            &all_labels,
            false,
        )?;
        subject.set_online("dave", true).await?;
        subject
            .probe("dave")?
            .update_group_profile(&reorg_group, Some("dave-branch-1".into()), None)
            .await?;
        subject
            .probe("dave")?
            .update_group_profile(&reorg_group, Some("dave-branch-2".into()), None)
            .await?;
        subject.set_online("dave", false).await?;
        subject.set_relay_event_visibility(
            "relay:shared",
            &add_selector,
            &all_labels,
            true,
        )?;
        for participant in ["bob", "carol", "dave", "alice:phone", "alice:laptop"] {
            subject.set_online(participant, true).await?;
        }

        // Converge reorg_group onto Dave's deeper branch and verify Bob's Commit
        // alert for reorg_group is cleared automatically by reorg-back!
        let deadline = tokio::time::Instant::now() + STEP_BUDGET;
        loop {
            subject.catch_up(&reorg_admins).await?;
            let (name, _) = subject.probe("bob")?.chat_view(&reorg_group, None).await?;
            let bob_state = subject.probe("bob")?.group_mls_state(&reorg_group).await?;
            let bob_alerts = subject.probe("bob")?.peer_pq_key_alerts().await?;
            let reorg_alert_cleared = !bob_alerts
                .iter()
                .any(|alert| alert.group_id_hex.as_deref() == Some(reorg_group_hex.as_str()));
            if name.as_deref() == Some("dave-branch-2")
                && bob_state.member_count == 3
                && bob_state.leaf_count == 3
                && reorg_alert_cleared
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "reorg-back did not clear Commit alert: name={name:?}, state={bob_state:?}, alerts={bob_alerts:?}"
                )
                .into());
            }
        }

        // Welcome alert for held_group is still active until Bob confirms laptop_key.
        let pre_confirm_alerts = subject.probe("bob")?.peer_pq_key_alerts().await?;
        assert!(
            pre_confirm_alerts.iter().any(|alert| {
                alert.source == PeerPqKeyAlertSource::Welcome
                    && alert.group_id_hex.as_deref() == Some(held_group_hex.as_str())
            }),
            "held Welcome alert must persist until confirmed: {pre_confirm_alerts:?}"
        );

        // 4. User confirmation flow: Bob confirms laptop_key -> alert clears ->
        // accepting held_group succeeds -> PQ messaging works.
        subject
            .probe("bob")?
            .confirm_peer_pq_key(&alice_account, Some(&laptop_key))
            .await?;
        assert!(
            subject.probe("bob")?.peer_pq_key_alerts().await?.is_empty(),
            "confirming observed peer PQ key must clear alerts"
        );
        subject
            .probe("bob")?
            .accept_group_invite(&held_group)
            .await?;
        let held_states = wait_for_group_leaf_count(
            &mut subject,
            &held_group,
            &labels(&["alice:laptop", "bob"]),
            2,
            2,
        )
        .await?;
        assert_eq!(held_states[0].ciphersuite, expected_pq);
        subject
            .probe("bob")?
            .send_message(&held_group, "confirmed-pq-key-hello")
            .await?;
        wait_for_plaintexts(
            &mut subject,
            &held_group,
            &labels(&["alice:laptop", "bob"]),
            &["confirmed-pq-key-hello"],
        )
        .await?;
        Ok(())
    }
    .await;

    shutdown_harness(subject).await?;
    result
}

/// Journey 5: Push-v2 KEM hold & anti-downgrade (`post_quantum_push_hold`).
/// Native push registered without a server KEM key holds new groups and ReInit
/// on `0x0001`; pinning the server KEM key unblocks native `0x0020` founding
/// and ReInit auto-upgrade to `0x0020` + `0x8010` + `0x8011`.
async fn journey_05_push_v2_kem_hold_and_reinit_unblock() -> TestResult {
    let expected_pq = assert_pq_suite_configured();
    let specs = vec![
        AppParticipantSpec::pq("alice", "alice"),
        AppParticipantSpec::pq("bob", "bob"),
    ];
    let mut subject =
        AppRuntimeHarness::new_multi_device_with_immediate_maintenance(&specs).await?;

    let result: TestResult = async {
        let pair = labels(&["alice", "bob"]);
        let bob_account = subject.account_identity("bob")?.to_owned();

        // Register native push on Alice with a fresh offline server pubkey that
        // has NO pinned ML-KEM-768 public key yet.
        let server_hex = nostr::prelude::Keys::generate().public_key().to_hex();
        subject.probe("alice")?.set_native_push_enabled(true).await?;
        subject
            .probe("alice")?
            .upsert_push_registration(PushPlatform::Apns, &"0a".repeat(32), &server_hex, None)
            .await?;

        // Group founded while server KEM key is missing must hold on 0x0001.
        let held_group = subject
            .probe("alice")?
            .create_group("push-held-group", std::slice::from_ref(&bob_account))
            .await?;
        let held_orig_hex = hex::encode(held_group.as_slice());
        wait_for_pending_invite_and_accept(&mut subject, "bob", &held_group).await?;
        let held_states = wait_for_group_leaf_count(&mut subject, &held_group, &pair, 2, 2).await?;
        assert!(
            held_states
                .iter()
                .all(|s| s.ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID),
            "group founded under post_quantum_push_hold must stay on 0x0001: {held_states:?}"
        );
        subject
            .probe("alice")?
            .send_message(&held_group, "msg-while-push-held")
            .await?;
        wait_for_plaintexts(&mut subject, &held_group, &pair, &["msg-while-push-held"]).await?;

        // Reopen Alice with ReInit tiers explicitly enabled and run multiple
        // maintenance passes: ReInit MUST remain held on 0x0001 while server KEM is missing.
        subject
            .reopen_post_quantum("alice", ReInitAutoUpgradeTiers::all())
            .await?;
        for _ in 0..4 {
            subject.run_due_maintenance(&pair).await?;
            subject.catch_up(&pair).await?;
        }
        for participant in &pair {
            let state = subject
                .probe(participant)?
                .group_mls_state(&held_group)
                .await?;
            assert_eq!(state.group_id_hex, held_orig_hex);
            assert_eq!(
                state.ciphersuite,
                cgka_traits::DEFAULT_CIPHERSUITE_ID,
                "ReInit must hold on 0x0001 while push server KEM key is unpinned"
            );
        }

        // Pin a valid ML-KEM-768 server public key offline (zero live network
        // traffic; uses only the static public-key bytes for validation).
        let kem_pk = hex::decode(
            &MarmotDeployment::white_noise().push_server_kems[0].server_kem_pk_hex,
        )?;
        subject
            .probe("alice")?
            .set_push_server_kem_public_key(&server_hex, &kem_pk)
            .await?;

        // 1. Native founding is immediately unblocked and negotiates 0x0020.
        let native_pq_group = subject
            .probe("alice")?
            .create_group("push-unblocked-pq", &[bob_account])
            .await?;
        subject.register_scenario_group("native_pq", native_pq_group.clone());
        wait_for_pending_invite_and_accept(&mut subject, "bob", &native_pq_group).await?;
        let native_obs = subject
            .await_observable_settlement(&pair, SETTLEMENT)
            .await?;
        for obs in &native_obs {
            assert_default_protocol_projection_pq(&obs.protocol);
            assert_eq!(obs.protocol.ciphersuite, expected_pq);
            assert_eq!(obs.protocol.member_count, 2);
            assert_eq!(obs.protocol.leaf_count, 2);
        }

        // 2. Reopen Alice so her first maintenance pass re-evaluates upgrade
        // readiness for held_group and auto-upgrades it via ReInit to 0x0020.
        subject
            .reopen_post_quantum("alice", ReInitAutoUpgradeTiers::all())
            .await?;
        let deadline = tokio::time::Instant::now() + STEP_BUDGET;
        let upgraded_hex = loop {
            subject.run_due_maintenance(&pair).await?;
            subject.catch_up(&pair).await?;
            let alice_state = subject.probe("alice")?.group_mls_state(&held_group).await?;
            let bob_state = subject.probe("bob")?.group_mls_state(&held_group).await?;
            if alice_state.group_id_hex != held_orig_hex
                && alice_state.group_id_hex == bob_state.group_id_hex
                && alice_state.ciphersuite == expected_pq
                && bob_state.ciphersuite == expected_pq
                && alice_state
                    .required_app_components
                    .contains(&GROUP_REINIT_COMPONENT_ID)
                && alice_state
                    .required_app_components
                    .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                && alice_state.leaf_count == 2
                && bob_state.leaf_count == 2
            {
                break alice_state.group_id_hex;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "held group did not auto-upgrade after pinning push server KEM: alice={alice_state:?}, bob={bob_state:?}"
                )
                .into());
            }
        };
        assert_ne!(upgraded_hex, held_orig_hex);

        // Post-upgrade messaging succeeds and anti-downgrade holds on 0x0020.
        subject
            .probe("bob")?
            .send_message(&held_group, "msg-after-push-kem-unblock")
            .await?;
        wait_for_plaintexts(
            &mut subject,
            &held_group,
            &pair,
            &["msg-while-push-held", "msg-after-push-kem-unblock"],
        )
        .await?;
        for participant in &pair {
            let state = subject
                .probe(participant)?
                .group_mls_state(&held_group)
                .await?;
            assert_eq!(state.group_id_hex, upgraded_hex);
            assert_eq!(state.ciphersuite, expected_pq);
        }
        Ok(())
    }
    .await;

    shutdown_harness(subject).await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pq_md_01_device_pairing_pq_seed_sync_and_unlinked_signin_alert() {
    let result = tokio::time::timeout(
        Duration::from_secs(300),
        journey_01_pq_device_pairing_and_seed_sync(),
    )
    .await
    .expect("journey 01 exceeded 300s watchdog");
    assert!(result.is_ok(), "{result:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(
    not(feature = "test-policy-overrides"),
    ignore = "waits out real-time ReInit delays; run under test-policy-overrides"
)]
async fn pq_md_02_staggered_reinit_upgrade_across_devices_and_restart() {
    assert!(AppRuntimeHarness::honors_maintenance_timing_override());
    let result = tokio::time::timeout(
        Duration::from_secs(420),
        journey_02_staggered_reinit_upgrade_across_devices(),
    )
    .await
    .expect("journey 02 exceeded 420s watchdog");
    assert!(result.is_ok(), "{result:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pq_md_03_same_account_device_removal_races_and_convergence() {
    let result = tokio::time::timeout(
        Duration::from_secs(300),
        journey_03_same_account_device_removal_races(),
    )
    .await
    .expect("journey 03 exceeded 300s watchdog");
    assert!(result.is_ok(), "{result:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pq_md_04_peer_pq_key_pinning_confirm_and_reorg_clear() {
    let result = tokio::time::timeout(
        Duration::from_secs(300),
        journey_04_peer_pq_key_pinning_confirm_and_reorg_clear(),
    )
    .await
    .expect("journey 04 exceeded 300s watchdog");
    assert!(result.is_ok(), "{result:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(
    not(feature = "test-policy-overrides"),
    ignore = "waits out real-time ReInit delays; run under test-policy-overrides"
)]
async fn pq_md_05_push_v2_kem_hold_and_reinit_unblock() {
    assert!(AppRuntimeHarness::honors_maintenance_timing_override());
    let result = tokio::time::timeout(
        Duration::from_secs(300),
        journey_05_push_v2_kem_hold_and_reinit_unblock(),
    )
    .await
    .expect("journey 05 exceeded 300s watchdog");
    assert!(result.is_ok(), "{result:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_device_multi_device_harness_spawns_first_sibling() {
    let result: TestResult = async {
        let mut subject = AppRuntimeHarness::new_multi_device(&[
            AppParticipantSpec::pq("alice:phone", "alice"),
            AppParticipantSpec::pq("bob", "bob"),
        ])
        .await?;
        subject
            .spawn_sibling_device("alice:laptop", "alice:phone", false)
            .await?;
        let phone_id = subject.account_identity("alice:phone")?.to_owned();
        let laptop_id = subject.account_identity("alice:laptop")?.to_owned();
        assert_eq!(
            phone_id, laptop_id,
            "first spawned sibling must share the original single-device account identity"
        );
        subject.shutdown().await?;
        Ok(())
    }
    .await;
    assert!(result.is_ok(), "{result:?}");
}
