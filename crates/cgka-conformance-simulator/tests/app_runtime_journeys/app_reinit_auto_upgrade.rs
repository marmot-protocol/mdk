//! Automatic `ReInit` ciphersuite upgrade through the public app runtime
//! (mdk#3976 PR 2.3c-2): a 1:1 direct message, Alice's notes to self and a
//! three-member group move from `0x0001` to the post-quantum `0x0020` on
//! their own once every device has the post-quantum gate (#3973) on. Real
//! local relay, one participant process and SQLCipher database each, public
//! commands and projections only.
//!
//! Alice and Carol turn the gate on first and Bob last, as a fleet updates.
//! Each device's first maintenance pass after it opens reads every group's
//! readiness, so the admins reopen to notice Bob's refreshed leaves. With
//! the multi-member tier off only the direct message and the notes to self
//! (in the direct-message tier) upgrade; once both co-admins reopen with
//! MDK's default tiers (both on since mdk#4199), their passes run at the same
//! instant and the group settles on one successor. Real sockets cannot make
//! both admins commit at one epoch, so a run may have one committer; marmot-session's
//! `co_admins_committing_at_once_settle_on_one_successor` owns that race. The
//! `ReInit` requests and offers
//! (kinds 462 and 463) never show in a chat list, an unread count or a
//! timeline.
//!
//! The delays and maintenance windows are zeroed (`test-policy-overrides`);
//! `just simulator-pq-auto-upgrade` runs it.

use std::{collections::BTreeSet, error::Error, path::Path, time::Duration};

use cgka_conformance_simulator::{
    AppRuntimeHarness, ConvergenceSubject, SubjectCreateGroup, SubjectSelfUpdate,
    SubjectSendApplication, expected_default_app_ciphersuite_id,
};
use cgka_traits::GroupId;
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, GROUP_REINIT_COMPONENT_ID,
};
use marmot_app::{AppGroupMlsState, MarmotAppConfig, ReInitAutoUpgradeTiers};
use serde_json::json;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// Generous for zeroed windows: a leaf refresh, or a whole upgrade (request,
/// offers, Commit, settlement, Phase 2, Welcome), takes a few passes and the
/// 1,000 ms settlement window.
const STEP_BUDGET: Duration = Duration::from_secs(120);
const SETTLEMENT: Duration = Duration::from_secs(60);
const KIND_CHAT: u64 = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT;
const REINIT_KINDS: [u64; 2] = [
    cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST,
    cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_OFFER,
];

fn labels(clients: &[&str]) -> Vec<String> {
    clients.iter().map(|client| (*client).to_owned()).collect()
}

fn save(out: &Path, name: &str, value: &impl serde::Serialize) -> TestResult {
    fs_private::write_private(&out.join(name), &serde_json::to_vec_pretty(value)?)?;
    Ok(())
}

async fn create_group(
    subject: &mut AppRuntimeHarness,
    group: &str,
    invitees: &[String],
    admins: &[String],
) -> TestResult<GroupId> {
    subject.select_scenario_group(group, true)?;
    subject
        .create_group(SubjectCreateGroup {
            action_id: group,
            creator: "alice",
            name: &format!("{group} chat"),
            invitees,
            required_features: &[],
            initial_admins: admins,
            pending: group,
        })
        .await?;
    let mut members = labels(&["alice"]);
    members.extend(invitees.iter().cloned());
    subject.tick(&members).await?;
    subject
        .await_observable_settlement(&members, SETTLEMENT)
        .await?;
    Ok(subject.scenario_group_id(group)?)
}

async fn send(
    subject: &mut AppRuntimeHarness,
    group: &str,
    sender: &str,
    text: &str,
) -> TestResult {
    subject.select_scenario_group(group, false)?;
    subject
        .send_application(SubjectSendApplication {
            action_id: text,
            sender,
            payload: text,
        })
        .await?;
    Ok(())
}

/// Each member's public MLS state of `group`: the successor that holds its
/// chat once a `ReInit` replaced it.
async fn states(
    subject: &AppRuntimeHarness,
    group: &GroupId,
    members: &[String],
) -> TestResult<Vec<AppGroupMlsState>> {
    let mut states = Vec::new();
    for member in members {
        states.push(subject.probe(member)?.group_mls_state(group).await?);
    }
    Ok(states)
}

/// The one successor every member holds `original`'s chat in, if they have
/// all moved to it: a different post-quantum group that requires `0x8010`
/// (`ReInit` origin) and `0x8011` (`account-identity-proof-v3`).
fn successor(states: &[AppGroupMlsState], original: &GroupId) -> Option<String> {
    let head = &states.first()?.group_id_hex;
    let expected_pq = expected_default_app_ciphersuite_id();
    assert!(
        cgka_engine::provider::is_post_quantum_ciphersuite_id(expected_pq),
        "PQ ReInit auto-upgrade journey requires an operated post-quantum suite (got 0x{expected_pq:04x})"
    );
    (*head != hex::encode(original.as_slice())
        && states.iter().all(|state| {
            state.group_id_hex == *head
                && state.ciphersuite == expected_pq
                && cgka_engine::provider::is_post_quantum_ciphersuite_id(state.ciphersuite)
                && state
                    .required_app_components
                    .contains(&GROUP_REINIT_COMPONENT_ID)
                && state
                    .required_app_components
                    .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                && state.leaf_count >= u32::try_from(state.member_count).unwrap_or(u32::MAX)
        }))
    .then(|| head.clone())
}

/// Whether every member holds `group` at one epoch with no own-leaf
/// maintenance left to publish, and that epoch is past `after`.
async fn leaves_settled(
    subject: &AppRuntimeHarness,
    group: &GroupId,
    members: &[String],
    after: u64,
) -> TestResult<bool> {
    let epochs = states(subject, group, members)
        .await?
        .iter()
        .map(|state| state.epoch)
        .collect::<BTreeSet<_>>();
    if epochs.len() != 1 || epochs.first() <= Some(&after) {
        return Ok(false);
    }
    for member in members {
        if !subject
            .probe(member)?
            .open_maintenance(group)
            .await?
            .is_empty()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Run every member's maintenance and catch-up until `group`'s members all
/// hold one successor, and return its id. `together` run their passes at the
/// same instant, each pass, after everyone else's.
async fn until_upgraded(
    subject: &mut AppRuntimeHarness,
    group: &GroupId,
    members: &[String],
    together: &[String],
    out: &Path,
    checkpoint: &str,
) -> TestResult<String> {
    let deadline = tokio::time::Instant::now() + STEP_BUDGET;
    let others = members
        .iter()
        .filter(|member| !together.contains(member))
        .cloned()
        .collect::<Vec<_>>();
    loop {
        subject.run_due_maintenance(&others).await?;
        subject.catch_up(members).await?;
        subject.run_due_maintenance_together(together).await?;
        subject.catch_up(members).await?;
        let states = states(subject, group, members).await?;
        if let Some(head) = successor(&states, group) {
            save(out, checkpoint, &states)?;
            return Ok(head);
        }
        if tokio::time::Instant::now() >= deadline {
            save(out, checkpoint, &states)?;
            save(
                out,
                &format!("chat-lists-{checkpoint}"),
                &chat_lists(subject, members).await?,
            )?;
            return Err(format!("{checkpoint}: the chat did not settle on one successor").into());
        }
    }
}

/// Each member's chat list: its group ids, and per chat the latest message's
/// kind and text and the unread count.
async fn chat_lists(
    subject: &AppRuntimeHarness,
    members: &[String],
) -> TestResult<serde_json::Value> {
    let mut lists = serde_json::Map::new();
    for member in members {
        let rows = subject.probe(member)?.chat_list().await?;
        let rows = rows
            .iter()
            .map(|row| {
                json!({
                    "group_id_hex": row.group_id_hex,
                    "last_kind": row.last_message.as_ref().map(|m| m.kind),
                    "last_text": row.last_message.as_ref().map(|m| m.plaintext.clone()),
                    "unread_count": row.unread_count,
                    "pending_confirmation": row.pending_confirmation,
                })
            })
            .collect::<Vec<_>>();
        lists.insert(member.clone(), json!(rows));
    }
    Ok(json!(lists))
}

async fn upgrade(subject: &mut AppRuntimeHarness, out: &Path) -> TestResult {
    let everyone = labels(&["alice", "bob", "carol"]);
    let pair = labels(&["alice", "bob"]);
    let default_tiers = MarmotAppConfig::white_noise().reinit_auto_upgrade_tiers;
    assert_eq!(default_tiers, ReInitAutoUpgradeTiers::all());
    let direct_only = ReInitAutoUpgradeTiers {
        direct_messages: true,
        multi_member_groups: false,
    };

    // Alice's notes to self, made while every device is on 0x0001: a chat of
    // one account, in the direct-message tier.
    let alone = labels(&["alice"]);
    let notes = create_group(subject, "notes", &[], &alone).await?;
    send(subject, "notes", "alice", "notes before the upgrade").await?;
    let notes_state = &states(subject, &notes, &alone).await?[0];
    assert_eq!(notes_state.ciphersuite, cgka_traits::DEFAULT_CIPHERSUITE_ID);
    let notes_epoch = notes_state.epoch;

    // Alice and Carol run with the gate on; Bob still on 0x0001 only, so
    // both chats are created on 0x0001. Alice has no tier on yet, so her
    // notes stay on 0x0001 until every chat list is read below.
    subject
        .reopen_post_quantum("alice", ReInitAutoUpgradeTiers::default())
        .await?;
    // Her leaf in the notes refreshes too. A chat she made gives her no
    // post-join update to carry it, and the refresh her maintenance would
    // queue waits a periodic jitter of up to 15 minutes, so a manual
    // self-update, queued before her first pass, stands in for it.
    subject.select_scenario_group("notes", false)?;
    subject
        .self_update(SubjectSelfUpdate {
            action_id: "notes-leaf-refresh",
            client: "alice",
            pending: "notes-leaf-refresh",
        })
        .await?;
    subject.reopen_post_quantum("carol", direct_only).await?;
    let direct = create_group(subject, "direct", &labels(&["bob"]), &labels(&["alice"])).await?;
    let group = create_group(
        subject,
        "group",
        &labels(&["bob", "carol"]),
        &labels(&["alice", "carol"]),
    )
    .await?;
    send(subject, "direct", "alice", "direct before the upgrade").await?;
    send(subject, "group", "carol", "group before the upgrade").await?;

    // Bob turns the gate on: his leaves refresh to advertise 0x0020 and
    // 0x8010 in both chats.
    let direct_states = states(subject, &direct, &pair).await?;
    let group_states_initial = states(subject, &group, &everyone).await?;
    assert!(
        direct_states
            .iter()
            .all(|s| s.ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID),
        "direct chat created with classical Bob must start on 0x0001"
    );
    assert!(
        group_states_initial
            .iter()
            .all(|s| s.ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID),
        "group chat created with classical Bob must start on 0x0001"
    );
    let direct_epoch = direct_states[0].epoch;
    let group_epoch = group_states_initial[0].epoch;
    subject.reopen_post_quantum("bob", direct_only).await?;
    let deadline = tokio::time::Instant::now() + STEP_BUDGET;
    loop {
        subject.run_due_maintenance(&everyone).await?;
        subject.catch_up(&everyone).await?;
        if leaves_settled(subject, &direct, &pair, direct_epoch).await?
            && leaves_settled(subject, &group, &everyone, group_epoch).await?
            && leaves_settled(subject, &notes, &alone, notes_epoch).await?
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("the post-quantum leaves did not refresh in every chat".into());
        }
    }
    let before = chat_lists(subject, &everyone).await?;
    save(out, "before-upgrades.json", &before)?;

    // Alice reopens with only the direct-message tier and notices both chats
    // ready: the direct message upgrades, the multi-member group does not.
    subject.reopen_post_quantum("alice", direct_only).await?;
    let direct_head =
        until_upgraded(subject, &direct, &pair, &[], out, "direct-upgraded.json").await?;
    let notes_head =
        until_upgraded(subject, &notes, &alone, &[], out, "notes-upgraded.json").await?;
    let group_states = states(subject, &group, &everyone).await?;
    assert!(
        group_states
            .iter()
            .all(|state| state.group_id_hex == hex::encode(group.as_slice())),
        "the multi-member tier is off"
    );

    // Both co-admins reopen with MDK's default tiers. Each reopened runtime
    // finds the group ready on its first pass; their later passes run at the
    // same instant, and the group settles on one successor whichever of them
    // commits.
    subject.reopen_post_quantum("alice", default_tiers).await?;
    subject.reopen_post_quantum("carol", default_tiers).await?;
    let group_head = until_upgraded(
        subject,
        &group,
        &everyone,
        &labels(&["alice", "carol"]),
        out,
        "group-upgraded.json",
    )
    .await?;
    assert_eq!(
        successor(&states(subject, &direct, &pair).await?, &direct),
        Some(direct_head.clone()),
        "the upgraded direct message is not upgraded again"
    );

    // The upgrade's requests and offers are no messages: every chat list
    // holds the two successors with the same latest message and unread count
    // as before, and no timeline holds kind 462 or 463.
    let after = chat_lists(subject, &everyone).await?;
    save(out, "after-upgrades.json", &after)?;
    for member in &everyone {
        let ids = after[member]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["group_id_hex"].as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>();
        let expected = match member.as_str() {
            "carol" => BTreeSet::from([group_head.clone()]),
            "bob" => BTreeSet::from([direct_head.clone(), group_head.clone()]),
            _ => BTreeSet::from([direct_head.clone(), group_head.clone(), notes_head.clone()]),
        };
        assert_eq!(ids, expected, "{member}'s chat list");
        let strip = |rows: &serde_json::Value| {
            rows.as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    json!([
                        row["last_kind"],
                        row["last_text"],
                        row["unread_count"],
                        row["pending_confirmation"]
                    ])
                    .to_string()
                })
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(
            strip(&after[member]),
            strip(&before[member]),
            "{member}'s previews and unread counts"
        );
        for (chat, original) in [("direct", &direct), ("group", &group), ("notes", &notes)] {
            if (chat == "direct" && member == "carol") || (chat == "notes" && member != "alice") {
                continue;
            }
            let kinds = subject.probe(member)?.message_kinds(original).await?;
            assert!(
                !kinds.iter().any(|kind| REINIT_KINDS.contains(kind)),
                "{member}'s {chat} timeline holds a ReInit request or offer: {kinds:?}"
            );
            assert!(kinds.contains(&KIND_CHAT), "{member}'s {chat} timeline");
        }
    }

    // Every chat carries on in its successor.
    send(subject, "direct", "bob", "direct after the upgrade").await?;
    send(subject, "group", "bob", "group after the upgrade").await?;
    send(subject, "notes", "alice", "notes after the upgrade").await?;
    let deadline = tokio::time::Instant::now() + SETTLEMENT;
    loop {
        subject.catch_up(&everyone).await?;
        let mut delivered = true;
        for (chat, original, members) in [
            ("direct", &direct, &pair),
            ("group", &group, &everyone),
            ("notes", &notes, &alone),
        ] {
            for member in members.iter() {
                let (_, texts) = subject.probe(member)?.chat_view(original, None).await?;
                delivered &= texts.contains(&format!("{chat} after the upgrade"));
            }
        }
        if delivered {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("a message sent after the upgrade did not reach every member".into());
        }
    }
    Ok(())
}

async fn check() {
    let artifacts = tempfile::Builder::new()
        .prefix("app-reinit-auto-upgrade-")
        .tempdir()
        .unwrap();
    fs_private::create_dir_all_private(artifacts.path()).unwrap();
    let clients = labels(&["alice", "bob", "carol"]);
    // Classical pin: every client starts on 0x0001 alone, as before an
    // upgrade, and turns post-quantum on when the scenario reopens it.
    let mut subject = AppRuntimeHarness::new_classical_with_immediate_maintenance(&clients)
        .await
        .expect("public runtime setup");
    let result = match tokio::time::timeout(
        Duration::from_secs(600),
        upgrade(&mut subject, artifacts.path()),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err("the upgrade journey exceeded its 600-second watchdog".into()),
    };
    // Close every runtime before asserting: never exit while a SQLCipher
    // worker may still be writing (see APP_PATH_COVERAGE.md).
    let mut close_errors = Vec::new();
    for client in &clients {
        if let Err(error) = subject.set_online(client, false).await {
            close_errors.push(error.to_string());
        }
    }
    subject.shutdown().await.expect("app shutdown");
    drop(subject);
    if result.is_err() {
        eprintln!("public journey evidence: {}", artifacts.keep().display());
    }
    assert!(
        close_errors.is_empty(),
        "runtime close failed: {close_errors:?}"
    );
    assert!(result.is_ok(), "{}", result.unwrap_err());
}

// Production delays (up to 15 minutes before each step) and maintenance
// windows would hold this journey for most of an hour; the harness zeroes
// them in `test-policy-overrides` builds only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(
    not(feature = "test-policy-overrides"),
    ignore = "waits out the real-time upgrade delays; run under test-policy-overrides"
)]
async fn public_app_reinit_auto_upgrade_moves_a_direct_message_and_a_group_to_one_post_quantum_successor()
 {
    assert!(AppRuntimeHarness::honors_maintenance_timing_override());
    check().await;
}
