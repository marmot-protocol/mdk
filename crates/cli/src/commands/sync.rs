//! `sync` command namespace handler and output helpers.

use marmot_app::{
    AppError, FullHistoryRepairIncompleteReason as Incomplete, MarmotApp, ReceivedMessage,
    SyncFailure, SyncSummary,
};
use serde_json::{Value, json};

use super::{CommandContext, RuntimeHost};
use crate::{
    CommandOutput, WnError, display_name_for_sender, error::SyncCommandError, npub_for_account_id,
    terminal_safe_text,
};

/// Under `wnd` the account's running worker does the work, so its state and
/// its subscribers learn what it finds.
pub(crate) async fn sync_command(ctx: &CommandContext<'_>) -> Result<CommandOutput, WnError> {
    let account = ctx.signing_account().await?;
    let synced = match ctx.host {
        RuntimeHost::OneShot => ctx.app.sync_account(&account.label).await?,
        RuntimeHost::Daemon { .. } => {
            ctx.runtime
                .repair_full_history_reporting(&account.label)
                .await
        }
    };
    let summary = match synced {
        Ok(summary) => summary,
        Err(failure) if only_unproven_history(&failure) => failure.partial_summary,
        Err(failure) => return Err(sync_failure_error(ctx.app, account, failure)),
    };
    Ok(CommandOutput {
        plain: sync_plain(&summary),
        json: sync_json(ctx.app, account, summary)?,
    })
}

/// A repair cannot prove that it has everything, and names a relay it did not
/// reach. Neither fails `sync`, as without a daemon.
fn only_unproven_history(failure: &SyncFailure) -> bool {
    matches!(
        failure.source.full_history_repair_incomplete(),
        Some((
            Incomplete::BelowRetentionWindow | Incomplete::CoverageUnproven,
            false
        ))
    )
}

fn sync_failure_error(
    app: &MarmotApp,
    account: marmot_account::AccountSummary,
    failure: SyncFailure,
) -> WnError {
    let SyncFailure {
        partial_summary,
        source,
        ..
    } = failure;
    // The daemon's worker wraps why its repair stopped. A script gets the
    // reason's own code, to know when to run `sync` again.
    let source = match source.full_history_repair_incomplete() {
        Some((reason, delivery_loss_pending)) => AppError::FullHistoryRepairIncomplete {
            reason,
            delivery_loss_pending,
        },
        None => source,
    };
    let partial_plain = partial_sync_plain(&partial_summary);
    // Rendering the applied prefix is secondary to the sync failure. Account
    // records normally guarantee a valid npub, but preserve the source error
    // and the rest of the machine-readable prefix even if that invariant is
    // broken instead of replacing the operation failure with a render error.
    let npub = npub_for_account_id(&account.account_id_hex).ok();
    let partial_json = partial_sync_json_value(app, &account, partial_summary, npub);
    WnError::Sync(Box::new(SyncCommandError {
        source,
        partial_plain,
        partial_json,
    }))
}

fn sync_plain(summary: &SyncSummary) -> String {
    sync_plain_with_empty(summary, "no new events")
}

fn sync_plain_with_empty(summary: &SyncSummary, empty: &str) -> String {
    let mut lines = Vec::new();
    for group_id in &summary.joined_groups {
        lines.push(format!("joined group {}", hex::encode(group_id.as_slice())));
    }
    for message in summary.messages.iter().filter(|message| shown(message)) {
        lines.push(format!(
            "received group={} from={}: {}",
            hex::encode(message.group_id.as_slice()),
            terminal_safe_text(&message.sender),
            terminal_safe_text(&message.plaintext)
        ));
    }
    if !summary.events.is_empty() {
        lines.push(format!("processed {} event(s)", summary.events.len()));
    }
    if !summary.projection_updates.is_empty() {
        lines.push(format!(
            "processed {} projection update(s)",
            summary.projection_updates.len()
        ));
    }
    if !summary.epoch_stall_escalations.is_empty() {
        lines.push(format!(
            "reported {} epoch stall escalation(s)",
            summary.epoch_stall_escalations.len()
        ));
    }
    if lines.is_empty() {
        empty.to_owned()
    } else {
        lines.join("\n")
    }
}

fn sync_json(
    app: &MarmotApp,
    account: marmot_account::AccountSummary,
    summary: SyncSummary,
) -> Result<Value, WnError> {
    Ok(json!({
        "account_id": account.account_id_hex,
        "npub": npub_for_account_id(&account.account_id_hex)?,
        "joined_groups": summary.joined_groups.into_iter().map(|group_id| {
            hex::encode(group_id.as_slice())
        }).collect::<Vec<_>>(),
        "messages": sync_messages_json(app, summary.messages),
        "events": summary.events.len(),
        "projection_updates": summary.projection_updates.len(),
        "epoch_stall_escalations": summary.epoch_stall_escalations.len(),
    }))
}

fn sync_messages_json(app: &MarmotApp, messages: Vec<ReceivedMessage>) -> Vec<Value> {
    messages
        .into_iter()
        .filter(shown)
        .map(|message| {
            let from_display_name = message
                .sender_display_name
                .clone()
                .or_else(|| display_name_for_sender(app, &message.sender));
            json!({
                "message_id": message.message_id_hex,
                "direction": "received",
                "from": message.sender,
                "from_display_name": from_display_name,
                "group_id": hex::encode(message.group_id.as_slice()),
                "plaintext": message.plaintext,
                "kind": message.kind,
                "tags": message.tags,
            })
        })
        .collect()
}

/// A retired agent stream start (kind 1200) from an older peer is never shown;
/// storage keeps the raw event.
fn shown(message: &ReceivedMessage) -> bool {
    message.kind != cgka_traits::app_event::MARMOT_APP_EVENT_KIND_AGENT_STREAM_START
}

fn partial_sync_plain(summary: &SyncSummary) -> String {
    sync_plain_with_empty(summary, "no completed sync progress")
}

fn partial_sync_json_value(
    app: &MarmotApp,
    account: &marmot_account::AccountSummary,
    summary: SyncSummary,
    npub: Option<String>,
) -> Value {
    json!({
        "account_id": account.account_id_hex,
        "npub": npub,
        "joined_groups": summary.joined_groups.into_iter().map(|group_id| {
            hex::encode(group_id.as_slice())
        }).collect::<Vec<_>>(),
        "messages": sync_messages_json(app, summary.messages),
        "events": summary.events.len(),
        "projection_updates": summary.projection_updates.len(),
        "epoch_stall_escalations": summary.epoch_stall_escalations.len(),
    })
}

#[cfg(test)]
mod tests {
    use cgka_traits::GroupId;
    use marmot_account::AccountHome;
    use marmot_app::{EpochStallEscalation, MarmotAppConfig};

    use super::*;
    use crate::wn_error_json;

    fn sample_summary() -> SyncSummary {
        SyncSummary {
            joined_groups: vec![GroupId::new(vec![3; 16])],
            events: vec![
                cgka_traits::GroupEvent::GroupCreated {
                    group_id: GroupId::new(vec![3; 16])
                };
                2
            ],
            projection_updates: vec![
                marmot_app::AppProjectionUpdate {
                    group_id_hex: "03".repeat(16),
                    timeline_messages: Vec::new(),
                    timeline_changes: Vec::new(),
                    chat_list_row: None,
                    chat_list_trigger: Default::default(),
                };
                3
            ],
            epoch_stall_escalations: vec![EpochStallEscalation {
                group_id: GroupId::new(vec![4; 16]),
                stalled_epoch: 7,
                arms: 3,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn a_repair_that_was_cut_off_or_lost_a_message_fails_sync() {
        let loss = "account_delivery_queue_overflow";
        for (reason, delivery_loss_pending, code) in [
            (Incomplete::BelowRetentionWindow, false, None),
            (Incomplete::CoverageUnproven, false, None),
            (Incomplete::BelowRetentionWindow, true, Some(loss)),
            (Incomplete::CoverageUnproven, true, Some(loss)),
            (
                Incomplete::Deadline,
                false,
                Some("full_history_repair_deadline"),
            ),
            (
                Incomplete::Cancelled,
                false,
                Some("full_history_repair_cancelled"),
            ),
        ] {
            let failure = SyncFailure::from(AppError::FullHistoryRepairIncomplete {
                reason,
                delivery_loss_pending,
            });
            let fails =
                (!only_unproven_history(&failure)).then(|| failure.source.privacy_safe_kind());
            assert_eq!(fails, code, "{reason}, loss: {delivery_loss_pending}");
        }
    }

    /// What the daemon's worker answers when its account's relay is out of reach.
    #[tokio::test]
    async fn an_unreachable_relay_does_not_fail_a_repair() {
        let dir = tempfile::tempdir().unwrap();
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
        let app = MarmotApp::with_relay_and_config(dir.path(), "ws://127.0.0.1:1", config);
        let runtime = app.runtime();
        runtime.start().await.unwrap();
        let failure = runtime
            .repair_full_history_reporting("alice")
            .await
            .unwrap_err();
        runtime.shutdown_and_close().await.unwrap();

        assert!(only_unproven_history(&failure), "{failure:?}");
        // The worker wraps the reason. Where it does fail `sync`, a script gets its own code.
        let error = sync_failure_error(&app, account, failure);
        assert_eq!(
            wn_error_json(&error)["code"],
            "full_history_coverage_unproven"
        );
    }

    #[test]
    fn sync_failure_error_preserves_partial_summary_for_json_and_plain_output() {
        use nostr::prelude::{FromBech32, PublicKey};

        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let account = home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let account_id = account.account_id_hex.clone();
        let failure = SyncFailure::new(
            SyncSummary {
                messages: vec![ReceivedMessage {
                    authority: None,
                    message_id_hex: "11".repeat(32),
                    source_message_id_hex: "22".repeat(32),
                    sender: account.account_id_hex.clone(),
                    sender_display_name: Some("Alice".to_owned()),
                    group_id: GroupId::new(vec![3; 16]),
                    source_epoch: 1,
                    retention: None,
                    plaintext: "durable before sync failure".to_owned(),
                    kind: 9,
                    tags: Vec::new(),
                    recorded_at: 1,
                    received_at: 2,
                }],
                ..sample_summary()
            },
            AppError::BlockingTask("injected sync failure".to_owned()),
        );

        let error = sync_failure_error(&app, account, failure);
        let rendered = wn_error_json(&error);

        let npub = rendered["partial"]["npub"].as_str().unwrap();
        assert_eq!(PublicKey::from_bech32(npub).unwrap().to_hex(), account_id);
        assert_eq!(rendered["code"], "blocking_task");
        assert!(rendered.get("cause").is_none());
        assert_eq!(
            rendered["partial"]["messages"][0]["plaintext"],
            "durable before sync failure"
        );
        assert_eq!(
            rendered["partial"]["joined_groups"],
            json!(["03".repeat(16)])
        );
        assert_eq!(rendered["partial"]["events"], 2);
        assert_eq!(rendered["partial"]["projection_updates"], 3);
        assert_eq!(rendered["partial"]["epoch_stall_escalations"], 1);
        assert_eq!(error.to_string(), "sync failed");
        assert!(!format!("{error:?}").contains("durable before sync failure"));
        let plain = crate::command_output_result(false, Err(error));
        assert!(plain.stderr.contains("durable before sync failure"));
        assert!(
            plain
                .stderr
                .contains(&format!("joined group {}", "03".repeat(16)))
        );
        assert!(plain.stderr.contains("processed 2 event(s)"));
        assert!(plain.stderr.contains("processed 3 projection update(s)"));
        assert!(
            plain
                .stderr
                .contains("reported 1 epoch stall escalation(s)")
        );
        assert!(plain.stderr.contains("injected sync failure"));
    }

    #[test]
    fn sync_failure_rendering_never_masks_the_source_error() {
        let dir = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let account = marmot_account::AccountSummary {
            label: "broken".to_owned(),
            account_id_hex: "not-a-public-key".to_owned(),
            local_signing: true,
            external_signing: false,
            signed_out: false,
            unlinked: false,
        };
        let failure = SyncFailure::new(
            SyncSummary::default(),
            AppError::BlockingTask("original sync failure".to_owned()),
        );

        let error = sync_failure_error(&app, account, failure);
        let rendered = wn_error_json(&error);

        assert!(
            rendered["message"]
                .as_str()
                .is_some_and(|message| message.contains("original sync failure"))
        );
        assert_eq!(rendered["partial"].get("npub"), Some(&Value::Null));
        assert_eq!(error.to_string(), "sync failed");
    }

    #[test]
    fn sync_output_hides_retired_stream_starts() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let account = home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let received = |id: &str, kind: u64, plaintext: &str| ReceivedMessage {
            authority: None,
            message_id_hex: id.repeat(32),
            source_message_id_hex: id.repeat(32),
            sender: account.account_id_hex.clone(),
            sender_display_name: None,
            group_id: GroupId::new(vec![3; 16]),
            source_epoch: 1,
            retention: None,
            plaintext: plaintext.to_owned(),
            kind,
            tags: Vec::new(),
            recorded_at: 1,
            received_at: 2,
        };
        let summary = SyncSummary {
            messages: vec![
                received(
                    "11",
                    cgka_traits::app_event::MARMOT_APP_EVENT_KIND_AGENT_STREAM_START,
                    "",
                ),
                received("22", 9, "hello"),
            ],
            ..Default::default()
        };

        assert_eq!(
            sync_plain(&summary),
            format!(
                "received group={} from={}: hello",
                "03".repeat(16),
                account.account_id_hex
            )
        );
        let rendered = sync_json(&app, account, summary).unwrap();
        let ids = rendered["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|message| message["message_id"].clone())
            .collect::<Vec<_>>();
        assert_eq!(ids, [json!("22".repeat(32))]);
    }

    #[test]
    fn successful_sync_output_reports_all_summary_counts() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let account = home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let summary = sample_summary();

        assert_eq!(
            sync_plain(&summary),
            format!(
                "joined group {}\nprocessed 2 event(s)\nprocessed 3 projection update(s)\nreported 1 epoch stall escalation(s)",
                "03".repeat(16)
            )
        );
        let rendered = sync_json(&app, account, summary).unwrap();
        assert_eq!(rendered["joined_groups"], json!(["03".repeat(16)]));
        assert_eq!(rendered["messages"], json!([]));
        assert_eq!(rendered["projection_updates"], 3);
        assert_eq!(rendered["epoch_stall_escalations"], 1);
        assert_eq!(rendered["events"], 2);
    }

    #[test]
    fn sync_plain_sanitizes_received_text_and_preserves_row_separators() {
        let summary = SyncSummary {
            messages: vec![
                ReceivedMessage {
                    authority: None,
                    message_id_hex: "11".repeat(32),
                    source_message_id_hex: "22".repeat(32),
                    sender: "alice\u{1b}[31m".to_owned(),
                    sender_display_name: None,
                    group_id: GroupId::new(vec![3; 16]),
                    source_epoch: 1,
                    retention: None,
                    plaintext: "hi\u{1b}[2J\nbob".to_owned(),
                    kind: 9,
                    tags: Vec::new(),
                    recorded_at: 1,
                    received_at: 2,
                },
                ReceivedMessage {
                    authority: None,
                    message_id_hex: "33".repeat(32),
                    source_message_id_hex: "44".repeat(32),
                    sender: "bob".to_owned(),
                    sender_display_name: None,
                    group_id: GroupId::new(vec![5; 16]),
                    source_epoch: 1,
                    retention: None,
                    plaintext: "second".to_owned(),
                    kind: 9,
                    tags: Vec::new(),
                    recorded_at: 3,
                    received_at: 4,
                },
            ],
            ..Default::default()
        };
        let plain = sync_plain(&summary);
        assert_eq!(
            plain,
            format!(
                "received group={} from=alice[31m: hi[2Jbob\nreceived group={} from=bob: second",
                hex::encode([3u8; 16]),
                hex::encode([5u8; 16])
            )
        );
        assert_eq!(plain.matches('\n').count(), 1);
    }
}
