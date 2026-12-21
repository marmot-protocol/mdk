//! `messages` command namespace handlers (incl. the `timeline` subgroup) and message output helpers.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cgka_traits::{
    GroupId,
    app_event::{
        GROUP_SYSTEM_TYPE_ADMIN_ADDED, GROUP_SYSTEM_TYPE_ADMIN_REMOVED,
        GROUP_SYSTEM_TYPE_GROUP_AVATAR_CHANGED, GROUP_SYSTEM_TYPE_GROUP_RENAMED,
        GROUP_SYSTEM_TYPE_MEMBER_ADDED, GROUP_SYSTEM_TYPE_MEMBER_LEFT,
        GROUP_SYSTEM_TYPE_MEMBER_REMOVED, MARMOT_APP_EVENT_KIND_AGENT_ITEM,
        MARMOT_APP_EVENT_KIND_EDIT, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
    },
};
use marmot_account::AccountHome;
use marmot_app::{
    AppMessageQuery, AppMessageRecord, LocalSendStatus, MarmotApp, MarmotAppRuntime,
    RetentionSweepReport, RetentionSweepStatus, TimelineAttachmentType, TimelineMessageQuery,
    TimelineMessageRecord, TimelinePage, TimelinePagination, group_system_event_from_message,
};
use serde_json::{Value, json};

use crate::args::SearchAttachmentType;
use crate::{
    CommandOutput, MessageCommand, MessageTimelineCommand, WnError, display_name_for_sender,
    ensure_signing_capable, ensure_signing_ready, normalize_group_id_hex, npub_for_account_id,
    parse_public_key, resolve_account, terminal_safe_text,
};

pub(crate) fn message_target_and_text(
    group_flag: Option<String>,
    mut args: Vec<String>,
) -> Result<(String, Vec<String>), WnError> {
    if let Some(group) = group_flag {
        return Ok((group, args));
    }
    if args.is_empty() {
        return Err(WnError::MissingGroupId);
    }
    let group = args.remove(0);
    Ok((group, args))
}

/// Reject a `--reply-to` that landed inside the resolved message `text`.
///
/// The trailing message args use `allow_hyphen_values`, so a `--reply-to` placed
/// *after* the text (in the `--group` form) or after the positional group id is
/// swallowed as literal text instead of setting `reply_to` (see the parse-lock
/// tests in `lib.rs`). Both spellings are swallowed: the separate-value form
/// `--reply-to <id>` and the equals form `--reply-to=<id>` (a single token).
/// Sending anyway would publish a body carrying a stray reply flag that attaches
/// to no reply — a silent footgun. When `reply_to` was already parsed the flag
/// did its job, so we only guard the `None` case. Tradeoff: the guard rejects any
/// message whose text contains a bare `--reply-to` / `--reply-to=…` token
/// anywhere (e.g. `hello --reply-to friend`), so such text can no longer be sent;
/// put `--reply-to` before the text with `--group` to reply.
pub(crate) fn reject_misplaced_reply_to(
    reply_to: Option<&str>,
    text: &[String],
) -> Result<(), WnError> {
    let has_stray_flag = text
        .iter()
        .any(|token| token == "--reply-to" || token.starts_with("--reply-to="));
    if reply_to.is_none() && has_stray_flag {
        return Err(WnError::ReplyToAfterMessageText);
    }
    Ok(())
}

/// As [`reject_misplaced_reply_to`], for `--client-token`: text that swallowed
/// the flag would be sent without the at-most-once guarantee the caller asked
/// for, and with the flag and the token in its body.
pub(crate) fn reject_misplaced_client_token(
    client_token: Option<&str>,
    text: &[String],
) -> Result<(), WnError> {
    let has_stray_flag = text
        .iter()
        .any(|token| token == "--client-token" || token.starts_with("--client-token="));
    if client_token.is_none() && has_stray_flag {
        return Err(WnError::ClientTokenAfterMessageText);
    }
    Ok(())
}

/// As [`reject_misplaced_reply_to`], for `--text-stdin`: text that swallowed
/// the flag would be sent as the message, and what waits on stdin dropped.
pub(crate) fn reject_misplaced_text_stdin(text: &[String]) -> Result<(), WnError> {
    if text.iter().any(|token| token == "--text-stdin") {
        return Err(WnError::TextStdinAfterMessageText);
    }
    Ok(())
}

/// The text of `messages send --text-stdin`, as read from the caller's stdin:
/// taken as it is, less one line ending at its end.
pub(crate) fn message_text_from_stdin(mut read: String) -> String {
    if read.ends_with('\n') {
        read.pop();
        if read.ends_with('\r') {
            read.pop();
        }
    }
    read
}

/// How long `messages send --client-token` waits for its send to complete
/// before it reports the send as still held. The send stays durable either
/// way; a running `wnd`, or a repeat of the command, goes on with it.
const CLIENT_TOKEN_SEND_WAIT: Duration = Duration::from_secs(30);
const CLIENT_TOKEN_SEND_POLL: Duration = Duration::from_millis(50);

/// What became of a token send, in `messages send`'s fields. `published`,
/// `message_ids` and `maintenance_disposition` keep their meaning there and
/// are zero, empty and `null` unless the send completed while MDK watched it.
fn local_send_output(
    status: Option<&LocalSendStatus>,
    account: &marmot_account::AccountSummary,
    group_id_hex: &str,
    client_token: &str,
) -> Result<CommandOutput, WnError> {
    let (state, message_id) = match status {
        None => ("unknown", None),
        Some(LocalSendStatus::Queued { message_id_hex }) => ("queued", Some(message_id_hex)),
        Some(LocalSendStatus::EngineOwned { message_id_hex }) => {
            ("engine_owned", Some(message_id_hex))
        }
        Some(LocalSendStatus::Completed(summary)) => ("completed", summary.message_ids.first()),
        Some(LocalSendStatus::Rejected | LocalSendStatus::RefusedNewMembers) => ("rejected", None),
    };
    let summary = match status {
        Some(LocalSendStatus::Completed(summary)) => Some(summary),
        _ => None,
    };
    let published = summary.map_or(0, |summary| summary.published);
    Ok(CommandOutput {
        plain: format!("send {state} published={published}"),
        json: json!({
            "account_id": account.account_id_hex,
            "npub": npub_for_account_id(&account.account_id_hex)?,
            "group_id": group_id_hex,
            "client_token": client_token,
            "status": state,
            "message_id": message_id,
            "published": published,
            "message_ids": summary.map_or(&[][..], |summary| &summary.message_ids),
            "maintenance_disposition": summary.map(|summary| summary.maintenance_disposition),
        }),
    })
}

/// Hand `text` to the runtime under `client_token` and wait, up to
/// [`CLIENT_TOKEN_SEND_WAIT`], for the send to complete. The same token with
/// the same request is the same send: nothing is sent a second time.
async fn send_with_client_token(
    runtime: &MarmotAppRuntime,
    account: &str,
    group_id: &GroupId,
    reply_to: Option<&str>,
    text: String,
    client_token: &str,
) -> Result<LocalSendStatus, WnError> {
    // What an earlier process left of this send. Admission would refuse a
    // rejected token as if its request had changed, so answer for it here.
    let earlier = runtime.local_send_status(account, group_id, client_token)?;
    if matches!(
        earlier,
        Some(LocalSendStatus::Rejected | LocalSendStatus::RefusedNewMembers)
    ) {
        return Err(WnError::SendRejected);
    }
    let accepted = match reply_to {
        Some(reply_to) => {
            runtime
                .submit_reply(
                    account,
                    group_id,
                    reply_to.to_owned(),
                    text,
                    client_token.to_owned(),
                )
                .await?
        }
        None => {
            runtime
                .submit_text(account, group_id, text, client_token.to_owned())
                .await?
        }
    };
    // The engine took this send under an earlier process, which did not live
    // to record how it went. The engine delivers it; its record stays as is.
    if let Some(status @ LocalSendStatus::EngineOwned { .. }) = earlier {
        return Ok(status);
    }
    let deadline = tokio::time::Instant::now() + CLIENT_TOKEN_SEND_WAIT;
    loop {
        let status = runtime
            .local_send_status(account, group_id, client_token)?
            .unwrap_or_else(|| LocalSendStatus::Queued {
                message_id_hex: accepted.message_id_hex.clone(),
            });
        match status {
            LocalSendStatus::Rejected | LocalSendStatus::RefusedNewMembers => {
                return Err(WnError::SendRejected);
            }
            LocalSendStatus::Queued { .. } | LocalSendStatus::EngineOwned { .. }
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(CLIENT_TOKEN_SEND_POLL).await;
            }
            status => return Ok(status),
        }
    }
}

pub(crate) async fn message_command(
    account_home: &AccountHome,
    app: &MarmotApp,
    command: MessageCommand,
    account_flag: Option<String>,
) -> Result<CommandOutput, WnError> {
    let runtime = app.runtime();
    let result =
        message_command_with_runtime(account_home, app, &runtime, command, account_flag).await;
    // Shut down before the process exits: a recovery request the exit cut
    // would settle as the relay's unreachable verdict for the next process.
    runtime.shutdown().await;
    result
}

pub(crate) async fn message_command_with_runtime(
    account_home: &AccountHome,
    app: &MarmotApp,
    runtime: &MarmotAppRuntime,
    command: MessageCommand,
    account_flag: Option<String>,
) -> Result<CommandOutput, WnError> {
    match command {
        MessageCommand::Send {
            group_flag,
            reply_to,
            client_token,
            text_stdin,
            stdin_text,
            args,
        } => {
            let (group, text) = message_target_and_text(group_flag, args)?;
            let payload = if text_stdin {
                if !text.is_empty() {
                    return Err(WnError::TextStdinWithMessageText);
                }
                // Not argv: text from stdin cannot have swallowed a flag.
                stdin_text.unwrap_or_default()
            } else {
                reject_misplaced_reply_to(reply_to.as_deref(), &text)?;
                reject_misplaced_client_token(client_token.as_deref(), &text)?;
                reject_misplaced_text_stdin(&text)?;
                text.join(" ")
            };
            if payload.is_empty() {
                return Err(WnError::EmptyMessage);
            }
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_ready(runtime, &account).await?;
            app.status(&account.label)?;
            let group_id_hex = normalize_group_id_hex(&group)?;
            let group_id = GroupId::new(hex::decode(&group_id_hex)?);
            if let Some(client_token) = client_token {
                let status = send_with_client_token(
                    runtime,
                    &account.label,
                    &group_id,
                    reply_to.as_deref(),
                    payload,
                    &client_token,
                )
                .await?;
                return local_send_output(Some(&status), &account, &group_id_hex, &client_token);
            }
            // A `--reply-to` send routes through the reply-capable runtime API,
            // which emits a kind-9 chat carrying `q`/`e` reference tags to the
            // parent. That is the exact wire format timeline ingest parses back
            // into `reply_to_message_id` + a hydrated `reply_preview`. A plain
            // send stays on the raw-payload path. The response shape is identical
            // either way, so `--reply-to` is additive input only.
            let summary = match reply_to.as_deref() {
                Some(reply_to) => {
                    runtime
                        .reply_to_message(&account.label, &group_id, reply_to, &payload)
                        .await?
                }
                None => {
                    runtime
                        .send_message(&account.label, &group_id, payload.into_bytes())
                        .await?
                }
            };
            Ok(CommandOutput {
                plain: format!("sent message published={}", summary.published),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": hex::encode(group_id.as_slice()),
                    "published": summary.published,
                    "message_ids": summary.message_ids,
                    "maintenance_disposition": summary.maintenance_disposition,
                }),
            })
        }
        MessageCommand::SendEvent {
            group_id,
            kind,
            tags,
            content,
        } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_ready(runtime, &account).await?;
            app.status(&account.label)?;
            if marmot_app::is_reserved_app_event_kind(kind) {
                return Err(WnError::ReservedAppEventKind(kind));
            }
            let mut parsed_tags = Vec::with_capacity(tags.len());
            for tag in &tags {
                parsed_tags.push(parse_event_tag(tag)?);
            }
            let group_id = GroupId::new(hex::decode(normalize_group_id_hex(&group_id)?)?);
            let summary = runtime
                .send_custom_event(
                    &account.label,
                    &group_id,
                    kind,
                    parsed_tags,
                    content.join(" "),
                )
                .await?;
            Ok(CommandOutput {
                plain: format!(
                    "sent custom event kind={kind} published={}",
                    summary.published
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": hex::encode(group_id.as_slice()),
                    "kind": kind,
                    "published": summary.published,
                    "message_ids": summary.message_ids,
                    "maintenance_disposition": summary.maintenance_disposition,
                }),
            })
        }
        MessageCommand::SendStatus {
            group_id,
            client_token,
        } => {
            let account = resolve_account(account_home, account_flag)?;
            let group_id_hex = normalize_group_id_hex(&group_id)?;
            let group_id = GroupId::new(hex::decode(&group_id_hex)?);
            let status = runtime.local_send_status(&account.label, &group_id, &client_token)?;
            local_send_output(status.as_ref(), &account, &group_id_hex, &client_token)
        }
        MessageCommand::Edit {
            group_id,
            message_id,
            text,
        } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_ready(runtime, &account).await?;
            app.status(&account.label)?;
            let group_id_hex = normalize_group_id_hex(&group_id)?;
            let group_id = GroupId::new(hex::decode(&group_id_hex)?);
            let content = text.join(" ");
            if content.trim().is_empty() {
                return Err(WnError::EmptyMessage);
            }
            // Recipients only honour an edit whose authenticated author matches
            // the target's author, so publishing a foreign edit would waste a
            // group event that every client then ignores. Check the local
            // projection first and fail loudly instead.
            ensure_local_message_author(app, &account, &group_id_hex, &message_id)?;
            let summary = runtime
                .edit_message(&account.label, &group_id, &message_id, &content)
                .await?;
            Ok(CommandOutput {
                plain: format!(
                    "edited message {message_id} published={}",
                    summary.published
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": group_id_hex,
                    "target_message_id": message_id,
                    "kind": MARMOT_APP_EVENT_KIND_EDIT,
                    "published": summary.published,
                    "message_ids": summary.message_ids,
                    "maintenance_disposition": summary.maintenance_disposition,
                }),
            })
        }
        MessageCommand::Delete {
            group_id,
            message_id,
        } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_ready(runtime, &account).await?;
            app.status(&account.label)?;
            let group_id = GroupId::new(hex::decode(normalize_group_id_hex(&group_id)?)?);
            let summary = runtime
                .delete_message(&account.label, &group_id, &message_id)
                .await?;
            Ok(CommandOutput {
                plain: format!(
                    "deleted message {message_id} published={}",
                    summary.published
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": hex::encode(group_id.as_slice()),
                    "target_message_id": message_id,
                    "published": summary.published,
                    "message_ids": summary.message_ids,
                    "maintenance_disposition": summary.maintenance_disposition,
                }),
            })
        }
        MessageCommand::Retry { group_id, event_id } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_ready(runtime, &account).await?;
            app.status(&account.label)?;
            let group_id = GroupId::new(hex::decode(normalize_group_id_hex(&group_id)?)?);
            // The runtime retry is group-scoped: it republishes durable
            // pending work for the whole group and never re-encrypts fresh
            // plaintext. The optional event id is echoed for scripts only.
            let summary = runtime
                .retry_group_convergence(&account.label, &group_id)
                .await?;
            Ok(CommandOutput {
                plain: format!(
                    "retried group convergence for {} published={}",
                    hex::encode(group_id.as_slice()),
                    summary.published
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": hex::encode(group_id.as_slice()),
                    "target_event_id": event_id,
                    "retry_scope": "group_convergence",
                    "published": summary.published,
                    "message_ids": summary.message_ids,
                    "maintenance_disposition": summary.maintenance_disposition,
                }),
            })
        }
        MessageCommand::React {
            group_id,
            message_id,
            emoji,
        } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_ready(runtime, &account).await?;
            app.status(&account.label)?;
            let group_id = GroupId::new(hex::decode(normalize_group_id_hex(&group_id)?)?);
            let summary = runtime
                .react_to_message(&account.label, &group_id, &message_id, &emoji)
                .await?;
            let plain = if summary.published == 0 {
                format!("reaction {emoji} already active on {message_id} published=0")
            } else {
                format!(
                    "reacted {emoji} to {message_id} published={}",
                    summary.published
                )
            };
            Ok(CommandOutput {
                plain,
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": hex::encode(group_id.as_slice()),
                    "target_message_id": message_id,
                    "emoji": emoji,
                    "published": summary.published,
                    "message_ids": summary.message_ids,
                    "maintenance_disposition": summary.maintenance_disposition,
                }),
            })
        }
        MessageCommand::Unreact {
            group_id,
            message_id,
        } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_ready(runtime, &account).await?;
            app.status(&account.label)?;
            let group_id = GroupId::new(hex::decode(normalize_group_id_hex(&group_id)?)?);
            let summary = runtime
                .unreact_from_message(&account.label, &group_id, &message_id)
                .await?;
            Ok(CommandOutput {
                plain: format!(
                    "removed reaction from {message_id} published={}",
                    summary.published
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": hex::encode(group_id.as_slice()),
                    "target_message_id": message_id,
                    "published": summary.published,
                    "message_ids": summary.message_ids,
                    "maintenance_disposition": summary.maintenance_disposition,
                }),
            })
        }
        MessageCommand::List {
            group_id,
            group,
            kinds,
            before,
            before_message_id,
            after,
            after_message_id,
            limit,
        } => {
            validate_message_list_cursors(
                before,
                before_message_id.as_deref(),
                after,
                after_message_id.as_deref(),
            )?;
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_capable(&account)?;
            app.status(&account.label)?;
            let group = group.or(group_id);
            let uses_cursor = before.is_some()
                || before_message_id.is_some()
                || after.is_some()
                || after_message_id.is_some();
            let mut messages = app.messages_with_query(
                &account.label,
                AppMessageQuery {
                    group_id_hex: group
                        .map(|group| normalize_group_id_hex(&group))
                        .transpose()?,
                    kinds: (!kinds.is_empty()).then_some(kinds),
                    limit: if uses_cursor { None } else { limit },
                },
            )?;
            if uses_cursor {
                messages = apply_message_cursors(
                    messages,
                    before,
                    before_message_id.as_deref(),
                    after,
                    after_message_id.as_deref(),
                    limit,
                );
            }
            Ok(CommandOutput {
                plain: message_list_plain(&messages),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "messages": message_list_json_with_profiles(app, messages),
                }),
            })
        }
        MessageCommand::Timeline { command } => {
            handle_message_timeline_command(app, account_home, command, account_flag)
        }
        MessageCommand::Search {
            group_id,
            query,
            limit,
        } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_capable(&account)?;
            app.status(&account.label)?;
            let messages = search_messages(app, &account.label, Some(group_id), &query, limit)?;
            Ok(CommandOutput {
                plain: message_list_plain(&messages),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "query": query,
                    "messages": message_list_json_with_profiles(app, messages),
                }),
            })
        }
        MessageCommand::SearchAll { query, limit } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_capable(&account)?;
            app.status(&account.label)?;
            let messages = search_messages(app, &account.label, None, &query, limit)?;
            Ok(CommandOutput {
                plain: message_list_plain(&messages),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "query": query,
                    "messages": message_list_json_with_profiles(app, messages),
                }),
            })
        }
        MessageCommand::SweepExpired => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_ready(runtime, &account).await?;
            app.status(&account.label)?;
            // Production clock semantics: the engine applies its own skew
            // tolerance, unread deferral, and scan bounds to this wall-clock
            // value. There is deliberately no flag to supply an arbitrary time.
            let now_ms = u64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| std::io::Error::other("system clock is before the Unix epoch"))?
                    .as_millis(),
            )
            .map_err(|_| std::io::Error::other("system clock overflowed"))?;
            let report = runtime
                .sweep_expired_retention(&account.label, now_ms)
                .await?;
            let pruned_messages: u64 = report
                .groups
                .iter()
                .map(|group| group.pruned_messages)
                .sum();
            let secrets_deleted: u64 = report
                .groups
                .iter()
                .map(|group| group.secrets_deleted)
                .sum();
            Ok(CommandOutput {
                plain: format!(
                    "retention sweep groups={} pruned_messages={pruned_messages} secrets_deleted={secrets_deleted}",
                    report.groups.len()
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "now_ms": now_ms,
                    "pruned_messages": pruned_messages,
                    "secrets_deleted": secrets_deleted,
                    "groups": retention_sweep_report_json(&report),
                }),
            })
        }
        MessageCommand::Subscribe { .. } => Err(WnError::MessagesSubscribeRequiresDaemon),
    }
}

/// Require the edit target to be a locally projected message authored by the
/// selected account. Senders are recorded as account id hex on every device.
fn ensure_local_message_author(
    app: &MarmotApp,
    account: &marmot_account::AccountSummary,
    group_id_hex: &str,
    message_id: &str,
) -> Result<(), WnError> {
    let target = app
        .message_by_id(&account.label, group_id_hex, message_id)?
        .ok_or_else(|| WnError::UnknownMessage(message_id.to_owned()))?;
    if target.sender != account.account_id_hex {
        return Err(WnError::NotMessageAuthor {
            message_id: message_id.to_owned(),
        });
    }
    Ok(())
}

fn retention_sweep_status_name(status: RetentionSweepStatus) -> &'static str {
    match status {
        RetentionSweepStatus::NoExpiredMessages => "no_expired_messages",
        RetentionSweepStatus::Pruned => "pruned",
        RetentionSweepStatus::DeferredClockSkew => "deferred_clock_skew",
        RetentionSweepStatus::DeferredUnread => "deferred_unread",
        RetentionSweepStatus::Failed => "failed",
    }
}

fn retention_sweep_report_json(report: &RetentionSweepReport) -> Vec<Value> {
    report
        .groups
        .iter()
        .map(|group| {
            json!({
                "group_id": group.group_id_hex,
                "status": retention_sweep_status_name(group.status),
                "pruned_messages": group.pruned_messages,
                "secrets_deleted": group.secrets_deleted,
                "media_ciphertext_sha256": group.media_ciphertext_sha256,
                "failure_kind": group.failure_kind,
            })
        })
        .collect()
}

/// Parse one `--tag` value: a JSON array of strings with at least the tag
/// name element (e.g. `["e","<id>"]`).
fn parse_event_tag(raw: &str) -> Result<Vec<String>, WnError> {
    let tag: Vec<String> = serde_json::from_str(raw)
        .map_err(|err| WnError::InvalidEventTag(format!("{raw}: {err}")))?;
    if tag.is_empty() {
        return Err(WnError::InvalidEventTag(format!(
            "{raw}: a tag needs at least a name element"
        )));
    }
    Ok(tag)
}

fn handle_message_timeline_command(
    app: &MarmotApp,
    account_home: &AccountHome,
    command: MessageTimelineCommand,
    account_flag: Option<String>,
) -> Result<CommandOutput, WnError> {
    match command {
        MessageTimelineCommand::List {
            group_id,
            group,
            before,
            before_message_id,
            after,
            after_message_id,
            limit,
        } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_capable(&account)?;
            app.status(&account.label)?;
            let group = group.or(group_id);
            let page = app.timeline_messages_with_query(
                &account.label,
                TimelineMessageQuery {
                    group_id_hex: group
                        .map(|group| normalize_group_id_hex(&group))
                        .transpose()?,
                    search: None,
                    pagination: TimelinePagination {
                        before,
                        before_message_id,
                        before_inclusive: false,
                        after,
                        after_message_id,
                        limit,
                    },
                    ..Default::default()
                },
            )?;
            timeline_page_output(app, &account.account_id_hex, page, None)
        }
        MessageTimelineCommand::Search {
            query,
            group_id,
            group,
            sender,
            since,
            until,
            attachment_type,
            before,
            before_message_id,
            after,
            after_message_id,
            cursor_group_id,
            limit,
        } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_capable(&account)?;
            app.status(&account.label)?;
            let group = group.or(group_id);
            let page = app.timeline_messages_with_query(
                &account.label,
                TimelineMessageQuery {
                    group_id_hex: group
                        .map(|group| normalize_group_id_hex(&group))
                        .transpose()?,
                    search: Some(query.clone()),
                    sender: sender.map(|value| parse_public_key(&value)).transpose()?,
                    since,
                    until,
                    attachment_type: match attachment_type.unwrap_or(SearchAttachmentType::Any) {
                        SearchAttachmentType::Any => TimelineAttachmentType::Any,
                        SearchAttachmentType::Image => TimelineAttachmentType::Image,
                        SearchAttachmentType::Video => TimelineAttachmentType::Video,
                        SearchAttachmentType::Audio => TimelineAttachmentType::Audio,
                        SearchAttachmentType::File => TimelineAttachmentType::File,
                        SearchAttachmentType::Attachment => TimelineAttachmentType::Attachment,
                    },
                    search_wall_clock: true,
                    cursor_group_id: cursor_group_id
                        .map(|group| normalize_group_id_hex(&group))
                        .transpose()?,
                    pagination: TimelinePagination {
                        before,
                        before_message_id,
                        after,
                        after_message_id,
                        limit,
                        ..TimelinePagination::default()
                    },
                },
            )?;
            timeline_page_output(app, &account.account_id_hex, page, Some(query))
        }
        MessageTimelineCommand::Subscribe { .. } => Err(WnError::MessagesSubscribeRequiresDaemon),
    }
}

fn search_messages(
    app: &MarmotApp,
    label: &str,
    group_id: Option<String>,
    query: &str,
    limit: Option<usize>,
) -> Result<Vec<AppMessageRecord>, WnError> {
    let group_id_hex = group_id
        .map(|group| normalize_group_id_hex(&group))
        .transpose()?;
    let mut matches = app
        .messages_with_query(
            label,
            AppMessageQuery {
                group_id_hex,
                kinds: None,
                limit: None,
            },
        )?
        .into_iter()
        .filter(|message| message.plaintext.contains(query))
        .collect::<Vec<_>>();
    if let Some(limit) = limit {
        matches.truncate(limit);
    }
    Ok(matches)
}

pub(crate) fn validate_message_list_cursors(
    before: Option<u64>,
    before_message_id: Option<&str>,
    after: Option<u64>,
    after_message_id: Option<&str>,
) -> Result<(), WnError> {
    if before.is_some() != before_message_id.is_some() {
        return Err(WnError::MessagePaginationCursorMismatch {
            timestamp_flag: "--before",
            message_id_flag: "--before-message-id",
        });
    }
    if after.is_some() != after_message_id.is_some() {
        return Err(WnError::MessagePaginationCursorMismatch {
            timestamp_flag: "--after",
            message_id_flag: "--after-message-id",
        });
    }
    if before.is_some() && after.is_some() {
        return Err(WnError::MessagePaginationConflictingCursors);
    }
    Ok(())
}

pub(crate) fn apply_message_cursors(
    mut messages: Vec<AppMessageRecord>,
    before: Option<u64>,
    before_message_id: Option<&str>,
    after: Option<u64>,
    after_message_id: Option<&str>,
    limit: Option<usize>,
) -> Vec<AppMessageRecord> {
    messages.retain(|message| {
        let before_matches = before.is_none_or(|cursor| {
            message.recorded_at < cursor
                || (message.recorded_at == cursor
                    && before_message_id
                        .is_some_and(|message_id| message.message_id_hex.as_str() < message_id))
        });
        let after_matches = after.is_none_or(|cursor| {
            message.recorded_at > cursor
                || (message.recorded_at == cursor
                    && after_message_id
                        .is_some_and(|message_id| message.message_id_hex.as_str() > message_id))
        });
        before_matches && after_matches
    });

    if let Some(limit) = limit
        && messages.len() > limit
    {
        if before.is_some() && after.is_none() {
            messages = messages.split_off(messages.len() - limit);
        } else {
            messages.truncate(limit);
        }
    }
    messages
}

fn message_list_plain(messages: &[AppMessageRecord]) -> String {
    if messages.is_empty() {
        return "no messages".to_owned();
    }
    messages
        .iter()
        .map(|message| {
            format!(
                "group={} from={}: {}",
                terminal_safe_text(&message.group_id_hex),
                terminal_safe_text(&message.sender),
                terminal_safe_text(&message.plaintext)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn message_list_json_with_profiles(app: &MarmotApp, messages: Vec<AppMessageRecord>) -> Vec<Value> {
    let mut display_names_by_sender: HashMap<String, Option<String>> = HashMap::new();
    messages
        .into_iter()
        .map(|message| {
            let from_display_name = display_names_by_sender
                .entry(message.sender.clone())
                .or_insert_with(|| display_name_for_sender(app, &message.sender))
                .clone();
            message_record_json(message, from_display_name)
        })
        .collect()
}

fn timeline_page_output(
    app: &MarmotApp,
    account_id_hex: &str,
    page: TimelinePage,
    query: Option<String>,
) -> Result<CommandOutput, WnError> {
    let messages = timeline_message_list_json_with_profiles(app, page.messages, account_id_hex);
    let plain = timeline_message_list_plain(&messages);
    let mut json = json!({
        "account_id": account_id_hex,
        "npub": npub_for_account_id(account_id_hex)?,
        "messages": messages,
        "has_more_before": page.has_more_before,
        "has_more_after": page.has_more_after,
    });
    if let Some(query) = query {
        json["query"] = json!(query);
    }
    Ok(CommandOutput { plain, json })
}

fn timeline_message_list_plain(messages: &[Value]) -> String {
    if messages.is_empty() {
        return "no timeline messages".to_owned();
    }
    messages
        .iter()
        .map(|message| {
            let deleted = if message
                .get("deleted")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                " deleted=true"
            } else {
                ""
            };
            format!(
                "group={} from={}: {}{}",
                terminal_safe_text(
                    message
                        .get("group_id")
                        .and_then(Value::as_str)
                        .unwrap_or("<unknown>")
                ),
                terminal_safe_text(
                    message
                        .get("from")
                        .and_then(Value::as_str)
                        .unwrap_or("<unknown>")
                ),
                timeline_message_display_text(message),
                deleted
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn timeline_message_list_json_with_profiles(
    app: &MarmotApp,
    messages: Vec<TimelineMessageRecord>,
    local_account_id_hex: &str,
) -> Vec<Value> {
    let mut display_names_by_account: HashMap<String, Option<String>> = HashMap::new();
    messages
        .into_iter()
        .map(|message| {
            let mut display_name_for_account = |account_id: &str| {
                display_names_by_account
                    .entry(account_id.to_owned())
                    .or_insert_with(|| display_name_for_sender(app, account_id))
                    .clone()
            };
            timeline_message_record_json(
                message,
                Some(local_account_id_hex),
                &mut display_name_for_account,
            )
        })
        .collect()
}

pub(crate) fn timeline_message_record_json(
    message: TimelineMessageRecord,
    local_account_id_hex: Option<&str>,
    display_name_for_account: &mut dyn FnMut(&str) -> Option<String>,
) -> Value {
    let from_display_name = display_name_for_account(&message.sender);
    let group_system = timeline_group_system_json(
        message.kind,
        &message.plaintext,
        local_account_id_hex,
        display_name_for_account,
    );
    json!({
        "message_id": message.message_id_hex,
        "source_message_id": message.source_message_id_hex,
        "recipient_confirmed": message.recipient_confirmed,
        "invalidation_status": message.invalidation_status,
        "direction": message.direction,
        "group_id": message.group_id_hex,
        "from": message.sender,
        "from_display_name": from_display_name,
        "plaintext": message.plaintext,
        "kind": message.kind,
        "tags": message.tags,
        "group_system": group_system,
        "agent_item": message.agent_item,
        "agent_item_first_event_missing": message.agent_item_first_event_missing,
        "timeline_at": message.timeline_at,
        "received_at": message.received_at,
        "reply_to_message_id": message.reply_to_message_id_hex,
        "reply_preview": message.reply_preview,
        "media": message.media,
        "reactions": message.reactions,
        "edit": message.edit,
        "deleted": message.deleted,
        "deletion_source": message.deletion_source,
        "deleted_by_message_id": message.deleted_by_message_id_hex,
        "retention_seconds": message.retention_seconds,
        "retention_expires_at": message.retention_expires_at,
    })
}

/// The label shown in place of a timeline row's text when the row is an agent
/// item MDK cannot read, such as the old shape: its plaintext is a payload,
/// not text, and only `--json` keeps it.
fn unreadable_agent_item_label(message: &Value) -> Option<&'static str> {
    (message.get("kind").and_then(Value::as_u64) == Some(MARMOT_APP_EVENT_KIND_AGENT_ITEM)
        && message.get("agent_item").is_none_or(Value::is_null))
    .then_some("[unreadable agent item]")
}

pub(crate) fn timeline_message_display_text(message: &Value) -> String {
    if let Some(label) = unreadable_agent_item_label(message) {
        return label.to_owned();
    }
    if message.get("kind").and_then(Value::as_u64) == Some(MARMOT_APP_EVENT_KIND_GROUP_SYSTEM)
        && let Some(summary) = message
            .get("group_system")
            .and_then(|system| system.get("summary"))
            .and_then(Value::as_str)
            .filter(|summary| !summary.trim().is_empty())
    {
        let sanitized = terminal_safe_text(summary);
        if !sanitized.trim().is_empty() {
            return sanitized;
        }
    }
    terminal_safe_text(
        message
            .get("plaintext")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    )
}

fn timeline_group_system_json(
    kind: u64,
    plaintext: &str,
    local_account_id_hex: Option<&str>,
    display_name_for_account: &mut dyn FnMut(&str) -> Option<String>,
) -> Option<Value> {
    let event = group_system_event_from_message(kind, plaintext)?;
    let actor_display_name = event
        .actor_account_id_hex
        .as_deref()
        .and_then(&mut *display_name_for_account);
    let subject_display_name = event
        .subject_account_id_hex
        .as_deref()
        .and_then(display_name_for_account);
    let subject_is_self = event
        .subject_account_id_hex
        .as_deref()
        .zip(local_account_id_hex)
        .is_some_and(|(subject, local)| subject == local);
    let summary = group_system_summary(
        &event.system_type,
        event.actor_account_id_hex.as_deref(),
        actor_display_name.as_deref(),
        event.subject_account_id_hex.as_deref(),
        subject_display_name.as_deref(),
        subject_is_self,
        event.name.as_deref(),
        &event.text,
    );
    Some(json!({
        "system_type": event.system_type,
        "text": event.text,
        "actor": event.actor_account_id_hex,
        "actor_display_name": actor_display_name,
        "subject": event.subject_account_id_hex,
        "subject_display_name": subject_display_name,
        "subject_is_self": subject_is_self,
        "name": event.name,
        "summary": summary,
    }))
}

#[expect(
    clippy::too_many_arguments,
    reason = "one argument per field of the system message being summarized"
)]
fn group_system_summary(
    system_type: &str,
    actor: Option<&str>,
    actor_display_name: Option<&str>,
    subject: Option<&str>,
    subject_display_name: Option<&str>,
    subject_is_self: bool,
    name: Option<&str>,
    fallback_text: &str,
) -> String {
    let actor = actor_label(actor, actor_display_name);
    let subject = subject_label(subject, subject_display_name, subject_is_self);
    let name = name.unwrap_or_default();
    match (system_type, actor.as_deref(), subject_is_self) {
        (GROUP_SYSTEM_TYPE_MEMBER_ADDED, Some(actor), _) => format!("{actor} added {subject}"),
        (GROUP_SYSTEM_TYPE_MEMBER_ADDED, None, _) => format!("{subject} was added"),
        (GROUP_SYSTEM_TYPE_MEMBER_REMOVED, Some(actor), true) => {
            format!("You were removed from the group by {actor}")
        }
        (GROUP_SYSTEM_TYPE_MEMBER_REMOVED, None, true) => {
            "You were removed from the group".to_owned()
        }
        (GROUP_SYSTEM_TYPE_MEMBER_REMOVED, Some(actor), false) => {
            format!("{actor} removed {subject}")
        }
        (GROUP_SYSTEM_TYPE_MEMBER_REMOVED, None, false) => format!("{subject} was removed"),
        (GROUP_SYSTEM_TYPE_MEMBER_LEFT, Some(actor), _) => format!("{actor} left"),
        (GROUP_SYSTEM_TYPE_MEMBER_LEFT, None, _) => format!("{subject} left"),
        (GROUP_SYSTEM_TYPE_ADMIN_ADDED, Some(actor), _) => {
            format!("{actor} made {subject} an admin")
        }
        (GROUP_SYSTEM_TYPE_ADMIN_ADDED, None, _) => format!("{subject} was made an admin"),
        (GROUP_SYSTEM_TYPE_ADMIN_REMOVED, Some(actor), _) => {
            format!("{actor} removed {subject} as admin")
        }
        (GROUP_SYSTEM_TYPE_ADMIN_REMOVED, None, _) => format!("{subject} is no longer an admin"),
        (GROUP_SYSTEM_TYPE_GROUP_RENAMED, Some(actor), _) => {
            format!("{actor} renamed the group to \"{name}\"")
        }
        (GROUP_SYSTEM_TYPE_GROUP_RENAMED, None, _) => {
            format!("the group was renamed to \"{name}\"")
        }
        (GROUP_SYSTEM_TYPE_GROUP_AVATAR_CHANGED, Some(actor), _) => {
            format!("{actor} changed the group avatar")
        }
        (GROUP_SYSTEM_TYPE_GROUP_AVATAR_CHANGED, None, _) => "the group avatar changed".to_owned(),
        _ => {
            if fallback_text.is_empty() {
                system_type.to_owned()
            } else {
                fallback_text.to_owned()
            }
        }
    }
}

fn actor_label(actor: Option<&str>, actor_display_name: Option<&str>) -> Option<String> {
    actor_display_name
        .filter(|name| !name.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| actor.map(|actor| shorten_account(actor, 12)))
}

fn subject_label(
    subject: Option<&str>,
    subject_display_name: Option<&str>,
    subject_is_self: bool,
) -> String {
    if subject_is_self {
        return "you".to_owned();
    }
    subject_display_name
        .filter(|name| !name.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| subject.map(|subject| shorten_account(subject, 12)))
        .unwrap_or_else(|| "someone".to_owned())
}

fn shorten_account(value: &str, max_len: usize) -> String {
    if value.len() <= max_len {
        value.to_owned()
    } else {
        value.chars().take(max_len).collect()
    }
}

pub(crate) fn message_record_json(
    message: AppMessageRecord,
    from_display_name: Option<String>,
) -> Value {
    json!({
        "message_id": message.message_id_hex,
        "direction": message.direction,
        "group_id": message.group_id_hex,
        "from": message.sender,
        "from_display_name": from_display_name,
        "plaintext": message.plaintext,
        "kind": message.kind,
        "tags": message.tags,
        "recorded_at": message.recorded_at,
        "received_at": message.received_at,
        // Durable source-epoch retention decision; `null` for legacy rows and
        // rows delivered under no policy. Never re-derived from the current
        // group component.
        "retention": message.retention,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use marmot_app::TimelineReactionSummary;

    #[test]
    fn parse_event_tag_accepts_json_string_arrays() {
        assert_eq!(
            parse_event_tag("[\"d\",\"game-1\"]").unwrap(),
            vec!["d".to_owned(), "game-1".to_owned()]
        );
        assert_eq!(
            parse_event_tag("[\"name\"]").unwrap(),
            vec!["name".to_owned()]
        );
    }

    #[test]
    fn parse_event_tag_rejects_malformed_values() {
        for raw in ["not json", "[1,2]", "[]", "{\"a\":1}"] {
            let error = parse_event_tag(raw).expect_err("malformed tag must be rejected");
            let WnError::InvalidEventTag(detail) = error else {
                panic!("wrong tag rejection for {raw}: {error:?}");
            };
            let diagnostic = detail
                .strip_prefix(&format!("{raw}: "))
                .expect("input context");
            assert!(
                !diagnostic.is_empty(),
                "parser diagnostic must explain {raw}"
            );
        }
    }

    #[test]
    fn timeline_message_record_json_summarizes_self_removal() {
        let actor = "aa".repeat(32);
        let subject = "bb".repeat(32);
        let content = cgka_traits::app_event::GroupSystemEvent::new(
            GROUP_SYSTEM_TYPE_MEMBER_REMOVED,
            "Member removed",
            Some(json!({
                cgka_traits::app_event::GROUP_SYSTEM_DATA_ACTOR: actor.clone(),
                cgka_traits::app_event::GROUP_SYSTEM_DATA_SUBJECT: subject.clone(),
            })),
        )
        .to_content()
        .unwrap();
        let message = TimelineMessageRecord {
            client_token: None,
            has_reports: false,
            group_system: None,
            poll: None,
            edit: None,
            message_id_hex: "system-1".to_owned(),
            source_message_id_hex: None,
            source_epoch: Some(3),
            retention_seconds: None,
            retention_expires_at: None,
            direction: "system".to_owned(),
            group_id_hex: "11".repeat(32),
            sender: actor.clone(),
            plaintext: content,
            kind: MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
            tags: vec![vec!["system".to_owned(), "member_removed".to_owned()]],
            timeline_at: 10,
            received_at: 11,
            reply_to_message_id_hex: None,
            reply_preview: None,
            thread: None,
            media: None,
            reactions: TimelineReactionSummary::default(),
            deleted: false,
            deletion_source: Default::default(),
            deleted_by_message_id_hex: None,
            invalidation_status: None,
            recipient_confirmed: false,
            imported_from: None,
            history_import_provenance: None,
            agent_item: None,
            timeline_order_seq: 0,
            lineage_hop_index: 0,
            agent_item_first_event_missing: false,
        };
        let mut display_name_for_account = |account_id: &str| {
            if account_id == actor {
                Some("alice".to_owned())
            } else {
                None
            }
        };

        let value =
            timeline_message_record_json(message, Some(&subject), &mut display_name_for_account);

        assert_eq!(
            value["group_system"]["summary"].as_str(),
            Some("You were removed from the group by alice")
        );
        assert_eq!(
            timeline_message_display_text(&value),
            "You were removed from the group by alice"
        );
        assert_eq!(value["group_system"]["subject_is_self"], true);
    }

    /// A send a peer's reaction confirmed has no source id, so the JSON row
    /// must carry `recipient_confirmed` for clients to read it as delivered.
    #[test]
    fn timeline_message_record_json_carries_recipient_confirmation() {
        let sender = "aa".repeat(32);
        let record = |recipient_confirmed| TimelineMessageRecord {
            client_token: None,
            has_reports: false,
            group_system: None,
            poll: None,
            edit: None,
            message_id_hex: "sent-1".to_owned(),
            source_message_id_hex: None,
            source_epoch: Some(3),
            retention_seconds: None,
            retention_expires_at: None,
            direction: "sent".to_owned(),
            group_id_hex: "11".repeat(32),
            sender: sender.clone(),
            plaintext: "hello".to_owned(),
            kind: 9,
            tags: Vec::new(),
            timeline_at: 10,
            received_at: 11,
            reply_to_message_id_hex: None,
            reply_preview: None,
            thread: None,
            media: None,
            reactions: TimelineReactionSummary::default(),
            deleted: false,
            deletion_source: Default::default(),
            deleted_by_message_id_hex: None,
            invalidation_status: None,
            recipient_confirmed,
            imported_from: None,
            history_import_provenance: None,
            agent_item: None,
            timeline_order_seq: 0,
            lineage_hop_index: 0,
            agent_item_first_event_missing: false,
        };

        for confirmed in [true, false] {
            let value =
                timeline_message_record_json(record(confirmed), Some(&sender), &mut |_| None);
            assert_eq!(value.get("source_message_id"), Some(&Value::Null));
            assert_eq!(value["recipient_confirmed"], confirmed);
            assert_eq!(value.get("invalidation_status"), Some(&Value::Null));
        }

        // A withdrawn row keeps its source id but is not delivered, so the
        // JSON row names why it was withdrawn.
        let mut withdrawn = record(false);
        withdrawn.source_message_id_hex = Some("source-1".to_owned());
        withdrawn.invalidation_status = Some("LosingBranch".to_owned());
        let value = timeline_message_record_json(withdrawn, Some(&sender), &mut |_| None);
        assert_eq!(value["source_message_id"], "source-1");
        assert_eq!(value["recipient_confirmed"], false);
        assert_eq!(value["invalidation_status"], "LosingBranch");
    }

    #[test]
    fn timeline_message_display_text_ignores_blank_system_summary() {
        let message = json!({
            "kind": MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
            "plaintext": "fallback text",
            "group_system": {
                "summary": "   "
            }
        });

        assert_eq!(timeline_message_display_text(&message), "fallback text");
    }

    #[test]
    fn timeline_message_display_text_shows_a_readable_agent_item_and_labels_an_unreadable_one() {
        let old = json!({
            "kind": MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            "plaintext": r#"{"v":1,"status":"error"}"#,
            "agent_item": null,
        });
        assert_eq!(
            timeline_message_display_text(&old),
            "[unreadable agent item]"
        );
        let readable = json!({
            "kind": MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            "plaintext": "Ran `ls`",
            "agent_item": { "version": 2 },
        });
        assert_eq!(timeline_message_display_text(&readable), "Ran `ls`");
    }

    #[test]
    fn timeline_message_display_text_treats_sanitized_blank_summary_as_absent() {
        let message = json!({
            "kind": MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
            "plaintext": "fallback\u{1b}[2J text",
            "group_system": {
                "summary": "\u{1b}\u{7}\u{202e}"
            }
        });

        assert_eq!(timeline_message_display_text(&message), "fallback[2J text");
    }

    #[test]
    fn message_and_timeline_plain_rows_sanitize_untrusted_fields() {
        let hostile = AppMessageRecord {
            authority: None,
            message_id_hex: "11".repeat(32),
            direction: "received".to_owned(),
            group_id_hex: "aa\u{1b}]8;;https://evil.example\u{7}bb".to_owned(),
            sender: "alice\u{202e}eve".to_owned(),
            plaintext: "hi\u{1b}[2J\nbob\t".to_owned(),
            kind: 9,
            tags: Vec::new(),
            source_epoch: None,
            retention: None,
            recorded_at: 1,
            received_at: 2,
            insert_order: 0,
            invalidated: false,
            moderation_grant: false,
        };
        let listed = message_list_plain(&[hostile.clone(), hostile]);
        assert_eq!(
            listed,
            "group=aa]8;;https://evil.examplebb from=aliceeve: hi[2Jbob\ngroup=aa]8;;https://evil.examplebb from=aliceeve: hi[2Jbob"
        );
        assert_eq!(listed.matches('\n').count(), 1);
        assert!(!listed.contains('\u{1b}'));
        assert!(!listed.contains('\n') || listed == listed.replace('\r', ""));

        let timeline = json!({
            "group_id": "aa\u{1b}[Hbb",
            "from": "alice\u{9b}31m",
            "plaintext": "row\rforged",
            "deleted": true,
            "kind": 9
        });
        assert_eq!(
            timeline_message_list_plain(&[timeline.clone(), timeline]),
            "group=aa[Hbb from=alice31m: rowforged deleted=true\ngroup=aa[Hbb from=alice31m: rowforged deleted=true"
        );
    }

    /// A one-shot command's runtime hosts every local account's worker. If a
    /// worker outlives the command, the process exit cuts its recovery request
    /// in flight, which persists as the relay's unreachable verdict and holds
    /// that account's live group input for the retry delay in its next
    /// process. Every connection the command opened must be gone once the
    /// command has returned and its app is dropped, as at process exit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_one_shot_send_leaves_no_worker_connected_after_it_returns() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
        let upstream = relay
            .url()
            .await
            .to_string()
            .trim_start_matches("ws://")
            .trim_end_matches('/')
            .to_owned();
        // Count the connections open to the relay through a local proxy.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let (live, _) = tokio::sync::watch::channel(0_usize);
        let live = Arc::new(live);
        let opened = Arc::new(AtomicUsize::new(0));
        let proxy = {
            let live = live.clone();
            let opened = opened.clone();
            tokio::spawn(async move {
                while let Ok((mut inbound, _)) = listener.accept().await {
                    opened.fetch_add(1, Ordering::SeqCst);
                    live.send_modify(|count| *count += 1);
                    let live = live.clone();
                    let upstream = upstream.clone();
                    tokio::spawn(async move {
                        if let Ok(mut outbound) = tokio::net::TcpStream::connect(upstream).await {
                            let _ =
                                tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                        }
                        live.send_modify(|count| *count -= 1);
                    });
                }
            })
        };
        let all_closed = || {
            let mut live = live.subscribe();
            async move {
                tokio::time::timeout(Duration::from_secs(20), live.wait_for(|count| *count == 0))
                    .await
                    .is_ok()
            }
        };

        let home = tempfile::tempdir().unwrap();
        let account_home = AccountHome::open(home.path());
        let alice = account_home.create_account("alice").unwrap().account_id_hex;
        let config =
            marmot_app::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
        let app = MarmotApp::with_relay_and_config(home.path(), url.clone(), config.clone());
        let created = crate::commands::groups::group_command(
            &account_home,
            &app,
            crate::GroupCommand::Create {
                name: "one-shot".into(),
                members: Vec::new(),
                description: None,
            },
            Some(alice.clone()),
            crate::commands::groups::AcceptedGroupChangeRisks::default(),
        )
        .await
        .unwrap();
        let group_id = created.json["group_id"].as_str().unwrap().to_owned();
        drop(app);
        assert!(all_closed().await, "the group command left a connection");

        let app = MarmotApp::with_relay_and_config(home.path(), url, config);
        let opened_before = opened.load(Ordering::SeqCst);
        let sent = message_command(
            &account_home,
            &app,
            MessageCommand::Send {
                group_flag: Some(group_id),
                reply_to: None,
                client_token: None,
                text_stdin: false,
                stdin_text: None,
                args: vec!["hello".into()],
            },
            Some(alice.clone()),
        )
        .await
        .unwrap();
        drop(app);
        assert_eq!(sent.json["message_ids"].as_array().map(Vec::len), Some(1));
        assert!(opened.load(Ordering::SeqCst) > opened_before);
        assert!(all_closed().await, "a worker outlived the one-shot command");
        proxy.abort();
        relay.shutdown();
    }

    /// A script that cannot tell whether its send went out sends it again
    /// under the same token: one message, and the same answer both times.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_send_repeated_under_its_client_token_is_one_message() {
        let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
        let home = tempfile::tempdir().unwrap();
        let account_home = AccountHome::open(home.path());
        let alice = account_home.create_account("alice").unwrap().account_id_hex;
        let config =
            marmot_app::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
        let app =
            MarmotApp::with_relay_and_config(home.path(), relay.url().await.to_string(), config);
        let created = crate::commands::groups::group_command(
            &account_home,
            &app,
            crate::GroupCommand::Create {
                name: "alerts".into(),
                members: Vec::new(),
                description: None,
            },
            Some(alice.clone()),
            crate::commands::groups::AcceptedGroupChangeRisks::default(),
        )
        .await
        .unwrap();
        let group_id = created.json["group_id"].as_str().unwrap().to_owned();
        let send_as = |token: &str, reply_to: Option<&str>, text: &str| {
            message_command(
                &account_home,
                &app,
                MessageCommand::Send {
                    group_flag: Some(group_id.clone()),
                    reply_to: reply_to.map(str::to_owned),
                    client_token: Some(token.into()),
                    text_stdin: false,
                    stdin_text: None,
                    args: vec![text.into()],
                },
                Some(alice.clone()),
            )
        };
        let send = |text: &str| send_as("alert-1", None, text);
        let status = |token: &str| {
            message_command(
                &account_home,
                &app,
                MessageCommand::SendStatus {
                    group_id: group_id.clone(),
                    client_token: token.into(),
                },
                Some(alice.clone()),
            )
        };

        let first = send("nginx is down").await.unwrap().json;
        assert_eq!(first["status"], "completed");
        assert_eq!(first["client_token"], "alert-1");
        assert_eq!(first["message_ids"], json!([first["message_id"]]));
        let again = send("nginx is down").await.unwrap().json;
        assert_eq!(again, first);
        let read = status("alert-1").await.unwrap().json;
        assert_eq!(read["status"], "completed");
        assert_eq!(read["message_id"], first["message_id"]);
        assert_eq!(status("alert-2").await.unwrap().json["status"], "unknown");

        // Other text under the same token is another request, not a retry.
        let changed = send("nginx is up").await.unwrap_err();
        assert_eq!(
            crate::wn_error_json(&changed)["code"],
            "invalid_app_message_payload"
        );

        // A reply is held under its token like any other send, and the same
        // text under another token is another message.
        let parent = first["message_id"].as_str().unwrap();
        let reply = send_as("reply-1", Some(parent), "looking into it")
            .await
            .unwrap()
            .json;
        assert_eq!(reply["status"], "completed");
        let reply_again = send_as("reply-1", Some(parent), "looking into it")
            .await
            .unwrap()
            .json;
        assert_eq!(reply_again, reply);
        let twin = send_as("alert-2", None, "nginx is down")
            .await
            .unwrap()
            .json;
        assert_eq!(twin["status"], "completed");
        assert_ne!(twin["message_id"], first["message_id"]);

        let listed = message_command(
            &account_home,
            &app,
            MessageCommand::List {
                group_id: Some(group_id.clone()),
                group: None,
                kinds: vec![9],
                before: None,
                before_message_id: None,
                after: None,
                after_message_id: None,
                limit: None,
            },
            Some(alice),
        )
        .await
        .unwrap();
        let mut texts = listed.json["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|message| message["plaintext"].as_str().unwrap_or_default().to_owned())
            .collect::<Vec<_>>();
        texts.sort();
        assert_eq!(texts, ["looking into it", "nginx is down", "nginx is down"]);
        relay.shutdown();
    }

    #[test]
    fn a_client_token_flag_swallowed_by_the_text_is_refused() {
        let text = |tokens: &[&str]| tokens.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
        for swallowed in [
            text(&["hello", "--client-token", "alert-1"]),
            text(&["hello", "--client-token=alert-1"]),
        ] {
            let err = reject_misplaced_client_token(None, &swallowed).unwrap_err();
            assert_eq!(
                crate::wn_error_json(&err)["code"],
                "client_token_after_message_text"
            );
        }
        assert!(reject_misplaced_client_token(Some("alert-1"), &text(&["hello"])).is_ok());
        assert!(reject_misplaced_client_token(None, &text(&["hello"])).is_ok());
    }

    /// Text on stdin is the message as given: nothing in it is read as a
    /// flag, and only the line ending a shell adds is dropped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn text_from_stdin_is_sent_as_given() {
        assert_eq!(message_text_from_stdin("two\nlines\n".into()), "two\nlines");
        assert_eq!(message_text_from_stdin("dos\r\n".into()), "dos");
        assert_eq!(message_text_from_stdin("kept\n\n".into()), "kept\n");
        assert_eq!(message_text_from_stdin(" as is ".into()), " as is ");

        let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
        let home = tempfile::tempdir().unwrap();
        let account_home = AccountHome::open(home.path());
        let alice = account_home.create_account("alice").unwrap().account_id_hex;
        let config =
            marmot_app::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
        let app =
            MarmotApp::with_relay_and_config(home.path(), relay.url().await.to_string(), config);
        let created = crate::commands::groups::group_command(
            &account_home,
            &app,
            crate::GroupCommand::Create {
                name: "alerts".into(),
                members: Vec::new(),
                description: None,
            },
            Some(alice.clone()),
            crate::commands::groups::AcceptedGroupChangeRisks::default(),
        )
        .await
        .unwrap();
        let group_id = created.json["group_id"].as_str().unwrap().to_owned();
        let send = |stdin_text: Option<&str>, args: &[&str]| {
            message_command(
                &account_home,
                &app,
                MessageCommand::Send {
                    group_flag: Some(group_id.clone()),
                    reply_to: None,
                    client_token: None,
                    text_stdin: true,
                    stdin_text: stdin_text.map(str::to_owned),
                    args: args.iter().map(|arg| (*arg).to_owned()).collect(),
                },
                Some(alice.clone()),
            )
        };
        let code = |err: WnError| crate::wn_error_json(&err)["code"].clone();

        let flag_like = "--reply-to=nothing --client-token x\n-- second line";
        let sent = send(Some(flag_like), &[]).await.unwrap();
        assert_eq!(sent.json["message_ids"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            code(send(Some(""), &[]).await.unwrap_err()),
            "empty_message"
        );
        assert_eq!(
            code(send(Some("stdin"), &["argv"]).await.unwrap_err()),
            "text_stdin_with_message_text"
        );
        assert_eq!(
            code(reject_misplaced_text_stdin(&["hi".into(), "--text-stdin".into()]).unwrap_err()),
            "text_stdin_after_message_text"
        );

        let listed = message_command(
            &account_home,
            &app,
            MessageCommand::List {
                group_id: Some(group_id.clone()),
                group: None,
                kinds: vec![9],
                before: None,
                before_message_id: None,
                after: None,
                after_message_id: None,
                limit: None,
            },
            Some(alice),
        )
        .await
        .unwrap();
        let texts = listed.json["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|message| message["plaintext"].as_str().unwrap_or_default().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(texts, [flag_like]);
        relay.shutdown();
    }
}
