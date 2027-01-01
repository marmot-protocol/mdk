//! `group` and `groups` command namespace handlers and group output helpers.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cgka_traits::{GroupId, MessageId, PeriodicMaintenancePolicy};
use marmot_account::AccountHome;
use marmot_app::{
    AppCreateGroupOptions, AppDisbandRequest, AppError, AppGroupImageComponent,
    AppGroupLifecycleState, AppGroupMemberRecord, AppGroupMlsState, AppGroupRecord,
    AppInitialGroupImage, GroupCatchUpOutcome, GroupRecoveryStatus, MarmotApp, MarmotAppRuntime,
    PendingWelcomeDelivery, SendSummary, SiblingChatRecoveryState, SiblingChatRecoveryTrigger,
};
use serde_json::{Value, json};

use crate::commands::{CommandContext, RuntimeHost};
use crate::{
    CommandOutput, GroupCommand, GroupsCommand, MaintenancePolicySetting, WnError,
    ensure_signing_capable, ensure_signing_ready, group_json, group_list_plain, group_show_output,
    normalize_group_id_hex, npub_for_account_id, parse_public_key, resolve_account,
    terminal_safe_text, write_private_output_file,
};

async fn accept_group_invite_retrying_busy(
    runtime: &MarmotAppRuntime,
    account_ref: &str,
    group_id: &GroupId,
) -> Result<AppGroupRecord, AppError> {
    // A one-shot `wn groups accept` starts its own runtime and can race that
    // runtime's initial catch-up, and the inviter may have returned before the
    // Welcome landed. Keep the same runtime alive for a bounded 30-second
    // retry window; restarting the CLI would only recreate the race.
    const BUSY_RETRY_ATTEMPTS: usize = 600;
    const BUSY_RETRY_DELAY: Duration = Duration::from_millis(50);

    let mut last_retryable = AppError::AccountWorkerBusy;
    for attempt in 0..BUSY_RETRY_ATTEMPTS {
        match runtime.accept_group_invite(account_ref, group_id).await {
            Err(error @ (AppError::AccountWorkerBusy | AppError::UnknownGroup(_))) => {
                last_retryable = error;
                if attempt + 1 < BUSY_RETRY_ATTEMPTS {
                    tokio::time::sleep(BUSY_RETRY_DELAY).await;
                }
            }
            // Every other result is terminal for this CLI invocation. In
            // particular, never retry an ambiguous worker response timeout.
            result => return result,
        }
    }

    Err(last_retryable)
}

pub(crate) fn group_command_requires_welcome_drain(command: &GroupCommand) -> bool {
    matches!(
        command,
        GroupCommand::Create { .. } | GroupCommand::Invite { .. }
    )
}

pub(crate) fn groups_command_requires_welcome_drain(command: &GroupsCommand) -> bool {
    matches!(
        command,
        GroupsCommand::Create { .. } | GroupsCommand::AddMembers { .. }
    )
}

/// Advisory group-change refusals the caller accepts up front: `--accept-stale`
/// (mdk#2258) and `--accept-undelivered` (mdk#2255).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct AcceptedGroupChangeRisks {
    pub(crate) stale: bool,
    pub(crate) undelivered: bool,
}

/// Run a group command. When the group is held by an unresolved epoch gap
/// (`GroupCatchingUp`), run one bounded targeted catch-up (`catch_up_group`)
/// and retry the command once if the group catches up (mdk#2283). For each
/// advisory refusal the caller accepted (`--accept-stale`,
/// `--accept-undelivered`), acknowledge it once for the group it names and
/// retry in the same runtime, which holds the acknowledgement. A change can be
/// refused by both gates in turn; an acknowledgement survives the other gate's
/// refusal.
async fn retry_accepting_risks<F, Fut>(
    account_home: &AccountHome,
    runtime: &MarmotAppRuntime,
    account_flag: Option<String>,
    accepted: AcceptedGroupChangeRisks,
    run: F,
) -> Result<CommandOutput, WnError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<CommandOutput, WnError>>,
{
    retry_accepting_risks_with(
        accepted,
        run,
        |group_hex| {
            let account_flag = account_flag.clone();
            async move {
                let account = resolve_account(account_home, account_flag)?;
                let group_id = GroupId::new(hex::decode(&group_hex)?);
                runtime
                    .catch_up_group(&account.label, &group_id, None)
                    .await
                    .map_err(WnError::App)
            }
        },
        |group_hex| {
            let account_flag = account_flag.clone();
            async move {
                let account = resolve_account(account_home, account_flag)?;
                let group_id = GroupId::new(hex::decode(&group_hex)?);
                runtime
                    .acknowledge_group_catching_up(&account.label, &group_id)
                    .await?;
                Ok(())
            }
        },
        |group_hex| {
            let account_flag = account_flag.clone();
            async move {
                let account = resolve_account(account_home, account_flag)?;
                let group_id = GroupId::new(hex::decode(&group_hex)?);
                runtime
                    .acknowledge_group_commit_undelivered(&account.label, &group_id)
                    .await?;
                Ok(())
            }
        },
    )
    .await
}

async fn retry_accepting_risks_with<F, Fut, C, CFut, S, SFut, U, UFut>(
    accepted: AcceptedGroupChangeRisks,
    mut run: F,
    mut catch_up: C,
    mut acknowledge_stale: S,
    mut acknowledge_undelivered: U,
) -> Result<CommandOutput, WnError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<CommandOutput, WnError>>,
    C: FnMut(String) -> CFut,
    CFut: std::future::Future<Output = Result<GroupCatchUpOutcome, WnError>>,
    S: FnMut(String) -> SFut,
    SFut: std::future::Future<Output = Result<(), WnError>>,
    U: FnMut(String) -> UFut,
    UFut: std::future::Future<Output = Result<(), WnError>>,
{
    let mut tried_catch_up = false;
    let mut acknowledged_stale = false;
    let mut acknowledged_undelivered = false;
    let mut result = run().await;
    loop {
        match result {
            Err(WnError::App(AppError::GroupCatchingUp(group_hex))) => {
                if !tried_catch_up {
                    tried_catch_up = true;
                    match catch_up(group_hex.clone()).await {
                        Ok(GroupCatchUpOutcome::CaughtUp | GroupCatchUpOutcome::NotBehind) => {
                            result = run().await;
                            continue;
                        }
                        Ok(GroupCatchUpOutcome::StillBehind | GroupCatchUpOutcome::TimedOut) => {}
                        Ok(GroupCatchUpOutcome::Cancelled) => {
                            return Err(WnError::App(AppError::RuntimeStopping));
                        }
                        Err(WnError::App(
                            err @ (AppError::RuntimeStopping
                            | AppError::TransportClosed
                            | AppError::AccountHome(_)
                            | AppError::UnknownGroup(_)),
                        )) => return Err(WnError::App(err)),
                        Err(_) => {
                            // Keep `--accept-stale` and the original
                            // `GroupCatchingUp` refusal intact on transient
                            // catch-up failures.
                        }
                    }
                }
                if accepted.stale && !acknowledged_stale {
                    acknowledged_stale = true;
                    acknowledge_stale(group_hex).await?;
                    result = run().await;
                    continue;
                }
                return Err(WnError::App(AppError::GroupCatchingUp(group_hex)));
            }
            Err(WnError::App(AppError::GroupCommitUndelivered(group_hex)))
                if accepted.undelivered && !acknowledged_undelivered =>
            {
                acknowledged_undelivered = true;
                acknowledge_undelivered(group_hex).await?;
                result = run().await;
            }
            result => return result,
        }
    }
}

pub(crate) async fn group_command(
    ctx: &CommandContext<'_>,
    command: GroupCommand,
    accepted: AcceptedGroupChangeRisks,
) -> Result<CommandOutput, WnError> {
    retry_accepting_risks(
        ctx.account_home,
        ctx.runtime,
        ctx.account_flag.clone(),
        accepted,
        || group_command_once(ctx, command.clone()),
    )
    .await
}

async fn group_command_once(
    ctx: &CommandContext<'_>,
    command: GroupCommand,
) -> Result<CommandOutput, WnError> {
    let CommandContext { app, runtime, .. } = *ctx;
    let account = ctx.signing_account().await?;
    match command {
        GroupCommand::Create {
            name,
            members,
            description,
        } => {
            let group_id = runtime
                .create_group(&account.label, &name, &members, description)
                .await?;
            created_group_output(app, runtime, &account, &group_id).await
        }
        GroupCommand::Members { group } => {
            let group_id = GroupId::new(hex::decode(group)?);
            let members = runtime.group_members(&account.label, &group_id).await?;
            Ok(CommandOutput {
                plain: group_members_plain(&members)?,
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": hex::encode(group_id.as_slice()),
                    "members": group_members_json(members)?,
                }),
            })
        }
        GroupCommand::Invite {
            group,
            members,
            admins,
        } => {
            let group_id = GroupId::new(hex::decode(group)?);
            // Initial admins ride the same invite commit, so an admin that is
            // not an invitee is a caller mistake to reject before publishing
            // rather than a follow-up promotion to emulate.
            let initial_admins = initial_admin_ids(&members, &admins)?;
            let result = runtime
                .invite_members_with_initial_admins(
                    &account.label,
                    &group_id,
                    &members,
                    &initial_admins,
                    marmot_app::MemberResolutionPolicy::Partial,
                )
                .await?;
            let summary = result.operation.as_ref();
            let selected_admins = if initial_admins.is_empty() {
                Vec::new()
            } else {
                let selected_accounts = result
                    .member_outcomes
                    .iter()
                    .filter(|outcome| {
                        outcome.status == marmot_app::MemberResolutionStatus::Selected
                    })
                    .map(|outcome| outcome.account_id_hex.as_str())
                    .collect::<HashSet<_>>();
                initial_admins
                    .iter()
                    .filter(|admin| selected_accounts.contains(admin.as_str()))
                    .collect::<Vec<_>>()
            };
            Ok(CommandOutput {
                plain: format!(
                    "invite operation={} published={}; member outcomes: {}",
                    summary.is_some(),
                    summary.map(|summary| summary.published).unwrap_or(0),
                    serde_json::to_string(&result.member_outcomes)?
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": hex::encode(group_id.as_slice()),
                    "members": members,
                    "initial_admins": selected_admins,
                    "requested_initial_admins": initial_admins,
                    "published": summary.map(|summary| summary.published),
                    "message_ids": summary.map(|summary| &summary.message_ids),
                    "maintenance_disposition": summary.map(|summary| &summary.maintenance_disposition),
                    "summary": summary,
                    "member_outcomes": result.member_outcomes,
                }),
            })
        }
        GroupCommand::Remove { group, members } => {
            let group_id = GroupId::new(hex::decode(group)?);
            let summary = runtime
                .remove_members(&account.label, &group_id, &members)
                .await?;
            Ok(CommandOutput {
                plain: format!(
                    "removed {} member(s) published={}",
                    members.len(),
                    summary.published
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": hex::encode(group_id.as_slice()),
                    "members": members,
                    "published": summary.published,
                    "message_ids": summary.message_ids,
                    "maintenance_disposition": summary.maintenance_disposition,
                }),
            })
        }
        GroupCommand::Update {
            group,
            name,
            description,
        } => {
            let group_id = GroupId::new(hex::decode(group)?);
            let summary = runtime
                .update_group_profile(&account.label, &group_id, name, description)
                .await?;
            let group_id_hex = hex::encode(group_id.as_slice());
            let group = require_group(app, &account.label, &group_id_hex)?;
            Ok(CommandOutput {
                plain: format!(
                    "updated group {group_id_hex} published={}",
                    summary.published
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group": group_json(group),
                    "published": summary.published,
                    "message_ids": summary.message_ids,
                    "maintenance_disposition": summary.maintenance_disposition,
                }),
            })
        }
        GroupCommand::SetAvatarUrl {
            group,
            url,
            dim,
            thumbhash,
            clear,
        } => {
            let group_id = GroupId::new(hex::decode(group)?);
            // clap guarantees exactly one of `--url` / `--clear` is present, and
            // that `--dim` / `--thumbhash` only accompany `--url`. An explicit
            // empty `--url ""` is a malformed URL, not a clear — surface it as the
            // typed `invalid_group_avatar_url` error rather than silently clearing.
            // Validation/normalization (https-only, length bound, reject
            // localhost/private hosts) is enforced in the codec; the CLI passes
            // the URL through.
            let url = if clear {
                None
            } else {
                match url {
                    Some(url) if url.is_empty() => {
                        return Err(AppError::InvalidGroupAvatarUrl(
                            "group avatar URL must not be empty".to_owned(),
                        )
                        .into());
                    }
                    other => other,
                }
            };
            let summary = runtime
                .update_group_avatar_url(&account.label, &group_id, url, dim, thumbhash)
                .await?;
            let group_id_hex = hex::encode(group_id.as_slice());
            let group = require_group(app, &account.label, &group_id_hex)?;
            let action = if group.avatar_url.present {
                "set"
            } else {
                "cleared"
            };
            Ok(CommandOutput {
                plain: format!(
                    "{action} avatar-url for group {group_id_hex} published={}",
                    summary.published
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group": group_json(group),
                    "published": summary.published,
                    "message_ids": summary.message_ids,
                    "maintenance_disposition": summary.maintenance_disposition,
                }),
            })
        }
    }
}

pub(crate) async fn groups_command(
    ctx: &CommandContext<'_>,
    command: GroupsCommand,
    accepted: AcceptedGroupChangeRisks,
) -> Result<CommandOutput, WnError> {
    retry_accepting_risks(
        ctx.account_home,
        ctx.runtime,
        ctx.account_flag.clone(),
        accepted,
        || groups_command_once(ctx, command.clone()),
    )
    .await
}

async fn groups_command_once(
    ctx: &CommandContext<'_>,
    command: GroupsCommand,
) -> Result<CommandOutput, WnError> {
    let CommandContext { app, runtime, .. } = *ctx;
    let legacy = |command| group_command_once(ctx, command);
    let admin = |group_id, action| group_admin_policy_output(ctx, group_id, action);
    match command {
        GroupsCommand::List => {
            let account = ctx.account()?;
            ensure_signing_capable(&account)?;
            app.status(&account.label)?;
            let groups = app.visible_groups(&account.label)?;
            Ok(CommandOutput {
                plain: group_list_plain(&groups),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "groups": groups.into_iter().map(group_json).collect::<Vec<_>>(),
                }),
            })
        }
        GroupsCommand::Create {
            name,
            members,
            description,
            retention,
            image,
            image_media_type,
        } => {
            if retention.is_none() && image.is_none() {
                return legacy(GroupCommand::Create {
                    name,
                    members,
                    description,
                })
                .await;
            }
            // Founding retention and a founding image are part of the create
            // commit itself (`create_group_with_options`), never a second
            // post-create component update.
            let disappearing_message_secs = retention
                .as_deref()
                .map(parse_retention_duration)
                .transpose()?
                .unwrap_or(0);
            let initial_image = image
                .as_deref()
                .map(|path| read_group_image_file(Path::new(path), image_media_type))
                .transpose()?
                .map(|(plaintext, media_type)| AppInitialGroupImage {
                    plaintext,
                    media_type,
                    source_url: None,
                    dim: None,
                    thumbhash: None,
                });
            let account = ctx.signing_account().await?;
            let group_id = runtime
                .create_group_with_options(
                    &account.label,
                    &name,
                    &members,
                    AppCreateGroupOptions {
                        description: description.unwrap_or_default(),
                        initial_image,
                        disappearing_message_secs,
                        relays: None,
                        ..Default::default()
                    },
                )
                .await?;
            created_group_output(app, runtime, &account, &group_id).await
        }
        GroupsCommand::Show { group_id } => {
            let account = ctx.account()?;
            ensure_signing_ready(runtime, &account).await?;
            let group_id = GroupId::new(hex::decode(group_id)?);
            let group_id_hex = hex::encode(group_id.as_slice());
            let mls = runtime
                .group_mls_state(&account.label, &group_id)
                .await
                .map(group_mls_state_json)?;
            group_show_output(app, account, group_id_hex, Some(mls))
        }
        GroupsCommand::AddMembers {
            group_id,
            members,
            admins,
        } => {
            legacy(GroupCommand::Invite {
                group: group_id,
                members,
                admins,
            })
            .await
        }
        GroupsCommand::RemoveMembers { group_id, members } => {
            legacy(GroupCommand::Remove {
                group: group_id,
                members,
            })
            .await
        }
        GroupsCommand::Members { group_id } => {
            legacy(GroupCommand::Members { group: group_id }).await
        }
        GroupsCommand::Admins { group_id } => {
            let account = ctx.account()?;
            ensure_signing_capable(&account)?;
            app.status(&account.label)?;
            let group_id = normalize_group_id_hex(&group_id)?;
            let group = require_group(app, &account.label, &group_id)?;
            let admins = group
                .admin_policy
                .admins
                .iter()
                .map(|admin| {
                    Ok(json!({
                        "admin_id": admin,
                        "npub": npub_for_account_id(admin)?,
                    }))
                })
                .collect::<Result<Vec<_>, WnError>>()?;
            Ok(CommandOutput {
                plain: if admins.is_empty() {
                    "no admins".to_owned()
                } else {
                    admins
                        .iter()
                        .filter_map(|admin| admin.get("npub").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join("\n")
                },
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": group_id,
                    "admins": admins,
                }),
            })
        }
        GroupsCommand::Relays { group_id } => {
            let account = ctx.account()?;
            ensure_signing_capable(&account)?;
            app.status(&account.label)?;
            let group_id = normalize_group_id_hex(&group_id)?;
            let group = require_group(app, &account.label, &group_id)?;
            let relays = group.nostr_routing.relays;
            let plain: Vec<_> = relays
                .iter()
                .map(|relay| terminal_safe_text(relay))
                .collect();
            Ok(CommandOutput {
                plain: plain.join("\n"),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": group_id,
                    "relays": relays,
                }),
            })
        }
        GroupsCommand::Leave { group_id } => {
            let account = ctx.signing_account().await?;
            let group_id = GroupId::new(hex::decode(group_id)?);
            let summary = runtime.leave_group(&account.label, &group_id).await?;
            Ok(CommandOutput {
                plain: format!(
                    "left group {} published={}",
                    hex::encode(group_id.as_slice()),
                    summary.published
                ),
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
        GroupsCommand::Rename { group_id, name } => {
            legacy(GroupCommand::Update {
                group: group_id,
                name: Some(name),
                description: None,
            })
            .await
        }
        GroupsCommand::SetAvatarUrl {
            group_id,
            url,
            dim,
            thumbhash,
            clear,
        } => {
            legacy(GroupCommand::SetAvatarUrl {
                group: group_id,
                url,
                dim,
                thumbhash,
                clear,
            })
            .await
        }
        GroupsCommand::Invites => {
            let account = ctx.account()?;
            ensure_signing_capable(&account)?;
            app.status(&account.label)?;
            let invites = app
                .groups(&account.label)?
                .into_iter()
                .filter(|group| group.pending_confirmation)
                .collect::<Vec<_>>();
            Ok(CommandOutput {
                plain: pending_invites_plain(&invites),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "invites": invites.into_iter().map(group_json).collect::<Vec<_>>(),
                }),
            })
        }
        GroupsCommand::Accept { group_id } => {
            let account = ctx.signing_account().await?;
            let group_id = GroupId::new(hex::decode(group_id)?);
            let group =
                accept_group_invite_retrying_busy(runtime, &account.label, &group_id).await?;
            let group_id_hex = hex::encode(group_id.as_slice());
            Ok(CommandOutput {
                plain: format!("accepted invite {group_id_hex}"),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group": group_json(group),
                    "accepted": true,
                }),
            })
        }
        GroupsCommand::Decline { group_id } => {
            let account = ctx.signing_account().await?;
            let group_id = GroupId::new(hex::decode(group_id)?);
            let declined = runtime
                .decline_group_invite(&account.label, &group_id)
                .await?;
            let group_id_hex = hex::encode(group_id.as_slice());
            Ok(CommandOutput {
                plain: format!(
                    "declined invite {group_id_hex} published={}",
                    declined.summary.published
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group": group_json(declined.group),
                    "declined": true,
                    "published": declined.summary.published,
                    "message_ids": declined.summary.message_ids,
                }),
            })
        }
        GroupsCommand::Promote { group_id, pubkey } => {
            admin(group_id, GroupAdminAction::Promote(pubkey)).await
        }
        GroupsCommand::Demote { group_id, pubkey } => {
            admin(group_id, GroupAdminAction::Demote(pubkey)).await
        }
        GroupsCommand::SelfDemote { group_id } => {
            admin(group_id, GroupAdminAction::SelfDemote).await
        }
        GroupsCommand::MaintenanceStatus { group_id } => {
            let account = ctx.signing_account().await?;
            let group_id = GroupId::new(hex::decode(group_id)?);
            let status = runtime
                .maintenance_status(&account.label, &group_id)
                .await?;
            let active = status
                .obligations
                .iter()
                .filter(|obligation| {
                    !matches!(
                        obligation.phase,
                        cgka_traits::MaintenancePhase::Complete
                            | cgka_traits::MaintenancePhase::Failed
                    )
                })
                .count();
            Ok(CommandOutput {
                plain: format!(
                    "maintenance group={} active={} paused={}",
                    hex::encode(group_id.as_slice()),
                    active,
                    status.paused
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": hex::encode(group_id.as_slice()),
                    "maintenance": status,
                }),
            })
        }
        GroupsCommand::ScheduleSelfUpdate { group_id } => {
            let account = ctx.signing_account().await?;
            let group_id = GroupId::new(hex::decode(group_id)?);
            let obligation_id = runtime
                .schedule_manual_self_update(&account.label, &group_id)
                .await?;
            Ok(CommandOutput {
                plain: format!(
                    "scheduled self-update for group {}",
                    hex::encode(group_id.as_slice())
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": hex::encode(group_id.as_slice()),
                    "obligation_id": obligation_id,
                    "scheduled": true,
                }),
            })
        }
        GroupsCommand::MaintenancePolicy { set } => {
            let account = ctx.signing_account().await?;
            if let Some(setting) = set {
                let policy = match setting {
                    MaintenancePolicySetting::Enabled => {
                        PeriodicMaintenancePolicy::EnabledForNewGroups
                    }
                    MaintenancePolicySetting::Disabled => PeriodicMaintenancePolicy::Disabled,
                };
                runtime
                    .set_periodic_maintenance_policy(&account.label, policy)
                    .await?;
            }
            let policy = runtime.periodic_maintenance_policy(&account.label).await?;
            let policy_name = match policy {
                PeriodicMaintenancePolicy::EnabledForNewGroups => "enabled_for_new_groups",
                PeriodicMaintenancePolicy::Disabled => "disabled",
            };
            Ok(CommandOutput {
                plain: policy_name.to_owned(),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "periodic_maintenance_policy": policy,
                }),
            })
        }
        GroupsCommand::PauseMaintenance | GroupsCommand::ResumeMaintenance => {
            let account = ctx.signing_account().await?;
            let paused = matches!(command, GroupsCommand::PauseMaintenance);
            if paused {
                runtime.pause_maintenance(&account.label).await?;
            } else {
                runtime.resume_maintenance(&account.label).await?;
            }
            Ok(CommandOutput {
                plain: if paused {
                    "maintenance paused"
                } else {
                    "maintenance resumed"
                }
                .to_owned(),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "paused": paused,
                }),
            })
        }
        GroupsCommand::RunMaintenance => {
            let account = ctx.signing_account().await?;
            let summary = runtime.run_due_maintenance(&account.label).await?;
            Ok(CommandOutput {
                plain: format!("maintenance published={}", summary.published),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "published": summary.published,
                    "message_ids": summary.message_ids,
                    "deferred": summary.deferred,
                    "ambiguous_exposure": summary.ambiguous_exposure,
                    "failures": summary.failures,
                }),
            })
        }
        GroupsCommand::Update {
            group_id,
            name,
            description,
        } => {
            legacy(GroupCommand::Update {
                group: group_id,
                name,
                description,
            })
            .await
        }
        GroupsCommand::Retention { group_id, set } => {
            let account = ctx.account()?;
            if set.is_some() {
                ensure_signing_ready(runtime, &account).await?;
            } else {
                ensure_signing_capable(&account)?;
            }
            app.status(&account.label)?;
            let group_id = GroupId::new(hex::decode(group_id)?);
            let group_id_hex = hex::encode(group_id.as_slice());
            let summary = match set.as_deref() {
                Some(duration) => {
                    let disappearing_message_secs = parse_retention_duration(duration)?;
                    Some(
                        runtime
                            .update_message_retention(
                                &account.label,
                                &group_id,
                                disappearing_message_secs,
                            )
                            .await?,
                    )
                }
                None => None,
            };
            let group = require_group(app, &account.label, &group_id_hex)?;
            let secs = group.message_retention.disappearing_message_secs;
            let mut json = json!({
                "account_id": account.account_id_hex,
                "npub": npub_for_account_id(&account.account_id_hex)?,
                "group_id": group_id_hex,
                "disappearing_message_secs": secs,
                "enabled": secs != 0,
                "message_retention": group.message_retention,
            });
            let plain = match summary {
                Some(summary) => {
                    insert_send_summary(&mut json, &summary);
                    format!(
                        "retention group={group_id_hex} disappearing_message_secs={secs} published={}",
                        summary.published
                    )
                }
                None => format!("retention group={group_id_hex} disappearing_message_secs={secs}"),
            };
            Ok(CommandOutput { plain, json })
        }
        GroupsCommand::EnableDisbanding { group_id } => {
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let summary = runtime
                .enable_group_disbanding(&account.label, &group_id)
                .await?;
            let mls = runtime.group_mls_state(&account.label, &group_id).await?;
            let mut json = json!({
                "account_id": account.account_id_hex,
                "npub": npub_for_account_id(&account.account_id_hex)?,
                "group_id": group_id_hex,
                "disbanding_enabled": mls.disbanding_enabled,
                "lifecycle_state": mls.lifecycle_state,
                "disbanding_blockers": mls.disbanding_blockers,
            });
            insert_send_summary(&mut json, &summary);
            Ok(CommandOutput {
                plain: format!(
                    "disbanding enabled={} for group {group_id_hex} published={}",
                    mls.disbanding_enabled, summary.published
                ),
                json,
            })
        }
        GroupsCommand::Disband { group_id, confirm } => {
            if !confirm {
                return Err(WnError::ConfirmationRequired {
                    command: "groups disband",
                    flag: "--confirm",
                    reason: "disbanding a group is irreversible for every member",
                });
            }
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let request = runtime.disband_group(&account.label, &group_id).await?;
            // A returned request is durable local intent, not proof that the
            // terminal commit published or that any member observed the end.
            let (group, mls) = group_record_and_mls(app, runtime, &account, &group_id_hex).await?;
            let mut json = disband_status_json(&group, mls.as_ref());
            json["disband_request"] = json!(request);
            json["state"] = json!(disband_state(&group, mls.as_ref(), Some(&request)));
            insert_account_fields(&mut json, &account)?;
            Ok(CommandOutput {
                plain: format!(
                    "disband requested for group {group_id_hex} state={}",
                    json["state"].as_str().unwrap_or("pending")
                ),
                json,
            })
        }
        GroupsCommand::DisbandStatus { group_id } => {
            let account = ctx.signing_account().await?;
            let group_id_hex = normalize_group_id_hex(&group_id)?;
            let (group, mls) = group_record_and_mls(app, runtime, &account, &group_id_hex).await?;
            let mut json = disband_status_json(&group, mls.as_ref());
            insert_account_fields(&mut json, &account)?;
            // The JSON already combines the durable record with the MLS read;
            // the plain line must describe the same combined state.
            Ok(CommandOutput {
                plain: format!(
                    "disband group={group_id_hex} state={} disbanding={} disbanded={}",
                    json["state"].as_str().unwrap_or("unknown"),
                    json["disbanding"].as_bool().unwrap_or(false),
                    json["disbanded"].as_bool().unwrap_or(false)
                ),
                json,
            })
        }
        GroupsCommand::AcknowledgeDisbandFailure { group_id } => {
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let acknowledged = runtime
                .acknowledge_disband_failure(&account.label, &group_id)
                .await?;
            Ok(CommandOutput {
                plain: format!(
                    "acknowledged disband failure={acknowledged} for group {group_id_hex}"
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": group_id_hex,
                    "acknowledged": acknowledged,
                }),
            })
        }
        GroupsCommand::Management { group_id } => {
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let group = require_group(app, &account.label, &group_id_hex)?;
            let members = runtime.group_members(&account.label, &group_id).await?;
            let mls = runtime.group_mls_state(&account.label, &group_id).await?;
            let mut json = group_management_json(
                &account.account_id_hex,
                &group,
                &members,
                &mls,
                app.admin_leave_steps_down(),
            );
            insert_account_fields(&mut json, &account)?;
            Ok(CommandOutput {
                plain: format!(
                    "management group={group_id_hex} admin={} can_invite={} can_leave={} can_disband={}",
                    json["is_self_admin"],
                    json["can_invite"],
                    json["can_leave"],
                    json["can_disband"]
                ),
                json,
            })
        }
        GroupsCommand::CommitDelivery { group_id } => {
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let delivery = runtime
                .group_commit_delivery(&account.label, &group_id)
                .await?;
            let mut json = json!({
                "group_id": group_id_hex,
                "delivered": delivery.is_none(),
                "commit_delivery": delivery,
            });
            insert_account_fields(&mut json, &account)?;
            Ok(CommandOutput {
                plain: match &delivery {
                    None => format!("commit-delivery group={group_id_hex} delivered=true"),
                    Some(delivery) => format!(
                        "commit-delivery group={group_id_hex} delivered=false owed_relays={} refused_relays={} relay_count={} since={}",
                        delivery.owed_relay_urls.len(),
                        delivery.refused_relays.len(),
                        delivery.relay_count,
                        delivery.since
                    ),
                },
                json,
            })
        }
        GroupsCommand::PendingCommit { group_id } => {
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let pending = runtime
                .group_pending_commit(&account.label, &group_id)
                .await?;
            let mut json = json!({
                "group_id": group_id_hex,
                "pending": pending.is_some(),
                "pending_commit": pending,
            });
            insert_account_fields(&mut json, &account)?;
            Ok(CommandOutput {
                plain: match &pending {
                    None => format!("pending-commit group={group_id_hex} pending=false"),
                    Some(pending) => format!(
                        "pending-commit group={group_id_hex} pending=true commit={} kind={} state={} unconfirmed_relays={} owed_relays={} refused_relays={} relay_count={}",
                        pending.commit_id_hex,
                        pending.intent_kind.as_deref().unwrap_or("automatic"),
                        match pending.state {
                            marmot_app::GroupPendingCommitState::Sending => "sending",
                            marmot_app::GroupPendingCommitState::Stuck => "stuck",
                        },
                        pending.unconfirmed_relay_urls.len(),
                        pending.owed_relay_urls.len(),
                        pending.refused_relays.len(),
                        pending.relay_count
                    ),
                },
                json,
            })
        }
        GroupsCommand::ChangesNotDelivered { group_id } => {
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let changes = runtime
                .group_changes_not_delivered(&account.label, &group_id)
                .await?;
            let mut json = json!({
                "group_id": group_id_hex,
                "changes_not_delivered": changes,
            });
            insert_account_fields(&mut json, &account)?;
            Ok(CommandOutput {
                plain: if changes.is_empty() {
                    format!("changes-not-delivered group={group_id_hex} count=0")
                } else {
                    changes
                        .iter()
                        .map(|change| {
                            format!(
                                "change-not-delivered group={group_id_hex} commit={} kind={} reason={} at={}",
                                change.commit_id_hex, change.intent_kind, change.reason, change.at
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                },
                json,
            })
        }
        GroupsCommand::AcknowledgeChangeNotDelivered {
            group_id,
            commit_id,
        } => {
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let acknowledged = runtime
                .acknowledge_change_not_delivered(&account.label, &group_id, &commit_id)
                .await?;
            let mut json = json!({
                "group_id": group_id_hex,
                "commit_id": commit_id,
                "acknowledged": acknowledged,
            });
            insert_account_fields(&mut json, &account)?;
            Ok(CommandOutput {
                plain: format!(
                    "acknowledged change not delivered={acknowledged} for group {group_id_hex}"
                ),
                json,
            })
        }
        GroupsCommand::RecoveryStatus { group_id } => {
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let status = runtime
                .group_recovery_status(&account.label, &group_id)
                .await?;
            let mut json = json!(status);
            json["group_id"] = json!(group_id_hex);
            insert_account_fields(&mut json, &account)?;
            Ok(CommandOutput {
                plain: format_recovery_status_plain(&group_id_hex, &status),
                json,
            })
        }
        GroupsCommand::ResyncFromDevice { group_id } => {
            if matches!(ctx.host, RuntimeHost::OneShot) {
                return Err(WnError::GroupResyncRequiresDaemon {
                    command: "groups resync-from-device",
                });
            }
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let status = runtime
                .request_sibling_chat_resync(&account.label, &group_id)
                .await?;
            let mut json = json!(status);
            json["group_id"] = json!(group_id_hex);
            insert_account_fields(&mut json, &account)?;
            Ok(CommandOutput {
                plain: format_recovery_status_plain(&group_id_hex, &status),
                json,
            })
        }
        GroupsCommand::ConfirmResync { group_id, confirm } => {
            if !confirm {
                return Err(WnError::ConfirmationRequired {
                    command: "groups confirm-resync",
                    flag: "--confirm",
                    reason: "authorizing a sibling resync grant lets a linked device replace this device's leaf for the group",
                });
            }
            if matches!(ctx.host, RuntimeHost::OneShot) {
                return Err(WnError::GroupResyncRequiresDaemon {
                    command: "groups confirm-resync",
                });
            }
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let status = runtime
                .confirm_sibling_chat_resync(&account.label, &group_id)
                .await?;
            let mut json = json!(status);
            json["group_id"] = json!(group_id_hex);
            insert_account_fields(&mut json, &account)?;
            Ok(CommandOutput {
                plain: format_recovery_status_plain(&group_id_hex, &status),
                json,
            })
        }
        GroupsCommand::CancelResync { group_id } => {
            if matches!(ctx.host, RuntimeHost::OneShot) {
                return Err(WnError::GroupResyncRequiresDaemon {
                    command: "groups cancel-resync",
                });
            }
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let status = runtime
                .cancel_sibling_chat_resync(&account.label, &group_id)
                .await?;
            let mut json = json!(status);
            json["group_id"] = json!(group_id_hex);
            insert_account_fields(&mut json, &account)?;
            Ok(CommandOutput {
                plain: format_recovery_status_plain(&group_id_hex, &status),
                json,
            })
        }
        GroupsCommand::ConfirmRejoin {
            welcome_id,
            local_state_token,
            confirm,
        } => {
            if !confirm {
                return Err(WnError::ConfirmationRequired {
                    command: "groups confirm-rejoin",
                    flag: "--confirm",
                    reason: "rejoining discards the current local copy of the group",
                });
            }
            let welcome_id_hex = normalize_welcome_id_hex(&welcome_id)?;
            let token = parse_rejoin_token(&local_state_token)?;
            let account = ctx.signing_account().await?;
            let status = runtime
                .confirm_group_rejoin(
                    &account.label,
                    &MessageId::new(hex::decode(&welcome_id_hex)?),
                    &token,
                )
                .await?;
            let mut json = json!(status);
            json["welcome_id"] = json!(welcome_id_hex);
            json["confirmed"] = json!(true);
            insert_account_fields(&mut json, &account)?;
            Ok(CommandOutput {
                plain: format!("confirmed rejoin {welcome_id_hex}"),
                json,
            })
        }
        GroupsCommand::DeclineRejoin { welcome_id } => {
            let welcome_id_hex = normalize_welcome_id_hex(&welcome_id)?;
            let account = ctx.signing_account().await?;
            runtime
                .decline_group_rejoin(
                    &account.label,
                    &MessageId::new(hex::decode(&welcome_id_hex)?),
                )
                .await?;
            Ok(CommandOutput {
                plain: format!("declined rejoin {welcome_id_hex}"),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "welcome_id": welcome_id_hex,
                    "declined": true,
                }),
            })
        }
        GroupsCommand::Quarantined => {
            let account = ctx.signing_account().await?;
            let quarantined = runtime.quarantined_groups(&account.label).await?;
            Ok(CommandOutput {
                plain: if quarantined.is_empty() {
                    "no quarantined groups".to_owned()
                } else {
                    quarantined
                        .iter()
                        .map(|group| {
                            format!(
                                "{} {}",
                                terminal_safe_text(&group.group_id_hex),
                                json!(group.reason).as_str().unwrap_or("unknown")
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                },
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "quarantined": quarantined,
                }),
            })
        }
        GroupsCommand::RetryHydrate { group_id } => {
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let recovered = runtime
                .retry_hydrate_quarantined_group(&account.label, &group_id)
                .await?;
            Ok(CommandOutput {
                plain: format!("retry-hydrate group={group_id_hex} recovered={recovered}"),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": group_id_hex,
                    "recovered": recovered,
                }),
            })
        }
        GroupsCommand::DeleteLocal { group_id, confirm } => {
            if !confirm {
                return Err(WnError::ConfirmationRequired {
                    command: "groups delete-local",
                    flag: "--confirm",
                    reason: "deletes this group's local messages and projection without leaving",
                });
            }
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let deleted = runtime
                .delete_group_local(&account.label, &group_id)
                .await?;
            Ok(CommandOutput {
                plain: format!("deleted local data for group {group_id_hex} deleted={deleted}"),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": group_id_hex,
                    "deleted": deleted,
                }),
            })
        }
        GroupsCommand::SetImage {
            group_id,
            file_path,
            media_type,
        } => {
            let (plaintext, media_type) = read_group_image_file(Path::new(&file_path), media_type)?;
            group_image_update_output(ctx, &group_id, plaintext, media_type, "set").await
        }
        GroupsCommand::ClearImage { group_id } => {
            group_image_update_output(ctx, &group_id, Vec::new(), String::new(), "cleared").await
        }
        GroupsCommand::DownloadImage { group_id, output } => {
            let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
            let group = require_group(app, &account.label, &group_id_hex)?;
            if !group.image.present {
                return Err(WnError::GroupImageAbsent(group_id_hex));
            }
            let bytes = runtime
                .download_group_blossom_image(&account.label, &group_id)
                .await?;
            // `--output` is a file path, or an existing directory that receives
            // `group-image.<ext>`. The client resolves relative paths (and the
            // absent default) against the caller's directory before a `wnd`
            // forward, so the daemon never writes into its own directory.
            let default_name = format!(
                "group-image.{}",
                group_image_extension(group.image.media_type.as_deref())
            );
            let output_path = match output {
                Some(output) if Path::new(&output).is_dir() => {
                    Path::new(&output).join(default_name)
                }
                Some(output) => PathBuf::from(output),
                None => PathBuf::from(default_name),
            };
            write_private_output_file(&output_path, &bytes)?;
            Ok(CommandOutput {
                plain: terminal_safe_text(&output_path.display().to_string()),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": group_id_hex,
                    "image": group_image_summary_json(&group.image),
                    "output_path": output_path.display().to_string(),
                    "size_bytes": bytes.len(),
                }),
            })
        }
        GroupsCommand::PendingWelcomes => {
            let account = ctx.signing_account().await?;
            let pending = runtime.pending_welcome_deliveries(&account.label).await?;
            Ok(CommandOutput {
                plain: if pending.is_empty() {
                    "no pending welcome deliveries".to_owned()
                } else {
                    pending
                        .iter()
                        .map(|delivery| {
                            format!(
                                "group={} message={} recipient={}",
                                terminal_safe_text(&delivery.group_id_hex),
                                terminal_safe_text(&delivery.message_id_hex),
                                terminal_safe_text(&delivery.recipient_hex)
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                },
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "pending_welcome_deliveries": pending_welcome_deliveries_json(&pending)?,
                }),
            })
        }
        GroupsCommand::RedeliverWelcome { message_id } => {
            let message_id_hex = normalize_welcome_id_hex(&message_id)?;
            let account = ctx.signing_account().await?;
            let summary = runtime
                .redeliver_welcome(&account.label, &message_id_hex)
                .await?;
            let mut json = json!({
                "account_id": account.account_id_hex,
                "npub": npub_for_account_id(&account.account_id_hex)?,
                "message_id": message_id_hex,
            });
            insert_send_summary(&mut json, &summary);
            Ok(CommandOutput {
                plain: format!(
                    "redelivered welcome {message_id_hex} published={}",
                    summary.published
                ),
                json,
            })
        }
        GroupsCommand::SubscribeState { .. } => Err(WnError::MessagesSubscribeRequiresDaemon),
    }
}

fn require_group(app: &MarmotApp, label: &str, group_id: &str) -> Result<AppGroupRecord, AppError> {
    app.group(label, group_id)?
        .ok_or_else(|| AppError::UnknownGroup(group_id.to_owned()))
}

/// Shared create-group response for the legacy and option-carrying paths.
async fn created_group_output(
    app: &MarmotApp,
    runtime: &MarmotAppRuntime,
    account: &marmot_account::AccountSummary,
    result: &marmot_app::GroupMemberResult<GroupId>,
) -> Result<CommandOutput, WnError> {
    let Some(group_id) = result.operation.as_ref() else {
        return Ok(CommandOutput {
            plain: format!(
                "group not created; unavailable members: {}",
                serde_json::to_string(&result.member_outcomes)?
            ),
            json: json!({
                "account_id": account.account_id_hex,
                "npub": npub_for_account_id(&account.account_id_hex)?,
                "group_id": null,
                "member_outcomes": result.member_outcomes,
            }),
        });
    };
    let group_id_hex = hex::encode(group_id.as_slice());
    let group = require_group(app, &account.label, &group_id_hex)?;
    let members = runtime.group_members(&account.label, group_id).await?;
    let mut json = created_group_json(&account.account_id_hex, group, members)?;
    json["member_outcomes"] = serde_json::to_value(&result.member_outcomes)?;
    Ok(CommandOutput {
        plain: format!(
            "created group {group_id_hex}; member outcomes: {}",
            serde_json::to_string(&result.member_outcomes)?
        ),
        json,
    })
}

/// The `groups create` / `group create` response. A founding `--image` is the
/// path that populates the image component's capability keys, so the image is
/// reported through the same redacted summary as the image commands (mdk#1253).
pub(crate) fn created_group_json(
    account_id_hex: &str,
    group: AppGroupRecord,
    members: Vec<AppGroupMemberRecord>,
) -> Result<Value, WnError> {
    Ok(json!({
        "account_id": account_id_hex,
        "npub": npub_for_account_id(account_id_hex)?,
        "group_id": group.group_id_hex,
        "name": group.profile.name.clone(),
        "profile": group.profile,
        "image": group_image_summary_json(&group.image),
        "admin_policy": group.admin_policy,
        "message_retention": group.message_retention,
        "members": group_members_json(members)?,
    }))
}

/// Resolve `--admin` refs to hex ids and require each one to be an invitee.
fn initial_admin_ids(members: &[String], admins: &[String]) -> Result<Vec<String>, WnError> {
    let invitees = members
        .iter()
        .map(|member| parse_public_key(member))
        .collect::<Result<Vec<_>, _>>()?;
    let mut initial_admins = Vec::with_capacity(admins.len());
    for admin in admins {
        let admin_id = parse_public_key(admin)?;
        if !invitees.contains(&admin_id) {
            return Err(WnError::InitialAdminNotInvited(admin.clone()));
        }
        if !initial_admins.contains(&admin_id) {
            initial_admins.push(admin_id);
        }
    }
    Ok(initial_admins)
}

/// Parse a disappearing-message retention: `0`/`off` disable, a bare integer
/// is seconds, and `s`/`m`/`h`/`d`/`w` suffixes scale a positive integer.
pub(crate) fn parse_retention_duration(value: &str) -> Result<u64, WnError> {
    let invalid = || WnError::InvalidRetentionDuration(value.to_owned());
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(invalid());
    }
    if ["off", "disabled", "none", "never"]
        .iter()
        .any(|word| trimmed.eq_ignore_ascii_case(word))
    {
        return Ok(0);
    }
    if let Ok(seconds) = trimmed.parse::<u64>() {
        return Ok(seconds);
    }
    let Some((number, unit)) = trimmed.split_at_checked(trimmed.len().saturating_sub(1)) else {
        return Err(invalid());
    };
    let amount = number.parse::<u64>().map_err(|_| invalid())?;
    let unit_seconds = match unit {
        "s" | "S" => 1,
        "m" | "M" => 60,
        "h" | "H" => 60 * 60,
        "d" | "D" => 24 * 60 * 60,
        "w" | "W" => 7 * 24 * 60 * 60,
        _ => return Err(invalid()),
    };
    amount.checked_mul(unit_seconds).ok_or_else(invalid)
}

fn normalize_welcome_id_hex(value: &str) -> Result<String, WnError> {
    let bytes = hex::decode(value.trim()).map_err(|_| WnError::InvalidWelcomeId)?;
    if bytes.is_empty() {
        return Err(WnError::InvalidWelcomeId);
    }
    Ok(hex::encode(bytes))
}

/// The rejoin token is the exact 32-byte `local_state_token` from a reviewed
/// `recovery-status` snapshot; consent is bound to that branch, never implied
/// by ordinary invite acceptance.
fn parse_rejoin_token(value: &str) -> Result<Vec<u8>, WnError> {
    let bytes = hex::decode(value.trim()).map_err(|_| WnError::InvalidRejoinToken)?;
    if bytes.len() != 32 {
        return Err(WnError::InvalidRejoinToken);
    }
    Ok(bytes)
}

fn sibling_recovery_state_label(state: SiblingChatRecoveryState) -> &'static str {
    match state {
        SiblingChatRecoveryState::Probing => "probing",
        SiblingChatRecoveryState::AwaitingGrantConfirmation => "awaiting_grant_confirmation",
        SiblingChatRecoveryState::Granted => "granted",
        SiblingChatRecoveryState::AwaitingConfirmation => "awaiting_confirmation",
        SiblingChatRecoveryState::Healed => "healed",
        SiblingChatRecoveryState::AlreadyConverged => "already_converged",
        SiblingChatRecoveryState::RequiresAdminResync => "requires_admin_resync",
        SiblingChatRecoveryState::NoHealthySibling => "no_healthy_sibling",
        SiblingChatRecoveryState::FallbackNip59 => "fallback_nip59",
        SiblingChatRecoveryState::Cancelled => "cancelled",
        SiblingChatRecoveryState::Failed => "failed",
    }
}

fn sibling_recovery_trigger_label(trigger: SiblingChatRecoveryTrigger) -> &'static str {
    match trigger {
        SiblingChatRecoveryTrigger::Manual => "manual",
        SiblingChatRecoveryTrigger::Unrecoverable => "unrecoverable",
        SiblingChatRecoveryTrigger::Automatic => "automatic",
    }
}

fn format_recovery_status_plain(group_id_hex: &str, status: &GroupRecoveryStatus) -> String {
    let safe_group_id = terminal_safe_text(group_id_hex);
    let mut lines = vec![format!(
        "recovery group={safe_group_id} automatic_recovery_failed={} pending_reinvites={} failed_reinvites={} rejoin_invitations={}",
        status.automatic_recovery_failed,
        status.pending_reinvites,
        status.failed_reinvites,
        status.rejoin_invitations.len()
    )];
    if let Some(sibling) = &status.sibling_recovery {
        lines.push(format!(
            "sibling_recovery state={} trigger={} started_at={} updated_at={} confirmed_missing_own_messages={} delivery_unverified={} requires_admin_resync={}",
            sibling_recovery_state_label(sibling.state),
            sibling_recovery_trigger_label(sibling.trigger),
            sibling.started_at,
            sibling.updated_at,
            sibling.confirmed_missing_own_message_ids.len(),
            sibling.delivery_unverified,
            sibling.requires_admin_resync,
        ));
        match sibling.state {
            SiblingChatRecoveryState::AwaitingGrantConfirmation => {
                lines.push(format!(
                    "next_action=pre_grant_confirmation confirm with `wn groups confirm-resync {safe_group_id} --confirm` or cancel with `wn groups cancel-resync {safe_group_id}`"
                ));
            }
            SiblingChatRecoveryState::AwaitingConfirmation => {
                lines.push(
                    "next_action=post_grant_welcome_confirmation confirm an offer from rejoin_invitations with `wn groups confirm-rejoin <welcome_id> --local-state-token <hex> --confirm` or decline with `wn groups decline-rejoin <welcome_id>`".to_owned(),
                );
            }
            _ => {}
        }
        if sibling.delivery_unverified {
            lines.push(
                "notice=delivery_unverified local own messages on the probed epoch have unverified delivery on the canonical branch".to_owned(),
            );
        }
        if !sibling.confirmed_missing_own_message_ids.is_empty() {
            let safe_ids: Vec<String> = sibling
                .confirmed_missing_own_message_ids
                .iter()
                .map(|id| terminal_safe_text(id))
                .collect();
            lines.push(format!(
                "confirmed_missing_own_message_ids={}",
                safe_ids.join(",")
            ));
        }
    }
    lines.join("\n")
}

fn read_group_image_file(
    path: &Path,
    media_type: Option<String>,
) -> Result<(Vec<u8>, String), WnError> {
    let plaintext = std::fs::read(path)?;
    if plaintext.is_empty() {
        return Err(WnError::EmptyGroupImage);
    }
    let media_type =
        media_type.unwrap_or_else(|| crate::commands::media::guess_media_type(path).to_owned());
    Ok((plaintext, media_type))
}

fn group_image_extension(media_type: Option<&str>) -> &'static str {
    match media_type {
        Some("image/png") => "png",
        Some("image/jpeg") => "jpg",
        Some("image/gif") => "gif",
        Some("image/webp") => "webp",
        _ => "bin",
    }
}

/// Redacted image projection for command output. The full component carries
/// the avatar decryption key, Blossom upload secret, and key-bearing
/// `data_hex`; these image commands only report presence, hash, and type
/// (mdk#1253).
pub(crate) fn group_image_summary_json(image: &AppGroupImageComponent) -> Value {
    json!({
        "component_id": image.component_id,
        "component": image.component,
        "present": image.present,
        "image_hash_hex": image.image_hash_hex,
        "media_type": image.media_type,
    })
}

async fn group_image_update_output(
    ctx: &CommandContext<'_>,
    group_id: &str,
    plaintext: Vec<u8>,
    media_type: String,
    action: &str,
) -> Result<CommandOutput, WnError> {
    let (account, group_id_hex, group_id) = ctx.signing_group(group_id).await?;
    let CommandContext { app, runtime, .. } = *ctx;
    let summary = runtime
        .update_group_image(&account.label, &group_id, plaintext, media_type)
        .await?;
    let group = require_group(app, &account.label, &group_id_hex)?;
    let mut json = json!({
        "account_id": account.account_id_hex,
        "npub": npub_for_account_id(&account.account_id_hex)?,
        "group_id": group_id_hex,
        "image": group_image_summary_json(&group.image),
    });
    insert_send_summary(&mut json, &summary);
    Ok(CommandOutput {
        plain: format!(
            "{action} group image for {group_id_hex} present={} published={}",
            group.image.present, summary.published
        ),
        json,
    })
}

fn insert_send_summary(value: &mut Value, summary: &SendSummary) {
    if let Some(object) = value.as_object_mut() {
        object.insert("published".to_owned(), json!(summary.published));
        object.insert("message_ids".to_owned(), json!(summary.message_ids));
        object.insert(
            "maintenance_disposition".to_owned(),
            json!(summary.maintenance_disposition),
        );
    }
}

fn insert_account_fields(
    value: &mut Value,
    account: &marmot_account::AccountSummary,
) -> Result<(), WnError> {
    if let Some(object) = value.as_object_mut() {
        object.insert("account_id".to_owned(), json!(account.account_id_hex));
        object.insert(
            "npub".to_owned(),
            json!(npub_for_account_id(&account.account_id_hex)?),
        );
    }
    Ok(())
}

/// Read the group record plus its MLS state. The MLS read is best-effort: a
/// terminal or quarantined group still has a durable record worth reporting.
async fn group_record_and_mls(
    app: &MarmotApp,
    runtime: &MarmotAppRuntime,
    account: &marmot_account::AccountSummary,
    group_id_hex: &str,
) -> Result<(AppGroupRecord, Option<AppGroupMlsState>), WnError> {
    let group = app
        .group(&account.label, group_id_hex)?
        .ok_or_else(|| AppError::UnknownGroup(group_id_hex.to_owned()))?;
    let group_id = GroupId::new(hex::decode(group_id_hex)?);
    let mls = runtime
        .group_mls_state(&account.label, &group_id)
        .await
        .ok();
    Ok((group, mls))
}

/// One word for scripts: `not_enabled`, `enabled`, `pending` (durable local
/// request awaiting its terminal commit), `converging` (an authenticated
/// inbound disband is settling), `failed` (acknowledge to clear), the
/// terminal `disbanded` or `reinitialized`, or `unknown` when nothing positive
/// was observed and the MLS state could not be read (a quarantined, terminal,
/// or removed copy). `not_enabled` is only ever asserted from a successful MLS
/// read.
fn disband_state(
    group: &AppGroupRecord,
    mls: Option<&AppGroupMlsState>,
    request: Option<&AppDisbandRequest>,
) -> &'static str {
    let lifecycle_disbanded =
        mls.is_some_and(|mls| matches!(mls.lifecycle_state, AppGroupLifecycleState::Disbanded));
    if group.disbanded || lifecycle_disbanded {
        return "disbanded";
    }
    let lifecycle_reinitialized =
        mls.is_some_and(|mls| matches!(mls.lifecycle_state, AppGroupLifecycleState::Reinitialized));
    if group.reinitialized || lifecycle_reinitialized {
        return "reinitialized";
    }
    let request = request
        .or(group.disband_request.as_ref())
        .or(mls.and_then(|mls| mls.disband_request.as_ref()));
    match request {
        Some(AppDisbandRequest::Failed { .. }) => "failed",
        Some(AppDisbandRequest::Pending { .. }) => "pending",
        None if group.disbanding || mls.is_some_and(|mls| mls.disbanding) => "converging",
        None if mls.is_some_and(|mls| mls.disbanding_enabled) => "enabled",
        None if mls.is_some() => "not_enabled",
        None => "unknown",
    }
}

fn disband_status_json(group: &AppGroupRecord, mls: Option<&AppGroupMlsState>) -> Value {
    let request = group
        .disband_request
        .clone()
        .or_else(|| mls.and_then(|mls| mls.disband_request.clone()));
    json!({
        "group_id": group.group_id_hex,
        "state": disband_state(group, mls, None),
        "lifecycle_state": mls.map(|mls| json!(mls.lifecycle_state)).unwrap_or(Value::Null),
        "disbanding_enabled": mls.map(|mls| mls.disbanding_enabled),
        "disbanding": group.disbanding || mls.is_some_and(|mls| mls.disbanding),
        "has_disbanding_blockers": mls.is_some_and(|mls| mls.has_disbanding_blockers),
        "own_account_blocks_disbanding": mls.is_some_and(|mls| mls.own_account_blocks_disbanding),
        "disbanding_blockers": mls.map(|mls| mls.disbanding_blockers.clone()).unwrap_or_default(),
        "disband_request": request,
        "disbanded": group.disbanded
            || mls.is_some_and(|mls| matches!(mls.lifecycle_state, AppGroupLifecycleState::Disbanded)),
        "reinitialized": group.reinitialized
            || mls.is_some_and(|mls| matches!(mls.lifecycle_state, AppGroupLifecycleState::Reinitialized)),
        "unrecoverable": group.unrecoverable || mls.is_some_and(|mls| mls.unrecoverable),
        "self_membership": crate::self_membership_json(group),
    })
}

/// What this account may do in the group, by the same core rules the native
/// bindings use. Commands still recheck live authority.
fn group_management_json(
    my_account_id_hex: &str,
    group: &AppGroupRecord,
    members: &[AppGroupMemberRecord],
    mls: &AppGroupMlsState,
    admin_leave_steps_down: bool,
) -> Value {
    let admins = &group.admin_policy.admins;
    let is_admin = |member_id_hex: &str| admins.iter().any(|admin| admin == member_id_hex);
    let admin_count = members
        .iter()
        .filter(|member| is_admin(&member.member_id_hex))
        .count();
    let authority = marmot_app::conversation_presentation::ConversationAuthority {
        is_member: members
            .iter()
            .any(|member| member.member_id_hex == my_account_id_hex),
        self_membership: group.self_membership,
        is_admin: is_admin(my_account_id_hex),
        admin_count,
        pending_confirmation: group.pending_confirmation,
        leave_request_pending: group.leave_requested_at_ms.is_some(),
        leave_blocked: group.leave_blocked,
        lifecycle: mls.lifecycle_state,
        unrecoverable: group.unrecoverable || mls.unrecoverable,
        disbanding: mls.disbanding,
        disbanding_enabled: mls.disbanding_enabled,
        has_disbanding_blockers: mls.has_disbanding_blockers,
        admin_leave_steps_down,
    };
    let capabilities = authority.capabilities();
    let member_actions = members
        .iter()
        .map(|member| {
            let member_is_admin = is_admin(&member.member_id_hex);
            let is_self = member.member_id_hex == my_account_id_hex;
            let actions = authority.member_actions(is_self, member_is_admin);
            json!({
                "member_id": member.member_id_hex,
                "is_self": is_self,
                "is_admin": member_is_admin,
                "can_remove": actions.can_remove,
                "can_promote": actions.can_promote,
                "can_demote": actions.can_demote,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "group_id": group.group_id_hex,
        "my_account_id": my_account_id_hex,
        "is_self_admin": capabilities.is_self_admin,
        "is_last_admin": capabilities.is_last_admin,
        "can_invite": capabilities.can_invite,
        "can_leave": capabilities.can_leave,
        "requires_self_demote_before_leave": capabilities.requires_self_demote_before_leave,
        "leave_request_pending": authority.leave_request_pending,
        "leave_requested_at_ms": group.leave_requested_at_ms,
        "leave_blocked": group.leave_blocked,
        "lifecycle_state": mls.lifecycle_state,
        "disbanding_enabled": mls.disbanding_enabled,
        "disbanding": mls.disbanding,
        "can_enable_disbanding": capabilities.can_enable_disbanding,
        "can_disband": capabilities.can_disband,
        "has_disbanding_blockers": mls.has_disbanding_blockers,
        "own_account_blocks_disbanding": mls.own_account_blocks_disbanding,
        "disbanding_blockers": mls.disbanding_blockers,
        // The durable local record is the source of intent; the MLS view is the
        // fallback. Same order as `disband_status_json` so the two inspection
        // commands cannot disagree about one group.
        "disband_request": group.disband_request.clone().or_else(|| mls.disband_request.clone()),
        "member_actions": member_actions,
    })
}

fn pending_welcome_deliveries_json(
    pending: &[PendingWelcomeDelivery],
) -> Result<Vec<Value>, WnError> {
    pending
        .iter()
        .map(|delivery| {
            Ok(json!({
                "group_id": delivery.group_id_hex,
                "message_id": delivery.message_id_hex,
                "recipient": delivery.recipient_hex,
                "recipient_npub": npub_for_account_id(&delivery.recipient_hex)?,
                "recorded_at": delivery.recorded_at,
            }))
        })
        .collect()
}

enum GroupAdminAction {
    Promote(String),
    Demote(String),
    SelfDemote,
}

async fn group_admin_policy_output(
    ctx: &CommandContext<'_>,
    group_id: String,
    action: GroupAdminAction,
) -> Result<CommandOutput, WnError> {
    let (account, group_id_hex, group_id) = ctx.signing_group(&group_id).await?;
    let CommandContext { app, runtime, .. } = *ctx;
    let (verb, admin_id, summary) = match action {
        GroupAdminAction::Promote(pubkey) => {
            let admin_id = parse_public_key(&pubkey)?;
            let summary = runtime
                .promote_admin(&account.label, &group_id, &pubkey)
                .await?;
            ("promoted", admin_id, summary)
        }
        GroupAdminAction::Demote(pubkey) => {
            let admin_id = parse_public_key(&pubkey)?;
            let summary = runtime
                .demote_admin(&account.label, &group_id, &pubkey)
                .await?;
            ("demoted", admin_id, summary)
        }
        GroupAdminAction::SelfDemote => {
            let admin_id = account.account_id_hex.clone();
            let summary = runtime.self_demote_admin(&account.label, &group_id).await?;
            ("self-demoted", admin_id, summary)
        }
    };
    let group = require_group(app, &account.label, &group_id_hex)?;
    let admin_npub = npub_for_account_id(&admin_id)?;
    Ok(CommandOutput {
        plain: format!("{verb} admin {} published={}", admin_id, summary.published),
        json: json!({
            "account_id": account.account_id_hex,
            "npub": npub_for_account_id(&account.account_id_hex)?,
            "group_id": group_id_hex,
            "admin_id": admin_id,
            "admin_npub": admin_npub,
            "group": group_json(group),
            "published": summary.published,
            "message_ids": summary.message_ids,
            "maintenance_disposition": summary.maintenance_disposition,
        }),
    })
}

pub(crate) fn group_mls_state_json(state: AppGroupMlsState) -> Value {
    json!({
        "group_id": state.group_id_hex,
        "epoch": state.epoch,
        "member_count": state.member_count,
        "required_app_components": state.required_app_components,
        "protocol_profile": state.protocol_profile,
        "lifecycle_state": state.lifecycle_state,
        "unrecoverable": state.unrecoverable,
        "disbanding_enabled": state.disbanding_enabled,
        "disbanding": state.disbanding,
        "has_disbanding_blockers": state.has_disbanding_blockers,
        "own_account_blocks_disbanding": state.own_account_blocks_disbanding,
        "disbanding_blockers": state.disbanding_blockers,
        "disband_request": state.disband_request,
    })
}

fn group_members_plain(members: &[AppGroupMemberRecord]) -> Result<String, WnError> {
    if members.is_empty() {
        return Ok("no members".to_owned());
    }
    Ok(members
        .iter()
        .map(|member| npub_for_account_id(&member.member_id_hex))
        .collect::<Result<Vec<_>, _>>()?
        .join("\n"))
}

fn pending_invites_plain(invites: &[marmot_app::AppGroupRecord]) -> String {
    if invites.is_empty() {
        return "no pending invites".to_owned();
    }
    invites
        .iter()
        .map(|group| {
            let sanitized_name = terminal_safe_text(&group.profile.name);
            let name = if sanitized_name.trim().is_empty() {
                "unnamed".to_owned()
            } else {
                sanitized_name
            };
            let group_id = terminal_safe_text(&group.group_id_hex);
            match group.welcomer_account_id_hex.as_deref() {
                Some(welcomer) => {
                    format!(
                        "{} {} from {}",
                        group_id,
                        name,
                        terminal_safe_text(welcomer)
                    )
                }
                None => format!("{group_id} {name}"),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn group_members_json(members: Vec<AppGroupMemberRecord>) -> Result<Vec<Value>, WnError> {
    members
        .into_iter()
        .map(|member| {
            Ok(json!({
                "member_id": member.member_id_hex,
                "npub": npub_for_account_id(&member.member_id_hex)?,
                "local": member.local,
                "device_count": member.device_count,
            }))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::RuntimeHost;

    #[tokio::test(flavor = "current_thread")]
    async fn invite_acceptance_waits_for_the_invite_on_the_same_runtime() {
        use std::future::{Future, poll_fn};
        use std::task::Poll;

        let relay = nostr_sdk::local_relay::LocalRelay::builder()
            .max_event_size(2 * 1024 * 1024)
            .build();
        relay.run().await.unwrap();
        let url = relay.url().await.to_string();
        let alice_home = tempfile::tempdir().unwrap();
        let bob_home = tempfile::tempdir().unwrap();
        AccountHome::open(alice_home.path())
            .create_account("alice")
            .unwrap();
        let bob_id = AccountHome::open(bob_home.path())
            .create_account("bob")
            .unwrap()
            .account_id_hex;
        let config =
            marmot_app::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
        let alice_app =
            MarmotApp::with_relay_and_config(alice_home.path(), url.clone(), config.clone());
        let bob_app = MarmotApp::with_relay_and_config(bob_home.path(), url, config);
        bob_app
            .client("bob")
            .await
            .unwrap()
            .publish_key_package()
            .await
            .unwrap();
        let mut alice = alice_app.client("alice").await.unwrap();
        let group = alice
            .create_group("invite still in flight", &[])
            .await
            .unwrap()
            .operation
            .expect("creator-only group created");
        let bob = bob_app.runtime();
        bob.start().await.unwrap();
        marmot_app::worker_fences::worker_startup_finished(&bob, "bob")
            .await
            .unwrap();
        assert!(
            bob_app
                .group("bob", &hex::encode(group.as_slice()))
                .unwrap()
                .is_none()
        );

        // With an already-ready worker, no other caller, and the current-thread
        // executor, the worker lookup and empty-channel send cannot wait for
        // another task. Remove cooperative budget yields too: this first poll
        // enqueues acceptance before the FIFO read below.
        let mut acceptance = Box::pin(tokio::task::unconstrained(
            accept_group_invite_retrying_busy(&bob, "bob", &group),
        ));
        poll_fn(|cx| {
            assert!(acceptance.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        marmot_app::worker_fences::worker_round_trip(&bob, "bob")
            .await
            .unwrap();
        poll_fn(|cx| {
            assert!(
                acceptance.as_mut().poll(cx).is_pending(),
                "a processed unknown invitation must stay retryable"
            );
            Poll::Ready(())
        })
        .await;

        let sent = alice
            .invite_members(&group, &[&bob_id])
            .await
            .unwrap()
            .operation
            .expect("available member invited");
        assert!(sent.published > 0);
        let accepted = tokio::time::timeout(Duration::from_secs(15), acceptance).await;
        bob.shutdown().await;
        drop(alice);
        relay.shutdown();
        let accepted = accepted.expect("the published invite is accepted").unwrap();
        assert_eq!(accepted.group_id_hex, hex::encode(group.as_slice()));
        assert_eq!(accepted.profile.name, "invite still in flight");
        assert!(!accepted.pending_confirmation);
        assert!(!accepted.archived);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn groups_relays_names_every_relay_of_the_group() {
        let first = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
        let second = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
        let mut relays = vec![
            first.url().await.to_string(),
            second.url().await.to_string(),
        ];
        // A group stores its relays in this order.
        relays.sort();
        let home = tempfile::tempdir().unwrap();
        let account_home = AccountHome::open(home.path());
        account_home.create_account("alice").unwrap();
        let app = MarmotApp::with_relays_and_account_home_and_config(
            home.path(),
            relays.clone(),
            account_home.clone(),
            marmot_app::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        )
        .unwrap();
        let run = |command| {
            crate::commands::run_one_shot(&account_home, &app, command, None, None, None, None)
        };
        let created = run(crate::Command::Group {
            command: crate::GroupCommand::Create {
                name: "two relays".into(),
                members: Vec::new(),
                description: None,
            },
            accept_stale: false,
            accept_undelivered: false,
        })
        .await
        .unwrap();

        let shown = run(crate::Command::Groups {
            command: GroupsCommand::Relays {
                group_id: created.json["group_id"].as_str().unwrap().to_owned(),
            },
            accept_stale: false,
            accept_undelivered: false,
        })
        .await
        .unwrap();

        assert_eq!(shown.json["relays"], json!(relays));
        assert_eq!(shown.plain, relays.join("\n"));
    }

    #[tokio::test]
    async fn groups_rename_catches_up_behind_epoch_gap_and_retries_once() {
        use std::pin::Pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use nostr::prelude::{EventId, Filter, Kind};
        use nostr_sdk::local_relay::{LocalRelay, QueryPolicy, QueryPolicyResult};

        #[derive(Clone, Debug, Default)]
        struct GroupQueryGate {
            hide_live_stored: Arc<AtomicBool>,
            hide_sweeps: Arc<AtomicBool>,
            hidden_sweeps: Arc<AtomicUsize>,
            hidden_sweep_notify: Arc<tokio::sync::Notify>,
        }

        impl QueryPolicy for GroupQueryGate {
            fn admit_query<'a>(
                &'a self,
                query: &'a mut Filter,
                _addr: &'a std::net::SocketAddr,
            ) -> Pin<Box<dyn std::future::Future<Output = QueryPolicyResult> + Send + 'a>>
            {
                let is_group_query = query
                    .kinds
                    .as_ref()
                    .is_some_and(|kinds| kinds.contains(&Kind::Custom(445)));
                if is_group_query {
                    if query.until.is_none() {
                        if self.hide_live_stored.load(Ordering::SeqCst) {
                            query.limit = Some(0);
                        }
                    } else if self.hide_sweeps.load(Ordering::SeqCst) {
                        query.ids =
                            Some([EventId::from_byte_array([0u8; 32])].into_iter().collect());
                        self.hidden_sweeps.fetch_add(1, Ordering::SeqCst);
                        self.hidden_sweep_notify.notify_waiters();
                    }
                }
                Box::pin(async { QueryPolicyResult::Accept })
            }
        }

        let gate = GroupQueryGate::default();
        let relay = LocalRelay::builder()
            .max_event_size(2 * 1024 * 1024)
            .query_policy(gate.clone())
            .build();
        relay.run().await.unwrap();
        let url = relay.url().await.to_string();

        let alice_home_dir = tempfile::tempdir().unwrap();
        let bob_home_dir = tempfile::tempdir().unwrap();
        let alice_home = AccountHome::open(alice_home_dir.path());
        let bob_home = AccountHome::open(bob_home_dir.path());
        let alice_id = alice_home.create_account("alice").unwrap().account_id_hex;
        let bob_id = bob_home.create_account("bob").unwrap().account_id_hex;

        let config =
            marmot_app::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
        let alice_app =
            MarmotApp::with_relay_and_config(alice_home_dir.path(), url.clone(), config.clone());
        let bob_app = MarmotApp::with_relay_and_config(bob_home_dir.path(), url, config);

        bob_app
            .client("bob")
            .await
            .unwrap()
            .publish_key_package()
            .await
            .unwrap();

        let mut alice = alice_app.client("alice").await.unwrap();
        let group = alice
            .create_group("initial", &[&bob_id])
            .await
            .unwrap()
            .operation
            .expect("group created");
        let group_hex = hex::encode(group.as_slice());
        alice.promote_admin(&group, &bob_id).await.unwrap();
        drop(alice);

        // Bob joins and syncs through the promotion commit (epoch 1 -> 2), so
        // Bob is a co-admin.
        let bob_initial = bob_app.runtime();
        let mut bob_events = bob_initial.subscribe();
        bob_initial.start().await.unwrap();
        marmot_app::worker_fences::worker_startup_finished(&bob_initial, "bob")
            .await
            .unwrap();
        accept_group_invite_retrying_busy(&bob_initial, "bob", &group)
            .await
            .unwrap();
        let synced_promoted = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if let Some(rec) = bob_app.group("bob", &group_hex).unwrap()
                    && rec.admin_policy.admins.contains(&bob_id)
                {
                    let status = bob_initial.account_recovery_status("bob").await.unwrap();
                    if !status.catching_up_group_ids_hex.contains(&group_hex) {
                        break;
                    }
                }
                let _ = bob_events.recv().await;
            }
        })
        .await;
        assert!(synced_promoted.is_ok(), "bob should sync admin promotion");
        bob_initial.shutdown().await;

        // While Alice (the group creator, whose `local_copy_welcome_created_at`
        // is `None` so new traffic is never filtered by pre-Welcome clock skew)
        // is offline, Bob advances the group (epoch 2 -> 3).
        let mut bob_direct = bob_app.client("bob").await.unwrap();
        bob_direct
            .update_group_profile(&group, Some("bob-v2"), None)
            .await
            .unwrap();

        // Suppress stored-event replay on Alice's live subscription (`limit=0`)
        // and hide historical sweeps so Alice misses Bob's commit on startup,
        // while still receiving Bob's upcoming live epoch-3 messages.
        gate.hide_live_stored.store(true, Ordering::SeqCst);
        gate.hide_sweeps.store(true, Ordering::SeqCst);

        let alice = alice_app.runtime();
        let mut alice_events = alice.subscribe();
        alice.start().await.unwrap();
        marmot_app::worker_fences::worker_startup_finished(&alice, "alice")
            .await
            .unwrap();
        // Wait for Alice's initial startup recovery (if any) to settle before
        // sending Bob's 8 live epoch-3 messages so the live subscription is
        // active and unfenced.
        let startup_idle = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let status = alice.account_recovery_status("alice").await.unwrap();
                if !status.catching_up_group_ids_hex.contains(&group_hex) {
                    break;
                }
                let _ = alice_events.recv().await;
            }
        })
        .await;
        assert!(startup_idle.is_ok(), "alice startup recovery should settle");

        // Now deliver 8 live epoch-3 messages while keeping historical sweeps
        // hidden: Alice's stall detector (`EPOCH_STALL_BACKFILL_THRESHOLD = 8`)
        // organically opens an epoch gap and its initial visit enters 30s
        // backoff after getting an empty sweep.
        let sweeps_before = gate.hidden_sweeps.load(Ordering::SeqCst);
        for i in 0..8 {
            bob_direct
                .send_custom_event(&group, 9999, Vec::new(), format!("future-epoch-msg-{i}"))
                .await
                .unwrap();
        }

        // Wait for the epoch-gap initial visit to run and settle into backoff.
        let held = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let notified = gate.hidden_sweep_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if gate.hidden_sweeps.load(Ordering::SeqCst) > sweeps_before {
                    let status = alice.account_recovery_status("alice").await.unwrap();
                    if !status.catching_up_group_ids_hex.contains(&group_hex) {
                        break;
                    }
                }
                tokio::select! {
                    () = notified => {}
                    _ = alice_events.recv() => {}
                }
            }
        })
        .await;
        assert!(
            held.is_ok(),
            "alice should open an epoch gap and run initial visit into backoff"
        );
        marmot_app::worker_fences::worker_round_trip(&alice, "alice")
            .await
            .unwrap();

        // While Bob's commit is still hidden, `wn groups rename` runs one
        // bounded catch-up, gets StillBehind (without waiting out the full
        // 5-second budget on deferred-peel residence TTLs), and returns
        // GroupCatchingUp.
        let ctx = CommandContext {
            account_home: &alice_home,
            app: &alice_app,
            runtime: &alice,
            account_flag: Some(alice_id.clone()),
            relay: None,
            setup_relays: Default::default(),
            host: RuntimeHost::OneShot,
        };
        let still_behind = groups_command(
            &ctx,
            GroupsCommand::Rename {
                group_id: group_hex.clone(),
                name: "too-early".to_owned(),
            },
            AcceptedGroupChangeRisks::default(),
        )
        .await;
        assert!(
            matches!(
                still_behind,
                Err(WnError::App(AppError::GroupCatchingUp(_)))
            ),
            "expected GroupCatchingUp while commit is missing, got {still_behind:?}"
        );

        // Make Bob's commit visible again. Epoch-gap recovery is in 30s
        // backoff, so background recovery will not fetch it yet; `wn groups
        // rename` catches up via `catch_up_group` and succeeds on retry without
        // `--accept-stale`.
        gate.hide_sweeps.store(false, Ordering::SeqCst);
        let renamed = groups_command(
            &ctx,
            GroupsCommand::Rename {
                group_id: group_hex.clone(),
                name: "alice-after-catch-up".to_owned(),
            },
            AcceptedGroupChangeRisks::default(),
        )
        .await
        .expect("rename should catch up and succeed without --accept-stale");
        assert_eq!(
            renamed.json["published"], 1,
            "unexpected renamed json: {}",
            renamed.json
        );
        assert_eq!(
            renamed.json["group"]["profile"]["name"],
            "alice-after-catch-up"
        );

        alice.shutdown().await;
        drop(bob_direct);
        relay.shutdown();
    }

    #[tokio::test]
    async fn retry_accepting_risks_preserves_group_catching_up_and_accept_stale_on_transient_catch_up_error()
     {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let group_hex = "0102030405060708090a0b0c0d0e0f10".to_owned();

        // 1. `--accept-stale` off: transient catch-up error must preserve the
        //    original `GroupCatchingUp` refusal.
        let acks = Arc::new(AtomicUsize::new(0));
        let acks_ref = Arc::clone(&acks);
        let group_for_run = group_hex.clone();
        let err = retry_accepting_risks_with(
            AcceptedGroupChangeRisks::default(),
            move || {
                let g = group_for_run.clone();
                async move { Err(WnError::App(AppError::GroupCatchingUp(g))) }
            },
            |_g| async {
                Err(WnError::App(AppError::RelayDirectory(
                    "transient relay failure".into(),
                )))
            },
            move |_g| {
                let acks = Arc::clone(&acks_ref);
                async move {
                    acks.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
            |_g| async { Ok(()) },
        )
        .await
        .expect_err("must still refuse with GroupCatchingUp");
        assert!(matches!(err, WnError::App(AppError::GroupCatchingUp(g)) if g == group_hex));
        assert_eq!(acks.load(Ordering::SeqCst), 0);

        // 2. `--accept-stale` on: transient catch-up error must fall through to
        //    `acknowledge_group_catching_up` and retry cleanly.
        let runs = Arc::new(AtomicUsize::new(0));
        let acks = Arc::new(AtomicUsize::new(0));
        let runs_ref = Arc::clone(&runs);
        let acks_ref = Arc::clone(&acks);
        let group_for_run = group_hex.clone();
        let ok = retry_accepting_risks_with(
            AcceptedGroupChangeRisks {
                stale: true,
                undelivered: false,
            },
            move || {
                let runs = Arc::clone(&runs_ref);
                let g = group_for_run.clone();
                async move {
                    if runs.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err(WnError::App(AppError::GroupCatchingUp(g)))
                    } else {
                        Ok(CommandOutput {
                            plain: "ok".into(),
                            json: json!({ "ok": true }),
                        })
                    }
                }
            },
            |_g| async {
                Err(WnError::App(AppError::RelayDirectory(
                    "transient relay failure".into(),
                )))
            },
            move |_g| {
                let acks = Arc::clone(&acks_ref);
                async move {
                    acks.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
            |_g| async { Ok(()) },
        )
        .await
        .expect("must acknowledge stale and succeed on retry");
        assert_eq!(ok.plain, "ok");
        assert_eq!(acks.load(Ordering::SeqCst), 1);
        assert_eq!(runs.load(Ordering::SeqCst), 2);

        // 3. Fatal shutdown error propagates even with `--accept-stale` on.
        let group_for_run = group_hex.clone();
        let fatal = retry_accepting_risks_with(
            AcceptedGroupChangeRisks {
                stale: true,
                undelivered: false,
            },
            move || {
                let g = group_for_run.clone();
                async move { Err(WnError::App(AppError::GroupCatchingUp(g))) }
            },
            |_g| async { Err(WnError::App(AppError::RuntimeStopping)) },
            |_g| async { panic!("must not acknowledge on fatal shutdown") },
            |_g| async { Ok(()) },
        )
        .await
        .expect_err("fatal RuntimeStopping must propagate");
        assert!(matches!(fatal, WnError::App(AppError::RuntimeStopping)));
    }

    #[tokio::test]
    async fn retry_accepting_risks_propagates_cancelled_without_acknowledgement_or_retry() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let group_hex = "0102030405060708090a0b0c0d0e0f10".to_owned();

        for accepted in [
            AcceptedGroupChangeRisks {
                stale: true,
                undelivered: false,
            },
            AcceptedGroupChangeRisks::default(),
        ] {
            let runs = Arc::new(AtomicUsize::new(0));
            let acks = Arc::new(AtomicUsize::new(0));
            let runs_ref = Arc::clone(&runs);
            let acks_ref = Arc::clone(&acks);
            let group_for_run = group_hex.clone();

            let err = retry_accepting_risks_with(
                accepted,
                move || {
                    let runs = Arc::clone(&runs_ref);
                    let g = group_for_run.clone();
                    async move {
                        runs.fetch_add(1, Ordering::SeqCst);
                        Err(WnError::App(AppError::GroupCatchingUp(g)))
                    }
                },
                |_g| async { Ok(GroupCatchUpOutcome::Cancelled) },
                move |_g| {
                    let acks = Arc::clone(&acks_ref);
                    async move {
                        acks.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                },
                |_g| async { Ok(()) },
            )
            .await
            .expect_err("Ok(Cancelled) during shutdown must propagate as an error");

            assert!(
                matches!(err, WnError::App(AppError::RuntimeStopping)),
                "expected RuntimeStopping for Ok(Cancelled) with accepted={accepted:?}, got {err:?}"
            );
            assert_eq!(
                acks.load(Ordering::SeqCst),
                0,
                "must not acknowledge stale state when catch_up returns Ok(Cancelled)"
            );
            assert_eq!(
                runs.load(Ordering::SeqCst),
                1,
                "must not retry the command when catch_up returns Ok(Cancelled)"
            );
        }
    }

    #[test]
    fn only_welcome_launching_group_commands_require_a_drain() {
        assert!(group_command_requires_welcome_drain(
            &GroupCommand::Create {
                name: "name".into(),
                members: Vec::new(),
                description: None,
            }
        ));
        assert!(group_command_requires_welcome_drain(
            &GroupCommand::Invite {
                group: "group".into(),
                members: vec!["member".into()],
                admins: Vec::new(),
            }
        ));

        assert!(!group_command_requires_welcome_drain(
            &GroupCommand::Members {
                group: "group".into(),
            }
        ));
        assert!(!group_command_requires_welcome_drain(
            &GroupCommand::Remove {
                group: "group".into(),
                members: vec!["member".into()],
            }
        ));
        assert!(!group_command_requires_welcome_drain(
            &GroupCommand::Update {
                group: "group".into(),
                name: Some("name".into()),
                description: None,
            }
        ));
        assert!(!group_command_requires_welcome_drain(
            &GroupCommand::SetAvatarUrl {
                group: "group".into(),
                url: None,
                dim: None,
                thumbhash: None,
                clear: true,
            }
        ));
    }

    #[test]
    fn only_welcome_launching_groups_commands_require_a_drain() {
        assert!(groups_command_requires_welcome_drain(
            &GroupsCommand::Create {
                name: "name".into(),
                members: Vec::new(),
                description: None,
                retention: None,
                image: None,
                image_media_type: None,
            }
        ));
        assert!(groups_command_requires_welcome_drain(
            &GroupsCommand::AddMembers {
                group_id: "group".into(),
                members: vec!["member".into()],
                admins: Vec::new(),
            }
        ));

        assert!(!groups_command_requires_welcome_drain(&GroupsCommand::List));
        assert!(!groups_command_requires_welcome_drain(
            &GroupsCommand::Show {
                group_id: "group".into(),
            }
        ));
        assert!(!groups_command_requires_welcome_drain(
            &GroupsCommand::RemoveMembers {
                group_id: "group".into(),
                members: vec!["member".into()],
            }
        ));
        assert!(!groups_command_requires_welcome_drain(
            &GroupsCommand::Members {
                group_id: "group".into(),
            }
        ));
    }

    fn sample_group(name: &str, welcomer: Option<&str>) -> marmot_app::AppGroupRecord {
        let mut group: marmot_app::AppGroupRecord = serde_json::from_value(json!({
            "group_id_hex": "aa".repeat(16),
            "endpoint": "wss://relay.example",
            "nostr_routing": {
                "component_id": 1,
                "component": "marmot.transport.nostr.routing.v1",
                "nostr_group_id_hex": "bb".repeat(16),
                "relays": ["wss://relay.example"],
                "data_hex": ""
            },
            "profile": {
                "component_id": 2,
                "component": "marmot.group.profile.v1",
                "name": name,
                "description": "",
                "data_hex": ""
            },
            "image": {
                "component_id": 3,
                "component": "marmot.group.blossom-image.v1",
                "present": false,
                "image_hash_hex": "",
                "image_key_hex": "",
                "image_nonce_hex": "",
                "image_upload_key_hex": "",
                "data_hex": ""
            },
            "admin_policy": {
                "component_id": 4,
                "component": "marmot.group.admin-policy.v1",
                "admins": [],
                "data_hex": ""
            }
        }))
        .expect("sample group");
        group.welcomer_account_id_hex = welcomer.map(str::to_owned);
        group
    }

    #[test]
    fn pending_invites_plain_sanitizes_names_and_keeps_unnamed_fallback() {
        let named = sample_group("ops\u{1b}]52;c;YXR0YWNr\u{7}", Some("alice\u{202e}"));
        let blank = sample_group("\u{1b}\u{7}\u{202e}", None);
        let listed = pending_invites_plain(&[named, blank]);
        assert_eq!(
            listed,
            format!(
                "{} ops]52;c;YXR0YWNr from alice\n{} unnamed",
                "aa".repeat(16),
                "aa".repeat(16)
            )
        );
        assert_eq!(listed.matches('\n').count(), 1);
        assert!(!listed.contains('\u{1b}'));
    }

    #[test]
    fn rejoin_consent_token_requires_exactly_32_bytes() {
        assert_eq!(
            parse_rejoin_token(&format!(" {} ", "Ab".repeat(32))).unwrap(),
            vec![0xab; 32]
        );
        for invalid in [
            String::new(),
            "ab".repeat(31),
            "ab".repeat(33),
            "zz".repeat(32),
        ] {
            assert!(matches!(
                parse_rejoin_token(&invalid),
                Err(WnError::InvalidRejoinToken)
            ));
        }
    }

    fn sample_mls(group: &AppGroupRecord) -> AppGroupMlsState {
        serde_json::from_value(json!({
            "group_id_hex": group.group_id_hex,
            "protocol_profile": "current",
            "lifecycle_state": "stable",
            "epoch": 3,
            "member_count": 3,
            "required_app_components": [],
            "disbanding_enabled": false,
        }))
        .expect("sample MLS state")
    }

    #[test]
    fn disband_status_distinguishes_unread_state_and_durable_request_precedence() {
        let mut group = sample_group("state", None);
        let mut mls = sample_mls(&group);
        let unread = disband_status_json(&group, None);
        assert_eq!(unread["state"], "unknown");
        assert!(unread["disbanding_enabled"].is_null());
        assert_eq!(
            disband_status_json(&group, Some(&mls))["state"],
            "not_enabled"
        );
        mls.disbanding_enabled = true;
        assert_eq!(disband_status_json(&group, Some(&mls))["state"], "enabled");
        mls.disbanding = true;
        assert_eq!(
            disband_status_json(&group, Some(&mls))["state"],
            "converging"
        );
        mls.disband_request = Some(AppDisbandRequest::Pending {
            requested_at_ms: 17,
        });
        let pending = disband_status_json(&group, Some(&mls));
        assert_eq!(pending["state"], "pending");
        assert_eq!(
            pending["disband_request"],
            json!({"pending":{"requested_at_ms":17}})
        );
        group.disband_request = Some(AppDisbandRequest::Failed {
            requested_at_ms: 11,
            reason: marmot_app::AppDisbandFailureReason::NoLongerAdmin,
        });
        let failed = disband_status_json(&group, Some(&mls));
        assert_eq!(failed["state"], "failed");
        assert_eq!(
            failed["disband_request"],
            json!({"failed":{"requested_at_ms":11,"reason":"no_longer_admin"}})
        );
        group.disbanded = true;
        assert_eq!(
            disband_status_json(&group, Some(&mls))["state"],
            "disbanded"
        );
        group.disbanded = false;
        mls.lifecycle_state = AppGroupLifecycleState::Disbanded;
        let terminal = disband_status_json(&group, Some(&mls));
        assert_eq!(terminal["state"], "disbanded");
        assert_eq!(terminal["disbanded"], true);
        assert_eq!(terminal["reinitialized"], false);
        group.reinitialized = true;
        mls.lifecycle_state = AppGroupLifecycleState::Reinitialized;
        group.disbanded = false;
        let reinit_terminal = disband_status_json(&group, Some(&mls));
        assert_eq!(reinit_terminal["state"], "reinitialized");
        assert_eq!(reinit_terminal["disbanded"], false);
        assert_eq!(reinit_terminal["reinitialized"], true);
    }

    /// Two admins, `me` and `peer`, and one `member`.
    fn managed_group() -> (AppGroupRecord, Vec<AppGroupMemberRecord>, [String; 3]) {
        let me = "11".repeat(32);
        let peer = "22".repeat(32);
        let member = "33".repeat(32);
        let mut group = sample_group("management", None);
        group.admin_policy.admins = vec![me.clone(), peer.clone()];
        let members = [&me, &peer, &member]
            .into_iter()
            .map(|id| AppGroupMemberRecord {
                member_id_hex: id.clone(),
                account: None,
                local: id == &me,
                device_count: 1,
            })
            .collect();
        (group, members, [me, peer, member])
    }

    #[test]
    fn management_rows_apply_admin_membership_and_disband_guards() {
        let (mut group, members, [me, peer, member]) = managed_group();
        let mut mls = sample_mls(&group);
        let state = group_management_json(&me, &group, &members, &mls, false);
        assert_eq!(state["is_last_admin"], false);
        assert_eq!(
            state["member_actions"],
            json!([
                {"member_id":me,"is_self":true,"is_admin":true,"can_remove":false,"can_promote":false,"can_demote":false},
                {"member_id":peer,"is_self":false,"is_admin":true,"can_remove":true,"can_promote":false,"can_demote":true},
                {"member_id":member,"is_self":false,"is_admin":false,"can_remove":true,"can_promote":true,"can_demote":false},
            ])
        );
        let peer_view = group_management_json(&member, &group, &members, &mls, false);
        assert_eq!(peer_view["can_leave"], true);
        group.leave_requested_at_ms = Some(19);
        let pending = group_management_json(&member, &group, &members, &mls, false);
        assert_eq!(pending["can_leave"], false);
        assert_eq!(pending["leave_request_pending"], true);
        assert_eq!(pending["leave_requested_at_ms"], 19);
        assert_eq!(pending["leave_blocked"], false);
        group.leave_blocked = true;
        let blocked = group_management_json(&member, &group, &members, &mls, false);
        assert_eq!(blocked["leave_blocked"], true);
        assert_eq!(blocked["can_leave"], false);
        group.leave_blocked = false;
        group.leave_requested_at_ms = None;
        group.admin_policy.admins = vec![me.clone()];
        let last = group_management_json(&me, &group, &members, &mls, false);
        assert_eq!(last["is_last_admin"], true);
        // Without device groups the host demotes an admin before Leave.
        assert_eq!(last["can_leave"], false);
        assert_eq!(last["requires_self_demote_before_leave"], true);
        assert_eq!(last["can_enable_disbanding"], true);
        assert_eq!(last["can_disband"], false);
        // The group-wide flag decides; only an admin also gets the list.
        mls.has_disbanding_blockers = true;
        mls.disbanding_blockers = vec![peer.clone()];
        let blocked = group_management_json(&me, &group, &members, &mls, false);
        assert_eq!(blocked["can_enable_disbanding"], false);
        assert_eq!(blocked["has_disbanding_blockers"], true);
        assert_eq!(blocked["disbanding_blockers"], json!([peer]));
        mls.disbanding_enabled = true;
        assert_eq!(
            group_management_json(&me, &group, &members, &mls, false)["can_disband"],
            true
        );
        for lifecycle in [
            None,
            Some(AppGroupLifecycleState::Disbanded),
            Some(AppGroupLifecycleState::Reinitialized),
        ] {
            mls.disbanding = lifecycle.is_none();
            mls.lifecycle_state = lifecycle.unwrap_or(AppGroupLifecycleState::Stable);
            let state = group_management_json(&me, &group, &members, &mls, false);
            for flag in [
                "can_invite",
                "can_leave",
                "can_disband",
                "can_enable_disbanding",
                "requires_self_demote_before_leave",
            ] {
                assert_eq!(state[flag], false, "{flag}");
            }
            let rows = state["member_actions"].as_array().unwrap();
            assert_eq!(rows.len(), 3);
            for (row, id) in rows.iter().zip([&me, &peer, &member]) {
                assert_eq!(row["member_id"], id.as_str());
                for flag in ["can_remove", "can_promote", "can_demote"] {
                    assert_eq!(row[flag], false, "{flag}");
                }
            }
        }
    }

    /// The apps offer an admin no change while the invitation is unconfirmed, a
    /// leave is pending or the group is unrecoverable, and neither may this.
    #[test]
    fn management_offers_an_admin_no_change_the_apps_refuse() {
        let (group, members, [me, ..]) = managed_group();
        let mls = sample_mls(&group);
        let can_disband = AppGroupMlsState {
            disbanding_enabled: true,
            ..mls.clone()
        };
        let unconfirmed = AppGroupRecord {
            pending_confirmation: true,
            ..group.clone()
        };
        let leaving = AppGroupRecord {
            leave_requested_at_ms: Some(19),
            ..group.clone()
        };
        let unrecoverable = AppGroupRecord {
            unrecoverable: true,
            ..group.clone()
        };
        for (case, group, offered) in [
            ("healthy group", group, true),
            ("unconfirmed invitation", unconfirmed, false),
            ("pending leave", leaving, false),
            ("unrecoverable group", unrecoverable, false),
        ] {
            let state = group_management_json(&me, &group, &members, &mls, true);
            let disband = group_management_json(&me, &group, &members, &can_disband, true);
            assert_eq!(state["is_self_admin"], true, "{case}");
            let [_, peer, member] = [0, 1, 2].map(|row| &state["member_actions"][row]);
            for (flag, value) in [
                ("can_invite", &state["can_invite"]),
                ("can_enable_disbanding", &state["can_enable_disbanding"]),
                ("can_disband", &disband["can_disband"]),
                ("can_demote", &peer["can_demote"]),
                ("can_remove", &member["can_remove"]),
                ("can_promote", &member["can_promote"]),
            ] {
                assert_eq!(value, offered, "{case}: {flag}");
            }
        }
    }

    /// A device whose own leaf was removed gets no member affordances, even
    /// while a sibling device keeps its account (and its admin role) on the roster.
    #[test]
    fn removed_device_with_sibling_on_roster_has_no_member_actions() {
        let me = "cc".repeat(32);
        let peer = "dd".repeat(32);
        let mut group = sample_group("siblings", None);
        group.admin_policy.admins = vec![me.clone()];
        let members = [&me, &peer]
            .into_iter()
            .map(|id| AppGroupMemberRecord {
                member_id_hex: id.clone(),
                account: None,
                local: id == &me,
                device_count: 1,
            })
            .collect::<Vec<_>>();
        let mls: AppGroupMlsState = serde_json::from_value(json!({
            "group_id_hex": group.group_id_hex,
            "protocol_profile": "current",
            "lifecycle_state": "stable",
            "epoch": 3,
            "member_count": 2,
            "required_app_components": [],
            "disbanding_enabled": true,
        }))
        .expect("sample MLS state");

        assert!(!group.pending_confirmation);
        assert_eq!(group.self_membership, marmot_app::SelfMembership::Member);
        group.admin_policy.admins.push(peer.clone());
        let coadmin = group_management_json(&me, &group, &members, &mls, true);
        assert_eq!(coadmin["can_leave"], true);
        assert_eq!(coadmin["requires_self_demote_before_leave"], false);

        group.pending_confirmation = true;
        let pending = group_management_json(&me, &group, &members, &mls, true);
        assert_eq!(pending["can_leave"], false);
        assert_eq!(pending["requires_self_demote_before_leave"], false);
        // Without automatic step-down an admin invitee demotes before Decline.
        assert_eq!(
            group_management_json(&me, &group, &members, &mls, false)["requires_self_demote_before_leave"],
            true
        );
        group.pending_confirmation = false;
        assert_eq!(
            group_management_json(&me, &group, &members, &mls, true),
            coadmin
        );

        group.unrecoverable = true;
        let unrecoverable = group_management_json(&me, &group, &members, &mls, true);
        assert_eq!(unrecoverable["can_leave"], false);
        assert_eq!(unrecoverable["requires_self_demote_before_leave"], false);
        group.unrecoverable = false;
        assert_eq!(
            group_management_json(&me, &group, &members, &mls, true),
            coadmin
        );

        group.leave_requested_at_ms = Some(1);
        assert_eq!(
            group_management_json(&me, &group, &members, &mls, true)["can_leave"],
            false
        );
        group.leave_requested_at_ms = None;

        group.admin_policy.admins = vec![peer.clone()];
        let nonadmin = group_management_json(&me, &group, &members, &mls, true);
        assert_eq!(nonadmin["can_leave"], true);
        assert_eq!(nonadmin["requires_self_demote_before_leave"], false);

        group.admin_policy.admins = vec![me.clone()];
        let member = group_management_json(&me, &group, &members, &mls, true);
        assert_eq!(member["is_self_admin"], true);
        assert_eq!(member["can_invite"], true);
        assert_eq!(member["can_leave"], false);
        assert_eq!(member["requires_self_demote_before_leave"], false);

        assert_eq!(member["member_actions"][1]["can_promote"], true);
        assert_eq!(member["member_actions"][1]["can_remove"], true);
        for membership in [
            marmot_app::SelfMembership::Removed,
            marmot_app::SelfMembership::DeviceRemoved,
        ] {
            group.self_membership = membership;
            let removed = group_management_json(&me, &group, &members, &mls, true);
            for flag in [
                "is_self_admin",
                "can_invite",
                "can_leave",
                "requires_self_demote_before_leave",
                "can_disband",
            ] {
                assert_eq!(removed[flag], false, "{membership:?}: {flag}");
            }
            assert_eq!(
                removed["member_actions"],
                json!([
                    {"member_id":me,"is_self":true,"is_admin":true,"can_remove":false,"can_promote":false,"can_demote":false},
                    {"member_id":peer,"is_self":false,"is_admin":false,"can_remove":false,"can_promote":false,"can_demote":false},
                ])
            );
        }
    }

    #[test]
    fn format_recovery_status_plain_renders_sibling_recovery_and_sanitizes_ids() {
        let group_id_hex = "01".repeat(16);
        let base = GroupRecoveryStatus {
            group_id_hex: group_id_hex.clone(),
            automatic_recovery_failed: false,
            pending_reinvites: 1,
            failed_reinvites: 0,
            rejoin_invitations: Vec::new(),
            history_may_be_incomplete: false,
            history_notice_ids: Vec::new(),
            sibling_recovery: None,
        };
        assert_eq!(
            format_recovery_status_plain(&group_id_hex, &base),
            format!(
                "recovery group={group_id_hex} automatic_recovery_failed=false pending_reinvites=1 failed_reinvites=0 rejoin_invitations=0"
            )
        );

        for (state, expected) in [
            (SiblingChatRecoveryState::Probing, "probing"),
            (
                SiblingChatRecoveryState::AwaitingGrantConfirmation,
                "awaiting_grant_confirmation",
            ),
            (SiblingChatRecoveryState::Granted, "granted"),
            (
                SiblingChatRecoveryState::AwaitingConfirmation,
                "awaiting_confirmation",
            ),
            (SiblingChatRecoveryState::Cancelled, "cancelled"),
            (SiblingChatRecoveryState::Healed, "healed"),
            (
                SiblingChatRecoveryState::AlreadyConverged,
                "already_converged",
            ),
            (
                SiblingChatRecoveryState::RequiresAdminResync,
                "requires_admin_resync",
            ),
            (
                SiblingChatRecoveryState::NoHealthySibling,
                "no_healthy_sibling",
            ),
            (SiblingChatRecoveryState::FallbackNip59, "fallback_nip59"),
            (SiblingChatRecoveryState::Failed, "failed"),
        ] {
            assert_eq!(sibling_recovery_state_label(state), expected);
        }
        for (trigger, expected) in [
            (SiblingChatRecoveryTrigger::Manual, "manual"),
            (SiblingChatRecoveryTrigger::Unrecoverable, "unrecoverable"),
            (SiblingChatRecoveryTrigger::Automatic, "automatic"),
        ] {
            assert_eq!(sibling_recovery_trigger_label(trigger), expected);
        }

        let with_sibling = GroupRecoveryStatus {
            sibling_recovery: Some(marmot_app::SiblingChatRecoveryStatus {
                state: SiblingChatRecoveryState::AwaitingConfirmation,
                trigger: SiblingChatRecoveryTrigger::Automatic,
                started_at: 1_700_000_000,
                updated_at: 1_700_000_020,
                confirmed_missing_own_message_ids: vec![
                    "aa\x1b[31mbb\n\u{202e}".to_owned(),
                    "cc".repeat(32),
                ],
                delivery_unverified: true,
                requires_admin_resync: true,
            }),
            ..base.clone()
        };
        let rendered = format_recovery_status_plain(&group_id_hex, &with_sibling);
        assert!(rendered.contains("sibling_recovery state=awaiting_confirmation trigger=automatic started_at=1700000000 updated_at=1700000020 confirmed_missing_own_messages=2 delivery_unverified=true requires_admin_resync=true"));
        assert!(rendered.contains("next_action=post_grant_welcome_confirmation"));
        assert!(rendered.contains("wn groups confirm-rejoin"));
        assert!(rendered.contains("notice=delivery_unverified"));
        assert!(rendered.contains(&format!(
            "confirmed_missing_own_message_ids=aa[31mbb,{}",
            "cc".repeat(32)
        )));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202e}'));

        let awaiting_grant = GroupRecoveryStatus {
            sibling_recovery: Some(marmot_app::SiblingChatRecoveryStatus {
                state: SiblingChatRecoveryState::AwaitingGrantConfirmation,
                trigger: SiblingChatRecoveryTrigger::Manual,
                started_at: 1_700_000_050,
                updated_at: 1_700_000_060,
                confirmed_missing_own_message_ids: Vec::new(),
                delivery_unverified: true,
                requires_admin_resync: false,
            }),
            ..base.clone()
        };
        let rendered_grant = format_recovery_status_plain(&group_id_hex, &awaiting_grant);
        assert!(rendered_grant.contains("sibling_recovery state=awaiting_grant_confirmation trigger=manual started_at=1700000050 updated_at=1700000060 confirmed_missing_own_messages=0 delivery_unverified=true requires_admin_resync=false"));
        assert!(rendered_grant.contains(&format!(
            "next_action=pre_grant_confirmation confirm with `wn groups confirm-resync {group_id_hex} --confirm` or cancel with `wn groups cancel-resync {group_id_hex}`"
        )));
        assert!(rendered_grant.contains("notice=delivery_unverified"));
        assert!(!rendered_grant.contains("confirm-rejoin"));

        let cancelled = GroupRecoveryStatus {
            sibling_recovery: Some(marmot_app::SiblingChatRecoveryStatus {
                state: SiblingChatRecoveryState::Cancelled,
                trigger: SiblingChatRecoveryTrigger::Manual,
                started_at: 1_700_000_050,
                updated_at: 1_700_000_070,
                confirmed_missing_own_message_ids: Vec::new(),
                delivery_unverified: false,
                requires_admin_resync: false,
            }),
            ..base
        };
        let rendered_cancelled = format_recovery_status_plain(&group_id_hex, &cancelled);
        assert!(rendered_cancelled.contains("sibling_recovery state=cancelled trigger=manual started_at=1700000050 updated_at=1700000070 confirmed_missing_own_messages=0 delivery_unverified=false requires_admin_resync=false"));
        assert!(!rendered_cancelled.contains("next_action="));
        assert!(!rendered_cancelled.contains("notice=delivery_unverified"));
    }

    #[test]
    fn sibling_recovery_status_json_upgrade_compatibility() {
        // Older / minimal JSON payloads omitting optional fields deserialize
        // with safe defaults.
        let minimal_status: marmot_app::SiblingChatRecoveryStatus = serde_json::from_value(json!({
            "state": "awaiting_grant_confirmation",
            "trigger": "manual",
            "started_at": 1_700_000_000u64,
            "updated_at": 1_700_000_010u64,
        }))
        .expect("deserialize minimal SiblingChatRecoveryStatus");
        assert_eq!(
            minimal_status.state,
            SiblingChatRecoveryState::AwaitingGrantConfirmation
        );
        assert_eq!(minimal_status.trigger, SiblingChatRecoveryTrigger::Manual);
        assert!(minimal_status.confirmed_missing_own_message_ids.is_empty());
        assert!(!minimal_status.delivery_unverified);
        assert!(!minimal_status.requires_admin_resync);

        let minimal_group: GroupRecoveryStatus = serde_json::from_value(json!({
            "group_id_hex": "11".repeat(16),
            "automatic_recovery_failed": false,
            "pending_reinvites": 0,
            "failed_reinvites": 0,
            "rejoin_invitations": [],
        }))
        .expect("deserialize GroupRecoveryStatus without optional fields");
        assert_eq!(minimal_group.sibling_recovery, None);
        assert!(!minimal_group.history_may_be_incomplete);
        assert!(minimal_group.history_notice_ids.is_empty());

        // Round-trip both new states and verify snake_case JSON wire names and
        // confirmed_missing_own_message_ids compatibility.
        for (state, expected_label, missing_ids) in [
            (
                SiblingChatRecoveryState::AwaitingGrantConfirmation,
                "awaiting_grant_confirmation",
                Vec::new(),
            ),
            (
                SiblingChatRecoveryState::Cancelled,
                "cancelled",
                vec!["ee".repeat(32)],
            ),
        ] {
            let status = marmot_app::SiblingChatRecoveryStatus {
                state,
                trigger: SiblingChatRecoveryTrigger::Manual,
                started_at: 1_700_000_100,
                updated_at: 1_700_000_120,
                confirmed_missing_own_message_ids: missing_ids.clone(),
                delivery_unverified: true,
                requires_admin_resync: false,
            };
            let encoded = serde_json::to_value(&status).expect("serialize status");
            assert_eq!(encoded["state"], expected_label);
            assert_eq!(
                encoded["confirmed_missing_own_message_ids"],
                json!(missing_ids)
            );
            assert_eq!(encoded["delivery_unverified"], true);
            let decoded: marmot_app::SiblingChatRecoveryStatus =
                serde_json::from_value(encoded).expect("round-trip status");
            assert_eq!(decoded, status);
        }
    }

    #[test]
    fn group_resync_requires_daemon_renders_command_specific_error() {
        let devices = crate::wn_error_json(&WnError::DevicesRequireDaemon);
        for command in [
            "groups resync-from-device",
            "groups confirm-resync",
            "groups cancel-resync",
        ] {
            let resync = crate::wn_error_json(&WnError::GroupResyncRequiresDaemon { command });
            assert_eq!(resync["code"], "daemon_required");
            assert!(
                resync["message"]
                    .as_str()
                    .is_some_and(|msg| msg.starts_with(command)),
                "expected command-specific message for {command}, got: {resync}"
            );
            assert_ne!(resync["message"], devices["message"]);
            assert!(
                resync["repair"]["start"]
                    .as_str()
                    .is_some_and(|hint| hint.contains("wn daemon start"))
            );
        }
    }
}
