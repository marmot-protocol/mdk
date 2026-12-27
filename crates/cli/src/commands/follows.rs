//! `follows` command namespace handlers and output helpers.

use cgka_traits::TransportEndpoint;
use marmot_app::{AccountRelayListBootstrap, AppError, MarmotAppRuntime};
use serde_json::{Value, json};

use crate::commands::CommandContext;
use crate::{
    CommandOutput, FollowsCommand, WnError, ensure_signing_capable, ensure_signing_ready,
    npub_for_account_id, parse_public_key, replaceable_list_inconclusive, validate_relay_url,
};

pub(crate) async fn follows_command(
    ctx: &CommandContext<'_>,
    command: FollowsCommand,
) -> Result<CommandOutput, WnError> {
    let CommandContext { app, runtime, .. } = *ctx;
    let account = ctx.account()?;
    match command {
        FollowsCommand::List => {
            ensure_signing_capable(&account)?;
            let follows = app
                .directory()
                .directory_entry_for_account_id(&account.account_id_hex)?
                .map(|entry| entry.follows)
                .unwrap_or_default();
            follows_output(account.account_id_hex, follows)
        }
        FollowsCommand::Check { pubkey } => {
            ensure_signing_capable(&account)?;
            let target = parse_public_key(&pubkey)?;
            let follows = app
                .directory()
                .directory_entry_for_account_id(&account.account_id_hex)?
                .map(|entry| entry.follows)
                .unwrap_or_default();
            let follows_target = follows.iter().any(|follow| follow == &target);
            Ok(CommandOutput {
                plain: format!(
                    "follows {}: {follows_target}",
                    npub_for_account_id(&target)?
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "pubkey": target,
                    "user": npub_for_account_id(&target)?,
                    "follows": follows_target,
                }),
            })
        }
        FollowsCommand::Add { pubkey } => {
            ensure_signing_ready(runtime, &account).await?;
            update_follows_command(runtime, account, ctx.relay.clone(), pubkey, true).await
        }
        FollowsCommand::Remove { pubkey } => {
            ensure_signing_ready(runtime, &account).await?;
            update_follows_command(runtime, account, ctx.relay.clone(), pubkey, false).await
        }
    }
}

async fn update_follows_command(
    runtime: &MarmotAppRuntime,
    account: marmot_account::AccountSummary,
    relay: Option<String>,
    pubkey: String,
    add: bool,
) -> Result<CommandOutput, WnError> {
    let target = parse_public_key(&pubkey)?;
    let relay = relay.ok_or(WnError::MissingRelay)?;
    let endpoint = TransportEndpoint(validate_relay_url(&relay)?);
    let follows = runtime
        .update_account_follow_list(
            &account.label,
            &target,
            add,
            vec![endpoint.clone()],
            AccountRelayListBootstrap::new(vec![endpoint.clone()], vec![endpoint.clone()]),
        )
        .await
        .map_err(|error| match error {
            AppError::FollowListUnavailable => replaceable_list_inconclusive(
                "follows",
                &account.account_id_hex,
                std::slice::from_ref(&endpoint),
            ),
            error => error.into(),
        })?;
    let _ = runtime
        .refresh_user_directory_for_account_id(&account.account_id_hex, vec![endpoint])
        .await;
    follows_output(account.account_id_hex, follows)
}

fn follows_output(account_id: String, follows: Vec<String>) -> Result<CommandOutput, WnError> {
    let follows_json = follows
        .iter()
        .map(|follow| {
            Ok(json!({
                "account_id": follow,
                "npub": npub_for_account_id(follow)?,
            }))
        })
        .collect::<Result<Vec<_>, WnError>>()?;
    Ok(CommandOutput {
        plain: if follows_json.is_empty() {
            "no follows".to_owned()
        } else {
            follows_json
                .iter()
                .filter_map(|follow| follow.get("npub").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n")
        },
        json: json!({
            "account_id": account_id,
            "npub": npub_for_account_id(&account_id)?,
            "follows": follows_json,
        }),
    })
}
