//! `relays` command namespace handlers and relay-type helpers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use cgka_traits::TransportEndpoint;
use marmot_account::AccountHome;
use marmot_app::{AccountRelayListState, AccountRelayListStatus, MarmotApp, MarmotAppRuntime};
use serde_json::json;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::{
    CommandOutput, RelaysCommand, WnError, ensure_signing_capable, ensure_signing_ready,
    npub_for_account_id, relay_endpoints, relay_lists_json, replaceable_list_inconclusive,
    resolve_account, terminal_safe_text, validate_relay_url,
};

#[derive(Default)]
pub(crate) struct RelayListEdits(Mutex<HashMap<String, Arc<AsyncMutex<()>>>>);

impl RelayListEdits {
    async fn lock(&self, account_id: &str) -> OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(lock) = locks.get(account_id) {
                Arc::clone(lock)
            } else {
                locks.entry(account_id.to_owned()).or_default().clone()
            }
        };
        lock.lock_owned().await
    }
}

pub(crate) async fn relays_command(
    account_home: &AccountHome,
    app: &MarmotApp,
    command: RelaysCommand,
    account_flag: Option<String>,
    relay: Option<String>,
) -> Result<CommandOutput, WnError> {
    let runtime = app.runtime();
    let result = relays_command_with_runtime(
        account_home,
        app,
        &runtime,
        command,
        account_flag,
        relay,
        None,
    )
    .await;
    // Shut down before the process exits: a recovery request the exit cut
    // would settle as the relay's unreachable verdict for the next process.
    runtime.shutdown().await;
    result
}

pub(crate) async fn relays_command_with_runtime(
    account_home: &AccountHome,
    app: &MarmotApp,
    runtime: &MarmotAppRuntime,
    command: RelaysCommand,
    account_flag: Option<String>,
    relay: Option<String>,
    edits: Option<&RelayListEdits>,
) -> Result<CommandOutput, WnError> {
    let account = resolve_account(account_home, account_flag)?;
    let (url, relay_type, add) = match command {
        RelaysCommand::List { relay_type } => {
            ensure_signing_capable(&account)?;
            let status = app.account_relay_list_status(&account.label)?;
            let relays = relays_for_type(&status, relay_type.as_deref())?;
            return Ok(CommandOutput {
                plain: relay_list_plain(&relays),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "relay_type": relay_type,
                    "relays": relays,
                    "relay_lists": relay_lists_json(status),
                }),
            });
        }
        RelaysCommand::Add { url, relay_type } => (url, relay_type, true),
        RelaysCommand::Remove { url, relay_type } => (url, relay_type, false),
    };
    ensure_signing_ready(runtime, &account).await?;
    // A replaceable event replaces the entire list. Hold the account's edit
    // lock until publication and the local directory update both finish.
    let _edit = match edits {
        Some(edits) => Some(edits.lock(&account.account_id_hex).await),
        None => None,
    };
    update_relay_list(app, runtime, account, relay, relay_type, url, add).await
}

async fn update_relay_list(
    app: &MarmotApp,
    runtime: &MarmotAppRuntime,
    account: marmot_account::AccountSummary,
    relay: Option<String>,
    relay_type: String,
    url: String,
    add: bool,
) -> Result<CommandOutput, WnError> {
    let relay_type = normalize_relay_type(&relay_type)?;
    let url = validate_relay_url(&url)?;
    let explicit_bootstrap = relay.map(validate_relay_url).transpose()?;
    let cached_status = app.account_relay_list_status(&account.label)?;
    let source_relays = if let Some(relay) = explicit_bootstrap {
        vec![TransportEndpoint(relay)]
    } else if !cached_status.bootstrap_relays.is_empty() {
        relay_endpoints(cached_status.bootstrap_relays)?
    } else {
        relay_endpoints(relays_for_type(&cached_status, None)?)?
    };
    let Some(bootstrap) = source_relays.first().cloned() else {
        return Err(replaceable_list_inconclusive(
            &format!("relays:{relay_type}"),
            &account.account_id_hex,
            &source_relays,
        ));
    };
    let status = app
        .directory()
        .fetch_current_account_relay_list_status_for_account_id(
            &account.account_id_hex,
            source_relays.clone(),
            Some(&relay_type),
        )
        .await?
        .ok_or_else(|| {
            replaceable_list_inconclusive(
                &format!("relays:{relay_type}"),
                &account.account_id_hex,
                &source_relays,
            )
        })?;
    // A live list is still required. If its relay is behind, edit the newer
    // cached version rather than undoing a publication we already confirmed.
    let (observed, cached) = if relay_type == "nip65" {
        (status.nip65, cached_status.nip65)
    } else {
        (status.inbox, cached_status.inbox)
    };
    let current = if cached.created_at > observed.created_at {
        cached
    } else {
        observed
    };
    let bootstrap_relays = vec![bootstrap];
    let status = if relay_type == "nip65" {
        let (mut read_relays, mut write_relays) = nip65_relay_roles(current);
        update_relay_values(&mut read_relays, &url, add);
        update_relay_values(&mut write_relays, &url, add);
        runtime
            .publish_account_nip65_relay_set(
                &account.label,
                relay_endpoints(read_relays)?,
                relay_endpoints(write_relays)?,
                bootstrap_relays,
            )
            .await?
    } else {
        let mut relays = current.relays;
        update_relay_values(&mut relays, &url, add);
        runtime
            .publish_account_relay_list_kind(
                &account.label,
                &relay_type,
                relay_endpoints(relays)?,
                bootstrap_relays,
            )
            .await?
    };
    let relays = relays_for_type(&status, Some(&relay_type))?;
    Ok(CommandOutput {
        plain: relay_list_plain(&relays),
        json: json!({
            "account_id": account.account_id_hex,
            "npub": npub_for_account_id(&account.account_id_hex)?,
            "relay_type": relay_type,
            "relays": relays,
            "relay_lists": relay_lists_json(status),
        }),
    })
}

fn nip65_relay_roles(state: AccountRelayListState) -> (Vec<String>, Vec<String>) {
    if state.read_relays.is_empty() && state.write_relays.is_empty() {
        return (state.relays.clone(), state.relays);
    }
    (state.read_relays, state.write_relays)
}

fn update_relay_values(relays: &mut Vec<String>, url: &str, add: bool) {
    if add {
        if !relays.iter().any(|relay| relay == url) {
            relays.push(url.to_owned());
        }
    } else {
        relays.retain(|relay| relay != url);
    }
    relays.sort();
    relays.dedup();
}

fn relay_list_plain(relays: &[String]) -> String {
    if relays.is_empty() {
        return "no relays".to_owned();
    }
    relays
        .iter()
        .map(|relay| terminal_safe_text(relay))
        .collect::<Vec<_>>()
        .join("\n")
}

fn relays_for_type(
    status: &AccountRelayListStatus,
    relay_type: Option<&str>,
) -> Result<Vec<String>, WnError> {
    match relay_type.map(normalize_relay_type).transpose()?.as_deref() {
        Some("nip65") => Ok(status.nip65.relays.clone()),
        Some("inbox") => Ok(status.inbox.relays.clone()),
        None => {
            let mut relays = status.default_relays.clone();
            relays.extend(status.inbox.relays.clone());
            relays.sort();
            relays.dedup();
            Ok(relays)
        }
        Some(_) => unreachable!("normalize_relay_type constrains values"),
    }
}

fn normalize_relay_type(value: &str) -> Result<String, WnError> {
    match value {
        "nip65" => Ok("nip65".to_owned()),
        "inbox" => Ok("inbox".to_owned()),
        _ => Err(WnError::InvalidRelayType(value.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nip65_update_preserves_unmodified_directional_relays() {
        let state = AccountRelayListState {
            kind: 10_002,
            created_at: 0,
            relays: vec!["wss://both.example".into(), "wss://write.example".into()],
            read_relays: vec!["wss://both.example".into(), "wss://read.example".into()],
            write_relays: vec!["wss://both.example".into(), "wss://write.example".into()],
        };

        let (mut read_relays, mut write_relays) = nip65_relay_roles(state);
        update_relay_values(&mut read_relays, "wss://new.example", true);
        update_relay_values(&mut write_relays, "wss://new.example", true);

        assert_eq!(
            read_relays,
            vec![
                "wss://both.example",
                "wss://new.example",
                "wss://read.example",
            ]
        );
        assert_eq!(
            write_relays,
            vec![
                "wss://both.example",
                "wss://new.example",
                "wss://write.example",
            ]
        );
    }

    #[test]
    fn relay_list_plain_sanitizes_endpoints_and_keeps_row_separators() {
        assert_eq!(relay_list_plain(&[]), "no relays");
        assert_eq!(
            relay_list_plain(&[
                "wss://relay.example\u{1b}]8;;https://evil.example\u{7}".to_owned(),
                "wss://other.example".to_owned()
            ]),
            "wss://relay.example]8;;https://evil.example\nwss://other.example"
        );
    }
}
