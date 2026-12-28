//! `create-identity` / `login` / `whoami` / `account(s)` command namespace handlers and helpers.

use cgka_traits::TransportEndpoint;
use marmot_account::AccountHome;
use marmot_app::{
    AccountRelayListStatus, AccountSetupRequest, AccountSetupResult, AppError, AppStatus,
    MarmotApp, MarmotAppRuntime, MissingRelayListKind,
};
use serde_json::{Value, json};

use crate::commands::CommandContext;
use crate::commands::nip46::{self, nip46_session_summary_json, signing_mode_str};
use crate::{
    AccountCommand, CliRuntimeInfo, CommandOutput, ImportBunkerUri, ImportNsec, Nip46Command,
    SecretStoreKind, WnError, account_selector_or_default, npub_for_account_id, parse_public_key,
    profile_display_name, relay_endpoints, relay_lists_json, resolve_account,
    terminal_safe_json_display, terminal_safe_text,
};

/// The relays an account is set up with.
#[derive(Default)]
pub(crate) struct SetupRelays {
    /// Its own, which its relay lists name.
    pub(crate) account: Vec<String>,
    /// Where to look for what it has published.
    pub(crate) discovery: Vec<String>,
}

impl SetupRelays {
    /// `relay` for both, or nothing.
    pub(crate) fn only(relay: Option<String>) -> Self {
        let relays = Vec::from_iter(relay);
        Self {
            account: relays.clone(),
            discovery: relays,
        }
    }

    /// The account and the discovery relays, with those of `defaults` for a
    /// list that the command does not name.
    pub(crate) fn resolve(
        self,
        defaults: &Self,
    ) -> Result<(Vec<TransportEndpoint>, Vec<TransportEndpoint>), WnError> {
        let named_or = |named: Vec<String>, default: &[String]| {
            let relays = if named.is_empty() {
                default.to_vec()
            } else {
                named
            };
            relay_endpoints(relays)
        };
        let account = named_or(self.account, &defaults.account)?;
        let discovery = named_or(self.discovery, &defaults.discovery)?;
        if account.is_empty() && discovery.is_empty() {
            return Err(WnError::MissingRelay);
        }
        Ok((account, discovery))
    }
}

pub(crate) async fn create_identity_command(
    ctx: &CommandContext<'_>,
) -> Result<CommandOutput, WnError> {
    create_or_import_account(ctx, None, None, SetupRelays::default(), false, true).await
}

pub(crate) async fn login_command(
    ctx: &CommandContext<'_>,
    identity: Option<String>,
    import_nsec: Option<ImportNsec>,
) -> Result<CommandOutput, WnError> {
    if identity.is_none() && import_nsec.is_none() {
        return Err(WnError::MissingLoginIdentity);
    }
    create_or_import_account(
        ctx,
        identity,
        import_nsec,
        SetupRelays::default(),
        true,
        true,
    )
    .await
}

pub(crate) fn whoami_command(
    account_home: &AccountHome,
    app: &MarmotApp,
    runtime_info: CliRuntimeInfo,
    account_flag: Option<String>,
) -> Result<CommandOutput, WnError> {
    if account_flag.is_some() {
        let account = resolve_account(account_home, account_flag)?;
        let status = if account.can_sign() {
            wn_status_json(
                account_home,
                &account,
                app.status(&account.label)?,
                &runtime_info,
            )?
        } else {
            public_account_status_json(
                &account,
                app.directory()
                    .account_relay_list_status_for_account_id(&account.account_id_hex)?,
            )?
        };
        return Ok(CommandOutput {
            plain: terminal_safe_json_display(
                &serde_json::to_string_pretty(&status)
                    .expect("JSON response serialization cannot fail"),
            ),
            json: status,
        });
    }

    accounts_list_output(account_home, app)
}

fn accounts_list_output(
    account_home: &AccountHome,
    app: &MarmotApp,
) -> Result<CommandOutput, WnError> {
    let accounts = account_home.accounts()?;
    let accounts_json = accounts
        .into_iter()
        .map(|account| account_summary_json(app, account))
        .collect::<Result<Vec<_>, _>>()?;
    let plain = if accounts_json.is_empty() {
        "no accounts".to_owned()
    } else {
        accounts_json
            .iter()
            .map(|account| {
                format!(
                    "{} {} local-signing={} external-signing={}",
                    account_display_name_or_npub(account),
                    account
                        .get("account_id")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    account
                        .get("local_signing")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    account
                        .get("external_signing")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    Ok(CommandOutput {
        plain,
        json: json!({ "accounts": accounts_json }),
    })
}

pub(crate) async fn logout_command(
    runtime: &MarmotAppRuntime,
    pubkey: String,
) -> Result<CommandOutput, WnError> {
    let account_id = parse_public_key(&pubkey)?;
    runtime.accounts().remove_account(&account_id).await?;
    Ok(CommandOutput {
        plain: format!("logged out {}", npub_for_account_id(&account_id)?),
        json: json!({
            "account_id": account_id,
            "npub": npub_for_account_id(&account_id)?,
            "logged_out": true,
        }),
    })
}

pub(crate) fn export_nsec_command(_pubkey: String) -> Result<CommandOutput, WnError> {
    Err(WnError::PrivateKeyExportDisabled)
}

async fn create_or_import_account(
    ctx: &CommandContext<'_>,
    identity: Option<String>,
    import_nsec: Option<ImportNsec>,
    relays: SetupRelays,
    publish_missing_relay_lists: bool,
    publish_initial_key_package: bool,
) -> Result<CommandOutput, WnError> {
    let adds_public_account = identity.is_some() && import_nsec.is_none();
    if adds_public_account && !relays.account.is_empty() {
        return Err(WnError::PublicAccountCannotSign);
    }
    let creates_new_private_key = identity.is_none() && import_nsec.is_none();
    let (default_relays, bootstrap_relays) = relays.resolve(&ctx.setup_relays)?;
    if creates_new_private_key && default_relays.is_empty() {
        return Err(WnError::MissingRelay);
    }
    let setup = ctx
        .runtime
        .create_or_import_account(AccountSetupRequest {
            identity,
            import_nsec: import_nsec.map(ImportNsec::into_inner),
            default_relays,
            discovery_relays: bootstrap_relays.clone(),
            bootstrap_relays,
            inbox_relays: Vec::new(),
            publish_missing_relay_lists,
            publish_initial_key_package,
            selected_relays_only: false,
        })
        .await
        .map_err(map_account_setup_error)?;
    account_setup_command_output(setup)
}

fn account_setup_command_output(setup: AccountSetupResult) -> Result<CommandOutput, WnError> {
    let key_package_plain = setup
        .key_package_bytes
        .map(|bytes| format!(" key-package-bytes={bytes}"))
        .unwrap_or_default();
    Ok(CommandOutput {
        plain: format!(
            "created identity {} local-signing={} relay-lists={}{}",
            npub_for_account_id(&setup.account.account_id_hex)?,
            setup.account.local_signing,
            relay_setup_plain(&setup.relay_lists),
            key_package_plain
        ),
        json: json!({
            "account_id": setup.account.account_id_hex,
            "npub": npub_for_account_id(&setup.account.account_id_hex)?,
            "local_signing": setup.account.local_signing,
            "external_signing": setup.account.external_signing,
            "signing_mode": signing_mode_str(&setup.account),
            "relay_lists": relay_lists_json(setup.relay_lists),
            "key_package": setup.key_package_bytes.map(|bytes| json!({
                "published": true,
                "bytes": bytes,
            })),
            "profile": setup.profile,
        }),
    })
}

pub(crate) fn map_account_setup_error(err: AppError) -> WnError {
    if let AppError::MissingRelayLists(missing) = &err {
        let status = missing_relay_list_status(missing.clone());
        return WnError::MissingRelayLists(missing.clone(), Box::new(status));
    }
    err.into()
}

fn missing_relay_list_status(missing: Vec<MissingRelayListKind>) -> AccountRelayListStatus {
    AccountRelayListStatus {
        complete: false,
        missing,
        default_relays: Vec::new(),
        bootstrap_relays: Vec::new(),
        nip65: marmot_app::AccountRelayListState::empty_for_kind(10002),
        inbox: marmot_app::AccountRelayListState::empty_for_kind(10050),
    }
}

/// The account commands that run on an app runtime.
pub(crate) async fn account_command(
    ctx: &CommandContext<'_>,
    command: AccountCommand,
    import_nsec: Option<ImportNsec>,
    import_bunker: Option<ImportBunkerUri>,
) -> Result<CommandOutput, WnError> {
    match command {
        AccountCommand::Create {
            identity,
            nsec_stdin: _,
            default_relays,
            bootstrap_relays,
            publish_missing_relay_lists,
        } => {
            let relays = SetupRelays {
                account: default_relays,
                discovery: bootstrap_relays,
            };
            create_or_import_account(
                ctx,
                identity,
                import_nsec,
                relays,
                publish_missing_relay_lists,
                false,
            )
            .await
        }
        AccountCommand::Nip46 { command } => {
            nip46::nip46_command(ctx, command, import_bunker).await
        }
        AccountCommand::List
        | AccountCommand::Status { .. }
        | AccountCommand::RelayLists { .. } => {
            unreachable!("`local_account_command` answers the commands that need no runtime")
        }
    }
}

/// The account commands that need no app runtime.
pub(crate) async fn local_account_command(
    account_home: &AccountHome,
    app: &MarmotApp,
    command: AccountCommand,
    runtime_info: CliRuntimeInfo,
    account_flag: Option<String>,
) -> Result<CommandOutput, WnError> {
    match command {
        AccountCommand::List => accounts_list_output(account_home, app),
        AccountCommand::Status { account } => {
            let account = resolve_account(account_home, account.or(account_flag))?;
            if !account.can_sign() {
                let relay_lists = app
                    .directory()
                    .account_relay_list_status_for_account_id(&account.account_id_hex)?;
                let json = public_account_status_json(&account, relay_lists)?;
                return Ok(CommandOutput {
                    plain: terminal_safe_json_display(
                        &serde_json::to_string_pretty(&json)
                            .expect("JSON response serialization cannot fail"),
                    ),
                    json,
                });
            }
            let status = app.status(&account.label)?;
            let json = wn_status_json(account_home, &account, status, &runtime_info)?;
            Ok(CommandOutput {
                plain: terminal_safe_json_display(
                    &serde_json::to_string_pretty(&json)
                        .expect("JSON response serialization cannot fail"),
                ),
                json,
            })
        }
        AccountCommand::RelayLists {
            account,
            bootstrap_relays,
        } => {
            let account_id = account_selector_or_default(account_home, account, account_flag)?;
            let relay_lists = relay_list_status_for_account_id(
                app,
                &account_id,
                relay_endpoints(bootstrap_relays)?,
            )
            .await?;
            Ok(CommandOutput {
                plain: relay_setup_plain(&relay_lists),
                json: json!({
                    "account_id": account_id,
                    "npub": npub_for_account_id(&account_id)?,
                    "relay_lists": relay_lists_json(relay_lists),
                }),
            })
        }
        AccountCommand::Nip46 {
            command: Nip46Command::Status { account },
        } => nip46::nip46_status_command(account_home, account_flag, account),
        AccountCommand::Create { .. } | AccountCommand::Nip46 { .. } => {
            unreachable!("`account_command` answers the commands that run on a runtime")
        }
    }
}

fn relay_setup_plain(status: &AccountRelayListStatus) -> String {
    if status.complete {
        "complete".to_owned()
    } else {
        format!(
            "missing:{}",
            status
                .missing
                .iter()
                .map(|k| k.token())
                .collect::<Vec<_>>()
                .join(",")
        )
    }
}

async fn relay_list_status_for_account_id(
    app: &MarmotApp,
    account_id: &str,
    bootstrap_relays: Vec<TransportEndpoint>,
) -> Result<AccountRelayListStatus, WnError> {
    if bootstrap_relays.is_empty() {
        Ok(app
            .directory()
            .account_relay_list_status_for_account_id(account_id)?)
    } else {
        Ok(app
            .directory()
            .fetch_account_relay_list_status_for_account_id(account_id, bootstrap_relays)
            .await?)
    }
}

fn account_summary_json(
    app: &MarmotApp,
    account: marmot_account::AccountSummary,
) -> Result<Value, WnError> {
    let profile = app
        .directory()
        .directory_entry_for_account_id(&account.account_id_hex)
        .ok()
        .flatten()
        .and_then(|entry| entry.profile);
    let display_name = profile_display_name(profile.as_ref());
    let signing_mode = signing_mode_str(&account);
    Ok(json!({
        "account_id": account.account_id_hex,
        "npub": npub_for_account_id(&account.account_id_hex)?,
        "display_name": display_name,
        "profile": profile,
        "local_signing": account.local_signing,
        "external_signing": account.external_signing,
        "signing_mode": signing_mode,
    }))
}

fn account_display_name_or_npub(account: &Value) -> String {
    account
        .get("display_name")
        .and_then(Value::as_str)
        .map(terminal_safe_text)
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            account
                .get("npub")
                .and_then(Value::as_str)
                .map(terminal_safe_text)
        })
        .unwrap_or_default()
}

fn wn_status_json(
    account_home: &AccountHome,
    account: &marmot_account::AccountSummary,
    status: AppStatus,
    runtime_info: &CliRuntimeInfo,
) -> Result<Value, WnError> {
    let mut value = json!({
        "account_id": status.account_id_hex,
        "npub": npub_for_account_id(&status.account_id_hex)?,
        "local_signing": account.local_signing,
        "external_signing": account.external_signing,
        "signing_mode": signing_mode_str(account),
        "transport": status.transport,
        "groups": status.groups,
        "seen_events": status.seen_events,
        "counts": {
            "groups": status.group_count,
            "messages": status.message_count,
            "seen_events": status.seen_events,
        },
        "secret_store": secret_store_json(runtime_info),
        "projections": status.projections,
        "relay_lists": relay_lists_json(status.relay_lists),
    });
    if account.external_signing
        && let Some(object) = value.as_object_mut()
    {
        object.insert(
            "nip46".to_owned(),
            nip46_session_summary_json(account_home, account, None),
        );
    }
    Ok(value)
}

fn secret_store_json(runtime_info: &CliRuntimeInfo) -> Value {
    match runtime_info.secret_store {
        SecretStoreKind::File => json!({
            "backend": runtime_info.secret_store.as_str(),
        }),
        SecretStoreKind::Keychain => json!({
            "backend": runtime_info.secret_store.as_str(),
            "service": runtime_info.keychain_service,
        }),
    }
}

fn public_account_status_json(
    account: &marmot_account::AccountSummary,
    relay_lists: AccountRelayListStatus,
) -> Result<Value, WnError> {
    Ok(json!({
        "account_id": account.account_id_hex,
        "npub": npub_for_account_id(&account.account_id_hex)?,
        "local_signing": false,
        "external_signing": false,
        "signing_mode": "public",
        "relay_lists": relay_lists_json(relay_lists),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_relay_list_that_a_command_leaves_out_comes_from_the_defaults() {
        let relays = |account: Option<&str>, discovery: Option<&str>| SetupRelays {
            account: account.map(str::to_owned).into_iter().collect(),
            discovery: discovery.map(str::to_owned).into_iter().collect(),
        };
        let [own, lookup, named] = [
            "wss://own.example",
            "wss://lookup.example",
            "wss://x.example",
        ];
        for (command, account, discovery) in [
            (relays(None, None), own, lookup),
            (relays(Some(named), None), named, lookup),
            (relays(None, Some(named)), own, named),
        ] {
            let resolved = command.resolve(&relays(Some(own), Some(lookup)));
            let expected = (vec![account.into()], vec![discovery.into()]);
            assert_eq!(resolved.expect("valid relays"), expected);
        }
        let nothing = relays(None, None).resolve(&SetupRelays::only(None));
        assert!(matches!(nothing, Err(WnError::MissingRelay)));
    }

    #[test]
    fn account_display_name_falls_back_when_sanitized_label_is_blank() {
        let named = json!({
            "display_name": "ali\u{1b}]0;pwn\u{7}ce",
            "npub": "npub1example"
        });
        assert_eq!(account_display_name_or_npub(&named), "ali]0;pwnce");

        let controls_only = json!({
            "display_name": "\u{1b}\u{7}\u{202e}",
            "npub": "npub1fallback"
        });
        assert_eq!(
            account_display_name_or_npub(&controls_only),
            "npub1fallback"
        );
    }

    #[test]
    fn account_pretty_json_plain_dump_uses_terminal_safe_json_display() {
        let dir = tempfile::tempdir().expect("temp home");
        let home = AccountHome::open(dir.path());
        let account = home.create_account("alice").expect("create account");
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let output = whoami_command(
            &home,
            &app,
            CliRuntimeInfo {
                secret_store: SecretStoreKind::Keychain,
                keychain_service: "work\u{202e}service".to_owned(),
            },
            Some(account.account_id_hex),
        )
        .expect("render account status");

        assert_eq!(
            output.json["secret_store"]["service"],
            "work\u{202e}service"
        );
        assert!(output.plain.contains("\"service\": \"workservice\""));
        assert!(!output.plain.contains('\u{202e}'));
    }
}
