//! NIP-46 remote-signer login, pairing, re-registration, inspection, and removal handlers.

use std::io::{BufRead, IsTerminal, Write};

use marmot_account::{AccountHome, AccountSummary, Nip46SessionRecord};
use marmot_app::{AppError, Nip46Session, Nip46Status};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::args::{Nip46Command, Nip46PairArgs};
use crate::commands::account::{SetupRelays, map_account_setup_error};
use crate::commands::{CommandContext, RuntimeHost};
use crate::{
    CommandOutput, ImportBunkerUri, WnError, npub_for_account_id, relay_endpoints,
    relay_lists_json, resolve_account, terminal_safe_json_display, terminal_safe_text,
};

pub(crate) const DEFAULT_NIP46_CLIENT_NAME: &str = "White Noise CLI";

/// [`Nip46Session`] refuses a pairing that names more.
const MAX_SIGNER_RELAYS: usize = 16;

/// Returns true when `value` carries a NIP-46 URI scheme (`bunker://` or `nostrconnect://`).
pub(crate) fn is_nip46_uri(value: &str) -> bool {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("bunker://") || lower.starts_with("nostrconnect://")
}

/// Returns true when a raw CLI argv token passes a `bunker://` or `nostrconnect://` URI
/// directly (or as `--flag=<uri>`). Used to keep secrets out of clap parse errors.
pub(crate) fn contains_nip46_uri_arg(arg: &str) -> bool {
    if is_nip46_uri(arg) {
        return true;
    }
    arg.split_once('=')
        .is_some_and(|(_, value)| is_nip46_uri(value))
}

pub(crate) fn is_bunker_uri(value: &str) -> bool {
    value.trim().to_ascii_lowercase().starts_with("bunker://")
}

/// Validate `--bunker-stdin` / `--nostrconnect` flags for `accounts nip46 login|register`.
pub(crate) fn validate_nip46_pair_flags(
    command: &'static str,
    pair: &Nip46PairArgs,
) -> Result<(), WnError> {
    if pair.bunker_stdin && pair.nostrconnect {
        return Err(WnError::ConflictingLoginInput { command });
    }
    if !pair.bunker_stdin && !pair.nostrconnect {
        return Err(WnError::MissingNip46Mode { command });
    }
    if pair.bunker_stdin && !pair.signer_relays.is_empty() {
        return Err(WnError::ConflictingLoginInput { command });
    }
    Ok(())
}

/// Review and confirm NIP-46 permissions on the client before connecting or forwarding to `wnd`.
///
/// Requires either explicit `--approve-permissions` or an affirmative interactive TTY answer
/// against the exact version and grant list returned by `Nip46Session::permissions()`.
pub(crate) fn obtain_nip46_permission_consent(
    approve_permissions: bool,
    stdin_consumed: bool,
) -> Result<(), WnError> {
    if approve_permissions {
        return Ok(());
    }
    let permissions = Nip46Session::permissions();
    if !std::io::stderr().is_terminal() {
        return Err(WnError::Nip46PermissionApprovalRequired {
            version: permissions.version,
            grants: permissions.grants,
        });
    }

    if !stdin_consumed && std::io::stdin().is_terminal() {
        let mut stderr = std::io::stderr().lock();
        let mut stdin = std::io::stdin().lock();
        return prompt_permission_consent(&mut stderr, &mut stdin, permissions);
    }

    #[cfg(unix)]
    if let Ok(mut tty) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    {
        let mut writer = tty.try_clone()?;
        let mut reader = std::io::BufReader::new(&mut tty);
        return prompt_permission_consent(&mut writer, &mut reader, permissions);
    }

    Err(WnError::Nip46PermissionApprovalRequired {
        version: permissions.version,
        grants: permissions.grants,
    })
}

fn prompt_permission_consent<W: Write, R: BufRead>(
    writer: &mut W,
    reader: &mut R,
    permissions: marmot_app::Nip46Permissions,
) -> Result<(), WnError> {
    writeln!(
        writer,
        "NIP-46 remote signer permissions (version {}):",
        permissions.version
    )?;
    for grant in &permissions.grants {
        writeln!(writer, "  - {grant}")?;
    }
    write!(writer, "Approve these NIP-46 permissions? [y/N]: ")?;
    writer.flush()?;
    let mut response = String::new();
    let bytes = reader.read_line(&mut response)?;
    if bytes > 0 && matches!(response.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Ok(());
    }
    Err(WnError::Nip46PermissionApprovalRequired {
        version: permissions.version,
        grants: permissions.grants,
    })
}

pub(crate) fn write_pairing_offer_to_stderr(uri: &str) -> Result<(), WnError> {
    let mut stderr = std::io::stderr().lock();
    writeln!(
        stderr,
        "Open or scan this NIP-46 nostrconnect URI in your remote signer:\n{}",
        terminal_safe_text(uri)
    )?;
    stderr.flush()?;
    Ok(())
}

/// The `accounts nip46` commands that run on an app runtime.
pub(crate) async fn nip46_command(
    ctx: &CommandContext<'_>,
    command: Nip46Command,
    import_bunker: Option<ImportBunkerUri>,
) -> Result<CommandOutput, WnError> {
    match command {
        Nip46Command::Login {
            pair,
            relay: _,
            default_relays,
            bootstrap_relays,
        } => {
            let relays = SetupRelays {
                account: default_relays,
                discovery: bootstrap_relays,
            };
            nip46_login_command(ctx, "accounts nip46 login", pair, relays, import_bunker).await
        }
        Nip46Command::Register { account, pair } => {
            nip46_register_command(ctx, account, pair, import_bunker).await
        }
        Nip46Command::Remove { account } => nip46_remove_command(ctx, account).await,
        Nip46Command::Status { .. } => {
            unreachable!("`local_account_command` answers the commands that need no runtime")
        }
    }
}

pub(crate) async fn nip46_login_command(
    ctx: &CommandContext<'_>,
    command: &'static str,
    pair: Nip46PairArgs,
    relays: SetupRelays,
    import_bunker: Option<ImportBunkerUri>,
) -> Result<CommandOutput, WnError> {
    validate_nip46_pair_flags(command, &pair)?;
    let (default_relays, bootstrap_relays) = relays.resolve(&ctx.setup_relays)?;
    let fallback_signer_relays = default_relays
        .iter()
        .chain(bootstrap_relays.iter())
        .map(|endpoint| endpoint.0.clone())
        .collect::<Vec<_>>();
    let session =
        connect_nip46_session(ctx, command, &pair, fallback_signer_relays, import_bunker).await?;

    let account = match ctx
        .runtime
        .nip46_login(
            session.clone(),
            default_relays,
            bootstrap_relays,
            Vec::new(),
            false,
        )
        .await
    {
        Ok(account) => account,
        Err(err) => {
            session.cancel();
            return Err(map_account_setup_error(err));
        }
    };

    let relay_lists = ctx
        .app
        .directory()
        .account_relay_list_status_for_account_id(&account.account_id_hex)?;
    let npub = npub_for_account_id(&account.account_id_hex)?;
    let nip46 = nip46_session_summary_json(ctx.account_home, &account, Some(&session));
    Ok(CommandOutput {
        plain: format!(
            "logged in {} local-signing={} external-signing={}",
            npub, account.local_signing, account.external_signing
        ),
        json: json!({
            "account_id": account.account_id_hex,
            "npub": npub,
            "local_signing": account.local_signing,
            "external_signing": account.external_signing,
            "signing_mode": signing_mode_str(&account),
            "relay_lists": relay_lists_json(relay_lists),
            "nip46": nip46,
        }),
    })
}

async fn nip46_register_command(
    ctx: &CommandContext<'_>,
    target_account: Option<String>,
    pair: Nip46PairArgs,
    import_bunker: Option<ImportBunkerUri>,
) -> Result<CommandOutput, WnError> {
    let command = "accounts nip46 register";
    validate_nip46_pair_flags(command, &pair)?;
    let account = resolve_account(
        ctx.account_home,
        target_account.or_else(|| ctx.account_flag.clone()),
    )?;
    if !account.external_signing {
        return Err(WnError::Nip46RequiresExternalAccount(
            account.account_id_hex,
        ));
    }
    let relays = &ctx.setup_relays;
    let fallback_signer_relays = [relays.account.clone(), relays.discovery.clone()].concat();
    let session =
        connect_nip46_session(ctx, command, &pair, fallback_signer_relays, import_bunker).await?;
    if let Err(err) = ctx
        .runtime
        .nip46_register(&account.account_id_hex, session.clone())
        .await
    {
        session.cancel();
        return Err(err.into());
    }
    let npub = npub_for_account_id(&account.account_id_hex)?;
    let nip46 = nip46_session_summary_json(ctx.account_home, &account, Some(&session));
    Ok(CommandOutput {
        plain: format!("registered NIP-46 remote signer for {npub}"),
        json: json!({
            "account_id": account.account_id_hex,
            "npub": npub,
            "local_signing": account.local_signing,
            "external_signing": account.external_signing,
            "signing_mode": signing_mode_str(&account),
            "registered": true,
            "nip46": nip46,
        }),
    })
}

/// Read-only inspection of persisted NIP-46 session metadata without calling `nip46_resume`
/// (which would rebuild a remotely logged-out or cancelled session).
pub(crate) fn nip46_status_command(
    account_home: &AccountHome,
    account_flag: Option<String>,
    target_account: Option<String>,
) -> Result<CommandOutput, WnError> {
    let account = resolve_account(account_home, target_account.or(account_flag))?;
    let npub = npub_for_account_id(&account.account_id_hex)?;
    let nip46 = nip46_session_summary_json(account_home, &account, None);
    let json = json!({
        "account_id": account.account_id_hex,
        "npub": npub,
        "local_signing": account.local_signing,
        "external_signing": account.external_signing,
        "signing_mode": signing_mode_str(&account),
        "nip46": nip46,
    });
    Ok(CommandOutput {
        plain: terminal_safe_json_display(
            &serde_json::to_string_pretty(&json).expect("JSON response serialization cannot fail"),
        ),
        json,
    })
}

async fn nip46_remove_command(
    ctx: &CommandContext<'_>,
    target_account: Option<String>,
) -> Result<CommandOutput, WnError> {
    let account = resolve_account(
        ctx.account_home,
        target_account.or_else(|| ctx.account_flag.clone()),
    )?;
    if !account.external_signing {
        return Err(WnError::Nip46RequiresExternalAccount(
            account.account_id_hex,
        ));
    }
    ctx.runtime.nip46_remove(&account.account_id_hex).await?;
    let npub = npub_for_account_id(&account.account_id_hex)?;
    Ok(CommandOutput {
        plain: format!("removed NIP-46 session for {npub} (encrypted history preserved)"),
        json: json!({
            "account_id": account.account_id_hex,
            "npub": npub,
            "local_signing": account.local_signing,
            "external_signing": account.external_signing,
            "signing_mode": signing_mode_str(&account),
            "removed": true,
            "history_preserved": true,
        }),
    })
}

/// Cancels an unbound `Nip46Session` if the pairing future is dropped early (for example,
/// when a client disconnects or hits Ctrl-C while awaiting `pairing_offer` or `connect`).
struct CancelOnDrop(Option<Nip46Session>);

impl CancelOnDrop {
    fn session(&self) -> &Nip46Session {
        self.0
            .as_ref()
            .expect("CancelOnDrop session is present until disarmed")
    }

    fn disarm(mut self) -> Nip46Session {
        self.0
            .take()
            .expect("CancelOnDrop session is present until disarmed")
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(session) = self.0.take() {
            session.cancel();
        }
    }
}

async fn connect_nip46_session(
    ctx: &CommandContext<'_>,
    command: &'static str,
    pair: &Nip46PairArgs,
    fallback_signer_relays: Vec<String>,
    import_bunker: Option<ImportBunkerUri>,
) -> Result<Nip46Session, WnError> {
    // The caller could not be shown the offer, so do not connect for it.
    if pair.nostrconnect
        && let RuntimeHost::Daemon {
            pairing_offers: None,
            ..
        } = ctx.host
    {
        return Err(WnError::MissingNip46Mode { command });
    }
    if !pair.approve_permissions {
        let permissions = Nip46Session::permissions();
        return Err(WnError::Nip46PermissionApprovalRequired {
            version: permissions.version,
            grants: permissions.grants,
        });
    }
    let client_name = pair
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(DEFAULT_NIP46_CLIENT_NAME);
    let config_json = build_nip46_config_json(
        command,
        pair,
        fallback_signer_relays,
        client_name,
        import_bunker,
    )?;
    let guard = CancelOnDrop(Some(ctx.runtime.nip46_new(&config_json)?));
    let reviewed = guard.session().review_permissions();
    guard
        .session()
        .approve_permissions(reviewed.version, reviewed.grants)
        .map_err(AppError::from)?;
    if pair.nostrconnect {
        let offer = guard
            .session()
            .pairing_offer()
            .await
            .map_err(AppError::from)?;
        match ctx.host {
            RuntimeHost::OneShot => write_pairing_offer_to_stderr(&offer)?,
            // Never on the daemon's own stderr, which is its log.
            RuntimeHost::Daemon { pairing_offers, .. } => {
                let _ = pairing_offers.map(|offers| offers.send(offer));
            }
        }
    }
    guard
        .session()
        .connect_async()
        .await
        .map_err(AppError::from)?;
    Ok(guard.disarm())
}

fn build_nip46_config_json(
    command: &'static str,
    pair: &Nip46PairArgs,
    fallback_signer_relays: Vec<String>,
    client_name: &str,
    import_bunker: Option<ImportBunkerUri>,
) -> Result<Zeroizing<String>, WnError> {
    if pair.bunker_stdin {
        let uri = import_bunker
            .ok_or(WnError::MissingBunkerStdin { command })?
            .into_inner();
        let config = serde_json::to_string(&json!({
            "uri": uri.as_str(),
            "name": client_name,
        }))?;
        return Ok(Zeroizing::new(config));
    }

    let relays = if pair.signer_relays.is_empty() {
        let mut relays = relay_endpoints(fallback_signer_relays)?;
        relays.truncate(MAX_SIGNER_RELAYS);
        relays
    } else {
        relay_endpoints(pair.signer_relays.clone())?
    };
    let relays = relays
        .into_iter()
        .map(|endpoint| endpoint.0)
        .collect::<Vec<_>>();
    if relays.is_empty() {
        return Err(WnError::MissingNip46SignerRelays);
    }
    let config = serde_json::to_string(&json!({
        "relays": relays,
        "name": client_name,
    }))?;
    Ok(Zeroizing::new(config))
}

pub(crate) fn signing_mode_str(account: &AccountSummary) -> &'static str {
    if account.local_signing {
        "local"
    } else if account.external_signing {
        "external"
    } else {
        "public"
    }
}

/// Non-secret NIP-46 summary for `accounts nip46 status` and `accounts status`.
///
/// Drops loaded secret communication keys immediately and never includes secrets,
/// pairing URIs, or `auth_url` challenges.
pub(crate) fn nip46_session_summary_json(
    account_home: &AccountHome,
    account: &AccountSummary,
    live_session: Option<&Nip46Session>,
) -> Value {
    if !account.external_signing {
        return Value::Null;
    }
    let persisted = account_home
        .load_nip46_session(&account.label)
        .map(|loaded| loaded.map(|(_keys, record)| record));
    match persisted {
        Ok(Some(record)) => nip46_record_json(record, live_session.map(Nip46Session::status)),
        Ok(None) => json!({
            "configured": false,
            "runtime_state": live_session.map(|s| s.status().state),
        }),
        Err(_) => json!({
            "configured": false,
            "storage_error": true,
        }),
    }
}

fn nip46_record_json(record: Nip46SessionRecord, status: Option<Nip46Status>) -> Value {
    let runtime = status.map(|status| {
        json!({
            "state": status.state,
            "last_error": status.last_error,
            "generation": status.generation,
            "auth_required": status.auth_url.is_some(),
        })
    });
    json!({
        "configured": true,
        "remote_signer_public_key": record.remote_signer_public_key,
        "client_public_key": record.client_public_key,
        "relays": record.relays,
        "client_name": record.name,
        "permission_version": record.permission_version,
        "permissions": record.permissions,
        "runtime": runtime,
    })
}

pub(crate) fn nip46_pair_command_and_args(
    command: &crate::Command,
) -> Option<(&'static str, &Nip46PairArgs)> {
    match command {
        crate::Command::Login { nip46, .. } if nip46.bunker_stdin || nip46.nostrconnect => {
            Some(("login", nip46))
        }
        crate::Command::Account {
            command: crate::AccountCommand::Nip46 { command },
        }
        | crate::Command::Accounts {
            command: crate::AccountCommand::Nip46 { command },
        } => match command {
            Nip46Command::Login { pair, .. } => Some(("accounts nip46 login", pair)),
            Nip46Command::Register { pair, .. } => Some(("accounts nip46 register", pair)),
            Nip46Command::Status { .. } | Nip46Command::Remove { .. } => None,
        },
        _ => None,
    }
}

pub(crate) fn nip46_pair_args_mut(command: &mut crate::Command) -> Option<&mut Nip46PairArgs> {
    match command {
        crate::Command::Login { nip46, .. } if nip46.bunker_stdin || nip46.nostrconnect => {
            Some(nip46)
        }
        crate::Command::Account {
            command:
                crate::AccountCommand::Nip46 {
                    command: Nip46Command::Login { pair, .. } | Nip46Command::Register { pair, .. },
                },
        }
        | crate::Command::Accounts {
            command:
                crate::AccountCommand::Nip46 {
                    command: Nip46Command::Login { pair, .. } | Nip46Command::Register { pair, .. },
                },
        } => Some(pair),
        _ => None,
    }
}

/// Returns true when the command is a `--nostrconnect` pairing command that streams its
/// pairing offer before awaiting remote connection.
pub(crate) fn is_nip46_nostrconnect_command(command: &crate::Command) -> bool {
    nip46_pair_command_and_args(command).is_some_and(|(_, pair)| pair.nostrconnect)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn interactive_permission_prompt_requires_explicit_yes() {
        let perms = Nip46Session::permissions();
        let mut out = Vec::new();
        let mut yes = Cursor::new(b"y\n".as_slice());
        prompt_permission_consent(&mut out, &mut yes, perms.clone())
            .expect("explicit y approves permissions");
        let rendered = String::from_utf8(out).expect("utf8");
        assert!(rendered.contains("sign_event:450"));
        assert!(rendered.contains("sign_event:490"));
        assert!(rendered.contains("nip44_decrypt"));

        for input in [b"\n".as_slice(), b"n\n".as_slice(), b"maybe\n".as_slice()] {
            let mut out = Vec::new();
            let mut reader = Cursor::new(input);
            let err = prompt_permission_consent(&mut out, &mut reader, perms.clone())
                .expect_err("non-yes must reject");
            assert!(matches!(
                err,
                WnError::Nip46PermissionApprovalRequired { .. }
            ));
        }
    }

    #[test]
    fn many_account_relays_still_make_a_pairing_that_a_session_accepts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let app = marmot_app::MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let runtime = app.runtime();
        let relays = (0..=MAX_SIGNER_RELAYS).map(|n| format!("wss://relay-{n}.example"));
        let relays = Vec::from_iter(relays);
        let config = |named: Vec<String>, fallback| {
            let pair = Nip46PairArgs {
                nostrconnect: true,
                signer_relays: named,
                ..Default::default()
            };
            build_nip46_config_json("login", &pair, fallback, "wn", None).expect("valid relays")
        };

        let by_default = config(Vec::new(), relays.clone());
        assert!(runtime.nip46_new(&by_default).is_ok());
        let on_request = config(relays, Vec::new());
        assert!(runtime.nip46_new(&on_request).is_err());
    }

    #[tokio::test]
    async fn removing_a_signer_needs_no_daemon() {
        use nostr::prelude::Keys;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = AccountHome::open(dir.path());
        let account = home
            .add_external_signer_account(&Keys::generate().public_key().to_hex())
            .expect("external account");
        let client = Keys::generate();
        home.store_nip46_session(
            &account.label,
            &client,
            &Nip46SessionRecord {
                version: 1,
                user_public_key: account.account_id_hex.clone(),
                remote_signer_public_key: Keys::generate().public_key().to_hex(),
                client_public_key: client.public_key().to_hex(),
                relays: vec!["ws://127.0.0.1:9".to_owned()],
                name: DEFAULT_NIP46_CLIENT_NAME.to_owned(),
                permission_version: 1,
                permissions: vec!["sign_event:450".to_owned()],
            },
        )
        .expect("store the pairing");

        let output = crate::run_from([
            "wn",
            "--json",
            "--home",
            dir.path().to_str().expect("utf8 path"),
            "--secret-store",
            "file",
            "accounts",
            "nip46",
            "remove",
            &account.account_id_hex,
        ])
        .await;

        assert_eq!(output.code, 0, "{output:?}");
        let answer: Value = serde_json::from_str(&output.stdout).expect("JSON answer");
        assert_eq!(answer["result"]["removed"], true, "{answer}");
        assert!(
            home.load_nip46_session(&account.label)
                .expect("read the pairing")
                .is_none()
        );
    }

    #[test]
    fn nip46_uri_detection_recognizes_bunker_and_nostrconnect_case_insensitively() {
        assert!(is_nip46_uri("bunker://abcd?relay=wss://r&secret=xyz"));
        assert!(is_nip46_uri("  BUNKER://abcd  "));
        assert!(is_nip46_uri("nostrconnect://abcd?relay=wss://r&secret=xyz"));
        assert!(!is_nip46_uri("npub1example"));
        assert!(!is_nip46_uri("nsec1example"));
    }

    #[test]
    fn nip46_record_json_never_exposes_auth_url_or_secret_keys() {
        let record = Nip46SessionRecord {
            version: 1,
            user_public_key: "11".repeat(32),
            remote_signer_public_key: "22".repeat(32),
            client_public_key: "33".repeat(32),
            relays: vec!["wss://relay.example".to_owned()],
            name: "White Noise CLI".to_owned(),
            permission_version: 1,
            permissions: vec!["sign_event:450".to_owned()],
        };
        let status = Nip46Status {
            state: marmot_app::Nip46State::Approval,
            last_error: None,
            auth_url: Some("https://signer.example/secret-auth-token".to_owned()),
            request_id: Some("req-1".to_owned()),
            generation: 2,
        };
        let rendered = nip46_record_json(record, Some(status));
        let text = rendered.to_string();
        assert!(!text.contains("secret-auth-token"));
        assert_eq!(rendered["runtime"]["auth_required"], true);
        assert_eq!(rendered["configured"], true);
    }
}
