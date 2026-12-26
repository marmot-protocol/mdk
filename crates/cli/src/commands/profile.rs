//! `profile` command namespace handlers.

use cgka_traits::TransportEndpoint;
use marmot_account::AccountHome;
use marmot_app::{AccountRelayListBootstrap, MarmotApp, MarmotAppRuntime, UserProfileMetadata};
use serde_json::json;

use crate::{
    CommandOutput, ProfileCommand, WnError, ensure_signing_capable, ensure_signing_ready,
    npub_for_account_id, resolve_account, terminal_safe_json_display, validate_relay_url,
};

pub(crate) async fn profile_command(
    account_home: &AccountHome,
    app: &MarmotApp,
    command: ProfileCommand,
    account_flag: Option<String>,
    relay: Option<String>,
) -> Result<CommandOutput, WnError> {
    let runtime = app.runtime();
    let result =
        profile_command_with_runtime(account_home, app, &runtime, command, account_flag, relay)
            .await;
    // Shut down before the process exits: a recovery request the exit cut
    // would settle as the relay's unreachable verdict for the next process.
    runtime.shutdown().await;
    result
}

pub(crate) async fn profile_command_with_runtime(
    account_home: &AccountHome,
    app: &MarmotApp,
    runtime: &MarmotAppRuntime,
    command: ProfileCommand,
    account_flag: Option<String>,
    relay: Option<String>,
) -> Result<CommandOutput, WnError> {
    let account = resolve_account(account_home, account_flag)?;
    match command {
        ProfileCommand::Show => {
            ensure_signing_capable(&account)?;
            let entry = app
                .directory()
                .directory_entry_for_account_id(&account.account_id_hex)?;
            Ok(CommandOutput {
                plain: terminal_safe_json_display(
                    &serde_json::to_string_pretty(&entry)
                        .expect("JSON response serialization cannot fail"),
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "profile": entry.and_then(|entry| entry.profile),
                }),
            })
        }
        ProfileCommand::Update {
            name,
            display_name,
            about,
            picture,
            nip05,
            lud16,
        } => {
            ensure_signing_ready(runtime, &account).await?;
            // A flag-per-field update is partial by intent: the user names the
            // fields they want to change and expects the rest of their kind:0
            // profile to survive. kind:0 is a *replaceable* event, though, so a
            // naive publish of just the passed flags overwrites the whole
            // profile and silently wipes every unset field. Reject the
            // no-flags call outright (it would publish an empty {} and erase
            // everything), refuse when the relay has no current event, then
            // publish the current profile with only the provided fields
            // changed. The relay can be behind what this device has seen, so
            // the runtime picks the version to change.
            if name.is_none()
                && display_name.is_none()
                && about.is_none()
                && picture.is_none()
                && nip05.is_none()
                && lud16.is_none()
            {
                return Err(WnError::EmptyProfileUpdate);
            }
            let relay = relay.ok_or(WnError::MissingRelay)?;
            let endpoint = TransportEndpoint(validate_relay_url(&relay)?);
            app.directory()
                .fetch_current_user_profile_for_account_id(
                    &account.account_id_hex,
                    vec![endpoint.clone()],
                )
                .await?
                .ok_or_else(|| WnError::ProfileUpdateInconclusive {
                    account_id: account.account_id_hex.clone(),
                    source_relays: vec![endpoint.0.clone()],
                })?;
            let profile = runtime
                .update_user_profile(
                    &account.label,
                    |current| UserProfileMetadata {
                        name: name.or(current.name),
                        display_name: display_name.or(current.display_name),
                        about: about.or(current.about),
                        picture: picture.or(current.picture),
                        nip05: nip05.or(current.nip05),
                        lud16: lud16.or(current.lud16),
                        source_relays: Vec::new(),
                        ..current
                    },
                    AccountRelayListBootstrap::new(vec![endpoint.clone()], vec![endpoint]),
                )
                .await?;
            Ok(CommandOutput {
                plain: format!(
                    "updated profile {}",
                    npub_for_account_id(&account.account_id_hex)?
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "profile": profile,
                }),
            })
        }
    }
}
