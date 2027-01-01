//! Per-namespace command handlers. [`run_command`] is the one table of those
//! that work with an app runtime: `wnd` calls it with the runtime it hosts, and
//! `wn` without a daemon with a runtime of its own ([`run_one_shot`]).

pub(crate) mod account;
pub(crate) mod chats;
pub(crate) mod debug;
pub(crate) mod follows;
pub(crate) mod groups;
pub(crate) mod key_package;
pub(crate) mod media;
pub(crate) mod messages;
pub(crate) mod nip46;
pub(crate) mod notifications;
pub(crate) mod profile;
pub(crate) mod relay_stats;
pub(crate) mod relays;
pub(crate) mod settings;
pub(crate) mod sync;
pub(crate) mod users;

pub(crate) mod devices;

use std::time::Duration;

use marmot_account::{AccountHome, AccountSummary};
use marmot_app::{MarmotApp, MarmotAppRuntime};
use tokio::sync::mpsc;

use crate::{
    AccountCommand, Command, CommandOutput, ImportBunkerUri, ImportNsec, Nip46Command, WnError,
    ensure_signing_ready, resolve_account, usage_diagnostics_command,
};
use account::SetupRelays;

/// What a command that works with an app runtime has to work with.
pub(crate) struct CommandContext<'a> {
    pub(crate) account_home: &'a AccountHome,
    pub(crate) app: &'a MarmotApp,
    pub(crate) runtime: &'a MarmotAppRuntime,
    /// `--account`.
    pub(crate) account_flag: Option<String>,
    /// `--relay`; under `wnd` always the daemon's own.
    pub(crate) relay: Option<String>,
    /// For an account whose command names no relay lists: `--relay`, else the
    /// relays of `wnd`, or `WN_RELAY` without it.
    pub(crate) setup_relays: SetupRelays,
    pub(crate) host: RuntimeHost<'a>,
}

/// Who hosts the runtime, for the few commands that differ by it.
#[derive(Clone, Copy)]
pub(crate) enum RuntimeHost<'a> {
    /// `wn` without a daemon: the runtime was made for this command and ends with it.
    OneShot,
    /// `wnd`, where commands run side by side.
    Daemon {
        /// The locks that order relay-list edits.
        relay_list_edits: &'a relays::RelayListEdits,
        /// Where the caller reads a `nostrconnect` offer, if it can.
        pairing_offers: Option<&'a mpsc::UnboundedSender<String>>,
    },
}

impl CommandContext<'_> {
    /// The account the command is for: `--account`, `WN_ACCOUNT`, or the only one.
    fn account(&self) -> Result<AccountSummary, WnError> {
        resolve_account(self.account_home, self.account_flag.clone())
    }

    async fn signing_account(&self) -> Result<AccountSummary, WnError> {
        let account = self.account()?;
        ensure_signing_ready(self.runtime, &account).await?;
        self.app.status(&account.label)?;
        Ok(account)
    }

    async fn signing_group(
        &self,
        hex_id: &str,
    ) -> Result<(AccountSummary, String, cgka_traits::GroupId), WnError> {
        let account = self.signing_account().await?;
        let id = cgka_traits::GroupId::new(hex::decode(hex_id)?);
        let canonical = hex::encode(id.as_slice());
        Ok((account, canonical, id))
    }
}

/// Whether [`run_command`] answers `command`. The others need no app runtime.
pub(crate) fn runs_on_runtime(command: &Command) -> bool {
    match command {
        Command::CreateIdentity
        | Command::Login { .. }
        | Command::Devices { .. }
        | Command::Logout { .. }
        | Command::Keys { .. }
        | Command::Chats { .. }
        | Command::Media { .. }
        | Command::Group { .. }
        | Command::Groups { .. }
        | Command::Message { .. }
        | Command::Messages { .. }
        | Command::Follows { .. }
        | Command::Profile { .. }
        | Command::Relays { .. }
        | Command::Sync
        | Command::UsageDiagnostics { .. }
        | Command::Users { .. }
        | Command::RelayStats => true,
        Command::Account { command } | Command::Accounts { command } => match command {
            AccountCommand::Create { .. } => true,
            AccountCommand::Nip46 { command } => !matches!(command, Nip46Command::Status { .. }),
            AccountCommand::List
            | AccountCommand::Status { .. }
            | AccountCommand::RelayLists { .. } => false,
        },
        Command::Debug { .. }
        | Command::Whoami
        | Command::ExportNsec { .. }
        | Command::Settings { .. }
        | Command::Notifications { .. }
        | Command::Daemon { .. }
        | Command::Reset { .. } => false,
    }
}

/// Answer `command`. The secrets are what the caller's stdin held for it.
pub(crate) async fn run_command(
    ctx: &CommandContext<'_>,
    command: Command,
    import_nsec: Option<ImportNsec>,
    import_bunker: Option<ImportBunkerUri>,
) -> Result<CommandOutput, WnError> {
    match command {
        Command::CreateIdentity => account::create_identity_command(ctx).await,
        Command::Login {
            identity,
            nip46,
            default_relays,
            bootstrap_relays,
            ..
        } => {
            if nip46.bunker_stdin || nip46.nostrconnect {
                let relays = SetupRelays {
                    account: default_relays,
                    discovery: bootstrap_relays,
                };
                nip46::nip46_login_command(ctx, "login", nip46, relays, import_bunker).await
            } else {
                account::login_command(ctx, identity, import_nsec).await
            }
        }
        Command::Account { command } | Command::Accounts { command } => {
            account::account_command(ctx, command, import_nsec, import_bunker).await
        }
        Command::Devices { command } => devices::devices_command(ctx, command).await,
        Command::Logout { pubkey } => account::logout_command(ctx.runtime, pubkey).await,
        Command::Keys { command } => key_package::key_package_command(ctx, command).await,
        Command::Chats { command } => chats::chats_command(ctx, command).await,
        Command::Media { command } => media::media_command(ctx, command).await,
        Command::Group {
            command,
            accept_stale,
            accept_undelivered,
        } => {
            let accepted = groups::AcceptedGroupChangeRisks {
                stale: accept_stale,
                undelivered: accept_undelivered,
            };
            groups::group_command(ctx, command, accepted).await
        }
        Command::Groups {
            command,
            accept_stale,
            accept_undelivered,
        } => {
            let accepted = groups::AcceptedGroupChangeRisks {
                stale: accept_stale,
                undelivered: accept_undelivered,
            };
            groups::groups_command(ctx, command, accepted).await
        }
        Command::Message { command } | Command::Messages { command } => {
            messages::message_command(ctx, command).await
        }
        Command::Follows { command } => follows::follows_command(ctx, command).await,
        Command::Profile { command } => profile::profile_command(ctx, command).await,
        Command::Relays { command } => relays::relays_command(ctx, command).await,
        Command::Sync => sync::sync_command(ctx).await,
        Command::UsageDiagnostics { command } => {
            // `wnd` configured its runtime when it opened it.
            if matches!(ctx.host, RuntimeHost::OneShot) {
                marmot_app::configure_product_analytics_from_environment(ctx.runtime, "daemon");
            }
            usage_diagnostics_command(ctx.runtime, command)
        }
        Command::Users { command } => users::users_command(ctx, command).await,
        Command::RelayStats => relay_stats::relay_stats_command(ctx.runtime).await,
        Command::Debug { .. }
        | Command::Whoami
        | Command::ExportNsec { .. }
        | Command::Settings { .. }
        | Command::Notifications { .. }
        | Command::Daemon { .. }
        | Command::Reset { .. } => {
            unreachable!("`runs_on_runtime` names the commands that this one answers")
        }
    }
}

/// Run `command` without a daemon, on a runtime that lives as long as it.
pub(crate) async fn run_one_shot(
    account_home: &AccountHome,
    app: &MarmotApp,
    command: Command,
    account_flag: Option<String>,
    relay: Option<String>,
    import_nsec: Option<ImportNsec>,
    import_bunker: Option<ImportBunkerUri>,
) -> Result<CommandOutput, WnError> {
    // Only create and invite launch Welcomes that go out after the answer.
    // Another command must not wait for one kept from an earlier start.
    let launches_welcomes = match &command {
        Command::Group { command, .. } => groups::group_command_requires_welcome_drain(command),
        Command::Groups { command, .. } => groups::groups_command_requires_welcome_drain(command),
        _ => false,
    };
    let runtime = app.runtime();
    let ctx = CommandContext {
        account_home,
        app,
        runtime: &runtime,
        account_flag,
        setup_relays: SetupRelays::only(relay.clone()),
        relay,
        host: RuntimeHost::OneShot,
    };
    let result = run_command(&ctx, command, import_nsec, import_bunker).await;
    let drained = if launches_welcomes {
        runtime.drain_in_flight_work().await
    } else {
        // A disband may publish its commit in the catch-up behind its answer.
        runtime.drain_catch_ups().await;
        Ok(())
    };
    // Shutdown would cancel the push wake of a command that just answered.
    end_within_wake_wait(runtime.drain_push_wakes()).await;
    // Shut down before the process exits: a recovery request the exit cut
    // would settle as the relay's unreachable verdict for the next process.
    runtime.shutdown().await;
    drained?;
    result
}

/// Give a first push attempt time to end by itself. A wake also waits while its
/// worker cannot reach its relays, which must not keep an answered command.
async fn end_within_wake_wait(drained: impl Future<Output = ()>) {
    const WAKE_WAIT: Duration = Duration::from_secs(30);
    let _ = tokio::time::timeout(WAKE_WAIT, drained).await;
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    fn command(argv: &[&str]) -> Command {
        crate::Cli::try_parse_from(argv.iter().copied())
            .expect("argv parses")
            .command
    }

    /// Getting this wrong is silent: `wnd` still answers, just without whatever
    /// its runtime knows. A search, for one, would lose the group co-members.
    #[test]
    fn users_commands_run_on_the_runtime() {
        assert!(runs_on_runtime(&command(&[
            "wn", "users", "search", "alice"
        ])));
        assert!(runs_on_runtime(&command(&[
            "wn",
            "users",
            "show",
            &"aa".repeat(32)
        ])));
    }

    #[tokio::test(start_paused = true)]
    async fn a_wake_that_cannot_go_out_does_not_keep_the_command() {
        let asked = tokio::time::Instant::now();
        end_within_wake_wait(std::future::ready(())).await;
        assert!(asked.elapsed().is_zero());
        end_within_wake_wait(std::future::pending()).await;
        assert!(asked.elapsed() < Duration::from_secs(60));
    }

    /// `wnd` must not bring its accounts up to answer a local question.
    #[test]
    fn local_questions_need_no_runtime() {
        assert!(!runs_on_runtime(&command(&["wn", "settings", "show"])));
        assert!(!runs_on_runtime(&command(&["wn", "whoami"])));
    }
}
