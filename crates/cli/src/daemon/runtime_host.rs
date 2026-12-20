//! App-runtime hosting glue: reconciliation, event bridge, and hosted command dispatch.

use super::*;
use crate::commands::relays::RelayListEdits;
use crate::{ImportBunkerUri, ImportNsec};

#[derive(Debug)]
pub(crate) struct DaemonState {
    pub(crate) pid: u32,
    pub(crate) started_at: u64,
    /// True until the daemon's first app-runtime reconcile has finished,
    /// whatever its outcome. Requests that need the runtime wait for it.
    pub(crate) starting: bool,
    pub(crate) last_runtime_activity: Option<DaemonRuntimeActivityReport>,
}

#[derive(Default)]
pub(crate) struct AppRuntimeHost {
    pub(crate) runtime: Option<marmot_app::MarmotAppRuntime>,
    /// A runtime whose `start` is in progress. If that start is cancelled (a
    /// stop during startup), the runtime stays here so `abort_all` can shut it
    /// down.
    pub(crate) starting: Option<marmot_app::MarmotAppRuntime>,
    pub(crate) bridge: Option<JoinHandle<()>>,
    /// Holds a runtime start until the test releases it.
    #[cfg(test)]
    pub(crate) start_gate: Option<Arc<StartGate>>,
}

/// Test hook: a runtime start adds a permit to `entered`, then waits for one
/// on `release`, then panics if `panic` is set.
#[cfg(test)]
pub(crate) struct StartGate {
    pub(crate) entered: tokio::sync::Semaphore,
    pub(crate) release: tokio::sync::Semaphore,
    pub(crate) panic: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl Default for StartGate {
    fn default() -> Self {
        Self {
            entered: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
            panic: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl AppRuntimeHost {
    pub(crate) async fn abort_all(&mut self) {
        if let Some(runtime) = self.starting.take() {
            runtime.shutdown().await;
        }
        if let Some(runtime) = &self.runtime {
            runtime.shutdown().await;
        }
        if let Some(handle) = self.bridge.take() {
            handle.abort();
        }
        self.runtime = None;
    }
}

#[derive(Default)]
pub(crate) struct DaemonWorkers {
    pub(crate) runtime: AppRuntimeHost,
    relay_list_edits: Arc<RelayListEdits>,
}

impl DaemonWorkers {
    pub(crate) async fn abort_all(&mut self) {
        self.runtime.abort_all().await;
    }
}

#[derive(Clone, Debug)]
pub(crate) enum AppRuntimeRefresh {
    None,
    Reconcile,
    RestartSelected(Option<String>),
    CatchUpAll,
}

pub(crate) fn app_runtime_enabled(defaults: &DaemonDefaults) -> bool {
    defaults.relay.is_some()
}

/// Reconcile the app runtime under the workers lock and return a cloned runtime handle so the
/// caller can perform relay I/O WITHOUT holding the lock. The lock is held only for the
/// host-mutating reconcile (runtime create / bridge spawn / account reconcile), matching the
/// subscription handlers and fixing the head-of-line blocking in #633. Returns `None` when no
/// runtime could be brought up (missing relay / open error).
pub(crate) async fn reconcile_and_clone_runtime(
    defaults: &DaemonDefaults,
    state: Arc<Mutex<DaemonState>>,
    events: DaemonEventHub,
    workers: &SharedDaemonWorkers,
) -> Option<marmot_app::MarmotAppRuntime> {
    reconcile_runtime_workers(defaults, state, events, workers)
        .await
        .runtime
        .runtime
        .clone()
}

async fn reconcile_runtime_workers<'a>(
    defaults: &DaemonDefaults,
    state: Arc<Mutex<DaemonState>>,
    events: DaemonEventHub,
    workers: &'a SharedDaemonWorkers,
) -> tokio::sync::MutexGuard<'a, DaemonWorkers> {
    let mut guard = workers.lock().await;
    reconcile_app_runtime(defaults, state, events, &mut guard.runtime).await;
    guard
}

pub(crate) async fn handle_app_runtime_nip46_request(
    cli: &Cli,
    import_bunker: &mut Option<ImportBunkerUri>,
    defaults: &DaemonDefaults,
    state: Arc<Mutex<DaemonState>>,
    events: DaemonEventHub,
    workers: &SharedDaemonWorkers,
) -> Option<CliOutput> {
    if !app_runtime_enabled(defaults)
        || !crate::commands::nip46::is_nip46_pairing_command(&cli.command)
    {
        return None;
    }
    if crate::commands::nip46::is_nip46_nostrconnect_command(&cli.command) {
        // `--nostrconnect` must use `DaemonRequest::Nip46Pair` so the pairing offer streams
        // to the caller instead of ever reaching daemon stderr/logs.
        return Some(crate::command_output_result(
            cli.json,
            Err(crate::WnError::MissingNip46Mode { command: "nip46" }),
        ));
    }
    let Some(runtime) = reconcile_and_clone_runtime(defaults, state, events, workers).await else {
        return Some(crate::command_output_result(
            cli.json,
            Err(crate::WnError::MissingRelay),
        ));
    };
    let output = dispatch_hosted_nip46_pairing(
        cli,
        defaults,
        &runtime,
        import_bunker.take(),
        Box::new(|_uri| {
            Box::pin(async move { Err(crate::WnError::MissingNip46Mode { command: "nip46" }) })
        }),
    )
    .await;
    Some(crate::command_output_result(cli.json, output))
}

pub(crate) async fn handle_nip46_pair_connection(
    cli: Box<Cli>,
    stream: &mut UnixStream,
    defaults: &DaemonDefaults,
    state: Arc<Mutex<DaemonState>>,
    events: DaemonEventHub,
    workers: &SharedDaemonWorkers,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let Some(runtime) = reconcile_and_clone_runtime(defaults, state, events, workers).await else {
        let output = crate::command_output_result(cli.json, Err(crate::WnError::MissingRelay));
        let _ = write_stream_response(
            stream,
            &DaemonStreamResponse::ok(serde_json::json!({
                "type": "cli_output",
                "output": output,
            })),
        )
        .await;
        let _ = write_stream_end(stream).await;
        return Ok(());
    };
    let (offer_tx, mut offer_rx) = mpsc::unbounded_channel::<String>();
    let cli_ref = cli.as_ref();
    let pairing_fut = dispatch_hosted_nip46_pairing(
        cli_ref,
        defaults,
        &runtime,
        None,
        Box::new(move |uri| {
            let tx = offer_tx.clone();
            Box::pin(async move {
                let _ = tx.send(uri);
                Ok(())
            })
        }),
    );
    tokio::pin!(pairing_fut);
    let (mut read_half, mut write_half) = stream.split();
    let mut eof_buf = [0_u8; 16];
    let result = loop {
        tokio::select! {
            Some(uri) = offer_rx.recv() => {
                if !write_stream_response_within(
                    &mut write_half,
                    &DaemonStreamResponse::ok(serde_json::json!({
                        "type": "pairing_offer",
                        "uri": uri,
                    })),
                    DAEMON_RESPONSE_WRITE_TIMEOUT,
                )
                .await
                {
                    return Ok(());
                }
            }
            read = read_half.read(&mut eof_buf) => {
                if matches!(read, Ok(0) | Err(_)) {
                    // Client disconnected (e.g., Ctrl-C) before pairing completed; dropping
                    // `pairing_fut` cancels the unbound NIP-46 session via `CancelOnDrop`.
                    return Ok(());
                }
            }
            output = &mut pairing_fut => break output,
        }
    };
    while let Ok(uri) = offer_rx.try_recv() {
        if !write_stream_response_within(
            &mut write_half,
            &DaemonStreamResponse::ok(serde_json::json!({
                "type": "pairing_offer",
                "uri": uri,
            })),
            DAEMON_RESPONSE_WRITE_TIMEOUT,
        )
        .await
        {
            return Ok(());
        }
    }
    let cli_output = crate::command_output_result(cli.json, result);
    let _ = write_stream_response(
        stream,
        &DaemonStreamResponse::ok(serde_json::json!({
            "type": "cli_output",
            "output": cli_output,
        })),
    )
    .await;
    let _ = write_stream_end(stream).await;
    Ok(())
}

async fn dispatch_hosted_nip46_pairing<'a>(
    cli: &Cli,
    defaults: &DaemonDefaults,
    runtime: &marmot_app::MarmotAppRuntime,
    import_bunker: Option<ImportBunkerUri>,
    on_pairing_offer: crate::commands::nip46::PairingOfferCallback<'a>,
) -> Result<crate::CommandOutput, crate::WnError> {
    let secret_store = crate::resolve_secret_store(defaults.secret_store)?;
    let keychain_service = crate::resolve_keychain_service(defaults.keychain_service.clone());
    let account_home = crate::open_account_home(&defaults.home, secret_store, &keychain_service)?;
    let app = crate::app_for(
        defaults.home.clone(),
        defaults.relay.clone(),
        defaults.discovery_relays.clone(),
        account_home.clone(),
    )?;
    match cli.command.clone() {
        crate::Command::Login {
            nip46,
            relay,
            default_relays,
            bootstrap_relays,
            ..
        } => {
            crate::commands::nip46::nip46_login_with_runtime(
                &account_home,
                &app,
                runtime,
                crate::commands::nip46::Nip46LoginOptions {
                    command: "login",
                    pair: nip46,
                    relay: relay.or_else(|| cli.relay.clone()),
                    default_relays,
                    bootstrap_relays,
                    daemon_default_account_relays: defaults.default_account_relays.clone(),
                    daemon_discovery_relays: defaults.discovery_relays.clone(),
                },
                import_bunker,
                on_pairing_offer,
            )
            .await
        }
        crate::Command::Account {
            command: crate::AccountCommand::Nip46 { command },
        }
        | crate::Command::Accounts {
            command: crate::AccountCommand::Nip46 { command },
        } => {
            crate::commands::nip46::nip46_command_with_runtime(
                &account_home,
                &app,
                runtime,
                command,
                cli.account.clone(),
                cli.relay.clone(),
                defaults.default_account_relays.clone(),
                defaults.discovery_relays.clone(),
                import_bunker,
                on_pairing_offer,
            )
            .await
        }
        _ => Err(crate::WnError::MissingNip46Mode { command: "nip46" }),
    }
}

pub(crate) async fn handle_app_runtime_account_setup_request(
    cli: &Cli,
    import_nsec: &mut Option<crate::ImportNsec>,
    defaults: &DaemonDefaults,
    state: Arc<Mutex<DaemonState>>,
    events: DaemonEventHub,
    workers: &SharedDaemonWorkers,
) -> Option<CliOutput> {
    if !app_runtime_enabled(defaults) {
        return None;
    }
    let mut request = match app_runtime_account_setup_request(cli, import_nsec.as_ref()) {
        Ok(Some(request)) => request,
        Ok(None) => return None,
        Err(err) => return Some(crate::command_output_result(cli.json, Err(err))),
    };
    let Some(runtime) = reconcile_and_clone_runtime(defaults, state, events, workers).await else {
        return Some(crate::command_output_result(
            cli.json,
            Err(crate::WnError::MissingRelay),
        ));
    };
    request.import_nsec = import_nsec.take().map(ImportNsec::into_inner);
    // create_or_import_account drives relay I/O through the cloned runtime handle (internally
    // synchronized), so it runs off the workers lock.
    let output = runtime
        .create_or_import_account(request)
        .await
        .map_err(crate::commands::account::map_account_setup_error)
        .and_then(crate::commands::account::account_setup_command_output);
    Some(crate::command_output_result(cli.json, output))
}

/// Execute-path entry: reconcile under the lock, then dispatch the hosted command off the lock
/// against a cloned runtime handle (#633). This is the common `wn group|message|chats|…` path.
///
/// Local-only hosted commands (such as `wn relays repair` preview without `--apply`) bypass
/// worker reconciliation so a preview never starts stopped workers or dials relays.
pub(crate) async fn handle_app_runtime_command_request(
    cli: &Cli,
    defaults: &DaemonDefaults,
    state: Arc<Mutex<DaemonState>>,
    events: DaemonEventHub,
    workers: &SharedDaemonWorkers,
) -> Option<CliOutput> {
    if !app_runtime_enabled(defaults) || !is_hosted_runtime_command(cli) {
        return None;
    }
    if is_local_only_hosted_command(cli) {
        let (existing_runtime, relay_list_edits) = {
            let guard = workers.lock().await;
            (
                guard
                    .runtime
                    .runtime
                    .clone()
                    .or_else(|| guard.runtime.starting.clone()),
                guard.relay_list_edits.clone(),
            )
        };
        if let Some(runtime) = existing_runtime {
            return dispatch_hosted_runtime_command(cli, defaults, &runtime, &relay_list_edits)
                .await;
        }
        let runtime = match open_app_runtime(defaults) {
            Ok(runtime) => runtime,
            Err(err) => return Some(crate::command_output_result(cli.json, Err(err))),
        };
        let output =
            dispatch_hosted_runtime_command(cli, defaults, &runtime, &relay_list_edits).await;
        runtime.shutdown().await;
        return output;
    }
    let (runtime, relay_list_edits) = {
        let guard = reconcile_runtime_workers(defaults, state, events, workers).await;
        (
            guard.runtime.runtime.clone(),
            guard.relay_list_edits.clone(),
        )
    };
    let Some(runtime) = runtime else {
        return Some(crate::command_output_result(
            cli.json,
            Err(crate::WnError::MissingRelay),
        ));
    };
    dispatch_hosted_runtime_command(cli, defaults, &runtime, &relay_list_edits).await
}

fn is_local_only_hosted_command(cli: &Cli) -> bool {
    matches!(
        &cli.command,
        crate::Command::Relays {
            command: crate::RelaysCommand::Repair { apply: false, .. },
        }
    )
}

/// Dispatch a hosted runtime command against an already-resolved runtime handle. Performs the
/// relay-backed command work and touches no shared daemon state, so callers run it off the
/// workers lock.
async fn dispatch_hosted_runtime_command(
    cli: &Cli,
    defaults: &DaemonDefaults,
    runtime: &marmot_app::MarmotAppRuntime,
    relay_list_edits: &RelayListEdits,
) -> Option<CliOutput> {
    let secret_store = match crate::resolve_secret_store(defaults.secret_store) {
        Ok(secret_store) => secret_store,
        Err(err) => return Some(crate::command_output_result(cli.json, Err(err))),
    };
    let keychain_service = crate::resolve_keychain_service(defaults.keychain_service.clone());
    let account_home =
        match crate::open_account_home(&defaults.home, secret_store, &keychain_service) {
            Ok(account_home) => account_home,
            Err(err) => return Some(crate::command_output_result(cli.json, Err(err))),
        };
    let app = match crate::app_for(
        defaults.home.clone(),
        defaults.relay.clone(),
        defaults.discovery_relays.clone(),
        account_home.clone(),
    ) {
        Ok(app) => app,
        Err(err) => return Some(crate::command_output_result(cli.json, Err(err))),
    };

    let output = match cli.command.clone() {
        crate::Command::Devices { command } => {
            crate::commands::devices::devices_command_with_runtime(
                &account_home,
                runtime,
                command,
                cli.account.clone(),
            )
            .await
        }
        crate::Command::UsageDiagnostics { command } => {
            crate::usage_diagnostics_command(runtime, command)
        }
        crate::Command::Group {
            command,
            accept_stale,
            accept_undelivered,
        } => {
            crate::commands::groups::group_command_with_runtime(
                &account_home,
                &app,
                runtime,
                command,
                cli.account.clone(),
                crate::commands::groups::AcceptedGroupChangeRisks {
                    stale: accept_stale,
                    undelivered: accept_undelivered,
                },
            )
            .await
        }
        crate::Command::Chats { command } => {
            crate::commands::chats::chats_command_with_runtime(
                &account_home,
                &app,
                runtime,
                command,
                cli.account.clone(),
            )
            .await
        }
        crate::Command::Groups {
            command,
            accept_stale,
            accept_undelivered,
        } => {
            crate::commands::groups::groups_command_with_runtime(
                &account_home,
                &app,
                runtime,
                command,
                cli.account.clone(),
                crate::commands::groups::AcceptedGroupChangeRisks {
                    stale: accept_stale,
                    undelivered: accept_undelivered,
                },
            )
            .await
        }
        crate::Command::Message { command } | crate::Command::Messages { command } => {
            crate::commands::messages::message_command_with_runtime(
                &account_home,
                &app,
                runtime,
                command,
                cli.account.clone(),
            )
            .await
        }
        crate::Command::Keys { command } => {
            crate::commands::key_package::key_package_command_with_runtime(
                &account_home,
                &app,
                runtime,
                command,
                cli.account.clone(),
            )
            .await
        }
        crate::Command::Follows { command } => {
            crate::commands::follows::follows_command_with_runtime(
                &account_home,
                &app,
                runtime,
                command,
                cli.account.clone(),
                cli.relay.clone(),
            )
            .await
        }
        crate::Command::Profile { command } => {
            crate::commands::profile::profile_command_with_runtime(
                &account_home,
                &app,
                runtime,
                command,
                cli.account.clone(),
                cli.relay.clone(),
            )
            .await
        }
        crate::Command::Relays { command } => {
            crate::commands::relays::relays_command_with_runtime(
                &account_home,
                &app,
                runtime,
                command,
                cli.account.clone(),
                cli.relay.clone(),
                Some(relay_list_edits),
            )
            .await
        }
        crate::Command::Users { command } => {
            crate::commands::users::users_command_with_runtime(
                &account_home,
                &app,
                runtime,
                command,
                cli.account.clone(),
            )
            .await
        }
        crate::Command::Media { command } => {
            crate::commands::media::media_command_with_runtime(
                &account_home,
                &app,
                runtime,
                command,
                cli.account.clone(),
            )
            .await
        }
        crate::Command::RelayStats => {
            crate::commands::relay_stats::relay_stats_command_with_runtime(runtime).await
        }
        crate::Command::Account {
            command:
                crate::AccountCommand::Nip46 {
                    command: crate::Nip46Command::Remove { account },
                },
        }
        | crate::Command::Accounts {
            command:
                crate::AccountCommand::Nip46 {
                    command: crate::Nip46Command::Remove { account },
                },
        } => {
            crate::commands::nip46::nip46_remove_with_runtime(
                &account_home,
                runtime,
                cli.account.clone(),
                account,
            )
            .await
        }
        _ => return None,
    };
    Some(crate::command_output_result(cli.json, output))
}

pub(crate) fn is_hosted_runtime_command(cli: &Cli) -> bool {
    match &cli.command {
        crate::Command::Devices { .. } => true,
        crate::Command::UsageDiagnostics { .. } => true,
        crate::Command::Group { .. } | crate::Command::Groups { .. } => true,
        crate::Command::Chats { command } => !matches!(
            command,
            crate::ChatsCommand::Subscribe | crate::ChatsCommand::SubscribeArchived
        ),
        crate::Command::Message { command } | crate::Command::Messages { command } => {
            !matches!(command, crate::MessageCommand::Subscribe { .. })
        }
        crate::Command::Account {
            command:
                crate::AccountCommand::Nip46 {
                    command: crate::Nip46Command::Remove { .. },
                },
        }
        | crate::Command::Accounts {
            command:
                crate::AccountCommand::Nip46 {
                    command: crate::Nip46Command::Remove { .. },
                },
        } => true,
        crate::Command::Keys { .. }
        | crate::Command::Follows { .. }
        | crate::Command::Profile { .. }
        | crate::Command::Relays { .. }
        | crate::Command::RelayStats
        | crate::Command::Users { .. }
        | crate::Command::Media { .. } => true,
        _ => false,
    }
}

pub(crate) fn app_runtime_account_setup_request(
    cli: &Cli,
    import_nsec: Option<&crate::ImportNsec>,
) -> Result<Option<marmot_app::AccountSetupRequest>, crate::WnError> {
    match &cli.command {
        crate::Command::CreateIdentity => {
            if import_nsec.is_some() {
                return Err(crate::WnError::InvalidPublicKey);
            }
            if cli.daemon_default_account_relays.is_empty() {
                return Err(crate::WnError::MissingRelay);
            }
            Ok(Some(marmot_app::AccountSetupRequest {
                identity: None,
                import_nsec: None,
                default_relays: crate::relay_endpoints(cli.daemon_default_account_relays.clone())?,
                bootstrap_relays: crate::relay_endpoints(cli.daemon_discovery_relays.clone())?,
                inbox_relays: Vec::new(),
                discovery_relays: crate::relay_endpoints(cli.daemon_discovery_relays.clone())?,
                publish_missing_relay_lists: false,
                publish_initial_key_package: true,
            }))
        }
        crate::Command::Login {
            identity,
            nsec_stdin,
            ..
        } => {
            crate::validate_materialized_secret_identity("login", identity, *nsec_stdin)?;
            if identity.is_none() && import_nsec.is_none() {
                return Err(crate::WnError::MissingLoginIdentity);
            }
            if import_nsec.is_some() && cli.daemon_default_account_relays.is_empty() {
                return Err(crate::WnError::MissingRelay);
            }
            Ok(Some(marmot_app::AccountSetupRequest {
                identity: identity.clone(),
                import_nsec: None,
                default_relays: crate::relay_endpoints(cli.daemon_default_account_relays.clone())?,
                bootstrap_relays: crate::relay_endpoints(cli.daemon_discovery_relays.clone())?,
                inbox_relays: Vec::new(),
                discovery_relays: crate::relay_endpoints(cli.daemon_discovery_relays.clone())?,
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
            }))
        }
        crate::Command::Account {
            command:
                crate::AccountCommand::Create {
                    identity,
                    nsec_stdin,
                    default_relays,
                    bootstrap_relays,
                    publish_missing_relay_lists,
                },
        }
        | crate::Command::Accounts {
            command:
                crate::AccountCommand::Create {
                    identity,
                    nsec_stdin,
                    default_relays,
                    bootstrap_relays,
                    publish_missing_relay_lists,
                },
        } => {
            crate::validate_materialized_secret_identity("account create", identity, *nsec_stdin)?;
            Ok(Some(marmot_app::AccountSetupRequest {
                identity: identity.clone(),
                import_nsec: None,
                default_relays: crate::relay_endpoints(default_relays.clone())?,
                bootstrap_relays: crate::relay_endpoints(bootstrap_relays.clone())?,
                inbox_relays: Vec::new(),
                discovery_relays: crate::relay_endpoints(bootstrap_relays.clone())?,
                publish_missing_relay_lists: *publish_missing_relay_lists,
                publish_initial_key_package: false,
            }))
        }
        _ => Ok(None),
    }
}

pub(crate) fn app_runtime_refresh_after_execute(cli: &Cli) -> AppRuntimeRefresh {
    match &cli.command {
        crate::Command::CreateIdentity | crate::Command::Login { .. } => {
            AppRuntimeRefresh::Reconcile
        }
        crate::Command::Account {
            command: crate::AccountCommand::Create { .. },
        } => AppRuntimeRefresh::Reconcile,
        crate::Command::Group { .. } | crate::Command::Groups { .. } => {
            AppRuntimeRefresh::CatchUpAll
        }
        crate::Command::Message { .. } | crate::Command::Messages { .. } => {
            AppRuntimeRefresh::CatchUpAll
        }
        crate::Command::Sync => AppRuntimeRefresh::RestartSelected(cli.account.clone()),
        _ => AppRuntimeRefresh::None,
    }
}

pub(crate) async fn refresh_app_runtime(
    defaults: &DaemonDefaults,
    state: Arc<Mutex<DaemonState>>,
    events: DaemonEventHub,
    workers: &SharedDaemonWorkers,
    refresh: AppRuntimeRefresh,
) {
    if !app_runtime_enabled(defaults) {
        return;
    }
    match refresh {
        AppRuntimeRefresh::None => {}
        AppRuntimeRefresh::Reconcile => {
            let _ = reconcile_and_clone_runtime(defaults, state, events, workers).await;
        }
        AppRuntimeRefresh::RestartSelected(selector) => {
            // Bring the runtime up under the lock if it is missing (matching the original
            // "reconcile + return, no restart" for a cold host); otherwise clone the handle and
            // restart off the lock.
            let runtime = {
                let mut guard = workers.lock().await;
                if guard.runtime.runtime.is_none() {
                    reconcile_app_runtime(
                        defaults,
                        state.clone(),
                        events.clone(),
                        &mut guard.runtime,
                    )
                    .await;
                    None
                } else {
                    guard.runtime.runtime.clone()
                }
            };
            let Some(runtime) = runtime else {
                return;
            };
            if let Some(account_id) = resolve_app_runtime_account_id(defaults, selector).await {
                if let Err(err) = runtime.restart_account(&account_id).await {
                    record_runtime_activity_error(&state, err.to_string());
                }
            } else {
                // Account not resolvable → reconcile as the original fallback did.
                let mut guard = workers.lock().await;
                reconcile_app_runtime(defaults, state.clone(), events.clone(), &mut guard.runtime)
                    .await;
            }
        }
        AppRuntimeRefresh::CatchUpAll => {
            let runtime =
                reconcile_and_clone_runtime(defaults, state.clone(), events, workers).await;
            if let Some(runtime) = runtime
                && let Err(err) = runtime.catch_up_accounts().await
            {
                record_runtime_activity_error(&state, err.to_string());
            }
        }
    }
}

pub(crate) async fn resolve_app_runtime_account_id(
    defaults: &DaemonDefaults,
    selector: Option<String>,
) -> Option<String> {
    let secret_store = crate::resolve_secret_store(defaults.secret_store).ok()?;
    let keychain_service = crate::resolve_keychain_service(defaults.keychain_service.clone());
    let account_home =
        crate::open_account_home(&defaults.home, secret_store, &keychain_service).ok()?;
    crate::resolve_account(&account_home, selector)
        .ok()
        .map(|account| account.account_id_hex)
}

pub(crate) async fn reconcile_app_runtime(
    defaults: &DaemonDefaults,
    state: Arc<Mutex<DaemonState>>,
    events: DaemonEventHub,
    host: &mut AppRuntimeHost,
) {
    if !app_runtime_enabled(defaults) {
        return;
    }

    if host.runtime.is_none() {
        let runtime = match open_app_runtime(defaults) {
            Ok(runtime) => runtime,
            Err(err) => {
                record_runtime_activity_error(&state, err.to_string());
                return;
            }
        };
        let receiver = runtime.subscribe();
        host.starting = Some(runtime.clone());
        #[cfg(test)]
        if let Some(gate) = host.start_gate.clone() {
            gate.entered.add_permits(1);
            let _ = gate.release.acquire().await;
            assert!(
                !gate.panic.load(std::sync::atomic::Ordering::SeqCst),
                "start gate panics"
            );
        }
        let started = runtime.start().await;
        host.starting = None;
        if let Err(err) = started {
            record_runtime_activity_error(&state, err.to_string());
            return;
        }
        host.bridge = Some(spawn_app_runtime_bridge(
            state.clone(),
            events.clone(),
            receiver,
        ));
        host.runtime = Some(runtime);
        return;
    }

    if let Some(runtime) = &host.runtime {
        if let Err(err) = runtime.reconcile_accounts().await {
            record_runtime_activity_error(&state, err.to_string());
        }
        if host
            .bridge
            .as_ref()
            .is_none_or(|handle| handle.is_finished())
        {
            host.bridge = Some(spawn_app_runtime_bridge(state, events, runtime.subscribe()));
        }
    }
}

pub(crate) fn open_app_runtime(
    defaults: &DaemonDefaults,
) -> Result<marmot_app::MarmotAppRuntime, crate::WnError> {
    let secret_store = crate::resolve_secret_store(defaults.secret_store)?;
    let keychain_service = crate::resolve_keychain_service(defaults.keychain_service.clone());
    let account_home = crate::open_account_home(&defaults.home, secret_store, &keychain_service)?;
    let app = crate::app_for_role(
        defaults.home.clone(),
        defaults.relay.clone(),
        defaults.discovery_relays.clone(),
        account_home,
        false,
    )?;
    let runtime = app.runtime();
    marmot_app::configure_product_analytics_from_environment(&runtime, "daemon");
    Ok(runtime)
}

pub(crate) fn spawn_app_runtime_bridge(
    state: Arc<Mutex<DaemonState>>,
    events: DaemonEventHub,
    mut receiver: broadcast::Receiver<marmot_app::MarmotAppEvent>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match receiver.recv().await {
                Ok(event) => {
                    handle_app_runtime_event(state.clone(), events.clone(), event);
                }
                Err(broadcast::error::RecvError::Lagged(count)) => {
                    record_runtime_activity_error(
                        &state,
                        format!("app runtime event stream lagged: {count} updates dropped"),
                    );
                }
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    })
}

pub(crate) fn handle_app_runtime_event(
    state: Arc<Mutex<DaemonState>>,
    events: DaemonEventHub,
    event: marmot_app::MarmotAppEvent,
) {
    let started_at = unix_now();
    match event {
        marmot_app::MarmotAppEvent::GroupJoined { group_id, .. } => {
            let summary = marmot_app::SyncSummary {
                joined_groups: vec![group_id],
                ..marmot_app::SyncSummary::default()
            };
            record_runtime_activity_report(
                &state,
                runtime_activity_report_from_summary(started_at, 1, &summary),
            );
        }
        marmot_app::MarmotAppEvent::GroupStateUpdated { .. } => {}
        marmot_app::MarmotAppEvent::ProjectionUpdated(_) => {}
        marmot_app::MarmotAppEvent::MessageReceived(message) => publish_received_message(
            &state,
            &events,
            started_at,
            &message.account_id_hex,
            &message.account_label,
            message.message,
        ),
        marmot_app::MarmotAppEvent::GroupEvent(group_event) => {
            let summary = marmot_app::SyncSummary {
                events: vec![group_event.event],
                ..marmot_app::SyncSummary::default()
            };
            record_runtime_activity_report(
                &state,
                runtime_activity_report_from_summary(started_at, 1, &summary),
            );
        }
        marmot_app::MarmotAppEvent::AccountError(error) => {
            record_runtime_activity_error(&state, account_error_activity_message(&error));
        }
        // A confirmed create/invite queued a welcome for re-delivery (mdk#352).
        // The durable record + `redeliver_welcome` handle the repair; this
        // daemon activity path has no runtime-summary shape to record for it.
        marmot_app::MarmotAppEvent::WelcomeDeliveryPending { .. } => {}
        // An invite's delivery state changed (mdk#1706). Hosts read it from
        // `invite_deliveries`; there is no activity summary shape for it.
        marmot_app::MarmotAppEvent::InviteDeliveryChanged { .. } => {}
        // A group's epoch-gap backfill kept arming without catching up. Like the
        // welcome-repair signal above, this reports a repair need rather than
        // runtime activity, so there is no summary shape to record: it reaches
        // operators through the runtime event stream and the group's forensic
        // `epoch_stall_backfill_escalated` row.
        marmot_app::MarmotAppEvent::EpochStallEscalated { .. } => {}
        // A same-epoch race withdrew one of this device's own group changes.
        // The runtime already re-issued it or classified why it cannot; the
        // report reaches operators through the runtime event stream, and
        // there is no activity summary shape for it.
        marmot_app::MarmotAppEvent::GroupChangeSuperseded { .. } => {}
        // The account's "history may be incomplete" notices changed. Like the
        // signals above this reports a user-facing state, not activity; the
        // notices themselves are read from the runtime.
        marmot_app::MarmotAppEvent::HistoryNoticesChanged { .. } => {}
        // The account's recovery status may have changed; it is read from
        // the runtime.
        marmot_app::MarmotAppEvent::RecoveryStatusChanged { .. } => {}
        // The account's linked devices may have changed; the devices are read
        // from the runtime.
        marmot_app::MarmotAppEvent::LinkedDevicesChanged { .. } => {}
        // Whether this device's KeyPackage refresh is overdue may have
        // changed; the answer is read from the runtime.
        marmot_app::MarmotAppEvent::KeyPackageRefreshOverdueChanged { .. } => {}
        // The account's relay health changed; it is read from the runtime.
        marmot_app::MarmotAppEvent::RelayHealthChanged { .. } => {}
        // The account's unrecognized sign-ins may have changed; they are read
        // from the runtime.
        marmot_app::MarmotAppEvent::UnrecognizedSignInsChanged { .. } => {}
        // The account's compromise warning may have changed; it is read from
        // the runtime.
        marmot_app::MarmotAppEvent::CompromiseWarningChanged { .. } => {}
        // The account's peer key alerts may have changed; they are read from
        // the runtime.
        marmot_app::MarmotAppEvent::PeerPqKeyAlertsChanged { .. } => {}
        // The account's consent-pending external ratchet-tree invites may have
        // changed; they are read from the runtime.
        marmot_app::MarmotAppEvent::PendingExternalTreeInvitesChanged { .. } => {}

        // Linking a new device may have changed; the CLI does not link
        // devices.
        marmot_app::MarmotAppEvent::DeviceLinkChanged { .. } => {}
        marmot_app::MarmotAppEvent::DeviceLinkActivityChanged { .. } => {}
        // Chat history from another device may have changed; the CLI does
        // not link devices.
        marmot_app::MarmotAppEvent::ChatHistoryImportsChanged { .. } => {}
        // The runtime has already stopped the account; the CLI does not link
        // devices.
        marmot_app::MarmotAppEvent::DeviceUnlinked { .. } => {}
    }
}

/// Publish a received message to the daemon's message subscribers and record
/// it as runtime activity.
fn publish_received_message(
    state: &Arc<Mutex<DaemonState>>,
    events: &DaemonEventHub,
    started_at: u64,
    account_id_hex: &str,
    account_label: &str,
    message: marmot_app::ReceivedMessage,
) {
    events.publish_message(message_stream_response(
        runtime_message_json(&message, account_id_hex, account_label),
        "MessageReceived",
    ));
    let summary = marmot_app::SyncSummary {
        messages: vec![message],
        ..marmot_app::SyncSummary::default()
    };
    record_runtime_activity_report(
        state,
        runtime_activity_report_from_summary(started_at, 1, &summary),
    );
}

pub(crate) fn empty_runtime_activity_report(started_at: u64) -> DaemonRuntimeActivityReport {
    DaemonRuntimeActivityReport {
        started_at,
        finished_at: started_at,
        accounts: 0,
        events: 0,
        joined_groups: 0,
        messages: 0,
        directory_accounts: 0,
        directory_follows: 0,
        directory_profiles: 0,
        errors: Vec::new(),
    }
}

pub(crate) fn runtime_activity_report_from_summary(
    started_at: u64,
    accounts: usize,
    summary: &marmot_app::SyncSummary,
) -> DaemonRuntimeActivityReport {
    let mut report = empty_runtime_activity_report(started_at);
    report.finished_at = unix_now();
    report.accounts = accounts;
    report.events = summary.events.len();
    report.joined_groups = summary.joined_groups.len();
    report.messages = summary.messages.len();
    report
}

/// Builds the diagnostic string recorded for a runtime account error.
///
/// Privacy: the result is persisted into `DaemonRuntimeActivityReport.errors`
/// and exposed via `wn daemon status --json`, so it must never carry
/// the account id or label — only the upstream (already id-free) error message.
pub(crate) fn account_error_activity_message(error: &marmot_app::RuntimeAccountError) -> String {
    format!("app runtime account error: {}", error.message)
}

pub(crate) fn record_runtime_activity_error(state: &Arc<Mutex<DaemonState>>, error: String) {
    let started_at = unix_now();
    let mut report = empty_runtime_activity_report(started_at);
    report.finished_at = unix_now();
    report.errors.push(error);
    record_runtime_activity_report(state, report);
}

pub(crate) fn record_runtime_activity_report(
    state: &Arc<Mutex<DaemonState>>,
    report: DaemonRuntimeActivityReport,
) {
    if let Ok(mut state) = state.lock() {
        state.last_runtime_activity = Some(report);
    }
}

pub(crate) fn apply_defaults(cli: &mut Cli, defaults: &DaemonDefaults) {
    cli.home = Some(defaults.home.clone());
    cli.relay = defaults.relay.clone();
    cli.daemon_discovery_relays = defaults.discovery_relays.clone();
    cli.daemon_default_account_relays = defaults.default_account_relays.clone();
    apply_default_account_relays(cli, defaults);
    cli.secret_store = defaults.secret_store;
    cli.keychain_service = defaults.keychain_service.clone();
    cli.socket = None;
}

pub(crate) fn apply_default_account_relays(cli: &mut Cli, defaults: &DaemonDefaults) {
    let default_relays = defaults.default_account_relays.clone();
    let bootstrap_relays = if defaults.discovery_relays.is_empty() {
        default_relays.clone()
    } else {
        defaults.discovery_relays.clone()
    };
    match &mut cli.command {
        crate::Command::Account {
            command:
                crate::AccountCommand::Create {
                    default_relays: command_default_relays,
                    bootstrap_relays: command_bootstrap_relays,
                    ..
                },
        }
        | crate::Command::Accounts {
            command:
                crate::AccountCommand::Create {
                    default_relays: command_default_relays,
                    bootstrap_relays: command_bootstrap_relays,
                    ..
                },
        } => {
            if command_default_relays.is_empty() {
                *command_default_relays = default_relays;
            }
            if command_bootstrap_relays.is_empty() {
                *command_bootstrap_relays = bootstrap_relays;
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn cli(argv: &[&str]) -> Cli {
        Cli::try_parse_from(argv.iter().copied()).expect("argv parses")
    }

    /// This predicate decides whether the daemon answers a command with its
    /// live app runtime or falls through to a runtime-less local run. Getting
    /// it wrong is silent: the command still succeeds, just without whatever
    /// the runtime knows.
    #[test]
    fn user_search_is_answered_with_the_daemons_runtime() {
        // Group co-members are live MLS state only the runtime holds, so a
        // search dispatched without it silently loses them.
        assert!(is_hosted_runtime_command(&cli(&[
            "wn", "users", "search", "alice"
        ])));
    }

    #[test]
    fn user_show_is_answered_with_the_daemons_runtime() {
        assert!(is_hosted_runtime_command(&cli(&[
            "wn",
            "users",
            "show",
            &"aa".repeat(32)
        ])));
    }

    /// Commands that touch no runtime state must keep falling through, so the
    /// daemon does not reconcile accounts to answer a local question.
    #[test]
    fn purely_local_commands_are_not_hosted() {
        assert!(!is_hosted_runtime_command(&cli(&[
            "wn", "settings", "show"
        ])));
        assert!(!is_hosted_runtime_command(&cli(&["wn", "whoami"])));
    }

    /// Streaming subscriptions have their own socket entry points; routing them
    /// through the one-shot hosted path would answer once and hang up.
    #[test]
    fn streaming_subscriptions_are_not_hosted() {
        assert!(!is_hosted_runtime_command(&cli(&[
            "wn",
            "chats",
            "subscribe"
        ])));
    }
}
