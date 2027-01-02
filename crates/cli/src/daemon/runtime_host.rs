//! App-runtime hosting glue: reconciliation, event bridge, and hosted command dispatch.

use super::*;
use crate::commands::account::SetupRelays;
use crate::commands::nip46::is_nip46_nostrconnect_command;
use crate::commands::relays::RelayListEdits;
use crate::commands::{CommandContext, RuntimeHost, run_command, runs_on_runtime};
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

/// The daemon's runtime, with the app and the account home it was made from.
/// Hosted commands read through that app. One of their own would open every
/// database again.
#[derive(Clone)]
pub(crate) struct HostedRuntime {
    pub(crate) account_home: marmot_account::AccountHome,
    pub(crate) app: marmot_app::MarmotApp,
    pub(crate) runtime: marmot_app::MarmotAppRuntime,
    /// Orders the relay-list edits of commands that run side by side.
    pub(crate) relay_list_edits: Arc<RelayListEdits>,
}

#[derive(Default)]
pub(crate) struct AppRuntimeHost {
    /// Kept from the moment it is open, so that a start that fails for one
    /// account leaves the others served, and `abort_all` can shut a runtime
    /// down whose start was cancelled.
    pub(crate) runtime: Option<HostedRuntime>,
    /// Whether `runtime` has started completely. A start ends early at an account that fails.
    pub(crate) started: bool,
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
        if let Some(hosted) = &self.runtime {
            hosted.runtime.shutdown().await;
        }
        if let Some(handle) = self.bridge.take() {
            handle.abort();
        }
        self.runtime = None;
        self.started = false;
    }
}

#[derive(Default)]
pub(crate) struct DaemonWorkers {
    pub(crate) runtime: AppRuntimeHost,
}

impl DaemonWorkers {
    pub(crate) async fn abort_all(&mut self) {
        self.runtime.abort_all().await;
    }
}

impl DaemonDefaults {
    pub(super) fn account_home(&self) -> Result<marmot_account::AccountHome, crate::WnError> {
        let secret_store = crate::resolve_secret_store(self.secret_store)?;
        let keychain_service = crate::resolve_keychain_service(self.keychain_service.clone());
        crate::open_account_home(self.root.as_path(), secret_store, &keychain_service)
    }
}

/// Reconcile the app runtime under the workers lock and return a clone of it so the
/// caller can perform relay I/O WITHOUT holding the lock. The lock is held only for the
/// host-mutating reconcile (runtime create / bridge spawn / account reconcile), matching the
/// subscription handlers and fixing the head-of-line blocking in #633. Fails when no runtime could
/// be opened.
pub(crate) async fn reconcile_and_clone_runtime(
    defaults: &DaemonDefaults,
    state: Arc<Mutex<DaemonState>>,
    workers: &SharedDaemonWorkers,
) -> Result<HostedRuntime, crate::WnError> {
    reconcile_app_runtime(defaults, state, &mut workers.lock().await.runtime).await
}

async fn write_pairing_offer(stream: &mut (impl AsyncWrite + Unpin), uri: String) -> bool {
    write_stream_response_within(
        stream,
        &DaemonStreamResponse::ok(serde_json::json!({
            "type": "pairing_offer",
            "uri": uri,
        })),
        DAEMON_RESPONSE_WRITE_TIMEOUT,
    )
    .await
}

pub(crate) async fn handle_nip46_pair_connection(
    cli: Box<Cli>,
    stream: &mut UnixStream,
    defaults: &DaemonDefaults,
    state: Arc<Mutex<DaemonState>>,
    workers: &SharedDaemonWorkers,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let hosted = match reconcile_and_clone_runtime(defaults, state, workers).await {
        Ok(hosted) => hosted,
        Err(err) => {
            let output = crate::command_output_result(cli.json, Err(err));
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
        }
    };
    let (offer_tx, mut offer_rx) = mpsc::unbounded_channel::<String>();
    let pairing_fut = async {
        // A pairing request can carry any command.
        if !is_nip46_nostrconnect_command(&cli.command) {
            let refusal = crate::WnError::MissingNip46Mode { command: "nip46" };
            return crate::command_output_result(cli.json, Err(refusal));
        }
        run_hosted_command(&cli, None, None, &hosted, defaults, Some(&offer_tx)).await
    };
    tokio::pin!(pairing_fut);
    let (mut read_half, mut write_half) = stream.split();
    let mut eof_buf = [0_u8; 16];
    let cli_output = loop {
        tokio::select! {
            Some(uri) = offer_rx.recv() => {
                if !write_pairing_offer(&mut write_half, uri).await {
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
        if !write_pairing_offer(&mut write_half, uri).await {
            return Ok(());
        }
    }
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

/// Execute-path entry: reconcile under the lock, then dispatch the hosted command off the lock
/// against a cloned runtime handle (#633). This is the common `wn group|message|chats|…` path.
///
/// A local-only hosted command (a `wn relays repair` preview without `--apply`) bypasses worker
/// reconciliation, so it never starts stopped workers or dials relays.
pub(crate) async fn handle_app_runtime_command_request(
    cli: &Cli,
    import_nsec: Option<ImportNsec>,
    import_bunker: Option<ImportBunkerUri>,
    defaults: &DaemonDefaults,
    state: Arc<Mutex<DaemonState>>,
    workers: &SharedDaemonWorkers,
) -> Option<CliOutput> {
    if !runs_on_runtime(&cli.command) {
        return None;
    }
    if is_local_only_hosted_command(cli) {
        let existing = workers.lock().await.runtime.runtime.clone();
        if let Some(hosted) = existing {
            return Some(run_hosted_command(cli, None, None, &hosted, defaults, None).await);
        }
        let hosted = match open_app_runtime(defaults) {
            Ok(hosted) => hosted,
            Err(err) => return Some(crate::command_output_result(cli.json, Err(err))),
        };
        let output = run_hosted_command(cli, None, None, &hosted, defaults, None).await;
        hosted.runtime.shutdown().await;
        return Some(output);
    }
    let hosted = match reconcile_and_clone_runtime(defaults, state, workers).await {
        Ok(hosted) => hosted,
        Err(err) => return Some(crate::command_output_result(cli.json, Err(err))),
    };
    Some(run_hosted_command(cli, import_nsec, import_bunker, &hosted, defaults, None).await)
}

fn is_local_only_hosted_command(cli: &Cli) -> bool {
    matches!(
        &cli.command,
        crate::Command::Relays {
            command: crate::RelaysCommand::Repair { apply: false, .. },
        }
    )
}

/// Run a hosted command on an already-resolved runtime handle. It touches no shared daemon state,
/// so callers run it off the workers lock.
async fn run_hosted_command(
    cli: &Cli,
    import_nsec: Option<ImportNsec>,
    import_bunker: Option<ImportBunkerUri>,
    hosted: &HostedRuntime,
    defaults: &DaemonDefaults,
    pairing_offers: Option<&mpsc::UnboundedSender<String>>,
) -> CliOutput {
    let ctx = hosted_context(cli, hosted, defaults, pairing_offers);
    let result = run_command(&ctx, cli.command.clone(), import_nsec, import_bunker).await;
    crate::command_output_result(cli.json, result)
}

/// A client's `--relay` sets up an account. All other commands use the daemon's relay.
pub(crate) fn hosted_context<'a>(
    cli: &Cli,
    hosted: &'a HostedRuntime,
    defaults: &DaemonDefaults,
    pairing_offers: Option<&'a mpsc::UnboundedSender<String>>,
) -> CommandContext<'a> {
    let setup_relays = if cli.relay.is_some() {
        SetupRelays::only(cli.relay.clone())
    } else {
        SetupRelays {
            account: defaults.default_account_relays.clone(),
            discovery: defaults.discovery_relays.clone(),
        }
    };
    CommandContext {
        account_home: &hosted.account_home,
        app: &hosted.app,
        runtime: &hosted.runtime,
        account_flag: cli.account.clone(),
        relay: Some(defaults.relay.clone()),
        setup_relays,
        host: RuntimeHost::Daemon {
            relay_list_edits: &hosted.relay_list_edits,
            pairing_offers,
        },
    }
}

/// Bring the daemon's runtime and its accounts' workers up, and return the runtime.
///
/// An account that cannot start is recorded as runtime activity and holds nobody else up: its own
/// commands fail, those of the other accounts work.
pub(crate) async fn reconcile_app_runtime(
    defaults: &DaemonDefaults,
    state: Arc<Mutex<DaemonState>>,
    host: &mut AppRuntimeHost,
) -> Result<HostedRuntime, crate::WnError> {
    let first_start = host.runtime.is_none();
    let hosted = match &host.runtime {
        Some(hosted) => hosted.clone(),
        None => {
            let hosted = open_app_runtime(defaults)
                .inspect_err(|err| record_runtime_activity_error(&state, err.to_string()))?;
            host.runtime = Some(hosted.clone());
            hosted
        }
    };
    let runtime = &hosted.runtime;
    if host
        .bridge
        .as_ref()
        .is_none_or(|handle| handle.is_finished())
    {
        host.bridge = Some(spawn_app_runtime_bridge(state.clone(), runtime.subscribe()));
    }
    let result = if host.started {
        runtime.reconcile_accounts().await
    } else if first_start || runtime.reconcile_accounts().await.is_ok() {
        #[cfg(test)]
        if let Some(gate) = host.start_gate.clone() {
            gate.entered.add_permits(1);
            let _ = gate.release.acquire().await;
            assert!(
                !gate.panic.load(std::sync::atomic::Ordering::SeqCst),
                "start gate panics"
            );
        }
        let result = runtime.start().await;
        host.started = result.is_ok();
        result
    } else {
        // An account still fails, as it failed the start. That error stays on record, and the
        // start runs again once every account is up.
        Ok(())
    };
    if let Err(err) = result {
        record_runtime_activity_error(&state, err.to_string());
    }
    Ok(hosted)
}

pub(crate) fn open_app_runtime(defaults: &DaemonDefaults) -> Result<HostedRuntime, crate::WnError> {
    let account_home = defaults.account_home()?;
    let app = crate::app_for(
        &defaults.root,
        Some(defaults.relay.clone()),
        defaults.discovery_relays.clone(),
        account_home.clone(),
        false,
    )?;
    let runtime = app.runtime();
    marmot_app::configure_product_analytics_from_environment(&runtime, "daemon");
    Ok(HostedRuntime {
        account_home,
        app,
        runtime,
        relay_list_edits: Arc::default(),
    })
}

pub(crate) fn spawn_app_runtime_bridge(
    state: Arc<Mutex<DaemonState>>,
    mut receiver: broadcast::Receiver<marmot_app::MarmotAppEvent>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match receiver.recv().await {
                Ok(event) => {
                    handle_app_runtime_event(state.clone(), event);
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
        marmot_app::MarmotAppEvent::MessageReceived(message) => {
            let summary = marmot_app::SyncSummary {
                messages: vec![message.message],
                ..marmot_app::SyncSummary::default()
            };
            record_runtime_activity_report(
                &state,
                runtime_activity_report_from_summary(started_at, 1, &summary),
            );
        }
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
        marmot_app::MarmotAppEvent::PendingPostLinkSenderWorkChanged { .. } => {}
        // The runtime has already stopped the account; the CLI does not link
        // devices.
        marmot_app::MarmotAppEvent::DeviceUnlinked { .. } => {}
    }
}

pub(crate) fn empty_runtime_activity_report(started_at: u64) -> DaemonRuntimeActivityReport {
    DaemonRuntimeActivityReport {
        started_at,
        finished_at: started_at,
        ..Default::default()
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
    cli.home = Some(defaults.root.as_path().to_path_buf());
    cli.secret_store = defaults.secret_store;
    cli.keychain_service = defaults.keychain_service.clone();
    cli.socket = None;
}
