//! Local Marmot agent connector daemon.

mod account;
mod agent_created_groups;
mod allowlist;
mod attachments;
#[cfg(test)]
mod attachments_tests;
mod bootstrap;
mod connection;
mod diagnostics;
mod doctor;
mod error;
mod event_projection;
mod group_profile_tool;
mod identity;
mod inbound;
mod inbound_marks;
mod invite_policy;
mod maintenance;
mod media_roots;
mod media_temp;
mod messaging;
mod reconcile_telemetry;
mod relays;
mod send_idempotency;
mod socket;
#[cfg(test)]
mod test_support;
mod timeline;
mod validation;

#[cfg(test)]
mod tests;

pub use bootstrap::{
    BootstrapError, BootstrapOptions, BootstrapResult, DEFAULT_BOOTSTRAP_LABEL, DEFAULT_RELAYS,
    RelaySource, ResolvedRelays, default_bootstrap_home, read_bootstrap_auth_token,
    resolve_bootstrap_home, resolve_bootstrap_socket, resolve_relays, run_bootstrap,
};
pub use doctor::{
    DoctorCheck, DoctorCounts, DoctorOptions, DoctorReport, DoctorScope, DoctorStatus, run_doctor,
};
pub use error::ConnectorError;
pub use group_profile_tool::{GroupProfileToolConfig, run_group_profile_tool};
pub use identity::{
    ExistingIdentityError, ExistingIdentityImport, MAX_IDENTITY_BYTES,
    import_existing_identity_file, import_existing_identity_secret,
};
pub use socket::{bind_connector_socket, bind_connector_socket_with_mode, default_socket_path};

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use agent_control::AgentControlEvent;
use marmot_account::{AccountHome, AccountSummary};
use marmot_app::{
    AccountRelayListBootstrap, AppError, DirectoryError, MarmotApp, MarmotAppConfig,
    MarmotAppRuntime,
};
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, broadcast};

// Re-exported at the crate root so `crate::AppMessageQuery` resolves for the white-box tests in
// `src/tests.rs`; the crate's own modules import it from `marmot_app` directly.
#[cfg(test)]
pub(crate) use marmot_app::AppMessageQuery;

use crate::allowlist::AllowlistStore;
use crate::event_projection::InboundCatchUpDriver;
use crate::messaging::DebugFinalSendStore;
use crate::send_idempotency::SendIdempotencyStore;
use crate::socket::{bind_connector_socket_with_owned_home, verify_control_socket_link};
use crate::validation::{
    endpoint, validate_control_plane_config, validate_dev_relay_urls, validate_relay_url,
};

pub(crate) const AGENT_SOCKET_DIR_MODE: u32 = 0o700;
pub(crate) const AGENT_SOCKET_MODE: u32 = 0o600;
pub(crate) const ALLOWLIST_DIR: &str = "agent-allowlist";

/// Recover the protected value after a previous holder panicked instead of
/// permanently bricking an in-memory connector store.
pub(crate) fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whole-operation deadline for control-socket I/O and request-scoped name
/// resolution. A peer cannot reset it by trickling bytes or partial progress.
pub(crate) const CONTROL_OPERATION_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const CONTROL_BUSY_RESPONSE_TIMEOUT: Duration = Duration::from_millis(100);
pub(crate) const INBOUND_CATCH_UP_BASE_INTERVAL: Duration = Duration::from_secs(5);
/// Upper bound for the inbound catch-up safety net's adaptive backoff
/// (mdk#1380). Steady-state delivery is push-driven through each account
/// worker's live receive loop; the driver's scheduled passes only heal silent
/// notification gaps, so an idle subscription may sink to this cadence while
/// any qualifying runtime activity snaps it back to the base interval.
pub(crate) const INBOUND_CATCH_UP_MAX_INTERVAL: Duration = Duration::from_secs(60);
pub(crate) const INVITE_POLICY_RECONCILE_INTERVAL: Duration = Duration::from_secs(5);
/// Upper bound for the invite-policy worker's idle safety enumeration
/// (mdk#1380). Event-driven joins, the startup enumeration, and per-candidate
/// retry wake-ups cover the hot paths; a fully idle safety pass only needs to
/// rediscover state that survived a missed event or process restart.
pub(crate) const INVITE_POLICY_RECONCILE_MAX_INTERVAL: Duration = Duration::from_secs(60);
pub(crate) const INVITE_POLICY_RETRY_BASE: Duration = Duration::from_secs(5);
pub(crate) const INVITE_POLICY_RETRY_MAX: Duration = Duration::from_secs(300);
/// Maximum age of a decrypted inbound media temp directory before the sweeper
/// removes the whole per-blob dir under `$TMPDIR/marmot-media/`.
pub(crate) const MEDIA_TEMP_MAX_AGE: Duration = Duration::from_secs(3600);
/// How often the background sweeper scans for stale inbound media temp dirs.
pub(crate) const MEDIA_TEMP_SWEEP_INTERVAL: Duration = Duration::from_secs(60);
pub(crate) use agent_control::{
    MAX_MEDIA_UPLOAD_ATTACHMENT_BYTES, MAX_MEDIA_UPLOAD_ATTACHMENTS, MAX_MEDIA_UPLOAD_BATCH_BYTES,
};
/// Capacity of the per-subscription cursor of debug-injected inbound message ids already
/// delivered.
pub(crate) const DELIVERED_INBOUND_CURSOR_CAPACITY: usize = 4096;
pub(crate) const MAX_PROFILE_NAME_CHARS: usize = 80;
/// Longest value the connector accepts for one optional kind-0 field (`about`,
/// `picture`, `nip05`, `lud16`). Those fields are free text read from the control
/// socket, so they are bounded like the name: generous for a bio, and far below
/// anything that would turn one control request into a multi-KB profile event.
pub(crate) const MAX_PROFILE_FIELD_CHARS: usize = 512;

/// Inclusive bound on one relay URL a control request may publish. A relay URL
/// is a routing handle, not free text: the bound keeps one request from
/// publishing a multi-KB kind-10002/10050 entry.
pub(crate) const MAX_RELAY_URL_CHARS: usize = 512;

/// Default maximum concurrently served control-socket connections. The
/// control plane is local and authenticated, but the threat model includes a
/// prompt-injected/compromised gateway; each connection holds a spawned task
/// plus, for `SubscribeInbound`, runtime/debug subscriptions and a delivered
/// cursor, so beyond the cap new connections receive `server_busy` and close.
pub const MAX_CONTROL_CONNECTIONS: usize = 64;
/// Long-lived inbound subscriptions are capped separately so one-shot sends
/// and policy operations retain connection capacity.
pub(crate) const MAX_CONTROL_SUBSCRIPTIONS: usize = 16;
/// Poll interval while `AgentConnector::start` runs so a removed or replaced
/// control-socket path is detected before the accept loop begins.
pub(crate) const CONTROL_SOCKET_LINK_POLL_INTERVAL: Duration = Duration::from_millis(250);

pub(crate) async fn with_control_operation_timeout<T, F>(
    operation: &'static str,
    future: F,
) -> Result<T, ConnectorError>
where
    F: Future<Output = T>,
{
    with_control_operation_timeout_after(operation, CONTROL_OPERATION_TIMEOUT, future).await
}

pub(crate) async fn with_control_operation_timeout_after<T, F>(
    operation: &'static str,
    timeout_after: Duration,
    future: F,
) -> Result<T, ConnectorError>
where
    F: Future<Output = T>,
{
    tokio::time::timeout(timeout_after, future)
        .await
        .map_err(|_| ConnectorError::OperationTimedOut(operation))
}

#[derive(Clone, Debug)]
pub struct AgentConnectorConfig {
    pub home: PathBuf,
    pub socket: PathBuf,
    pub socket_dir_mode: u32,
    pub socket_mode: u32,
    pub relays: Vec<String>,
    /// Dev/test-only bypass for the welcomer allowlist. Requires
    /// `debug_controls`; a pending invite still needs an authenticated MLS
    /// welcomer identity.
    pub dev_allow_any_invites: bool,
    pub debug_controls: bool,
    pub auth_token: Option<String>,
    /// Roots from which control clients may request outbound plaintext media.
    /// Empty is fail-closed: every path-based media send is denied.
    pub media_allowed_roots: Vec<PathBuf>,
    /// Cap on concurrently served control connections; connections beyond it
    /// are closed at accept time. Must be nonzero.
    pub max_connections: usize,
    /// Dev/test gate for loopback relay endpoints (e.g. an in-process
    /// `MockRelay` or a local `nostr-rs-relay`). Admits loopback only;
    /// private/link-local/CGNAT relay hosts stay rejected. Off by default:
    /// production rejects non-public relay hosts at the relay-safety chokepoint.
    /// Threaded into the connector's
    /// `MarmotAppConfig::allow_loopback_relay_endpoints`.
    pub allow_loopback_relays: bool,
}

impl AgentConnectorConfig {
    pub fn new(home: impl Into<PathBuf>) -> Self {
        let home = home.into();
        let socket = default_socket_path(&home);
        Self {
            home,
            socket,
            socket_dir_mode: AGENT_SOCKET_DIR_MODE,
            socket_mode: AGENT_SOCKET_MODE,
            relays: Vec::new(),
            dev_allow_any_invites: false,
            debug_controls: false,
            auth_token: None,
            media_allowed_roots: Vec::new(),
            max_connections: MAX_CONTROL_CONNECTIONS,
            allow_loopback_relays: false,
        }
    }
}

#[derive(Clone)]
pub struct AgentConnector {
    pub(crate) account_home: AccountHome,
    pub(crate) allowlists: AllowlistStore,
    pub(crate) agent_created_groups: agent_created_groups::AgentCreatedGroupsStore,
    pub(crate) dev_allow_any_invites: bool,
    pub(crate) debug_controls: bool,
    pub(crate) auth_token: Option<String>,
    pub(crate) media_allowed_roots: media_roots::MediaAllowedRoots,
    pub(crate) debug_events: broadcast::Sender<AgentControlEvent>,
    pub(crate) debug_final_sends: DebugFinalSendStore,
    pub(crate) idempotency: SendIdempotencyStore,
    pub(crate) app: MarmotApp,
    pub(crate) runtime: MarmotAppRuntime,
    pub(crate) inbound_catch_up: InboundCatchUpDriver,
    /// Durable per-scope inbound delivery marks (mdk#3551).
    pub(crate) inbound_marks: inbound_marks::InboundMarks,
    /// Aggregate counters for the background reconciliation loops (mdk#1380).
    pub(crate) reconcile_telemetry: std::sync::Arc<reconcile_telemetry::ReconcileTelemetry>,
    /// Test-only fault-injection hooks for the invite-policy worker (absent
    /// from production builds). Shared across connector clones.
    #[cfg(test)]
    pub(crate) test_hooks: std::sync::Arc<test_support::ConnectorTestHooks>,
    relays: Vec<String>,
    /// Per-account edit locks for relay-list mutations. Two control requests
    /// that read the same published list would each publish a merge of it, and
    /// the entry added by the loser would disappear even though both answered
    /// success. Bounded by the number of local accounts, like the runtime's
    /// follow-list locks.
    relay_list_edits:
        Arc<std::sync::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Dev/test gate for loopback relay URLs a control request may declare.
    /// Same switch as the relay-plane gate; a production connector rejects a
    /// `ws://` loopback entry here rather than letting one control request widen
    /// its own reach (see `docs/marmot-architecture/overview/dial-safety.md`).
    allow_loopback_relays: bool,
    connection_errors: Arc<AtomicU64>,
    /// Connections closed at accept time because the concurrency cap was hit.
    /// Kept separate from `connection_errors` so expected backpressure does
    /// not muddy fault-rate diagnostics.
    connections_refused: Arc<AtomicU64>,
    subscription_limiter: Arc<Semaphore>,
}

impl AgentConnector {
    pub fn open(config: AgentConnectorConfig) -> Result<Self, ConnectorError> {
        validate_control_plane_config(&config)?;
        let media_allowed_roots =
            media_roots::MediaAllowedRoots::prepare(&config.media_allowed_roots)?;
        let account_home = AccountHome::open(&config.home);
        let relays = config.relays;
        let app = MarmotApp::try_with_relays_and_account_home_and_config(
            &config.home,
            relays.clone(),
            account_home.clone(),
            MarmotAppConfig::white_noise()
                .with_allow_loopback_relay_endpoints(config.allow_loopback_relays)
                .with_loopback_only_relay_endpoints(
                    config.dev_allow_any_invites || config.debug_controls,
                ),
        )?;
        let runtime = MarmotAppRuntime::new(app.clone());
        marmot_app::configure_product_analytics_from_environment(&runtime, "agent");
        let reconcile_telemetry =
            std::sync::Arc::new(reconcile_telemetry::ReconcileTelemetry::default());
        let inbound_catch_up =
            InboundCatchUpDriver::new(runtime.clone(), reconcile_telemetry.clone());
        let allowlists = AllowlistStore::new(&config.home);
        let inbound_marks = inbound_marks::InboundMarks::new(account_home.clone());
        let (debug_events, _) = broadcast::channel(1024);
        let connector = Self {
            account_home,
            allowlists,
            agent_created_groups: agent_created_groups::AgentCreatedGroupsStore::new(&config.home),
            dev_allow_any_invites: config.dev_allow_any_invites,
            debug_controls: config.debug_controls,
            auth_token: config.auth_token,
            media_allowed_roots,
            debug_events,
            debug_final_sends: DebugFinalSendStore::default(),
            idempotency: SendIdempotencyStore::new(&config.home),
            app,
            runtime,
            inbound_catch_up,
            inbound_marks,
            reconcile_telemetry,
            #[cfg(test)]
            test_hooks: std::sync::Arc::new(test_support::ConnectorTestHooks::default()),
            relays,
            relay_list_edits: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            allow_loopback_relays: config.allow_loopback_relays,
            connection_errors: Arc::new(AtomicU64::new(0)),
            connections_refused: Arc::new(AtomicU64::new(0)),
            subscription_limiter: Arc::new(Semaphore::new(MAX_CONTROL_SUBSCRIPTIONS)),
        };
        connector.validate_dev_mode_persisted_relays()?;
        Ok(connector)
    }

    pub(crate) fn dev_or_debug_controls_enabled(&self) -> bool {
        self.dev_allow_any_invites || self.debug_controls
    }

    pub(crate) fn validate_dev_mode_persisted_relays(&self) -> Result<(), ConnectorError> {
        if !self.dev_or_debug_controls_enabled() {
            return Ok(());
        }
        for account in self.account_home.accounts()? {
            let status = self.app.account_relay_list_status(&account.label)?;
            validate_dev_relay_urls(status_relay_urls(&status), self.allow_loopback_relays)?;
            for group in self.app.groups(&account.label)? {
                if group.disbanded {
                    continue;
                }
                let group_relays = group.nostr_routing.relays.iter().map(String::as_str).chain(
                    group
                        .prior_nostr_routes
                        .iter()
                        .flat_map(|route| route.relays.iter().map(String::as_str)),
                );
                validate_dev_relay_urls(group_relays, self.allow_loopback_relays)?;
            }
        }
        Ok(())
    }

    pub async fn serve_once(&self, listener: &UnixListener) -> Result<(), ConnectorError> {
        let (stream, _peer_addr) = listener.accept().await?;
        self.handle_connection(stream).await
    }

    pub async fn start(&self) -> Result<(), ConnectorError> {
        self.runtime.start().await?;
        self.spawn_invite_policy_worker();
        self.spawn_media_temp_sweeper();
        let observation = self.runtime.begin_product_operation(
            marmot_app::ProductFamily::Agent,
            "readiness",
            marmot_app::ProductUnit::Attempt,
        );
        let readiness = self.ensure_agent_accounts_ready().await;
        if let Some(observation) = observation {
            observation.finish(if readiness.is_ok() {
                "success"
            } else {
                "failure"
            });
        }
        readiness?;
        Ok(())
    }

    async fn ensure_agent_accounts_ready(&self) -> Result<(), ConnectorError> {
        let accounts = self.account_home.accounts()?;
        for account in accounts.into_iter().filter(|account| account.local_signing) {
            self.ensure_agent_account_relay_lists(&account).await?;
            let has_key_package = !self
                .runtime
                .account_key_packages(&account.label, Vec::new())
                .await?
                .is_empty();
            if !has_key_package {
                self.runtime.publish_key_package(&account.label).await?;
            }
        }
        Ok(())
    }

    /// Give a local agent account both relay lists before its KeyPackage is read.
    ///
    /// Both lists are replaceable, so a publish replaces whatever the identity
    /// already published. The KeyPackage publish that follows replaces every list
    /// the cache does not hold complete (a kind 10002 with no write relay counts
    /// as missing), so this returns only once the cached lists are complete. An
    /// identity imported offline has no cached copy, and an empty cache is not
    /// absence: read the published lists first and adopt what the read finds (it
    /// caches them). Publish the configured relays only for a list that a
    /// complete read of those relays, and of the outboxes they advertise, proves
    /// absent. Anything else publishes nothing and fails startup, again on every
    /// later start, until the lists are complete.
    async fn ensure_agent_account_relay_lists(
        &self,
        account: &AccountSummary,
    ) -> Result<(), ConnectorError> {
        let cached = self.app.account_relay_list_status(&account.label)?;
        if cached.complete {
            return Ok(());
        }
        if self.relays.is_empty() {
            return Err(AppError::MissingRelayLists(cached.missing).into());
        }

        let relays = self.configured_relay_endpoints();
        let published = match self
            .app
            .directory()
            .resolve_account_relay_list_status_for_account_id(
                &account.account_id_hex,
                relays.clone(),
            )
            .await
        {
            Ok(status) => status,
            Err(DirectoryError::DirectoryLookupIncomplete(_)) => {
                return Err(ConnectorError::RelayListInconclusive("read_incomplete"));
            }
            Err(error) => return Err(error.into()),
        };
        if self.dev_or_debug_controls_enabled() {
            validate_dev_relay_urls(status_relay_urls(&published), self.allow_loopback_relays)?;
        }
        let status = self
            .app
            .publish_missing_account_relay_lists_from_status(
                &account.label,
                AccountRelayListBootstrap::new(relays.clone(), relays),
                published,
            )
            .await?;
        if !status.complete {
            return Err(AppError::MissingRelayLists(status.missing).into());
        }
        Ok(())
    }

    pub(crate) fn configured_relay_endpoints(&self) -> Vec<cgka_traits::TransportEndpoint> {
        self.relays.iter().map(|relay| endpoint(relay)).collect()
    }
}

fn status_relay_urls(status: &marmot_app::AccountRelayListStatus) -> impl Iterator<Item = &str> {
    status
        .default_relays
        .iter()
        .chain(status.bootstrap_relays.iter())
        .chain(status.nip65.relays.iter())
        .chain(status.nip65.read_relays.iter())
        .chain(status.nip65.write_relays.iter())
        .chain(status.inbox.relays.iter())
        .chain(status.inbox.read_relays.iter())
        .chain(status.inbox.write_relays.iter())
        .map(String::as_str)
}

pub async fn serve_socket(config: AgentConnectorConfig) -> Result<(), ConnectorError> {
    validate_control_plane_config(&config)?;
    // A relay the relay plane would refuse fails startup here, with a reason,
    // rather than failing every route that names it later.
    for relay in &config.relays {
        validate_relay_url(relay, config.allow_loopback_relays)?;
    }
    if config.dev_allow_any_invites {
        tracing::warn!(
            target: "agent_connector",
            method = "serve_socket",
            "DANGER: dev allow-any invite policy is enabled; authenticated welcomers bypass the allowlist"
        );
    }
    let (listener, link_identity) = bind_connector_socket_with_owned_home(
        &config.socket,
        config.socket_dir_mode,
        config.socket_mode,
        Some(&config.home),
    )?;
    let socket_path = config.socket.clone();
    let max_connections = config.max_connections;
    let management_home = config.home.clone();
    let connector = AgentConnector::open(config)?;
    let mut management_tasks = tokio::task::JoinSet::new();
    match usage_diagnostics::bind(&management_home) {
        Ok(listener) => {
            let runtime = connector.runtime.clone();
            management_tasks.spawn(usage_diagnostics::serve(listener, runtime));
        }
        Err(_) => tracing::warn!(target: "agent_connector", method = "serve_socket",
            error_code = "usage_diagnostics_bind_failed", "local diagnostics controls unavailable"),
    }
    let link_loss = wait_control_socket_link_loss(&socket_path, link_identity);
    tokio::pin!(link_loss);
    // Losing the published path makes this process unreachable, so cancellation
    // of startup is intentional: it has the same failure semantics as the
    // supervisor terminating an orphaned process. Completed startup writes are
    // retained and the next start rechecks them before applying missing state.
    // Revisit this contract before adding a non-restart-safe mutation to start().
    tokio::select! {
        res = connector.start() => res?,
        err = &mut link_loss => return Err(err),
    }
    let connection_limiter = Arc::new(Semaphore::new(max_connections));
    loop {
        let accepted = tokio::select! {
            err = &mut link_loss => {
                return Err(err);
            }
            accepted = listener.accept() => accepted,
        };
        let (mut stream, _peer_addr) = match accepted {
            Ok(accepted) => accepted,
            Err(err) => {
                let connection_error =
                    connector.connection_errors.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::warn!(
                    target: "agent_connector",
                    method = "serve_socket",
                    connection_error,
                    error_code = "accept_error",
                    error_kind = ?err.kind(),
                    "accept failed"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Bound concurrent per-connection tasks (and the subscriptions and
        // cursors they hold): beyond the cap the connection is closed instead
        // of served.
        let Ok(permit) = Arc::clone(&connection_limiter).try_acquire_owned() else {
            let connections_refused = connector
                .connections_refused
                .fetch_add(1, Ordering::Relaxed)
                + 1;
            tracing::warn!(
                target: "agent_connector",
                method = "serve_socket",
                connections_refused,
                error_code = "connection_limit_exceeded",
                "refusing control connection beyond the concurrency cap"
            );
            let response = agent_control::AgentControlEnvelope::new(
                None,
                agent_control::AgentControlResponse::Error {
                    code: "server_busy".to_owned(),
                    message: "agent connector connection capacity is busy".to_owned(),
                    // Admission happens before any request frame is read, so
                    // this response cannot carry a request id. Do not promise
                    // application-level retryability on an uncorrelated frame.
                    retryable: false,
                },
            );
            let _ = crate::connection::write_control_frame_with_timeout(
                &mut stream,
                &response,
                CONTROL_BUSY_RESPONSE_TIMEOUT,
            )
            .await;
            continue;
        };
        let connector = connector.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(err) = connector.handle_connection(stream).await {
                let connection_error =
                    connector.connection_errors.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::warn!(
                    target: "agent_connector",
                    method = "serve_socket",
                    connection_error,
                    error_code = err.privacy_safe_code(),
                    "connection failed"
                );
            }
        });
    }
}

async fn wait_control_socket_link_loss(
    socket_path: &Path,
    link_identity: fs_private::UnixSocketInode,
) -> ConnectorError {
    let mut ticker = tokio::time::interval(CONTROL_SOCKET_LINK_POLL_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if let Err(err) = verify_control_socket_link(socket_path, link_identity) {
            tracing::error!(
                target: "agent_connector",
                method = "serve_socket",
                error_code = "control_socket_link_lost",
                "control socket path no longer names the bound listener"
            );
            return err;
        }
    }
}

mod usage_diagnostics;
pub use usage_diagnostics::{
    UsageDiagnosticsCommand, UsageDiagnosticsReport, manage_usage_diagnostics,
};

// The `wn-agent` binary's unit tests run in this library's test binary, so it needs no test
// harness of its own (`test = false` in Cargo.toml); `extern crate self` lets
// its `agent_connector::` paths resolve here.
#[cfg(test)]
extern crate self as agent_connector;
#[cfg(test)]
#[expect(
    dead_code,
    reason = "the binary's `main` and helpers are unused when it is compiled as a test module"
)]
#[path = "bin/wn-agent.rs"]
mod wn_agent_bin;
