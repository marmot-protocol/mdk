//! The account worker's relay health check (see `client::relay_checks`).
//!
//! One check runs per account at a time, beside the writer: a host check
//! while one runs is refused at once with [`AppError::RelayCheckRunning`],
//! and the worker's own check at its start (the account's own key only) is
//! skipped when one already runs, since every check covers all checkable
//! inbox and NIP-65 relays. Its continuation runs on the writer: the client
//! merges and persists what it established, the worker publishes the check
//! state and announces a changed answer, then answers the host. A check
//! belongs to the client that started it: before the worker replaces its
//! client it cancels it ([`RelayChecks::replace`]), and before the worker
//! returns it cancels it and waits for its task ([`RelayChecks::end`]). A
//! host waiting on a cancelled check gets the error a dropped worker reply
//! gives.

use std::collections::BTreeSet;
use std::pin::Pin;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, Sleep};
use tokio_util::sync::CancellationToken;

use crate::client::relay_checks::RunningInboxCheck;
use crate::relay_caps::{DOCUMENT_FRESH_FOR, DOCUMENT_REFRESH_LEAD};
use crate::relay_health::{CheckMode, RunOutcome};
use crate::{AppClient, AppError};

/// Target interval between periodic reachability checks on a running account
/// worker (6 hours, per `docs/marmot-architecture/account-relay-health.md`).
const PERIODIC_RELAY_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// Maximum deterministic jitter added to each periodic check interval (30 min).
const PERIODIC_RELAY_CHECK_JITTER_MAX_SECS: u64 = 30 * 60;

/// Base interval between proactive NIP-11 capability refreshes on an idle
/// running worker (`DOCUMENT_FRESH_FOR - DOCUMENT_REFRESH_LEAD` = 50 minutes)
/// so positive documents renew before their 1-hour lifetime expires.
const CAPS_REFRESH_BASE_INTERVAL: Duration =
    DOCUMENT_FRESH_FOR.saturating_sub(DOCUMENT_REFRESH_LEAD);

/// Maximum deterministic jitter added to each proactive NIP-11 refresh
/// interval (5 minutes, keeping total delay within 50..=55 minutes < 1 hour).
const CAPS_REFRESH_JITTER_MAX_SECS: u64 = 5 * 60;

/// A host check's reply.
pub(super) type HostCheckReply = oneshot::Sender<Result<(), AppError>>;

/// Events produced by [`RelayChecks::next_event`].
pub(super) enum RelayCheckEvent {
    /// The running check ended with `outcome`.
    Settled(Option<RunOutcome>),
    /// No check is running and the periodic reachability interval elapsed.
    PeriodicDue,
    /// The earliest active warning snooze expired or an eligible failure
    /// streak crossed the 12-hour hysteresis threshold; local relay health
    /// should be re-evaluated and announced (independent of network probes).
    LocalWakeup,
    /// A bounded background NIP-11 capability warming pass finished; relay
    /// health should be re-evaluated and announced if capabilities changed.
    CapsWarmed,
    /// No warming pass is running and the lifetime-tied NIP-11 capability
    /// refresh interval elapsed; refresh expiring positive NIP-11 documents so
    /// an idle account never drops known restrictions across the 1-hour TTL.
    CapsRefreshDue,
}

struct RunningCapsWarm {
    task: JoinHandle<()>,
}

impl Drop for RunningCapsWarm {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Running {
    check: RunningInboxCheck,
    /// The host check it answers; `None` for the worker's own.
    respond: Option<HostCheckReply>,
}

/// Progress of the worker's automatic startup check for the current client.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum AutoCheckState {
    #[default]
    Pending,
    /// An automatic check ran when only NIP-65 relays were present; once
    /// inbox relays arrive, run one more automatic check covering them.
    Nip65Only,
    /// Automatic check complete for this client (or skipped under non-local signing).
    Complete,
}

pub(super) struct RelayChecks {
    running: Option<Running>,
    auto_check: AutoCheckState,
    /// Cancels the current client's check and background NIP-11 warming.
    cancel: CancellationToken,
    /// Checks of a replaced client, still finishing. The worker waits for
    /// them when it returns.
    retired: Vec<RunningInboxCheck>,
    /// Bounded background NIP-11 warming task for the current client.
    warming: Option<RunningCapsWarm>,
    /// Coalesced lead window for one follow-up warm pass if relay lists, a
    /// check request, or a refresh timer arrived while a warm pass was already
    /// in flight; targets are recomputed fresh when the queued pass launches.
    pending_warm: Option<Duration>,
    /// Warming tasks of a replaced client, drained on worker shutdown.
    retired_warms: Vec<RunningCapsWarm>,
    /// Lifetime-tied NIP-11 capability refresh timer (~50–55m, or test override).
    caps_refresh_sleep: Pin<Box<Sleep>>,
    caps_refresh_cycle: u64,
    caps_refresh_override: Option<Duration>,
    /// Periodic reachability check timer (6h + jitter, or test override).
    periodic_sleep: Pin<Box<Sleep>>,
    periodic_account_seed: String,
    periodic_cycle: u64,
    periodic_override: Option<Duration>,
    /// Local wakeup timer for the earliest warning snooze expiry or
    /// 12-hour unreachability hysteresis threshold crossing.
    local_wakeup_sleep: Option<Pin<Box<Sleep>>>,
    local_wakeup_unix: Option<u64>,
}

impl RelayChecks {
    pub(super) fn new(
        account_id_hex: &str,
        periodic_override: Option<Duration>,
        caps_refresh_override: Option<Duration>,
    ) -> Self {
        let initial_delay = Self::periodic_delay(account_id_hex, 0, periodic_override);
        let initial_caps_delay = Self::caps_refresh_delay(account_id_hex, 0, caps_refresh_override);
        Self {
            running: None,
            auto_check: AutoCheckState::Pending,
            cancel: CancellationToken::new(),
            retired: Vec::new(),
            warming: None,
            pending_warm: None,
            retired_warms: Vec::new(),
            caps_refresh_sleep: Box::pin(tokio::time::sleep_until(
                Instant::now() + initial_caps_delay,
            )),
            caps_refresh_cycle: 1,
            caps_refresh_override,
            periodic_sleep: Box::pin(tokio::time::sleep_until(Instant::now() + initial_delay)),
            periodic_account_seed: account_id_hex.to_owned(),
            periodic_cycle: 1,
            periodic_override,
            local_wakeup_sleep: None,
            local_wakeup_unix: None,
        }
    }

    /// Arm, update, or clear the local wakeup timer for the earliest active
    /// warning snooze expiry or 12-hour hysteresis threshold crossing.
    pub(super) fn sync_local_wakeup(&mut self, earliest_wakeup_unix: Option<u64>) {
        match earliest_wakeup_unix {
            None => {
                self.local_wakeup_unix = None;
                self.local_wakeup_sleep = None;
            }
            Some(wakeup_unix) => {
                if self.local_wakeup_unix == Some(wakeup_unix) && self.local_wakeup_sleep.is_some()
                {
                    return;
                }
                let now = crate::unix_now_seconds();
                let delay = Duration::from_secs(wakeup_unix.saturating_sub(now).max(1));
                self.local_wakeup_unix = Some(wakeup_unix);
                self.local_wakeup_sleep =
                    Some(Box::pin(tokio::time::sleep_until(Instant::now() + delay)));
            }
        }
    }

    fn periodic_delay(
        account_id_hex: &str,
        cycle: u64,
        periodic_override: Option<Duration>,
    ) -> Duration {
        if let Some(override_delay) = periodic_override {
            return override_delay;
        }
        let mut hasher = Sha256::new();
        hasher.update(account_id_hex.as_bytes());
        hasher.update(cycle.to_le_bytes());
        let digest = hasher.finalize();
        let raw = u64::from_le_bytes(digest[..8].try_into().expect("sha256 >= 8 bytes"));
        let jitter_secs = raw % (PERIODIC_RELAY_CHECK_JITTER_MAX_SECS + 1);
        PERIODIC_RELAY_CHECK_INTERVAL + Duration::from_secs(jitter_secs)
    }

    fn arm_periodic(&mut self) {
        let delay = Self::periodic_delay(
            &self.periodic_account_seed,
            self.periodic_cycle,
            self.periodic_override,
        );
        self.periodic_cycle = self.periodic_cycle.wrapping_add(1);
        self.periodic_sleep.as_mut().reset(Instant::now() + delay);
    }

    fn caps_refresh_delay(
        account_id_hex: &str,
        cycle: u64,
        caps_refresh_override: Option<Duration>,
    ) -> Duration {
        if let Some(override_delay) = caps_refresh_override {
            return override_delay;
        }
        let mut hasher = Sha256::new();
        hasher.update(b"caps-refresh:");
        hasher.update(account_id_hex.as_bytes());
        hasher.update(cycle.to_le_bytes());
        let digest = hasher.finalize();
        let raw = u64::from_le_bytes(digest[..8].try_into().expect("sha256 >= 8 bytes"));
        let jitter_secs = raw % (CAPS_REFRESH_JITTER_MAX_SECS + 1);
        CAPS_REFRESH_BASE_INTERVAL + Duration::from_secs(jitter_secs)
    }

    fn arm_caps_refresh(&mut self) {
        let delay = Self::caps_refresh_delay(
            &self.periodic_account_seed,
            self.caps_refresh_cycle,
            self.caps_refresh_override,
        );
        self.caps_refresh_cycle = self.caps_refresh_cycle.wrapping_add(1);
        self.caps_refresh_sleep
            .as_mut()
            .reset(Instant::now() + delay);
    }

    /// Pull the proactive NIP-11 refresh timer earlier if a cached `Available`
    /// document (for example one hydrated from `shared.sqlite3` on cold start)
    /// will expire before the current scheduled refresh deadline.
    pub(super) fn sync_caps_refresh(&mut self, client: &AppClient, label: &str) {
        if self.caps_refresh_override.is_some() {
            return;
        }
        let Some(earliest_delay) = client.app.next_relay_caps_refresh_delay(label) else {
            return;
        };
        let target_deadline = Instant::now() + earliest_delay;
        if target_deadline < self.caps_refresh_sleep.as_ref().deadline() {
            self.caps_refresh_sleep.as_mut().reset(target_deadline);
        }
    }

    /// The host asks for a check of account `label`. Returns the reply to
    /// send now: refused while a check runs, answered when there is nothing
    /// to dial or the check cannot start; `None` once a check started, which
    /// answers when it ends.
    pub(super) fn request(
        &mut self,
        client: &AppClient,
        label: &str,
        respond: HostCheckReply,
    ) -> Option<(HostCheckReply, Result<(), AppError>)> {
        if self.running.is_some() {
            return Some((respond, Err(AppError::RelayCheckRunning)));
        }
        match client.begin_inbox_relay_check(label, CheckMode::Manual) {
            Ok(Some(start)) => {
                self.running = Some(Running {
                    check: start.spawn(self.cancel.clone()),
                    respond: Some(respond),
                });
                None
            }
            Ok(None) => Some((respond, Ok(()))),
            Err(error) => Some((respond, Err(error))),
        }
    }

    /// The worker's own automatic check, once per client (local key only).
    /// Returns `true` when this call started a new check so the caller can
    /// publish updated `checking` state.
    pub(super) fn start_own(&mut self, client: &AppClient, label: &str) -> bool {
        if self.auto_check == AutoCheckState::Complete {
            return false;
        }
        if let Some(running) = &self.running {
            if running.check.has_inbox() {
                self.auto_check = AutoCheckState::Complete;
            }
            return false;
        }
        if !client
            .app
            .account_home()
            .account(label)
            .is_ok_and(|account| account.local_signing)
        {
            self.auto_check = AutoCheckState::Complete;
            return false;
        }
        match client.begin_inbox_relay_check(label, CheckMode::Startup) {
            Ok(Some(start)) => {
                if self.auto_check == AutoCheckState::Nip65Only && !start.has_inbox() {
                    return false;
                }
                self.auto_check = if start.has_inbox() {
                    AutoCheckState::Complete
                } else {
                    AutoCheckState::Nip65Only
                };
                self.running = Some(Running {
                    check: start.spawn(self.cancel.clone()),
                    respond: None,
                });
                true
            }
            Ok(None) | Err(_) => false,
        }
    }

    /// Start one bounded periodic reachability check if no check is currently
    /// running, and re-arm the periodic timer for the next cycle.
    ///
    /// For local-key accounts this runs a full check; for external-signer
    /// accounts it runs unauthenticated reachability-only probes without
    /// prompting NIP-46 or Amber.
    pub(super) fn start_periodic(&mut self, client: &AppClient, label: &str) -> bool {
        self.arm_periodic();
        if self.running.is_some() {
            return false;
        }
        match client.begin_inbox_relay_check(label, CheckMode::Periodic) {
            Ok(Some(start)) => {
                self.running = Some(Running {
                    check: start.spawn(self.cancel.clone()),
                    respond: None,
                });
                true
            }
            Ok(None) | Err(_) => false,
        }
    }

    /// Start (or coalesce) a bounded, non-blocking background NIP-11 warming
    /// pass for `label`'s policy-allowed account and default relays.
    ///
    /// Skips fresh cached entries, respects dial safety and `test-support`
    /// offline mode, never prompts an external signer, and never blocks
    /// `account_relay_health` or relay checks.
    pub(super) fn start_warm(&mut self, client: &AppClient, label: &str) {
        self.start_warm_with_lead(client, label, Duration::ZERO);
    }

    /// Re-arm the lifetime-tied NIP-11 refresh timer and proactively refresh
    /// any positive (`Available`) NIP-11 documents nearing [`DOCUMENT_FRESH_FOR`]
    /// expiry so an idle account retains known restrictions without gaps.
    pub(super) fn start_warm_refresh(&mut self, client: &AppClient, label: &str) {
        self.arm_caps_refresh();
        let refresh_lead = if self.caps_refresh_override.is_some() {
            DOCUMENT_FRESH_FOR
        } else {
            DOCUMENT_REFRESH_LEAD
        };
        self.start_warm_with_lead(client, label, refresh_lead);
    }

    fn start_warm_with_lead(&mut self, client: &AppClient, label: &str, refresh_lead: Duration) {
        if !client.app.relay_caps_warming_enabled() {
            return;
        }
        if self.warming.is_some() {
            self.pending_warm = Some(
                self.pending_warm
                    .map_or(refresh_lead, |existing| existing.max(refresh_lead)),
            );
            return;
        }
        let Ok(targets) = client.app.relay_caps_warm_targets(label) else {
            return;
        };
        if targets.is_empty() {
            return;
        }
        self.spawn_warm(client, targets, refresh_lead);
    }

    /// Launch any coalesced follow-up NIP-11 warming pass queued while the
    /// previous pass was in flight, recomputing fresh targets for `label`.
    pub(super) fn finish_warm(&mut self, client: &AppClient, label: &str) {
        let Some(refresh_lead) = self.pending_warm.take() else {
            return;
        };
        self.start_warm_with_lead(client, label, refresh_lead);
    }

    fn spawn_warm(&mut self, client: &AppClient, targets: Vec<String>, refresh_lead: Duration) {
        let cache = client.app.inner.relay_caps.clone();
        let policy = client.app.inner.config.relay_safety_policy();
        let cancel = self.cancel.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {}
                () = cache.warm_relays_with_refresh_lead_and_policy(&targets, &policy, refresh_lead) => {}
            }
        });
        self.warming = Some(RunningCapsWarm { task });
    }

    /// The relays the running check dials.
    pub(super) fn checking(&self) -> BTreeSet<String> {
        self.running
            .as_ref()
            .map(|running| running.check.relays().clone())
            .unwrap_or_default()
    }

    /// Next relay-check event: either the running check's outcome, the
    /// periodic reachability check timer when idle, a local wakeup (warning
    /// snooze expiration or 12-hour hysteresis threshold crossing), or a
    /// completed background NIP-11 warming pass. Cancel-safe.
    pub(super) async fn next_event(&mut self) -> RelayCheckEvent {
        let running = &mut self.running;
        let periodic_sleep = &mut self.periodic_sleep;
        let wakeup_sleep = &mut self.local_wakeup_sleep;
        let wakeup_unix = &mut self.local_wakeup_unix;
        let warming = &mut self.warming;
        let caps_refresh_sleep = &mut self.caps_refresh_sleep;
        let wakeup_fut = async {
            match wakeup_sleep.as_mut() {
                Some(sleep) => sleep.as_mut().await,
                None => std::future::pending::<()>().await,
            }
        };
        let warm_or_refresh = async {
            match warming.as_mut() {
                Some(active) => {
                    let _ = (&mut active.task).await;
                    *warming = None;
                    RelayCheckEvent::CapsWarmed
                }
                None => {
                    caps_refresh_sleep.as_mut().await;
                    RelayCheckEvent::CapsRefreshDue
                }
            }
        };
        let check_or_periodic = async {
            match running {
                Some(active) => RelayCheckEvent::Settled(active.check.result().await),
                None => {
                    periodic_sleep.as_mut().await;
                    RelayCheckEvent::PeriodicDue
                }
            }
        };
        tokio::select! {
            event = check_or_periodic => event,
            () = wakeup_fut => {
                *wakeup_sleep = None;
                *wakeup_unix = None;
                RelayCheckEvent::LocalWakeup
            }
            event = warm_or_refresh => event,
        }
    }

    /// The continuation, on the writer: the client merges and persists what
    /// the check established. Returns the host reply to send, if a host asked.
    pub(super) fn settle(
        &mut self,
        client: &mut AppClient,
        label: &str,
        outcome: Option<RunOutcome>,
    ) -> Option<(HostCheckReply, Result<(), AppError>)> {
        let running = self.running.take()?;
        self.arm_periodic();
        let result = match outcome {
            Some(outcome) => {
                if running.check.has_inbox() {
                    self.auto_check = AutoCheckState::Complete;
                }
                client.finish_inbox_relay_check(label, &outcome);
                Ok(())
            }
            None => Err(AppError::TransportClosed),
        };
        running.respond.map(|respond| (respond, result))
    }

    /// Before the worker replaces its client: cancel its check and warming.
    /// Their results never reach the next client, and a host waiting on a
    /// check hears the worker dropped its reply.
    pub(super) fn replace(&mut self) {
        self.retired.retain(|check| !check.is_finished());
        self.retired_warms.retain(|warm| !warm.task.is_finished());
        self.cancel.cancel();
        self.cancel = CancellationToken::new();
        self.auto_check = AutoCheckState::Pending;
        self.arm_periodic();
        self.arm_caps_refresh();
        self.local_wakeup_sleep = None;
        self.local_wakeup_unix = None;
        self.pending_warm = None;
        self.retired
            .extend(self.running.take().map(|running| running.check));
        self.retired_warms.extend(self.warming.take());
    }

    /// When the worker returns: cancel the check and warming tasks and wait
    /// for them to finish.
    pub(super) async fn end(&mut self) {
        self.cancel.cancel();
        self.pending_warm = None;
        let running = self.running.take().map(|running| running.check);
        for check in running.into_iter().chain(self.retired.drain(..)) {
            check.end().await;
        }
        let warming = self.warming.take();
        for mut warm in warming.into_iter().chain(self.retired_warms.drain(..)) {
            let _ = (&mut warm.task).await;
        }
    }
}
