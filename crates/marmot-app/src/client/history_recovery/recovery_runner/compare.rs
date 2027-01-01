//! One comparison quantum: NIP-77 comparisons of a unit's planned ranges with
//! what the account holds there, oldest first, each difference fetched by id
//! (`run_comparison`).
//!
//! A group's debt unit compares instead of sweeping when its relay's caps
//! show NIP-77 and the account already holds events in the owed ranges
//! ([`plan_debt`]). Below the inventory's floor the held set is incomplete,
//! so a comparison there may fetch already-seen events older than the floor,
//! while still skipping everything held above it. Otherwise a sweep is
//! cheaper: with nothing held, every id the relay names is fetched anyway.
//! The inbox's debt ([`plan_inbox`]) and a re-check ([`super::recheck`])
//! always compare.
//!
//! Each window the comparison certifies is staged with its events and covered
//! through the quantum's mark, as a sweep slice is. What a cut window fetched
//! is staged uncovered: the next quantum's held set includes it, so a large
//! difference finishes over several quanta and nothing is fetched twice. One
//! quantum fetches at most what one relay may stage for a group.
//!
//! The quantum reports through the sweep's [`QuantumReport`], with its end
//! read as the sweep end that settles alike ([`verdict`]), so the outcome
//! table stays `quantum::classify` alone.
//!
//! Groups that all owe the same relay are compared together ([`run_batch`],
//! mdk#5119): each window's filter names the groups that owe it, and a group is
//! asked about other seconds only where the account already holds all of the
//! relay's events ([`batch_windows`]). Which group a refusal, a timeout or a
//! withheld id is due to cannot be told from such a reply, so it strikes none
//! of them: they are compared one at a time next.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use cgka_traits::TransportDelivery;
use cgka_traits::storage::{StorageError, StorageResult};
use nostr::prelude::{Event, EventId};
use storage_sqlite::{
    RecoveryCoverageMark, RecoveryCoverageProof, RecoveryCoverageRange, RecoveryStagedSlice,
    SqliteAppStorage, TransportReconciliationItem, TransportReconciliationRoute,
};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use transport_nostr_adapter::compare::{
    COMPARE_SET_LIMIT, CompareEnd, ComparePolicy, CompareRelay, CompareReply, CompareReport,
    CompareRequest, CompareScope, CompareSink, IdsReply, LocalItem, run_comparison,
};
use transport_nostr_adapter::sweep::{
    ClosedReason, RelayCaps, SweepEnd, SweepRange, SweepRoute, SweepSinkError, UnreachableKind,
};

use super::policy::RUNNER_HEAVY_COMPARED_SHARE;
use super::quantum::{
    BatchSuppression, QuantumReport, SinkStop, allocate_batch_bytes, event_bytes,
    matching_group_h_tags, route_events,
};
use super::recheck::merged;
use super::select::{BegunBatchEntry, held_frames_for_turn};
use super::{DebtTurn, RecoveryRunnerPolicy, RunnerHost, UnitKey, WorkerTurn};

/// What one comparison quantum compares. Not `Debug`: it carries its unit.
pub(super) struct ComparePlan {
    pub(super) key: UnitKey,
    /// What the comparison asks the relay for.
    pub(super) route: SweepRoute,
    pub(super) best_effort: bool,
    /// The relay's caps as last known: the comparison read NIP-77 there, or,
    /// for the inbox, whatever is known of them.
    pub(super) caps: RelayCaps,
    /// Disjoint merged comparison windows, oldest first.
    pub(super) ranges: Vec<SweepRange>,
    /// The seconds its first comparison may span: the unit's slice width once
    /// that is below a sweep's first one, else as wide as the range. A partial
    /// reply narrowed it to what the connection carries, or a dense route's
    /// full pages did.
    pub(super) width: Option<u64>,
    /// The unit's observed cap, which a comparison leaves as it is.
    pub(super) observed_cap: Option<u32>,
    /// Sorted, disjoint ranges that were already covered when planned (empty
    /// for debt/inbox comparisons). Events staged inside these count as late
    /// findings without splitting contiguous `covered ∪ retired` comparisons
    /// into separate NIP-77 sessions.
    pub(super) covered_ranges: Vec<RecoveryCoverageRange>,
    /// What the account holds in the ranges: its inventory and what any
    /// relay staged, sorted.
    pub(super) local: Vec<LocalItem>,
    /// The un-cover generation before the fetch.
    pub(super) mark: RecoveryCoverageMark,
    /// A re-check: a certified window that found nothing is proved as a
    /// re-check, one that found something as a comparison.
    pub(super) recheck: bool,
    pub(super) foreground: bool,
}

/// What a comparison quantum adds to its [`QuantumReport`].
#[derive(Clone, Copy, Debug)]
pub(super) struct CompareFacts {
    /// How its last comparison call ended.
    pub(super) end: CompareEnd,
    /// The second after the last window it certified: where a re-check pass
    /// resumes.
    pub(super) checked_through: Option<u64>,
    /// Events staged inside ranges covered when planned.
    pub(super) late: u64,
}

/// A debt unit's comparison plan, when it should compare: its relay's caps
/// as last recorded show NIP-77 and the account holds events in the owed
/// ranges. Below the inventory's floor the held set is incomplete, so
/// pre-floor events are fetched and admitted idempotently while everything
/// held above the floor is skipped via NIP-77. `None` sweeps.
pub(super) fn plan_debt(
    app: &SqliteAppStorage,
    key: &UnitKey,
    ranges: &[SweepRange],
    now: u64,
) -> StorageResult<Option<(RelayCaps, Vec<LocalItem>)>> {
    let (Some(first), Some(last)) = (ranges.first(), ranges.last()) else {
        return Ok(None);
    };
    let Some(caps) = recorded_caps(app, &key.relay)? else {
        return Ok(None);
    };
    let inventory =
        app.transport_reconciliation_inventory_in_range(&key.route, now, first.since, last.until)?;
    let local = local_items(app, &key.route, &inventory.items, first.since, last.until)?;
    let held = local.iter().any(|item| {
        ranges
            .iter()
            .any(|range| range.since <= item.created_at && item.created_at <= range.until)
    });
    Ok(held.then_some((caps, local)))
}

/// Result of planning a batch peer's debt comparison within a shared
/// inventory-read budget.
pub(super) enum BoundedDebtPlan {
    /// Relay does not advertise NIP-77 or the peer holds no items in its owed
    /// ranges (sweep instead, or join as an empty-held comparison peer).
    Sweep,
    /// Peer holds items in its owed ranges within the remaining read budget.
    Compare(RelayCaps, Vec<LocalItem>),
    /// Reading the peer's owed ranges would exceed the remaining batch budget.
    OverBudget,
}

/// Like [`plan_debt`], but reads only the individual owed `ranges` (skipping
/// covered gaps between separated debts) and deducts every read row from
/// `read_budget`.
pub(super) fn plan_debt_bounded(
    app: &SqliteAppStorage,
    key: &UnitKey,
    ranges: &[SweepRange],
    now: u64,
    read_budget: &mut usize,
) -> StorageResult<BoundedDebtPlan> {
    if ranges.is_empty() {
        return Ok(BoundedDebtPlan::Sweep);
    }
    let Some(caps) = recorded_caps(app, &key.relay)? else {
        return Ok(BoundedDebtPlan::Sweep);
    };
    let mut local = Vec::new();
    for range in ranges {
        let Some(items) = bounded_local_items(
            app,
            &key.route,
            now,
            range.since,
            range.until,
            *read_budget,
            false,
            read_budget,
        )?
        else {
            return Ok(BoundedDebtPlan::OverBudget);
        };
        local.extend(items);
    }
    if local.is_empty() {
        return Ok(BoundedDebtPlan::Sweep);
    }
    local.sort_unstable();
    local.dedup();
    Ok(BoundedDebtPlan::Compare(caps, local))
}

/// The inbox's comparison plan: its caps (as recorded, else `read`), and what
/// the account holds in the owed ranges. The inbox is never swept, so it
/// compares whatever its relay's caps say; a relay that will not compare
/// refuses the unit ([`ComparePlan::sweeps_otherwise`]). Below the
/// inventory's floor the held set is incomplete, so a comparison there may
/// fetch wraps the account holds: they stage and admit as already held.
pub(super) fn plan_inbox(
    app: &SqliteAppStorage,
    key: &UnitKey,
    ranges: &[SweepRange],
    read: Option<RelayCaps>,
    now: u64,
) -> StorageResult<(RelayCaps, Vec<LocalItem>)> {
    let caps = app
        .recovery_relay_health(&key.relay)?
        .and_then(|health| health.caps)
        .map(|caps| RelayCaps {
            max_limit: caps.max_limit,
            negentropy: caps.negentropy,
        })
        .or(read)
        .unwrap_or_default();
    let (Some(first), Some(last)) = (ranges.first(), ranges.last()) else {
        return Ok((caps, Vec::new()));
    };
    let inventory =
        app.transport_reconciliation_inventory_in_range(&key.route, now, first.since, last.until)?;
    let local = local_items(app, &key.route, &inventory.items, first.since, last.until)?;
    Ok((caps, local))
}

/// The relay's recorded caps, if they show NIP-77.
pub(super) fn recorded_caps(
    app: &SqliteAppStorage,
    relay: &str,
) -> StorageResult<Option<RelayCaps>> {
    Ok(app
        .recovery_relay_health(relay)?
        .and_then(|health| health.caps)
        .filter(|caps| caps.negentropy)
        .map(|caps| RelayCaps {
            max_limit: caps.max_limit,
            negentropy: true,
        }))
}

fn merge_local_items(
    inventory: &[TransportReconciliationItem],
    staged: &[TransportReconciliationItem],
    since: u64,
    until: u64,
) -> Vec<LocalItem> {
    let item = |held: &TransportReconciliationItem| LocalItem {
        created_at: held.created_at,
        id: EventId::from_byte_array(held.event_id),
    };
    let mut local = inventory
        .iter()
        .filter(|held| since <= held.created_at && held.created_at <= until)
        .map(item)
        .collect::<Vec<_>>();
    local.extend(staged.iter().map(item));
    local.sort_unstable();
    local.dedup();
    local
}

/// What the account holds of `route` from `since` through `until`: its
/// inventory and what any relay staged there.
pub(super) fn local_items(
    app: &SqliteAppStorage,
    route: &TransportReconciliationRoute,
    inventory: &[TransportReconciliationItem],
    since: u64,
    until: u64,
) -> StorageResult<Vec<LocalItem>> {
    let staged = app.staged_recovery_items(route, since, until)?;
    Ok(merge_local_items(inventory, &staged, since, until))
}

/// Like [`local_items`], returning `None` if `require_floor_coverage` holds and
/// `route`'s inventory floor rose past `since`, or if reading `[since, until]`
/// exceeds either `limit` or the shared `read_budget`. Every row read from
/// SQLite is deducted from `read_budget`, including failed/over-budget probes.
#[expect(
    clippy::too_many_arguments,
    reason = "storage, route, window bounds, limit, floor flag and shared read budget stay distinct"
)]
fn bounded_local_items(
    app: &SqliteAppStorage,
    route: &TransportReconciliationRoute,
    now: u64,
    since: u64,
    until: u64,
    limit: usize,
    require_floor_coverage: bool,
    read_budget: &mut usize,
) -> StorageResult<Option<Vec<LocalItem>>> {
    if *read_budget == 0 {
        return Ok(None);
    }
    let cap = limit.min(*read_budget);
    let probe = cap.saturating_add(1);
    let inventory =
        app.transport_reconciliation_inventory_in_range_limited(route, now, since, until, probe)?;
    *read_budget = read_budget.saturating_sub(inventory.items.len());
    if (require_floor_coverage && inventory.since > since) || inventory.items.len() > cap {
        return Ok(None);
    }
    if *read_budget == 0 {
        return Ok(None);
    }
    let staged_cap = cap.min(*read_budget);
    let staged_probe = staged_cap.saturating_add(1);
    let staged = app.staged_recovery_items_limited(route, since, until, staged_probe)?;
    *read_budget = read_budget.saturating_sub(staged.len());
    if staged.len() > staged_cap {
        return Ok(None);
    }
    let local = merge_local_items(&inventory.items, &staged, since, until);
    Ok((local.len() <= limit).then_some(local))
}

impl ComparePlan {
    /// Whether the unit has another way to be proved when its relay will not
    /// compare: a group's debt is swept instead (`would_not_compare`), and a
    /// re-check simply stops. The inbox's debt has none, so such a relay
    /// refuses it.
    fn sweeps_otherwise(&self) -> bool {
        self.recheck || matches!(self.route, SweepRoute::Group { .. })
    }
}

/// The sweep end a comparison end settles as. `sweeps_otherwise` is the
/// plan's ([`ComparePlan::sweeps_otherwise`]).
fn verdict(end: CompareEnd, first_unproven: u64, sweeps_otherwise: bool) -> SweepEnd {
    match end {
        CompareEnd::Finished => SweepEnd::Finished,
        CompareEnd::DeadlineReached => SweepEnd::DeadlineReached,
        CompareEnd::Unsupported if !sweeps_otherwise => SweepEnd::Refused(ClosedReason(None)),
        CompareEnd::Refused(reason) if !sweeps_otherwise => SweepEnd::Refused(reason),
        // A relay that would not compare taught nothing about the unit: the
        // runner sweeps it from now on (`would_not_compare`).
        CompareEnd::Cancelled | CompareEnd::Unsupported | CompareEnd::Refused(_) => {
            SweepEnd::Cancelled
        }
        // The relay answered and the rest of the window is unproven, as when a
        // sweep meets a saturated second.
        CompareEnd::BudgetSpent | CompareEnd::Withheld => SweepEnd::SaturatedSecond {
            second: first_unproven,
        },
        CompareEnd::SaturatedWindow { second } => SweepEnd::SaturatedSecond { second },
        CompareEnd::RateLimited => SweepEnd::RateLimited,
        CompareEnd::Unreachable(kind) => SweepEnd::Unreachable(kind),
        CompareEnd::PartialReply => SweepEnd::PartialReply,
        CompareEnd::LocalBusy => SweepEnd::LocalBusy,
        CompareEnd::SinkFailed => SweepEnd::SinkFailed,
    }
}

/// The unit's relay, counting the events in every fetch it answers, for the
/// audit: those the comparison then drops as not asked for count too.
struct Counted<'a> {
    relay: &'a dyn CompareRelay,
    events: AtomicU64,
}

#[async_trait]
impl CompareRelay for Counted<'_> {
    fn caps(&self) -> RelayCaps {
        self.relay.caps()
    }

    async fn compare(
        &self,
        scope: CompareScope<'_>,
        window: SweepRange,
        local: &[LocalItem],
        limit: usize,
    ) -> CompareReply {
        self.relay.compare(scope, window, local, limit).await
    }

    async fn fetch_ids(
        &self,
        scope: CompareScope<'_>,
        window: SweepRange,
        ids: &[EventId],
    ) -> IdsReply {
        let reply = self.relay.fetch_ids(scope, window, ids).await;
        if let IdsReply::Answered(events) | IdsReply::Partial(events) = &reply {
            self.events
                .fetch_add(events.len() as u64, Ordering::Relaxed);
        }
        reply
    }

    fn take_fetched_bytes(&self) -> u64 {
        self.relay.take_fetched_bytes()
    }

    fn interrupt(&self) -> bool {
        self.relay.interrupt()
    }
}

/// Stages each batch the comparison hands over in its own worker turn.
struct CompareStage<'a, H> {
    host: &'a H,
    plan: &'a ComparePlan,
    newly_covered_seconds: u64,
    late: u64,
    /// Events newly staged, for the audit.
    staged_events: u64,
    /// Shared runner counter bumped inside the `scoped_turn` closure
    /// immediately after a staging commit writes nonzero events, so a
    /// concurrent clean lane on another relay invalidates cached rechecks
    /// before starting another comparison (mdk#5208).
    staged_events_gen: Option<Arc<AtomicU64>>,
    /// Bytes charged to staged batches.
    staged_bytes: u64,
    /// Bytes of batches that never reached storage, for settlement.
    unstaged_bytes: u64,
    stop: Option<SinkStop>,
}

#[async_trait]
impl<H: RunnerHost> CompareSink for CompareStage<'_, H> {
    async fn admit(
        &mut self,
        window: SweepRange,
        certified: bool,
        events: Vec<Event>,
        fetched_bytes: u64,
    ) -> Result<(), SweepSinkError> {
        let fetched_bytes = if self.plan.best_effort {
            0
        } else {
            fetched_bytes
        };
        let found = !events.is_empty();
        let Some(deliveries) = route_events(self.host, &self.plan.key.relay, events).await else {
            // Nothing was written: settlement charges these bytes instead.
            self.unstaged_bytes = self.unstaged_bytes.saturating_add(fetched_bytes);
            self.stop = Some(SinkStop::Unrouted);
            return Err(SweepSinkError);
        };
        let key = self.plan.key.clone();
        let routes = std::collections::BTreeSet::from([key.route.clone()]);
        let mark = self.plan.mark;
        let covered_ranges = self.plan.covered_ranges.clone();
        let proof = if self.plan.recheck && !found {
            RecoveryCoverageProof::Recheck
        } else {
            RecoveryCoverageProof::Comparison
        };
        let covered = certified.then_some(RecoveryCoverageRange {
            since_seconds: window.since,
            until_seconds: window.until,
        });
        let charged_bytes = if self.plan.foreground {
            0
        } else {
            fetched_bytes
        };
        let staged_events_gen = self.staged_events_gen.clone();
        let staged = self
            .host
            .scoped_turn(routes, move |turn| {
                let staged = stage(
                    turn,
                    &key,
                    &deliveries,
                    charged_bytes,
                    covered.as_slice(),
                    &covered_ranges,
                    proof,
                    mark,
                )?;
                if staged.events > 0
                    && let Some(counter) = staged_events_gen.as_ref()
                {
                    counter.fetch_add(1, Ordering::Release);
                }
                Ok(staged)
            })
            .await;
        let stop = match staged {
            None => SinkStop::WorkerGone,
            Some(Err(error)) => {
                super::log_failure("stage", error);
                SinkStop::Local
            }
            // The transaction committed, bytes and events included.
            Some(Ok(Staged {
                newly: None,
                events,
                ..
            })) => {
                self.staged_bytes = self.staged_bytes.saturating_add(fetched_bytes);
                self.staged_events = self.staged_events.saturating_add(events);
                SinkStop::StaleMark
            }
            Some(Ok(Staged {
                newly: Some(newly),
                events,
                late,
            })) => {
                self.staged_bytes = self.staged_bytes.saturating_add(fetched_bytes);
                self.newly_covered_seconds = self.newly_covered_seconds.saturating_add(newly);
                self.late = self.late.saturating_add(late);
                self.staged_events = self.staged_events.saturating_add(events);
                return Ok(());
            }
        };
        if stop != SinkStop::StaleMark {
            // Nothing was written: settlement charges these bytes instead.
            self.unstaged_bytes = self.unstaged_bytes.saturating_add(fetched_bytes);
        }
        self.stop = Some(stop);
        Err(SweepSinkError)
    }
}

/// What staging one batch did.
struct Staged {
    /// Seconds it newly covered on the unit's (route, relay); `None` when the
    /// mark was too old to record the coverage.
    newly: Option<u64>,
    /// Events newly staged.
    events: u64,
    /// Events newly staged whose `created_at` fell inside ranges that were
    /// already covered when the re-check was planned.
    late: u64,
}

/// Stage one batch: its events, and `covered` through `mark` when the window
/// was certified. The events stay staged even when the mark is too old to
/// record the coverage.
#[expect(
    clippy::too_many_arguments,
    reason = "turn, unit key, deliveries and mark are separate staging inputs"
)]
fn stage(
    turn: &WorkerTurn<'_>,
    key: &UnitKey,
    deliveries: &[TransportDelivery],
    fetched_bytes: u64,
    covered: &[RecoveryCoverageRange],
    covered_ranges: &[RecoveryCoverageRange],
    proof: RecoveryCoverageProof,
    mark: RecoveryCoverageMark,
) -> StorageResult<Staged> {
    let (staged, late) = turn.app.stage_recovery_slice_counting_covered(
        &RecoveryStagedSlice {
            route: &key.route,
            relay: &key.relay,
            events: deliveries,
            fetched_bytes,
            covered,
            proof,
            mark,
        },
        covered_ranges,
        turn.now,
    )?;
    let newly = if covered.is_empty() {
        Some(0)
    } else if staged.covered {
        Some(staged.newly_covered_seconds)
    } else {
        None
    };
    Ok(Staged {
        newly,
        events: staged.staged as u64,
        late: late as u64,
    })
}

/// What a quantum's comparison calls came to so far.
#[derive(Clone)]
struct Walk {
    limits: ComparePolicy,
    events_left: usize,
    bytes_left: u64,
    /// The seconds the next call's first comparison may span; `None` for as
    /// many as its range has.
    width: Option<u64>,
    /// The last call narrowed `width`.
    narrowed: bool,
    requests: u32,
    answers: u32,
    /// The last call's fetch was cut while its events were still arriving.
    partial: bool,
    /// The seconds in the last call's range.
    asked: u64,
    /// The last call could not ask for less.
    one_second: bool,
    rate_limited: bool,
    rate_limit_wait_until: Option<Instant>,
    proved_seconds: u64,
    proved_events: u64,
    checked_through: Option<u64>,
    end: CompareEnd,
    /// The first second the last call did not certify.
    first_unproven: u64,
}

impl Walk {
    fn new(limits: ComparePolicy, width: Option<u64>) -> Self {
        Self {
            limits,
            events_left: limits.max_events,
            bytes_left: limits.max_bytes,
            width,
            narrowed: false,
            requests: 0,
            answers: 0,
            partial: false,
            asked: u64::MAX,
            one_second: false,
            rate_limited: false,
            rate_limit_wait_until: None,
            proved_seconds: 0,
            proved_events: 0,
            checked_through: None,
            end: CompareEnd::Finished,
            first_unproven: 0,
        }
    }

    /// Whether the quantum has fetched what it may, before it got to `range`.
    fn spent(&mut self, range: SweepRange) -> bool {
        let spent = self.events_left == 0 || self.bytes_left == 0;
        if spent {
            self.end = CompareEnd::BudgetSpent;
            self.first_unproven = range.since;
        }
        spent
    }

    fn policy(&self) -> ComparePolicy {
        ComparePolicy {
            max_events: self.events_left,
            max_bytes: self.bytes_left,
            first_width: self.width.unwrap_or(self.limits.first_width),
            ..self.limits
        }
    }

    /// Add the call over `range`, which read `bytes`. Whether it finished.
    fn add(&mut self, range: SweepRange, compared: &CompareReport, bytes: u64) -> bool {
        self.requests = self.requests.saturating_add(compared.stats.requests);
        self.answers = self.answers.saturating_add(compared.stats.answers);
        self.partial = compared.stats.partial_replies > 0;
        self.asked = range.until - range.since + 1;
        self.one_second = self.partial && compared.last_fetch_width == Some(1);
        self.rate_limited = compared.rate_limited;
        self.rate_limit_wait_until = compared.rate_limit_wait_until;
        self.events_left = self
            .events_left
            .saturating_sub(usize::try_from(compared.stats.events).unwrap_or(usize::MAX));
        self.bytes_left = self.bytes_left.saturating_sub(bytes);
        self.first_unproven = range.since;
        for window in &compared.certified {
            self.proved_seconds = self
                .proved_seconds
                .saturating_add(window.until - window.since + 1);
            self.proved_events = self.proved_events.saturating_add(u64::from(window.events));
            self.checked_through = window.until.checked_add(1);
            self.first_unproven = window.until.saturating_add(1);
        }
        // A partial reply narrows the next request, after a restart too, and so
        // does running out of time before anything was certified; a
        // narrowed unit widens again as its comparisons do. Only a width below a
        // sweep's first one is used (`ComparePlan::width`), so a long range
        // narrows at least that far.
        let cut = compared.end == CompareEnd::DeadlineReached && compared.certified.is_empty();
        self.narrowed =
            self.partial || cut && compared.next_width < self.width.unwrap_or(self.asked);
        if self.narrowed {
            let narrow = self.limits.pacing.initial_delta.saturating_sub(1).max(1);
            self.width = Some(compared.next_width.min(narrow));
        } else if let Some(width) = &mut self.width {
            *width = compared.next_width.max(*width);
        }
        self.end = compared.end;
        compared.end == CompareEnd::Finished
    }
}

/// The unit's relay once it can be asked. A relay still opening its socket, as
/// on a cold start, is not down: ask it once it opened. Failing its units at
/// once would cool it down and spend a broken unit's probe on a relay about to
/// answer (mdk#4966).
async fn connected<H: RunnerHost>(
    host: &H,
    relay: &str,
    caps: RelayCaps,
    deadline: Instant,
    cancel: &CancellationToken,
    policy: &RecoveryRunnerPolicy,
) -> Option<Box<dyn CompareRelay>> {
    let relay = host.compare_relay(relay, caps, policy.request_timeout)?;
    tokio::select! {
        () = relay.while_connecting() => {}
        () = cancel.cancelled() => {}
        () = tokio::time::sleep_until(deadline) => {}
    }
    Some(relay)
}

/// Run the quantum: each planned range in turn, until one does not finish,
/// the deadline comes, or the quantum has fetched what it may.
pub(super) async fn run<H: RunnerHost>(
    host: &H,
    plan: &ComparePlan,
    deadline: Instant,
    cancel: &CancellationToken,
    policy: &RecoveryRunnerPolicy,
    staged_events_gen: Option<Arc<AtomicU64>>,
) -> (QuantumReport, CompareFacts) {
    let mut walk = Walk::new(policy.compare(), plan.width);
    let mut sink = CompareStage {
        host,
        plan,
        newly_covered_seconds: 0,
        late: 0,
        staged_events: 0,
        staged_events_gen,
        staged_bytes: 0,
        unstaged_bytes: 0,
        stop: None,
    };
    let mut events_fetched = 0;
    match connected(host, &plan.key.relay, plan.caps, deadline, cancel, policy).await {
        None => walk.end = CompareEnd::Unreachable(UnreachableKind::Disconnected),
        Some(relay) => {
            let relay = Counted {
                relay: &*relay,
                events: AtomicU64::new(0),
            };
            for &range in &plan.ranges {
                if walk.spent(range) {
                    break;
                }
                let bytes_before = sink.staged_bytes.saturating_add(sink.unstaged_bytes);
                let compared = run_comparison(
                    CompareRequest {
                        scope: (&plan.route).into(),
                        range,
                        local: &plan.local,
                        deadline: Some(deadline),
                        policy: walk.policy(),
                    },
                    &relay,
                    &mut sink,
                    cancel,
                )
                .await;
                sink.unstaged_bytes = sink
                    .unstaged_bytes
                    .saturating_add(compared.unadmitted_bytes);
                let bytes = sink
                    .staged_bytes
                    .saturating_add(sink.unstaged_bytes)
                    .saturating_sub(bytes_before);
                if !walk.add(range, &compared, bytes) {
                    break;
                }
            }
            events_fetched = relay.events.into_inner();
        }
    }
    let charged = !plan.best_effort;
    let report = QuantumReport {
        end: verdict(walk.end, walk.first_unproven, plan.sweeps_otherwise()),
        requests: walk.requests,
        answers: walk.answers,
        partial: walk.partial,
        rate_limited: walk.rate_limited,
        unstaged_bytes: if charged { sink.unstaged_bytes } else { 0 },
        fetched_bytes: if charged {
            sink.staged_bytes.saturating_add(sink.unstaged_bytes)
        } else {
            0
        },
        newly_covered_seconds: sink.newly_covered_seconds,
        proved_seconds: walk.proved_seconds,
        proved_events: walk.proved_events,
        events_fetched,
        events_staged: sink.staged_events,
        asked: plan.width.unwrap_or(u64::MAX).min(walk.asked),
        // Zero leaves the unit's slicing as it is.
        delta: walk
            .width
            .map_or(0, |width| width.min(policy.sweep.max_delta)),
        observed_cap: plan.observed_cap,
        stop: sink.stop,
    };
    let facts = CompareFacts {
        end: walk.end,
        checked_through: walk.checked_through,
        late: sink.late,
    };
    (report, facts)
}

/// Held items that the windows of one combined comparison may have together:
/// what the adapter compares in one exchange.
pub(super) const MAX_BATCH_HELD: usize = COMPARE_SET_LIMIT / 2;

/// What a combined comparison asks for.
pub(super) struct BatchCompare {
    /// Oldest first.
    windows: Vec<BatchWindow>,
    /// Per batch entry, the seconds already covered on this relay. An event
    /// found there counts as late, as a re-check's does.
    covered: Vec<Vec<RecoveryCoverageRange>>,
    /// Per batch entry, the width it stored, as [`ComparePlan::width`].
    widths: Vec<Option<u64>>,
}

/// One range of a combined comparison and the batch entries its filter names.
struct BatchWindow {
    range: SweepRange,
    members: Vec<usize>,
    /// What the account holds of theirs there, sorted.
    local: Vec<LocalItem>,
}

/// What planning a combined comparison reads of one group.
#[derive(Clone)]
struct BatchHistory {
    owed: Vec<SweepRange>,
    /// Where asking about the group costs nothing extra: what it owes, and the
    /// seconds whose events on this relay the account already holds. Merged.
    known: Vec<(u64, u64)>,
    /// Sorted, disjoint inclusive ranges whose held items are already in
    /// `local`. Starts with what `plan_unit` loaded so `plan_batch` never
    /// reloads owed ranges and loads covered gaps lazily within `MAX_BATCH_HELD`.
    loaded: Vec<(u64, u64)>,
    local: Vec<LocalItem>,
}

impl BatchHistory {
    fn held(&self, range: SweepRange) -> &[LocalItem] {
        let from = self
            .local
            .partition_point(|item| item.created_at < range.since);
        let to = self
            .local
            .partition_point(|item| item.created_at <= range.until);
        &self.local[from..to]
    }

    fn knows(&self, range: SweepRange) -> bool {
        self.known
            .iter()
            .any(|&(since, until)| since <= range.since && range.until <= until)
    }

    fn record_loaded(&mut self, since: u64, until: u64, items: Vec<LocalItem>) {
        self.loaded.push((since, until));
        self.loaded = merged(std::mem::take(&mut self.loaded));
        if !items.is_empty() {
            self.local.extend(items);
            self.local.sort_unstable();
            self.local.dedup();
        }
    }
}

fn missing_intervals(range: SweepRange, loaded: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut missing = Vec::new();
    let mut cursor = range.since;
    for &(since, until) in loaded {
        if until < cursor {
            continue;
        }
        if since > range.until {
            break;
        }
        if cursor < since {
            missing.push((cursor, since - 1));
        }
        if until >= range.until {
            return missing;
        }
        cursor = until + 1;
    }
    if cursor <= range.until {
        missing.push((cursor, range.until));
    }
    missing
}

fn join_within_bound(
    groups: &mut [BatchHistory],
    all: &BTreeSet<usize>,
    joined: SweepRange,
    max_held: usize,
    load: &mut impl FnMut(usize, u64, u64, usize) -> StorageResult<Option<Vec<LocalItem>>>,
) -> StorageResult<bool> {
    let mut total_held: usize = all
        .iter()
        .map(|&index| groups[index].held(joined).len())
        .sum();
    if total_held > max_held {
        return Ok(false);
    }
    for &index in all {
        let missing = missing_intervals(joined, &groups[index].loaded);
        for (since, until) in missing {
            let remaining = max_held - total_held;
            let Some(items) = load(index, since, until, remaining)? else {
                return Ok(false);
            };
            total_held += items.len();
            groups[index].record_loaded(since, until, items);
        }
    }
    Ok(true)
}

/// The windows of a combined comparison: each stretch that some group owes,
/// joined with the one before it while every group named in either knows all of
/// both and they hold at most `max_held` items there. So no group is asked about
/// seconds before it joined, or that another relay still owes, for another
/// group's sake.
fn batch_windows_with(
    groups: &mut [BatchHistory],
    max_held: usize,
    mut load: impl FnMut(usize, u64, u64, usize) -> StorageResult<Option<Vec<LocalItem>>>,
) -> StorageResult<Vec<BatchWindow>> {
    let cuts: BTreeSet<u64> = groups
        .iter()
        .flat_map(|group| &group.owed)
        .flat_map(|owed| [owed.since, owed.until.saturating_add(1)])
        .collect();
    let cuts: Vec<u64> = cuts.into_iter().collect();
    let mut windows: Vec<(SweepRange, BTreeSet<usize>)> = Vec::new();
    for ends in cuts.windows(2) {
        let range = SweepRange {
            since: ends[0],
            until: ends[1] - 1,
        };
        let members: BTreeSet<usize> = (0..groups.len())
            .filter(|&index| {
                groups[index]
                    .owed
                    .iter()
                    .any(|owed| owed.since <= range.since && range.until <= owed.until)
            })
            .collect();
        if members.is_empty() {
            continue;
        }
        if let Some((last, named)) = windows.last_mut() {
            let joined = SweepRange {
                since: last.since,
                until: range.until,
            };
            let all = &*named | &members;
            if all.iter().all(|&index| groups[index].knows(joined))
                && join_within_bound(groups, &all, joined, max_held, &mut load)?
            {
                *last = joined;
                *named = all;
                continue;
            }
        }
        windows.push((range, members));
    }
    Ok(windows
        .into_iter()
        .map(|(range, members)| {
            let mut local: Vec<LocalItem> = members
                .iter()
                .flat_map(|&index| groups[index].held(range))
                .copied()
                .collect();
            local.sort_unstable();
            local.dedup();
            BatchWindow {
                range,
                members: members.into_iter().collect(),
                local,
            }
        })
        .collect())
}

#[cfg(test)]
fn batch_windows(groups: &[BatchHistory], max_held: usize) -> Vec<BatchWindow> {
    let mut groups = groups.to_vec();
    batch_windows_with(&mut groups, max_held, |_, _, _, _| Ok(None))
        .expect("in-memory batch_windows never fails")
}

fn plan_windows(
    app: &SqliteAppStorage,
    now: u64,
    entries: &[BegunBatchEntry],
    groups: &mut [BatchHistory],
    read_budget: &mut usize,
) -> StorageResult<Vec<BatchWindow>> {
    batch_windows_with(groups, MAX_BATCH_HELD, |index, since, until, limit| {
        bounded_local_items(
            app,
            &entries[index].plan.key.route,
            now,
            since,
            until,
            limit,
            true,
            read_budget,
        )
    })
}

/// Plan the combined comparison of `entries`, the first of which chose the
/// relay. An entry that owes something older than all that one owes is taken out
/// again: its history would come first and could use up the whole quantum.
/// When older entries are trimmed, `retain_after_trim` may drop additional
/// peers (e.g., peers that fell below the raised even-share threshold) before
/// windows are recomputed over the surviving entries, reusing already-loaded
/// per-route intervals without resetting `read_budget`.
pub(super) fn plan_batch(
    turn: &DebtTurn<'_>,
    entries: &mut Vec<BegunBatchEntry>,
    policy: &RecoveryRunnerPolicy,
    read_budget: &mut usize,
    mut retain_after_trim: impl FnMut(&[BegunBatchEntry], &mut Vec<usize>),
) -> StorageResult<BatchCompare> {
    let app = turn.app;
    let held_frames = held_frames_for_turn(turn);
    let mut groups = Vec::with_capacity(entries.len());
    let mut covered = Vec::with_capacity(entries.len());
    for entry in &*entries {
        let UnitKey { route, relay } = &entry.plan.key;
        let current = turn.routes.iter().find(|current| current.route == *route);
        let checked_until = current.map(|current| turn.checked_until(current));
        let inventory_since = app.transport_reconciliation_inventory_since(route, turn.now)?;
        let welcome_floor = current
            .and_then(|current| current.welcome_floor)
            .unwrap_or(0);
        // Below these the account's held set of this copy is not complete (or
        // predates this Welcome-joined copy, so pre-Welcome durable coverage
        // must not pull the route into an older peer's window).
        let floor = inventory_since
            .max(app.recovery_route_copy_floor(route)?)
            .max(welcome_floor);
        let proved: Vec<RecoveryCoverageRange> = app
            .recovery_coverage_covered(route, std::slice::from_ref(relay))?
            .into_iter()
            .filter_map(|range| {
                let until_seconds =
                    checked_until.map_or(range.until_seconds, |cap| range.until_seconds.min(cap));
                (range.since_seconds <= until_seconds).then_some(RecoveryCoverageRange {
                    since_seconds: range.since_seconds,
                    until_seconds,
                })
            })
            .collect();
        // Only a standing live subscription with no buffered frames held behind
        // a fence in the adapter proves locally held coverage past the owed
        // range (up to the route's `checked_until`); a post-join collection
        // cutoff, repair bound, or route with held live frames does not,
        // because buffered held frames sit unadmitted in the adapter rather
        // than in local reconciliation inventory.
        let live = (!held_frames.contains(route))
            .then(|| {
                let checked_until = checked_until?;
                let end = turn.tails.standing_tail_end(route, relay)?;
                let since = end.checked_add(1)?;
                (since <= checked_until).then_some((since, checked_until))
            })
            .flatten();
        let mut known: Vec<(u64, u64)> = proved
            .iter()
            .map(|range| (range.since_seconds, range.until_seconds))
            .chain(live)
            .filter_map(|(since, until)| {
                let since = since.max(floor);
                let until = checked_until.map_or(until, |cap| until.min(cap));
                (since <= until).then_some((since, until))
            })
            .collect();
        known.extend(
            entry
                .plan
                .ranges
                .iter()
                .map(|range| (range.since, range.until)),
        );
        let loaded = entry
            .plan
            .ranges
            .iter()
            .map(|range| (range.since, range.until))
            .collect();
        let local = entry
            .plan
            .compare
            .as_ref()
            .map_or_else(Vec::new, |compare| compare.local.clone());
        groups.push(BatchHistory {
            owed: entry.plan.ranges.clone(),
            known: merged(known),
            loaded,
            local,
        });
        covered.push(proved);
    }
    let mut windows = plan_windows(app, turn.now, entries, &mut groups, read_budget)?;
    let older: BTreeSet<usize> = windows
        .iter()
        .take_while(|window| window.members[0] != 0)
        .flat_map(|window| window.members.iter().copied())
        .collect();
    if !older.is_empty() {
        let kept = |index: &usize| !older.contains(index);
        entries.retain(with_index(kept));
        groups.retain(with_index(kept));
        covered.retain(with_index(kept));
        if entries.len() > 1 {
            let mut peer_indices: Vec<usize> = (1..entries.len()).collect();
            let before = peer_indices.len();
            retain_after_trim(entries, &mut peer_indices);
            if peer_indices.len() < before {
                let kept_peers: BTreeSet<usize> = peer_indices.into_iter().collect();
                let kept = |index: &usize| *index == 0 || kept_peers.contains(index);
                entries.retain(with_index(kept));
                groups.retain(with_index(kept));
                covered.retain(with_index(kept));
            }
        }
        windows = if entries.len() > 1 {
            plan_windows(app, turn.now, entries, &mut groups, read_budget)?
        } else {
            Vec::new()
        };
    }
    let widths = entries
        .iter()
        .map(|entry| entry.plan.delta)
        .map(|delta| (delta < policy.sweep.initial_delta).then_some(delta))
        .collect();
    Ok(BatchCompare {
        windows,
        covered,
        widths,
    })
}

/// A `retain` predicate over the elements' indices.
fn with_index<T>(kept: impl Fn(&usize) -> bool) -> impl FnMut(&T) -> bool {
    let mut index = 0;
    move |_| {
        index += 1;
        kept(&(index - 1))
    }
}

/// One batch entry's share of a combined comparison.
#[derive(Clone, Debug, Default)]
struct BatchShare {
    requests: u32,
    answers: u32,
    fetched_bytes: u64,
    newly_covered_seconds: u64,
    proved_seconds: u64,
    proved_events: u64,
    events_fetched: u64,
    events_staged: u64,
    late: u64,
    stop: Option<SinkStop>,
}

/// One group's part of a batch the comparison handed over.
struct BatchPart {
    index: usize,
    key: UnitKey,
    /// `None` when a valid event routed to nothing yet.
    deliveries: Option<Vec<TransportDelivery>>,
    /// Events matching this group's `#h` tag before staging-eligibility filtering.
    matched_events: u64,
    /// Eligible events retained for staging (inside owed or covered ranges).
    events: u64,
    fetched_bytes: u64,
    /// What it owes of a certified window.
    covers: Vec<RecoveryCoverageRange>,
    covered: Vec<RecoveryCoverageRange>,
    mark: RecoveryCoverageMark,
}

/// Stages each batch of a combined comparison in one worker turn, every group's
/// events and coverage under its own route and mark.
struct BatchCompareStage<'a, H> {
    host: &'a H,
    entries: &'a [BegunBatchEntry],
    covered: &'a [Vec<RecoveryCoverageRange>],
    /// The entries the running call names.
    members: &'a [usize],
    shares: Vec<BatchShare>,
    /// As [`CompareStage::staged_events_gen`].
    staged_events_gen: Arc<AtomicU64>,
    /// Bytes of every batch handed over, and of those no transaction charged.
    read_bytes: u64,
    unstaged_bytes: u64,
}

impl<H: RunnerHost> BatchCompareStage<'_, H> {
    /// Split a batch between the groups it names. Matched bytes and event
    /// counts are attributed per group before filtering by staging eligibility;
    /// an event in seconds that its group neither owes nor has covered is not
    /// staged because the live subscription brings it. Any excess unattributed
    /// wire bytes in `fetched_bytes` beyond matched events stay out of per-chat
    /// shares (the account still pays `fetched_bytes` in
    /// `charge_recovery_batch_bytes`).
    async fn split(
        &self,
        window: SweepRange,
        certified: bool,
        events: &[Event],
        fetched_bytes: u64,
    ) -> Vec<BatchPart> {
        let ids: BTreeMap<[u8; 32], usize> = self
            .members
            .iter()
            .filter_map(|&index| Some((group_id(&self.entries[index])?, index)))
            .collect();
        let wanted: BTreeSet<[u8; 32]> = ids.keys().copied().collect();
        let mut matched_bytes: BTreeMap<usize, u64> = BTreeMap::new();
        let mut matched_counts: BTreeMap<usize, u64> = BTreeMap::new();
        let mut kept: BTreeMap<usize, Vec<Event>> = BTreeMap::new();
        for event in events {
            let matching = matching_group_h_tags(event, &wanted);
            if matching.is_empty() {
                continue;
            }
            let bytes = event_bytes(std::slice::from_ref(event));
            let at = event.created_at.as_secs();
            for id in matching {
                let index = ids[&id];
                let entry_bytes = matched_bytes.entry(index).or_insert(0);
                *entry_bytes = entry_bytes.saturating_add(bytes);
                let entry_count = matched_counts.entry(index).or_insert(0);
                *entry_count = entry_count.saturating_add(1);
                let owed = &self.entries[index].plan.ranges;
                if owed
                    .iter()
                    .any(|range| range.since <= at && at <= range.until)
                    || self.covered[index]
                        .iter()
                        .any(|range| range.since_seconds <= at && at <= range.until_seconds)
                {
                    kept.entry(index).or_default().push(event.clone());
                }
            }
        }
        let weights: Vec<u64> = self
            .members
            .iter()
            .map(|index| matched_bytes.get(index).copied().unwrap_or(0))
            .collect();
        let matched_total: u64 = weights.iter().copied().fold(0u64, u64::saturating_add);
        let bytes = allocate_batch_bytes(fetched_bytes.min(matched_total), &weights);
        let mut parts = Vec::with_capacity(self.members.len());
        for (&index, fetched_bytes) in self.members.iter().zip(bytes) {
            let plan = &self.entries[index].plan;
            let events = kept.remove(&index).unwrap_or_default();
            parts.push(BatchPart {
                index,
                key: plan.key.clone(),
                matched_events: matched_counts.get(&index).copied().unwrap_or(0),
                events: events.len() as u64,
                deliveries: route_events(self.host, &plan.key.relay, events).await,
                fetched_bytes,
                covers: if certified {
                    overlap(&plan.ranges, window)
                } else {
                    Vec::new()
                },
                covered: self.covered[index].clone(),
                mark: plan.mark,
            });
        }
        parts
    }
}

fn group_id(entry: &BegunBatchEntry) -> Option<[u8; 32]> {
    match entry.plan.route {
        SweepRoute::Group { nostr_group_id } => Some(nostr_group_id),
        SweepRoute::Inbox { .. } => None,
    }
}

fn overlap(ranges: &[SweepRange], window: SweepRange) -> Vec<RecoveryCoverageRange> {
    ranges
        .iter()
        .map(|range| RecoveryCoverageRange {
            since_seconds: range.since.max(window.since),
            until_seconds: range.until.min(window.until),
        })
        .filter(|range| range.since_seconds <= range.until_seconds)
        .collect()
}

#[async_trait]
impl<H: RunnerHost> CompareSink for BatchCompareStage<'_, H> {
    async fn admit(
        &mut self,
        window: SweepRange,
        certified: bool,
        events: Vec<Event>,
        fetched_bytes: u64,
    ) -> Result<(), SweepSinkError> {
        self.read_bytes = self.read_bytes.saturating_add(fetched_bytes);
        let parts = self.split(window, certified, &events, fetched_bytes).await;
        let routes = parts.iter().map(|part| part.key.route.clone()).collect();
        let staged_events_gen = Arc::clone(&self.staged_events_gen);
        let staged = self
            .host
            .scoped_turn(routes, move |turn| {
                let staged = turn.app.with_transaction(|| {
                    let bytes: Vec<_> = parts
                        .iter()
                        .map(|part| (&part.key.route, part.fetched_bytes))
                        .collect();
                    turn.app
                        .charge_recovery_batch_bytes(fetched_bytes, &bytes, turn.now)?;
                    // One group's failed write takes only its own part back.
                    Ok::<_, StorageError>(
                        parts
                            .iter()
                            .map(|part| {
                                let Some(deliveries) = &part.deliveries else {
                                    return Err(SinkStop::Unrouted);
                                };
                                turn.app
                                    .with_savepoint(|| {
                                        stage(
                                            turn,
                                            &part.key,
                                            deliveries,
                                            0,
                                            &part.covers,
                                            &part.covered,
                                            RecoveryCoverageProof::Comparison,
                                            part.mark,
                                        )
                                    })
                                    .map_err(|error| {
                                        super::log_failure("batch_stage", error);
                                        SinkStop::Local
                                    })
                            })
                            .collect::<Vec<_>>(),
                    )
                })?;
                if staged.iter().flatten().any(|staged| staged.events > 0) {
                    staged_events_gen.fetch_add(1, Ordering::Release);
                }
                Ok::<_, StorageError>(parts.into_iter().zip(staged).collect::<Vec<_>>())
            })
            .await;
        let staged = match staged {
            Some(Ok(staged)) => staged,
            failed => {
                let stop = match failed {
                    Some(Err(error)) => {
                        super::log_failure("batch_stage", error);
                        SinkStop::Local
                    }
                    _ => SinkStop::WorkerGone,
                };
                // Nothing was written: settlement charges these bytes instead.
                self.unstaged_bytes = self.unstaged_bytes.saturating_add(fetched_bytes);
                for &index in self.members {
                    self.shares[index].stop = Some(stop);
                }
                return Err(SweepSinkError);
            }
        };
        let mut stopped = false;
        for (part, staged) in staged {
            let share = &mut self.shares[part.index];
            share.fetched_bytes = share.fetched_bytes.saturating_add(part.fetched_bytes);
            share.events_fetched = share.events_fetched.saturating_add(part.matched_events);
            match staged {
                Ok(staged) => {
                    share.events_staged = share.events_staged.saturating_add(staged.events);
                    share.late = share.late.saturating_add(staged.late);
                    match staged.newly {
                        Some(newly) => {
                            share.newly_covered_seconds =
                                share.newly_covered_seconds.saturating_add(newly);
                            if certified {
                                share.proved_events =
                                    share.proved_events.saturating_add(part.events);
                                share.proved_seconds = part
                                    .covers
                                    .iter()
                                    .map(|range| range.until_seconds - range.since_seconds + 1)
                                    .fold(share.proved_seconds, u64::saturating_add);
                            }
                        }
                        None => share.stop = Some(SinkStop::StaleMark),
                    }
                }
                Err(stop) => share.stop = Some(stop),
            }
            stopped |= share.stop.is_some();
        }
        if stopped { Err(SweepSinkError) } else { Ok(()) }
    }
}

/// How a combined comparison went.
pub(super) struct BatchCompared {
    /// Per batch entry: its report, and its late findings.
    pub(super) reports: Vec<(QuantumReport, u64)>,
    pub(super) end: CompareEnd,
    /// Bytes no group was charged for; the account still pays for them.
    pub(super) unstaged_bytes: u64,
    pub(super) suppression: BatchSuppression,
    /// Remaining `rate-limited:` wait to carry across settlement when earlier
    /// progress prevented any group from settling as `RateLimited`.
    pub(super) relay_wait_until: Option<Instant>,
}

/// Run a combined comparison: each window in turn, as [`run`] does with one
/// unit's ranges, under one unit's fetch budget (optionally tightened by
/// `budget_cap` on an explicit-pass retry) for all of them, so that no group
/// can stage more than its own bound. Heavy-group suppression thresholds are
/// always computed against the unclamped `policy` limits so a tighter retry cap
/// cannot collapse the threshold and falsely eject low-fetch peers.
#[expect(
    clippy::too_many_arguments,
    reason = "host, entries, plan, deadline, cancel, policy, budget cap, and staged counter are distinct inputs"
)]
pub(super) async fn run_batch<H: RunnerHost>(
    host: &H,
    entries: &[BegunBatchEntry],
    plan: &BatchCompare,
    deadline: Instant,
    cancel: &CancellationToken,
    policy: &RecoveryRunnerPolicy,
    budget_cap: Option<(u64, u64)>,
    staged_events_gen: Arc<AtomicU64>,
) -> BatchCompared {
    let widths = plan.widths.iter().copied();
    let mut limits = policy.compare();
    if let Some((cap_events, cap_bytes)) = budget_cap {
        limits.max_events = limits
            .max_events
            .min(usize::try_from(cap_events).unwrap_or(usize::MAX));
        limits.max_bytes = limits.max_bytes.min(cap_bytes);
    }
    let mut walk = Walk::new(limits, widths.clone().flatten().min());
    let mut sink = BatchCompareStage {
        host,
        entries,
        covered: &plan.covered,
        members: &plan.windows[0].members,
        shares: vec![BatchShare::default(); entries.len()],
        staged_events_gen,
        read_bytes: 0,
        unstaged_bytes: 0,
    };
    let caps = entries[0].plan.compare.as_ref().map(|compare| compare.caps);
    let relay = connected(
        host,
        &entries[0].plan.key.relay,
        caps.unwrap_or_default(),
        deadline,
        cancel,
        policy,
    )
    .await;
    match relay {
        None => walk.end = CompareEnd::Unreachable(UnreachableKind::Disconnected),
        Some(relay) => {
            for window in &plan.windows {
                sink.members = &window.members;
                if walk.spent(window.range) {
                    break;
                }
                let ids: Vec<[u8; 32]> = window
                    .members
                    .iter()
                    .filter_map(|&index| group_id(&entries[index]))
                    .collect();
                let bytes_before = sink.read_bytes;
                let compared = run_comparison(
                    CompareRequest {
                        scope: CompareScope::Groups(&ids),
                        range: window.range,
                        local: &window.local,
                        deadline: Some(deadline),
                        policy: walk.policy(),
                    },
                    &*relay,
                    &mut sink,
                    cancel,
                )
                .await;
                for &index in &window.members {
                    let share = &mut sink.shares[index];
                    share.requests = share.requests.saturating_add(compared.stats.requests);
                    share.answers = share.answers.saturating_add(compared.stats.answers);
                }
                sink.unstaged_bytes = sink
                    .unstaged_bytes
                    .saturating_add(compared.unadmitted_bytes);
                let bytes =
                    (sink.read_bytes - bytes_before).saturating_add(compared.unadmitted_bytes);
                if !walk.add(window.range, &compared, bytes) {
                    break;
                }
            }
        }
    }
    let BatchCompareStage {
        members,
        shares,
        unstaged_bytes,
        ..
    } = sink;
    let full_limits = (policy.staging.group_events, policy.staging.group_bytes);
    let suppressed = match suppressed(&walk, full_limits, &shares, members) {
        Suppressed::None => BatchSuppression::None,
        Suppressed::Comparisons => BatchSuppression::Comparisons,
        Suppressed::Members(members) => BatchSuppression::Units(
            members
                .into_iter()
                .map(|index| entries[index].plan.key.clone())
                .collect(),
        ),
    };
    let reports: Vec<_> = entries
        .iter()
        .zip(shares)
        .zip(widths)
        .enumerate()
        .map(|(index, ((entry, share), width))| {
            let owed = entry
                .plan
                .ranges
                .iter()
                .map(|range| range.until - range.since + 1)
                .fold(0, u64::saturating_add);
            let end = member_end(&walk, &share, owed, members.first() == Some(&index));
            let delta = match (walk.width, width) {
                (Some(walked), _) if walk.narrowed && members.contains(&index) => {
                    walked.min(width.unwrap_or(walked))
                }
                (Some(walked), Some(width)) if !walk.narrowed && share.answers > 0 => {
                    walked.max(width)
                }
                _ => width.unwrap_or(0),
            };
            let report = QuantumReport {
                end,
                requests: share.requests,
                answers: share.answers,
                partial: walk.partial && members.contains(&index),
                rate_limited: end == SweepEnd::RateLimited,
                unstaged_bytes: 0,
                fetched_bytes: share.fetched_bytes,
                newly_covered_seconds: share.newly_covered_seconds,
                proved_seconds: share.proved_seconds,
                proved_events: share.proved_events,
                events_fetched: share.events_fetched,
                events_staged: share.events_staged,
                asked: width.unwrap_or(u64::MAX).min(walk.asked),
                delta: delta.min(policy.sweep.max_delta),
                observed_cap: entry.plan.observed_cap,
                stop: share.stop,
            };
            (report, share.late)
        })
        .collect();
    let rate_limited_settled = reports
        .iter()
        .any(|(report, _)| report.end == SweepEnd::RateLimited);
    let relay_wait_until = (!rate_limited_settled)
        .then_some(walk.rate_limit_wait_until)
        .flatten()
        .filter(|&until| until > Instant::now());
    BatchCompared {
        reports,
        end: walk.end,
        unstaged_bytes,
        suppression: suppressed,
        relay_wait_until,
    }
}

/// How one group's part of a combined comparison settles. Only a verdict that
/// is no single group's fault falls on one, the `first` the last window named,
/// and only when the relay proved nothing: the relay's next request waits for
/// it, and the others are refunded. A partial reply for one second falls on
/// none: the missing events it brought may all be others', and those groups
/// leave batching ([`suppressed`]).
fn member_end(walk: &Walk, share: &BatchShare, owed_seconds: u64, first: bool) -> SweepEnd {
    if share.stop.is_some() {
        return SweepEnd::SinkFailed;
    }
    if share.proved_seconds >= owed_seconds {
        return SweepEnd::Finished;
    }
    if !first || walk.checked_through.is_some() {
        return SweepEnd::Cancelled;
    }
    match walk.end {
        CompareEnd::PartialReply if !walk.one_second => SweepEnd::PartialReply,
        CompareEnd::RateLimited => SweepEnd::RateLimited,
        // The next wait for the relay would have passed the deadline.
        CompareEnd::DeadlineReached if walk.rate_limited => SweepEnd::RateLimited,
        // It cut a reply that had a whole wait: the relay's verdict as well.
        CompareEnd::DeadlineReached if walk.partial && !walk.one_second => {
            SweepEnd::DeadlineReached
        }
        CompareEnd::Unreachable(UnreachableKind::Disconnected) => {
            SweepEnd::Unreachable(UnreachableKind::Disconnected)
        }
        _ => SweepEnd::Cancelled,
    }
}

/// What is not batched again for a while after a combined comparison.
#[derive(Debug, PartialEq, Eq)]
enum Suppressed {
    None,
    /// Comparing several groups at once on this relay.
    Comparisons,
    /// These batch entries.
    Members(Vec<usize>),
}

/// Per-group fetch share above which a group is treated as heavy when a
/// combined comparison hits `BudgetSpent`: twice an even share of `batch_len`
/// groups (at least `1 / RUNNER_HEAVY_COMPARED_SHARE` for full batches, and
/// capped strictly above half so a single dominant group in a 2- or 3-group
/// batch is still isolated without ejecting a balanced small batch).
fn heavy_threshold(limit: u64, batch_len: usize) -> u64 {
    if limit == 0 {
        return 0;
    }
    let min_share = (limit / RUNNER_HEAVY_COMPARED_SHARE).max(1);
    let twice_even = limit
        .saturating_mul(2)
        .checked_div(batch_len as u64)
        .unwrap_or(limit);
    let over_half = (limit / 2).saturating_add(1);
    twice_even.min(over_half).max(min_share)
}

/// Every call that certifies nothing takes something out of batching, puts its
/// verdict on one group ([`member_end`]) or ended for a local reason, so the
/// same comparison is not repeated for ever. One that covers others' older
/// history and nothing of the first chat takes the first one out: it is asked
/// alone next, or it would wait until all of theirs is covered. The others still
/// compare together.
fn suppressed(
    walk: &Walk,
    full_limits: (u64, u64),
    shares: &[BatchShare],
    members: &[usize],
) -> Suppressed {
    let nothing = walk.checked_through.is_none();
    let first_unreached = || {
        let served = |share: &BatchShare| share.proved_seconds > 0;
        if !served(&shares[0]) && shares.iter().any(served) {
            Suppressed::Members(vec![0])
        } else {
            Suppressed::None
        }
    };
    match walk.end {
        CompareEnd::Refused(_) | CompareEnd::Unsupported => Suppressed::Comparisons,
        // Some relays answer a filter they do not take with a NOTICE that names
        // no comparison, which reads as silence. A relay that is down fails the
        // next single request too.
        CompareEnd::Unreachable(UnreachableKind::TimedOut) if nothing => Suppressed::Comparisons,
        CompareEnd::BudgetSpent => {
            let events = heavy_threshold(full_limits.0, shares.len());
            let bytes = heavy_threshold(full_limits.1, shares.len());
            let mut heavy: Vec<usize> = (0..shares.len())
                .filter(|&index| {
                    let share = &shares[index];
                    (events > 0 && share.events_fetched >= events)
                        || (bytes > 0 && share.fetched_bytes >= bytes)
                })
                .collect();
            if heavy.is_empty() && nothing {
                heavy.extend(members.iter().copied().max_by_key(|&index| {
                    (shares[index].events_fetched, shares[index].fetched_bytes)
                }));
            }
            if heavy.is_empty() {
                first_unreached()
            } else {
                Suppressed::Members(heavy)
            }
        }
        CompareEnd::Withheld | CompareEnd::SaturatedWindow { .. } => {
            Suppressed::Members(members.to_vec())
        }
        CompareEnd::PartialReply | CompareEnd::DeadlineReached
            if walk.partial && walk.one_second && nothing =>
        {
            Suppressed::Members(members.to_vec())
        }
        CompareEnd::DeadlineReached
            if nothing && walk.answers > 0 && !walk.rate_limited && !walk.partial =>
        {
            Suppressed::Members(members.to_vec())
        }
        CompareEnd::PartialReply | CompareEnd::DeadlineReached => first_unreached(),
        _ => Suppressed::None,
    }
}

/// Whether the relay would not compare: it does not speak NIP-77, or it
/// refused a group's comparison or fetch by id for good. A comparison is only
/// the cheaper way to cover a group's range, so the runner sweeps that relay
/// instead until it reconnects, and the sweep's own replies settle the unit.
/// A refusal of the inbox's gift wraps says nothing of group events: many
/// inbox relays restrict who may read kind 1059.
pub(super) fn would_not_compare(plan: &ComparePlan, end: CompareEnd) -> bool {
    match end {
        CompareEnd::Unsupported => true,
        CompareEnd::Refused(_) => matches!(plan.route, SweepRoute::Group { .. }),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(since: u64, until: u64) -> SweepRange {
        SweepRange { since, until }
    }

    fn history(owed: &[(u64, u64)], known: &[(u64, u64)], held: &[u64]) -> BatchHistory {
        let mut all = owed.to_vec();
        all.extend_from_slice(known);
        let known = merged(all);
        BatchHistory {
            owed: owed
                .iter()
                .map(|&(since, until)| at(since, until))
                .collect(),
            loaded: known.clone(),
            known,
            local: held
                .iter()
                .map(|&created_at| LocalItem {
                    created_at,
                    id: EventId::from_byte_array([created_at as u8; 32]),
                })
                .collect(),
        }
    }

    fn windows(groups: &[BatchHistory], max_held: usize) -> Vec<(u64, u64, Vec<usize>, usize)> {
        batch_windows(groups, max_held)
            .into_iter()
            .map(|window| {
                (
                    window.range.since,
                    window.range.until,
                    window.members,
                    window.local.len(),
                )
            })
            .collect()
    }

    #[test]
    fn windows_join_only_where_every_group_in_them_is_known() {
        // The same gap, a few seconds apart, with the rest covered or live.
        let near = [
            history(&[(10, 50)], &[(0, 9), (51, 99)], &[12]),
            history(&[(12, 48)], &[(0, 11), (49, 99)], &[20, 40]),
        ];
        assert_eq!(windows(&near, 9), [(10, 50, vec![0, 1], 3)]);
        // The second joined at 12.
        let joiner = [
            history(&[(10, 50)], &[(0, 9), (51, 99)], &[]),
            history(&[(12, 50)], &[(51, 99)], &[]),
        ];
        assert_eq!(
            windows(&joiner, 9),
            [(10, 11, vec![0], 0), (12, 50, vec![0, 1], 0)]
        );
        // Two gaps: one window where the time between is covered.
        let gaps = [(10, 20), (80, 90)];
        assert_eq!(
            windows(&[history(&gaps, &[(21, 79)], &[50])], 9),
            [(10, 90, vec![0], 1)]
        );
        assert_eq!(
            windows(&[history(&gaps, &[(30, 79)], &[50])], 9),
            [(10, 20, vec![0], 0), (80, 90, vec![0], 0)]
        );
        // Not past what one comparison holds.
        let full = history(&gaps, &[(21, 79)], &[11, 50, 85]);
        assert_eq!(
            windows(&[full], 2),
            [(10, 20, vec![0], 1), (80, 90, vec![0], 1)]
        );
        // A multi-`#h` event held by two groups in the same window appears once.
        let shared = [
            history(&[(10, 50)], &[], &[20, 30]),
            history(&[(10, 50)], &[], &[20, 40]),
        ];
        let merged_windows = batch_windows(&shared, 9);
        assert_eq!(merged_windows.len(), 1);
        assert_eq!(merged_windows[0].members, vec![0, 1]);
        assert_eq!(merged_windows[0].local.len(), 3);
        assert!(
            merged_windows[0]
                .local
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        );
    }

    fn walk(end: CompareEnd, answers: u32, certified: bool) -> Walk {
        Walk {
            answers,
            partial: end == CompareEnd::PartialReply,
            checked_through: certified.then_some(1),
            end,
            ..Walk::new(ComparePolicy::new(800, 8_000), None)
        }
    }

    #[test]
    fn a_batch_verdict_falls_on_one_group_and_only_when_nothing_was_proved() {
        let share = BatchShare::default();
        let dropped = CompareEnd::Unreachable(UnreachableKind::Disconnected);
        for (end, expected) in [
            (CompareEnd::PartialReply, SweepEnd::PartialReply),
            (CompareEnd::RateLimited, SweepEnd::RateLimited),
            (
                dropped,
                SweepEnd::Unreachable(UnreachableKind::Disconnected),
            ),
            (CompareEnd::Withheld, SweepEnd::Cancelled),
            (CompareEnd::Unsupported, SweepEnd::Cancelled),
            (
                CompareEnd::Unreachable(UnreachableKind::TimedOut),
                SweepEnd::Cancelled,
            ),
            (CompareEnd::DeadlineReached, SweepEnd::Cancelled),
        ] {
            assert_eq!(member_end(&walk(end, 1, false), &share, 9, true), expected);
            for (certified, first) in [(true, true), (false, false)] {
                assert_eq!(
                    member_end(&walk(end, 1, certified), &share, 9, first),
                    SweepEnd::Cancelled
                );
            }
        }
        // A relay's growing rate limit outlasts the call.
        let mut limited = walk(CompareEnd::DeadlineReached, 1, false);
        limited.rate_limited = true;
        assert_eq!(member_end(&limited, &share, 9, true), SweepEnd::RateLimited);
        assert_eq!(member_end(&limited, &share, 9, false), SweepEnd::Cancelled);
        assert_eq!(
            suppressed(&limited, (800, 8_000), std::slice::from_ref(&share), &[0]),
            Suppressed::None
        );
        // The quantum's end cut a reply that had a whole wait.
        let mut late = walk(CompareEnd::DeadlineReached, 1, false);
        late.partial = true;
        assert_eq!(
            member_end(&late, &share, 9, true),
            SweepEnd::DeadlineReached
        );
        assert_eq!(member_end(&late, &share, 9, false), SweepEnd::Cancelled);
        // One second: its groups leave batching instead of a strike.
        for end in [CompareEnd::PartialReply, CompareEnd::DeadlineReached] {
            late.end = end;
            late.one_second = true;
            assert_eq!(member_end(&late, &share, 9, true), SweepEnd::Cancelled);
        }
        let done = BatchShare {
            proved_seconds: 9,
            ..BatchShare::default()
        };
        let stopped = BatchShare {
            stop: Some(SinkStop::Unrouted),
            ..done.clone()
        };
        let cut = walk(dropped, 1, true);
        assert_eq!(member_end(&cut, &done, 9, true), SweepEnd::Finished);
        assert_eq!(member_end(&cut, &stopped, 9, true), SweepEnd::SinkFailed);
    }

    #[test]
    fn a_batch_that_proves_nothing_is_not_repeated() {
        let quiet = vec![BatchShare::default(); 3];
        let of = |walk: &Walk, shares: &[BatchShare], one_second| {
            let walk = Walk {
                one_second,
                ..walk.clone()
            };
            suppressed(
                &walk,
                (walk.limits.max_events as u64, walk.limits.max_bytes),
                shares,
                &[1, 2],
            )
        };
        let silent = CompareEnd::Unreachable(UnreachableKind::TimedOut);
        for (end, answers, expected) in [
            (CompareEnd::Unsupported, 0, Suppressed::Comparisons),
            (silent, 0, Suppressed::Comparisons),
            (CompareEnd::Withheld, 2, Suppressed::Members(vec![1, 2])),
            (
                CompareEnd::SaturatedWindow { second: 1 },
                2,
                Suppressed::Members(vec![1, 2]),
            ),
            (
                CompareEnd::DeadlineReached,
                1,
                Suppressed::Members(vec![1, 2]),
            ),
            // Not the relay's doing, or one group's verdict.
            (CompareEnd::DeadlineReached, 0, Suppressed::None),
            (CompareEnd::PartialReply, 1, Suppressed::None),
            (CompareEnd::Cancelled, 0, Suppressed::None),
        ] {
            assert_eq!(of(&walk(end, answers, false), &quiet, false), expected);
        }
        assert_eq!(
            of(&walk(CompareEnd::PartialReply, 1, false), &quiet, true),
            Suppressed::Members(vec![1, 2])
        );
        // The same when the quantum's end cut that reply.
        let mut late = walk(CompareEnd::DeadlineReached, 1, false);
        late.partial = true;
        assert_eq!(of(&late, &quiet, false), Suppressed::None);
        assert_eq!(of(&late, &quiet, true), Suppressed::Members(vec![1, 2]));
        // It got somewhere, so the next call can ask for less.
        assert_eq!(
            of(&walk(CompareEnd::PartialReply, 1, true), &quiet, true),
            Suppressed::None
        );
        assert_eq!(of(&walk(silent, 1, true), &quiet, false), Suppressed::None);

        // The first chat does not wait for the others' older history.
        let mut ahead = quiet.clone();
        ahead[2].proved_seconds = 5;
        for end in [
            CompareEnd::PartialReply,
            CompareEnd::DeadlineReached,
            CompareEnd::BudgetSpent,
        ] {
            assert_eq!(
                of(&walk(end, 1, true), &ahead, false),
                Suppressed::Members(vec![0])
            );
        }
        ahead[0].proved_seconds = 1;
        assert_eq!(
            of(&walk(CompareEnd::DeadlineReached, 1, true), &ahead, false),
            Suppressed::None
        );

        // Full 16-group batch uses 1 / RUNNER_HEAVY_COMPARED_SHARE (1/8) of
        // events or bytes.
        let mut full = vec![BatchShare::default(); 16];
        full[0].events_fetched = 100;
        full[1].fetched_bytes = 1_000;
        full[2].events_fetched = 99;
        let spent = walk(CompareEnd::BudgetSpent, 1, true);
        assert_eq!(of(&spent, &full, false), Suppressed::Members(vec![0, 1]));

        // Balanced small batches (N <= 8) do not eject all members at once,
        // while a dominant group (>50% for N=3, >=50% for N=4) is still
        // isolated.
        let balanced_4 = vec![
            BatchShare {
                events_fetched: 200,
                ..BatchShare::default()
            };
            4
        ];
        assert_eq!(of(&spent, &balanced_4, false), Suppressed::None);
        let mut dominant_4 = balanced_4;
        dominant_4[1].events_fetched = 400;
        assert_eq!(of(&spent, &dominant_4, false), Suppressed::Members(vec![1]));

        let balanced_8 = vec![
            BatchShare {
                events_fetched: 100,
                ..BatchShare::default()
            };
            8
        ];
        assert_eq!(of(&spent, &balanced_8, false), Suppressed::None);

        // When nothing was certified and no group hit the heavy threshold, the
        // fallback picks strictly from `members` (never an uninvolved entry
        // outside `members` even when all shares are zero).
        let mut shares = quiet;
        shares[0].events_fetched = 1;
        shares[1].fetched_bytes = 1;
        shares[2].events_fetched = 99;
        assert_eq!(of(&spent, &shares, false), Suppressed::None);
        let spent_nothing = walk(CompareEnd::BudgetSpent, 1, false);
        assert_eq!(
            of(&spent_nothing, &shares, false),
            Suppressed::Members(vec![2])
        );
        let zero_shares = vec![BatchShare::default(); 4];
        assert_eq!(
            suppressed(&spent_nothing, (800, 8_000), &zero_shares, &[0, 1]),
            Suppressed::Members(vec![1]),
            "zero-share BudgetSpent fallback must never pick a non-member"
        );

        // A clamped retry cap (e.g. 8 events) must NOT collapse heavy_threshold
        // against full policy limits (800 events, 8_000 bytes) and falsely
        // eject a low-fetch peer when progress was certified.
        let clamped_walk = Walk {
            answers: 1,
            checked_through: Some(1),
            end: CompareEnd::BudgetSpent,
            ..Walk::new(ComparePolicy::new(8, 80), None)
        };
        let mut clamped_shares = vec![BatchShare::default(); 4];
        clamped_shares[0].proved_seconds = 5;
        clamped_shares[0].events_fetched = 4;
        clamped_shares[0].fetched_bytes = 40;
        clamped_shares[1].proved_seconds = 5;
        clamped_shares[1].events_fetched = 4;
        clamped_shares[1].fetched_bytes = 40;
        assert_eq!(
            suppressed(&clamped_walk, (800, 8_000), &clamped_shares, &[0, 1]),
            Suppressed::None,
            "clamped batch cap must not falsely eject low-fetch members"
        );
    }
}
