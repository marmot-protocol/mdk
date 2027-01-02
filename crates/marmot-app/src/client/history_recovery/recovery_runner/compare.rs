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

use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use cgka_traits::TransportDelivery;
use cgka_traits::storage::StorageResult;
use nostr::prelude::{Event, EventId};
use storage_sqlite::{
    RecoveryCoverageMark, RecoveryCoverageProof, RecoveryCoverageRange, RecoveryStagedSlice,
    SqliteAppStorage, TransportReconciliationItem, TransportReconciliationRoute,
};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use transport_nostr_adapter::compare::{
    CompareEnd, ComparePolicy, CompareRelay, CompareReply, CompareRequest, CompareSink, IdsReply,
    LocalItem, run_comparison,
};
use transport_nostr_adapter::sweep::{
    ClosedReason, RelayCaps, SweepEnd, SweepRange, SweepRoute, SweepSinkError, UnreachableKind,
};

use super::quantum::{QuantumReport, SinkStop, route_events};
use super::{RecoveryRunnerPolicy, RunnerHost, UnitKey, WorkerTurn};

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

/// What the account holds of `route` from `since` through `until`: its
/// inventory and what any relay staged there.
pub(super) fn local_items(
    app: &SqliteAppStorage,
    route: &TransportReconciliationRoute,
    inventory: &[TransportReconciliationItem],
    since: u64,
    until: u64,
) -> StorageResult<Vec<LocalItem>> {
    let item = |held: &TransportReconciliationItem| LocalItem {
        created_at: held.created_at,
        id: EventId::from_byte_array(held.event_id),
    };
    let mut local = inventory
        .iter()
        .filter(|held| since <= held.created_at && held.created_at <= until)
        .map(item)
        .collect::<Vec<_>>();
    local.extend(
        app.staged_recovery_items(route, since, until)?
            .iter()
            .map(item),
    );
    local.sort_unstable();
    local.dedup();
    Ok(local)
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
        route: SweepRoute,
        window: SweepRange,
        local: &[LocalItem],
        limit: usize,
    ) -> CompareReply {
        self.relay.compare(route, window, local, limit).await
    }

    async fn fetch_ids(&self, route: SweepRoute, window: SweepRange, ids: &[EventId]) -> IdsReply {
        let reply = self.relay.fetch_ids(route, window, ids).await;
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
    staged_events_gen: Option<std::sync::Arc<AtomicU64>>,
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
                    covered,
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
    covered: Option<RecoveryCoverageRange>,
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
            covered: covered.as_slice(),
            proof,
            mark,
        },
        covered_ranges,
        turn.now,
    )?;
    let newly = if covered.is_none() {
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

/// Run the quantum: each planned range in turn, until one does not finish,
/// the deadline comes, or the quantum has fetched what it may.
pub(super) async fn run<H: RunnerHost>(
    host: &H,
    plan: &ComparePlan,
    deadline: Instant,
    cancel: &CancellationToken,
    policy: &RecoveryRunnerPolicy,
    staged_events_gen: Option<std::sync::Arc<AtomicU64>>,
) -> (QuantumReport, CompareFacts) {
    let mut report = QuantumReport {
        end: SweepEnd::Finished,
        requests: 0,
        answers: 0,
        partial: false,
        rate_limited: false,
        unstaged_bytes: 0,
        fetched_bytes: 0,
        newly_covered_seconds: 0,
        proved_seconds: 0,
        proved_events: 0,
        events_fetched: 0,
        events_staged: 0,
        asked: plan.width.unwrap_or(u64::MAX),
        // Zero leaves the unit's slicing as it is.
        delta: plan.width.unwrap_or(0),
        observed_cap: plan.observed_cap,
        stop: None,
    };
    let mut facts = CompareFacts {
        end: CompareEnd::Finished,
        checked_through: None,
        late: 0,
    };
    let Some(relay) = host.compare_relay(&plan.key.relay, plan.caps, policy.request_timeout) else {
        facts.end = CompareEnd::Unreachable(UnreachableKind::Disconnected);
        report.end = SweepEnd::Unreachable(UnreachableKind::Disconnected);
        return (report, facts);
    };
    // A relay still opening its socket, as on a cold start, is not down: ask it
    // once it opened. Failing its units at once would cool it down and spend a
    // broken unit's probe on a relay about to answer (mdk#4966).
    tokio::select! {
        () = relay.while_connecting(plan.route) => {}
        () = cancel.cancelled() => {}
        () = tokio::time::sleep_until(deadline) => {}
    }
    let relay = Counted {
        relay: &*relay,
        events: AtomicU64::new(0),
    };
    let route = plan.route;
    let sweeps_otherwise = plan.sweeps_otherwise();
    let limits = policy.compare();
    let mut events_left = limits.max_events;
    let mut bytes_left = limits.max_bytes;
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
    let mut width = plan.width;
    for &range in &plan.ranges {
        if events_left == 0 || bytes_left == 0 {
            facts.end = CompareEnd::BudgetSpent;
            report.end = verdict(facts.end, range.since, sweeps_otherwise);
            break;
        }
        report.asked = plan
            .width
            .unwrap_or(u64::MAX)
            .min(range.until - range.since + 1);
        let bytes_before = sink.staged_bytes.saturating_add(sink.unstaged_bytes);
        let compared = run_comparison(
            CompareRequest {
                route,
                range,
                local: &plan.local,
                deadline: Some(deadline),
                policy: ComparePolicy {
                    max_events: events_left,
                    max_bytes: bytes_left,
                    first_width: width.unwrap_or(limits.first_width),
                    ..limits
                },
            },
            &relay,
            &mut sink,
            cancel,
        )
        .await;
        report.requests = report.requests.saturating_add(compared.stats.requests);
        report.answers = report.answers.saturating_add(compared.stats.answers);
        report.partial = compared.stats.partial_replies > 0;
        report.rate_limited = compared.rate_limited;
        sink.unstaged_bytes = sink
            .unstaged_bytes
            .saturating_add(compared.unadmitted_bytes);
        events_left = events_left
            .saturating_sub(usize::try_from(compared.stats.events).unwrap_or(usize::MAX));
        let bytes_read = sink
            .staged_bytes
            .saturating_add(sink.unstaged_bytes)
            .saturating_sub(bytes_before);
        bytes_left = bytes_left.saturating_sub(bytes_read);
        for window in &compared.certified {
            report.proved_seconds = report
                .proved_seconds
                .saturating_add(window.until - window.since + 1);
            report.proved_events = report
                .proved_events
                .saturating_add(u64::from(window.events));
            facts.checked_through = window.until.checked_add(1);
        }
        let first_unproven = compared
            .certified
            .last()
            .map_or(range.since, |window| window.until.saturating_add(1));
        // A partial reply narrows the next request, after a restart too, and so
        // does running out of time before anything was certified; a
        // narrowed unit widens again as its comparisons do. Only a width below a
        // sweep's first one is used (`ComparePlan::width`), so a long range
        // narrows at least that far.
        let cut = compared.end == CompareEnd::DeadlineReached && compared.certified.is_empty();
        if report.partial
            || cut && compared.next_width < width.unwrap_or(range.until - range.since + 1)
        {
            let narrow = policy.sweep.initial_delta.saturating_sub(1).max(1);
            width = Some(compared.next_width.min(narrow));
        } else if let Some(width) = &mut width {
            *width = compared.next_width.max(*width);
        }
        facts.end = compared.end;
        report.end = verdict(compared.end, first_unproven, sweeps_otherwise);
        if compared.end != CompareEnd::Finished {
            break;
        }
    }
    report.delta = width.map_or(0, |width| width.min(policy.sweep.max_delta));
    report.newly_covered_seconds = sink.newly_covered_seconds;
    report.events_fetched = relay.events.into_inner();
    report.events_staged = sink.staged_events;
    report.stop = sink.stop;
    facts.late = sink.late;
    if !plan.best_effort {
        report.unstaged_bytes = sink.unstaged_bytes;
        report.fetched_bytes = sink.staged_bytes.saturating_add(sink.unstaged_bytes);
    }
    (report, facts)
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
