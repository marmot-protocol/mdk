//! One sweep quantum and its settlement.
//!
//! The quantum walks each planned range oldest first on one (route, relay),
//! all under one deadline, and stops at the first range that does not finish.
//! Its resume point is the ledger's, read in the begin turn: the cursor store
//! keeps only the slice width and the observed cap, which settlement records,
//! so a crash after a slice was staged refetches nothing and a crash before
//! refetches that one slice.
//!
//! Progress is newly covered seconds on the unit's own (route, relay), as
//! reported by staging each slice. Coverage other writers recorded (live
//! traffic, another route, another relay) is not this quantum's progress, so
//! it resets nothing.
//!
//! Every event byte the relay sends is charged to the account's rolling hour,
//! including full replies a halving discards, replies a budget cut short,
//! saturated seconds and duplicates: each staged slice carries what was read
//! since the last one, and settlement charges the rest. A best-effort relay is
//! never charged. The request in flight when the deadline, shutdown or a pass
//! preemption cuts the quantum is interrupted, not dropped, so its relay
//! reports the reply it was reading too (`SweepRelay::interrupt`).
//!
//! The relay wrapper also keeps whether the last reply was a `rate-limited:`
//! CLOSED. A quantum that reaches its deadline right after one was rate
//! limited and never cleared, whatever answers came before: an interrupted
//! request is no answer, unless its events were still arriving after a whole
//! wait: they are staged and clear the limit ([`QuantumReport::answered`]).

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use async_trait::async_trait;
use cgka_traits::TransportDelivery;
use cgka_traits::storage::StorageResult;
use cgka_traits::transport_adapter::TransportEndpointRejectionCategory;
use marmot_forensics::RecoveryRunnerFetchEnd;
use nostr::prelude::{Event, Kind};
use storage_sqlite::{
    RecoveryCoverageMark, RecoveryCoverageProof, RecoveryCoverageRange, RecoveryRoutePacingUpdate,
    RecoveryStagedSlice, RecoveryUnit, RecoveryUnitOutcome, SqliteAppStorage,
    TransportReconciliationRoute,
};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use transport_nostr_adapter::compare::{CompareEnd, CompareScope};
use transport_nostr_adapter::sweep::{
    ClosedReason, CoveredSlice, GroupBatchSliceQuery, INTERRUPT_GRACE, RelayCaps, SecondReply,
    SliceBudget, SliceQuery, SliceReply, SweepCursor, SweepCursorStore, SweepEnd, SweepRange,
    SweepRelay, SweepRequest, SweepRoute, SweepSink, SweepSinkError, SweepStoreError,
    UnreachableKind, narrowed_width, run_sweep, slice_count_proof,
};

use super::audit;
use super::select::{BegunBatchEntry, SweepPlan};
use super::{RecoveryRunnerPolicy, RunnerHost, SettlementEscalation, UnitKey, WorkerTurn};

/// Why staging refused a slice and stopped the sweep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SinkStop {
    /// The staging transaction failed.
    Local,
    /// The un-cover log no longer reaches the quantum's mark, so its coverage
    /// cannot be recorded. Not the relay's fault: a fresh mark fixes it.
    StaleMark,
    /// The worker is gone.
    WorkerGone,
    /// A valid event routed to nothing: the account's installed
    /// subscriptions lag its routes. Local, as a failed write is: the slice
    /// stays owed and the unit waits out a local hold until they catch up.
    Unrouted,
}

/// Route a slice's events to the account. `None` when any valid one routes
/// to nothing yet ([`SinkStop::Unrouted`]).
pub(super) async fn route_events<H: RunnerHost>(
    host: &H,
    relay: &str,
    events: Vec<Event>,
) -> Option<Vec<TransportDelivery>> {
    let mut deliveries = Vec::with_capacity(events.len());
    for event in events {
        deliveries.extend(host.deliveries(relay, event).await?);
    }
    Some(deliveries)
}

/// What one quantum did, in aggregate.
#[derive(Clone, Copy, Debug)]
pub(super) struct QuantumReport {
    /// How its last sweep call ended; `Finished` when every range finished.
    pub(super) end: SweepEnd,
    pub(super) requests: u32,
    pub(super) answers: u32,
    /// Its last reply was cut while its events were still arriving, by its own
    /// time or by the quantum's end: the connection was slow, not the group.
    pub(super) partial: bool,
    /// The last reply was a `rate-limited:` CLOSED.
    pub(super) rate_limited: bool,
    /// Event bytes the relay returned that no staged slice charged.
    pub(super) unstaged_bytes: u64,
    /// Total event bytes fetched across this quantum (staged + unstaged), used
    /// for low-yield slow-route classification.
    pub(super) fetched_bytes: u64,
    /// Seconds it newly covered on its own (route, relay).
    pub(super) newly_covered_seconds: u64,
    /// Seconds and events in the slices it proved: the route's rate.
    pub(super) proved_seconds: u64,
    pub(super) proved_events: u64,
    /// Events in the relay's answers the runner read (answered slices,
    /// proved seconds, fetched ids), whatever became of them; and those of
    /// them newly staged (not seen or staged before). For the audit. Events
    /// returned in capped slice answers still count in `events_fetched` even
    /// when withheld from staging, whereas a follow-up `fetch_second` proof
    /// attempt that returns unproven or inconclusive hands over no events and
    /// contributes only to the bytes charged.
    pub(super) events_fetched: u64,
    pub(super) events_staged: u64,
    /// The most seconds a request in its last range could span at the width the
    /// unit had stored, against which `delta` counts as narrower: a range can
    /// be shorter than that width.
    pub(super) asked: u64,
    /// The slice width and observed cap it ended with.
    pub(super) delta: u64,
    pub(super) observed_cap: Option<u32>,
    pub(super) stop: Option<SinkStop>,
}

impl QuantumReport {
    /// Whether the relay answered in this quantum. A partial reply counts even
    /// when the quantum's own deadline cut it, since it had a whole wait: a
    /// second that never fits would otherwise be asked for back to back, with
    /// no strike and no backoff. A preemption (a pass's end, a sibling's turn,
    /// shutdown) settles as [`RecoveryUnitOutcome::Unanswered`] either way.
    pub(super) fn answered(&self) -> bool {
        self.answers > 0 || self.partial
    }
}

/// The sweep's cursor store. The resume point comes from the ledger, so this
/// only carries the slice width and observed cap between slices.
struct PlannedCursor(Mutex<SweepCursor>);

impl PlannedCursor {
    fn get(&self) -> SweepCursor {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[async_trait]
impl SweepCursorStore for PlannedCursor {
    async fn load(&self) -> Result<Option<SweepCursor>, SweepStoreError> {
        Ok(Some(self.get()))
    }

    async fn save(&self, cursor: SweepCursor) -> Result<(), SweepStoreError> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = cursor;
        Ok(())
    }
}

/// Per-quantum fetch allowance for an explicit-pass solo sweep fallback that
/// already spent part of its `(group_events, group_bytes)` allowance in a
/// prior combined comparison.
struct BudgetStop {
    max_events: u64,
    max_bytes: u64,
    cancel: CancellationToken,
    /// Unproven events returned by a budget-exhausted `Answered { more: true }`
    /// slice before cancelling `run_sweep`, staged after `run_sweep` returns so
    /// the window stays owed and `cursor.delta` stays un-narrowed.
    unproven: Mutex<Option<(SweepRange, Vec<Event>)>>,
}

/// What the quantum's relay replies told it.
#[derive(Default)]
struct Meter {
    /// Event bytes read that no staged slice has charged yet.
    bytes: AtomicU64,
    /// Cumulative event bytes read across this quantum (staged and unstaged).
    total_bytes: AtomicU64,
    /// Events in the answers read, for the audit: a capped answer the sweep
    /// asks again in halves counts too.
    events: AtomicU64,
    /// The last reply was a `rate-limited:` CLOSED.
    rate_limited: AtomicBool,
    /// The sweep cut the request in flight: what it returns is no answer.
    interrupted: AtomicBool,
    /// Optional remaining-allowance stop for explicit-pass solo sweep retries.
    budget: Option<BudgetStop>,
}

/// The unit's relay, metering every reply.
struct Metered<'a> {
    relay: &'a dyn SweepRelay,
    meter: &'a Meter,
}

impl Metered<'_> {
    /// A relay that meters its reads reports at least the events it kept;
    /// one that does not reports nothing, and the events are what was read.
    fn read(&self, kept: &[Event], rate_limited: bool) {
        let bytes = self.relay.take_fetched_bytes().max(event_bytes(kept));
        self.meter.bytes.fetch_add(bytes, Ordering::Relaxed);
        let total_bytes = self
            .meter
            .total_bytes
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes);
        let added_events = self.relay.take_fetched_events().max(kept.len() as u64);
        let total_events = self
            .meter
            .events
            .fetch_add(added_events, Ordering::Relaxed)
            .saturating_add(added_events);
        if let Some(budget) = &self.meter.budget
            && (total_events >= budget.max_events || total_bytes >= budget.max_bytes)
        {
            budget.cancel.cancel();
        }
        if !self.meter.interrupted.load(Ordering::Relaxed) {
            self.meter
                .rate_limited
                .store(rate_limited, Ordering::Relaxed);
        }
    }

    /// Read a reply that ran out of time while its events were still arriving.
    /// Cut or not, the relay was sending them, so it limits no rate.
    fn read_partial(&self, kept: &[Event]) {
        self.read(kept, false);
        self.meter.rate_limited.store(false, Ordering::Relaxed);
    }
}

#[async_trait]
impl SweepRelay for Metered<'_> {
    fn caps(&self) -> RelayCaps {
        self.relay.caps()
    }

    async fn fetch_slice(&self, query: SliceQuery) -> SliceReply {
        let Some(budget) = &self.meter.budget else {
            let reply = self.relay.fetch_slice(query).await;
            match &reply {
                SliceReply::Answered { events, .. } => self.read(events, false),
                SliceReply::Partial(events) => self.read_partial(events),
                SliceReply::Closed(reason) => self.read(&[], is_rate_limit(reason)),
                SliceReply::Unreachable(_) | SliceReply::Busy => self.read(&[], false),
            }
            return reply;
        };
        let remaining_events = budget
            .max_events
            .saturating_sub(self.meter.events.load(Ordering::Relaxed));
        let remaining_bytes = budget
            .max_bytes
            .saturating_sub(self.meter.total_bytes.load(Ordering::Relaxed));
        if remaining_events == 0 || remaining_bytes == 0 {
            budget.cancel.cancel();
            tokio::task::yield_now().await;
            return SliceReply::Partial(Vec::new());
        }
        let cap = u32::try_from(remaining_events).unwrap_or(u32::MAX);
        let effective = query.limit.map_or(cap, |limit| limit.min(cap));
        let clamped_limit = (Some(effective) != query.limit).then_some(effective as usize);
        let slice_budget = SliceBudget {
            max_events: remaining_events,
            max_bytes: remaining_bytes,
        };
        let reply = self
            .relay
            .fetch_slice_with_budget(query, slice_budget)
            .await;
        let (reply, hit_clamped) = match reply {
            SliceReply::Answered {
                events,
                received,
                more,
            } => {
                let raw = received.max(events.len());
                let hit_clamped = clamped_limit.is_some_and(|limit| raw >= limit);
                (
                    SliceReply::Answered {
                        events,
                        received,
                        more: more || hit_clamped,
                    },
                    hit_clamped,
                )
            }
            other => (other, false),
        };
        match &reply {
            SliceReply::Answered { events, .. } => self.read(events, false),
            SliceReply::Partial(events) => self.read_partial(events),
            SliceReply::Closed(reason) => self.read(&[], is_rate_limit(reason)),
            SliceReply::Unreachable(_) | SliceReply::Busy => self.read(&[], false),
        }
        if hit_clamped {
            budget.cancel.cancel();
        }
        if budget.cancel.is_cancelled()
            && let SliceReply::Answered {
                events, more: true, ..
            } = reply
        {
            if !events.is_empty() {
                *budget
                    .unproven
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((
                    SweepRange {
                        since: query.since,
                        until: query.until,
                    },
                    events,
                ));
            }
            // An unproven `more: true` reply that spent the remaining local
            // allowance cancels cleanly before `run_sweep` can halve
            // `cursor.delta` or enter `saturated_second`, while `quantum::run`
            // stages any returned events as unproven so settlement maps to
            // `Unanswered` and refunds the hourly attempt without narrowing
            // the next turn.
            tokio::task::yield_now().await;
            return SliceReply::Partial(Vec::new());
        }
        reply
    }

    fn supports_group_batch_slice(&self) -> bool {
        self.relay.supports_group_batch_slice()
    }

    async fn fetch_group_batch_slice(&self, query: GroupBatchSliceQuery) -> Option<SliceReply> {
        let reply = self.relay.fetch_group_batch_slice(query).await?;
        match &reply {
            SliceReply::Answered { events, .. } => self.read(events, false),
            SliceReply::Partial(events) => self.read_partial(events),
            SliceReply::Closed(reason) => self.read(&[], is_rate_limit(reason)),
            SliceReply::Unreachable(_) | SliceReply::Busy => self.read(&[], false),
        }
        Some(reply)
    }

    async fn fetch_second(&self, route: SweepRoute, second: u64, cap: Option<u32>) -> SecondReply {
        if let Some(budget) = &self.meter.budget {
            // `SweepRelay::fetch_second` fetches every event at `second` via
            // NIP-77 + `ids` chunks with no total-event or total-byte cap, so
            // an explicit-pass remaining-budget retry defers the saturated
            // second instead of overshooting its allowance or misclassifying
            // budget exhaustion as `SweepEnd::SaturatedSecond`.
            budget.cancel.cancel();
            tokio::task::yield_now().await;
            return SecondReply::Partial(Vec::new());
        }
        let reply = self.relay.fetch_second(route, second, cap).await;
        match &reply {
            SecondReply::Complete(events) => self.read(events, false),
            SecondReply::Partial(events) => self.read_partial(events),
            SecondReply::Closed(reason) => self.read(&[], is_rate_limit(reason)),
            SecondReply::Unproven
            | SecondReply::Inconclusive
            | SecondReply::Unreachable(_)
            | SecondReply::Busy => self.read(&[], false),
        }
        reply
    }

    fn interrupt(&self) -> bool {
        self.meter.interrupted.store(true, Ordering::Relaxed);
        self.relay.interrupt()
    }
}

/// `events` of `route` in `range`, oldest first, each once.
fn wanted_events(route: SweepRoute, range: SweepRange, mut events: Vec<Event>) -> Vec<Event> {
    let scope = CompareScope::from(&route);
    events.retain(|event| {
        let at = event.created_at.as_secs();
        at >= range.since && at <= range.until && scope.matches(event)
    });
    events.sort_by_key(|event| (event.created_at, event.id));
    events.dedup_by_key(|event| event.id);
    events
}

fn is_rate_limit(reason: &ClosedReason) -> bool {
    reason.0 == Some(TransportEndpointRejectionCategory::RateLimited)
}

pub(super) fn event_bytes(events: &[Event]) -> u64 {
    events
        .iter()
        .map(|event| event.as_json().len() as u64)
        .fold(0u64, u64::saturating_add)
}

/// Stages each reply in its own worker turn and counts the seconds it newly
/// covered.
struct StageSink<'a, H> {
    host: &'a H,
    plan: &'a SweepPlan,
    meter: &'a Meter,
    newly_covered_seconds: u64,
    staged_events: u64,
    staged_bytes: u64,
    stop: Option<SinkStop>,
}

#[async_trait]
impl<H: RunnerHost> SweepSink for StageSink<'_, H> {
    async fn admit(
        &mut self,
        slice: CoveredSlice,
        events: Vec<Event>,
    ) -> Result<(), SweepSinkError> {
        self.stage(
            events,
            Some(RecoveryCoverageRange {
                since_seconds: slice.since,
                until_seconds: slice.until,
            }),
        )
        .await
    }

    async fn admit_partial(
        &mut self,
        _range: SweepRange,
        events: Vec<Event>,
    ) -> Result<(), SweepSinkError> {
        self.stage(events, None).await
    }
}

impl<H: RunnerHost> StageSink<'_, H> {
    /// Stage one reply's events: `covered` when it proved the slice, nothing
    /// when it ran out of time.
    async fn stage(
        &mut self,
        events: Vec<Event>,
        covered: Option<RecoveryCoverageRange>,
    ) -> Result<(), SweepSinkError> {
        let fetched_bytes = if self.plan.best_effort {
            0
        } else {
            self.meter.bytes.swap(0, Ordering::Relaxed)
        };
        let charged_bytes = if self.plan.foreground {
            0
        } else {
            fetched_bytes
        };
        let Some(deliveries) = route_events(self.host, &self.plan.key.relay, events).await else {
            // Nothing was written: settlement charges these bytes instead.
            self.meter.bytes.fetch_add(fetched_bytes, Ordering::Relaxed);
            self.stop = Some(SinkStop::Unrouted);
            return Err(SweepSinkError);
        };
        let key = self.plan.key.clone();
        let routes = std::collections::BTreeSet::from([key.route.clone()]);
        let mark = self.plan.mark;
        let staged = self
            .host
            .scoped_turn(routes, move |turn| {
                stage(turn, &key, &deliveries, charged_bytes, covered, mark)
            })
            .await;
        let stop = match staged {
            None => SinkStop::WorkerGone,
            Some(Err(error)) => {
                super::log_failure("stage", error);
                SinkStop::Local
            }
            // The transaction committed, bytes and events included.
            Some(Ok((None, staged))) => {
                self.staged_bytes = self.staged_bytes.saturating_add(fetched_bytes);
                self.staged_events = self.staged_events.saturating_add(staged);
                SinkStop::StaleMark
            }
            Some(Ok((Some(newly), staged))) => {
                self.staged_bytes = self.staged_bytes.saturating_add(fetched_bytes);
                self.newly_covered_seconds = self.newly_covered_seconds.saturating_add(newly);
                self.staged_events = self.staged_events.saturating_add(staged);
                return Ok(());
            }
        };
        if stop != SinkStop::StaleMark {
            // Nothing was written: settlement charges these bytes instead.
            self.meter.bytes.fetch_add(fetched_bytes, Ordering::Relaxed);
        }
        self.stop = Some(stop);
        Err(SweepSinkError)
    }
}

/// Stage one reply and return the seconds it newly covered on its (route,
/// relay), none for a reply that proved nothing and `None` when the mark is
/// too old to record the coverage, and the events it newly staged, which stay
/// staged either way.
fn stage(
    turn: &WorkerTurn<'_>,
    key: &UnitKey,
    deliveries: &[TransportDelivery],
    fetched_bytes: u64,
    covered: Option<RecoveryCoverageRange>,
    mark: RecoveryCoverageMark,
) -> StorageResult<(Option<u64>, u64)> {
    let staged = turn.app.stage_recovery_slice(
        &RecoveryStagedSlice {
            route: &key.route,
            relay: &key.relay,
            events: deliveries,
            fetched_bytes,
            covered: covered.as_slice(),
            proof: RecoveryCoverageProof::SweepSlice,
            mark,
        },
        turn.now,
    )?;
    let events = staged.staged as u64;
    if covered.is_none() {
        return Ok((Some(0), events));
    }
    if !staged.covered {
        return Ok((None, events));
    }
    Ok((Some(staged.newly_covered_seconds), events))
}

/// Run the quantum: each planned range in turn, until one does not finish,
/// the deadline comes, or an explicit-pass remaining `budget` is spent.
pub(super) async fn run<H: RunnerHost>(
    host: &H,
    plan: &SweepPlan,
    deadline: Instant,
    cancel: &CancellationToken,
    policy: &RecoveryRunnerPolicy,
    budget: Option<(u64, u64)>,
) -> QuantumReport {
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
        asked: plan.delta,
        delta: plan.delta,
        observed_cap: plan.observed_cap,
        stop: None,
    };
    if budget.is_some_and(|(max_events, max_bytes)| max_events == 0 || max_bytes == 0) {
        report.end = SweepEnd::Cancelled;
        return report;
    }
    let Some(relay) = host.sweep_relay(&plan.key.relay, plan.caps, policy.request_timeout) else {
        report.end = SweepEnd::Unreachable(UnreachableKind::Disconnected);
        return report;
    };
    let sweep_cancel = cancel.child_token();
    let meter = Meter {
        budget: budget.map(|(max_events, max_bytes)| BudgetStop {
            max_events,
            max_bytes,
            cancel: sweep_cancel.clone(),
            unproven: Mutex::new(None),
        }),
        ..Meter::default()
    };
    let relay = Metered {
        relay: &*relay,
        meter: &meter,
    };
    let route = plan.route;
    let mut sink = StageSink {
        host,
        plan,
        meter: &meter,
        newly_covered_seconds: 0,
        staged_events: 0,
        staged_bytes: 0,
        stop: None,
    };
    for range in &plan.ranges {
        report.asked = plan.delta.min(range.until - range.since + 1);
        let store = PlannedCursor(Mutex::new(SweepCursor {
            next_since: range.since,
            delta: report.delta,
            observed_cap: report.observed_cap,
        }));
        let swept = run_sweep(
            SweepRequest {
                route,
                range: *range,
                deadline: Some(deadline),
                policy: policy.sweep,
            },
            &relay,
            &mut sink,
            &store,
            &sweep_cancel,
        )
        .await;
        report.requests = report.requests.saturating_add(swept.stats.requests);
        report.answers = report.answers.saturating_add(swept.stats.answers);
        report.partial = swept.stats.partial_replies > 0;
        for slice in &swept.covered {
            report.proved_seconds = report
                .proved_seconds
                .saturating_add(slice.until - slice.since + 1);
            report.proved_events = report.proved_events.saturating_add(u64::from(slice.events));
        }
        let cursor = store.get();
        report.delta = cursor.delta;
        report.observed_cap = cursor.observed_cap;
        report.end = swept.end;
        if swept.end != SweepEnd::Finished {
            break;
        }
    }
    // A cut request dropped rather than interrupted (its relay cannot end
    // it, or did not within the grace) never reached `read`: what its relay
    // already counted (a second's completed chunks) is still there.
    meter
        .bytes
        .fetch_add(relay.relay.take_fetched_bytes(), Ordering::Relaxed);
    meter
        .events
        .fetch_add(relay.relay.take_fetched_events(), Ordering::Relaxed);
    if let Some((range, events)) = meter.budget.as_ref().and_then(|budget| {
        budget
            .unproven
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }) {
        let events = wanted_events(route, range, events);
        if !events.is_empty() && sink.admit_partial(range, events).await.is_err() {
            report.end = SweepEnd::SinkFailed;
        }
    }
    report.newly_covered_seconds = sink.newly_covered_seconds;
    report.events_fetched = meter.events.load(Ordering::Relaxed);
    report.events_staged = sink.staged_events;
    report.stop = sink.stop;
    let staged_bytes = sink.staged_bytes;
    report.rate_limited = meter.rate_limited.into_inner();
    if !plan.best_effort {
        report.unstaged_bytes = meter.bytes.into_inner();
        report.fetched_bytes = staged_bytes.saturating_add(report.unstaged_bytes);
    }
    report
}

/// Per-route staging payload produced by a batched quiet sweep that was proven,
/// or ran out of time while its events were still arriving.
pub(super) struct BatchRouteStage {
    /// The batch's REQs that named this route, and how many were answered: not
    /// one that the quantum's end cut.
    pub(super) requests: u32,
    pub(super) answers: u32,
    /// Routed deliveries strictly matching this route's `#h` tag and proven
    /// subranges; `None` when a valid event of the first window routed nowhere
    /// yet (`Unrouted`).
    pub(super) deliveries: Option<Vec<TransportDelivery>>,
    /// What the replies proved for this route: nothing for a partial one.
    pub(super) covered: Vec<RecoveryCoverageRange>,
    /// Settlement end for this route: [`SweepEnd::SinkFailed`] when an event
    /// routed nowhere yet, [`SweepEnd::PartialReply`] or what cut it when the
    /// batch's first reply was partial, else [`SweepEnd::Finished`].
    pub(super) end: SweepEnd,
    /// How the last relay call naming this route ended, for the fetch audit.
    pub(super) audit_end: RecoveryRunnerFetchEnd,
    /// Local stop reason when a reply could not be routed (`SinkStop::Unrouted`).
    pub(super) stop: Option<SinkStop>,
    /// The last reply over a window this route owed was a partial one.
    pub(super) partial: bool,
    /// Share of the batch's fetched wire bytes attributed to this route from
    /// its demultiplexed events. Shares sum to the batch total, less what a
    /// request after the first read without an event: only the account pays.
    pub(super) fetched_bytes: u64,
    /// Those of `fetched_bytes` that a request after the first brought without
    /// covering anything. They do not make this route a slow one.
    pub(super) uncovered_bytes: u64,
    pub(super) proved_seconds: u64,
    pub(super) proved_events: u64,
    pub(super) events_fetched: u64,
    pub(super) delta: u64,
    pub(super) observed_cap: Option<u32>,
}

/// One route of a batch, ready to settle.
pub(super) enum BatchRoute {
    /// A sweep's payload, still to be staged.
    Stage(BatchRouteStage),
    /// A comparison staged as it went: its report and its late findings.
    Staged(QuantumReport, u64),
}

impl BatchRoute {
    /// The share of the batch's bytes its settlement charges the route.
    pub(super) fn uncharged_bytes(&self) -> u64 {
        match self {
            Self::Stage(stage) => stage.fetched_bytes,
            Self::Staged(..) => 0,
        }
    }

    /// Full attributed wire bytes fetched for this route, including any bytes
    /// from a later uncovered/capped sweep window omitted from
    /// `report.fetched_bytes` for pacing. Used for explicit-pass budget
    /// debiting.
    pub(super) fn attributed_fetched_bytes(&self, report: &QuantumReport) -> u64 {
        match self {
            Self::Stage(stage) => stage.fetched_bytes,
            Self::Staged(..) => report.fetched_bytes,
        }
    }

    pub(super) fn late_findings(&self) -> u64 {
        match self {
            Self::Stage(_) => 0,
            Self::Staged(_, late) => *late,
        }
    }

    /// How the last relay call naming this route ended, for the fetch audit.
    pub(super) fn audit_end(
        &self,
        report_end: SweepEnd,
        compared: Option<CompareEnd>,
    ) -> RecoveryRunnerFetchEnd {
        if report_end == SweepEnd::SinkFailed {
            return RecoveryRunnerFetchEnd::SinkFailed;
        }
        match self {
            Self::Stage(stage) => stage.audit_end,
            Self::Staged(..) => match compared {
                Some(call)
                    if report_end == SweepEnd::Cancelled && call != CompareEnd::SinkFailed =>
                {
                    audit::compare_end(call)
                }
                _ => audit::sweep_end(report_end),
            },
        }
    }

    /// Its report when it could not be settled.
    pub(super) fn failed(&self) -> QuantumReport {
        let report = match self {
            Self::Stage(stage) => stage.report(stage.delta),
            Self::Staged(report, _) => *report,
        };
        QuantumReport {
            end: SweepEnd::SinkFailed,
            stop: Some(SinkStop::Local),
            ..report
        }
    }
}

impl BatchRouteStage {
    /// The route's report before anything is staged, for a unit that had stored
    /// the width `asked`.
    fn report(&self, asked: u64) -> QuantumReport {
        QuantumReport {
            end: self.end,
            requests: self.requests,
            answers: self.answers,
            partial: self.partial,
            rate_limited: false,
            unstaged_bytes: 0,
            fetched_bytes: self.fetched_bytes.saturating_sub(self.uncovered_bytes),
            newly_covered_seconds: 0,
            proved_seconds: self.proved_seconds,
            proved_events: self.proved_events,
            events_fetched: self.events_fetched,
            events_staged: 0,
            // A batch whose first reply was a partial one for a single second gets
            // here only when it was preempted, which counts against no route.
            asked,
            delta: self.delta,
            observed_cap: self.observed_cap,
            stop: self.stop,
        }
    }
}

/// Split `total_bytes` across batched routes proportionally to their
/// demultiplexed event-byte `weights` while preserving the exact single total
/// (`shares.iter().sum() == total_bytes`). Routes with zero matched events get
/// zero bytes whenever at least one peer contributed events.
pub(super) fn allocate_batch_bytes(total_bytes: u64, weights: &[u64]) -> Vec<u64> {
    if weights.is_empty() {
        return Vec::new();
    }
    if total_bytes == 0 {
        return vec![0; weights.len()];
    }
    let total_weight: u128 = weights.iter().map(|&w| u128::from(w)).sum();
    if total_weight == 0 {
        let count = weights.len() as u64;
        let base = total_bytes / count;
        let rem = (total_bytes % count) as usize;
        return (0..weights.len())
            .map(|idx| base + u64::from(idx < rem))
            .collect();
    }
    let mut shares: Vec<u64> = weights
        .iter()
        .map(|&w| ((u128::from(total_bytes) * u128::from(w)) / total_weight) as u64)
        .collect();
    let assigned: u64 = shares.iter().copied().sum();
    let remainder = total_bytes.saturating_sub(assigned);
    if remainder > 0
        && let Some((max_idx, _)) = weights
            .iter()
            .enumerate()
            .max_by(|(li, lw), (ri, rw)| lw.cmp(rw).then_with(|| ri.cmp(li)))
    {
        shares[max_idx] = shares[max_idx].saturating_add(remainder);
    }
    shares
}

/// How a failed or saturated batched REQ should suppress future multi-`#h`
/// batching during `BATCH_SATURATION_COOLDOWN_SECS`.
pub(super) enum BatchSuppression {
    None,
    /// Relay rejected multi-`#h` filtering (for example, a non-rate-limit
    /// `CLOSED`); suppress batching for the entire relay.
    Relay,
    /// Batched reply saturated or truncated; suppress batching only for the
    /// listed route units (the contributors that filled the cap, or all batch
    /// members when no route matched a returned event) so quiet groups on the
    /// same relay keep batching. Because capped replies are newest-first, each
    /// saturation suppresses at least one busy contributor, bounding repeated
    /// capped batches across `K` busy routes to at most `K`.
    Units(Vec<UnitKey>),
    /// The relay would not compare several groups at once, or did not answer;
    /// compare one at a time there. Batched sweeps go on.
    Comparisons,
}

/// Outcome of attempting one multi-`#h` quiet sweep REQ for a batch of group
/// routes on the same relay.
pub(super) enum BatchExecution {
    /// The first batched REQ proved completeness (`received < cap`, `!more`) or
    /// was partial, and those after it added what they could. `batch_bytes` is
    /// the exact wire-byte total for the batch (the sum of per-route
    /// `fetched_bytes` shares, plus any bytes a later REQ read without an
    /// event). `suppression` is what a later REQ showed.
    Proven {
        batch_bytes: u64,
        routes: Vec<BatchRouteStage>,
        suppression: BatchSuppression,
        /// Remaining rate-limit wait on the relay when a later rate-limited
        /// reply happened too close to the deadline or cancellation to finish
        /// sleeping inside the quantum.
        relay_wait_until: Option<Instant>,
    },
    /// The first batched REQ was capped/saturated, closed, or unsupported: ZERO
    /// seconds were certified. Fall back cleanly to per-route sweep on primary
    /// and refund peers as `Unanswered`.
    ///
    /// `route_bytes` carries the per-route attributed shares of `batch_bytes`
    /// when a capped/saturated reply returned events (empty when no events were
    /// returned or the relay closed/skipped batching). `primary_batch_bytes` is
    /// the primary route's attributed share for low-yield classification and
    /// audit reporting.
    FallbackToPrimary {
        batch_bytes: u64,
        primary_batch_bytes: u64,
        route_bytes: Vec<(TransportReconciliationRoute, u64)>,
        batch_requests: u32,
        batch_answers: u32,
        batch_events: u64,
        rate_limited: bool,
        observed_cap: Option<u32>,
        suppression: BatchSuppression,
    },
    /// The relay failed to answer the first REQ (unreachable, busy, cancelled, or deadline):
    /// settle primary with this end (charging `batch_bytes` once to the account
    /// budget without blaming primary's route quota) and refund peers as
    /// `Unanswered`.
    RelayFailed {
        end: SweepEnd,
        batch_bytes: u64,
        batch_requests: u32,
        rate_limited: bool,
    },
}

impl BatchExecution {
    fn fallback_without_answer(
        batch_bytes: u64,
        batch_requests: u32,
        suppression: BatchSuppression,
    ) -> Self {
        Self::FallbackToPrimary {
            batch_bytes,
            primary_batch_bytes: 0,
            route_bytes: Vec::new(),
            batch_requests,
            batch_answers: 0,
            batch_events: 0,
            rate_limited: false,
            observed_cap: None,
            suppression,
        }
    }
}

/// What one REQ of a batched sweep came to.
enum BatchReply {
    /// `proven` when no event of the window can be missing.
    Answered {
        events: Vec<Event>,
        received: u32,
        more: bool,
        proven: bool,
    },
    /// `cut` is what ended the request, when its partial reply is kept all the
    /// same.
    Partial {
        events: Vec<Event>,
        cut: Option<SweepEnd>,
    },
    /// The relay handle cannot batch: nothing was sent.
    Unsupported,
    Closed(ClosedReason),
    Failed {
        end: SweepEnd,
        rate_limited: bool,
    },
}

/// Ask for `ids` over `window` in one REQ, cut by `deadline` and `cancel`.
async fn ask_batch(
    metered: &Metered<'_>,
    ids: Vec<[u8; 32]>,
    window: SweepRange,
    limit: u32,
    observed_cap: Option<u32>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> BatchReply {
    let mut cut = None;
    let outcome = {
        let request = metered.fetch_group_batch_slice(GroupBatchSliceQuery {
            nostr_group_ids: ids,
            since: window.since,
            until: window.until,
            limit: Some(limit),
        });
        tokio::pin!(request);
        let outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(SweepEnd::Cancelled),
            () = tokio::time::sleep_until(deadline) => Err(SweepEnd::DeadlineReached),
            reply = &mut request => Ok(reply),
        };
        // As in a sweep, a cut request's reply is used only when it is partial.
        match outcome {
            Err(end) if metered.interrupt() => {
                match tokio::time::timeout(INTERRUPT_GRACE, request).await {
                    Ok(reply @ Some(SliceReply::Partial(_))) => {
                        cut = Some(end);
                        Ok(reply)
                    }
                    _ => Err(end),
                }
            }
            outcome => outcome,
        }
    };
    let meter = metered.meter;
    meter
        .bytes
        .fetch_add(metered.relay.take_fetched_bytes(), Ordering::Relaxed);
    let failed = |end| BatchReply::Failed {
        end,
        rate_limited: meter.rate_limited.load(Ordering::Relaxed),
    };
    match outcome {
        Err(end) => failed(end),
        Ok(None) => BatchReply::Unsupported,
        Ok(Some(SliceReply::Unreachable(kind))) => failed(SweepEnd::Unreachable(kind)),
        Ok(Some(SliceReply::Busy)) => failed(SweepEnd::LocalBusy),
        Ok(Some(SliceReply::Closed(reason))) if is_rate_limit(&reason) => {
            failed(SweepEnd::RateLimited)
        }
        Ok(Some(SliceReply::Closed(reason))) => BatchReply::Closed(reason),
        Ok(Some(SliceReply::Answered {
            events,
            received,
            more,
        })) => {
            let received = u32::try_from(received.max(events.len())).unwrap_or(u32::MAX);
            let proven = slice_count_proof(metered.caps(), observed_cap, received, more).is_some();
            BatchReply::Answered {
                events,
                received,
                more,
                proven,
            }
        }
        Ok(Some(SliceReply::Partial(events))) => BatchReply::Partial { events, cut },
    }
}

/// One route's part of a batched sweep, over the batch's REQs so far.
struct BatchMember {
    id: [u8; 32],
    /// Owed and not proven yet, oldest first.
    remaining: Vec<RecoveryCoverageRange>,
    covered: Vec<RecoveryCoverageRange>,
    /// As [`BatchRouteStage::deliveries`].
    deliveries: Option<Vec<TransportDelivery>>,
    /// Its `#h`-matched events in every reply before clipping to owed
    /// subranges, for the fetch audit.
    events_fetched: u64,
    /// Retained events held in `deliveries` for staging, for page budgeting.
    kept_events: u64,
    /// As [`BatchRouteStage::fetched_bytes`] and [`BatchRouteStage::uncovered_bytes`].
    fetched_bytes: u64,
    uncovered_bytes: u64,
    proved_events: u64,
    delta: u64,
    observed_cap: Option<u32>,
    requests: u32,
    answers: u32,
    /// As [`BatchRouteStage::end`], [`BatchRouteStage::audit_end`],
    /// [`BatchRouteStage::stop`], and [`BatchRouteStage::partial`].
    end: SweepEnd,
    audit_end: RecoveryRunnerFetchEnd,
    stop: Option<SinkStop>,
    partial: bool,
}

impl BatchMember {
    fn owes_in(&self, window: SweepRange) -> bool {
        self.remaining
            .iter()
            .any(|range| range.since_seconds <= window.until && range.until_seconds >= window.since)
    }

    /// Take this route's events of a reply over `window`: those in seconds it
    /// owes. A `proven` reply covers these seconds. `false` when an event of a
    /// later window routed nowhere yet: that window stays owed, and what came
    /// before it stands.
    async fn take<H: RunnerHost>(
        &mut self,
        host: &H,
        relay: &str,
        window: SweepRange,
        events: &[Event],
        proven: bool,
        first: bool,
    ) -> bool {
        let asked: Vec<RecoveryCoverageRange> = self
            .remaining
            .iter()
            .filter_map(|range| {
                let since_seconds = range.since_seconds.max(window.since);
                let until_seconds = range.until_seconds.min(window.until);
                (since_seconds <= until_seconds).then_some(RecoveryCoverageRange {
                    since_seconds,
                    until_seconds,
                })
            })
            .collect();
        let wanted = BTreeSet::from([self.id]);
        let mut fetched_count = 0u64;
        let mut matched: Vec<Event> = Vec::new();
        for event in events {
            if matching_group_h_tags(event, &wanted).is_empty() {
                continue;
            }
            fetched_count = fetched_count.saturating_add(1);
            let at = event.created_at.as_secs();
            if asked
                .iter()
                .any(|range| at >= range.since_seconds && at <= range.until_seconds)
            {
                matched.push(event.clone());
            }
        }
        self.events_fetched = self.events_fetched.saturating_add(fetched_count);
        matched.sort_by_key(|event| (event.created_at, event.id));
        matched.dedup_by_key(|event| event.id);
        let count = matched.len() as u64;
        match route_events(host, relay, matched).await {
            Some(routed) => {
                if let Some(deliveries) = &mut self.deliveries {
                    deliveries.extend(routed);
                    self.kept_events = self.kept_events.saturating_add(count);
                }
            }
            // It stages nothing any more, so it is not asked for again.
            None if first => {
                self.deliveries = None;
                self.stop = Some(SinkStop::Unrouted);
                self.end = SweepEnd::SinkFailed;
                self.audit_end = RecoveryRunnerFetchEnd::SinkFailed;
                self.remaining.clear();
                return true;
            }
            None => {
                self.stop = Some(SinkStop::Unrouted);
                self.end = SweepEnd::SinkFailed;
                self.audit_end = RecoveryRunnerFetchEnd::SinkFailed;
                return false;
            }
        }
        if proven {
            self.proved_events += count;
            self.remaining = std::mem::take(&mut self.remaining)
                .into_iter()
                .flat_map(|range| {
                    let before = RecoveryCoverageRange {
                        until_seconds: range.until_seconds.min(window.since.saturating_sub(1)),
                        ..range
                    };
                    let after = RecoveryCoverageRange {
                        since_seconds: range.since_seconds.max(window.until.saturating_add(1)),
                        ..range
                    };
                    [
                        (range.since_seconds < window.since).then_some(before),
                        (range.until_seconds > window.until).then_some(after),
                    ]
                })
                .flatten()
                .collect();
            for range in asked {
                match self.covered.last_mut() {
                    Some(last) if last.until_seconds.saturating_add(1) == range.since_seconds => {
                        last.until_seconds = range.until_seconds;
                    }
                    _ => self.covered.push(range),
                }
            }
        }
        true
    }
}

/// The next window of a batched sweep, given each owing route's oldest range
/// and slice width: from the oldest second on, as wide as the narrowest route
/// in the window takes, and no further than the routes in it owe.
pub(super) fn next_batch_window(heads: &[(RecoveryCoverageRange, u64)]) -> Option<SweepRange> {
    let mut sorted: Vec<(RecoveryCoverageRange, u64)> = heads
        .iter()
        .map(|&(range, delta)| (range, delta.max(1)))
        .collect();
    sorted.sort_unstable_by_key(|&(range, delta)| (range.since_seconds, delta));
    let &(first, width) = sorted.first()?;
    let since = first.since_seconds;
    let mut end = since.saturating_add(width - 1);
    let mut owed = first.until_seconds;
    for &(range, delta) in &sorted[1..] {
        if range.since_seconds > end {
            break;
        }
        let cand_end = since.saturating_add(delta - 1);
        if range.since_seconds > cand_end {
            end = end.min(range.since_seconds - 1);
            break;
        }
        end = end.min(cand_end);
        owed = owed.max(range.until_seconds);
    }
    Some(SweepRange {
        since,
        until: owed.min(end),
    })
}

/// Split one reply's `reply_bytes` across the `asked` routes proportionally to
/// their `#h`-matched `events` (before filtering to owed subranges), or evenly
/// across `asked` when no event matched any of them.
fn reply_route_shares(
    members: &[BatchMember],
    asked: &[usize],
    events: &[Event],
    reply_bytes: u64,
) -> Vec<u64> {
    if reply_bytes == 0 {
        return vec![0; asked.len()];
    }
    let wanted: BTreeSet<[u8; 32]> = asked.iter().map(|&index| members[index].id).collect();
    let mut weights = vec![0u64; asked.len()];
    for event in events {
        let matching = matching_group_h_tags(event, &wanted);
        if !matching.is_empty() {
            let bytes = event_bytes(std::slice::from_ref(event));
            for (pos, &index) in asked.iter().enumerate() {
                if matching.contains(&members[index].id) {
                    weights[pos] = weights[pos].saturating_add(bytes);
                }
            }
        }
    }
    allocate_batch_bytes(reply_bytes, &weights)
}

/// Routes that a reply over one window was too much for: those whose events
/// filled it, or all of them when none matched.
fn overfull_units(
    entries: &[BegunBatchEntry],
    members: &[BatchMember],
    asked: &[usize],
    events: &[Event],
) -> Vec<UnitKey> {
    let wanted: BTreeSet<[u8; 32]> = asked.iter().map(|&index| members[index].id).collect();
    let filled: BTreeSet<[u8; 32]> = events
        .iter()
        .flat_map(|event| matching_group_h_tags(event, &wanted))
        .collect();
    asked
        .iter()
        .filter(|&&index| filled.is_empty() || filled.contains(&members[index].id))
        .map(|&index| entries[index].plan.key.clone())
        .collect()
}

/// Run one multi-`#h` quiet sweep across `entries` (`len >= 2`, all group
/// routes on the same relay), starting with `[query_since, query_until]`.
///
/// Goes on to the routes' next owed window while replies are proven, small and
/// quick, so an old empty gap does not make their recent messages wait for
/// another round (mdk#5119). It keeps at most about two pages of events before
/// the caller settles them. Only the first REQ can fail the batch: a later one
/// ends it and takes nothing back.
///
/// Never certifies any second unless `slice_count_proof` proves completeness.
/// Strictly demuxes returned events by `kind == 445` and matching `#h` tag.
pub(super) async fn run_batch<H: RunnerHost>(
    host: &H,
    entries: &[BegunBatchEntry],
    query_since: u64,
    query_until: u64,
    deadline: Instant,
    cancel: &CancellationToken,
    policy: &RecoveryRunnerPolicy,
) -> BatchExecution {
    debug_assert!(entries.len() >= 2);
    let primary = &entries[0].plan;
    let Some(relay) = host.sweep_relay(&primary.key.relay, primary.caps, policy.request_timeout)
    else {
        return BatchExecution::RelayFailed {
            end: SweepEnd::Unreachable(UnreachableKind::Disconnected),
            batch_bytes: 0,
            batch_requests: 0,
            rate_limited: false,
        };
    };
    let meter = Meter::default();
    let metered = Metered {
        relay: &*relay,
        meter: &meter,
    };
    if !metered.supports_group_batch_slice() {
        return BatchExecution::fallback_without_answer(0, 0, BatchSuppression::None);
    }

    let caps = metered.caps();
    let batch_observed_cap = entries
        .iter()
        .filter_map(|entry| entry.plan.observed_cap)
        .max();
    let limit = caps.max_limit.unwrap_or(policy.sweep.unknown_cap_limit);
    let cap_for_growth = caps.max_limit.or(batch_observed_cap).unwrap_or(0);
    let mut members = Vec::with_capacity(entries.len());
    for entry in entries {
        let SweepRoute::Group { nostr_group_id } = entry.plan.route else {
            return BatchExecution::fallback_without_answer(0, 0, BatchSuppression::None);
        };
        members.push(BatchMember {
            id: nostr_group_id,
            remaining: entry
                .plan
                .ranges
                .iter()
                .map(|range| RecoveryCoverageRange {
                    since_seconds: range.since,
                    until_seconds: range.until,
                })
                .collect(),
            covered: Vec::new(),
            deliveries: Some(Vec::new()),
            events_fetched: 0,
            kept_events: 0,
            fetched_bytes: 0,
            uncovered_bytes: 0,
            proved_events: 0,
            delta: entry.plan.delta,
            observed_cap: entry.plan.observed_cap,
            requests: 0,
            answers: 0,
            end: SweepEnd::Finished,
            audit_end: RecoveryRunnerFetchEnd::Finished,
            stop: None,
            partial: false,
        });
    }

    let mut window = SweepRange {
        since: query_since,
        until: query_until,
    };
    let mut suppression = BatchSuppression::None;
    let mut relay_wait_until: Option<Instant> = None;
    let mut first = true;
    loop {
        let asked: Vec<usize> = (0..members.len())
            .filter(|&index| first || members[index].owes_in(window))
            .collect();
        if asked.is_empty() {
            break;
        }
        let started = Instant::now();
        let batch_bytes = || meter.bytes.load(Ordering::Relaxed);
        let read_before = batch_bytes();
        let reply = ask_batch(
            &metered,
            asked.iter().map(|&index| members[index].id).collect(),
            window,
            limit,
            batch_observed_cap,
            deadline,
            cancel,
        )
        .await;
        let reply_bytes = batch_bytes() - read_before;
        if !matches!(reply, BatchReply::Unsupported) {
            for &index in &asked {
                members[index].requests += 1;
            }
        }
        let (events, received, proven, cut) = match reply {
            BatchReply::Answered {
                events,
                received,
                proven: true,
                ..
            } => (events, received, true, None),
            // One second cannot narrow: it says which routes are too much for a
            // batch. A preempted one says nothing, so what came is kept and
            // they stay in it.
            BatchReply::Partial { events, cut }
                if !first || window.since < window.until || cut == Some(SweepEnd::Cancelled) =>
            {
                (events, 0, false, cut)
            }
            // Capped / truncated / saturated / unproven: NEVER certify any second.
            reply @ (BatchReply::Answered { .. } | BatchReply::Partial { .. }) => {
                let (events, answered, learned_cap) = match reply {
                    BatchReply::Answered {
                        events,
                        received,
                        more,
                        ..
                    } => {
                        let unknown = !more && caps.max_limit.is_none();
                        (events, true, unknown.then_some(received))
                    }
                    BatchReply::Partial { events, .. } => (events, false, None),
                    _ => unreachable!("matched above"),
                };
                let units = overfull_units(entries, &members, &asked, &events);
                let shares = if first || !events.is_empty() {
                    reply_route_shares(&members, &asked, &events, reply_bytes)
                } else {
                    vec![0; asked.len()]
                };
                for (&index, share) in asked.iter().zip(shares) {
                    let member = &mut members[index];
                    member.answers += u32::from(answered);
                    let wanted = BTreeSet::from([member.id]);
                    member.events_fetched = member.events_fetched.saturating_add(
                        events
                            .iter()
                            .filter(|event| !matching_group_h_tags(event, &wanted).is_empty())
                            .count() as u64,
                    );
                    member.fetched_bytes = member.fetched_bytes.saturating_add(share);
                    if !first {
                        member.uncovered_bytes = member.uncovered_bytes.saturating_add(share);
                        member.observed_cap = member.observed_cap.max(learned_cap);
                        member.audit_end = if window.since == window.until {
                            RecoveryRunnerFetchEnd::SaturatedSecond
                        } else {
                            RecoveryRunnerFetchEnd::SaturatedWindow
                        };
                    }
                }
                if !first {
                    suppression = BatchSuppression::Units(units);
                    break;
                }
                let batch_bytes = batch_bytes();
                let shares: Vec<u64> = members.iter().map(|m| m.fetched_bytes).collect();
                return BatchExecution::FallbackToPrimary {
                    batch_bytes,
                    primary_batch_bytes: shares.first().copied().unwrap_or(0),
                    route_bytes: entries
                        .iter()
                        .zip(shares)
                        .filter(|(_, bytes)| *bytes > 0)
                        .map(|(entry, bytes)| (entry.plan.key.route.clone(), bytes))
                        .collect(),
                    batch_requests: 1,
                    // Partial, it leaves the primary little time: only an answer
                    // of its own may count against it.
                    batch_answers: u32::from(answered),
                    batch_events: meter.events.into_inner(),
                    rate_limited: meter.rate_limited.into_inner(),
                    observed_cap: learned_cap,
                    suppression: BatchSuppression::Units(units),
                };
            }
            BatchReply::Unsupported if first => {
                return BatchExecution::fallback_without_answer(
                    batch_bytes(),
                    0,
                    BatchSuppression::None,
                );
            }
            BatchReply::Closed(_) if first => {
                return BatchExecution::fallback_without_answer(
                    batch_bytes(),
                    1,
                    BatchSuppression::Relay,
                );
            }
            BatchReply::Failed { end, rate_limited } if first => {
                return BatchExecution::RelayFailed {
                    end,
                    batch_bytes: batch_bytes(),
                    batch_requests: 1,
                    rate_limited,
                };
            }
            BatchReply::Unsupported => break,
            BatchReply::Closed(reason) => {
                for &index in &asked {
                    members[index].audit_end = RecoveryRunnerFetchEnd::Refused;
                }
                if asked.len() >= 2 && reason.0 != Some(TransportEndpointRejectionCategory::Blocked)
                {
                    suppression = BatchSuppression::Relay;
                }
                break;
            }
            BatchReply::Failed { end, .. } => {
                let audit_end =
                    if matches!(end, SweepEnd::Unreachable(_)) && host.transport_stopping() {
                        SweepEnd::Cancelled
                    } else {
                        end
                    };
                for &index in &asked {
                    members[index].audit_end = audit::sweep_end(audit_end);
                }
                // Settling earlier progress clears the relay's cooldown, so
                // wait out the configured backoff within the quantum cap and
                // carry any remaining wait across settlement.
                if end == SweepEnd::RateLimited {
                    let until = Instant::now() + policy.sweep.rate_limit_backoff;
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => {}
                        () = tokio::time::sleep_until(until.min(deadline)) => {}
                    }
                    if until > Instant::now() {
                        relay_wait_until = Some(until);
                    }
                }
                break;
            }
        };

        let quick = started.elapsed() < policy.sweep.slow_answer;
        let small = u64::from(received) * u64::from(policy.sweep.grow_below.max(1))
            < u64::from(cap_for_growth);
        let grows = received == 0 || (quick && small);
        if !proven && window.since == window.until && cut != Some(SweepEnd::Cancelled) {
            suppression =
                BatchSuppression::Units(overfull_units(entries, &members, &asked, &events));
        }
        // A reply that ran out of time while its events were still arriving
        // proves nothing: every route keeps its own events of it and asks for a
        // narrower window next time.
        let shares = if first || !events.is_empty() {
            reply_route_shares(&members, &asked, &events, reply_bytes)
        } else {
            vec![0; asked.len()]
        };
        let narrowed = (!proven).then(|| narrowed_width(window, &events));
        let mut routed = true;
        for (&index, share) in asked.iter().zip(shares) {
            let member = &mut members[index];
            // One that the quantum's end cut is no answer.
            member.answers += u32::from(cut.is_none());
            member.partial = !proven;
            member.fetched_bytes = member.fetched_bytes.saturating_add(share);
            let member_routed = member
                .take(host, &primary.key.relay, window, &events, proven, first)
                .await;
            if !first && (!proven || !member_routed) {
                member.uncovered_bytes = member.uncovered_bytes.saturating_add(share);
            }
            routed &= member_routed;
            if let Some(narrowed) = narrowed {
                member.delta = narrowed.min(member.delta);
                if member.stop.is_none() {
                    let partial_end = cut.unwrap_or(SweepEnd::PartialReply);
                    member.audit_end = audit::sweep_end(partial_end);
                    if first {
                        member.end = partial_end;
                    }
                }
            } else if grows && member.stop.is_none() {
                member.delta = member
                    .delta
                    .saturating_mul(2)
                    .min(policy.sweep.max_delta.max(1))
                    .max(member.delta);
            }
        }

        let kept: u64 = members.iter().map(|member| member.kept_events).sum();
        if !proven || !routed || !grows || !quick || kept >= u64::from(limit) {
            break;
        }
        let heads: Vec<_> = members
            .iter()
            .filter_map(|member| Some((*member.remaining.first()?, member.delta)))
            .collect();
        let Some(next) = next_batch_window(&heads) else {
            break;
        };
        window = next;
        first = false;
        // Stop before sending the next request if the lane was cancelled or
        // the inter-request delay would reach the quantum deadline, keeping
        // each route's completed `audit_end` from the proven reply above.
        let next_request_at = started + policy.sweep.min_request_interval;
        if cancel.is_cancelled() || next_request_at >= deadline {
            break;
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = tokio::time::sleep_until(deadline) => break,
            () = tokio::time::sleep_until(next_request_at) => {}
        }
    }

    let batch_bytes = meter.bytes.into_inner();
    let mut routes = Vec::with_capacity(entries.len());
    for member in members {
        routes.push(BatchRouteStage {
            requests: member.requests,
            answers: member.answers,
            fetched_bytes: member.fetched_bytes,
            proved_seconds: member
                .covered
                .iter()
                .map(|range| range.until_seconds - range.since_seconds + 1)
                .fold(0u64, u64::saturating_add),
            covered: member.covered,
            proved_events: member.proved_events,
            uncovered_bytes: member.uncovered_bytes,
            events_fetched: member.events_fetched,
            deliveries: member.deliveries,
            delta: member.delta,
            observed_cap: member.observed_cap,
            end: member.end,
            audit_end: member.audit_end,
            stop: member.stop,
            partial: member.partial,
        });
    }

    BatchExecution::Proven {
        batch_bytes,
        routes,
        suppression,
        relay_wait_until,
    }
}

/// Extract distinct 32-byte `#h` tag values from a kind-445 event that belong
/// to `wanted`. Events of other kinds or without matching `#h` tags yield none.
pub(super) fn matching_group_h_tags(event: &Event, wanted: &BTreeSet<[u8; 32]>) -> Vec<[u8; 32]> {
    if event.kind != Kind::from(445) {
        return Vec::new();
    }
    let mut matched = Vec::new();
    for tag in event.tags.iter() {
        let parts = tag.as_slice();
        if parts.len() >= 2
            && parts[0] == "h"
            && let Ok(bytes) = hex::decode(&parts[1])
            && let Ok(id) = <[u8; 32]>::try_from(bytes.as_slice())
            && wanted.contains(&id)
            && !matched.contains(&id)
        {
            matched.push(id);
        }
    }
    matched
}

/// Settle one route of a batch, staging what a sweep brought it first.
pub(super) fn settle_batch_route(
    turn: &WorkerTurn<'_>,
    plan: &SweepPlan,
    route: &BatchRoute,
    bytes_already_charged: bool,
    policy: &RecoveryRunnerPolicy,
) -> StorageResult<(
    QuantumReport,
    RecoveryUnitOutcome,
    Option<RecoveryUnit>,
    SettlementEscalation,
)> {
    match route {
        BatchRoute::Stage(stage) => {
            stage_and_settle_batch_route(turn, plan, stage, bytes_already_charged, policy)
        }
        BatchRoute::Staged(report, _) => settle(turn, plan, report, policy)
            .map(|(outcome, unit, escalation)| (*report, outcome, unit, escalation)),
    }
}

/// Atomically stage and settle one route from a proven batched quiet sweep
/// inside `SqliteAppStorage::with_transaction`.
///
/// When `bytes_already_charged` is `true`, the caller has already charged the
/// batch's wire total and per-route shares via
/// `SqliteAppStorage::charge_recovery_batch_bytes`, so `stage_recovery_slice`
/// receives `fetched_bytes = 0` while `report.fetched_bytes` still carries this
/// route's share for low-yield pacing, without its `uncovered_bytes`.
pub(super) fn stage_and_settle_batch_route(
    turn: &WorkerTurn<'_>,
    plan: &SweepPlan,
    staged_input: &BatchRouteStage,
    bytes_already_charged: bool,
    policy: &RecoveryRunnerPolicy,
) -> StorageResult<(
    QuantumReport,
    RecoveryUnitOutcome,
    Option<RecoveryUnit>,
    SettlementEscalation,
)> {
    let charge_bytes = if bytes_already_charged {
        0
    } else {
        staged_input.fetched_bytes
    };
    let mut report = staged_input.report(plan.delta);

    let (outcome, unit, escalation) = turn.app.with_transaction(|| {
        match &staged_input.deliveries {
            Some(deliveries) => {
                let staged = turn.app.stage_recovery_slice(
                    &RecoveryStagedSlice {
                        route: &plan.key.route,
                        relay: &plan.key.relay,
                        events: deliveries,
                        fetched_bytes: charge_bytes,
                        covered: &staged_input.covered,
                        proof: RecoveryCoverageProof::SweepSlice,
                        mark: plan.mark,
                    },
                    turn.now,
                )?;
                report.events_staged = staged.staged as u64;
                if !staged_input.covered.is_empty() && !staged.covered {
                    if report.stop.is_none() {
                        report.stop = Some(SinkStop::StaleMark);
                        report.end = SweepEnd::SinkFailed;
                    }
                } else {
                    report.newly_covered_seconds = staged.newly_covered_seconds;
                }
            }
            None => {
                report.stop = Some(SinkStop::Unrouted);
                report.end = SweepEnd::SinkFailed;
                report.unstaged_bytes = charge_bytes;
            }
        }
        settle(turn, plan, &report, policy)
    })?;
    Ok((report, outcome, unit, escalation))
}

/// The outcome table (section 3 of the plan) for one quantum. `rate_limited`
/// says the last reply was a `rate-limited:` CLOSED. `still_owed` says whether
/// the planned ranges still owe anything on this relay; it only matters for a
/// quantum that finished without newly covering anything. `narrowed` says the
/// next quantum asks for less: at most half as many seconds, or only the events
/// this one did not bring.
pub(super) fn classify(
    end: SweepEnd,
    answered: bool,
    rate_limited: bool,
    newly_covered_seconds: u64,
    stop: Option<SinkStop>,
    still_owed: bool,
    narrowed: bool,
) -> RecoveryUnitOutcome {
    use RecoveryUnitOutcome as Outcome;
    let local = match end {
        SweepEnd::SinkFailed => !matches!(stop, Some(SinkStop::StaleMark | SinkStop::WorkerGone)),
        SweepEnd::StoreFailed => true,
        _ => false,
    };
    if local {
        // A failed local write outranks progress, as in the sweep's own
        // classifier. The slices staged before it stay covered.
        return Outcome::LocalFailure;
    }
    if newly_covered_seconds > 0 {
        // A cut or a cancellation after progress included.
        return Outcome::Advanced;
    }
    match end {
        // A stale mark or a gone worker; a store failure is local, above.
        SweepEnd::SinkFailed | SweepEnd::StoreFailed => Outcome::Unanswered,
        // Every slice was proven, but none newly covered: someone else proved
        // them first, or a loss during the fetch took them back (which
        // `settle` reads as unanswered once it sees the mark moved).
        SweepEnd::Finished if still_owed => Outcome::NoProgress,
        SweepEnd::Finished => Outcome::NothingOwed,
        SweepEnd::Cancelled | SweepEnd::LocalBusy => Outcome::Unanswered,
        // The quantum ran out waiting out a rate limit no answer followed:
        // rate limited and never cleared.
        SweepEnd::DeadlineReached if rate_limited => Outcome::RateLimited,
        SweepEnd::DeadlineReached if !answered => Outcome::Unanswered,
        // The relay answered, slower than asked for. Each request for less is a
        // step towards one it can finish, and a sweep of one second has none.
        SweepEnd::DeadlineReached | SweepEnd::PartialReply if narrowed => Outcome::Narrowed,
        SweepEnd::DeadlineReached
        | SweepEnd::PartialReply
        | SweepEnd::SaturatedSecond { .. }
        | SweepEnd::InconclusiveSecond { .. } => Outcome::NoProgress,
        SweepEnd::RateLimited => Outcome::RateLimited,
        SweepEnd::Refused(_) => Outcome::Refused,
        SweepEnd::Unreachable(_) => Outcome::Unreachable,
    }
}

/// Classify a settled group-route debt quantum for durable per-route slow-group
/// pacing (`Inbox` is exempt at the storage layer).
fn classify_route_pacing(
    outcome: RecoveryUnitOutcome,
    report: &QuantumReport,
    policy: &RecoveryRunnerPolicy,
) -> RecoveryRoutePacingUpdate {
    use RecoveryUnitOutcome as Outcome;
    match outcome {
        Outcome::Unreachable
        | Outcome::RateLimited
        | Outcome::Unanswered
        | Outcome::LocalFailure
        | Outcome::Refused => RecoveryRoutePacingUpdate::Unchanged,
        // The connection was slow, not the group.
        Outcome::NoProgress | Outcome::Narrowed if report.partial => {
            RecoveryRoutePacingUpdate::Unchanged
        }
        // It took a whole quantum, but the next one asks for less.
        Outcome::Narrowed => RecoveryRoutePacingUpdate::DemoteOnly,
        Outcome::NoProgress => RecoveryRoutePacingUpdate::Slow,
        Outcome::Advanced | Outcome::NothingOwed => {
            let low_yield = report.fetched_bytes >= policy.slow_route_low_yield_bytes
                && report.newly_covered_seconds < policy.slow_route_low_yield_max_new_seconds;
            if low_yield {
                RecoveryRoutePacingUpdate::Slow
            } else if report.end == SweepEnd::DeadlineReached {
                RecoveryRoutePacingUpdate::DemoteOnly
            } else if report.end == SweepEnd::Finished {
                RecoveryRoutePacingUpdate::Reset
            } else {
                RecoveryRoutePacingUpdate::Unchanged
            }
        }
    }
}

/// Settle the quantum: charge the bytes no staged slice charged, apply its
/// outcome to the unit's retry state, and record its slicing. Returns the
/// outcome and the unit as it now stands. A best-effort relay keeps no retry
/// state, so it has none.
pub(super) fn settle(
    turn: &WorkerTurn<'_>,
    plan: &SweepPlan,
    report: &QuantumReport,
    policy: &RecoveryRunnerPolicy,
) -> StorageResult<(
    RecoveryUnitOutcome,
    Option<RecoveryUnit>,
    SettlementEscalation,
)> {
    let still_owed = if report.newly_covered_seconds == 0 && report.end == SweepEnd::Finished {
        planned_ranges_owe(turn.app, plan)?
    } else {
        true
    };
    // Every slice was proven, but an un-cover during the fetch took them
    // back: not the relay's doing, and a fresh mark fixes it, as it does a
    // stale one. The debt stays on the frontier and is retried at once.
    let taken_back = report.end == SweepEnd::Finished
        && report.newly_covered_seconds == 0
        && report.proved_seconds > 0
        && still_owed
        && turn.app.recovery_coverage_mark()? != plan.mark;
    // Only a request at most half as wide is a step: a few of those reach one
    // second. A best-effort relay keeps no width, so its next is as wide.
    let narrower = !plan.best_effort
        && report.delta > 0
        && report.delta < report.asked
        && report.delta <= (report.asked / 2).max(1);
    // A comparison that brought missing events is one at any width: the account
    // holds them from now on, so the next names only the rest. A sweep of the
    // same second gets the same page again.
    let fewer_missing = plan.compare.is_some() && report.events_staged > 0;
    let narrowed = narrower || fewer_missing;
    let outcome = if taken_back {
        RecoveryUnitOutcome::Unanswered
    } else {
        classify(
            report.end,
            report.answered(),
            report.rate_limited,
            report.newly_covered_seconds,
            report.stop,
            still_owed,
            narrowed,
        )
    };
    if plan.best_effort {
        return Ok((outcome, None, SettlementEscalation::default()));
    }
    let key = &plan.key;
    // A sweep that stopped on a second its relay cannot prove stops there
    // again while the relay's caps stand: those it published, or none, where
    // the relay's own answer for the second said so (mdk#3264). A
    // comparison that ran out of budget only paused.
    let saturated_second = match report.end {
        SweepEnd::SaturatedSecond { second } if plan.compare.is_none() => Some(second),
        _ => None,
    };
    let route_pacing = classify_route_pacing(outcome, report, policy);
    let relay_failure = matches!(
        outcome,
        RecoveryUnitOutcome::Unreachable
            | RecoveryUnitOutcome::RateLimited
            | RecoveryUnitOutcome::Refused
            | RecoveryUnitOutcome::NoProgress
    );
    let checks_cooldown = matches!(
        outcome,
        RecoveryUnitOutcome::Unreachable | RecoveryUnitOutcome::RateLimited
    );
    let (unit, escalation) = turn.app.with_transaction(|| {
        let before_health = if checks_cooldown {
            turn.app.recovery_relay_health(&key.relay)?
        } else {
            None
        };
        let before_unit = if relay_failure {
            turn.app.recovery_unit(&key.route, &key.relay)?
        } else {
            None
        };
        if report.unstaged_bytes > 0 && !plan.foreground {
            // A slice that proves nothing: the bytes alone (exempt for
            // foreground single-group catch-up so it cannot trip the shared
            // account hourly byte breaker).
            turn.app.stage_recovery_slice(
                &RecoveryStagedSlice {
                    route: &key.route,
                    relay: &key.relay,
                    events: &[],
                    fetched_bytes: report.unstaged_bytes,
                    covered: &[],
                    proof: RecoveryCoverageProof::SweepSlice,
                    mark: plan.mark,
                },
                turn.now,
            )?;
        }
        let unit = if plan.foreground {
            turn.app.settle_recovery_unit_foreground(
                &key.route,
                &key.relay,
                outcome,
                saturated_second,
                route_pacing,
                &policy.unit,
                turn.now,
            )?
        } else {
            turn.app.settle_recovery_unit_with_pacing(
                &key.route,
                &key.relay,
                outcome,
                saturated_second,
                route_pacing,
                &policy.unit,
                turn.now,
            )?
        };
        let after_health = if checks_cooldown {
            turn.app.recovery_relay_health(&key.relay)?
        } else {
            None
        };
        let cooldown = super::cooldown_escalation(
            before_health.as_ref(),
            after_health.as_ref(),
            &policy.unit,
            turn.now,
        );
        let was_broken = before_unit
            .as_ref()
            .is_some_and(|u| matches!(u.state, storage_sqlite::RecoveryUnitState::Broken(_)));
        let was_probing = before_unit.as_ref().is_some_and(|u| {
            matches!(u.state, storage_sqlite::RecoveryUnitState::Broken(_)) && u.probe
        });
        let before_backoff = before_unit.as_ref().map_or(0, |u| u.backoff_step);
        let (unit_broken, probes_exhausted) = if relay_failure {
            match unit.state {
                storage_sqlite::RecoveryUnitState::Broken(reason) if !was_broken => {
                    (Some(reason), None)
                }
                storage_sqlite::RecoveryUnitState::Broken(reason)
                    if was_probing
                        && !unit.probe
                        && before_backoff <= policy.unit.max_broken_probes
                        && unit.backoff_step > policy.unit.max_broken_probes =>
                {
                    (None, Some((reason, unit.backoff_step.saturating_sub(1))))
                }
                _ => (None, None),
            }
        } else {
            (None, None)
        };
        let escalation = SettlementEscalation {
            outcome: Some(outcome),
            relay_failure,
            cooldown,
            unit_broken,
            probes_exhausted,
        };
        // The slicing only seeds the next quantum's first request, so a failed
        // write costs one resize and never changes the settled outcome. Wrap it
        // in a savepoint so a fault rolls back only the slicing update without
        // disturbing the settled unit or any enclosing batch transaction.
        if (report.delta, report.observed_cap) != (plan.delta, plan.observed_cap)
            && report.delta > 0
            && report.observed_cap != Some(0)
            && let Err(error) = turn.app.with_savepoint(|| {
                turn.app.record_recovery_unit_slicing(
                    &key.route,
                    &key.relay,
                    report.delta,
                    report.observed_cap,
                )
            })
        {
            super::log_failure("slicing", error);
        }
        Ok((unit, escalation))
    })?;
    Ok((outcome, Some(unit), escalation))
}

/// Whether the unit's durable debt still overlaps any planned range.
fn planned_ranges_owe(app: &SqliteAppStorage, plan: &SweepPlan) -> StorageResult<bool> {
    let Some(until) = plan.ranges.iter().map(|range| range.until).max() else {
        return Ok(false);
    };
    let debt = app.recovery_unit_debt(&plan.key.route, &plan.key.relay, until)?;
    Ok(debt.iter().any(|owed| {
        plan.ranges
            .iter()
            .any(|range| owed.since_seconds <= range.until && range.since <= owed.until_seconds)
    }))
}

pub(super) fn end_label(end: SweepEnd) -> &'static str {
    match end {
        SweepEnd::Finished => "finished",
        SweepEnd::DeadlineReached => "deadline",
        SweepEnd::Cancelled => "cancelled",
        SweepEnd::SaturatedSecond { .. } => "saturated_second",
        SweepEnd::InconclusiveSecond { .. } => "inconclusive_second",
        SweepEnd::RateLimited => "rate_limited",
        SweepEnd::Refused(_) => "refused",
        SweepEnd::Unreachable(_) => "unreachable",
        SweepEnd::PartialReply => "partial_reply",
        SweepEnd::LocalBusy => "local_busy",
        SweepEnd::SinkFailed => "sink_failed",
        SweepEnd::StoreFailed => "store_failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::Cell;
    use storage_sqlite::{
        CopyFloorReason, RecoveryCoverageSlice, SqliteAccountStorage, TransportReconciliationRoute,
    };
    use transport_nostr_adapter::sweep::SweepRange;

    const RELAY: &str = "wss://a.example";
    const NOW: u64 = 1_000_000;

    fn range(since_seconds: u64, until_seconds: u64) -> RecoveryCoverageRange {
        RecoveryCoverageRange {
            since_seconds,
            until_seconds,
        }
    }

    #[test]
    fn stage_and_batch_settle_use_staged_newly_covered_seconds_without_extra_coverage_scans() {
        thread_local! {
            static FULL_COVERAGE_SCANS: Cell<usize> = const { Cell::new(0) };
        }
        fn watch_full_scans(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(_, sql) = event
                && sql.contains("FROM account_recovery_coverage")
                && sql.contains("ORDER BY since_seconds, proof")
            {
                FULL_COVERAGE_SCANS.with(|count| count.set(count.get() + 1));
            }
        }

        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let app = storage.app_storage();
        let route_id = [0x11; 32];
        let route = TransportReconciliationRoute::Group(route_id);
        let key = UnitKey {
            route: route.clone(),
            relay: RELAY.to_owned(),
        };
        let noop_audit = |_: Option<&[u8]>, _: marmot_forensics::AuditEventKind| {};
        let turn = WorkerTurn {
            app: &app,
            now: NOW,
            audit: &noop_audit,
        };
        let mark = app.recovery_coverage_mark().unwrap();

        FULL_COVERAGE_SCANS.with(|count| count.set(0));
        storage
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(watch_full_scans))
            .unwrap();

        // Single-slice staging: fresh, partial overlap, repeat, and mid-fetch uncover.
        assert_eq!(
            stage(&turn, &key, &[], 0, Some(range(100, 199)), mark).unwrap(),
            (Some(100), 0)
        );
        assert_eq!(
            stage(&turn, &key, &[], 0, Some(range(150, 249)), mark).unwrap(),
            (Some(50), 0)
        );
        assert_eq!(
            stage(&turn, &key, &[], 0, Some(range(100, 249)), mark).unwrap(),
            (Some(0), 0)
        );

        let pre_loss_mark = app.recovery_coverage_mark().unwrap();
        app.uncover_recovery_coverage(std::slice::from_ref(&route), 350, CopyFloorReason::Loss)
            .unwrap();
        assert_eq!(
            stage(&turn, &key, &[], 0, Some(range(300, 399)), pre_loss_mark).unwrap(),
            (Some(50), 0)
        );

        // Batched route stage+settle with partial pre-existing LiveBoundary overlap.
        app.widen_recovery_coverage_goals(
            std::slice::from_ref(&route),
            500,
            CopyFloorReason::Clamp,
        )
        .unwrap();
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: &route,
                relay: RELAY,
                since_seconds: 505,
                until_seconds: 524,
                proof: RecoveryCoverageProof::LiveBoundary,
            }],
            NOW,
        )
        .unwrap();
        let batch_mark = app.recovery_coverage_mark().unwrap();
        let policy = RecoveryRunnerPolicy::default();
        let plan = SweepPlan {
            key: key.clone(),
            route: SweepRoute::Group {
                nostr_group_id: route_id,
            },
            best_effort: false,
            ranges: vec![
                SweepRange {
                    since: 500,
                    until: 509,
                },
                SweepRange {
                    since: 520,
                    until: 529,
                },
            ],
            caps: None,
            delta: policy.sweep.initial_delta,
            observed_cap: None,
            mark: batch_mark,
            compare: None,
            prior: None,
            foreground: false,
        };
        let staged_input = BatchRouteStage {
            requests: 1,
            answers: 1,
            end: SweepEnd::Finished,
            audit_end: RecoveryRunnerFetchEnd::Finished,
            stop: None,
            partial: false,
            deliveries: Some(Vec::new()),
            covered: vec![range(500, 509), range(520, 529)],
            fetched_bytes: 0,
            uncovered_bytes: 0,
            proved_seconds: 20,
            proved_events: 0,
            events_fetched: 0,
            delta: policy.sweep.initial_delta,
            observed_cap: None,
        };
        app.begin_recovery_unit_attempt(&route, RELAY, None, NOW)
            .unwrap();
        let (report, outcome, _, _) =
            stage_and_settle_batch_route(&turn, &plan, &staged_input, false, &policy).unwrap();
        assert_eq!(report.newly_covered_seconds, 10);
        assert_eq!(outcome, RecoveryUnitOutcome::Advanced);

        // Re-running on already-covered ranges reports 0 newly covered seconds and NothingOwed.
        app.begin_recovery_unit_attempt(&route, RELAY, None, NOW)
            .unwrap();
        let (repeat_report, repeat_outcome, _, _) =
            stage_and_settle_batch_route(&turn, &plan, &staged_input, false, &policy).unwrap();
        assert_eq!(repeat_report.newly_covered_seconds, 0);
        assert_eq!(repeat_outcome, RecoveryUnitOutcome::NothingOwed);

        storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        assert_eq!(
            FULL_COVERAGE_SCANS.with(Cell::get),
            0,
            "quantum::stage and stage_and_settle_batch_route must not call recovery_coverage_ranges"
        );
    }

    #[test]
    fn allocate_batch_bytes_splits_proportionally_and_preserves_total() {
        assert_eq!(allocate_batch_bytes(10_000, &[]), Vec::<u64>::new());
        assert_eq!(allocate_batch_bytes(10_000, &[0, 4_000]), vec![0, 10_000]);
        assert_eq!(allocate_batch_bytes(10, &[1, 2]), vec![3, 7]);
        assert_eq!(allocate_batch_bytes(10, &[0, 0, 0]), vec![4, 3, 3]);
        assert_eq!(allocate_batch_bytes(0, &[500, 500]), vec![0, 0]);
        assert_eq!(allocate_batch_bytes(10, &[1, 1, 1]), vec![4, 3, 3]);
    }
}
