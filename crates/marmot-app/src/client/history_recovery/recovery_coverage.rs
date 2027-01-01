//! Coverage recording and the runner-owned debt handoff (mdk#2660).
//!
//! Fills storage's coverage ledger from facts the stack already produces:
//! live REQ boundaries the adapter admitted, epoch gaps and standing goals.
//! Storage itself un-covers the ledger inside each loss import's and receipt
//! release's transaction. Legacy observation writes are best effort: a failure is
//! logged and the recovery step it follows goes on. Runner-owned conversion,
//! loss import and newly armed epoch gaps are authoritative and fallible.
//! The runner schedules their debt; this module also wires its bounded live
//! fences. No route, relay, group or obligation identity is logged.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use cgka_traits::storage::{GroupStorage, StorageError, StorageProvider, StorageResult};
use storage_sqlite::{
    RecoveryCopy, RecoveryCoverageMark, RecoveryCoverageProof, RecoveryCoverageSlice,
    RecoveryEpochGapScope, RecoveryRejoin, SqliteAppStorage,
    TRANSPORT_RECONCILIATION_RETENTION_SECS, TransportReconciliationRoute,
};
use transport_nostr::MarmotRelayPlaneAccountAdapter;
use transport_nostr_adapter::{
    HeldFrames, ReplayAdmissionStatus, ReplayFence, ReplayFencePlan, ReplayFenceTicket,
    ReplayLiveCount, ReplaySourceGeneration,
};

use super::recovery_runner::{self, LiveCount, LiveFence};
use crate::AppError;
use crate::client::AppClient;

const TARGET: &str = "marmot_app::recovery_coverage";

/// How far back before an epoch gap opened the first return visit re-opens
/// proved coverage (24 hours, matching the self-update hold and stall
/// continuation window). Subsequent visits widen progressively (72h on visit 2,
/// 7d on visit 3, full route goal window on visit 4+) so recent missing commits
/// recover without wiping 30 days of proved history while older commits in
/// quiet groups are still reached before the gap can exhaust and park.
pub(crate) const EPOCH_GAP_UNCOVER_LOOKBACK_SECS: u64 = 24 * 60 * 60;

/// Progressive lookback floor for 1-indexed `visit_number` of an epoch-gap
/// return visit on `route`.
///
/// - Visit 1: `anchor - 24h` (avoids wiping 30 days of proved history on active chats)
/// - Visit 2: `anchor - 72h`
/// - Visit 3: `anchor - 7d`
/// - Visit 4+: full route goal window (clamped by `retention_floor`), ensuring
///   no epoch gap can exhaust its visit budget and park without checking every
///   retained second back to the route's coverage goal.
///
/// `anchor` is `(opened_at_ms / 1_000).min(now_seconds)` (guarding against
/// forward clock skew and synthetic test clocks). The returned floor never
/// reaches below `retention_floor` or the route's durable coverage goal.
pub(crate) fn epoch_gap_visit_floor(
    app: &SqliteAppStorage,
    route: &TransportReconciliationRoute,
    opened_at_ms: u64,
    visit_number: u64,
    now_seconds: u64,
    retention_floor: u64,
) -> StorageResult<u64> {
    let goal = app
        .recovery_coverage_goal(route)?
        .unwrap_or(retention_floor)
        .max(retention_floor);
    let lookback_days = match visit_number {
        0 | 1 => Some(1_u64),
        2 => Some(3_u64),
        3 => Some(7_u64),
        _ => None,
    };
    let Some(days) = lookback_days else {
        return Ok(goal);
    };
    let anchor = (opened_at_ms / 1_000).min(now_seconds);
    let window_floor =
        retention_floor.max(anchor.saturating_sub(EPOCH_GAP_UNCOVER_LOOKBACK_SECS * days));
    Ok(goal.max(window_floor))
}

/// One live REQ's generation on one relay: the request, the relay as the
/// ledger spells it, and the adapter's generation. Account-private.
type GenerationKey = (String, String, ReplaySourceGeneration);

/// Where each healthy, open live REQ's provisional coverage starts, by route
/// and relay (as the ledger spells it), as of the recorder's last look at the
/// adapter. While such a REQ stays open its relay sends it everything it
/// stores from that second on, so those seconds are not owed while it lasts.
/// The ledger never holds them: nothing proves when an open REQ stopped
/// delivering, so once its generation ends or breaks they are owed until a
/// later EOSE or a fetch proves them. A tail never covers a second released
/// for replay, which its REQ will not deliver again.
///
/// Debt that drives work (a unit's debt, its derived cursor, the capture
/// fence) is the ledger's debt through its standing live tail, read from
/// [`AppClient::live_tails`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LiveTails(BTreeMap<TransportReconciliationRoute, BTreeMap<String, u64>>);

impl super::recovery_runner::LiveTailRead for LiveTails {
    fn history_end(&self, route: &TransportReconciliationRoute, relay: &str) -> Option<u64> {
        self.0
            .get(route)
            .and_then(|relays| relays.get(relay))
            .map(|since| since.saturating_sub(1))
    }

    fn standing_tail_end(&self, route: &TransportReconciliationRoute, relay: &str) -> Option<u64> {
        self.history_end(route, relay)
    }
}

impl LiveTails {
    fn start(&mut self, route: &TransportReconciliationRoute, relay: &str, since: u64) {
        let relays = self.0.entry(route.clone()).or_default();
        if let Some(held) = relays.get_mut(relay) {
            *held = (*held).min(since);
        } else {
            relays.insert(relay.to_owned(), since);
        }
    }
}

/// How often one observation tries to read the released bounds while other
/// commits keep landing among its reads.
const RELEASED_BOUNDS_READS: usize = 3;

/// What the ledger looked like when released bounds were read.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ReleasedLedgerState {
    connection_serial: u64,
    /// `PRAGMA data_version`. Another process can delete a released second
    /// and move neither field below: the revision counts this process's
    /// deletes, and the mark counts no deletes.
    data_version: i64,
    delete_revision: u64,
    mark: RecoveryCoverageMark,
}

impl ReleasedLedgerState {
    fn read(app: &SqliteAppStorage) -> StorageResult<Self> {
        Ok(Self {
            connection_serial: app.connection_serial(),
            data_version: app.data_version()?,
            delete_revision: app.recovery_released_delete_revision(),
            mark: app.recovery_coverage_mark()?,
        })
    }
}

/// Each route's newest released second, `None` when it has none.
type ReleasedBounds = BTreeMap<TransportReconciliationRoute, Option<u64>>;

/// The current routes' released bounds, and the ledger they were read from.
struct CachedReleasedBounds {
    ledger: ReleasedLedgerState,
    bounds: ReleasedBounds,
}

impl CachedReleasedBounds {
    /// The bounds of `routes`, reusing what `cached` still holds. A commit
    /// that lands among the reads can release or delete a second on a route
    /// already passed over, so a ledger that moved is read again in full, and
    /// one that never stands still gives `None`: bounds known to be stale
    /// could hide a second released for replay.
    fn read(
        app: &SqliteAppStorage,
        mut cached: Option<Self>,
        routes: &BTreeSet<TransportReconciliationRoute>,
    ) -> StorageResult<Option<Self>> {
        let mut ledger = ReleasedLedgerState::read(app)?;
        for _ in 0..RELEASED_BOUNDS_READS {
            let reused = match cached.take() {
                Some(cached) => cached.refresh(app, ledger, routes)?,
                None => None,
            };
            let bounds = match reused {
                Some(bounds) => bounds,
                None => read_released_bounds(app, routes)?,
            };
            let after = ReleasedLedgerState::read(app)?;
            if after == ledger {
                return Ok(Some(Self { ledger, bounds }));
            }
            ledger = after;
        }
        Ok(None)
    }

    /// These bounds brought up to `ledger` by reading only new routes and
    /// those the un-cover log names since, or `None` when something else
    /// moved or the log no longer reaches back that far.
    fn refresh(
        self,
        app: &SqliteAppStorage,
        ledger: ReleasedLedgerState,
        routes: &BTreeSet<TransportReconciliationRoute>,
    ) -> StorageResult<Option<ReleasedBounds>> {
        let mark = self.ledger.mark;
        if (ReleasedLedgerState {
            mark: ledger.mark,
            ..self.ledger
        }) != ledger
        {
            return Ok(None);
        }
        let changed = if mark == ledger.mark {
            Vec::new()
        } else {
            match app.recovery_coverage_uncovered_routes_since(mark)? {
                Some(changed) => changed,
                None => return Ok(None),
            }
        };
        let mut bounds = self.bounds;
        bounds.retain(|route, _| routes.contains(route));
        let mut stale: BTreeSet<_> = changed
            .into_iter()
            .filter(|route| routes.contains(route))
            .collect();
        stale.extend(
            routes
                .iter()
                .filter(|route| !bounds.contains_key(*route))
                .cloned(),
        );
        if !stale.is_empty() {
            bounds.extend(read_released_bounds(app, &stale)?);
        }
        Ok(Some(bounds))
    }
}

/// The ledger's released bounds of `routes`.
fn read_released_bounds(
    app: &SqliteAppStorage,
    routes: &BTreeSet<TransportReconciliationRoute>,
) -> StorageResult<ReleasedBounds> {
    let newest = app.recovery_coverage_newest_released(routes)?;
    Ok(routes
        .iter()
        .map(|route| (route.clone(), newest.get(route).copied()))
        .collect())
}

/// What the live-boundary recorder keeps between observations.
///
/// A live REQ's count proves to the ledger only what its relay had stored
/// when it ran the query: from [`live_boundary_since`] through the second
/// before the count's `requested_at`, a stamp taken before the REQ went out.
/// Past that the REQ vouches only provisionally, while it lasts
/// ([`LiveTails`]).
///
/// A route that loss may have reached proves nothing again on any generation
/// carrying it. The recorder reads the un-cover generation before each
/// observation of the adapter, so a generation that one observation did not
/// see began after that observation's mark, and every loss imported since
/// that mark is checked against every generation seen now: loss that names
/// its routes breaks only those routes there, since it lost nothing the same
/// batched REQ carried for another route, and loss that names none breaks
/// every route. The first mark is read when the client opens; the
/// shared adapter may still report generations an earlier session of the
/// account saw begin, and loss imported before that mark could have reached
/// them, so none of those is trusted.
pub(crate) struct LiveCoverage {
    mark: Option<RecoveryCoverageMark>,
    /// The routes of each generation loss may have reached, while the adapter
    /// still reports it.
    broken: HashMap<GenerationKey, Broken>,
    /// The routes on which each generation's count is settled: written, or
    /// unable to prove anything. A count is written once on each route.
    settled: HashMap<GenerationKey, BTreeSet<TransportReconciliationRoute>>,
    tails: LiveTails,
    /// Per-route cache of `account_recovery_coverage_released` newest bounds,
    /// refreshed incrementally via `recovery_coverage_uncovered_routes_since`
    /// so releasing one receipt does not make every subsequent observation
    /// query `MAX(second)` across all quiet live routes.
    released_cache: Option<CachedReleasedBounds>,
}

impl LiveCoverage {
    /// `mark` is the un-cover generation read as the client opens, before it
    /// observes `adapter`; `None` makes the first observation trust no
    /// generation.
    pub(crate) async fn open(
        mark: Option<RecoveryCoverageMark>,
        adapter: &MarmotRelayPlaneAccountAdapter,
    ) -> Self {
        let (_, _, inherited) = observe_live_counts(&adapter.replay_admission().await, true);
        Self {
            broken: inherited
                .into_keys()
                .map(|key| (key, Broken::All))
                .collect(),
            ..Self::opened_at(mark)
        }
    }

    fn opened_at(mark: Option<RecoveryCoverageMark>) -> Self {
        Self {
            mark,
            broken: HashMap::new(),
            settled: HashMap::new(),
            tails: LiveTails::default(),
            released_cache: None,
        }
    }

    /// Break the routes `lost` names on every generation in `present` that
    /// carries them; with no route list (account-wide loss, or a log that no
    /// longer reaches the mark), every route of every one.
    fn break_reached(
        &mut self,
        present: &HashMap<GenerationKey, Vec<TransportReconciliationRoute>>,
        lost: Option<&[TransportReconciliationRoute]>,
    ) {
        if lost.is_some_and(<[_]>::is_empty) {
            return;
        }
        for (key, routes) in present {
            let Some(lost) = lost else {
                self.broken.insert(key.clone(), Broken::All);
                continue;
            };
            let mut reached = routes
                .iter()
                .filter(|route| lost.contains(route))
                .peekable();
            if reached.peek().is_none() {
                continue;
            }
            match self
                .broken
                .entry(key.clone())
                .or_insert_with(|| Broken::Routes(BTreeSet::new()))
            {
                Broken::All => {}
                Broken::Routes(routes) => routes.extend(reached.cloned()),
            }
        }
    }

    /// Whether loss may have reached `route` on the generation `key`: loss
    /// on one route of a batched REQ leaves its other routes' frames intact.
    fn route_broken(&self, key: &GenerationKey, route: &TransportReconciliationRoute) -> bool {
        match self.broken.get(key) {
            None => false,
            Some(Broken::All) => true,
            Some(Broken::Routes(routes)) => routes.contains(route),
        }
    }

    /// The counts `facts` settle now, each with the range it proves, if any,
    /// and the routes its filter carries that it settles on: from
    /// [`live_boundary_since`] through the second before its `requested_at`.
    /// A route loss may have reached proves nothing there, and a route whose
    /// group's live frames a fence holds waits until they are released.
    fn durable<'a>(&self, facts: &'a [LiveCountFact]) -> Vec<Settling<'a>> {
        facts
            .iter()
            .filter(|fact| fact.placed)
            .filter_map(|fact| {
                let routes = fact
                    .routes
                    .iter()
                    .filter(|route| {
                        !self.route_broken(&fact.key, route)
                            && !fact.held.contains(route)
                            && !self
                                .settled
                                .get(&fact.key)
                                .is_some_and(|settled| settled.contains(route))
                    })
                    .collect::<Vec<_>>();
                if routes.is_empty() {
                    return None;
                }
                let range = live_boundary_since(fact.since, &fact.count)
                    .map(|since| (since, fact.count.requested_at.saturating_sub(1)))
                    .filter(|(since, until)| since <= until);
                Some((fact, range, routes))
            })
            .collect()
    }

    /// Where each healthy, open generation's tail starts on each route its
    /// filter carries: at its count's `live_from` (its `requested_at`, or its
    /// EOSE for a REQ the relay pool sent again), unless the relay sent no
    /// stored event older than that, so it may have cut what it stored
    /// after; then just past the oldest it sent. A count whose relay said it
    /// held events back has no tail ([`ReplayLiveCount::withheld`]).
    /// `released` holds each route's newest second released for replay: the
    /// REQ will not deliver a released event again, so a start at or before
    /// it moves just past it.
    fn tails(
        &self,
        facts: &[LiveCountFact],
        released: &BTreeMap<TransportReconciliationRoute, Option<u64>>,
    ) -> LiveTails {
        let mut tails = LiveTails::default();
        for fact in facts
            .iter()
            .filter(|fact| !fact.ended && fact.placed && !fact.count.withheld)
        {
            let count = &fact.count;
            let since = match count.oldest {
                Some(oldest) if count.events > 0 && oldest >= count.live_from => {
                    oldest.saturating_add(1)
                }
                _ => count.live_from,
            };
            for route in fact
                .routes
                .iter()
                .filter(|route| !self.route_broken(&fact.key, route))
            {
                let since = match released.get(route).copied().flatten() {
                    Some(second) if second >= since => second.saturating_add(1),
                    _ => since,
                };
                tails.start(route, &fact.key.1, since);
            }
        }
        tails
    }
}

/// The routes of one generation loss may have reached. Not `Debug`: it
/// carries routes.
enum Broken {
    /// Every route it carries: account-wide loss, or a generation inherited
    /// from before this client's first mark.
    All,
    /// Only these: loss that names its routes reaches no other route the
    /// same batched REQ carries.
    Routes(BTreeSet<TransportReconciliationRoute>),
}

/// A count [`LiveCoverage::durable`] settles now: the range it proves, if
/// any, and the routes it settles on.
type Settling<'a> = (
    &'a LiveCountFact,
    Option<(u64, u64)>,
    Vec<&'a TransportReconciliationRoute>,
);

/// One generation's count, copied out of the adapter's guard.
struct LiveCountFact {
    key: GenerationKey,
    routes: Vec<TransportReconciliationRoute>,
    since: u64,
    count: ReplayLiveCount,
    /// The relay closed the REQ or its connection dropped, or the relay
    /// client no longer reports the connection its serial started on.
    ended: bool,
    /// The request's input reached durable placement, apart from live
    /// frames a fence holds.
    placed: bool,
    /// The routes whose group's live frames a fence holds: nothing on them
    /// is placed above the hold yet.
    held: Vec<TransportReconciliationRoute>,
}

impl LiveCountFact {
    /// The count as the runner's fence reads it. Only a non-empty count
    /// leaves capture debt below its oldest event. A full admitted reply
    /// leaves that debt too; admission is not proof that the original query
    /// was complete.
    fn live_count(&self) -> LiveCount {
        LiveCount {
            routes: self.routes.clone(),
            relay: self.key.1.clone(),
            since: self.since,
            oldest_seen: self.count.oldest.filter(|_| self.count.events > 0),
        }
    }
}

/// What the runner's fence reads from one look at the adapter (mdk#2660
/// phase 4). Not `Debug`: it carries routes and relays.
#[derive(PartialEq, Eq)]
pub(crate) struct LiveCountRead {
    /// The adapter's replay wire generation at this look: changes whenever
    /// subscriptions activate, deactivate, or reactivate, even when a fresh
    /// coverage's `ticket` starts at 0 or collides with a previous coverage.
    pub(crate) replay_generation: u64,
    /// The look's place in the adapter's fence order: a plan built from these
    /// counts carries it, so it answers only the counts this look saw.
    pub(crate) ticket: ReplayFenceTicket,
    /// Each admitted count, current or ended.
    pub(crate) counts: Vec<LiveCount>,
    /// The routes whose group's live frames the adapter holds now, waiting
    /// for the runner's answer or behind its fence: served first.
    pub(crate) held: BTreeSet<TransportReconciliationRoute>,
    /// The routes of groups that currently have at least one buffered live
    /// frame actually held behind a fence in the adapter (excluding quiet
    /// groups that merely share a batched live REQ's armed fence), with what
    /// the fence holds.
    pub(crate) held_frames: BTreeMap<TransportReconciliationRoute, HeldFrames>,
}

/// The adapter's plan for `fences`, as of `ticket`. A fence holds only group
/// frames, so inbox routes are left out.
fn fence_plan(ticket: ReplayFenceTicket, fences: &[LiveFence]) -> ReplayFencePlan {
    ReplayFencePlan {
        ticket,
        fences: fences
            .iter()
            .flat_map(|fence| {
                fence.routes.iter().filter_map(|route| match route {
                    TransportReconciliationRoute::Group(route) => Some(ReplayFence {
                        route: *route,
                        release_before: fence.release_before,
                    }),
                    TransportReconciliationRoute::Inbox => None,
                })
            })
            .collect(),
    }
}

/// Runner-owned debt and live-fence handoffs.
impl AppClient {
    /// A newly armed gap contradicts recent coverage of this group's history.
    /// Commit its Gen-3 epoch-gap row and bounded required-relay ledger debt
    /// together, once per revision, before waking the recovery runner.
    pub(crate) fn arm_epoch_gap_recovery(
        &self,
        intents: &[storage_sqlite::StoredEpochBackfillIntent],
    ) -> Result<(), AppError> {
        if intents.is_empty() {
            return self
                .app
                .arm_epoch_backfill_intents(&self.state.label, intents);
        }
        let storage = self.coverage_storage()?;
        let current = self.current_coverage_routes();
        let now = self.wall_now_seconds();
        let floor = retention_floor(now);
        let changed = storage.with_transaction(|storage| -> Result<bool, AppError> {
            let app = storage.app_storage();
            let before = app.recovery_epoch_gaps()?;
            app.arm_epoch_backfill_intents(intents)?;
            let mut changed = false;
            for gap in app
                .recovery_epoch_gaps()?
                .into_iter()
                .filter(|gap| !before.iter().any(|prior| prior.ticket == gap.ticket))
            {
                let routes = current
                    .iter()
                    .filter(|route| route.group_id.as_deref() == Some(gap.group_id.as_slice()))
                    .collect::<Vec<_>>();
                if routes.is_empty() {
                    return Err(
                        StorageError::Backend("epoch gap routes are not installed".into()).into(),
                    );
                }
                let servable = routes
                    .into_iter()
                    .filter(|route| !route.required.is_empty())
                    .collect::<Vec<_>>();
                if servable.is_empty() {
                    continue;
                }
                let scopes = servable
                    .iter()
                    .map(|route| {
                        let since = epoch_gap_visit_floor(
                            &app,
                            &route.route,
                            gap.opened_at_ms,
                            gap.visits.saturating_add(1),
                            now,
                            floor,
                        )?;
                        Ok(RecoveryEpochGapScope {
                            route: &route.route,
                            since_seconds: since,
                            relays: &route.required,
                        })
                    })
                    .collect::<Result<Vec<_>, AppError>>()?;
                app.begin_recovery_epoch_gap_retry_scoped(gap.ticket, &scopes, now)?;
                changed = true;
            }
            Ok(changed)
        })?;
        if changed {
            self.routing.wake_recovery_runner();
        }
        Ok(())
    }

    /// The adapter's admitted live counts for the runner's fence, read now
    /// with the fence ticket and the held routes from the same look. The
    /// runner's host reads this with each debt turn's tails (from 5g).
    pub(crate) async fn recovery_runner_live_counts(&self) -> LiveCountRead {
        let observation = self.adapter.replay_admission().await;
        let (_, facts, _) = observe_live_counts(&observation, self.app.vouches_for_relay_replies());
        live_count_read(&observation, &facts)
    }

    /// Have the adapter hold each counted group's live frames until the
    /// runner answers with [`Self::fence_live_frames`]. Backlog holds follow
    /// durable admission progress, independently of request deadlines. No
    /// call undoes it.
    pub(crate) async fn enable_live_fences(&self) {
        self.adapter.enable_replay_fencing().await;
    }

    /// Release each fenced group's held live frames below its fence, and the
    /// rest of every group the counts read at `ticket` held that `fences`
    /// leaves out.
    pub(crate) async fn fence_live_frames(&self, ticket: ReplayFenceTicket, fences: &[LiveFence]) {
        self.adapter.fence_replay(&fence_plan(ticket, fences)).await;
    }
}

/// The first second a live REQ's count proves on one relay: the second after
/// the oldest event the client saw before EOSE, and never before the REQ's
/// `since`. A relay that cut its reply sent the newest events it stored, so
/// everything newer than the oldest one it sent reached the client; the
/// count says nothing about how many it sent, because the SDK drops some
/// frames (an expired event, one its database deleted) without a word, so
/// even a short reply may have been cut. An empty count proves nothing,
/// unless the wire showed the relay sent no EVENT frame at all
/// ([`ReplayLiveCount::sent_nothing`]): a relay that sent nothing cut
/// nothing, so the count proves its whole window from `since`. A count whose
/// relay said it held events back proves nothing ([`ReplayLiveCount::withheld`]).
fn live_boundary_since(since: u64, count: &ReplayLiveCount) -> Option<u64> {
    if count.withheld {
        return None;
    }
    if count.events == 0 {
        return count.sent_nothing.then_some(since);
    }
    count
        .oldest
        .map(|oldest| oldest.saturating_add(1).max(since))
}

fn live_count_read(
    observation: &ReplayAdmissionStatus<'_>,
    facts: &[LiveCountFact],
) -> LiveCountRead {
    LiveCountRead {
        replay_generation: observation.generation(),
        ticket: observation.fence_ticket(),
        counts: facts.iter().map(LiveCountFact::live_count).collect(),
        held: observation
            .fenced_routes()
            .map(|route| TransportReconciliationRoute::Group(*route))
            .collect(),
        held_frames: observation
            .held_frames()
            .map(|(route, held)| (TransportReconciliationRoute::Group(*route), held))
            .collect(),
    }
}

/// The adapter's live-REQ generations, copied out of its guard: whether its
/// input is placed (the cursor seal's own guard), the counts that can prove,
/// and every generation it reports with the routes its filter carries.
fn observe_live_counts(
    observation: &ReplayAdmissionStatus<'_>,
    vouched: bool,
) -> (
    bool,
    Vec<LiveCountFact>,
    HashMap<GenerationKey, Vec<TransportReconciliationRoute>>,
) {
    let input_placed = !observation.pending && !observation.spill_pending;
    let mut facts = Vec::new();
    let mut present = HashMap::new();
    for source in observation.sources() {
        let routes = source
            .group_routes()
            .map(|id| TransportReconciliationRoute::Group(*id))
            .collect::<Vec<_>>();
        let routes = if routes.is_empty() {
            vec![TransportReconciliationRoute::Inbox]
        } else {
            routes
        };
        let placed = source.placed_apart_from_fences();
        let held = source
            .fenced_routes()
            .map(|id| TransportReconciliationRoute::Group(*id))
            .collect::<Vec<_>>();
        for endpoint in source.endpoints() {
            let relay = transport_nostr::canonical_relay(endpoint.endpoint().as_str());
            let mut fact = |generation, count: Option<ReplayLiveCount>, ended| {
                let key = (source.id().to_owned(), relay.clone(), generation);
                present.insert(key.clone(), routes.clone());
                if let Some(count) = count {
                    facts.push(LiveCountFact {
                        key,
                        routes: routes.clone(),
                        since: source.since(),
                        count: ReplayLiveCount {
                            sent_nothing: count.sent_nothing && vouched,
                            ..count
                        },
                        ended,
                        placed,
                        held: held.clone(),
                    });
                }
            };
            // A count whose REQ the relay client no longer reports streaming
            // has ended, whatever the adapter has heard: it is written, with
            // no tail.
            fact(
                endpoint.generation(),
                endpoint.live_count().filter(|_| endpoint.admitted()),
                !endpoint.streaming(),
            );
            if let Some(ended) = endpoint.ended_count() {
                fact(ended.generation, Some(ended.count), true);
            }
        }
    }
    (input_placed, facts, present)
}

/// A route the account currently subscribes, with the relays that certify it
/// and its other admitted relays.
struct CurrentRoute {
    route: TransportReconciliationRoute,
    group_id: Option<Vec<u8>>,
    required: Vec<String>,
    best_effort: Vec<String>,
    /// A retained prior route's goal end ([`crate::retained_route_goal_until`]).
    goal_until: Option<u64>,
}

const FIRST_COPY_BATCH_SIZE: usize = 64;

struct FirstCopy<'a> {
    group_id: &'a [u8],
    install_epoch: u64,
    cache: Option<super::SettledRecoveryCopy>,
}

fn record_first_copies(
    app: &SqliteAppStorage,
    pending: &mut Vec<FirstCopy<'_>>,
    state: &mut super::HistoryRecoveryState,
) -> StorageResult<()> {
    if pending.is_empty() {
        return Ok(());
    }
    app.with_transaction(|| -> StorageResult<()> {
        for copy in pending.iter() {
            // The upsert clears a prior floor and notice. If a copy appeared
            // since discovery, retry through normal classification next turn.
            if app.recovery_copy(copy.group_id)?.is_some() {
                return Err(StorageError::AlreadyExists);
            }
            app.record_recovery_copy(copy.group_id, copy.install_epoch)?;
        }
        Ok(())
    })?;
    state.recovery_copy_settled = true;
    for copy in pending.drain(..) {
        if let Some(cache) = copy.cache {
            state
                .settled_recovery_copies
                .insert(copy.group_id.to_vec(), cache);
        }
    }
    Ok(())
}

/// Each current route in `routing`, with the group it carries, its endpoints
/// and a retained prior route's goal end: the inbox first, then each group
/// route once, by its transport id, in routing order.
fn current_routes(
    routing: &crate::AppRoutingState,
) -> impl Iterator<
    Item = (
        TransportReconciliationRoute,
        Option<Vec<u8>>,
        &[cgka_traits::TransportEndpoint],
        Option<u64>,
    ),
> {
    let mut seen = HashSet::new();
    std::iter::once((
        TransportReconciliationRoute::Inbox,
        None,
        routing.local_inbox_endpoints.as_slice(),
        None,
    ))
    .chain(routing.group_routes.iter().filter_map(move |entry| {
        let id = <[u8; 32]>::try_from(entry.transport_group_id.as_slice()).ok()?;
        seen.insert(id).then(|| {
            (
                TransportReconciliationRoute::Group(id),
                Some(entry.group_id.as_slice().to_vec()),
                entry.endpoints.as_slice(),
                entry.retained_since.map(crate::retained_route_goal_until),
            )
        })
    }))
}

/// The ledger keys relays by one spelling: the adapter and the scope plans
/// spell the same relay differently.
fn relays(endpoints: &[String]) -> Vec<String> {
    let mut relays = endpoints
        .iter()
        .map(|endpoint| transport_nostr::canonical_relay(endpoint))
        .collect::<Vec<_>>();
    relays.sort();
    relays.dedup();
    relays
}

fn retention_floor(now: u64) -> u64 {
    now.saturating_sub(TRANSPORT_RECONCILIATION_RETENTION_SECS)
}

/// Non-retiring Welcome scheduling floor at `now`: `history_floor(welcome)`
/// when `welcome <= now`, or `None` when absent or future-skewed.
fn welcome_floor_at(welcome_created_at: Option<u64>, now: u64) -> Option<u64> {
    welcome_created_at
        .filter(|&welcome| welcome <= now)
        .map(|welcome| crate::history_floor(welcome).0)
}

/// How far the retention floor moves before the recovery runner's debt turns
/// prune the ledger again: history that leaves the window ages out within
/// about this long, and no turn but the first in this span pays for a prune.
const RUNNER_RETENTION_PRUNE_STEP_SECS: u64 = 60 * 60;

impl AppClient {
    /// Age the ledger out of the retention window, as grant settlement's
    /// shadow report did before the runner owned debt (mdk#2660 5g): what a
    /// current route still owes below the floor joins its parked remainder,
    /// coverage, released seconds and capture debt below it go, and goals
    /// rise to it. A capture the relays never answered then fences nothing
    /// older than the window. The process's first debt turn prunes, then one
    /// each time the floor has moved [`RUNNER_RETENTION_PRUNE_STEP_SECS`].
    ///
    /// The floor is the one as of the runner's previous debt turn, or of the
    /// open before its first ([`AppClient::runner_prune_clock`]); a turn
    /// whose prune failed does not count. A goal seeded since then at its own
    /// retention floor (by the open, a replay or an epoch gap) keeps the
    /// seconds that have slid out of the window since: no relay was asked for
    /// them yet, so they are not unproven history, and the debt turn sweeps
    /// them with the rest of the goal instead of this prune parking them
    /// (mdk#3040).
    pub(crate) fn prune_runner_retention(
        &mut self,
        app: &SqliteAppStorage,
        now: u64,
    ) -> cgka_traits::storage::StorageResult<()> {
        let floor = retention_floor(self.history_recovery.state.runner_prune_clock.min(now));
        if self
            .history_recovery
            .state
            .runner_pruned_floor
            .is_some_and(|pruned| floor < pruned.saturating_add(RUNNER_RETENTION_PRUNE_STEP_SECS))
        {
            self.history_recovery.state.runner_prune_clock = now;
            return Ok(());
        }
        let current = self.current_coverage_routes();
        let certifying = current
            .iter()
            .map(|current| (current.route.clone(), current.required.clone()))
            .collect::<Vec<_>>();
        // Audit-only reads: a failed one loses the remainder rows, never the
        // prune.
        let before = self
            .audit_v5_enabled()
            .then(|| app.recovery_coverage_remainders().ok())
            .flatten();
        app.prune_recovery_coverage(floor, &certifying)?;
        self.history_recovery.state.runner_pruned_floor = Some(floor);
        self.history_recovery.state.runner_prune_clock = now;
        if let Some(before) = before
            && let Ok(after) = app.recovery_coverage_remainders()
        {
            recovery_runner::audit::remainders_changed(
                &|group: Option<&[u8]>, kind| self.record_runner_audit(group, kind),
                |route| {
                    current
                        .iter()
                        .find(|current| current.route == *route)
                        .and_then(|current| current.group_id.clone())
                },
                &before,
                &after,
            );
        }
        Ok(())
    }
}

fn log_failure(method: &'static str, error: &AppError) {
    tracing::warn!(target: TARGET, method = method, error_kind = error.privacy_safe_kind(),
        "coverage ledger write skipped");
}

fn coverage_result<T>(result: StorageResult<T>) -> Option<T> {
    result
        .map_err(AppError::from)
        .inspect_err(|error| log_failure("record_native_coverage", error))
        .ok()
}

impl AppClient {
    /// Charge new or grown delivery-loss evidence directly into the Gen-3
    /// coverage ledger. The caller is the shared loss-import seam, never the
    /// router callback.
    pub(crate) fn synchronize_runner_loss(&self, app: &SqliteAppStorage) -> Result<bool, AppError> {
        let now = self.wall_now_seconds();
        let routes = self
            .current_coverage_routes()
            .into_iter()
            .map(|current| storage_sqlite::RecoveryLossImportRoute {
                route: current.route,
                required_relays: current.required,
            })
            .collect::<Vec<_>>();
        let input = storage_sqlite::RecoveryLossImportInput {
            routes: &routes,
            retention_floor_seconds: retention_floor(now),
            now_seconds: now,
        };
        Ok(app.import_recovery_loss_to_ledger(&self.state.label, &input)?)
    }

    /// Account-local ownership is installed before even staging native input.
    /// The adapter rejects a late first switch; repeat setup is idempotent.
    pub(crate) async fn prepare_runner_ownership(&mut self) -> Result<(), AppError> {
        let prepared = self.prepare_runner_ownership_once().await;
        // Owed until a preparation succeeds: only then may the worker start
        // a runner it lacks, whatever else the refresh still owes.
        self.history_recovery.state.runner_preparation_owed = prepared.is_err();
        prepared
    }

    async fn prepare_runner_ownership_once(&mut self) -> Result<(), AppError> {
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_runner_preparation) {
            return Err(AppError::Storage(cgka_traits::storage::StorageError::Busy(
                "injected runner preparation failure".to_owned(),
            )));
        }
        let app = self.app.account_storage(&self.state.label)?.app_storage();
        self.synchronize_recovery_loss(&app)?;
        self.enable_live_fences().await;
        Ok(())
    }

    /// The account's current routes and the group each carries, as
    /// [`Self::recovery_runner_routes`] lists them, without reading a group
    /// record or the relays' admission: for reads that need only which route
    /// carries which group. Both list routes through [`current_routes`].
    pub(crate) fn current_route_groups(
        &self,
    ) -> Vec<(TransportReconciliationRoute, Option<Vec<u8>>)> {
        // Borrowed: a rebuilt recovery answer reads the routes, and a copy
        // of the whole routing would cost more than the read.
        let routing = self.routing.read();
        current_routes(&routing)
            .map(|(route, group_id, _, _)| (route, group_id))
            .collect()
    }

    fn current_coverage_routes(&self) -> Vec<CurrentRoute> {
        let routing = self.routing.snapshot();
        let operated = &self.app.inner.config.deployment.recovery_operated_relays;
        let current =
            |route, group_id, endpoints: &[cgka_traits::TransportEndpoint], goal_until| {
                let admitted = self.adapter.recovery_admitted_endpoints(endpoints);
                let required = relays(&transport_nostr::recovery_required_endpoints(
                    &admitted, operated,
                ));
                let best_effort = relays(&admitted)
                    .into_iter()
                    .filter(|relay| !required.contains(relay))
                    .collect();
                CurrentRoute {
                    route,
                    group_id,
                    required,
                    best_effort,
                    goal_until,
                }
            };
        current_routes(&routing)
            .map(|(route, group_id, endpoints, goal_until)| {
                current(route, group_id, endpoints, goal_until)
            })
            .collect()
    }

    /// Cached `(unrecoverable, welcome_created_at)` for `group_id`. Reuses
    /// `settled_recovery_copies` when `engine_storage.group_write_generation`
    /// reports an unchanged `committed` generation (zero `get_group` SQLite
    /// reads in steady state), and falls back to `engine_storage.get_group`
    /// only on cache miss or generation mismatch, propagating non-`NotFound`
    /// metadata read errors.
    fn group_route_metadata(
        &self,
        group_id: &[u8],
    ) -> StorageResult<(bool, Option<u64>, Option<u64>)> {
        let gid = cgka_traits::GroupId::new(group_id.to_vec());
        if let Some(committed_generation) = self
            .engine_storage
            .group_write_generation(&gid)
            .map(|generation| generation.committed)
            && let Some(settled) = self
                .history_recovery
                .state
                .settled_recovery_copies
                .get(group_id)
            && settled.committed_generation == committed_generation
        {
            return Ok((
                settled.unrecoverable,
                settled.welcome_created_at,
                Some(settled.local_epoch),
            ));
        }
        match self.engine_storage.get_group(&gid) {
            Ok(group) => Ok((
                group.unrecoverable,
                group.local_copy_welcome_created_at.map(|ts| ts.0),
                Some(group.epoch.0),
            )),
            Err(StorageError::NotFound) => Ok((false, None, None)),
            Err(error) => Err(error),
        }
    }

    /// The account's current routes as its recovery runner reads them, once
    /// per debt turn (mdk#2660 phase 4).
    #[cfg(test)]
    pub(crate) fn recovery_runner_routes(&self) -> Vec<super::recovery_runner::RunnerRoute> {
        self.recovery_runner_routes_at(self.wall_now_seconds())
            .expect("test group metadata should be readable")
    }

    /// The account's current routes as its recovery runner reads them at `now`.
    /// Reuses `settled_recovery_copies` when a group's committed write
    /// generation has not moved so steady-state debt and begin turns perform
    /// zero `engine_storage.get_group` reads.
    pub(crate) fn recovery_runner_routes_at(
        &self,
        now: u64,
    ) -> StorageResult<Vec<super::recovery_runner::RunnerRoute>> {
        let windows = self.open_conversation_groups();
        let mut metadata_cache: HashMap<Vec<u8>, (bool, Option<u64>, Option<u64>)> = HashMap::new();
        self.current_coverage_routes()
            .into_iter()
            .map(|current| {
                let (unrecoverable, welcome_created_at, local_epoch) =
                    match current.group_id.as_deref() {
                        Some(group_id) => {
                            if let Some(&cached) = metadata_cache.get(group_id) {
                                cached
                            } else {
                                let metadata = self.group_route_metadata(group_id)?;
                                metadata_cache.insert(group_id.to_vec(), metadata);
                                metadata
                            }
                        }
                        None => (false, None, None),
                    };
                Ok(super::recovery_runner::RunnerRoute {
                    unrecoverable,
                    window: current
                        .group_id
                        .as_ref()
                        .is_some_and(|group_id| windows.contains(group_id)),
                    route: current.route,
                    group_id: current.group_id,
                    local_epoch,
                    required: current.required,
                    best_effort: current.best_effort,
                    goal_until: current.goal_until,
                    welcome_floor: welcome_floor_at(welcome_created_at, now),
                })
            })
            .collect()
    }

    /// Settle what routing replacements changed since the recovery runner's
    /// last debt turn (mdk#2660 section 3), giving every current route its
    /// standing goal before the turn reads debt. A (route, relay) a replacement
    /// dropped is retired as gone once this turn confirms it: the routes still
    /// do not carry it, and its group is terminal or still has a route
    /// installed (the inbox: still has a relay). A group left with none may
    /// only be waiting to hydrate, so its drop is forgotten. A relay the
    /// routes carry again owes its whole goal. It runs at the start of a debt
    /// turn, between the owner's commands, so a command that drops a route and
    /// restores it settles nothing. A failed write keeps the changes for the
    /// next turn and returns the error to the runner's local-failure backoff;
    /// no debt read may treat failed preparation as nothing owed.
    pub(crate) fn settle_recovery_route_changes(
        &self,
        app: &SqliteAppStorage,
        now: u64,
    ) -> cgka_traits::storage::StorageResult<()> {
        let Some(changes) = self.routing.take_route_changes() else {
            return Ok(());
        };
        if changes.dropped.is_empty() && !changes.changed {
            return Ok(());
        }
        let routing = self.routing.snapshot();
        let carried =
            crate::ledger_route_pairs(&routing.group_routes, &routing.local_inbox_endpoints);
        let mut gone: BTreeMap<&TransportReconciliationRoute, Vec<String>> = BTreeMap::new();
        for (group, route, relay) in &changes.dropped {
            if carried.contains(&(route.clone(), relay.clone())) {
                continue;
            }
            let confirmed = match group {
                Some(group) => {
                    let group = cgka_traits::GroupId::new(group.clone());
                    crate::client::group_is_terminal(&self.runtime, &group)
                        || routing
                            .group_routes
                            .iter()
                            .any(|route| route.group_id == group)
                }
                None => !routing.local_inbox_endpoints.is_empty(),
            };
            if confirmed {
                gone.entry(route).or_default().push(relay.clone());
            }
        }
        let settled = (|| {
            let current = self.current_coverage_routes();
            // This turn reads the new debt immediately. Do not wake its own
            // runner, especially if a later write keeps the changes pending.
            for (floor, routes) in self.standing_goals(&current, now)? {
                app.widen_recovery_coverage_goals(
                    &routes,
                    floor,
                    storage_sqlite::CopyFloorReason::Clamp,
                )?;
            }
            let audit = |group: Option<&[u8]>, kind| self.record_runner_audit(group, kind);
            for (route, relays) in &gone {
                let ended = !carried.iter().any(|(carried, _)| carried == *route);
                let retired =
                    app.retire_gone_recovery_units(route, (!ended).then_some(relays), now)?;
                if retired > 0 {
                    let group = changes
                        .dropped
                        .iter()
                        .find(|(_, dropped, _)| dropped == *route)
                        .and_then(|(group, _, _)| group.as_deref());
                    audit(
                        group,
                        recovery_runner::audit::route_change(
                            route,
                            marmot_forensics::RecoveryRunnerChange::RetiredGone,
                            Some(retired),
                        ),
                    );
                }
            }
            let reopened = app.reopen_returned_recovery_units(|route, relay| {
                carried.contains(&(route.clone(), relay.to_owned()))
            })?;
            recovery_runner::audit::rearmed(
                &audit,
                marmot_forensics::RecoveryRunnerChange::Reopened,
                None,
                reopened,
            );
            Ok::<_, cgka_traits::storage::StorageError>(())
        })();
        if settled.is_err() {
            self.routing.restore_route_changes(changes);
        }
        settled
    }

    /// Settle each routed group's new local copy before the debt turn reads
    /// debt (mdk#2660 row 11). A replacement Welcome (the copy's install epoch
    /// moved and its join epoch was reset) is a rejoin: on every relay of
    /// every route of the group, what was owed or parked below the copy's
    /// standing floor retires as before this copy, never as coverage, and the
    /// group gets one notice. The Welcome time alone never retires anything;
    /// it only bounds what a rejoin retires. Any other copy, and an unknown one
    /// (a record migration 0153 could not decode), settles silently. A suspended
    /// copy settles nothing until it recovers or is replaced, and an ended
    /// group nothing at all. Each copy settles once: storage records it in the
    /// same transaction, so a restart raises no second notice. A relay that
    /// joins a rejoined copy's route later, or returns to it, retires below
    /// the rejoin's floor once at the first turn that carries it. A changed copy
    /// marks [`AppClient::recovery_copy_settled`], so the account worker
    /// announces the notice it raised or cleared. A failed write
    /// returns the error to the runner's local-failure backoff and the next
    /// turn tries again.
    pub(crate) fn settle_recovery_rejoins(
        &mut self,
        app: &SqliteAppStorage,
        now: u64,
    ) -> StorageResult<()> {
        let current = self.current_coverage_routes();
        let mut groups = BTreeMap::<&[u8], Vec<&CurrentRoute>>::new();
        for route in &current {
            if let Some(group_id) = &route.group_id {
                groups.entry(group_id).or_default().push(route);
            }
        }
        // The cache only saves reads. A group with no current route (deleted,
        // or no longer routed) drops its entry and rereads its durable copy if
        // it comes back.
        let state = &mut self.history_recovery.state;
        let mut pending = Vec::new();
        state
            .settled_recovery_copies
            .retain(|group_id, _| groups.contains_key(group_id.as_slice()));
        for (group_id, routes) in groups {
            let carried = routes
                .iter()
                .map(|current| {
                    let mut relays = current.required.clone();
                    relays.extend(current.best_effort.iter().cloned());
                    (current.route.clone(), relays)
                })
                .collect::<Vec<_>>();
            let gid = cgka_traits::GroupId::new(group_id.to_vec());
            let committed_generation = self
                .engine_storage
                .group_write_generation(&gid)
                .map(|generation| generation.committed);
            if let Some(committed_generation) = committed_generation
                && state
                    .settled_recovery_copies
                    .get(group_id)
                    .is_some_and(|settled| {
                        settled.committed_generation == committed_generation
                            && settled.carried == carried
                    })
            {
                continue;
            }
            // Drop any stale entry before fallible work so a read or write
            // failure retries on the next turn instead of serving stale state.
            let previous = state.settled_recovery_copies.remove(group_id);
            let group = match self.engine_storage.get_group(&gid) {
                Ok(group) => group,
                Err(StorageError::NotFound) => continue,
                Err(error) => return Err(error),
            };
            if group.is_terminal() {
                continue;
            }
            let install = group.local_copy_install_epoch.0;
            let welcome_created_at = group.local_copy_welcome_created_at.map(|ts| ts.0);
            let already_settled = previous.is_some_and(|settled| {
                settled.install_epoch == install && settled.carried == carried
            });
            let mut first_copy = false;
            if !already_settled {
                match app.recovery_copy(group_id)? {
                    Some(RecoveryCopy::Settled(settled)) if settled == install => {
                        let relays = app.retire_before_recovery_copy(group_id, &carried)?;
                        if relays > 0 {
                            tracing::info!(target: TARGET, method = "settle_recovery_rejoins",
                                relays,
                                "rejoined group's history before its copy retired on a later relay");
                        }
                    }
                    Some(RecoveryCopy::Unknown) => app.record_recovery_copy(group_id, install)?,
                    _ if group.unrecoverable => continue,
                    _ if group.join_epoch.0 == 0 && install > 0 => {
                        let floor = welcome_floor_at(welcome_created_at, now)
                            .unwrap_or(0)
                            .max(retention_floor(now));
                        if app.settle_recovery_rejoin(&RecoveryRejoin {
                            group_id,
                            install_epoch: install,
                            routes: &carried,
                            floor_seconds: floor,
                            now_seconds: now,
                        })? {
                            state.recovery_copy_settled = true;
                            tracing::info!(target: TARGET, method = "settle_recovery_rejoins",
                                routes = carried.len(),
                                "rejoined group's history before its new copy retired");
                        }
                    }
                    None => first_copy = true,
                    Some(_) => {
                        app.record_recovery_copy(group_id, install)?;
                        state.recovery_copy_settled = true;
                    }
                }
            }
            let cache =
                committed_generation.map(|committed_generation| super::SettledRecoveryCopy {
                    install_epoch: install,
                    local_epoch: group.epoch.0,
                    committed_generation,
                    welcome_created_at,
                    unrecoverable: group.unrecoverable,
                    carried,
                });
            if first_copy {
                pending.push(FirstCopy {
                    group_id,
                    install_epoch: install,
                    cache,
                });
                if pending.len() == FIRST_COPY_BATCH_SIZE {
                    record_first_copies(app, &mut pending, state)?;
                }
            } else if let Some(cache) = cache {
                state
                    .settled_recovery_copies
                    .insert(group_id.to_vec(), cache);
            }
        }
        record_first_copies(app, &mut pending, state)
    }

    /// Whether the ledger proves `group_id`'s history up to `now` on every
    /// relay that certifies it (mdk#2628 item 3.6b-2): the group has a current
    /// route, and on each of its routes nothing is staged, the route has a
    /// goal and at least one required relay, and each required relay covers
    /// that goal through its owed second, as the recovery runner reads it.
    /// Parked, dismissed and route-gone spans stay owed, so a route whose
    /// recovery gave up is never proved; what a rejoin retired as before this
    /// copy is not this copy's to prove (mdk#2660 row 11).
    pub(crate) async fn group_history_proved(
        &self,
        group_id: &[u8],
        now: u64,
    ) -> Result<bool, AppError> {
        let routes = self
            .current_coverage_routes()
            .into_iter()
            .filter(|current| current.group_id.as_deref() == Some(group_id))
            .collect::<Vec<_>>();
        if routes.is_empty() {
            return Ok(false);
        }
        let app = self.coverage_storage()?.app_storage();
        let staged = app.staged_recovery_routes()?;
        let tails = self.recovery_runner_live_tails(&app, now).await;
        for current in &routes {
            if current.required.is_empty()
                || staged.contains(&current.route)
                || app.recovery_coverage_goal(&current.route)?.is_none()
            {
                return Ok(false);
            }
            let checked_until = current.goal_until.map_or(now, |until| until.min(now));
            for relay in &current.required {
                let until = checked_until.min(tails.owed_until(&current.route, relay, now));
                if !app
                    .recovery_copy_debt(&current.route, relay, until)?
                    .is_empty()
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// The last second of `group_id`'s history that a parked remainder on one
    /// of its current routes still owes: debt the retention floor overtook,
    /// which [`Self::group_history_proved`] does not read, since it lasts
    /// until a rejoin or the route's end clears it.
    pub(crate) fn group_parked_until(&self, group_id: &[u8]) -> Result<Option<u64>, AppError> {
        let routes = self
            .current_coverage_routes()
            .into_iter()
            .filter(|current| current.group_id.as_deref() == Some(group_id))
            .map(|current| current.route)
            .collect::<Vec<_>>();
        Ok(self
            .coverage_storage()?
            .app_storage()
            .recovery_coverage_remainders()?
            .into_iter()
            .filter(|remainder| routes.contains(&remainder.route))
            .map(|remainder| remainder.range.until_seconds)
            .max())
    }

    /// Whether the group's local copy is Unrecoverable, which suspends its
    /// recovery (mdk#2660 section 6). A group whose record cannot be read is
    /// not suspended; one not hydrated yet reads its stored record
    /// ([`Self::unrecoverable_fact`]).
    pub(crate) fn group_unrecoverable(&self, group_id: &[u8]) -> bool {
        use super::history_notices::{GroupFacts, LiveFacts};
        LiveFacts(self).unrecoverable(group_id).value
    }

    fn coverage_storage(&self) -> Result<storage_sqlite::SqliteAccountStorage, AppError> {
        self.app.account_storage(&self.state.label)
    }

    /// Widen `routes`' goals to `floor` and wake the recovery runner to read
    /// its ledger again. Only the runner's own routing-change settlement
    /// widens directly without a wake: that turn immediately reads the debt.
    fn widen_coverage_goals(
        &self,
        app: &SqliteAppStorage,
        routes: &[TransportReconciliationRoute],
        floor: u64,
    ) -> cgka_traits::storage::StorageResult<()> {
        app.widen_recovery_coverage_goals(routes, floor, storage_sqlite::CopyFloorReason::Clamp)?;
        self.wake_recovery_runner();
        Ok(())
    }

    /// Where a current route's standing goal starts: the retention floor,
    /// or for a group route whose copy has a Welcome time, that time less the
    /// clock-skew allowance when it is later. The Welcome time is only a hint
    /// (`Group::local_copy_welcome_created_at`): it starts goals and never
    /// retires, un-covers or drops debt by itself, so loss, released receipts
    /// and explicit repair keep their own floors, and a goal already lower
    /// stays. Only a rejoin retires below this floor
    /// ([`Self::settle_recovery_rejoins`]).
    /// A Welcome time after `now` (the joining clock ran fast) is ignored, even
    /// one inside the allowance, or the goal would start minutes ago and never
    /// owe the window.
    fn standing_floor(&self, current: &CurrentRoute, now: u64) -> StorageResult<u64> {
        let welcome = match &current.group_id {
            Some(group) => match self
                .engine_storage
                .get_group(&cgka_traits::GroupId::new(group.clone()))
            {
                Ok(group) => group.local_copy_welcome_created_at,
                Err(StorageError::NotFound) => None,
                Err(error) => return Err(error),
            },
            None => None,
        };
        Ok(welcome_floor_at(welcome.map(|welcome| welcome.0), now)
            .unwrap_or(0)
            .max(retention_floor(now)))
    }

    /// Group standing goals by floor so one write can widen each set.
    fn standing_goals(
        &self,
        routes: &[CurrentRoute],
        now: u64,
    ) -> StorageResult<BTreeMap<u64, Vec<TransportReconciliationRoute>>> {
        let mut by_floor = std::collections::BTreeMap::<u64, Vec<_>>::new();
        for current in routes {
            by_floor
                .entry(self.standing_floor(current, now)?)
                .or_default()
                .push(current.route.clone());
        }
        Ok(by_floor)
    }

    /// Widen each current route's goal to its standing floor and wake the
    /// runner. Its own routing-change turn uses the same grouping without a
    /// wake: that turn already reads what it widened.
    fn widen_standing_goals(
        &self,
        app: &SqliteAppStorage,
        routes: &[CurrentRoute],
        now: u64,
    ) -> Result<(), AppError> {
        for (floor, routes) in self.standing_goals(routes, now)? {
            self.widen_coverage_goals(app, &routes, floor)?;
        }
        Ok(())
    }

    /// Every open owes each current route's retained window, even with a
    /// transport cursor. Durable coverage leaves only its unproven restart
    /// gap as debt. Widen the ledger directly: an IncrementalHistory request
    /// would also give the old comparison owner work in the hybrid. The
    /// runner's first routing-change turn retries a failed best-effort write.
    /// The runner's first prune takes its floor from the same clock reading,
    /// so what slides out of the window before it stays owed for the sweep
    /// rather than parked.
    pub(crate) fn record_open_coverage_goals(&mut self) {
        let now = self.wall_now_seconds();
        self.history_recovery.state.runner_prune_clock = now;
        let current = self.current_coverage_routes();
        let result = self
            .coverage_storage()
            .and_then(|storage| self.widen_standing_goals(&storage.app_storage(), &current, now));
        if let Err(error) = result {
            log_failure("record_open_coverage_goals", &error);
        }
    }

    /// Record what live REQs prove, as live boundaries on each relay that
    /// admitted its REQ's whole original window and counted its stored events
    /// before EOSE: from [`live_boundary_since`] through the second before the
    /// REQ went out, once per generation. Then find each healthy generation's
    /// provisional tail
    /// ([`LiveTails`]). Healthy means the cursor seal's guards: input placed,
    /// no loss or spill hand-off pending. Loss may have dropped what a
    /// generation delivered on the routes it names (every route when it names
    /// none), so those routes prove nothing again there (see
    /// [`LiveCoverage`]). Storage keeps released seconds
    /// out of every live boundary.
    pub(crate) async fn record_native_coverage(&self, app: &SqliteAppStorage) {
        self.record_native_coverage_at(app, self.wall_now_seconds())
            .await;
    }

    pub(crate) async fn record_native_coverage_at(&self, app: &SqliteAppStorage, now: u64) {
        let _ = self.record_native_coverage_observing(app, now).await;
    }

    async fn record_native_coverage_observing(
        &self,
        app: &SqliteAppStorage,
        now: u64,
    ) -> Option<LiveCountRead> {
        let block_in_place = self.runtime.block_in_place_on_multi_thread();
        let mut live = self.history_recovery.state.live_coverage.lock().await;
        live.tails = LiveTails::default();
        // Before the adapter: whatever this observation sees for the first
        // time began after this mark.
        let previous_mark = live.mark;
        let (mark, lost) =
            coverage_result(crate::runtime::maybe_block_in_place(block_in_place, || {
                let mark = app.recovery_coverage_mark()?;
                let lost = match previous_mark {
                    Some(previous) => app.recovery_coverage_lost_since(previous)?,
                    None => None,
                };
                Ok((mark, lost))
            }))?;
        let (input_placed, facts, present, mut live_read) = {
            let observation = self.adapter.replay_admission().await;
            let (input_placed, facts, present) =
                observe_live_counts(&observation, self.app.vouches_for_relay_replies());
            let live_read = live_count_read(&observation, &facts);
            (input_placed, facts, present, live_read)
        };
        live.broken.retain(|key, _| present.contains_key(key));
        live.settled.retain(|key, _| present.contains_key(key));
        live.break_reached(&present, lost.as_deref());
        live.mark = Some(mark);
        if !input_placed || self.delivery_loss_blocks_cursor() {
            return Some(live_read);
        }
        let durable = live.durable(&facts);
        let slices = durable
            .iter()
            .filter_map(|(fact, range, routes)| range.map(|range| (fact, range, routes)))
            .flat_map(|(fact, (since, until), routes)| {
                routes.iter().map(move |route| RecoveryCoverageSlice {
                    route,
                    relay: &fact.key.1,
                    since_seconds: since,
                    until_seconds: until,
                    proof: RecoveryCoverageProof::LiveBoundary,
                })
            })
            .collect::<Vec<_>>();
        let facts = if slices.is_empty() {
            // No SQLite coverage write is needed, so skip the write transaction
            // and the second adapter observation. Keep the cheap post-read
            // un-cover check (no adapter lock) so loss imported during the
            // first observation still breaks affected tails and withholds
            // marking affected `durable` entries as settled.
            let Some(lost) =
                coverage_result(crate::runtime::maybe_block_in_place(block_in_place, || {
                    app.recovery_coverage_lost_since(mark)
                }))
            else {
                return Some(live_read);
            };
            live.break_reached(&present, lost.as_deref());
            if self.delivery_loss_blocks_cursor() {
                return Some(live_read);
            }
            for (fact, _, mut routes) in durable {
                routes.retain(|route| !live.route_broken(&fact.key, route));
                if !routes.is_empty() {
                    live.settled
                        .entry(fact.key.clone())
                        .or_default()
                        .extend(routes.into_iter().cloned());
                }
            }
            facts
                .into_iter()
                .filter(|fact| !fact.ended)
                .collect::<Vec<_>>()
        } else {
            let recorded =
                coverage_result(crate::runtime::maybe_block_in_place(block_in_place, || {
                    if !app.record_recovery_coverage_since(&slices, now, mark)? {
                        return Ok(None);
                    }
                    Ok(Some(app.recovery_coverage_lost_since(mark)?))
                }));
            match recorded {
                Some(Some(lost)) => {
                    for (fact, _, routes) in &durable {
                        live.settled
                            .entry(fact.key.clone())
                            .or_default()
                            .extend(routes.iter().map(|route| (*route).clone()));
                    }
                    // Loss imported while the adapter was read may have reached routes
                    // of a generation this observation saw: the write left their seconds
                    // out, and they get no tail either.
                    live.break_reached(&present, lost.as_deref());
                }
                Some(None) => {
                    tracing::debug!(target: TARGET, method = "record_native_coverage",
                        slices = slices.len(), "un-cover log no longer reaches the observation's mark");
                    return Some(live_read);
                }
                None => return Some(live_read),
            }
            // The adapter may also have ended a generation while the ledger was
            // written (a `CLOSED` or reconnect it processed meanwhile): a tail
            // stands only on a generation it still reports streaming, with the
            // count this observation saw. Reuse this observation's `LiveCountRead`
            // so `host.rs` does not acquire the adapter lock a third time.
            let (input_placed, streaming, fresh_read) = {
                let observation = self.adapter.replay_admission().await;
                let (input_placed, streaming, _) =
                    observe_live_counts(&observation, self.app.vouches_for_relay_replies());
                let fresh_read = live_count_read(&observation, &streaming);
                (input_placed, streaming, fresh_read)
            };
            live_read = fresh_read;
            if !input_placed || self.delivery_loss_blocks_cursor() {
                return Some(live_read);
            }
            facts
                .into_iter()
                .filter(|fact| {
                    streaming
                        .iter()
                        .any(|now| now.key == fact.key && now.count == fact.count && !now.ended)
                })
                .collect::<Vec<_>>()
        };
        // While the ledger stands still, observations share one read of the
        // released bounds instead of each asking for every quiet route's.
        let current_routes: BTreeSet<TransportReconciliationRoute> = facts
            .iter()
            .flat_map(|fact| fact.routes.iter().cloned())
            .collect();
        let cached = live.released_cache.take();
        let Some(Some(released)) =
            coverage_result(crate::runtime::maybe_block_in_place(block_in_place, || {
                CachedReleasedBounds::read(app, cached, &current_routes)
            }))
        else {
            // No tail this time, so everything past the recorded boundaries
            // stays owed.
            return Some(live_read);
        };
        live.tails = live.tails(&facts, &released.bounds);
        live.released_cache = Some(released);
        Some(live_read)
    }

    /// The live tails now: observes the adapter as
    /// [`Self::record_native_coverage_at`] does, then returns what it found.
    pub(crate) async fn live_tails(&self, app: &SqliteAppStorage, now: u64) -> LiveTails {
        self.record_native_coverage_at(app, now).await;
        self.current_live_tails().await
    }

    async fn current_live_tails(&self) -> LiveTails {
        self.history_recovery
            .state
            .live_coverage
            .lock()
            .await
            .tails
            .clone()
    }

    /// Update live coverage and return both the live tails and the live-count
    /// snapshot captured during the recorder's last adapter observation (falling
    /// back to a fresh read if the recorder returned early before observing),
    /// avoiding an extra adapter lock acquisition in `debt_turn`.
    pub(crate) async fn live_state(
        &self,
        app: &SqliteAppStorage,
        now: u64,
    ) -> (LiveTails, LiveCountRead) {
        let live_read = self.record_native_coverage_observing(app, now).await;
        let tails = self.current_live_tails().await;
        let live_read = match live_read {
            Some(read) => read,
            None => self.recovery_runner_live_counts().await,
        };
        (tails, live_read)
    }
}

#[cfg(test)]
#[path = "recovery_coverage/scenario_tests.rs"]
pub(in crate::client) mod scenario_tests;

#[cfg(test)]
#[path = "recovery_coverage/live_boundary_tests.rs"]
mod live_boundary_tests;
