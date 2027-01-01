//! Admission from staging (mdk#2660 phase 4, PR 4b).
//!
//! A sweep stages what it proves; admission hands it to the account's
//! recovered-ingest path, so within an MLS group one relay's newer ciphertext
//! never goes ahead of another relay's older history:
//!
//! - **The frontier.** A group's staged events, across its current and
//!   retained routes, are released oldest first by `(created_at, id)` below
//!   its admission frontier: the lowest position among the group's required
//!   relays that still owe it history. A unit's position is the first second
//!   it owes after its live tail.
//! - **Leaving the frontier.** A unit stops holding the frontier once its
//!   last quantum ended without progress (no progress, unreachable, refused)
//!   or stopped on the first second it owes because its relay cannot prove
//!   it (saturated, even after advancing): under the caps the relay
//!   published, or, with none read, by the relay's own answer for that second
//!   (mdk#3264). It also leaves while its relay cools down or it is broken or
//!   retired. An answer its deadline cut saturates nothing.
//!   What it stages later is late input. When no unit serves its group (each
//!   has left, and none is an active one with nothing left to fetch), the
//!   group is stranded: each of its units still pursuing its debt holds the
//!   frontier again, so nothing newer opens ahead of history its relay may
//!   still return, through unreachable spells, cooldowns and answers cut
//!   short. A saturated unit's relay cannot give that second while its caps
//!   stand (asking again stops there), and a broken unit's debt is parked, so
//!   neither holds anything. Saturation names its second: a unit that owes an
//!   earlier one first, or whose relay publishes other caps, pursues again.
//! - **Backpressure.** A relay at a group's staging bound (its events or
//!   bytes for the group), or any relay while the account is at its own, is
//!   not eligible while another unit holds the group's frontier, until that
//!   laggard advances or leaves. A debt unit at the frontier is never held
//!   back, so the runner never waits on itself. A re-check never moves the
//!   frontier, so it has no such exemption. What a route the runner no longer
//!   lists staged is given back, its seconds owed again on that route, so it
//!   never holds the account's bound.
//! - **Stalls.** Nothing is fetched for a group admission cannot drain: one
//!   held behind a staged event the engine kept no trace of (other than one
//!   it refused for resources, which is let go of), or every group
//!   while admission waits after local failures. Its sweeps and re-checks
//!   wait until the hold or the wait ends, so the staging bounds hold while
//!   admission can drain the group.
//! - **The fence.** Only capture debt holds a group's live frames: the part
//!   `[since, oldest seen]` of a live REQ's range that its relay's non-empty
//!   count left unproven. An empty count's range is cold-start debt, owed but
//!   never fencing, and so are loss, re-check and epoch-gap debt. A group's
//!   held frames are released below the first second its fencing units still
//!   owe in their capture debt or still awaiting admission inside the capture.
//!   A unit off the frontier does not fence unfetched debt, but an already
//!   fetched capture prefix still reaches the engine before newer live input.
//!   A stranded group's units are back on its frontier, so they fence it.
//!   Each unit keeps every capture range it still owes
//!   durably, so the hold comes back after a restart, when the counts are
//!   gone.
//!
//! Each admission turn ingests at most a few events in one worker command,
//! so the worker serves commands and live input between bounded batches. An
//! event the engine refused for its group's resources is let go of, still
//! covered, and its group goes on past it: the engine refuses only what it
//! could not open under any key the group holds, so nothing newer of the group
//! is opened out of order past it, and holding the group would hold its
//! fetches, its live frames and the account's cursor until its deferred input
//! drained, which a group whose epoch does not move never does. Any other
//! event the engine keeps no trace of stays staged, and its group waits behind
//! it on the local-failure backoff, stalled; other groups go on.
//!
//! The inbox is admitted as a group of its own, under the same frontier and
//! bounds. It never fences: no live frames wait on its history.
//!
//! Nothing runs this before the switch-over (PR 5), which maps the coverage
//! recorder's live count facts into [`LiveCount`] and has the adapter's hold
//! read [`live_fences`] in place of owner capture.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use cgka_traits::storage::StorageResult;
use storage_sqlite::{
    RecoveryCoverageRange, RecoveryStagedUsage, RecoveryUnit, RecoveryUnitState,
    StagedRecoveryEvent, StagedRecoverySettlement, TransportReconciliationRoute,
};

use super::policy::{BackoffMap, RecoveryStagingBounds};
use super::select::suspended;
use super::{
    DebtTurn, PassBound, PrepareExit, RecoveryRunner, RecoveryRunnerPolicy, RunnerHost,
    RunnerRoute, TARGET, UnitKey,
};
use crate::AppError;

/// Staging reads seconds as SQLite integers: a group no unit holds back is
/// read below this.
const NO_FRONTIER: u64 = i64::MAX.unsigned_abs();

/// One live REQ's count on one relay, as the fence reads it. PR 5 maps the
/// coverage recorder's live count facts into these. Not `Debug`: it carries
/// routes and the relay.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct LiveCount {
    /// The routes its filter carries.
    pub(crate) routes: Vec<TransportReconciliationRoute>,
    /// The relay, spelled as the ledger spells it.
    pub(crate) relay: String,
    /// The REQ's `since`.
    pub(crate) since: u64,
    /// The oldest stored event the relay sent before its EOSE; `None` when
    /// it sent none.
    pub(crate) oldest_seen: Option<u64>,
}

impl LiveCount {
    /// What it left unproven: `[since, oldest seen]`. An empty count leaves
    /// no capture debt.
    pub(super) fn capture(&self) -> Option<RecoveryCoverageRange> {
        let oldest = self.oldest_seen?;
        (oldest >= self.since).then_some(RecoveryCoverageRange {
            since_seconds: self.since,
            until_seconds: oldest,
        })
    }
}

/// Cached live-fence output along with any fenced groups whose status (held or
/// omitted) can change purely from the wall clock reaching `expires_at` (e.g. a
/// relay cooldown expiring or a tail-less active/pursued member without debt
/// starting to owe).
#[derive(Clone)]
pub(super) struct LiveFenceSnapshot {
    pub(super) fences: Vec<LiveFence>,
    pub(super) clock_sensitive: Vec<(Vec<TransportReconciliationRoute>, u64)>,
}

/// How far a fenced group's held live frames may be released. Not `Debug`:
/// it carries routes.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct LiveFence {
    /// The group's routes.
    pub(crate) routes: Vec<TransportReconciliationRoute>,
    /// Frames sent before this second may be released; the rest wait.
    pub(crate) release_before: u64,
}

/// What the engine did with one staged delivery. PR 5 maps the account's
/// recovered-ingest result into this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Admitted {
    /// It holds the event, or held it already.
    Kept,
    /// It kept no trace of it (for a group it does not know), so the event
    /// stays fetchable.
    NoTrace,
    /// It could not open it and had no room to keep it for later: refused for
    /// its group's resources after a failed peel. It keeps no trace of it
    /// either, so a later delivery of the event still reaches it. A
    /// quarantined group's refusal is `NoTrace`: its gate refuses unopened.
    Refused,
}

/// Which group a route belongs to: its MLS group, or the route alone when it
/// names none.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum GroupKey {
    Group(Vec<u8>),
    Route(TransportReconciliationRoute),
}

fn group_key(route: &RunnerRoute) -> GroupKey {
    route
        .group_id
        .clone()
        .map_or_else(|| GroupKey::Route(route.route.clone()), GroupKey::Group)
}

/// The groups admission cannot drain: every group while admission waits
/// after local failures, else those held behind a staged event the engine
/// kept no trace of. Not `Debug`: it carries group ids.
#[derive(Clone, Default)]
pub(super) struct Stalled {
    all: bool,
    groups: BTreeSet<GroupKey>,
}

impl Stalled {
    /// Whether `route`'s group is stalled: nothing is fetched for it.
    pub(super) fn holds(&self, route: &RunnerRoute) -> bool {
        self.all || self.groups.contains(&group_key(route))
    }
}

/// One required (route, relay) of a group, as one debt turn reads it.
struct Member {
    key: UnitKey,
    /// The first second it owes after its live tail.
    position: Option<u64>,
    /// Whether it left the frontier as a failed source.
    left: bool,
    /// Whether it serves its group: it has not left, or it is active with
    /// nothing left to fetch, whatever its last answer was.
    serves: bool,
    /// Whether its unit still pursues history its relay may return: it is
    /// neither broken nor saturated.
    pursued: bool,
    on_frontier: bool,
    /// The capture ranges it keeps durably.
    stored: Vec<RecoveryCoverageRange>,
    /// Its capture ranges that it still owes, and the first second it owes
    /// in them.
    fences: Vec<RecoveryCoverageRange>,
    first_owed: Option<u64>,
    /// Fetched but not yet admitted input inside this member's capture.
    /// Coverage can finish before this prefix reaches the engine.
    first_staged: Option<u64>,
}

impl Member {
    /// Below which second it lets its group's live frames go, if it holds
    /// them.
    fn holds_live_frames(&self) -> Option<u64> {
        self.first_owed
            .filter(|_| self.on_frontier)
            .into_iter()
            .chain(self.first_staged)
            .min()
    }
}

struct Group {
    routes: Vec<TransportReconciliationRoute>,
    members: Vec<Member>,
    /// Earliest wall-clock second at which this group's `release_before()` can
    /// change solely from clock progression (without DB writes, ticket changes,
    /// or route/tail changes).
    clock_expires_at: Option<u64>,
    /// Earliest active relay cooldown expiry across this group's members,
    /// combined lazily with debt-free member frontier growth for paused
    /// blocked-staging caching.
    frontier_cooldown_expires_at: Option<u64>,
}

impl Group {
    fn frontier(&self) -> Option<u64> {
        self.members
            .iter()
            .filter(|member| member.on_frontier)
            .filter_map(|member| member.position)
            .min()
    }

    fn release_before(&self) -> Option<u64> {
        self.members
            .iter()
            .filter_map(Member::holds_live_frames)
            .min()
    }
}

/// The account's groups as one debt turn reads them, each on first use.
type StoredFenceMap = BTreeMap<UnitKey, Vec<RecoveryCoverageRange>>;

pub(crate) struct Admission<'t> {
    turn: DebtTurn<'t>,
    /// Each group's routes, and the group of each. A suspended group is
    /// left out, as an unlisted one is: its staged events would only fill
    /// the frozen copy's deferred input, so they are given back and owed
    /// again, and it holds no frontier, staging bound or fence.
    groups: BTreeMap<GroupKey, Vec<&'t RunnerRoute>>,
    route_groups: BTreeMap<&'t TransportReconciliationRoute, GroupKey>,
    /// The ranges the turn's live counts left unproven, by (route, relay).
    captures: BTreeMap<(&'t TransportReconciliationRoute, &'t str), Vec<RecoveryCoverageRange>>,
    read: BTreeMap<GroupKey, Group>,
    /// Relays whose health says they left the frontier this turn, plus any
    /// active cooldown expiry second (`Some(until)` when `until > turn.now`).
    relays_left: BTreeMap<&'t str, (bool, Option<u64>)>,
    /// The ranges each unit keeps fenced, the account's staging, and the
    /// given-up `EpochGap` groups, once read.
    fenced: Option<BTreeMap<UnitKey, Vec<RecoveryCoverageRange>>>,
    staged: Option<RecoveryStagedUsage>,
    staged_routes: Option<BTreeSet<TransportReconciliationRoute>>,
    given_up_groups: Option<BTreeSet<Vec<u8>>>,
    /// Set when `invalidate_fences`, `invalidate_staged`, or `invalidate_all`
    /// runs within this turn (not `invalidate_debt`, which `select::begin_batch`
    /// calls unconditionally after `record_recovery_relay_caps`).
    fences_or_staged_invalidated: bool,
    /// When a paused background turn (`maintenance_paused = true`) scopes its
    /// fence/debt work to a subset of routes, this holds those routes (plus any
    /// routes with live captures or staged recovery events) so the host can
    /// refresh only the affected groups' live fences and reuse the previous
    /// snapshot for unchanged quiet groups.
    paused_refresh_scope: Option<BTreeSet<TransportReconciliationRoute>>,
    /// Exact count of non-uncover fence trigger firings committed by this
    /// `Admission` instance's own fence writes (`record_fences_for_scope`,
    /// both scoped and unscoped). Used by the host to distinguish this turn's
    /// in-place updated fence writes from unattributed concurrent mutations.
    own_fence_non_uncover_delta: u64,
    /// Per-route `(RunnerRoute metadata, required-relay tails)` fingerprints
    /// computed once from `turn.routes`/`turn.tails` and shared between the
    /// survey's status-diff check and the host's trailing live-fence
    /// invalidation check.
    route_fingerprints: Option<Arc<BTreeMap<TransportReconciliationRoute, u64>>>,
}

impl<'t> Admission<'t> {
    pub(crate) fn new(turn: &DebtTurn<'t>) -> Self {
        let mut groups: BTreeMap<GroupKey, Vec<&RunnerRoute>> = BTreeMap::new();
        let mut route_groups = BTreeMap::new();
        for route in turn.routes.iter().filter(|route| !suspended(route)) {
            let key = group_key(route);
            route_groups.insert(&route.route, key.clone());
            groups.entry(key).or_default().push(route);
        }
        let mut captures: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for count in turn.live_counts {
            if let Some(capture) = count.capture() {
                for route in &count.routes {
                    captures
                        .entry((route, count.relay.as_str()))
                        .or_default()
                        .push(capture);
                }
            }
        }
        Self {
            turn: *turn,
            groups,
            route_groups,
            captures,
            read: BTreeMap::new(),
            relays_left: BTreeMap::new(),
            fenced: None,
            staged: None,
            staged_routes: None,
            given_up_groups: None,
            fences_or_staged_invalidated: false,
            paused_refresh_scope: None,
            own_fence_non_uncover_delta: 0,
            route_fingerprints: None,
        }
    }

    pub(super) fn own_fence_non_uncover_delta(&self) -> u64 {
        self.own_fence_non_uncover_delta
    }

    pub(super) fn set_paused_refresh_scope(
        &mut self,
        routes: BTreeSet<TransportReconciliationRoute>,
    ) {
        self.paused_refresh_scope = Some(routes);
    }

    pub(super) fn take_paused_refresh_scope(
        &mut self,
    ) -> Option<BTreeSet<TransportReconciliationRoute>> {
        self.paused_refresh_scope.take()
    }

    /// Computes and caches per-route `(RunnerRoute, live-tail)` fingerprints
    /// once for this debt turn so both survey status diffing and host fence
    /// invalidation reuse the same hashes.
    pub(super) fn route_fingerprints(
        &mut self,
    ) -> &Arc<BTreeMap<TransportReconciliationRoute, u64>> {
        let turn = &self.turn;
        self.route_fingerprints.get_or_insert_with(|| {
            Arc::new(super::host::route_fingerprints(turn.routes, turn.tails))
        })
    }

    pub(super) fn take_route_fingerprints(
        &mut self,
    ) -> Option<Arc<BTreeMap<TransportReconciliationRoute, u64>>> {
        self.route_fingerprints.take()
    }

    /// Clear cached per-group debt/frontier snapshots after a write mutates
    /// goals, coverage, spans, unit state, or relay caps within this turn.
    pub(super) fn invalidate_debt(&mut self) {
        self.read.clear();
        self.given_up_groups = None;
    }

    /// Clear cached stored fences and per-group snapshots after writing
    /// `account_recovery_unit_fences` within this turn.
    pub(super) fn invalidate_fences(&mut self) {
        self.fenced = None;
        self.read.clear();
        self.fences_or_staged_invalidated = true;
    }

    /// Clear cached staging totals and per-group snapshots after reclaiming or
    /// discarding rows from `account_recovery_staged` within this turn.
    pub(super) fn invalidate_staged(&mut self) {
        self.staged = None;
        self.staged_routes = None;
        self.read.clear();
        self.fences_or_staged_invalidated = true;
    }

    /// Clear all cached reads in this `Admission`.
    pub(super) fn invalidate_all(&mut self) {
        self.read.clear();
        self.relays_left.clear();
        self.fenced = None;
        self.staged = None;
        self.staged_routes = None;
        self.given_up_groups = None;
        self.fences_or_staged_invalidated = true;
    }

    /// Whether a write in this turn invalidated cached fences or staging rows.
    pub(super) fn fences_or_staged_invalidated(&self) -> bool {
        self.fences_or_staged_invalidated
    }

    /// Groups whose durable `EpochGap` recovery has given up (parked or
    /// user-dismissed) and whose local epoch has not moved past the stalled
    /// epoch, cached for this turn.
    pub(super) fn given_up_groups(&mut self) -> StorageResult<BTreeSet<Vec<u8>>> {
        if self.given_up_groups.is_none() {
            self.given_up_groups = Some(super::epoch_gap::given_up_groups(&self.turn)?);
        }
        Ok(self.given_up_groups.clone().unwrap_or_default())
    }

    /// Keyed check whether a single group's durable `EpochGap` has given up,
    /// avoiding a full-table scan of `account_recovery_epoch_gaps` on scoped
    /// paused wakes.
    fn is_group_given_up(&self, group_id: &[u8]) -> StorageResult<bool> {
        if self.turn.repair_until.is_some() {
            return Ok(false);
        }
        if let Some(given_up) = &self.given_up_groups {
            return Ok(given_up.contains(group_id));
        }
        let local_epoch = self
            .groups
            .get(&GroupKey::Group(group_id.to_vec()))
            .into_iter()
            .flatten()
            .filter_map(|route| route.local_epoch)
            .max();
        self.turn
            .app
            .recovery_epoch_gap_given_up(group_id, local_epoch)
    }

    /// Keyed variant of [`Self::given_up_groups`] for a small set of routes
    /// (such as paused held-frame surveys): checks only the groups owning
    /// `routes` via `recovery_epoch_gap_given_up` instead of scanning every
    /// quiet group's parked epoch gaps.
    pub(super) fn given_up_groups_for_scope(
        &self,
        routes: &BTreeSet<TransportReconciliationRoute>,
    ) -> StorageResult<BTreeSet<Vec<u8>>> {
        if self.turn.repair_until.is_some() || routes.is_empty() {
            return Ok(BTreeSet::new());
        }
        let mut checked = BTreeSet::new();
        let mut given_up = BTreeSet::new();
        for route in routes {
            if let Some(GroupKey::Group(group_id)) = self.route_groups.get(route)
                && checked.insert(group_id.clone())
                && self.is_group_given_up(group_id)?
            {
                given_up.insert(group_id.clone());
            }
        }
        Ok(given_up)
    }

    /// Whether staging holds `key` back: its relay is at the group's staging
    /// bound, or the account at its own, while the group has a frontier. A
    /// debt unit holding the frontier is exempt (`moves_frontier`); a
    /// re-check, which never moves it, is not.
    pub(super) fn backpressured(
        &mut self,
        key: &UnitKey,
        bounds: &RecoveryStagingBounds,
        moves_frontier: bool,
    ) -> StorageResult<bool> {
        let Some(group_key) = self.route_groups.get(&key.route).cloned() else {
            return Ok(false);
        };
        let staged = match self.staged {
            Some(staged) => staged,
            None => *self.staged.insert(self.turn.app.staged_recovery_total()?),
        };
        let account_full = staged.bytes >= bounds.account_bytes;
        // No relay's share of a group is at a bound the whole account is
        // under.
        if !account_full && staged.events < bounds.group_events && staged.bytes < bounds.group_bytes
        {
            return Ok(false);
        }
        let group = self.group(&group_key)?;
        let Some(frontier) = group.frontier() else {
            return Ok(false);
        };
        if moves_frontier
            && group.members.iter().any(|member| {
                member.key == *key && member.on_frontier && member.position == Some(frontier)
            })
        {
            return Ok(false);
        }
        if account_full {
            return Ok(true);
        }
        let routes = group.routes.clone();
        let usage = self
            .turn
            .app
            .staged_recovery_usage(&routes, Some(&key.relay))?;
        Ok(usage.events >= bounds.group_events || usage.bytes >= bounds.group_bytes)
    }

    /// Read stored fences for every route belonging to `keys` via keyed
    /// `recovery_unit_fences_for_routes`, returning `None` if the full-account
    /// fence cache `self.fenced` is already populated.
    fn read_scoped_fences_for_keys<'k>(
        &self,
        keys: impl IntoIterator<Item = &'k GroupKey>,
    ) -> StorageResult<Option<StoredFenceMap>> {
        if self.fenced.is_some() {
            return Ok(None);
        }
        let scoped_routes: Vec<TransportReconciliationRoute> = keys
            .into_iter()
            .flat_map(|key| {
                self.groups
                    .get(key)
                    .into_iter()
                    .flatten()
                    .map(|route| route.route.clone())
            })
            .collect();
        let mut fenced = StoredFenceMap::new();
        for fence in self
            .turn
            .app
            .recovery_unit_fences_for_routes(&scoped_routes)?
        {
            fenced
                .entry(UnitKey {
                    route: fence.route,
                    relay: fence.relay,
                })
                .or_default()
                .push(fence.range);
        }
        Ok(Some(fenced))
    }

    /// Resolve the active fenced groups overlapping `allowed` using keyed
    /// per-route fence and epoch-gap reads instead of scanning quiet groups.
    fn scoped_fence_groups(
        &mut self,
        allowed: &BTreeSet<TransportReconciliationRoute>,
    ) -> StorageResult<(BTreeSet<GroupKey>, Option<StoredFenceMap>)> {
        let mut candidate_keys = BTreeSet::new();
        for route in allowed {
            if *route == TransportReconciliationRoute::Inbox {
                continue;
            }
            let Some(key) = self.route_groups.get(route) else {
                continue;
            };
            if candidate_keys.contains(key) {
                continue;
            }
            if let GroupKey::Group(group_id) = key
                && self.is_group_given_up(group_id)?
            {
                continue;
            }
            candidate_keys.insert(key.clone());
        }
        if candidate_keys.is_empty() {
            return Ok((BTreeSet::new(), None));
        }
        let local_fences = self.read_scoped_fences_for_keys(&candidate_keys)?;
        let fenced_map = local_fences
            .as_ref()
            .or(self.fenced.as_ref())
            .expect("either full or scoped fence map is populated");
        let active_keys: BTreeSet<GroupKey> = candidate_keys
            .into_iter()
            .filter(|key| {
                self.groups.get(key).is_some_and(|group_routes| {
                    group_routes.iter().any(|route| {
                        route.required.iter().any(|relay| {
                            self.captures.contains_key(&(&route.route, relay.as_str()))
                                || fenced_map.contains_key(&UnitKey {
                                    route: route.route.clone(),
                                    relay: relay.clone(),
                                })
                        })
                    })
                })
            })
            .collect();
        Ok((active_keys, local_fences))
    }

    /// Every route of each group whose live frames a fence holds: the runner
    /// serves them ahead of unfenced groups in their tier. A route owing older
    /// history outside any capture still holds the group's shared frontier, so
    /// the fence waits on it too. When `scope` is `Some`, inspects only groups
    /// overlapping `scope` via keyed fence and debt reads instead of scanning
    /// quiet groups' armed fences or coverage tables.
    pub(super) fn fenced_routes_for_scope(
        &mut self,
        scope: Option<&BTreeSet<TransportReconciliationRoute>>,
    ) -> StorageResult<BTreeMap<TransportReconciliationRoute, u64>> {
        let mut routes = BTreeMap::new();
        let keys = if let Some(allowed) = scope {
            let (active_keys, local_fences) = self.scoped_fence_groups(allowed)?;
            if active_keys.is_empty() {
                return Ok(routes);
            }
            self.read_groups_inner(&active_keys, true, local_fences.as_ref())?;
            active_keys
        } else {
            let keys = self.fence_groups()?;
            self.read_groups(&keys)?;
            keys
        };
        for key in keys {
            let group = self.group(&key)?;
            let until = group
                .members
                .iter()
                .filter(|member| member.holds_live_frames().is_some())
                .flat_map(|member| &member.fences)
                .map(|range| range.until_seconds)
                .max();
            if let Some(until) = until {
                routes.extend(group.routes.iter().cloned().map(|route| (route, until)));
            }
        }
        Ok(routes)
    }

    #[cfg(test)]
    pub(super) fn live_fences(&mut self) -> StorageResult<Vec<LiveFence>> {
        Ok(self.live_fences_snapshot()?.fences)
    }

    pub(super) fn live_fences_snapshot(&mut self) -> StorageResult<LiveFenceSnapshot> {
        let mut fences = Vec::new();
        let mut clock_sensitive = Vec::new();
        let keys = self.fence_groups()?;
        self.read_groups(&keys)?;
        for key in keys {
            let group = self.group(&key)?;
            if let Some(release_before) = group.release_before() {
                fences.push(LiveFence {
                    routes: group.routes.clone(),
                    release_before,
                });
            }
            if let Some(expires_at) = group.clock_expires_at {
                clock_sensitive.push((group.routes.clone(), expires_at));
            }
        }
        Ok(LiveFenceSnapshot {
            fences,
            clock_sensitive,
        })
    }

    /// Refresh live fences and clock-sensitivity deadlines only for groups
    /// overlapping `scope` via keyed reads, reusing `base` verbatim for all
    /// unchanged quiet groups.
    pub(super) fn live_fences_snapshot_for_scope(
        &mut self,
        base: &LiveFenceSnapshot,
        scope: &BTreeSet<TransportReconciliationRoute>,
    ) -> StorageResult<LiveFenceSnapshot> {
        if scope.is_empty() {
            return Ok(base.clone());
        }
        let mut affected_routes = scope.clone();
        for route in scope {
            if let Some(group_key) = self.route_groups.get(route)
                && let Some(group_routes) = self.groups.get(group_key)
            {
                affected_routes.extend(group_routes.iter().map(|route| route.route.clone()));
            }
        }
        let mut fences: Vec<LiveFence> = base
            .fences
            .iter()
            .filter(|fence| !fence.routes.iter().any(|r| affected_routes.contains(r)))
            .cloned()
            .collect();
        let mut clock_sensitive: Vec<(Vec<TransportReconciliationRoute>, u64)> = base
            .clock_sensitive
            .iter()
            .filter(|(routes, _)| !routes.iter().any(|r| affected_routes.contains(r)))
            .cloned()
            .collect();
        let (active_keys, local_fences) = self.scoped_fence_groups(scope)?;
        if active_keys.is_empty() {
            return Ok(LiveFenceSnapshot {
                fences,
                clock_sensitive,
            });
        }
        self.read_groups_inner(&active_keys, true, local_fences.as_ref())?;
        for key in active_keys {
            let group = self.group(&key)?;
            if let Some(release_before) = group.release_before() {
                fences.push(LiveFence {
                    routes: group.routes.clone(),
                    release_before,
                });
            }
            if let Some(expires_at) = group.clock_expires_at {
                clock_sensitive.push((group.routes.clone(), expires_at));
            }
        }
        Ok(LiveFenceSnapshot {
            fences,
            clock_sensitive,
        })
    }

    /// Keep each unit's owed capture ranges, at most `per_unit`, so the fence
    /// survives a restart, and drop ranges nothing owes any more, or those a
    /// relay no longer required keeps. Batches all updates into one SQLite
    /// transaction and updates cached fences in-place on commit so trailing
    /// `live_fences()` in the same turn does not rescan every fenced group
    /// (only groups whose ranges were coalesced past `per_unit` are evicted).
    /// When `scope` is `Some`, inspects and updates only groups overlapping
    /// `scope` via keyed fence and debt reads.
    pub(super) fn record_fences_for_scope(
        &mut self,
        per_unit: usize,
        scope: Option<&BTreeSet<TransportReconciliationRoute>>,
    ) -> StorageResult<()> {
        let app = self.turn.app;
        let (keys, local_fences) = if let Some(allowed) = scope {
            let (active_keys, local_fences) = self.scoped_fence_groups(allowed)?;
            if active_keys.is_empty() {
                return Ok(());
            }
            self.read_groups_inner(&active_keys, true, local_fences.as_ref())?;
            (active_keys, local_fences)
        } else {
            let keys = self.fence_groups()?;
            self.read_groups(&keys)?;
            (keys, None)
        };
        let mut updates = Vec::new();
        let mut widened_groups = Vec::new();
        for key in &keys {
            let group = self.group(key)?;
            let mut group_widened = false;
            for member in &group.members {
                let fences = bounded(member.fences.clone(), per_unit);
                if fences != member.stored {
                    if fences != member.fences {
                        group_widened = true;
                    }
                    updates.push((member.key.clone(), fences));
                }
            }
            if group_widened {
                widened_groups.push(key.clone());
            }
        }
        let fenced_iter = local_fences
            .as_ref()
            .or(self.fenced.as_ref())
            .into_iter()
            .flat_map(BTreeMap::keys);
        for unit in fenced_iter.filter(|unit| {
            self.route_groups
                .get(&unit.route)
                .filter(|key| keys.contains(*key))
                .and_then(|key| self.read.get(key))
                .is_some_and(|group| !group.members.iter().any(|member| member.key == **unit))
        }) {
            updates.push((unit.clone(), Vec::new()));
        }
        if updates.is_empty() {
            return Ok(());
        }
        match app.with_transaction(|| {
            let before = app.pending_recovery_non_uncover_fence_changes();
            for (unit, fences) in &updates {
                app.set_recovery_unit_fences(&unit.route, &unit.relay, fences)?;
            }
            Ok::<u64, cgka_traits::storage::StorageError>(
                app.pending_recovery_non_uncover_fence_changes()
                    .saturating_sub(before),
            )
        }) {
            Ok(delta) => {
                self.own_fence_non_uncover_delta =
                    self.own_fence_non_uncover_delta.saturating_add(delta);
            }
            Err(error) => {
                // The outer transaction rolled back every update; invalidate
                // cached fence/group snapshots so no caller that catches the error
                // observes stale state in this `Admission`.
                self.invalidate_fences();
                return Err(error);
            }
        }
        if let Some(cached_fenced) = self.fenced.as_mut() {
            for (unit, fences) in &updates {
                if fences.is_empty() {
                    cached_fenced.remove(unit);
                } else {
                    cached_fenced.insert(unit.clone(), fences.clone());
                }
            }
        }
        for (unit, fences) in updates {
            if let Some(group_key) = self.route_groups.get(&unit.route)
                && let Some(group) = self.read.get_mut(group_key)
                && let Some(member) = group.members.iter_mut().find(|member| member.key == unit)
            {
                member.stored = fences;
            }
        }
        for group_key in widened_groups {
            self.read.remove(&group_key);
        }
        Ok(())
    }

    /// When a future-bounded live capture on `(route, relay)` that lacks a
    /// persisted fence covering `[since_seconds, until_seconds]` first owes a
    /// second as the wall clock advances past `turn.now`. Refreshes
    /// `group_key` via keyed reads if `record_fences_for_scope` evicted it
    /// after coalescing sibling fences past `per_unit`. `None` once persisted,
    /// when a standing live tail, a retention cutoff (`goal_until`) or recorded
    /// coverage keeps the clock from making any later second of it owed, or
    /// when the unit is not an active fenced group member.
    fn future_capture_reconcile_at(
        &mut self,
        route: &TransportReconciliationRoute,
        relay: &str,
        since_seconds: u64,
        until_seconds: u64,
    ) -> StorageResult<Option<u64>> {
        if *route == TransportReconciliationRoute::Inbox || until_seconds <= self.turn.now {
            return Ok(None);
        }
        let Some(group_key) = self.route_groups.get(route).cloned() else {
            return Ok(None);
        };
        let Some(runner_route) = self
            .groups
            .get(&group_key)
            .and_then(|routes| routes.iter().find(|candidate| candidate.route == *route))
        else {
            return Ok(None);
        };
        // The clock can only grow owed debt into `(now, until_seconds]` as far
        // as a standing live tail and a retained cutoff let `owed_until` go.
        let owed_through = self
            .turn
            .tails
            .history_end(route, relay)
            .into_iter()
            .chain(runner_route.goal_until)
            .fold(until_seconds, u64::min);
        if owed_through <= self.turn.now {
            return Ok(None);
        }
        if !self.read.contains_key(&group_key)
            && let GroupKey::Group(group_id) = &group_key
            && self.is_group_given_up(group_id)?
        {
            return Ok(None);
        }
        let group = self.group(&group_key)?;
        let Some(member) = group
            .members
            .iter()
            .find(|member| member.key.route == *route && member.key.relay == relay)
        else {
            return Ok(None);
        };
        if member.stored.iter().any(|stored| {
            stored.since_seconds <= since_seconds && stored.until_seconds >= until_seconds
        }) {
            return Ok(None);
        }
        next_owed_second(&self.turn, route, relay, since_seconds, owed_through)
    }

    /// Give back what routes the runner no longer lists, or has suspended,
    /// staged: nothing would admit it, and it would count against the
    /// account's bound for good. Returns the listed routes that still hold
    /// staged events so [`Self::releasable`] avoids a second route-list query.
    fn reclaim_unlisted(&mut self) -> StorageResult<BTreeSet<TransportReconciliationRoute>> {
        let app = self.turn.app;
        let mut listed = BTreeSet::new();
        let mut unlisted = Vec::new();
        for route in app.staged_recovery_routes()? {
            if self.route_groups.contains_key(&route) {
                listed.insert(route);
            } else {
                unlisted.push(route);
            }
        }
        if !unlisted.is_empty() {
            self.invalidate_staged();
            let rows = app.reclaim_staged_recovery_routes(&unlisted)?;
            tracing::debug!(
                target: TARGET,
                method = "reclaim_unlisted",
                routes = unlisted.len(),
                rows = rows,
            );
        }
        self.staged_routes = Some(listed.clone());
        Ok(listed)
    }

    /// Whether `group_id` has any staged events ready for admission below its
    /// ordinary admission frontier, using keyed reads scoped only to
    /// `group_id`. Honors the existing frontier invariant (including
    /// stranded-group protection when no relay serves the group).
    pub(super) fn has_releasable_for_group(&mut self, group_id: &[u8]) -> StorageResult<bool> {
        let key = GroupKey::Group(group_id.to_vec());
        if !self.groups.contains_key(&key) {
            return Ok(false);
        }
        let staged = self.turn.app.staged_recovery_routes()?;
        let has_staged = self
            .groups
            .get(&key)
            .is_some_and(|routes| routes.iter().any(|route| staged.contains(&route.route)));
        if !has_staged {
            return Ok(false);
        }
        if !self.read.contains_key(&key) {
            let keys = [key.clone()];
            let local_fences = self.read_scoped_fences_for_keys(&keys)?;
            self.read_groups_inner(&keys, true, local_fences.as_ref())?;
        }
        let group = self.group(&key)?;
        let before = group.frontier().unwrap_or(NO_FRONTIER);
        let routes = group.routes.clone();
        let read = self.turn.app.staged_recovery_events(&routes, before, 1)?;
        Ok(!read.events.is_empty() || !read.undecodable.is_empty())
    }

    /// Up to `per_turn` staged events below `group_id`'s ordinary admission
    /// frontier, oldest first, discarding undecodable rows for `group_id` only.
    fn releasable_for_group(
        &mut self,
        group_id: &[u8],
        per_turn: usize,
        staged: &BTreeSet<TransportReconciliationRoute>,
    ) -> StorageResult<Batch> {
        let key = GroupKey::Group(group_id.to_vec());
        let has_staged = self
            .groups
            .get(&key)
            .is_some_and(|routes| routes.iter().any(|route| staged.contains(&route.route)));
        if !has_staged {
            return Ok(Batch {
                events: Vec::new(),
                discarded: 0,
            });
        }
        if !self.read.contains_key(&key) {
            let keys = [key.clone()];
            let local_fences = self.read_scoped_fences_for_keys(&keys)?;
            self.read_groups_inner(&keys, true, local_fences.as_ref())?;
        }
        let group = self.group(&key)?;
        let before = group.frontier().unwrap_or(NO_FRONTIER);
        let routes = group.routes.clone();
        let read = self
            .turn
            .app
            .staged_recovery_events(&routes, before, per_turn)?;
        if !read.undecodable.is_empty() {
            self.invalidate_staged();
            self.turn.app.with_transaction(|| {
                for event_id in &read.undecodable {
                    self.turn
                        .app
                        .discard_undecodable_staged_recovery_event(event_id)?;
                }
                Ok::<(), cgka_traits::storage::StorageError>(())
            })?;
            return Ok(Batch {
                events: Vec::new(),
                discarded: read.undecodable.len(),
            });
        }
        let mut events: Vec<_> = read
            .events
            .into_iter()
            .map(|event| (key.clone(), event))
            .collect();
        events.sort_by(|(_, left), (_, right)| order(left).cmp(&order(right)));
        events.truncate(per_turn);
        Ok(Batch {
            events,
            discarded: 0,
        })
    }

    /// Up to `per_turn` staged events below their groups' frontiers, oldest
    /// first, from groups not `held`. Rows that no longer decode are
    /// discarded instead, and nothing is released that turn. Also returns the
    /// evaluated groups whose staged rows were all blocked behind their
    /// frontiers (paired with each group's `frontier_clock_expires_at`) so
    /// paused wakes can skip re-reading unchanged quiet staged backlogs.
    fn releasable(
        &mut self,
        per_turn: usize,
        held: &BTreeSet<GroupKey>,
        staged: &BTreeSet<TransportReconciliationRoute>,
        keyed: bool,
    ) -> StorageResult<(Batch, Vec<BlockedStagedGroup>)> {
        let app = self.turn.app;
        let keys = self
            .groups
            .iter()
            .filter(|(key, routes)| {
                !held.contains(*key) && routes.iter().any(|route| staged.contains(&route.route))
            })
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        if keyed && !keys.is_empty() {
            let unread: Vec<GroupKey> = keys
                .iter()
                .filter(|key| !self.read.contains_key(*key))
                .cloned()
                .collect();
            if !unread.is_empty() {
                let local_fences = self.read_scoped_fences_for_keys(&unread)?;
                self.read_groups_inner(&unread, true, local_fences.as_ref())?;
            }
        }
        let mut events = Vec::new();
        let mut undecodable = Vec::new();
        let mut blocked_groups = Vec::new();
        for key in keys {
            let (before, routes) = {
                let group = self.group(&key)?;
                (
                    group.frontier().unwrap_or(NO_FRONTIER),
                    group.routes.clone(),
                )
            };
            let read = app.staged_recovery_events(&routes, before, per_turn)?;
            if read.events.is_empty() && read.undecodable.is_empty() {
                let frontier_clock_expires_at = if keyed {
                    self.frontier_clock_expires_at(&key)?
                } else {
                    None
                };
                blocked_groups.push((key, frontier_clock_expires_at));
                continue;
            }
            undecodable.extend(read.undecodable);
            events.extend(read.events.into_iter().map(|event| (key.clone(), event)));
        }
        if !undecodable.is_empty() {
            self.invalidate_staged();
            app.with_transaction(|| {
                for event_id in &undecodable {
                    app.discard_undecodable_staged_recovery_event(event_id)?;
                }
                Ok::<(), cgka_traits::storage::StorageError>(())
            })?;
            return Ok((
                Batch {
                    events: Vec::new(),
                    discarded: undecodable.len(),
                },
                Vec::new(),
            ));
        }
        events.sort_by(|(_, left), (_, right)| order(left).cmp(&order(right)));
        events.truncate(per_turn);
        Ok((
            Batch {
                events,
                discarded: 0,
            },
            blocked_groups,
        ))
    }

    /// The groups a fence may hold: those with a live count's capture or a
    /// unit that keeps a fence. Never the inbox, and never a parked/dismissed
    /// `EpochGap` group (whose live `#h` frames must stay unfenced so a live
    /// Commit can advance `local_epoch > stalled_epoch` and resume recovery).
    fn fence_groups(&mut self) -> StorageResult<BTreeSet<GroupKey>> {
        self.stored_fences()?;
        let mut groups: BTreeSet<GroupKey> = self
            .captures
            .keys()
            .map(|(route, _)| *route)
            .chain(
                self.fenced
                    .iter()
                    .flat_map(BTreeMap::keys)
                    .map(|unit| &unit.route),
            )
            .filter(|route| **route != TransportReconciliationRoute::Inbox)
            .filter_map(|route| self.route_groups.get(route).cloned())
            .collect();
        if !groups.is_empty() {
            let given_up = self.given_up_groups()?;
            if !given_up.is_empty() {
                groups.retain(
                    |key| !matches!(key, GroupKey::Group(group) if given_up.contains(group)),
                );
            }
        }
        Ok(groups)
    }

    /// The ranges each unit keeps fenced, read on first use.
    fn stored_fences(&mut self) -> StorageResult<&BTreeMap<UnitKey, Vec<RecoveryCoverageRange>>> {
        if self.fenced.is_none() {
            let mut fenced: BTreeMap<UnitKey, Vec<RecoveryCoverageRange>> = BTreeMap::new();
            for fence in self.turn.app.recovery_unit_fences()? {
                fenced
                    .entry(UnitKey {
                        route: fence.route,
                        relay: fence.relay,
                    })
                    .or_default()
                    .push(fence.range);
            }
            self.fenced = Some(fenced);
        }
        Ok(self.fenced.get_or_insert_default())
    }

    /// The group `key` names, read on first use via keyed debt/fence queries
    /// so single-group lookups (such as `backpressured` on a fresh `begin_turn`
    /// `Admission`) never full-scan quiet ledger tables.
    fn group(&mut self, key: &GroupKey) -> StorageResult<&Group> {
        if !self.read.contains_key(key) {
            let scoped_fences = self.read_scoped_fences_for_keys(std::iter::once(key))?;
            self.read_groups_inner(std::iter::once(key), true, scoped_fences.as_ref())?;
        }
        Ok(&self.read[key])
    }

    /// Read each of `keys` not read yet: every unit's debt and state from one
    /// look at the ledger, and what staging holds in their captures from one
    /// more. A fenced turn otherwise takes the ledger several times per unit,
    /// once per look at the account's groups.
    fn read_groups<'k>(
        &mut self,
        keys: impl IntoIterator<Item = &'k GroupKey>,
    ) -> StorageResult<()> {
        self.read_groups_inner(keys, false, None)
    }

    fn read_groups_inner<'k>(
        &mut self,
        keys: impl IntoIterator<Item = &'k GroupKey>,
        keyed_debts: bool,
        scoped_fences: Option<&BTreeMap<UnitKey, Vec<RecoveryCoverageRange>>>,
    ) -> StorageResult<()> {
        let turn = self.turn;
        let keys = keys
            .into_iter()
            .filter(|key| !self.read.contains_key(*key))
            .cloned()
            .collect::<BTreeSet<_>>();
        if keys.is_empty() {
            return Ok(());
        }
        let mut units: Vec<(&GroupKey, &'t RunnerRoute, &'t String)> = Vec::new();
        for key in &keys {
            for route in self.groups.get(key).cloned().unwrap_or_default() {
                for relay in route.required.iter().collect::<BTreeSet<_>>() {
                    units.push((key, route, relay));
                }
            }
        }
        let query: Vec<_> = units
            .iter()
            .map(|(_, route, relay)| (&route.route, relay.as_str(), turn.owed_until(route, relay)))
            .collect();
        let debts = if keyed_debts {
            turn.app.recovery_unit_debts_keyed(&query)?
        } else {
            turn.app.recovery_unit_debts(&query)?
        };
        struct PendingMember<'a> {
            member: Member,
            captures: Vec<RecoveryCoverageRange>,
            route: &'a TransportReconciliationRoute,
            relay: &'a str,
            max_future_until: Option<u64>,
            can_lose_serves: bool,
        }
        type PendingGroup<'a> = (Option<u64>, Option<u64>, Vec<PendingMember<'a>>);
        let mut pending: BTreeMap<&GroupKey, PendingGroup<'_>> = keys
            .iter()
            .map(|key| (key, (None, None, Vec::new())))
            .collect();
        for ((group, route, relay), (debt, unit)) in units.into_iter().zip(debts) {
            let position = debt.first().map(|range| range.since_seconds);
            // Its relay could not prove the first second it still owes,
            // under the caps it still publishes.
            let saturated = unit
                .as_ref()
                .is_some_and(|unit| saturated_at(unit, position));
            let (relay_left, cooldown_until) = self.relay_left_with_cooldown(relay)?;
            let left = relay_left || unit.as_ref().is_some_and(|unit| unit_left(unit, saturated));
            let state = unit.as_ref().map(|unit| unit.state);
            let pursued = !saturated
                && unit
                    .as_ref()
                    .is_none_or(|unit| !matches!(unit.state, RecoveryUnitState::Broken(_)));
            let key = UnitKey {
                route: route.route.clone(),
                relay: relay.clone(),
            };
            let stored = match scoped_fences {
                Some(fenced) => fenced.get(&key).cloned().unwrap_or_default(),
                None => self.stored_fences()?.get(&key).cloned().unwrap_or_default(),
            };
            let captures = stored
                .iter()
                .copied()
                .chain(
                    self.captures
                        .get(&(&route.route, relay.as_str()))
                        .into_iter()
                        .flatten()
                        .copied(),
                )
                .collect();
            let captures = merge(captures);
            let (fences, first_owed) = owed(captures.clone(), &debt);
            let serves = !left
                || (position.is_none()
                    && state.is_none_or(|state| state == RecoveryUnitState::Active));
            let mut member_expires = cooldown_until;
            // Upper bound derived from `DebtTurn::owed_until` (live tail and
            // retained `goal_until`): when neither pins the unit at or below
            // `now`, advancing the wall clock can only create new debt if the
            // route actually has a coverage goal at or below the future cap.
            let max_future_until = match (
                turn.tails.history_end(&route.route, relay),
                route.goal_until,
            ) {
                (Some(end), Some(until)) => Some(end.min(until)),
                (Some(end), None) => Some(end),
                (None, Some(until)) => Some(until),
                (None, None) => None,
            };
            let owed_grows_next_second = max_future_until.is_none_or(|cap| cap > turn.now);
            // `first_owed` is the oldest owed second inside `captures`, and
            // clock progression only grows debt at the top end (`> now`).
            // Once `first_owed` is already `Some`, advancing the clock can
            // never change it; only when `first_owed` is `None` can a
            // future-bounded capture enter the owed window.
            if owed_grows_next_second && first_owed.is_none() && (!left || pursued) {
                for range in &captures {
                    let until = max_future_until
                        .map_or(range.until_seconds, |cap| cap.min(range.until_seconds));
                    if until > turn.now {
                        member_expires = super::sooner(
                            member_expires,
                            next_owed_second(
                                &turn,
                                &route.route,
                                relay,
                                range.since_seconds,
                                until,
                            )?,
                        );
                    }
                }
            }
            let has_future_saturated = unit
                .as_ref()
                .and_then(|unit| unit.saturated_second)
                .is_some_and(|second| second > turn.now);
            let can_lose_serves = serves
                && owed_grows_next_second
                && position.is_none()
                && (left || has_future_saturated);
            let member = Member {
                key,
                position,
                left,
                serves,
                pursued,
                on_frontier: false,
                stored,
                fences,
                first_owed,
                first_staged: None,
            };
            let entry = pending
                .entry(group)
                .or_insert_with(|| (None, None, Vec::new()));
            entry.0 = super::sooner(entry.0, member_expires);
            entry.1 = super::sooner(entry.1, cooldown_until);
            entry.2.push(PendingMember {
                member,
                captures,
                route: &route.route,
                relay,
                max_future_until,
                can_lose_serves,
            });
        }
        // Fetched input not yet admitted inside a capture keeps it fenced,
        // on any of its group's routes.
        let group_routes = |group: &GroupKey| {
            self.groups
                .get(group)
                .into_iter()
                .flatten()
                .map(|route| &route.route)
        };
        let ranges = if self.staged.is_some_and(|s| s.events == 0)
            || self.staged_routes.as_ref().is_some_and(BTreeSet::is_empty)
        {
            Vec::new()
        } else {
            let staged_routes = self.staged_routes.as_ref();
            pending
                .iter()
                .flat_map(|(group, (_, _, members))| {
                    members.iter().flat_map(move |pm| {
                        pm.captures.iter().flat_map(move |capture| {
                            group_routes(group)
                                .filter(move |route| {
                                    staged_routes.is_none_or(|routes| routes.contains(*route))
                                })
                                .map(move |route| {
                                    (route, capture.since_seconds, capture.until_seconds)
                                })
                        })
                    })
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
        };
        // No capture, no staged range: skip the read and its lock.
        let staged = if ranges.is_empty() {
            BTreeMap::new()
        } else {
            ranges
                .iter()
                .copied()
                .zip(turn.app.staged_recovery_first_seconds(&ranges)?)
                .collect::<BTreeMap<_, _>>()
        };
        for (group, (_, _, members)) in &mut pending {
            for pm in members {
                for capture in &pm.captures {
                    let first = group_routes(group)
                        .filter_map(|route| {
                            staged
                                .get(&(route, capture.since_seconds, capture.until_seconds))
                                .copied()
                                .flatten()
                        })
                        .min();
                    if let Some(at) = first {
                        pm.member.first_staged = super::sooner(pm.member.first_staged, Some(at));
                        if !pm.member.fences.contains(capture) {
                            pm.member.fences.push(*capture);
                        }
                    }
                }
                pm.member.fences.sort_by_key(|range| range.since_seconds);
            }
        }
        for (key, (mut clock_expires_at, frontier_cooldown_expires_at, pending_members)) in pending
        {
            // A failed source stops holding up its peers. With no source left
            // to serve the group, each one still pursuing its debt holds
            // instead: a frame opened ahead of history its relay may still
            // return can put that history past the ratchet's out-of-order
            // window.
            let stranded = !pending_members.iter().any(|pm| pm.member.serves);
            // Clock-driven debt growth on a serving `left` or future-saturated
            // member can move `release_before()` only when the group is not yet
            // stranded, at least one pursued `left` member already owes capture
            // debt that stranding would bring back onto the frontier, and every
            // currently serving member can lose `serves` from time passing
            // alone (no healthy `!left` or tail-pinned serving peer keeps the
            // group served). When all three hold, stranding occurs only once
            // the last serving member starts owing (`max`).
            let has_latent_stranded_fence = pending_members
                .iter()
                .any(|pm| pm.member.first_owed.is_some() && pm.member.left && pm.member.pursued);
            if !stranded
                && has_latent_stranded_fence
                && pending_members
                    .iter()
                    .filter(|pm| pm.member.serves)
                    .all(|pm| pm.can_lose_serves)
            {
                let mut stranded_at: Option<u64> = Some(0);
                for pm in pending_members.iter().filter(|pm| pm.member.serves) {
                    match next_owed_second(
                        &turn,
                        pm.route,
                        pm.relay,
                        0,
                        pm.max_future_until.unwrap_or(u64::MAX),
                    )? {
                        Some(at) => {
                            stranded_at = stranded_at.map(|cur| cur.max(at));
                        }
                        None => {
                            stranded_at = None;
                            break;
                        }
                    }
                }
                clock_expires_at = super::sooner(clock_expires_at, stranded_at);
            }
            let mut group_members = pending_members
                .into_iter()
                .map(|pm| pm.member)
                .collect::<Vec<_>>();
            for member in &mut group_members {
                member.on_frontier = member.position.is_some()
                    && if stranded {
                        member.pursued
                    } else {
                        !member.left
                    };
            }
            let routes = group_routes(key).cloned().collect();
            self.read.insert(
                key.clone(),
                Group {
                    routes,
                    members: group_members,
                    clock_expires_at,
                    frontier_cooldown_expires_at,
                },
            );
        }
        Ok(())
    }

    /// Earliest wall-clock second at which `key`'s `frontier()` can change
    /// solely from clock progression (relay cooldown expiry or a currently
    /// debt-free member starting to owe), computed lazily only for paused
    /// groups with staged events blocked behind their frontier.
    fn frontier_clock_expires_at(&self, key: &GroupKey) -> StorageResult<Option<u64>> {
        let Some(group) = self.read.get(key) else {
            return Ok(None);
        };
        let mut expires = group.frontier_cooldown_expires_at;
        let Some(routes) = self.groups.get(key) else {
            return Ok(expires);
        };
        for member in &group.members {
            if member.position.is_some() {
                continue;
            }
            let Some(route) = routes.iter().find(|r| r.route == member.key.route) else {
                continue;
            };
            let max_future_until = match (
                self.turn.tails.history_end(&route.route, &member.key.relay),
                route.goal_until,
            ) {
                (Some(end), Some(until)) => Some(end.min(until)),
                (Some(end), None) => Some(end),
                (None, Some(until)) => Some(until),
                (None, None) => None,
            };
            if max_future_until.is_none_or(|cap| cap > self.turn.now) {
                expires = super::sooner(
                    expires,
                    next_owed_second(
                        &self.turn,
                        &route.route,
                        &member.key.relay,
                        0,
                        max_future_until.unwrap_or(u64::MAX),
                    )?,
                );
            }
        }
        Ok(expires)
    }

    /// A failed source stops holding up its peers. Its range stays owed;
    /// leaving the frontier is never a coverage certificate.
    pub(super) fn source_left_frontier(
        &mut self,
        route: &RunnerRoute,
        relay: &'t str,
    ) -> StorageResult<bool> {
        let turn = self.turn;
        let unit = turn.app.recovery_unit(&route.route, relay)?;
        let position = match &unit {
            Some(unit) if unit.saturated_second.is_some() => turn
                .app
                .recovery_unit_debt(&route.route, relay, turn.owed_until(route, relay))?
                .first()
                .map(|range| range.since_seconds),
            _ => None,
        };
        Ok(self.relay_left(relay)?
            || unit
                .as_ref()
                .is_some_and(|unit| unit_left(unit, saturated_at(unit, position))))
    }

    /// Whether this source is still being pursued by the runner within
    /// `[since, ceiling]`: not broken without a live probe, still owing
    /// servable debt overlapping `[since, ceiling]` (outside any retired
    /// spans), and not saturated on its first owed second. An unreachable or
    /// cooling-down source with servable debt in the window is still pursued
    /// (transient outage), whereas a broken-without-probe, window-retired, or
    /// saturated source is not.
    pub(super) fn source_pursued_in_window(
        &mut self,
        route: &RunnerRoute,
        relay: &'t str,
        since: u64,
        ceiling: u64,
    ) -> StorageResult<bool> {
        let turn = self.turn;
        let unit = turn.app.recovery_unit(&route.route, relay)?;
        if unit
            .as_ref()
            .is_some_and(|unit| matches!(unit.state, RecoveryUnitState::Broken(_)) && !unit.probe)
        {
            return Ok(false);
        }
        let debt = turn.app.recovery_unit_debt(&route.route, relay, ceiling)?;
        if !debt.iter().any(|range| range.until_seconds >= since) {
            return Ok(false);
        }
        let first_owed = debt.first().map(|range| range.since_seconds);
        Ok(!unit
            .as_ref()
            .is_some_and(|unit| saturated_at(unit, first_owed)))
    }

    /// Whether this group's already fetched prefix can still be admitted.
    /// A return visit must hand off that prefix before spending another visit.
    /// This excludes frontier-held history and leaves unrelated groups alone.
    pub(super) fn ready_for(&mut self, route: &RunnerRoute) -> StorageResult<bool> {
        let Some(key) = self.route_groups.get(&route.route).cloned() else {
            return Ok(false);
        };
        let group = self.group(&key)?;
        let before = group.frontier().unwrap_or(NO_FRONTIER);
        let routes = group.routes.clone();
        let read = self.turn.app.staged_recovery_events(&routes, before, 1)?;
        Ok(!read.events.is_empty() || !read.undecodable.is_empty())
    }

    /// Whether the relay's last answer was that it could not be reached, or
    /// it is cooling down: it leaves every frontier.
    fn relay_left(&mut self, relay: &'t str) -> StorageResult<bool> {
        Ok(self.relay_left_with_cooldown(relay)?.0)
    }

    fn relay_left_with_cooldown(&mut self, relay: &'t str) -> StorageResult<(bool, Option<u64>)> {
        if let Some(entry) = self.relays_left.get(relay) {
            return Ok(*entry);
        }
        let now = self.turn.now;
        let entry = self
            .turn
            .app
            .recovery_relay_health(relay)?
            .map_or((false, None), |health| {
                let cooldown_until = health
                    .cooldown
                    .and_then(|(_, until)| (until > now).then_some(until));
                let left = health.unreachable_streak > 0 || cooldown_until.is_some();
                (left, cooldown_until)
            });
        self.relays_left.insert(relay, entry);
        Ok(entry)
    }
}

/// Whether the unit's relay could not prove `position`, the first second it
/// still owes, under the caps it still publishes.
fn saturated_at(unit: &RecoveryUnit, position: Option<u64>) -> bool {
    unit.saturated_second
        .is_some_and(|second| Some(second) == position)
}

/// Whether a unit's last quantum ended without progress or stopped on the
/// second it still owes first because its relay cannot prove it
/// (`saturated`), or it is broken or retired.
fn unit_left(unit: &RecoveryUnit, saturated: bool) -> bool {
    unit.no_progress > 0 || saturated || unit.state != RecoveryUnitState::Active
}

/// Admission order: `(created_at, id)`.
fn order(event: &StagedRecoveryEvent) -> (u64, &[u8]) {
    (
        event.delivery.message.timestamp.0,
        event.delivery.message.id.as_slice(),
    )
}

/// `ranges` sorted, with overlapping and adjacent ones joined.
fn merge(mut ranges: Vec<RecoveryCoverageRange>) -> Vec<RecoveryCoverageRange> {
    ranges.sort_by_key(|range| (range.since_seconds, range.until_seconds));
    let mut merged: Vec<RecoveryCoverageRange> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match merged.last_mut() {
            Some(last) if range.since_seconds <= last.until_seconds.saturating_add(1) => {
                last.until_seconds = last.until_seconds.max(range.until_seconds);
            }
            _ => merged.push(range),
        }
    }
    merged
}

/// The first second after `turn.now` in `[since_seconds, until_seconds]` that
/// `relay` will owe `route` once the clock reaches it, as the ledger stands.
/// `None` when recorded coverage already holds the rest: coverage reaches past
/// now when a relay's clock runs ahead. Whatever could bring that second
/// forward, such as lost coverage or a moved goal, invalidates what callers
/// cache on its own.
fn next_owed_second(
    turn: &DebtTurn<'_>,
    route: &TransportReconciliationRoute,
    relay: &str,
    since_seconds: u64,
    until_seconds: u64,
) -> StorageResult<Option<u64>> {
    let from = since_seconds.max(turn.now.saturating_add(1));
    Ok(turn
        .app
        .recovery_unit_debt(route, relay, until_seconds)?
        .into_iter()
        .find(|owed| owed.until_seconds >= from)
        .map(|owed| owed.since_seconds.max(from)))
}

/// Those of `captures` (sorted, disjoint) that `debt` (sorted) still owes,
/// and the first second owed in them.
fn owed(
    captures: Vec<RecoveryCoverageRange>,
    debt: &[RecoveryCoverageRange],
) -> (Vec<RecoveryCoverageRange>, Option<u64>) {
    let mut first_owed = None;
    let owed = captures
        .into_iter()
        .filter(|capture| {
            let Some(owed) = debt.iter().find(|owed| {
                owed.until_seconds >= capture.since_seconds
                    && owed.since_seconds <= capture.until_seconds
            }) else {
                return false;
            };
            first_owed.get_or_insert(owed.since_seconds.max(capture.since_seconds));
            true
        })
        .collect();
    (owed, first_owed)
}

/// `fences` (sorted, disjoint) with the newest joined into one past
/// `per_unit`, which only ever fences more.
fn bounded(mut fences: Vec<RecoveryCoverageRange>, per_unit: usize) -> Vec<RecoveryCoverageRange> {
    while fences.len() > per_unit.max(1) {
        let Some(newest) = fences.pop() else { break };
        if let Some(last) = fences.last_mut() {
            last.until_seconds = newest.until_seconds;
        }
    }
    fences
}

/// Where each fenced group's held live frames may be released up to, as of
/// `turn`. PR 5's adapter hold reads this in place of owner capture; like the
/// live tails it is a query, never a value to keep across a wait. It holds
/// while the account breaker pauses the runner: a live frame opened ahead of
/// its sender's owed messages can put them past the ratchet's out-of-order
/// window, where no owner can open them.
#[cfg(test)]
pub(crate) fn live_fences(turn: &DebtTurn<'_>) -> StorageResult<Vec<LiveFence>> {
    Admission::new(turn).live_fences()
}

/// One admission turn's events, each with its group. Not `Debug`.
struct Batch {
    events: Vec<(GroupKey, StagedRecoveryEvent)>,
    /// Rows that no longer decode, discarded and owed again.
    discarded: usize,
}

type LiveCaptureKey = (TransportReconciliationRoute, String, u64, u64);
type BlockedStagedGroup = (GroupKey, Option<u64>);

#[derive(Clone, Default)]
struct SettledLiveCaptures {
    mark: Option<storage_sqlite::RecoveryCoverageMark>,
    status_mark: Option<storage_sqlite::RecoveryStatusMark>,
    data_version: Option<i64>,
    /// Value is `(reconcile_at, eligibility_fp)`:
    /// - `reconcile_at`: `Some(t)` when the capture extends past `turn.now`
    ///   (`until_seconds > turn.now`) and is not yet persisted: the first
    ///   second it will owe, when durable fence persistence runs again.
    /// - `eligibility_fp`: fingerprint of the capture group's routes
    ///   (including `local_epoch`, `unrecoverable`, `goal_until`, required
    ///   relays/tails) when reconciled, so a parked/dismissed group whose
    ///   `local_epoch` advances via a live Commit invalidates its settled
    ///   capture and persists the fence.
    captures: BTreeMap<LiveCaptureKey, (Option<u64>, Option<u64>)>,
}

fn capture_group_fingerprint(
    admission: &Admission<'_>,
    route: &TransportReconciliationRoute,
    route_fps: &BTreeMap<TransportReconciliationRoute, u64>,
) -> Option<u64> {
    use std::hash::{Hash, Hasher};

    let group_key = admission.route_groups.get(route)?;
    let routes = admission.groups.get(group_key)?;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    routes.len().hash(&mut hasher);
    for member_route in routes {
        route_fps
            .get(&member_route.route)
            .copied()
            .hash(&mut hasher);
    }
    Some(hasher.finish())
}

#[derive(Clone, Default)]
struct SettledStagedRoutes {
    computed_at: Option<u64>,
    status_mark: Option<storage_sqlite::RecoveryStatusMark>,
    staged_mark: Option<storage_sqlite::RecoveryStatusMark>,
    relay_health_mark: Option<storage_sqlite::RecoveryStatusMark>,
    data_version: Option<i64>,
    /// Quiet staged groups evaluated under the marks above (not in `held`)
    /// whose staged rows were all blocked behind their frontiers (zero
    /// releasable and zero undecodable rows). Value is `(route_fps, recheck_at)`
    /// where `recheck_at` is the group's `frontier_clock_expires_at`.
    blocked_groups: BTreeMap<GroupKey, (BTreeMap<TransportReconciliationRoute, u64>, Option<u64>)>,
}

struct PlannedBatch {
    batch: Batch,
    was_paused: bool,
    settled_captures: Option<SettledLiveCaptures>,
    settled_staged: Option<SettledStagedRoutes>,
    capture_routes: BTreeSet<TransportReconciliationRoute>,
}

struct PlanScope<'a> {
    wake_scope: super::WakeScope,
    held_hints: &'a BTreeSet<TransportReconciliationRoute>,
    maintenance_paused: bool,
    settled: &'a SettledLiveCaptures,
    settled_staged: &'a SettledStagedRoutes,
}

/// Plan one admission turn: give back what unlisted routes staged, record the
/// units' fences, then pick what may be released, reusing `admission` across
/// epoch-gap checks, fence updates, staging reads, and the host's trailing
/// live-fence refresh.
fn plan_with_pending_fences<'t>(
    turn: &DebtTurn<'t>,
    policy: &RecoveryRunnerPolicy,
    held: &BTreeSet<GroupKey>,
    scope_in: &PlanScope<'_>,
    pending_fence_reconcile: &BTreeSet<TransportReconciliationRoute>,
    admission: &mut Admission<'t>,
) -> StorageResult<PlannedBatch> {
    // Arm due probes inside the live scope before epoch-gap advancement checks
    // whether an in-progress final visit still has active debt on its relays.
    let held_frames = super::select::arm_due_probes_for_scope(
        turn,
        policy,
        scope_in.wake_scope,
        Some(scope_in.held_hints),
    )?;
    // Retry selection shares this already-required worker turn. A merely
    // pending gap must not add another scheduling round trip to every batch.
    // A visit that actually reopens debt yields to its network selection.
    if scope_in.wake_scope == super::WakeScope::AllDebt {
        let stalled = Stalled {
            all: false,
            groups: held.clone(),
        };
        if super::epoch_gap::advance(turn, policy, &stalled, admission)?.started {
            return Ok(PlannedBatch {
                batch: Batch {
                    events: Vec::new(),
                    discarded: 0,
                },
                was_paused: false,
                settled_captures: None,
                settled_staged: None,
                capture_routes: BTreeSet::new(),
            });
        }
    }
    let staged = admission.reclaim_unlisted()?;
    if !scope_in.maintenance_paused {
        admission.record_fences_for_scope(policy.fences_per_unit, None)?;
        let (batch, _) = admission.releasable(policy.admission_per_turn, held, &staged, false)?;
        return Ok(PlannedBatch {
            batch,
            was_paused: false,
            settled_captures: None,
            settled_staged: None,
            capture_routes: BTreeSet::new(),
        });
    }
    let current_mark = turn.app.recovery_coverage_mark()?;
    let current_data_version = turn.app.data_version()?;
    let staged_same_version = scope_in.settled_staged.data_version == Some(current_data_version);
    let (current_status_mark, status_changed) = match scope_in.settled_staged.status_mark {
        Some(prev) if !staged.is_empty() && staged_same_version => {
            turn.app.recovery_status_changed_routes_since(prev)
        }
        _ => (turn.app.recovery_status_mark(), None),
    };
    let (current_staged_mark, staged_changed) = match scope_in.settled_staged.staged_mark {
        Some(prev) if !staged.is_empty() && staged_same_version => {
            turn.app.recovery_staged_changed_routes_since(prev)
        }
        _ => (turn.app.recovery_staged_mark(), None),
    };
    let (current_relay_health_mark, relay_health_changed) =
        match scope_in.settled_staged.relay_health_mark {
            Some(prev) if !staged.is_empty() && staged_same_version => {
                turn.app.recovery_relay_health_changed_relays_since(prev)
            }
            _ => (turn.app.recovery_relay_health_mark(), None),
        };
    let mut current_captures = BTreeSet::new();
    for count in turn.live_counts {
        if let Some(capture) = count.capture() {
            for route in &count.routes {
                current_captures.insert((
                    route.clone(),
                    count.relay.clone(),
                    capture.since_seconds,
                    capture.until_seconds,
                ));
            }
        }
    }
    let current_route_fps = Arc::clone(admission.route_fingerprints());
    let mut dirty_capture_routes = BTreeSet::new();
    let uncovered_routes = match scope_in.settled.mark {
        Some(prev) if prev == current_mark => Some(BTreeSet::new()),
        Some(prev) => turn
            .app
            .recovery_coverage_uncovered_routes_since(prev)?
            .map(|routes| routes.into_iter().collect::<BTreeSet<_>>()),
        None => None,
    };
    let capture_status_changed = match scope_in.settled.status_mark {
        Some(prev)
            if !current_captures.is_empty()
                && scope_in.settled.data_version == Some(current_data_version) =>
        {
            let (_, changed) = turn.app.recovery_status_changed_routes_since(prev);
            changed.map(|routes| routes.into_iter().collect::<BTreeSet<_>>())
        }
        _ => None,
    };
    let mut evaluated_captures = BTreeMap::new();
    for capture in current_captures {
        let route_uncovered = match &uncovered_routes {
            None => true,
            Some(routes) => routes.contains(&capture.0),
        };
        let current_fp = capture_group_fingerprint(admission, &capture.0, &current_route_fps);
        let status_dirty = match &capture_status_changed {
            None => true,
            Some(changed) => {
                !changed.is_empty()
                    && admission
                        .route_groups
                        .get(&capture.0)
                        .and_then(|key| admission.groups.get(key))
                        .is_some_and(|routes| routes.iter().any(|r| changed.contains(&r.route)))
            }
        };
        let (due_for_reconcile, fp_changed) = match scope_in.settled.captures.get(&capture) {
            None => (true, true),
            Some((reconcile_at, prev_fp)) => (
                reconcile_at.is_some_and(|at| at <= turn.now),
                *prev_fp != current_fp,
            ),
        };
        if route_uncovered || due_for_reconcile || fp_changed || status_dirty {
            dirty_capture_routes.insert(capture.0.clone());
        }
        evaluated_captures.insert(capture, current_fp);
    }
    for capture in scope_in.settled.captures.keys() {
        if !evaluated_captures.contains_key(capture) {
            dirty_capture_routes.insert(capture.0.clone());
        }
    }
    let mut carried_blocked = BTreeMap::new();
    let active_staged = if staged.is_empty()
        || scope_in
            .settled_staged
            .computed_at
            .is_none_or(|computed_at| turn.now < computed_at)
        || status_changed.is_none()
        || staged_changed.is_none()
        || relay_health_changed.is_none()
    {
        staged.clone()
    } else {
        let mut dirty_routes: BTreeSet<TransportReconciliationRoute> =
            status_changed.unwrap_or_default().into_iter().collect();
        dirty_routes.extend(staged_changed.unwrap_or_default());
        dirty_routes.extend(held_frames.iter().cloned());
        dirty_routes.extend(scope_in.held_hints.iter().cloned());
        dirty_routes.extend(dirty_capture_routes.iter().cloned());
        let dirty_relays: BTreeSet<String> = relay_health_changed
            .unwrap_or_default()
            .into_iter()
            .collect();
        let mut active = BTreeSet::new();
        for (group_key, routes) in &admission.groups {
            if !routes.iter().any(|route| staged.contains(&route.route)) {
                continue;
            }
            let relay_dirty = !dirty_relays.is_empty()
                && routes.iter().any(|route| {
                    route
                        .required
                        .iter()
                        .any(|relay| dirty_relays.contains(relay))
                });
            let can_skip = !held.contains(group_key)
                && !relay_dirty
                && !routes
                    .iter()
                    .any(|route| dirty_routes.contains(&route.route))
                && scope_in
                    .settled_staged
                    .blocked_groups
                    .get(group_key)
                    .is_some_and(|(prev_fps, recheck_at)| {
                        recheck_at.is_none_or(|at| at > turn.now)
                            && prev_fps.len() == routes.len()
                            && routes.iter().all(|route| {
                                prev_fps.get(&route.route) == current_route_fps.get(&route.route)
                            })
                    });
            if can_skip {
                if let Some(entry) = scope_in.settled_staged.blocked_groups.get(group_key) {
                    carried_blocked.insert(group_key.clone(), entry.clone());
                }
            } else {
                for route in routes {
                    if staged.contains(&route.route) {
                        active.insert(route.route.clone());
                    }
                }
            }
        }
        active
    };
    let capture_routes = dirty_capture_routes.clone();
    let mut scope = held_frames;
    scope.extend(scope_in.held_hints.iter().cloned());
    scope.extend(active_staged.iter().cloned());
    scope.extend(dirty_capture_routes);
    scope.extend(pending_fence_reconcile.iter().cloned());
    admission.record_fences_for_scope(policy.fences_per_unit, Some(&scope))?;
    admission.set_paused_refresh_scope(scope.clone());
    let mut next_captures = BTreeMap::new();
    for (capture, current_fp) in evaluated_captures {
        let reconcile_at = if scope.contains(&capture.0) {
            admission.future_capture_reconcile_at(&capture.0, &capture.1, capture.2, capture.3)?
        } else {
            scope_in
                .settled
                .captures
                .get(&capture)
                .and_then(|(reconcile_at, _)| *reconcile_at)
        };
        next_captures.insert(capture, (reconcile_at, current_fp));
    }
    let (batch, newly_blocked) =
        admission.releasable(policy.admission_per_turn, held, &active_staged, true)?;
    let settled_staged = (batch.discarded == 0).then(|| {
        let mut blocked_groups = carried_blocked;
        for (group_key, clock_expires_at) in newly_blocked {
            if let Some(routes) = admission.groups.get(&group_key) {
                let fps = routes
                    .iter()
                    .filter_map(|route| {
                        current_route_fps
                            .get(&route.route)
                            .copied()
                            .map(|fp| (route.route.clone(), fp))
                    })
                    .collect();
                blocked_groups.insert(group_key, (fps, clock_expires_at));
            }
        }
        SettledStagedRoutes {
            computed_at: Some(turn.now),
            status_mark: Some(current_status_mark),
            staged_mark: Some(current_staged_mark),
            relay_health_mark: Some(current_relay_health_mark),
            data_version: Some(current_data_version),
            blocked_groups,
        }
    });
    Ok(PlannedBatch {
        batch,
        was_paused: true,
        settled_captures: Some(SettledLiveCaptures {
            mark: Some(current_mark),
            status_mark: Some(current_status_mark),
            data_version: Some(current_data_version),
            captures: next_captures,
        }),
        settled_staged,
        capture_routes,
    })
}

/// How an admission pass ended: when admission next has something to retry,
/// and what it could not drain. The step's survey takes this stall as it is,
/// never re-reading it against a later clock, so a hold or wait that ran out
/// while admission awaited the worker still holds its units back this step;
/// the next step's admission retries first.
pub(super) struct Drained {
    pub(super) due: Option<u64>,
    pub(super) stalled: Stalled,
}

/// What admission keeps in memory between turns. A restart forgets it, which
/// costs at most an early retry per held group.
#[derive(Default)]
pub(super) struct Memory {
    /// Groups waiting behind a staged event the engine kept no trace of:
    /// until when, and the tries in a row.
    held: BackoffMap<GroupKey>,
    /// Admission turns that failed in a row, and until when admission waits.
    failures: u32,
    paused_until: u64,
    /// `(route, relay, since, until)` live-REQ captures whose durable fences
    /// have already been reconciled at `mark`. Initialized on the first paused
    /// turn and reused via O(1) `Arc` clone while paused; `None` while unpaused
    /// so active backlog draining pays zero paused-cache allocation or cloning.
    settled_captures: Option<std::sync::Arc<SettledLiveCaptures>>,
    /// Quiet staged groups already evaluated as blocked behind their frontiers
    /// under the recorded status/staged/relay-health marks, initialized on the
    /// first paused turn and cleared on unpaused turns.
    settled_staged: Option<std::sync::Arc<SettledStagedRoutes>>,
    /// Routes whose staged rows were just settled while paused, carried into
    /// the next admission turn's fence reconciliation so completed durable
    /// capture fences are deleted once their last staged row is admitted.
    pending_fence_reconcile: BTreeSet<TransportReconciliationRoute>,
}

impl Memory {
    /// Whether admission is currently waiting out a local-failure backoff.
    pub(super) fn is_backing_off(&self, now: u64) -> bool {
        self.paused_until > now
    }

    /// The earliest second admission has something to retry or a future-bounded
    /// live capture to persist once wall-clock debt reaches it. Admission
    /// backoff (`paused_until`) gates every admission plan turn, so it takes
    /// precedence over any expired capture reconciliation deadline.
    fn next_due(&self, now: u64) -> Option<u64> {
        if self.paused_until > now {
            return Some(self.paused_until);
        }
        self.held
            .next_due_after(now)
            .into_iter()
            .chain(
                self.settled_captures
                    .as_deref()
                    .into_iter()
                    .flat_map(|settled| {
                        settled
                            .captures
                            .values()
                            .filter_map(|(reconcile_at, _)| *reconcile_at)
                    }),
            )
            .chain(
                self.settled_staged
                    .as_deref()
                    .into_iter()
                    .flat_map(|settled| {
                        settled
                            .blocked_groups
                            .values()
                            .filter_map(|(_, recheck_at)| *recheck_at)
                    }),
            )
            .min()
    }

    /// The groups held behind an untraced event at `now`.
    fn held_at(&self, now: u64) -> BTreeSet<GroupKey> {
        self.held.active_keys(now)
    }

    /// How a pass ends at `now`, with `groups` the held groups its last plan
    /// left out. A due time already past means a hold ran out mid-pass: the
    /// next step retries at once.
    fn end(&self, now: u64, groups: BTreeSet<GroupKey>) -> Drained {
        Drained {
            due: self.next_due(now),
            stalled: Stalled {
                all: self.paused_until > now,
                groups,
            },
        }
    }

    fn hold(&mut self, group: GroupKey, now: u64, policy: &RecoveryRunnerPolicy) {
        self.held.record_failure(group, now, |tries| {
            policy.local_failure_backoff_seconds(tries)
        });
    }

    fn failed(
        &mut self,
        method: &'static str,
        error_kind: &'static str,
        now: u64,
        policy: &RecoveryRunnerPolicy,
    ) -> Drained {
        self.failures = self.failures.saturating_add(1);
        self.paused_until = now.saturating_add(policy.local_failure_backoff_seconds(self.failures));
        tracing::warn!(
            target: TARGET,
            method = method,
            error_kind = error_kind,
            "recovery runner admission failed"
        );
        self.end(now, BTreeSet::new())
    }
}

impl<H: RunnerHost> RecoveryRunner<H> {
    /// Admit in bounded worker batches. Each batch's plan also checks due gap
    /// visits, so neither a large backlog nor extra worker scheduling can
    /// starve recovery. Only opening a visit yields to network selection.
    /// Returns how the pass ended, or the step to end with.
    /// Holds and waits are armed from the clock as read after the awaits
    /// that led to them, so none is born expired.
    pub(super) async fn admit(&mut self, pass: Option<&PassBound>) -> Result<Drained, PrepareExit> {
        loop {
            if self.cancel.is_cancelled() {
                return Err(PrepareExit::Stopped);
            }
            if pass.is_some_and(PassBound::ended) {
                return Err(PrepareExit::idle(None));
            }
            let now = self.host.now_seconds();
            if self.admission.paused_until > now {
                return Ok(self.admission.end(now, BTreeSet::new()));
            }
            let held = self.admission.held_at(now);
            let planned = held.clone();
            let policy = self.policy;
            let base_scope = policy.effective_wake_scope(pass);
            let background = pass.is_none();
            let paused = self.paused.clone();
            let held_hints = self.hints.borrow().held.clone();
            let settled_captures = self.admission.settled_captures.clone();
            let settled_staged = self.admission.settled_staged.clone();
            let pending_fence_reconcile = self.admission.pending_fence_reconcile.clone();
            let planned_batch = match self
                .debt_turn(pass, move |turn, admission| {
                    let maintenance_paused = background && *paused.borrow();
                    let wake_scope =
                        super::effective_wake_scope(base_scope, background, maintenance_paused);
                    let empty_captures = SettledLiveCaptures::default();
                    let empty_staged = SettledStagedRoutes::default();
                    plan_with_pending_fences(
                        turn,
                        &policy,
                        &planned,
                        &PlanScope {
                            wake_scope,
                            held_hints: &held_hints,
                            maintenance_paused,
                            settled: settled_captures.as_deref().unwrap_or(&empty_captures),
                            settled_staged: settled_staged.as_deref().unwrap_or(&empty_staged),
                        },
                        &pending_fence_reconcile,
                        admission,
                    )
                })
                .await
            {
                None => return Err(PrepareExit::Stopped),
                Some(Ok(planned_batch)) => planned_batch,
                Some(Err(error)) => {
                    let kind = AppError::from(error).privacy_safe_kind();
                    let now = self.host.now_seconds();
                    return Ok(self
                        .admission
                        .failed("admission_plan", kind, now, &self.policy));
                }
            };
            self.admission.pending_fence_reconcile.clear();
            if planned_batch.was_paused {
                if let Some(settled) = planned_batch.settled_captures {
                    self.admission.settled_captures = Some(std::sync::Arc::new(settled));
                }
                if let Some(settled_staged) = planned_batch.settled_staged {
                    self.admission.settled_staged = Some(std::sync::Arc::new(settled_staged));
                }
                self.pending_capture_status_routes
                    .extend(planned_batch.capture_routes);
            } else {
                self.admission.settled_captures = None;
                self.admission.settled_staged = None;
                self.pending_capture_status_routes.clear();
            }
            let batch = planned_batch.batch;
            if batch.discarded > 0 {
                continue;
            }
            if batch.events.is_empty() {
                self.admission.failures = 0;
                return Ok(self.admission.end(now, held));
            }
            // In order; an event the engine kept no trace of, or a failure,
            // ends the turn, so nothing newer of its group goes ahead of it.
            // One it refused for resources does not: it is let go of.
            let settled = match self.settle_admitted_batch(batch, "admit", None).await? {
                Ok(settled) => settled,
                Err(error) => {
                    let kind = AppError::from(error).privacy_safe_kind();
                    let now = self.host.now_seconds();
                    return Ok(self
                        .admission
                        .failed("admission_settle", kind, now, &self.policy));
                }
            };
            if let Some(kind) = settled.failure {
                return Ok(self.admission.failed(
                    "admission_ingest",
                    kind,
                    settled.now,
                    &self.policy,
                ));
            }
            self.admission.failures = 0;
        }
    }

    async fn settle_admitted_batch(
        &mut self,
        batch: Batch,
        method: &'static str,
        scope_group: Option<cgka_traits::GroupId>,
    ) -> Result<Result<SettledBatch, cgka_traits::storage::StorageError>, PrepareExit> {
        let settled_routes: BTreeSet<TransportReconciliationRoute> = batch
            .events
            .iter()
            .map(|(_, event)| event.route.clone())
            .collect();
        let (keys, deliveries): (Vec<_>, Vec<_>) = batch
            .events
            .into_iter()
            .map(|(group, event)| {
                (
                    (group, event.delivery.message.id.as_slice().to_vec()),
                    event.delivery,
                )
            })
            .unzip();
        let Some(outcomes) = self.host.admit_staged(deliveries, scope_group).await else {
            return Err(PrepareExit::Stopped);
        };
        let mut groups = Vec::with_capacity(outcomes.len());
        let mut settled = Vec::with_capacity(outcomes.len());
        let mut failure = None;
        let mut refused = 0usize;
        for ((group, id), admitted) in keys.into_iter().zip(outcomes) {
            groups.push(group);
            let settlement = if matches!(admitted, Ok(Admitted::Refused)) {
                refused += 1;
                StagedRecoverySettlement::Refused
            } else {
                StagedRecoverySettlement::Admitted
            };
            settled.push((id, settlement));
            if matches!(admitted, Ok(Admitted::NoTrace) | Err(_)) {
                failure = admitted.err();
                break;
            }
        }
        // One transaction: a failure lets no row of the batch go, and the
        // next admission settles each again.
        let removed = match self
            .host
            .scoped_turn(settled_routes.clone(), move |turn| {
                let settled = settled
                    .iter()
                    .map(|(event_id, settlement)| (event_id.as_slice(), *settlement))
                    .collect::<Vec<_>>();
                turn.app.settle_staged_recovery_events(&settled)
            })
            .await
        {
            None => return Err(PrepareExit::Stopped),
            Some(Ok(removed)) => removed,
            Some(Err(error)) => return Ok(Err(error)),
        };
        let now = self.host.now_seconds();
        // A row whose event is not in the seen index after its ingest
        // stays staged, and its group waits behind it.
        let mut kept_back = BTreeSet::new();
        let mut moved = BTreeSet::new();
        let mut events = 0usize;
        for (group, removed) in groups.into_iter().zip(removed) {
            if removed {
                events += 1;
                moved.insert(group);
            } else {
                kept_back.insert(group);
            }
        }
        if events > 0 {
            self.admission
                .pending_fence_reconcile
                .extend(settled_routes);
        }
        tracing::debug!(
            target: TARGET,
            method = method,
            events = events,
            refused = refused,
            groups_admitted = moved.len(),
            groups_held = kept_back.len(),
        );
        for group in moved.difference(&kept_back) {
            self.admission.held.clear(group);
        }
        let had_kept_back = !kept_back.is_empty();
        for group in kept_back {
            self.admission.hold(group, now, &self.policy);
        }
        Ok(Ok(SettledBatch {
            now,
            had_kept_back,
            failure,
        }))
    }

    /// Admit up to one bounded batch of ready staged events for `group_id`
    /// only, oldest first below `group_id`'s ordinary admission frontier
    /// (mdk#2283). Bypasses any pre-existing in-memory admission hold on
    /// `group_id` without touching unrelated groups' staged rows, epoch-gap
    /// schedules, or account-wide admission pause state, and surfaces storage
    /// errors directly instead of masking them as `Stalled`.
    pub(super) async fn admit_group_batch(
        &mut self,
        group_id: &[u8],
        bound: &PassBound,
    ) -> Result<AdmitGroupBatch, PrepareExit> {
        loop {
            if self.cancel.is_cancelled() {
                return Err(PrepareExit::Stopped);
            }
            if bound.ended() {
                return Err(PrepareExit::idle(None));
            }
            let target = group_id.to_vec();
            let policy = self.policy;
            let batch = match self
                .scoped_debt_turn(group_id, Some(bound), move |turn, admission| {
                    let group_routes: BTreeSet<TransportReconciliationRoute> = turn
                        .routes
                        .iter()
                        .filter(|route| {
                            !suspended(route)
                                && route.group_id.as_deref() == Some(target.as_slice())
                        })
                        .map(|route| route.route.clone())
                        .collect();
                    if group_routes.is_empty() {
                        return Ok(Batch {
                            events: Vec::new(),
                            discarded: 0,
                        });
                    }
                    let staged: BTreeSet<TransportReconciliationRoute> = turn
                        .app
                        .staged_recovery_routes()?
                        .into_iter()
                        .filter(|route| group_routes.contains(route))
                        .collect();
                    admission
                        .record_fences_for_scope(policy.fences_per_unit, Some(&group_routes))?;
                    admission.releasable_for_group(&target, policy.admission_per_turn, &staged)
                })
                .await
            {
                None => return Err(PrepareExit::Stopped),
                Some(Ok(batch)) => batch,
                Some(Err(error)) => {
                    tracing::warn!(
                        target: TARGET,
                        method = "catch_up_admission_plan",
                        error_kind = "storage",
                        "targeted catch-up admission planning failed"
                    );
                    return Ok(AdmitGroupBatch::Failed(error));
                }
            };
            if batch.discarded > 0 {
                continue;
            }
            if batch.events.is_empty() {
                return Ok(AdmitGroupBatch::Empty);
            }
            let settled = match self
                .settle_admitted_batch(
                    batch,
                    "admit_group_batch",
                    Some(cgka_traits::GroupId::new(group_id.to_vec())),
                )
                .await?
            {
                Ok(settled) => settled,
                Err(error) => {
                    tracing::warn!(
                        target: TARGET,
                        method = "catch_up_admission_settle",
                        error_kind = "storage",
                        "targeted catch-up admission settlement failed"
                    );
                    return Ok(AdmitGroupBatch::Failed(error));
                }
            };
            let stalled = settled.had_kept_back || settled.failure.is_some();
            if let Some(kind) = settled.failure {
                // Scope the backoff hold strictly to `group_id` without
                // tripping account-wide `self.admission.paused_until`. If
                // `settle_admitted_batch` already held the group for a kept-back
                // row in this batch, avoid advancing its failure count twice
                // (mdk#5128).
                if !settled.had_kept_back {
                    self.admission.hold(
                        GroupKey::Group(group_id.to_vec()),
                        settled.now,
                        &self.policy,
                    );
                }
                tracing::warn!(
                    target: TARGET,
                    method = "catch_up_admission_ingest",
                    error_kind = kind,
                    "targeted catch-up staged event ingest stalled"
                );
            }
            return Ok(if stalled {
                AdmitGroupBatch::Stalled
            } else {
                AdmitGroupBatch::Admitted
            });
        }
    }
}

struct SettledBatch {
    now: u64,
    had_kept_back: bool,
    failure: Option<&'static str>,
}

/// Outcome of admitting one bounded staged batch for a single group during
/// [`RecoveryRunner::catch_up_group`].
pub(super) enum AdmitGroupBatch {
    Admitted,
    Empty,
    Stalled,
    Failed(cgka_traits::storage::StorageError),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan<'t>(
        turn: &DebtTurn<'t>,
        policy: &RecoveryRunnerPolicy,
        held: &BTreeSet<GroupKey>,
        scope_in: &PlanScope<'_>,
        admission: &mut Admission<'t>,
    ) -> StorageResult<PlannedBatch> {
        plan_with_pending_fences(turn, policy, held, scope_in, &BTreeSet::new(), admission)
    }
    use crate::client::history_recovery::recovery_runner::tails::LiveTailRead;
    use crate::client::history_recovery::recovery_runner::{NO_HELD_FRAMES, epoch_gap, select};
    use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
    use cgka_traits::{
        MemberId, MessageId, TransportDelivery, TransportDeliveryPlane, TransportDeliverySource,
    };
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::Cell;
    use storage_sqlite::{
        CopyFloorReason, RecoveryCoverageProof, RecoveryCoverageSlice, RecoveryStagedSlice,
        SqliteAccountStorage, StoredEpochBackfillIntent,
    };

    const RELAY: &str = "wss://admission-reuse.example";
    const OTHER: &str = "wss://admission-other.example";
    const NOW: u64 = 1_500_000;

    struct StaticTails(u64);

    impl LiveTailRead for StaticTails {
        fn history_end(&self, _route: &TransportReconciliationRoute, _relay: &str) -> Option<u64> {
            Some(self.0)
        }
    }

    fn group_route(byte: u8) -> TransportReconciliationRoute {
        TransportReconciliationRoute::Group([byte; 32])
    }

    fn runner_route(byte: u8) -> RunnerRoute {
        RunnerRoute {
            route: group_route(byte),
            group_id: Some(vec![byte; 16]),
            local_epoch: None,
            required: vec![RELAY.to_owned()],
            best_effort: Vec::new(),
            unrecoverable: false,
            window: false,
            goal_until: None,
            welcome_floor: None,
        }
    }

    fn staged_delivery(
        route_byte: u8,
        id_byte: u8,
        created_at: u64,
        payload_len: usize,
    ) -> TransportDelivery {
        let source = TransportSource("nostr".to_owned());
        TransportDelivery {
            account_id: MemberId::new(vec![1; 32]),
            group_id_hint: None,
            message: TransportMessage {
                id: MessageId::new(vec![id_byte; 32]),
                payload: vec![id_byte; payload_len],
                timestamp: Timestamp(created_at),
                causal_deps: Vec::new(),
                source: source.clone(),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: vec![route_byte; 32],
                },
            },
            received_at: Timestamp(created_at),
            source: TransportDeliverySource {
                transport: source,
                plane: TransportDeliveryPlane::Group,
                endpoint: None,
                subscription_id: Some("recovery".to_owned()),
                wire: None,
            },
        }
    }

    const FLOOR: u64 = NOW - 3_600;
    const CAPTURE: RecoveryCoverageRange = RecoveryCoverageRange {
        since_seconds: NOW - 600,
        until_seconds: NOW - 300,
    };

    fn fence_turn<'a>(
        app: &'a storage_sqlite::SqliteAppStorage,
        routes: &'a [RunnerRoute],
        count: &'a LiveCount,
    ) -> DebtTurn<'a> {
        DebtTurn {
            app,
            routes,
            inbox: [0; 32],
            now: NOW,
            tails: &StaticTails(NOW),
            live_counts: std::slice::from_ref(count),
            live_held_frames: &NO_HELD_FRAMES,
            audit: &|_, _| {},
            audits: false,
            repair_until: None,
        }
    }

    fn widen_for_capture(
        app: &storage_sqlite::SqliteAppStorage,
        routes: &[RunnerRoute],
    ) -> LiveCount {
        let routes = routes.iter().map(|r| r.route.clone()).collect::<Vec<_>>();
        app.widen_recovery_coverage_goals(&routes, FLOOR, CopyFloorReason::Clamp)
            .unwrap();
        LiveCount {
            routes,
            relay: RELAY.to_owned(),
            since: CAPTURE.since_seconds,
            oldest_seen: Some(CAPTURE.until_seconds),
        }
    }

    fn record_boundary(
        app: &storage_sqlite::SqliteAppStorage,
        route: &TransportReconciliationRoute,
    ) {
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route,
                relay: RELAY,
                since_seconds: FLOOR,
                until_seconds: NOW,
                proof: RecoveryCoverageProof::LiveBoundary,
            }],
            NOW,
        )
        .unwrap();
    }

    /// Reusing one `Admission` across phases of a `debt_turn` (and `begin_turn`)
    /// eliminates redundant fence/staging queries in steady state while
    /// refreshing coherently whenever `reclaim_unlisted`, `record_fences`, or
    /// `epoch_gap::advance` mutates underlying tables.
    #[test]
    fn debt_turn_reuses_one_admission_snapshot_and_refreshes_coherently_on_writes() {
        thread_local! {
            static FENCE_READS: Cell<usize> = const { Cell::new(0) };
            static STAGED_SUMMARY_READS: Cell<usize> = const { Cell::new(0) };
        }
        fn count_sql(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(_, sql) = event {
                if sql.contains("FROM account_recovery_unit_fences") {
                    FENCE_READS.with(|c| c.set(c.get() + 1));
                }
                if sql.contains("account_recovery_staged")
                    && (sql.contains("COUNT(*), COALESCE(SUM(bytes), 0)")
                        || sql.contains("SELECT DISTINCT route_kind, route_id"))
                {
                    STAGED_SUMMARY_READS.with(|c| c.set(c.get() + 1));
                }
            }
        }
        let reset_counts = || {
            FENCE_READS.with(|c| c.set(0));
            STAGED_SUMMARY_READS.with(|c| c.set(0));
        };

        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let app = storage.app_storage();
        let routes = [1, 2, 3].map(runner_route);
        let count = widen_for_capture(&app, &routes);
        let route_keys = &count.routes;
        // Persist steady-state fences matching `live_counts` so `record_fences`
        // performs zero writes on steady-state turns.
        for route in route_keys {
            app.set_recovery_unit_fences(route, RELAY, &[CAPTURE])
                .unwrap();
        }
        let policy = RecoveryRunnerPolicy::default();
        let turn = fence_turn(&app, &routes, &count);

        storage
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_sql))
            .unwrap();

        // Part 1a: Steady-state `admission::plan` + trailing `live_fences`
        // shares one `Admission`: 1 fence-table read, 1 staged-routes read.
        reset_counts();
        let mut admission = Admission::new(&turn);
        let batch = plan(
            &turn,
            &policy,
            &BTreeSet::new(),
            &PlanScope {
                wake_scope: super::super::WakeScope::AllDebt,
                held_hints: &BTreeSet::new(),
                maintenance_paused: false,
                settled: &SettledLiveCaptures::default(),
                settled_staged: &SettledStagedRoutes::default(),
            },
            &mut admission,
        )
        .unwrap()
        .batch;
        assert!(batch.events.is_empty());
        let fences = admission.live_fences().unwrap();
        assert_eq!(fences.len(), 3);
        assert_eq!(
            FENCE_READS.with(Cell::get),
            1,
            "plan + trailing live_fences must read account_recovery_unit_fences only once"
        );
        assert_eq!(
            STAGED_SUMMARY_READS.with(Cell::get),
            1,
            "cold plan warms staged summary cache with a single query"
        );

        // Part 1b: Steady-state `epoch_gap::advance` + `select::survey` +
        // trailing `live_fences` shares one `Admission`: 1 fence read and 0
        // extra staged-summary SQL reads while staging is unchanged.
        reset_counts();
        let mut admission = Admission::new(&turn);
        let _visits =
            epoch_gap::advance(&turn, &policy, &Stalled::default(), &mut admission).unwrap();
        let given_up = admission.given_up_groups().unwrap();
        let surveyed = select::survey(
            &turn,
            &policy,
            &Stalled::default(),
            &mut admission,
            &given_up,
            None,
        )
        .unwrap();
        assert_eq!(surveyed.candidates.len(), 3);
        let fences_after_survey = admission.live_fences().unwrap();
        assert!(fences_after_survey == fences);
        assert_eq!(
            FENCE_READS.with(Cell::get),
            1,
            "epoch_gap + survey + trailing live_fences must read account_recovery_unit_fences only once"
        );
        assert_eq!(
            STAGED_SUMMARY_READS.with(Cell::get),
            0,
            "steady-state survey reuses warm staged summary cache without re-scanning account_recovery_staged"
        );

        // Part 1c: `select::begin_batch` across primary + 2 peers shares one
        // `Admission` and reuses the warm staged summary cache (0 SQL reads).
        reset_counts();
        let mut admission = Admission::new(&turn);
        let begun = select::begin_batch(
            &turn,
            &mut admission,
            &surveyed.candidates[0],
            &surveyed.candidates[1..],
            None,
            select::Compares::Never,
            &policy,
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(begun.is_some());
        assert_eq!(
            STAGED_SUMMARY_READS.with(Cell::get),
            0,
            "begin_batch reuses warm staged summary cache without re-scanning account_recovery_staged"
        );

        storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();

        // Part 2a: Coherence across `reclaim_unlisted` — cached `staged` total
        // must refresh so backpressure lifts immediately after reclamation.
        let unlisted = group_route(99);
        let delivery = staged_delivery(99, 77, NOW - 100, 128);
        app.stage_recovery_slice(
            &RecoveryStagedSlice {
                route: &unlisted,
                relay: RELAY,
                events: &[delivery],
                fetched_bytes: 128,
                covered: &[],
                proof: RecoveryCoverageProof::SweepSlice,
                mark: app.recovery_coverage_mark().unwrap(),
            },
            NOW,
        )
        .unwrap();
        let tight_bounds = RecoveryStagingBounds {
            group_events: 100,
            group_bytes: 100_000,
            account_bytes: 1,
        };
        let key_other_relay = UnitKey {
            route: route_keys[0].clone(),
            relay: OTHER.to_owned(),
        };
        let mut admission = Admission::new(&turn);
        assert!(
            admission
                .backpressured(&key_other_relay, &tight_bounds, false)
                .unwrap(),
            "unlisted staged bytes must initially trigger account backpressure"
        );
        let listed = admission.reclaim_unlisted().unwrap();
        assert!(listed.is_empty());
        assert!(
            !admission
                .backpressured(&key_other_relay, &tight_bounds, false)
                .unwrap(),
            "reclaim_unlisted must invalidate cached staged usage on the same Admission"
        );

        // Part 2b: Coherence across `record_fences` — coalescing > per_unit
        // capture ranges (and dropping demoted-relay fences) refreshes `Admission`.
        let r1 = &route_keys[0];
        let old_range = RecoveryCoverageRange {
            since_seconds: NOW - 900,
            until_seconds: NOW - 800,
        };
        let new_range = RecoveryCoverageRange {
            since_seconds: NOW - 400,
            until_seconds: NOW - 300,
        };
        // Cover the gap between `old_range` and `new_range`, and store a stale
        // demoted-relay fence on `OTHER` (not in `routes[0].required`).
        app.set_recovery_unit_fences(r1, RELAY, &[old_range, new_range])
            .unwrap();
        app.set_recovery_unit_fences(r1, OTHER, &[old_range])
            .unwrap();
        let coalescing_turn = DebtTurn {
            live_counts: &[],
            ..turn
        };
        let mut admission = Admission::new(&coalescing_turn);
        admission.record_fences_for_scope(1, None).unwrap();
        let coalesced_fences = admission.live_fences().unwrap();
        let fresh_fences = live_fences(&coalescing_turn).unwrap();
        assert!(coalesced_fences == fresh_fences);
        assert_eq!(
            app.recovery_unit_fences()
                .unwrap()
                .into_iter()
                .filter(|f| f.route == *r1 && f.relay == OTHER)
                .count(),
            0,
            "demoted relay fence must be cleared"
        );
        assert_eq!(
            app.recovery_unit_fences()
                .unwrap()
                .into_iter()
                .filter(|f| f.route == *r1 && f.relay == RELAY)
                .map(|f| f.range)
                .collect::<Vec<_>>(),
            vec![RecoveryCoverageRange {
                since_seconds: old_range.since_seconds,
                until_seconds: new_range.until_seconds,
            }]
        );

        // Part 2c: Coherence across `epoch_gap::advance` — uncovering debt inside
        // a stored capture invalidates cached groups so trailing `live_fences`
        // immediately restores the fence on the same `Admission`.
        let g2 = &route_keys[1];
        record_boundary(&app, g2);
        app.set_recovery_unit_fences(g2, RELAY, &[CAPTURE]).unwrap();
        let g2_turn = DebtTurn {
            routes: &routes[1..2],
            live_counts: &[],
            ..turn
        };
        let mut admission = Admission::new(&g2_turn);
        assert!(
            admission.live_fences().unwrap().is_empty(),
            "covered capture has no owed debt before epoch-gap visit"
        );
        app.arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode([2u8; 16]),
            stalled_epoch: 1,
        }])
        .unwrap();
        let advanced =
            epoch_gap::advance(&g2_turn, &policy, &Stalled::default(), &mut admission).unwrap();
        assert!(advanced.started);
        let restored = admission.live_fences().unwrap();
        assert!(
            restored
                == vec![LiveFence {
                    routes: vec![g2.clone()],
                    release_before: CAPTURE.since_seconds,
                }],
            "epoch_gap::advance opening a visit must invalidate cached debt on the same Admission"
        );
    }

    #[test]
    fn record_fences_batches_writes_updates_cache_in_place_and_rolls_back_atomically_on_fault() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use storage_sqlite::SqliteTimingOperation;

        thread_local! {
            static FENCE_READS: Cell<usize> = const { Cell::new(0) };
            static UNIT_READS: Cell<usize> = const { Cell::new(0) };
            static STAGED_MIN_READS: Cell<usize> = const { Cell::new(0) };
        }
        fn count_sql(event: TraceEvent<'_>) {
            let TraceEvent::Stmt(_, sql) = event else {
                return;
            };
            let normalized = sql.trim_start();
            if normalized.starts_with("SELECT")
                && normalized.contains("account_recovery_unit_fences")
            {
                FENCE_READS.with(|c| c.set(c.get() + 1));
            }
            if normalized.starts_with("SELECT") && normalized.contains("account_recovery_units") {
                UNIT_READS.with(|c| c.set(c.get() + 1));
            }
            if normalized.starts_with("SELECT MIN(created_at_seconds)") {
                STAGED_MIN_READS.with(|c| c.set(c.get() + 1));
            }
        }
        let reset = || {
            FENCE_READS.with(|c| c.set(0));
            UNIT_READS.with(|c| c.set(0));
            STAGED_MIN_READS.with(|c| c.set(0));
        };

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("fences.db");
        let key = storage_sqlite::SqlCipherKey::raw([9u8; 32]);
        let storage = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
        let app = storage.app_storage();
        let writes = Arc::new(AtomicUsize::new(0));
        let writes_obs = Arc::clone(&writes);
        storage.set_timing_observer(Some(Arc::new(move |op, _, _| {
            if op == SqliteTimingOperation::WriteBegin {
                writes_obs.fetch_add(1, Ordering::SeqCst);
            }
        })));

        let routes = [1, 2, 3, 4].map(runner_route);
        let count = widen_for_capture(&app, &routes);
        let route_keys = &count.routes;
        let policy = RecoveryRunnerPolicy::default();
        let turn = fence_turn(&app, &routes, &count);

        storage
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_sql))
            .unwrap();

        // 1. All 4 new fences persist in ONE enclosing transaction, empty staging
        //    skips per-route MIN queries, and trailing `live_fences()` performs
        //    zero extra reads of fences or units.
        writes.store(0, Ordering::SeqCst);
        reset();
        let mut admission = Admission::new(&turn);
        let batch = plan(
            &turn,
            &policy,
            &BTreeSet::new(),
            &PlanScope {
                wake_scope: super::super::WakeScope::HeldFramesOnly,
                held_hints: &BTreeSet::new(),
                maintenance_paused: false,
                settled: &SettledLiveCaptures::default(),
                settled_staged: &SettledStagedRoutes::default(),
            },
            &mut admission,
        )
        .unwrap()
        .batch;
        assert!(batch.events.is_empty());
        assert_eq!(
            writes.load(Ordering::SeqCst),
            1,
            "record_fences must batch all 4 unit fence writes into one SQLite transaction"
        );
        assert_eq!(
            STAGED_MIN_READS.with(Cell::get),
            0,
            "empty staging must short-circuit per-route MIN(created_at_seconds) queries"
        );
        reset();
        let cached = admission.live_fences().unwrap();
        assert_eq!(
            FENCE_READS.with(Cell::get),
            0,
            "trailing live_fences after non-widening record_fences must reuse cached fences"
        );
        assert_eq!(
            UNIT_READS.with(Cell::get),
            0,
            "trailing live_fences after non-widening record_fences must reuse cached group reads"
        );
        assert!(cached == live_fences(&turn).unwrap());
        assert_eq!(app.recovery_unit_fences().unwrap().len(), 4);

        // 2. Inject a fault on the 3rd route during a 4-route fence clear; the
        //    enclosing transaction must roll back all 4 deletes atomically and
        //    invalidate the cached fences on `Admission`.
        storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        storage_sqlite::expect_uncounted_writes_for_test(&db_path);
        let fault_conn = rusqlite::Connection::open(&db_path).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &fault_conn,
            &key,
            storage_sqlite::SqlCipherHardening::cipher_only(),
        )
        .unwrap();
        let r3_hex = hex::encode([3u8; 32]);
        fault_conn
            .execute_batch(&format!(
                "CREATE TRIGGER fail_r3_fence_delete BEFORE DELETE ON account_recovery_unit_fences
                 WHEN OLD.route_id = x'{r3_hex}'
                 BEGIN SELECT RAISE(ABORT, 'injected fence delete fault'); END;"
            ))
            .unwrap();
        let clear_turn = DebtTurn {
            live_counts: &[],
            ..turn
        };
        for route in route_keys {
            record_boundary(&app, route);
        }
        let mut admission = Admission::new(&clear_turn);
        let err = admission.record_fences_for_scope(policy.fences_per_unit, None);
        assert!(
            err.is_err(),
            "injected delete fault must fail record_fences"
        );
        assert!(
            admission.fences_or_staged_invalidated(),
            "failed record_fences must invalidate Admission fence cache"
        );
        assert_eq!(
            app.recovery_unit_fences().unwrap().len(),
            4,
            "failed record_fences must roll back all 4 deletes atomically"
        );
        // After dropping the trigger, clearing all 4 fences runs in 1 WriteBegin.
        fault_conn
            .execute_batch("DROP TRIGGER fail_r3_fence_delete;")
            .unwrap();
        writes.store(0, Ordering::SeqCst);
        admission
            .record_fences_for_scope(policy.fences_per_unit, None)
            .unwrap();
        assert_eq!(
            writes.load(Ordering::SeqCst),
            1,
            "clearing all 4 fences must run in one SQLite transaction"
        );
        assert!(app.recovery_unit_fences().unwrap().is_empty());
    }

    #[test]
    fn retained_route_with_future_goal_until_marks_group_clock_sensitive_until_cutoff() {
        struct NoTails;
        impl crate::client::history_recovery::recovery_runner::tails::LiveTailRead for NoTails {
            fn history_end(
                &self,
                _route: &TransportReconciliationRoute,
                _relay: &str,
            ) -> Option<u64> {
                None
            }
        }

        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let app = storage.app_storage();
        let policy = RecoveryRunnerPolicy::default();
        let now = 1_000_000u64;
        let floor = now - 3_600;
        let relay_a = "wss://a.example";
        let relay_b = "wss://b.example";
        let route_a = TransportReconciliationRoute::Group([1u8; 32]);
        let route_b = TransportReconciliationRoute::Group([2u8; 32]);

        for route in [&route_a, &route_b] {
            app.widen_recovery_coverage_goals(
                std::slice::from_ref(route),
                floor,
                CopyFloorReason::Clamp,
            )
            .unwrap();
        }
        // Relay A has a persisted fence and failed `NoProgress` (`left = true`,
        // `pursued = true`, still owing its capture).
        app.set_recovery_unit_fences(
            &route_a,
            relay_a,
            &[RecoveryCoverageRange {
                since_seconds: now - 60,
                until_seconds: now,
            }],
        )
        .unwrap();
        app.begin_recovery_unit_attempt(&route_a, relay_a, None, now)
            .unwrap();
        app.settle_recovery_unit(
            &route_a,
            relay_a,
            storage_sqlite::RecoveryUnitOutcome::NoProgress,
            &policy.unit,
            now,
        )
        .unwrap();

        // Tail-less retained sibling `route_b` on relay B (`goal_until = now + 900`)
        // is `Active` + `Unreachable` and covered through `now`, so at `now`
        // `serves = true` keeps the group unfenced, while at `now + 1` its debt
        // grows and strands the group so A's fence must activate.
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: &route_b,
                relay: relay_b,
                since_seconds: floor,
                until_seconds: now,
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            now,
        )
        .unwrap();
        app.begin_recovery_unit_attempt(&route_b, relay_b, None, now)
            .unwrap();
        app.settle_recovery_unit(
            &route_b,
            relay_b,
            storage_sqlite::RecoveryUnitOutcome::Unreachable,
            &policy.unit,
            now,
        )
        .unwrap();

        let make_routes = |goal_until: Option<u64>| {
            vec![
                RunnerRoute {
                    route: route_a.clone(),
                    group_id: Some(vec![7u8; 16]),
                    local_epoch: Some(2),
                    required: vec![relay_a.to_owned()],
                    best_effort: Vec::new(),
                    window: false,
                    goal_until: None,
                    unrecoverable: false,
                    welcome_floor: None,
                },
                RunnerRoute {
                    route: route_b.clone(),
                    group_id: Some(vec![7u8; 16]),
                    local_epoch: Some(2),
                    required: vec![relay_b.to_owned()],
                    best_effort: Vec::new(),
                    window: false,
                    goal_until,
                    unrecoverable: false,
                    welcome_floor: None,
                },
            ]
        };

        let tails = NoTails;
        let empty_held = BTreeMap::new();
        let noop_audit = |_: Option<&[u8]>, _: marmot_forensics::AuditEventKind| {};

        // 1. Retained route with future `goal_until = Some(now + 900)`:
        //    omitted from `fences` at `now`, recorded in `clock_sensitive` at
        //    `now + 1`, and restored at `now + 1` by a scoped refresh.
        let future_routes = make_routes(Some(now + 900));
        let turn_t = DebtTurn {
            app: &app,
            routes: &future_routes,
            now,
            tails: &tails,
            live_counts: &[],
            live_held_frames: &empty_held,
            inbox: [0u8; 32],
            audit: &noop_audit,
            audits: false,
            repair_until: None,
        };
        let mut admission_t = Admission::new(&turn_t);
        let snap_t = admission_t.live_fences_snapshot().unwrap();
        assert!(
            snap_t.fences.is_empty(),
            "at T, covered retained sibling B must keep the group unfenced"
        );
        let expired_at_t1: BTreeSet<_> = snap_t
            .clock_sensitive
            .iter()
            .filter(|(_, expires_at)| *expires_at <= now + 1)
            .flat_map(|(routes, _)| routes.iter().cloned())
            .collect();
        assert!(
            expired_at_t1.contains(&route_a) && expired_at_t1.contains(&route_b),
            "retained route with future goal_until must expire at T + 1"
        );

        let turn_t1 = DebtTurn {
            now: now + 1,
            ..turn_t
        };
        let mut admission_t1 = Admission::new(&turn_t1);
        let snap_t1 = admission_t1
            .live_fences_snapshot_for_scope(&snap_t, &expired_at_t1)
            .unwrap();
        assert!(
            snap_t1
                .fences
                .iter()
                .any(|fence| fence.routes.contains(&route_a)),
            "at T + 1, scoped refresh of expired retained-route group must restore A's live fence"
        );

        // 2. Retained route whose cutoff already passed (`goal_until = Some(now)`):
        //    debt cannot grow at `now + 1`, so no clock expiry is recorded.
        let reached_routes = make_routes(Some(now));
        let turn_reached = DebtTurn {
            routes: &reached_routes,
            ..turn_t
        };
        let mut admission_reached = Admission::new(&turn_reached);
        let snap_reached = admission_reached.live_fences_snapshot().unwrap();
        assert!(
            snap_reached.clock_sensitive.is_empty(),
            "retained route with goal_until <= now must not register a spurious T + 1 expiry"
        );
    }

    /// A live-REQ capture that extends past `turn.now` (e.g. a future-dated
    /// oldest event at `T + 5` while coverage is complete through `T`) owes
    /// nothing at `T`, so paused `admission::plan` must schedule durable
    /// reconciliation at `T + 1`. Once the wall clock reaches `T + 1` with no
    /// uncover-mark change, paused `admission::plan` persists the newly owed
    /// fence to SQLite so it survives close/reopen even with empty `live_counts`
    /// (`mdk#4625`).
    #[test]
    fn paused_admission_persists_future_capture_fence_once_clock_reaches_it_and_survives_reopen() {
        use crate::client::history_recovery::recovery_runner::LiveTailRead;

        struct NoTails;
        impl LiveTailRead for NoTails {
            fn history_end(&self, _: &TransportReconciliationRoute, _: &str) -> Option<u64> {
                None
            }
            fn owed_until(&self, _: &TransportReconciliationRoute, _: &str, now: u64) -> u64 {
                now
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("future-capture-fence.sqlite");
        let key = storage_sqlite::SqlCipherKey::raw([7u8; 32]);
        let route = TransportReconciliationRoute::Group([42u8; 32]);
        let relay = "wss://relay.example";
        let now = 20_000u64;
        let floor = now - 600;
        let policy = RecoveryRunnerPolicy::default();
        let live_counts = vec![LiveCount {
            routes: vec![route.clone()],
            relay: relay.to_owned(),
            since: now - 30,
            // `capture()` is `[since, oldest_seen] = [T - 30, T + 5]`.
            oldest_seen: Some(now + 5),
        }];
        let routes = vec![RunnerRoute {
            route: route.clone(),
            group_id: Some(vec![42]),
            required: vec![relay.to_owned()],
            best_effort: Vec::new(),
            window: false,
            unrecoverable: false,
            welcome_floor: None,
            local_epoch: Some(1),
            goal_until: None,
        }];
        let tails = NoTails;
        let empty_held = BTreeMap::new();
        let noop_audit = |_: Option<&[u8]>, _: marmot_forensics::AuditEventKind| {};

        {
            let storage = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
            let app = storage.app_storage();
            app.widen_recovery_coverage_goals(
                std::slice::from_ref(&route),
                floor,
                storage_sqlite::CopyFloorReason::Clamp,
            )
            .unwrap();
            app.record_recovery_coverage(
                &[storage_sqlite::RecoveryCoverageSlice {
                    route: &route,
                    relay,
                    since_seconds: floor,
                    until_seconds: now,
                    proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
                }],
                now,
            )
            .unwrap();

            // At second `T`, debt through `T` is fully covered -> no fence is
            // persisted yet, but `settled_captures` records `reconcile_at = Some(T + 1)`.
            let turn_t = DebtTurn {
                app: &app,
                routes: &routes,
                now,
                tails: &tails,
                live_counts: &live_counts,
                live_held_frames: &empty_held,
                inbox: [0u8; 32],
                audit: &noop_audit,
                audits: false,
                repair_until: None,
            };
            let mut admission_t = Admission::new(&turn_t);
            let planned_t = plan(
                &turn_t,
                &policy,
                &BTreeSet::new(),
                &PlanScope {
                    wake_scope: super::super::WakeScope::HeldFramesOnly,
                    held_hints: &BTreeSet::new(),
                    maintenance_paused: true,
                    settled: &SettledLiveCaptures::default(),
                    settled_staged: &SettledStagedRoutes::default(),
                },
                &mut admission_t,
            )
            .unwrap();
            assert!(
                app.recovery_unit_fences().unwrap().is_empty(),
                "at T, fully covered debt must not persist a fence"
            );
            let settled_t = planned_t
                .settled_captures
                .expect("plan must return settled_captures");
            assert_eq!(
                settled_t
                    .captures
                    .get(&(route.clone(), relay.to_owned(), now - 30, now + 5))
                    .and_then(|(reconcile_at, _)| *reconcile_at),
                Some(now + 1),
                "capture extending past T must schedule reconciliation at T + 1"
            );

            // Second paused wake inside the same second `T`: skips quiet route.
            let mut admission_t_again = Admission::new(&turn_t);
            let _ = plan(
                &turn_t,
                &policy,
                &BTreeSet::new(),
                &PlanScope {
                    wake_scope: super::super::WakeScope::HeldFramesOnly,
                    held_hints: &BTreeSet::new(),
                    maintenance_paused: true,
                    settled: &settled_t,
                    settled_staged: &SettledStagedRoutes::default(),
                },
                &mut admission_t_again,
            )
            .unwrap();
            assert!(
                admission_t_again
                    .take_paused_refresh_scope()
                    .unwrap()
                    .is_empty(),
                "repeated wake within second T must not re-add future capture to scope"
            );

            // Advance wall clock to `T + 1` with unchanged uncover mark and
            // unchanged live_counts: paused `plan` must persist `[T + 1, T + 1]`.
            let mark_before = app.recovery_coverage_mark().unwrap();
            let turn_t1 = DebtTurn {
                now: now + 1,
                ..turn_t
            };
            let mut admission_t1 = Admission::new(&turn_t1);
            let _ = plan(
                &turn_t1,
                &policy,
                &BTreeSet::new(),
                &PlanScope {
                    wake_scope: super::super::WakeScope::HeldFramesOnly,
                    held_hints: &BTreeSet::new(),
                    maintenance_paused: true,
                    settled: &settled_t,
                    settled_staged: &SettledStagedRoutes::default(),
                },
                &mut admission_t1,
            )
            .unwrap();
            assert_eq!(app.recovery_coverage_mark().unwrap(), mark_before);
            let stored = app.recovery_unit_fences().unwrap();
            assert_eq!(stored.len(), 1);
            assert_eq!(stored[0].route, route);
            assert_eq!(stored[0].range.since_seconds, now - 30);
            assert_eq!(stored[0].range.until_seconds, now + 5);
        }

        // Reopen SQLite from disk with empty `live_counts` (simulating process
        // restart): the persisted fence must survive reopen and keep the group
        // fenced at `T + 1`.
        let reopened = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
        let app = reopened.app_storage();
        let stored_after_reopen = app.recovery_unit_fences().unwrap();
        assert_eq!(stored_after_reopen.len(), 1);
        assert_eq!(stored_after_reopen[0].range.since_seconds, now - 30);
        assert_eq!(stored_after_reopen[0].range.until_seconds, now + 5);
        let turn_reopen = DebtTurn {
            app: &app,
            routes: &routes,
            now: now + 1,
            tails: &tails,
            live_counts: &[],
            live_held_frames: &empty_held,
            inbox: [0u8; 32],
            audit: &noop_audit,
            audits: false,
            repair_until: None,
        };
        let mut admission_reopen = Admission::new(&turn_reopen);
        let fences = admission_reopen.live_fences().unwrap();
        assert!(
            fences
                .iter()
                .any(|fence| fence.routes.contains(&route) && fence.release_before == now + 1),
            "persisted future-capture fence must survive reopen and keep group fenced"
        );
    }

    #[test]
    fn paused_plan_skips_unchanged_quiet_staged_routes_and_rechecks_on_frontier_change() {
        thread_local! {
            static STAGED_SQL: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
        }
        fn trace_staged(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(stmt, raw_sql) = event {
                let sql = stmt.sql();
                if sql.contains("account_recovery_staged") {
                    STAGED_SQL.with_borrow_mut(|log| {
                        log.push(stmt.expanded_sql().unwrap_or_else(|| raw_sql.to_owned()));
                    });
                }
            }
        }

        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let app = storage.app_storage();
        let floor = NOW - 3_600;
        let held_route = group_route(1);
        let quiet_a = group_route(2);
        let quiet_b = group_route(3);
        let routes = vec![runner_route(1), runner_route(2), runner_route(3)];
        app.widen_recovery_coverage_goals(
            &[held_route.clone(), quiet_a.clone(), quiet_b.clone()],
            floor,
            CopyFloorReason::Clamp,
        )
        .unwrap();
        // Stage 2 events on `quiet_a` and 2 on `quiet_b` behind their frontiers
        // (`floor`), so neither is releasable initially.
        for (group_byte, route) in [(2u8, &quiet_a), (3u8, &quiet_b)] {
            let mark = app.recovery_coverage_mark().unwrap();
            app.stage_recovery_slice(
                &RecoveryStagedSlice {
                    route,
                    relay: RELAY,
                    events: &[
                        staged_delivery(group_byte, group_byte * 10 + 1, NOW - 20, 64),
                        staged_delivery(group_byte, group_byte * 10 + 2, NOW - 10, 64),
                    ],
                    fetched_bytes: 128,
                    covered: &[],
                    proof: RecoveryCoverageProof::SweepSlice,
                    mark,
                },
                NOW,
            )
            .unwrap();
        }
        let tails = StaticTails(NOW);
        let empty_held = BTreeMap::new();
        let noop_audit = |_: Option<&[u8]>, _: marmot_forensics::AuditEventKind| {};
        let policy = RecoveryRunnerPolicy::default();
        let turn = DebtTurn {
            app: &app,
            routes: &routes,
            inbox: [0; 32],
            now: NOW,
            tails: &tails,
            live_counts: &[],
            live_held_frames: &empty_held,
            audit: &noop_audit,
            audits: false,
            repair_until: None,
        };

        // 1a. An unpaused plan skips paused-only cache construction entirely.
        let mut admission_unpaused = Admission::new(&turn);
        let planned_unpaused = plan(
            &turn,
            &policy,
            &BTreeSet::new(),
            &PlanScope {
                wake_scope: super::super::WakeScope::AllDebt,
                held_hints: &BTreeSet::new(),
                maintenance_paused: false,
                settled: &SettledLiveCaptures::default(),
                settled_staged: &SettledStagedRoutes::default(),
            },
            &mut admission_unpaused,
        )
        .unwrap();
        assert!(planned_unpaused.batch.events.is_empty());
        assert!(
            planned_unpaused.settled_captures.is_none()
                && planned_unpaused.settled_staged.is_none(),
            "unpaused admission must not allocate or hash paused-only caches"
        );

        // 1b. The first paused plan seeds `settled_staged` with both quiet
        //     routes blocked behind their frontiers.
        let mut admission0 = Admission::new(&turn);
        let planned0 = plan(
            &turn,
            &policy,
            &BTreeSet::new(),
            &PlanScope {
                wake_scope: super::super::WakeScope::HeldFramesOnly,
                held_hints: &BTreeSet::new(),
                maintenance_paused: true,
                settled: &SettledLiveCaptures::default(),
                settled_staged: &SettledStagedRoutes::default(),
            },
            &mut admission0,
        )
        .unwrap();
        assert!(planned0.batch.events.is_empty());
        let settled_captures0 = planned0.settled_captures.unwrap();
        let settled_staged0 = planned0.settled_staged.unwrap();
        assert_eq!(settled_staged0.blocked_groups.len(), 2);

        // 2. While paused, `held_route` writes coverage + stages an event, then
        //    a paused plan runs with `held_hints = {held_route}`. Only
        //    `held_route` may be queried in `account_recovery_staged`; neither
        //    quiet route may be re-scanned.
        let mark = app.recovery_coverage_mark().unwrap();
        app.stage_recovery_slice(
            &RecoveryStagedSlice {
                route: &held_route,
                relay: RELAY,
                events: &[staged_delivery(1, 11, NOW - 5, 64)],
                fetched_bytes: 64,
                covered: &[RecoveryCoverageRange {
                    since_seconds: floor,
                    until_seconds: NOW - 10,
                }],
                proof: RecoveryCoverageProof::SweepSlice,
                mark,
            },
            NOW,
        )
        .unwrap();
        STAGED_SQL.with_borrow_mut(Vec::clear);
        storage
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace_staged))
            .unwrap();
        let held_hints = BTreeSet::from([held_route.clone()]);
        let mut admission1 = Admission::new(&turn);
        let planned1 = plan(
            &turn,
            &policy,
            &BTreeSet::new(),
            &PlanScope {
                wake_scope: super::super::WakeScope::HeldFramesOnly,
                held_hints: &held_hints,
                maintenance_paused: true,
                settled: &settled_captures0,
                settled_staged: &settled_staged0,
            },
            &mut admission1,
        )
        .unwrap();
        storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        assert!(planned1.batch.events.is_empty());
        let staged_sql = STAGED_SQL.with_borrow(Clone::clone);
        assert!(
            !staged_sql
                .iter()
                .any(|sql| sql.contains("GROUP BY route_kind, route_id")),
            "held-route staging write must refresh staged summary incrementally, not full-scan: {staged_sql:?}"
        );
        let staged_event_reads = staged_sql
            .iter()
            .filter(|sql| sql.contains("SELECT created_at_seconds, event_id"))
            .count();
        assert_eq!(
            staged_event_reads, 1,
            "paused plan must read staged events only for held_route, skipping both unchanged quiet routes: {staged_sql:?}"
        );
        let settled_captures1 = planned1.settled_captures.unwrap();
        let settled_staged1 = planned1.settled_staged.unwrap();

        // 3. When `quiet_a`'s coverage covers `[floor, NOW]`, advancing its
        //    frontier past its 2 staged rows, the very next paused plan must
        //    recheck `quiet_a` and release both events while still skipping
        //    `quiet_b`.
        app.record_recovery_coverage(
            &[storage_sqlite::RecoveryCoverageSlice {
                route: &quiet_a,
                relay: RELAY,
                since_seconds: floor,
                until_seconds: NOW,
                proof: RecoveryCoverageProof::LiveBoundary,
            }],
            NOW,
        )
        .unwrap();
        STAGED_SQL.with_borrow_mut(Vec::clear);
        storage
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace_staged))
            .unwrap();
        let mut admission2 = Admission::new(&turn);
        let planned2 = plan(
            &turn,
            &policy,
            &BTreeSet::new(),
            &PlanScope {
                wake_scope: super::super::WakeScope::HeldFramesOnly,
                held_hints: &BTreeSet::new(),
                maintenance_paused: true,
                settled: &settled_captures1,
                settled_staged: &settled_staged1,
            },
            &mut admission2,
        )
        .unwrap();
        storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        assert_eq!(
            planned2.batch.events.len(),
            2,
            "paused plan must release quiet_a's 2 staged events once its frontier advances"
        );
        assert!(
            planned2
                .batch
                .events
                .iter()
                .all(|(_, event)| event.route == quiet_a)
        );
        let staged_sql2 = STAGED_SQL.with_borrow(Clone::clone);
        let staged_event_reads2 = staged_sql2
            .iter()
            .filter(|sql| sql.contains("SELECT created_at_seconds, event_id"))
            .count();
        assert_eq!(
            staged_event_reads2, 1,
            "paused plan must read staged events only for quiet_a, keeping quiet_b and held_route skipped: {staged_sql2:?}"
        );

        // 4. Relay-scoped health invalidation: a relay failure on an unrelated
        //    relay (`relay_held`) must NOT reopen admission for quiet staged
        //    groups on `RELAY`, while a frontier-relevant failure on `RELAY`
        //    DOES recheck `quiet_b`.
        app.reclaim_staged_recovery_routes(std::slice::from_ref(&quiet_a))
            .unwrap();
        let relay_held = "wss://held-only.example/";
        let mut routes_multi = routes.clone();
        routes_multi[0].required = vec![relay_held.to_owned()];
        let turn_multi = DebtTurn {
            routes: &routes_multi,
            ..turn
        };
        let mut admission_seed_multi = Admission::new(&turn_multi);
        let seeded_multi = plan(
            &turn_multi,
            &policy,
            &BTreeSet::new(),
            &PlanScope {
                wake_scope: super::super::WakeScope::HeldFramesOnly,
                held_hints: &BTreeSet::new(),
                maintenance_paused: true,
                settled: &SettledLiveCaptures::default(),
                settled_staged: &SettledStagedRoutes::default(),
            },
            &mut admission_seed_multi,
        )
        .unwrap();
        assert!(seeded_multi.batch.events.is_empty());
        let settled_captures2 = seeded_multi.settled_captures.unwrap();
        let settled_staged2 = seeded_multi.settled_staged.unwrap();
        app.settle_recovery_unit(
            &held_route,
            relay_held,
            storage_sqlite::RecoveryUnitOutcome::Unreachable,
            &policy.unit,
            NOW,
        )
        .unwrap();
        STAGED_SQL.with_borrow_mut(Vec::clear);
        storage
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace_staged))
            .unwrap();
        let mut admission3 = Admission::new(&turn_multi);
        let planned3 = plan(
            &turn_multi,
            &policy,
            &BTreeSet::new(),
            &PlanScope {
                wake_scope: super::super::WakeScope::HeldFramesOnly,
                held_hints: &BTreeSet::new(),
                maintenance_paused: true,
                settled: &settled_captures2,
                settled_staged: &settled_staged2,
            },
            &mut admission3,
        )
        .unwrap();
        storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        assert!(planned3.batch.events.is_empty());
        let staged_sql3 = STAGED_SQL.with_borrow(Clone::clone);
        assert!(
            !staged_sql3.iter().any(|sql| {
                sql.contains("SELECT created_at_seconds, event_id")
                    && sql.contains(&hex::encode([3u8; 32]))
            }),
            "relay failure on relay_held must not recheck quiet_b on RELAY: {staged_sql3:?}"
        );

        // Now mark `RELAY` unreachable: `quiet_b` (which requires `RELAY`) MUST
        // be rechecked on the next paused plan, while `held_route` (which
        // requires only `relay_held`) stays skipped.
        let settled_captures3 = planned3.settled_captures.unwrap();
        let settled_staged3 = planned3.settled_staged.unwrap();
        app.settle_recovery_unit(
            &quiet_a,
            RELAY,
            storage_sqlite::RecoveryUnitOutcome::Unreachable,
            &policy.unit,
            NOW,
        )
        .unwrap();
        STAGED_SQL.with_borrow_mut(Vec::clear);
        storage
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace_staged))
            .unwrap();
        let mut admission4 = Admission::new(&turn_multi);
        let _ = plan(
            &turn_multi,
            &policy,
            &BTreeSet::new(),
            &PlanScope {
                wake_scope: super::super::WakeScope::HeldFramesOnly,
                held_hints: &BTreeSet::new(),
                maintenance_paused: true,
                settled: &settled_captures3,
                settled_staged: &settled_staged3,
            },
            &mut admission4,
        )
        .unwrap();
        storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        let staged_sql4 = STAGED_SQL.with_borrow(Clone::clone);
        assert!(
            staged_sql4.iter().any(|sql| {
                sql.contains("SELECT created_at_seconds, event_id")
                    && sql.contains(&hex::encode([3u8; 32]))
            }),
            "frontier-relevant relay failure on RELAY must recheck quiet_b: {staged_sql4:?}"
        );
        assert!(
            !staged_sql4.iter().any(|sql| {
                sql.contains("SELECT created_at_seconds, event_id")
                    && sql.contains(&hex::encode([1u8; 32]))
            }),
            "relay failure on RELAY must not recheck held_route on relay_held: {staged_sql4:?}"
        );

        // 5. Backward clock jump across a relay cooldown expiry:
        //    Relay A owes from `floor` (100) and had a cooldown expiring at
        //    `NOW - 5`; Relay B is healthy and owes from `NOW - 10` (200); an
        //    event is staged at `NOW - 15` (150). At `NOW`, Relay A's cooldown
        //    has expired so frontier = `floor` and the event is cached as
        //    blocked. If the clock rolls back to `NOW - 10` (back inside Relay
        //    A's cooldown while Relay B remains healthy), frontier jumps to
        //    `NOW - 10` and paused `plan()` must reject the future-timestamped
        //    cache and release the staged event without any DB or tail writes.
        let rollback_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let rollback_app = rollback_storage.app_storage();
        let relay_a = "wss://rollback-a.example/";
        let relay_b = "wss://rollback-b.example/";
        let rollback_route = group_route(4);
        let rollback_routes = vec![RunnerRoute {
            required: vec![relay_a.to_owned(), relay_b.to_owned()],
            ..runner_route(4)
        }];
        rollback_app
            .widen_recovery_coverage_goals(
                std::slice::from_ref(&rollback_route),
                floor,
                CopyFloorReason::Clamp,
            )
            .unwrap();
        // Relay B is covered through `NOW - 11`, so its first owed second is `NOW - 10`.
        rollback_app
            .record_recovery_coverage(
                &[storage_sqlite::RecoveryCoverageSlice {
                    route: &rollback_route,
                    relay: relay_b,
                    since_seconds: floor,
                    until_seconds: NOW - 11,
                    proof: RecoveryCoverageProof::SweepSlice,
                }],
                NOW,
            )
            .unwrap();
        // Relay A has a rate-limit cooldown `[NOW - 20, NOW - 5]`
        // (`unreachable_streak = 0`): expired at `NOW`, active at `NOW - 10`.
        let mut rb_policy = policy;
        rb_policy.unit.cooldown_base_seconds = 15;
        rollback_app
            .settle_recovery_unit(
                &rollback_route,
                relay_a,
                storage_sqlite::RecoveryUnitOutcome::RateLimited,
                &rb_policy.unit,
                NOW - 20,
            )
            .unwrap();
        let mark = rollback_app.recovery_coverage_mark().unwrap();
        rollback_app
            .stage_recovery_slice(
                &RecoveryStagedSlice {
                    route: &rollback_route,
                    relay: relay_b,
                    events: &[staged_delivery(4, 41, NOW - 15, 64)],
                    fetched_bytes: 64,
                    covered: &[],
                    proof: RecoveryCoverageProof::SweepSlice,
                    mark,
                },
                NOW,
            )
            .unwrap();
        let rollback_turn_now = DebtTurn {
            app: &rollback_app,
            routes: &rollback_routes,
            inbox: [0; 32],
            now: NOW,
            tails: &tails,
            live_counts: &[],
            live_held_frames: &empty_held,
            audit: &noop_audit,
            audits: false,
            repair_until: None,
        };
        let mut rb_adm0 = Admission::new(&rollback_turn_now);
        let rb_plan0 = plan(
            &rollback_turn_now,
            &policy,
            &BTreeSet::new(),
            &PlanScope {
                wake_scope: super::super::WakeScope::HeldFramesOnly,
                held_hints: &BTreeSet::new(),
                maintenance_paused: true,
                settled: &SettledLiveCaptures::default(),
                settled_staged: &SettledStagedRoutes::default(),
            },
            &mut rb_adm0,
        )
        .unwrap();
        assert!(
            rb_plan0.batch.events.is_empty(),
            "at NOW after relay_a's cooldown expired, relay_a holds frontier at floor so event at NOW - 15 is blocked"
        );
        let rb_settled_captures = rb_plan0.settled_captures.unwrap();
        let rb_settled_staged = rb_plan0.settled_staged.unwrap();
        assert_eq!(rb_settled_staged.computed_at, Some(NOW));
        assert_eq!(rb_settled_staged.blocked_groups.len(), 1);

        // Roll wall clock back to `NOW - 10` (inside relay_a's cooldown) with
        // zero DB writes or tail changes.
        let rollback_turn_back = DebtTurn {
            now: NOW - 10,
            ..rollback_turn_now
        };
        let mut rb_adm1 = Admission::new(&rollback_turn_back);
        let rb_plan1 = plan(
            &rollback_turn_back,
            &policy,
            &BTreeSet::new(),
            &PlanScope {
                wake_scope: super::super::WakeScope::HeldFramesOnly,
                held_hints: &BTreeSet::new(),
                maintenance_paused: true,
                settled: &rb_settled_captures,
                settled_staged: &rb_settled_staged,
            },
            &mut rb_adm1,
        )
        .unwrap();
        assert_eq!(
            rb_plan1.batch.events.len(),
            1,
            "backward clock jump into relay_a's cooldown must invalidate blocked staging cache and release the event at NOW - 15"
        );
    }

    #[test]
    fn caught_up_fenced_groups_with_left_tailless_relay_do_not_arm_1hz_clock_expiry() {
        struct NoTails;
        impl crate::client::history_recovery::recovery_runner::tails::LiveTailRead for NoTails {
            fn history_end(
                &self,
                _route: &TransportReconciliationRoute,
                _relay: &str,
            ) -> Option<u64> {
                None
            }
        }

        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let app = storage.app_storage();
        let policy = RecoveryRunnerPolicy::default();
        let now = 1_500_000u64;
        let floor = now - 3_600;
        let route = TransportReconciliationRoute::Group([9u8; 32]);
        let relay_left = "wss://left.example/";
        let relay_good = "wss://good.example/";
        let relay_owed = "wss://owed.example/";
        let relay_later = "wss://later.example/";

        app.widen_recovery_coverage_goals(
            std::slice::from_ref(&route),
            floor,
            CopyFloorReason::Clamp,
        )
        .unwrap();
        for relay in [relay_left, relay_good] {
            app.record_recovery_coverage(
                &[RecoveryCoverageSlice {
                    route: &route,
                    relay,
                    since_seconds: floor,
                    until_seconds: now,
                    proof: RecoveryCoverageProof::SweepSlice,
                }],
                now,
            )
            .unwrap();
        }
        app.settle_recovery_unit(
            &route,
            relay_left,
            storage_sqlite::RecoveryUnitOutcome::Unreachable,
            &policy.unit,
            now,
        )
        .unwrap();

        let live_counts = vec![LiveCount {
            routes: vec![route.clone()],
            relay: relay_left.to_owned(),
            since: now - 300,
            oldest_seen: Some(now - 10),
        }];
        let tails = NoTails;
        let empty_held = BTreeMap::new();
        let noop_audit = |_: Option<&[u8]>, _: marmot_forensics::AuditEventKind| {};
        let make_route = |required: Vec<&str>| {
            vec![RunnerRoute {
                route: route.clone(),
                group_id: Some(vec![9u8; 16]),
                local_epoch: Some(1),
                required: required.into_iter().map(str::to_owned).collect(),
                best_effort: Vec::new(),
                window: false,
                goal_until: None,
                unrecoverable: false,
                welcome_floor: None,
            }]
        };

        // 1. Caught-up fenced group with a `left` tail-less relay (alone or
        //    paired with a healthy relay) owes no capture debt, so losing
        //    `serves` at `now + 1` cannot change `release_before()`.
        for required in [vec![relay_left], vec![relay_good, relay_left]] {
            let routes = make_route(required);
            let turn = DebtTurn {
                app: &app,
                routes: &routes,
                now,
                tails: &tails,
                live_counts: &live_counts,
                live_held_frames: &empty_held,
                inbox: [0u8; 32],
                audit: &noop_audit,
                audits: false,
                repair_until: None,
            };
            let snap = Admission::new(&turn).live_fences_snapshot().unwrap();
            assert!(snap.fences.is_empty());
            assert!(
                snap.clock_sensitive.is_empty(),
                "caught-up fenced group with left tail-less relay must not arm now + 1 expiry"
            );
        }

        // 2. Add a `left && pursued` sibling (`relay_owed`) that still owes a
        //    persisted capture fence, while `relay_good` (`!left`) also serves:
        //    because `relay_good` stays `!left` even once it owes `now + 1`,
        //    the group cannot strand from clock growth alone.
        app.set_recovery_unit_fences(
            &route,
            relay_owed,
            &[RecoveryCoverageRange {
                since_seconds: now - 60,
                until_seconds: now - 10,
            }],
        )
        .unwrap();
        app.begin_recovery_unit_attempt(&route, relay_owed, None, now)
            .unwrap();
        app.settle_recovery_unit(
            &route,
            relay_owed,
            storage_sqlite::RecoveryUnitOutcome::NoProgress,
            &policy.unit,
            now,
        )
        .unwrap();
        let routes_with_good = make_route(vec![relay_good, relay_left, relay_owed]);
        let turn_with_good = DebtTurn {
            app: &app,
            routes: &routes_with_good,
            now,
            tails: &tails,
            live_counts: &live_counts,
            live_held_frames: &empty_held,
            inbox: [0u8; 32],
            audit: &noop_audit,
            audits: false,
            repair_until: None,
        };
        let snap_with_good = Admission::new(&turn_with_good)
            .live_fences_snapshot()
            .unwrap();
        assert!(snap_with_good.fences.is_empty());
        assert!(
            snap_with_good.clock_sensitive.is_empty(),
            "healthy !left serving sibling prevents clock-driven stranding"
        );

        // 3. When every serving sibling is `left` (`relay_left` covered through
        //    `now`, `relay_later` covered through `now + 120`), stranding waits
        //    until the LAST serving sibling starts owing (`now + 121`).
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: &route,
                relay: relay_later,
                since_seconds: floor,
                until_seconds: now + 120,
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            now,
        )
        .unwrap();
        app.settle_recovery_unit(
            &route,
            relay_later,
            storage_sqlite::RecoveryUnitOutcome::Unreachable,
            &policy.unit,
            now,
        )
        .unwrap();
        let routes_all_left = make_route(vec![relay_left, relay_later, relay_owed]);
        let turn_all_left = DebtTurn {
            app: &app,
            routes: &routes_all_left,
            now,
            tails: &tails,
            live_counts: &live_counts,
            live_held_frames: &empty_held,
            inbox: [0u8; 32],
            audit: &noop_audit,
            audits: false,
            repair_until: None,
        };
        let snap_all_left = Admission::new(&turn_all_left)
            .live_fences_snapshot()
            .unwrap();
        assert!(snap_all_left.fences.is_empty());
        assert_eq!(
            snap_all_left.clock_sensitive,
            vec![(vec![route], now + 121)],
            "stranding expiry must wait until the last serving left sibling owes"
        );
    }
}
