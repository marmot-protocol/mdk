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
    fn capture(&self) -> Option<RecoveryCoverageRange> {
        let oldest = self.oldest_seen?;
        (oldest >= self.since).then_some(RecoveryCoverageRange {
            since_seconds: self.since,
            until_seconds: oldest,
        })
    }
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
    relays_left: BTreeMap<&'t str, (bool, Option<u64>)>,
    /// True if any capture loaded in this turn had `until_seconds > turn.now`
    /// (future-dated event whose owed range can grow as wall clock ticks).
    has_future_capture: bool,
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
            has_future_capture: false,
            fenced: None,
            staged: None,
            staged_routes: None,
            given_up_groups: None,
            fences_or_staged_invalidated: false,
        }
    }

    /// Clear cached per-group debt/frontier snapshots after a write mutates
    /// goals, coverage, spans, unit state, or relay caps within this turn.
    pub(super) fn invalidate_debt(&mut self) {
        self.read.clear();
        self.given_up_groups = None;
        self.has_future_capture = false;
    }

    /// Clear cached stored fences and per-group snapshots after writing
    /// `account_recovery_unit_fences` within this turn.
    pub(super) fn invalidate_fences(&mut self) {
        self.fenced = None;
        self.read.clear();
        self.has_future_capture = false;
        self.fences_or_staged_invalidated = true;
    }

    /// Clear cached staging totals and per-group snapshots after reclaiming or
    /// discarding rows from `account_recovery_staged` within this turn.
    pub(super) fn invalidate_staged(&mut self) {
        self.staged = None;
        self.staged_routes = None;
        self.read.clear();
        self.has_future_capture = false;
        self.fences_or_staged_invalidated = true;
    }

    /// Clear all cached reads in this `Admission`.
    pub(super) fn invalidate_all(&mut self) {
        self.read.clear();
        self.relays_left.clear();
        self.has_future_capture = false;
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

    /// Earliest unix second at which a time-dependent input to `live_fences()`
    /// (an active relay cooldown expiring, or a future-dated capture advancing
    /// past `turn.now`) can change the computed fences without any DB write.
    pub(super) fn fences_valid_until(&self) -> Option<u64> {
        self.relays_left
            .values()
            .filter_map(|&(_, expiry)| expiry)
            .chain(
                self.has_future_capture
                    .then(|| self.turn.now.saturating_add(1)),
            )
            .min()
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

    /// Every route of each group whose live frames a fence holds: the runner
    /// serves them ahead of unfenced groups in their tier. A route owing older
    /// history outside any capture still holds the group's shared frontier, so
    /// the fence waits on it too.
    pub(super) fn fenced_routes(
        &mut self,
    ) -> StorageResult<BTreeMap<TransportReconciliationRoute, u64>> {
        let mut routes = BTreeMap::new();
        let keys = self.fence_groups()?;
        self.read_groups(&keys)?;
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

    pub(super) fn live_fences(&mut self) -> StorageResult<Vec<LiveFence>> {
        let mut fences = Vec::new();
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
        }
        Ok(fences)
    }

    /// Keep each unit's owed capture ranges, at most `per_unit`, so the fence
    /// survives a restart, and drop ranges nothing owes any more, or those a
    /// relay no longer required keeps. Batches all updates into one SQLite
    /// transaction and updates cached fences in-place on commit so trailing
    /// `live_fences()` in the same turn does not rescan every fenced group
    /// (only groups whose ranges were coalesced past `per_unit` are evicted).
    fn record_fences(&mut self, per_unit: usize) -> StorageResult<()> {
        let app = self.turn.app;
        let keys = self.fence_groups()?;
        self.read_groups(&keys)?;
        let mut updates = Vec::new();
        let mut widened_groups = Vec::new();
        for key in keys {
            let group = self.group(&key)?;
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
                widened_groups.push(key);
            }
        }
        for unit in self.fenced.iter().flat_map(BTreeMap::keys).filter(|unit| {
            self.route_groups
                .get(&unit.route)
                .and_then(|key| self.read.get(key))
                .is_some_and(|group| !group.members.iter().any(|member| member.key == **unit))
        }) {
            updates.push((unit.clone(), Vec::new()));
        }
        if updates.is_empty() {
            return Ok(());
        }
        if let Err(error) = app.with_transaction(|| {
            for (unit, fences) in &updates {
                app.set_recovery_unit_fences(&unit.route, &unit.relay, fences)?;
            }
            Ok::<(), cgka_traits::storage::StorageError>(())
        }) {
            // The outer transaction rolled back every update; invalidate
            // cached fence/group snapshots so no caller that catches the error
            // observes stale state in this `Admission`.
            self.invalidate_fences();
            return Err(error);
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

    /// Up to `per_turn` staged events below their groups' frontiers, oldest
    /// first, from groups not `held`. Rows that no longer decode are
    /// discarded instead, and nothing is released that turn.
    fn releasable(
        &mut self,
        per_turn: usize,
        held: &BTreeSet<GroupKey>,
        staged: &BTreeSet<TransportReconciliationRoute>,
    ) -> StorageResult<Batch> {
        let app = self.turn.app;
        let keys = self
            .groups
            .iter()
            .filter(|(key, routes)| {
                !held.contains(*key) && routes.iter().any(|route| staged.contains(&route.route))
            })
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        let mut events = Vec::new();
        let mut undecodable = Vec::new();
        for key in keys {
            let group = self.group(&key)?;
            let before = group.frontier().unwrap_or(NO_FRONTIER);
            let routes = group.routes.clone();
            let read = app.staged_recovery_events(&routes, before, per_turn)?;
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
            return Ok(Batch {
                events: Vec::new(),
                discarded: undecodable.len(),
            });
        }
        events.sort_by(|(_, left), (_, right)| order(left).cmp(&order(right)));
        events.truncate(per_turn);
        Ok(Batch {
            events,
            discarded: 0,
        })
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

    /// The group `key` names, read on first use.
    fn group(&mut self, key: &GroupKey) -> StorageResult<&Group> {
        self.read_groups(std::iter::once(key))?;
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
        let debts = turn.app.recovery_unit_debts(
            &units
                .iter()
                .map(|(_, route, relay)| {
                    (&route.route, relay.as_str(), turn.owed_until(route, relay))
                })
                .collect::<Vec<_>>(),
        )?;
        let mut pending: BTreeMap<&GroupKey, Vec<(Member, Vec<RecoveryCoverageRange>)>> =
            keys.iter().map(|key| (key, Vec::new())).collect();
        for ((group, route, relay), (debt, unit)) in units.into_iter().zip(debts) {
            let position = debt.first().map(|range| range.since_seconds);
            // Its relay could not prove the first second it still owes,
            // under the caps it still publishes.
            let saturated = unit
                .as_ref()
                .is_some_and(|unit| saturated_at(unit, position));
            let left = self.relay_left(relay)?
                || unit.as_ref().is_some_and(|unit| unit_left(unit, saturated));
            let state = unit.as_ref().map(|unit| unit.state);
            let pursued = !saturated
                && unit
                    .as_ref()
                    .is_none_or(|unit| !matches!(unit.state, RecoveryUnitState::Broken(_)));
            let key = UnitKey {
                route: route.route.clone(),
                relay: relay.clone(),
            };
            let stored = self.stored_fences()?.get(&key).cloned().unwrap_or_default();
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
            if captures
                .iter()
                .any(|capture| capture.until_seconds > turn.now)
            {
                self.has_future_capture = true;
            }
            let (fences, first_owed) = owed(captures.clone(), &debt);
            let member = Member {
                key,
                position,
                left,
                serves: !left
                    || (position.is_none()
                        && state.is_none_or(|state| state == RecoveryUnitState::Active)),
                pursued,
                on_frontier: false,
                stored,
                fences,
                first_owed,
                first_staged: None,
            };
            pending.entry(group).or_default().push((member, captures));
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
                .flat_map(|(group, members)| {
                    members.iter().flat_map(move |(_, captures)| {
                        captures.iter().flat_map(move |capture| {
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
        for (group, members) in &mut pending {
            for (member, captures) in members {
                for capture in captures.iter() {
                    let first = group_routes(group)
                        .filter_map(|route| {
                            staged
                                .get(&(route, capture.since_seconds, capture.until_seconds))
                                .copied()
                                .flatten()
                        })
                        .min();
                    if let Some(at) = first {
                        member.first_staged = super::sooner(member.first_staged, Some(at));
                        if !member.fences.contains(capture) {
                            member.fences.push(*capture);
                        }
                    }
                }
                member.fences.sort_by_key(|range| range.since_seconds);
            }
        }
        for (key, members) in pending {
            let mut group_members = members
                .into_iter()
                .map(|(member, _)| member)
                .collect::<Vec<_>>();
            // A failed source stops holding up its peers. With no source left
            // to serve the group, each one still pursuing its debt holds
            // instead: a frame opened ahead of history its relay may still
            // return can put that history past the ratchet's out-of-order
            // window.
            let stranded = !group_members.iter().any(|member| member.serves);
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
                },
            );
        }
        Ok(())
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
        if let Some(&(left, _)) = self.relays_left.get(relay) {
            return Ok(left);
        }
        let now = self.turn.now;
        let (left, expiry) = match self.turn.app.recovery_relay_health(relay)? {
            Some(health) => {
                let expiry = health
                    .cooldown
                    .and_then(|(_, until)| (until > now).then_some(until));
                let left = health.unreachable_streak > 0 || expiry.is_some();
                (left, expiry)
            }
            None => (false, None),
        };
        self.relays_left.insert(relay, (left, expiry));
        Ok(left)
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
pub(crate) fn live_fences(turn: &DebtTurn<'_>) -> StorageResult<Vec<LiveFence>> {
    Admission::new(turn).live_fences()
}

/// One admission turn's events, each with its group. Not `Debug`.
struct Batch {
    events: Vec<(GroupKey, StagedRecoveryEvent)>,
    /// Rows that no longer decode, discarded and owed again.
    discarded: usize,
}

/// Plan one admission turn: give back what unlisted routes staged, record the
/// units' fences, then pick what may be released, reusing `admission` across
/// epoch-gap checks, fence updates, staging reads, and the host's trailing
/// live-fence refresh.
fn plan<'t>(
    turn: &DebtTurn<'t>,
    policy: &RecoveryRunnerPolicy,
    held: &BTreeSet<GroupKey>,
    allow_epoch_gap: bool,
    admission: &mut Admission<'t>,
) -> StorageResult<Batch> {
    // Retry selection shares this already-required worker turn. A merely
    // pending gap must not add another scheduling round trip to every batch.
    // A visit that actually reopens debt yields to its network selection.
    if allow_epoch_gap {
        let stalled = Stalled {
            all: false,
            groups: held.clone(),
        };
        if super::epoch_gap::advance(turn, policy, &stalled, admission)?.started {
            return Ok(Batch {
                events: Vec::new(),
                discarded: 0,
            });
        }
    }
    let staged = admission.reclaim_unlisted()?;
    admission.record_fences(policy.fences_per_unit)?;
    admission.releasable(policy.admission_per_turn, held, &staged)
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
}

impl Memory {
    /// The earliest second admission has something to retry.
    fn next_due(&self, now: u64) -> Option<u64> {
        self.held
            .next_due_after(now)
            .into_iter()
            .chain((self.paused_until > now).then_some(self.paused_until))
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
                return Err(PrepareExit::Idle { next_due: None });
            }
            let now = self.host.now_seconds();
            if self.admission.paused_until > now {
                return Ok(self.admission.end(now, BTreeSet::new()));
            }
            let held = self.admission.held_at(now);
            let planned = held.clone();
            let policy = self.policy;
            let allow_epoch_gap =
                self.policy.effective_wake_scope(pass) == super::WakeScope::AllDebt;
            let batch = match self
                .debt_turn(pass, move |turn, admission| {
                    plan(turn, &policy, &planned, allow_epoch_gap, admission)
                })
                .await
            {
                None => return Err(PrepareExit::Stopped),
                Some(Ok(batch)) => batch,
                Some(Err(error)) => {
                    let kind = AppError::from(error).privacy_safe_kind();
                    let now = self.host.now_seconds();
                    return Ok(self
                        .admission
                        .failed("admission_plan", kind, now, &self.policy));
                }
            };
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
            let Some(outcomes) = self.host.admit_staged(deliveries).await else {
                return Err(PrepareExit::Stopped);
            };
            let mut tried = Vec::with_capacity(outcomes.len());
            let mut failure = None;
            let mut refused = 0usize;
            for (key, admitted) in keys.into_iter().zip(outcomes) {
                match admitted {
                    Ok(Admitted::Kept) => tried.push((key, StagedRecoverySettlement::Admitted)),
                    Ok(Admitted::Refused) => {
                        refused += 1;
                        tried.push((key, StagedRecoverySettlement::Refused));
                    }
                    Ok(Admitted::NoTrace) => {
                        tried.push((key, StagedRecoverySettlement::Admitted));
                        break;
                    }
                    Err(kind) => {
                        tried.push((key, StagedRecoverySettlement::Admitted));
                        failure = Some(kind);
                        break;
                    }
                }
            }
            let settled = tried
                .iter()
                .map(|((_, event_id), settlement)| (event_id.clone(), *settlement))
                .collect::<Vec<_>>();
            // One transaction: a failure lets no row of the batch go, and the
            // next admission settles each again.
            let removed = match self
                .host
                .turn(move |turn| {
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
                Some(Err(error)) => {
                    let kind = AppError::from(error).privacy_safe_kind();
                    let now = self.host.now_seconds();
                    return Ok(self
                        .admission
                        .failed("admission_settle", kind, now, &self.policy));
                }
            };
            let now = self.host.now_seconds();
            // A row whose event is not in the seen index after its ingest
            // stays staged, and its group waits behind it.
            let mut kept_back = BTreeSet::new();
            let mut moved = BTreeSet::new();
            let mut events = 0usize;
            for (((group, _), _), removed) in tried.into_iter().zip(removed) {
                if removed {
                    events += 1;
                    moved.insert(group);
                } else {
                    kept_back.insert(group);
                }
            }
            tracing::debug!(
                target: TARGET,
                method = "admit",
                events = events,
                refused = refused,
                groups_admitted = moved.len(),
                groups_held = kept_back.len(),
            );
            for group in moved.difference(&kept_back) {
                self.admission.held.clear(group);
            }
            for group in kept_back {
                self.admission.hold(group, now, &self.policy);
            }
            if let Some(kind) = failure {
                return Ok(self
                    .admission
                    .failed("admission_ingest", kind, now, &self.policy));
            }
            self.admission.failures = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::history_recovery::recovery_runner::tails::LiveTailRead;
    use crate::client::history_recovery::recovery_runner::{EMPTY_ROUTES, epoch_gap, select};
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

    fn runner_route(byte: u8, required: &[&str]) -> RunnerRoute {
        RunnerRoute {
            route: group_route(byte),
            group_id: Some(vec![byte; 16]),
            local_epoch: None,
            required: required.iter().map(|relay| (*relay).to_owned()).collect(),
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

    /// Reusing one `Admission` across phases of a `debt_turn` (and `begin_turn`)
    /// eliminates redundant fence/staging queries in steady state while
    /// refreshing coherently whenever `reclaim_unlisted`, `record_fences`, or
    /// `epoch_gap::advance` mutates underlying tables.
    #[test]
    fn debt_turn_reuses_one_admission_snapshot_and_refreshes_coherently_on_writes() {
        thread_local! {
            static FENCE_READS: Cell<usize> = const { Cell::new(0) };
            static STAGED_ROUTE_READS: Cell<usize> = const { Cell::new(0) };
            static STAGED_TOTAL_READS: Cell<usize> = const { Cell::new(0) };
        }
        fn count_sql(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(_, sql) = event {
                if sql.contains("FROM account_recovery_unit_fences") {
                    FENCE_READS.with(|c| c.set(c.get() + 1));
                }
                if sql.contains("SELECT DISTINCT route_kind, route_id FROM account_recovery_staged")
                {
                    STAGED_ROUTE_READS.with(|c| c.set(c.get() + 1));
                }
                if sql.contains("COUNT(*), COALESCE(SUM(bytes), 0)")
                    && sql.contains("account_recovery_staged")
                {
                    STAGED_TOTAL_READS.with(|c| c.set(c.get() + 1));
                }
            }
        }
        let reset_counts = || {
            FENCE_READS.with(|c| c.set(0));
            STAGED_ROUTE_READS.with(|c| c.set(0));
            STAGED_TOTAL_READS.with(|c| c.set(0));
        };

        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let app = storage.app_storage();
        let floor = NOW - 3_600;
        let routes = vec![
            runner_route(1, &[RELAY]),
            runner_route(2, &[RELAY]),
            runner_route(3, &[RELAY]),
        ];
        let route_keys: Vec<_> = routes.iter().map(|r| r.route.clone()).collect();
        app.widen_recovery_coverage_goals(&route_keys, floor, CopyFloorReason::Clamp)
            .unwrap();
        let capture = RecoveryCoverageRange {
            since_seconds: NOW - 600,
            until_seconds: NOW - 300,
        };
        // Persist steady-state fences matching `live_counts` so `record_fences`
        // performs zero writes on steady-state turns.
        for route in &route_keys {
            app.set_recovery_unit_fences(route, RELAY, &[capture])
                .unwrap();
        }
        let live_counts = vec![LiveCount {
            routes: route_keys.clone(),
            relay: RELAY.to_owned(),
            since: capture.since_seconds,
            oldest_seen: Some(capture.until_seconds),
        }];
        let tails = StaticTails(NOW);
        let noop_audit = |_: Option<&[u8]>, _: marmot_forensics::AuditEventKind| {};
        let policy = RecoveryRunnerPolicy::default();
        let turn = DebtTurn {
            app: &app,
            routes: &routes,
            inbox: [0; 32],
            now: NOW,
            tails: &tails,
            live_counts: &live_counts,
            live_held_frames: &EMPTY_ROUTES,
            audit: &noop_audit,
            audits: false,
            repair_until: None,
        };

        storage
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_sql))
            .unwrap();

        // Part 1a: Steady-state `admission::plan` + trailing `live_fences`
        // shares one `Admission`: 1 fence-table read, 1 staged-routes read.
        reset_counts();
        let mut admission = Admission::new(&turn);
        let batch = plan(&turn, &policy, &BTreeSet::new(), true, &mut admission).unwrap();
        assert!(batch.events.is_empty());
        let fences = admission.live_fences().unwrap();
        assert_eq!(fences.len(), 3);
        assert_eq!(
            FENCE_READS.with(Cell::get),
            1,
            "plan + trailing live_fences must read account_recovery_unit_fences only once"
        );
        assert_eq!(
            STAGED_ROUTE_READS.with(Cell::get),
            1,
            "reclaim_unlisted + releasable must read staged_recovery_routes only once"
        );

        // Part 1b: Steady-state `epoch_gap::advance` + `select::survey` +
        // trailing `live_fences` shares one `Admission`: 1 fence read and 1
        // staged-total read across all 3 routes.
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
            STAGED_TOTAL_READS.with(Cell::get),
            1,
            "survey across 3 routes must query staged_recovery_total only once"
        );

        // Part 1c: `select::begin_batch` across primary + 2 peers shares one
        // `Admission`: 1 staged-total read for all 3 routes.
        reset_counts();
        let mut admission = Admission::new(&turn);
        let begun = select::begin_batch(
            &turn,
            &mut admission,
            &surveyed.candidates[0],
            &surveyed.candidates[1..],
            None,
            false,
            &policy,
            None,
        )
        .unwrap();
        assert!(begun.is_some());
        assert_eq!(
            STAGED_TOTAL_READS.with(Cell::get),
            1,
            "begin_batch across 3 routes must query staged_recovery_total only once"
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
        admission.record_fences(1).unwrap();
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
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: g2,
                relay: RELAY,
                since_seconds: floor,
                until_seconds: NOW,
                proof: RecoveryCoverageProof::LiveBoundary,
            }],
            NOW,
        )
        .unwrap();
        app.set_recovery_unit_fences(g2, RELAY, &[capture]).unwrap();
        let single_g2_routes = vec![routes[1].clone()];
        let g2_turn = DebtTurn {
            routes: &single_g2_routes,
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
                    release_before: capture.since_seconds,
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

        let floor = NOW - 3_600;
        let routes = vec![
            runner_route(1, &[RELAY]),
            runner_route(2, &[RELAY]),
            runner_route(3, &[RELAY]),
            runner_route(4, &[RELAY]),
        ];
        let route_keys: Vec<_> = routes.iter().map(|r| r.route.clone()).collect();
        app.widen_recovery_coverage_goals(&route_keys, floor, CopyFloorReason::Clamp)
            .unwrap();
        let capture = RecoveryCoverageRange {
            since_seconds: NOW - 600,
            until_seconds: NOW - 300,
        };
        let live_counts = vec![LiveCount {
            routes: route_keys.clone(),
            relay: RELAY.to_owned(),
            since: capture.since_seconds,
            oldest_seen: Some(capture.until_seconds),
        }];
        let tails = StaticTails(NOW);
        let noop_audit = |_: Option<&[u8]>, _: marmot_forensics::AuditEventKind| {};
        let policy = RecoveryRunnerPolicy::default();
        let turn = DebtTurn {
            app: &app,
            routes: &routes,
            inbox: [0; 32],
            now: NOW,
            tails: &tails,
            live_counts: &live_counts,
            live_held_frames: &EMPTY_ROUTES,
            audit: &noop_audit,
            audits: false,
            repair_until: None,
        };

        storage
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_sql))
            .unwrap();

        // 1. All 4 new fences persist in ONE enclosing transaction, empty staging
        //    skips per-route MIN queries, and trailing `live_fences()` performs
        //    zero extra reads of fences or units.
        writes.store(0, Ordering::SeqCst);
        reset();
        let mut admission = Admission::new(&turn);
        let batch = plan(&turn, &policy, &BTreeSet::new(), false, &mut admission).unwrap();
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
        for route in &route_keys {
            app.record_recovery_coverage(
                &[RecoveryCoverageSlice {
                    route,
                    relay: RELAY,
                    since_seconds: floor,
                    until_seconds: NOW,
                    proof: RecoveryCoverageProof::LiveBoundary,
                }],
                NOW,
            )
            .unwrap();
        }
        let mut admission = Admission::new(&clear_turn);
        let err = admission.record_fences(policy.fences_per_unit);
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
        admission.record_fences(policy.fences_per_unit).unwrap();
        assert_eq!(
            writes.load(Ordering::SeqCst),
            1,
            "clearing all 4 fences must run in one SQLite transaction"
        );
        assert!(app.recovery_unit_fences().unwrap().is_empty());
    }
}
