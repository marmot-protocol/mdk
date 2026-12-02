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
pub(super) struct Admission<'t> {
    turn: &'t DebtTurn<'t>,
    /// Each group's routes, and the group of each. A suspended group is
    /// left out, as an unlisted one is: its staged events would only fill
    /// the frozen copy's deferred input, so they are given back and owed
    /// again, and it holds no frontier, staging bound or fence.
    groups: BTreeMap<GroupKey, Vec<&'t RunnerRoute>>,
    route_groups: BTreeMap<&'t TransportReconciliationRoute, GroupKey>,
    /// The ranges the turn's live counts left unproven, by (route, relay).
    captures: BTreeMap<(&'t TransportReconciliationRoute, &'t str), Vec<RecoveryCoverageRange>>,
    read: BTreeMap<GroupKey, Group>,
    relays_left: BTreeMap<&'t str, bool>,
    /// The ranges each unit keeps fenced, and the account's staging, once
    /// read.
    fenced: Option<BTreeMap<UnitKey, Vec<RecoveryCoverageRange>>>,
    staged: Option<RecoveryStagedUsage>,
}

impl<'t> Admission<'t> {
    pub(super) fn new(turn: &'t DebtTurn<'t>) -> Self {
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
            turn,
            groups,
            route_groups,
            captures,
            read: BTreeMap::new(),
            relays_left: BTreeMap::new(),
            fenced: None,
            staged: None,
        }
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

    fn live_fences(&mut self) -> StorageResult<Vec<LiveFence>> {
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
    /// relay no longer required keeps.
    fn record_fences(&mut self, per_unit: usize) -> StorageResult<()> {
        let app = self.turn.app;
        let keys = self.fence_groups()?;
        self.read_groups(&keys)?;
        for key in keys {
            let group = self.group(&key)?;
            let changed = group
                .members
                .iter()
                .filter_map(|member| {
                    let fences = bounded(member.fences.clone(), per_unit);
                    (fences != member.stored).then(|| (member.key.clone(), fences))
                })
                .collect::<Vec<_>>();
            for (unit, fences) in changed {
                app.set_recovery_unit_fences(&unit.route, &unit.relay, &fences)?;
            }
        }
        let demoted = self
            .fenced
            .iter()
            .flat_map(BTreeMap::keys)
            .filter(|unit| {
                self.route_groups
                    .get(&unit.route)
                    .and_then(|key| self.read.get(key))
                    .is_some_and(|group| !group.members.iter().any(|member| member.key == **unit))
            })
            .cloned()
            .collect::<Vec<_>>();
        for unit in demoted {
            app.set_recovery_unit_fences(&unit.route, &unit.relay, &[])?;
        }
        Ok(())
    }

    /// Give back what routes the runner no longer lists, or has suspended,
    /// staged: nothing would admit it, and it would count against the
    /// account's bound for good.
    fn reclaim_unlisted(&mut self) -> StorageResult<()> {
        let app = self.turn.app;
        let unlisted = app
            .staged_recovery_routes()?
            .into_iter()
            .filter(|route| !self.route_groups.contains_key(route))
            .collect::<Vec<_>>();
        if unlisted.is_empty() {
            return Ok(());
        }
        let rows = app.reclaim_staged_recovery_routes(&unlisted)?;
        tracing::debug!(
            target: TARGET,
            method = "reclaim_unlisted",
            routes = unlisted.len(),
            rows = rows,
        );
        Ok(())
    }

    /// Up to `per_turn` staged events below their groups' frontiers, oldest
    /// first, from groups not `held`. Rows that no longer decode are
    /// discarded instead, and nothing is released that turn.
    fn releasable(&mut self, per_turn: usize, held: &BTreeSet<GroupKey>) -> StorageResult<Batch> {
        let app = self.turn.app;
        let staged = app
            .staged_recovery_routes()?
            .into_iter()
            .collect::<BTreeSet<_>>();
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
            for event_id in &undecodable {
                app.discard_undecodable_staged_recovery_event(event_id)?;
            }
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
    /// unit that keeps a fence. Never the inbox.
    fn fence_groups(&mut self) -> StorageResult<BTreeSet<GroupKey>> {
        self.stored_fences()?;
        Ok(self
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
            .collect())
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
        let ranges = pending
            .iter()
            .flat_map(|(group, members)| {
                members.iter().flat_map(move |(_, captures)| {
                    captures.iter().flat_map(move |capture| {
                        group_routes(group)
                            .map(move |route| (route, capture.since_seconds, capture.until_seconds))
                    })
                })
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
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
        if since > ceiling {
            return Ok(false);
        }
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
        if let Some(left) = self.relays_left.get(relay) {
            return Ok(*left);
        }
        let now = self.turn.now;
        let left = self
            .turn
            .app
            .recovery_relay_health(relay)?
            .is_some_and(|health| {
                health.unreachable_streak > 0
                    || health.cooldown.is_some_and(|(_, until)| until > now)
            });
        self.relays_left.insert(relay, left);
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
/// units' fences, then pick what may be released.
fn plan(
    turn: &DebtTurn<'_>,
    policy: &RecoveryRunnerPolicy,
    held: &BTreeSet<GroupKey>,
    allow_epoch_gap: bool,
) -> StorageResult<Batch> {
    // Retry selection shares this already-required worker turn. A merely
    // pending gap must not add another scheduling round trip to every batch.
    // A visit that actually reopens debt yields to its network selection.
    if allow_epoch_gap {
        let stalled = Stalled {
            all: false,
            groups: held.clone(),
        };
        if super::epoch_gap::advance(turn, policy, &stalled)?.started {
            return Ok(Batch {
                events: Vec::new(),
                discarded: 0,
            });
        }
    }
    let mut admission = Admission::new(turn);
    admission.reclaim_unlisted()?;
    admission.record_fences(policy.fences_per_unit)?;
    admission.releasable(policy.admission_per_turn, held)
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
                .debt_turn(pass, move |turn| {
                    plan(turn, &policy, &planned, allow_epoch_gap)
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
