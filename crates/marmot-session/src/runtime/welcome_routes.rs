//! Welcomes whose recipient has no inbox route (mdk#2261).
//!
//! A publish that finds no route stores no retry record, so maintenance would
//! prepare the Welcome again, and record another failure, on every pass. The
//! runtime instead paces each such recipient: maintenance leaves its owed
//! Welcomes alone until its next retry, 10 minutes after the first failure,
//! doubling, at most 6 hours. Each retry asks the routing policy again, so a
//! route the host has installed since is used. Explicit publishes (a host's
//! owed Welcomes, the startup pass, a redelivery) are not held. The pacing is
//! in memory, so a new runtime starts with none: a restart allows one fresh
//! attempt.
//!
//! Each paced attempt that finds no route also owes the host one lookup of
//! the recipient's inbox list ([`AccountDeviceRuntime::plan_welcome_route_lookups`]),
//! which also names the lookups the host should stop because no owed Welcome
//! is addressed to their recipient any more. The host runs each lookup,
//! installs what it found in its routing policy, and reports the outcome
//! ([`AccountDeviceRuntime::finish_welcome_route_lookup`]). A route releases
//! the recipient's retry, so the next pass sends the Welcome. A lookup that
//! finds nothing usable leaves the pacing as it was, and its outcome is the
//! route-less Welcomes' delivery problem at once: `InboxLookupFailed` after a
//! failed lookup, until a later lookup answers. Route discovery stays with the
//! host: the runtime only says whom to look up.

use super::*;
use crate::routing::{MissingInboxRouteCause, TransportRoutingError};
use crate::session::OutboundWelcomeStatus;

/// The wait after a recipient's first publish that found no route.
const FIRST_ROUTE_RETRY_SECS: u64 = 10 * 60;
/// The longest wait between two route retries.
const MAX_ROUTE_RETRY_SECS: u64 = 6 * 60 * 60;

/// Each recipient whose last Welcome publish (or ReInit Phase 1 preflight)
/// found no route, with when maintenance next retries it.
#[derive(Debug, Default)]
pub(super) struct WelcomeRouteRetries {
    entries: HashMap<MemberId, RouteRetry>,
    /// Recipients whose missing inbox route held a group's automatic ReInit
    /// Phase 1 preflight: no owed Welcome exists yet, so
    /// `plan_welcome_route_lookups` keeps these recipients active until the
    /// route is resolved or the group leaves `ReInitAutoUpgradeStep::Commit`.
    reinit_preflight: HashMap<GroupId, HashSet<MemberId>>,
}

#[derive(Debug)]
struct RouteRetry {
    failures: u32,
    retry_at: Timestamp,
    /// The host owes a lookup of the recipient's inbox list, for the paced
    /// attempt that last failed.
    lookup_due: bool,
    /// The host's last lookup of the recipient's inbox list failed.
    lookup_failed: bool,
    /// True when the recipient already has a cached inbox route whose relays
    /// all failed (0 accepted): pace a directory refresh without holding the
    /// fanout's own retry schedule or overwriting relay failure outcomes.
    refresh_only: bool,
}

impl WelcomeRouteRetries {
    /// A publish to `recipient` found no route at `now`. Only a failure once
    /// the retry is due moves it, so the recipient's other Welcomes failing
    /// in the same pass, or an explicit publish in between, do not.
    fn failed(&mut self, recipient: &MemberId, now: Timestamp) {
        let retry = self.entries.entry(recipient.clone()).or_insert(RouteRetry {
            failures: 0,
            retry_at: now,
            lookup_due: false,
            lookup_failed: false,
            refresh_only: false,
        });
        if retry.refresh_only {
            retry.refresh_only = false;
            retry.failures = 0;
            retry.retry_at = now;
        }
        if retry.retry_at > now {
            return;
        }
        retry.failures = retry.failures.saturating_add(1);
        retry.retry_at = Timestamp(now.0.saturating_add(route_retry_delay_secs(retry.failures)));
        retry.lookup_due = true;
    }

    /// A Welcome publish to `recipient` failed on every cached inbox relay
    /// (`0` accepted): pace a directory refresh so newly advertised inbox
    /// relays are discovered without holding the fanout's own retries.
    fn all_targets_failed(&mut self, recipient: &MemberId, now: Timestamp) {
        let retry = self.entries.entry(recipient.clone()).or_insert(RouteRetry {
            failures: 0,
            retry_at: now,
            lookup_due: false,
            lookup_failed: false,
            refresh_only: true,
        });
        if !retry.refresh_only || retry.retry_at > now {
            return;
        }
        retry.failures = retry.failures.saturating_add(1);
        retry.retry_at = Timestamp(now.0.saturating_add(route_retry_delay_secs(retry.failures)));
        retry.lookup_due = true;
    }

    /// Record the recipients whose missing inbox routes held `group_id`'s
    /// automatic ReInit Phase 1 preflight so `plan_welcome_route_lookups` asks
    /// the host to resolve them before the next preflight retry.
    fn note_reinit_preflight_missing_routes(
        &mut self,
        group_id: &GroupId,
        missing: Vec<MemberId>,
        now: Timestamp,
    ) {
        if missing.is_empty() {
            self.reinit_preflight.remove(group_id);
            return;
        }
        for recipient in &missing {
            self.failed(recipient, now);
        }
        self.reinit_preflight
            .insert(group_id.clone(), missing.into_iter().collect());
    }

    /// Clear any pending ReInit preflight missing-route lookups for `group_id`.
    fn clear_reinit_preflight_group(&mut self, group_id: &GroupId) {
        self.reinit_preflight.remove(group_id);
    }

    /// Group ids currently tracking ReInit preflight missing-route lookups.
    fn reinit_preflight_groups(&self) -> Vec<GroupId> {
        self.reinit_preflight.keys().cloned().collect()
    }

    /// Recipients currently held by any group's ReInit preflight missing-route
    /// lookup.
    fn reinit_preflight_recipients(&self) -> HashSet<MemberId> {
        self.reinit_preflight
            .values()
            .flat_map(|recipients| recipients.iter().cloned())
            .collect()
    }

    /// Whether any recipient's lookup is owed.
    fn lookup_owed(&self) -> bool {
        self.entries.values().any(|retry| retry.lookup_due)
    }

    /// Take up to `limit` owed lookups of recipients in `owed` and not in `running`.
    fn take_lookups(
        &mut self,
        limit: usize,
        running: &[MemberId],
        owed: &HashSet<MemberId>,
    ) -> Vec<MemberId> {
        let mut taken = Vec::new();
        for (recipient, retry) in &mut self.entries {
            if taken.len() == limit {
                break;
            }
            if retry.lookup_due && owed.contains(recipient) && !running.contains(recipient) {
                retry.lookup_due = false;
                taken.push(recipient.clone());
            }
        }
        taken
    }

    fn clear_recipient_from_reinit_preflight(&mut self, recipient: &MemberId) {
        self.reinit_preflight.retain(|_, recipients| {
            recipients.remove(recipient);
            !recipients.is_empty()
        });
    }

    /// A publish to `recipient` succeeded on at least one relay, or a missing
    /// route was resolved: forget its retry pacing.
    fn routed(&mut self, recipient: &MemberId) {
        self.entries.remove(recipient);
        self.clear_recipient_from_reinit_preflight(recipient);
    }

    /// A publish to `recipient` found a route: clear a route-less hold while
    /// preserving any `refresh_only` pacing window until a relay accepts.
    fn routed_for_attempt(&mut self, recipient: &MemberId) {
        if self
            .entries
            .get(recipient)
            .is_some_and(|retry| !retry.refresh_only)
        {
            self.entries.remove(recipient);
        }
        self.clear_recipient_from_reinit_preflight(recipient);
    }

    /// A lookup of `recipient`'s list ended without a route; it `failed`, or
    /// answered. Returns whether a route-less entry should record the lookup
    /// outcome on its owed Welcomes (`false` for `refresh_only` entries).
    fn looked_up(&mut self, recipient: &MemberId, failed: bool) -> bool {
        let Some(retry) = self.entries.get_mut(recipient) else {
            return false;
        };
        if retry.refresh_only {
            return false;
        }
        retry.lookup_failed = failed;
        true
    }

    /// Whether the last lookup of `recipient`'s list failed.
    fn lookup_failed(&self, recipient: &MemberId) -> bool {
        self.entries
            .get(recipient)
            .is_some_and(|retry| !retry.refresh_only && retry.lookup_failed)
    }

    /// Whether maintenance leaves `recipient`'s owed Welcomes alone at `now`.
    fn holds(&self, recipient: &MemberId, now: Timestamp) -> bool {
        self.entries
            .get(recipient)
            .is_some_and(|retry| !retry.refresh_only && retry.retry_at > now)
    }

    /// The stored next route-retry timestamp for `recipient`, if paced.
    fn retry_at(&self, recipient: &MemberId) -> Option<Timestamp> {
        self.entries
            .get(recipient)
            .filter(|retry| !retry.refresh_only)
            .map(|retry| retry.retry_at)
    }

    /// The stored next directory-refresh timestamp for `recipient`, if paced
    /// in `refresh_only` mode after all cached inbox relays failed.
    fn refresh_retry_at(&self, recipient: &MemberId) -> Option<Timestamp> {
        self.entries
            .get(recipient)
            .filter(|retry| retry.refresh_only)
            .map(|retry| retry.retry_at)
    }

    /// Forget every recipient no owed Welcome or ReInit preflight is addressed to.
    fn retain(&mut self, owed: &HashSet<MemberId>) {
        let preflight = self.reinit_preflight_recipients();
        self.entries
            .retain(|recipient, _| owed.contains(recipient) || preflight.contains(recipient));
    }
}

/// The wait after a recipient's `failures`th publish in a row that found no
/// route: 10 minutes, doubling, at most 6 hours.
fn route_retry_delay_secs(failures: u32) -> u64 {
    let doublings = failures.saturating_sub(1).min(16);
    FIRST_ROUTE_RETRY_SECS
        .saturating_mul(1 << doublings)
        .min(MAX_ROUTE_RETRY_SECS)
}

/// The v5 `welcome_publish_not_started` reason for a routing failure: a
/// recipient whose list is known and gives nothing to send to has no
/// eligible route; one whose list is unknown, or whose last lookup failed
/// (`lookup_failed`), could not be resolved.
pub(super) fn route_not_started_reason(
    error: &TransportRoutingError,
    lookup_failed: bool,
) -> audit_v5::NotStartedReason {
    match error {
        TransportRoutingError::MissingInboxRoute(_) if lookup_failed => {
            audit_v5::NotStartedReason::RouteResolutionFailed
        }
        TransportRoutingError::MissingInboxRoute(
            MissingInboxRouteCause::EmptyList | MissingInboxRouteCause::NoneUsable,
        ) => audit_v5::NotStartedReason::NoEligibleRoute,
        TransportRoutingError::MissingInboxRoute(MissingInboxRouteCause::NoList)
        | TransportRoutingError::MissingGroupRoute => {
            audit_v5::NotStartedReason::RouteResolutionFailed
        }
    }
}

/// What a host's lookup of a recipient's inbox list found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WelcomeRouteLookup {
    /// A list that gives a route, now in the routing policy.
    Routed,
    /// An answer that gives no route: no list, an empty one, or none usable.
    NoRoute,
    /// No answer: no relay answered in full or in time.
    Failed,
}

/// The lookups a host should start and stop now
/// ([`AccountDeviceRuntime::plan_welcome_route_lookups`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WelcomeRouteLookupPlan {
    pub start: Vec<MemberId>,
    pub stop: Vec<MemberId>,
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    /// Note what routing `message` found, for a Welcome: a route ends a
    /// route-less hold, and a failure paces it.
    pub(super) fn note_welcome_route(
        &self,
        message: &TransportMessage,
        routed: Result<(), &TransportRoutingError>,
    ) {
        let Some(recipient) = welcome_recipient(message) else {
            return;
        };
        let mut retries = self.lock_welcome_route_retries();
        match routed {
            Ok(()) => retries.routed_for_attempt(&recipient),
            Err(_) => retries.failed(&recipient, self.wall_clock.now()),
        }
    }

    /// Note that a Welcome failed on every cached inbox relay (`0` accepted):
    /// pace a directory inbox-relay refresh without holding the fanout's own
    /// retries.
    pub(super) fn note_welcome_all_targets_failed(&self, message: &TransportMessage) {
        let Some(recipient) = welcome_recipient(message) else {
            return;
        };
        self.lock_welcome_route_retries()
            .all_targets_failed(&recipient, self.wall_clock.now());
    }

    /// Note that a Welcome was accepted by at least one inbox relay, clearing
    /// any pending route-refresh pacing for its recipient.
    pub(super) fn note_welcome_delivered_to_route(&self, message: &TransportMessage) {
        let Some(recipient) = welcome_recipient(message) else {
            return;
        };
        self.lock_welcome_route_retries().routed(&recipient);
    }

    /// Whether maintenance leaves `message`, an owed Welcome, alone this pass
    /// because its recipient's route retry is not due yet.
    pub(super) fn welcome_route_retry_holds(&self, message: &TransportMessage) -> bool {
        welcome_recipient(message).is_some_and(|recipient| {
            self.lock_welcome_route_retries()
                .holds(&recipient, self.wall_clock.now())
        })
    }

    /// When maintenance next retries routing `message`, if its recipient is
    /// paced by `welcome_route_retries`.
    pub(super) fn welcome_route_retry_at(&self, message: &TransportMessage) -> Option<Timestamp> {
        welcome_recipient(message)
            .and_then(|recipient| self.lock_welcome_route_retries().retry_at(&recipient))
    }

    /// When maintenance next refreshes inbox relays for `message` after all
    /// cached targets failed (`refresh_only` pacing).
    pub(super) fn welcome_route_refresh_retry_at(
        &self,
        message: &TransportMessage,
    ) -> Option<Timestamp> {
        welcome_recipient(message).and_then(|recipient| {
            self.lock_welcome_route_retries()
                .refresh_retry_at(&recipient)
        })
    }

    /// Note recipients whose missing inbox routes held `group_id`'s automatic
    /// ReInit Phase 1 preflight so `plan_welcome_route_lookups` asks the host
    /// to resolve them before the next preflight retry.
    pub(super) fn note_reinit_preflight_missing_routes(
        &self,
        group_id: &GroupId,
        missing: Vec<MemberId>,
    ) {
        self.lock_welcome_route_retries()
            .note_reinit_preflight_missing_routes(group_id, missing, self.wall_clock.now());
    }

    /// Clear any pending ReInit preflight missing-route lookups for `group_id`.
    pub(super) fn clear_reinit_preflight_missing_routes(&self, group_id: &GroupId) {
        self.lock_welcome_route_retries()
            .clear_reinit_preflight_group(group_id);
    }

    /// Forget the pacing of every recipient no owed Welcome is addressed to.
    pub(super) fn retain_welcome_route_retries(&mut self, owed: &HashSet<MemberId>) {
        self.welcome_route_retries
            .get_mut()
            .unwrap_or_else(|error| error.into_inner())
            .retain(owed);
    }

    /// The lookups of recipients' inbox lists a host should start and stop,
    /// given the ones it is `running`. It starts lookups owed by either:
    /// - a paced Welcome publish that found no route (which holds retries
    ///   until a route is resolved and clears pacing on resolution), or
    /// - a Welcome publish whose cached relays all failed with zero accepts
    ///   (a refresh-only lookup that discovers updated routes without holding
    ///   retries, preserves its backoff across non-empty refreshes, and clears
    ///   once a Welcome is accepted or no owed Welcome remains).
    ///
    /// Each owed recipient is started once while an owed Welcome is still
    /// addressed to it and no lookup is running, up to `limit` running in all;
    /// one left out stays owed. It stops each running lookup whose recipient no
    /// owed Welcome is addressed to any more. A Welcome that is withdrawn,
    /// expired, delivered or still staged with its commit is not owed, so
    /// nobody is looked up for it.
    pub fn plan_welcome_route_lookups(
        &self,
        limit: usize,
        running: &[MemberId],
    ) -> AccountResult<WelcomeRouteLookupPlan> {
        // With nothing running, the owed Welcomes are read only when a lookup
        // may start: not while the host starts none (`limit` 0).
        if running.is_empty() && (limit == 0 || !self.lock_welcome_route_retries().lookup_owed()) {
            return Ok(WelcomeRouteLookupPlan::default());
        }
        let mut owed = self
            .owed_welcomes()?
            .into_iter()
            .map(|(_, recipient)| recipient)
            .collect::<HashSet<_>>();
        let preflight_groups = self.lock_welcome_route_retries().reinit_preflight_groups();
        let stale_groups = preflight_groups
            .into_iter()
            .filter(|group_id| match self.session.group_maintenance(group_id) {
                Ok(state) => !matches!(
                    state.and_then(|state| state.reinit_auto_upgrade),
                    Some(schedule) if schedule.step == cgka_traits::ReInitAutoUpgradeStep::Commit
                ),
                // Do not treat a failed maintenance read as proof that the
                // group left `Commit`; keep pending or running lookups intact.
                Err(_) => false,
            })
            .collect::<Vec<_>>();
        let mut retries = self.lock_welcome_route_retries();
        for group_id in stale_groups {
            retries.clear_reinit_preflight_group(&group_id);
        }
        owed.extend(retries.reinit_preflight_recipients());
        let stop = running
            .iter()
            .filter(|recipient| !owed.contains(*recipient))
            .cloned()
            .collect::<Vec<_>>();
        let free = limit.saturating_sub(running.len() - stop.len());
        if self.welcome_store_read && self.unread_welcome_groups.is_empty() {
            retries.retain(&owed);
        }
        let start = retries.take_lookups(free, running, &owed);
        Ok(WelcomeRouteLookupPlan { start, stop })
    }

    /// The host's lookup of `recipient`'s inbox list ended with `outcome`,
    /// which the host has installed in its routing policy. A route ends the
    /// recipient's pacing, so the next maintenance pass sends its owed
    /// Welcomes. Otherwise the pacing stays, and the outcome becomes the
    /// delivery problem of each owed Welcome to the recipient that found no
    /// route: `InboxLookupFailed` after a failed lookup, else `NoInboxRelays`.
    pub fn finish_welcome_route_lookup(&self, recipient: &MemberId, outcome: WelcomeRouteLookup) {
        let failed = match outcome {
            WelcomeRouteLookup::Routed => {
                // Keep any `refresh_only` backoff window so unchanged relays do
                // not re-trigger lookups immediately on the next failure.
                self.lock_welcome_route_retries()
                    .routed_for_attempt(recipient);
                return;
            }
            WelcomeRouteLookup::NoRoute => false,
            WelcomeRouteLookup::Failed => true,
        };
        if !self
            .lock_welcome_route_retries()
            .looked_up(recipient, failed)
        {
            return;
        }
        let owed = match self.owed_welcomes() {
            Ok(owed) => owed,
            Err(_) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "finish_welcome_route_lookup",
                    "owed Welcomes unreadable; the next attempt records the lookup"
                );
                return;
            }
        };
        for (welcome_id, _) in owed.iter().filter(|(_, owed_to)| owed_to == recipient) {
            self.record_welcome_route_lookup(welcome_id, failed);
        }
    }

    /// Whether the last lookup of `message`'s recipient's inbox list failed.
    pub(super) fn welcome_route_lookup_failed(&self, message: &TransportMessage) -> bool {
        welcome_recipient(message)
            .is_some_and(|recipient| self.lock_welcome_route_retries().lookup_failed(&recipient))
    }

    /// Every owed Welcome this runtime watches, with its recipient.
    fn owed_welcomes(&self) -> AccountResult<Vec<(cgka_traits::MessageId, MemberId)>> {
        let now = self.wall_clock.now();
        let mut owed = Vec::new();
        for id in &self.watched_welcomes {
            if let OutboundWelcomeStatus::Owed { message, .. } =
                self.session.outbound_welcome_status(id, now)?
                && let Some(recipient) = welcome_recipient(&message)
            {
                owed.push((id.clone(), recipient));
            }
        }
        Ok(owed)
    }

    fn lock_welcome_route_retries(&self) -> std::sync::MutexGuard<'_, WelcomeRouteRetries> {
        self.welcome_route_retries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_retries_wait_ten_minutes_then_double_to_six_hours() {
        let delays = (1..=8).map(route_retry_delay_secs).collect::<Vec<_>>();
        assert_eq!(
            delays,
            [600, 1_200, 2_400, 4_800, 9_600, 19_200, 21_600, 21_600]
        );
        assert_eq!(route_retry_delay_secs(u32::MAX), MAX_ROUTE_RETRY_SECS);
    }

    #[test]
    fn a_recipient_is_paced_once_per_round() {
        let recipient = MemberId::new(vec![1; 32]);
        let mut retries = WelcomeRouteRetries::default();
        retries.failed(&recipient, Timestamp(1_000));
        // Its other Welcome failing in the same pass leaves the round alone.
        retries.failed(&recipient, Timestamp(1_000));
        assert!(retries.holds(&recipient, Timestamp(1_599)));
        assert!(!retries.holds(&recipient, Timestamp(1_600)));
        retries.failed(&recipient, Timestamp(1_600));
        assert!(retries.holds(&recipient, Timestamp(2_799)));
        assert!(!retries.holds(&recipient, Timestamp(2_800)));
        retries.routed(&recipient);
        assert!(!retries.holds(&recipient, Timestamp(1_600)));
    }

    #[test]
    fn route_causes_map_to_the_existing_not_started_reasons() {
        use MissingInboxRouteCause::*;
        let reason = |lookup_failed| {
            move |cause| {
                route_not_started_reason(
                    &TransportRoutingError::MissingInboxRoute(cause),
                    lookup_failed,
                )
            }
        };
        assert_eq!(
            [NoList, EmptyList, NoneUsable].map(reason(false)),
            [
                audit_v5::NotStartedReason::RouteResolutionFailed,
                audit_v5::NotStartedReason::NoEligibleRoute,
                audit_v5::NotStartedReason::NoEligibleRoute,
            ]
        );
        // A failed lookup could not resolve the route, whatever was cached.
        assert_eq!(
            [NoList, EmptyList, NoneUsable].map(reason(true)),
            [audit_v5::NotStartedReason::RouteResolutionFailed; 3]
        );
        assert_eq!(
            route_not_started_reason(&TransportRoutingError::MissingGroupRoute, false),
            audit_v5::NotStartedReason::RouteResolutionFailed
        );
    }

    #[test]
    fn all_targets_failed_paces_refresh_lookup_without_holding_fanout_or_overwriting_outcome() {
        let recipient = MemberId::new(vec![2; 32]);
        let mut retries = WelcomeRouteRetries::default();
        let owed = HashSet::from([recipient.clone()]);

        retries.all_targets_failed(&recipient, Timestamp(1_000));
        // Refresh-only pacing must not hold fanout retries or report a route hold timer,
        // while still surfacing its refresh wake timestamp for maintenance_due().
        assert!(!retries.holds(&recipient, Timestamp(1_000)));
        assert_eq!(retries.retry_at(&recipient), None);
        assert_eq!(retries.refresh_retry_at(&recipient), Some(Timestamp(1_600)));
        assert!(retries.lookup_owed());
        assert_eq!(retries.take_lookups(4, &[], &owed), vec![recipient.clone()]);
        assert!(!retries.lookup_owed());

        // A failed or empty refresh lookup must not overwrite relay failure outcomes.
        assert!(!retries.looked_up(&recipient, true));
        assert!(!retries.lookup_failed(&recipient));

        // Another failure inside the 10-minute backoff window does not spam lookups.
        retries.routed_for_attempt(&recipient);
        retries.all_targets_failed(&recipient, Timestamp(1_599));
        assert!(!retries.lookup_owed());

        // Once the 10-minute window passes, the next all-target failure schedules a fresh lookup.
        retries.all_targets_failed(&recipient, Timestamp(1_600));
        assert!(retries.lookup_owed());

        // Actual delivery clears the pacing completely.
        retries.routed(&recipient);
        assert!(!retries.lookup_owed());
    }
}
