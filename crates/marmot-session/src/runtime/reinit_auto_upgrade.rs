//! Automatic `ReInit` ciphersuite upgrades of non-device groups (mdk#3976 PR
//! 2.3c; marmot#546, `features/group-reinit.md`).
//!
//! Three parties drive one upgrade, each from maintenance:
//!
//! - **An admin device** whose host turned on the group's tier
//!   ([`ReInitAutoUpgradeTiers`]) reads the group's readiness for the
//!   strongest ciphersuite this device is configured for. That configuration
//!   is the production rollout gate (#3973 Option A): with the default
//!   `[0x0001]` no group has a target and nothing here runs. Once every
//!   leaf advertises the target, a random delay later the device sends a
//!   `kind 462` KeyPackage request. Once every other leaf also holds a valid
//!   `kind 463` offer, a new random delay later it commits the `ReInit`.
//!   The delays only spread co-admins apart; the engine settles concurrent
//!   `ReInit` Commits deterministically. The schedule lives in the group's
//!   maintenance record (`GroupMaintenanceState::reinit_auto_upgrade`), and a
//!   request is recorded under its id before it is sent, so a restart neither
//!   forgets a countdown nor loses a request. Every pass reads readiness
//!   again for a scheduled group: a member that joins without the
//!   capability cancels the schedule, and one that joins without an offer
//!   (or an offer that lapses) sends it back to a fresh request.
//! - **Every member device** answers a received `kind 462` whose target it
//!   is configured for with its `kind 463` offer. The answer is owed in
//!   memory only: the admin asks again after [`REINIT_OFFER_REREQUEST_SECS`]
//!   or after an epoch change while an offer is missing.
//! - **The `primary_creator`**, whichever admin's Commit won, completes
//!   Phase 2 once `G_old` settles `Reinitialized`: it creates `G_new` and
//!   hands its Welcomes to the founding Welcome path. The engine's tombstone
//!   is the durable record of that debt, so this step is not gated: a
//!   committed `ReInit` is always finished.
//!
//! A device group (`0x800e`) is never upgraded: the scheduler skips it
//! before reading its tier, and the engine refuses its readiness too. A chat
//! holding only one account's devices (notes to self) is in the
//! direct-message tier.

use std::collections::HashSet;

use cgka_engine::ReInitAccountProofTransition;
use cgka_traits::app_components::DEVICE_ROSTER_COMPONENT_ID;
use cgka_traits::engine::GroupEvent;
use cgka_traits::maintenance::{
    GroupMaintenanceState, ReInitAutoUpgrade, ReInitAutoUpgradeRequest, ReInitAutoUpgradeStep,
    ReInitPhase2Undeliverable,
};
use cgka_traits::{EngineError, EpochId, GroupId, MemberId, Timestamp, TransportAdapter};

use super::{
    AccountDeviceEffects, AccountDeviceRuntime, MaintenanceTiming, TRACE_TARGET, boxed,
    skips_group_this_tick,
};
use crate::error::{AccountError, AccountResult};
use crate::key_package::KeyPackagePublisher;
use crate::routing::TransportRoutingPolicy;
use crate::session::{ReInitPhase2InlineMeasurement, SessionPreparedReInitPhase2};

/// How long an admin device waits for missing offers before it asks again
/// with a new `kind 462`, while the group's epoch has not changed.
pub(super) const REINIT_OFFER_REREQUEST_SECS: u64 = 24 * 60 * 60;

/// Recipient inbox-route classification for automatic ReInit Phase 2 preflight.
struct ReInitRecipientRoutes {
    missing_routes: Vec<MemberId>,
    has_auth_only_recipient: bool,
}

/// Internal reason automatic ReInit Phase 1 preflight held a commit.
///
/// Only size/capability blockers map to the persisted
/// [`ReInitPhase2Undeliverable`] enum; missing cached inbox routes and
/// auth-only inbox relays log distinct reasons without misreporting a size
/// failure in persisted maintenance state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReInitPhase2Hold {
    Undeliverable(ReInitPhase2Undeliverable),
    MissingInboxRoutes,
    InboxRelaysRequireAuth,
}

impl ReInitPhase2Hold {
    const fn log_reason(self) -> &'static str {
        match self {
            Self::Undeliverable(reason) => reason.as_str(),
            Self::MissingInboxRoutes => "missing_inbox_routes",
            Self::InboxRelaysRequireAuth => "inbox_relays_require_auth",
        }
    }

    const fn persisted_undeliverable(self) -> Option<ReInitPhase2Undeliverable> {
        match self {
            Self::Undeliverable(reason) => Some(reason),
            Self::MissingInboxRoutes | Self::InboxRelaysRequireAuth => None,
        }
    }
}

/// Delay range before answering a received `kind 462` ReInit KeyPackage
/// request with a `kind 463` offer, spreading member echoes across time.
const REINIT_OFFER_RESPONSE_JITTER_MIN_SECS: u64 = 5;
const REINIT_OFFER_RESPONSE_JITTER_MAX_SECS: u64 = 60;

/// Requests or Commits one maintenance pass may send, so that many groups
/// coming due together are paced across passes.
const MAX_REINIT_AUTO_UPGRADE_SENDS_PER_PASS: usize = 1;

/// Which groups an admin device upgrades on its own. The rollout turns the
/// tiers on one at a time; both are off by default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReInitAutoUpgradeTiers {
    /// Tier 1: chats of one or two accounts: 1:1 direct messages, and
    /// chats holding only this account's devices (notes to self).
    pub direct_messages: bool,
    /// Tier 2: groups of more than two accounts.
    pub multi_member_groups: bool,
}

impl ReInitAutoUpgradeTiers {
    /// Both tiers on.
    pub const fn all() -> Self {
        Self {
            direct_messages: true,
            multi_member_groups: true,
        }
    }

    fn any(self) -> bool {
        self.direct_messages || self.multi_member_groups
    }

    /// Whether a chat of `accounts` distinct accounts is in an enabled tier.
    /// The caller has excluded the device group.
    fn includes(self, accounts: usize) -> bool {
        match accounts {
            0 => false,
            1 | 2 => self.direct_messages,
            _ => self.multi_member_groups,
        }
    }
}

/// A received `kind 462` this device owes an answer to.
pub(super) struct OwedReInitOffer {
    request_id: String,
    target_ciphersuite: u16,
    sender_leaf_index: u32,
    sender: MemberId,
    event: cgka_traits::MarmotAppEvent,
    due_at: Timestamp,
}

/// The schedule after a readiness read: `None` drops it. `delay_secs` draws
/// a random delay, called only when a new due time starts.
pub(super) fn next_reinit_auto_upgrade(
    current: Option<&ReInitAutoUpgrade>,
    target_ciphersuite: u16,
    all_capabilities_ready: bool,
    all_offers_ready: bool,
    epoch: EpochId,
    now: Timestamp,
    delay_secs: impl FnOnce() -> u64,
) -> Option<ReInitAutoUpgrade> {
    if !all_capabilities_ready {
        return None;
    }
    let current = current.filter(|current| current.target_ciphersuite == target_ciphersuite);
    let fresh = |step, request| ReInitAutoUpgrade {
        target_ciphersuite,
        step,
        due_at: Timestamp(now.0.saturating_add(delay_secs())),
        request,
        undeliverable: None,
    };
    match current {
        Some(current) if all_offers_ready && current.step == ReInitAutoUpgradeStep::Commit => {
            Some(current.clone())
        }
        Some(current) if all_offers_ready => Some(fresh(
            ReInitAutoUpgradeStep::Commit,
            current.request.clone(),
        )),
        None if all_offers_ready => Some(fresh(ReInitAutoUpgradeStep::Commit, None)),
        // An offer went missing (a member joined, or one lapsed): ask again.
        Some(current) if current.step == ReInitAutoUpgradeStep::Commit => {
            Some(fresh(ReInitAutoUpgradeStep::RequestOffers, None))
        }
        // A member who joined after the request was sent never read it.
        Some(current)
            if current
                .request
                .as_ref()
                .is_some_and(|request| request.sent_at.is_some() && request.epoch != epoch) =>
        {
            Some(fresh(ReInitAutoUpgradeStep::RequestOffers, None))
        }
        Some(current) => Some(current.clone()),
        None => Some(fresh(ReInitAutoUpgradeStep::RequestOffers, None)),
    }
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    /// Choose which groups this device upgrades on its own. Off for every
    /// tier by default. The ciphersuites it upgrades to are the ones it is
    /// configured for, so a device on the classical default never upgrades
    /// whatever its tiers say.
    pub fn set_reinit_auto_upgrade_tiers(&mut self, tiers: ReInitAutoUpgradeTiers) {
        self.reinit_auto_upgrade_tiers = tiers;
    }

    /// The tiers this device upgrades on its own.
    pub fn reinit_auto_upgrade_tiers(&self) -> ReInitAutoUpgradeTiers {
        self.reinit_auto_upgrade_tiers
    }

    /// Hold automatic upgrades to a post-quantum suite for `reason`, or lift
    /// the hold with `None`. While held, no group gets a post-quantum target,
    /// a schedule toward one is dropped, and another admin's request toward
    /// one goes unanswered; the first recheck after the hold lifts schedules
    /// it again, and the admin's next request is answered. `reason` is a
    /// privacy-safe code for logs.
    pub fn set_post_quantum_upgrade_hold(&mut self, reason: Option<&'static str>) {
        if self.post_quantum_upgrade_hold == reason {
            return;
        }
        self.post_quantum_upgrade_hold = reason;
        match reason {
            Some(reason) => tracing::info!(
                target: TRACE_TARGET,
                method = "set_post_quantum_upgrade_hold",
                reason,
                "automatic post-quantum upgrades held"
            ),
            None => tracing::info!(
                target: TRACE_TARGET,
                method = "set_post_quantum_upgrade_hold",
                "automatic post-quantum upgrades no longer held"
            ),
        }
    }

    /// The strongest configured ciphersuite `group_ciphersuite` may upgrade
    /// to, if any, and none post-quantum while the host holds those.
    fn reinit_auto_upgrade_target(&self, group_ciphersuite: u16) -> Option<u16> {
        reinit_upgrade_target(group_ciphersuite, &self.session.supported_ciphersuite_ids()).filter(
            |target| {
                self.post_quantum_upgrade_hold.is_none()
                    || !crate::is_post_quantum_ciphersuite_id(*target)
            },
        )
    }

    /// The schedule `group_id` should have now, or `None` when this device
    /// does not upgrade it. `Ok(Err(()))` means its state cannot be read this
    /// tick, so the stored schedule stays.
    fn reinit_auto_upgrade_read(
        &self,
        group_id: &GroupId,
        current: Option<&ReInitAutoUpgrade>,
        now: Timestamp,
    ) -> AccountResult<Result<Option<ReInitAutoUpgrade>, ()>> {
        let Some(group) = skips_group_this_tick(self.session.group_record(group_id))? else {
            return Ok(Err(()));
        };
        // The device group is never upgraded (the engine refuses it too),
        // though it holds one account as a note to self does.
        if group.is_terminal()
            || group.unrecoverable
            || group.removed
            || group
                .required_capabilities
                .app_components
                .contains(DEVICE_ROSTER_COMPONENT_ID)
        {
            return Ok(Ok(None));
        }
        let self_id = self.session.self_id();
        let admin = self
            .session
            .admin_pubkeys(group_id)?
            .iter()
            .any(|admin| admin.as_slice() == self_id.as_slice());
        if !admin
            || self.departure_pending(group_id)?
            || self.session.engine.reinitializing_in_progress(group_id)?
        {
            return Ok(Ok(None));
        }
        let accounts: HashSet<Vec<u8>> = self
            .session
            .members(group_id)?
            .into_iter()
            .map(|member| member.id.as_slice().to_vec())
            .collect();
        if !self.reinit_auto_upgrade_tiers.includes(accounts.len()) {
            return Ok(Ok(None));
        }
        let Some(target) =
            self.reinit_auto_upgrade_target(self.session.group_ciphersuite_id(group_id)?)
        else {
            return Ok(Ok(None));
        };
        let readiness = match self.session.reinit_readiness(group_id, target) {
            Ok(readiness) => readiness,
            Err(error)
                if matches!(
                    error.as_engine_error(),
                    EngineError::ReInitAuthorizationFailed(_)
                ) =>
            {
                return Ok(Ok(None));
            }
            Err(error) => return Err(error.into()),
        };
        let epoch = self.session.epoch(group_id)?;
        let delay_max_ms = self.maintenance_timing.reinit_auto_upgrade_delay_max_ms();
        Ok(Ok(next_reinit_auto_upgrade(
            current,
            target,
            readiness.all_capabilities_ready,
            readiness.all_offers_ready,
            epoch,
            now,
            || {
                self.entropy
                    .sample_inclusive(0, delay_max_ms)
                    .div_ceil(1_000)
            },
        )))
    }

    /// Write `next` as `group_id`'s schedule, read back first so a write the
    /// engine made since is kept. A group from before enrollment rows gets
    /// one that enrolls it in nothing else.
    fn store_reinit_auto_upgrade(
        &self,
        group_id: &GroupId,
        next: Option<ReInitAutoUpgrade>,
    ) -> AccountResult<()> {
        let mut state = match self.session.group_maintenance(group_id)? {
            Some(state) => state,
            None if next.is_some() => GroupMaintenanceState {
                group_id: group_id.clone(),
                enrolled_at: None,
                periodic_enrolled: false,
                last_own_leaf_rotation_at: None,
                next_periodic_rotation_at: None,
                leaf_refresh_due_at: None,
                post_join_history: None,
                reinit_request: None,
                reinit_candidates: Vec::new(),
                reinit_auto_upgrade: None,
            },
            None => return Ok(()),
        };
        if state.reinit_auto_upgrade != next {
            state.reinit_auto_upgrade = next;
            self.session.put_group_maintenance(&state)?;
        }
        Ok(())
    }

    /// Bring `group_id`'s schedule up to date: on the component recheck
    /// (`recheck`), or on every pass once it has one.
    pub(super) fn schedule_reinit_auto_upgrade(
        &mut self,
        group_id: &GroupId,
        now: Timestamp,
        recheck: bool,
    ) -> AccountResult<()> {
        if !self.reinit_auto_upgrade_tiers.any() {
            return Ok(());
        }
        let Some(state) = skips_group_this_tick(self.session.group_maintenance(group_id))? else {
            return Ok(());
        };
        let current = state.and_then(|state| state.reinit_auto_upgrade);
        if !recheck && current.is_none() {
            return Ok(());
        }
        let Ok(next) = self.reinit_auto_upgrade_read(group_id, current.as_ref(), now)? else {
            return Ok(());
        };
        self.store_reinit_auto_upgrade(group_id, next)
    }

    /// The pass's step after account-devices activation: send each due
    /// request or Commit whose group can take one from this device now, at
    /// most [`MAX_REINIT_AUTO_UPGRADE_SENDS_PER_PASS`]. Readiness is read
    /// again first; a failed send is logged and retried after a new delay.
    pub(super) async fn send_due_reinit_auto_upgrades(
        &mut self,
        live_groups: &[GroupId],
        held: &[GroupId],
        output: &mut AccountDeviceEffects,
    ) -> AccountResult<()> {
        if !self.reinit_auto_upgrade_tiers.any() || self.maintenance_is_paused() {
            return Ok(());
        }
        let now = self.wall_clock.now();
        let mut due = Vec::new();
        for group_id in live_groups {
            if let Some(Some(state)) =
                skips_group_this_tick(self.session.group_maintenance(group_id))?
                && let Some(schedule) = state.reinit_auto_upgrade
                && schedule.due_at <= now
            {
                due.push((schedule.due_at, group_id.clone()));
            }
        }
        due.sort_by_key(|(at, _)| *at);
        let mut sent = 0usize;
        for (_, group_id) in due {
            if sent >= MAX_REINIT_AUTO_UPGRADE_SENDS_PER_PASS {
                break;
            }
            if !self.device_group_takes_commit(&group_id, held)? {
                continue;
            }
            let Some(Some(state)) =
                skips_group_this_tick(self.session.group_maintenance(&group_id))?
            else {
                continue;
            };
            let Ok(next) =
                self.reinit_auto_upgrade_read(&group_id, state.reinit_auto_upgrade.as_ref(), now)?
            else {
                continue;
            };
            let Some(mut schedule) = next.clone().filter(|next| next.due_at <= now) else {
                self.store_reinit_auto_upgrade(&group_id, next)?;
                continue;
            };
            sent += 1;
            let result = match schedule.step {
                ReInitAutoUpgradeStep::RequestOffers => {
                    boxed(|| self.send_reinit_auto_upgrade_request(&group_id, &mut schedule, now))
                        .await
                }
                ReInitAutoUpgradeStep::Commit => {
                    boxed(|| self.commit_reinit_auto_upgrade(&group_id, &mut schedule, now)).await
                }
            };
            match result {
                Ok(effects) => output.absorb_account_effects(effects),
                Err(error) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "send_due_reinit_auto_upgrades",
                        error_kind = error
                            .as_engine_error()
                            .map_or("other", EngineError::privacy_safe_kind),
                        "automatic ReInit step was not sent; it retries after a new delay"
                    );
                    schedule.due_at = self.reinit_auto_upgrade_retry_at(now);
                    if skips_group_this_tick(self.session.group_maintenance(&group_id))?.is_some() {
                        self.store_reinit_auto_upgrade(&group_id, Some(schedule))?;
                    }
                }
            }
        }
        Ok(())
    }

    /// The `Commit` step: commit the `ReInit` only when its Phase 2 could
    /// reach every member (mdk#4199), since Phase 2 erases `G_old`'s
    /// resumption secret and a member who cannot join `G_new` is stranded.
    /// Otherwise the group stays on its ciphersuite and the step retries
    /// after a new delay, its schedule recording why. The `ReInit` requires
    /// `{0x8011}` when every leaf can carry it, and keeps the group's account
    /// proof otherwise (mdk#4235).
    async fn commit_reinit_auto_upgrade(
        &mut self,
        group_id: &GroupId,
        schedule: &mut ReInitAutoUpgrade,
        now: Timestamp,
    ) -> AccountResult<AccountDeviceEffects> {
        let target = schedule.target_ciphersuite;
        let transition = self
            .session
            .reinit_upgrade_account_proof_transition(group_id, target)?;
        if let Some(hold) = boxed(|| self.reinit_phase2_hold(group_id, target, transition)).await? {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "commit_reinit_auto_upgrade",
                reason = hold.log_reason(),
                "automatic ReInit held: its Phase 2 could not reach every member"
            );
            schedule.due_at = self.reinit_auto_upgrade_retry_at(now);
            schedule.undeliverable = hold.persisted_undeliverable();
            self.store_reinit_auto_upgrade(group_id, Some(schedule.clone()))?;
            return Ok(AccountDeviceEffects::default());
        }
        boxed(|| async {
            // The engine's staged `ReInit` request is the record from here
            // on, so the schedule goes first: a failed staging or publish
            // stores it again, and a staged Commit is never left without its
            // publication.
            self.store_reinit_auto_upgrade(group_id, None)?;
            let effects = self
                .session
                .prepare_reinit_commit(group_id, target, transition)
                .await?;
            let effects = self.publish_session_effects(effects).await?;
            // A publish that rolled the Commit back returns no error and
            // leaves no staged request: read the group again so it keeps a
            // countdown, after a new delay. The Commit's effects stand
            // whatever this read does.
            if let Err(error) = self.schedule_reinit_auto_upgrade(group_id, now, true) {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "commit_reinit_auto_upgrade",
                    error_kind = error
                        .as_engine_error()
                        .map_or("other", EngineError::privacy_safe_kind),
                    "ReInit schedule was not read after the Commit; the recheck reads it"
                );
            }
            Ok(effects)
        })
        .await
    }

    /// Classify each recipient's cached inbox route for Phase 2 Welcome
    /// preflight: missing routes need host directory discovery, while known
    /// routes whose endpoints are all `welcome_ineligible` (e.g.
    /// `auth_required`) cannot deliver anonymous Welcomes.
    fn classify_reinit_recipient_routes(
        &self,
        welcomes: &[cgka_traits::OutboundWelcome],
    ) -> ReInitRecipientRoutes {
        let limits = self.adapter.event_size_limits();
        let mut missing_routes = Vec::new();
        let mut has_auth_only_recipient = false;
        for welcome in welcomes {
            let Ok(target) = self.routing.inbox_target(&welcome.recipient) else {
                missing_routes.push(welcome.recipient.clone());
                continue;
            };
            let endpoints = limits.publish_endpoints(&target);
            if endpoints.is_empty() {
                missing_routes.push(welcome.recipient.clone());
            } else if !endpoints
                .iter()
                .any(|endpoint| !limits.welcome_ineligible(endpoint))
            {
                has_auth_only_recipient = true;
            }
        }
        ReInitRecipientRoutes {
            missing_routes,
            has_auth_only_recipient,
        }
    }

    /// Why Phase 2 of a `ReInit` of `group_id` to `target` committed now
    /// could not reach every member, or `None` when it could. It decides as
    /// the host's Phase 2 does: by reference when every offer takes the
    /// ratchet tree that way (`0xF2E1`), the host can put it on Blossom, and
    /// the inline Welcomes pass 64 KiB or a relay's limit; inline otherwise.
    /// Whichever it sends must fit each member's relays.
    async fn reinit_phase2_hold(
        &mut self,
        group_id: &GroupId,
        target: u16,
        transition: ReInitAccountProofTransition,
    ) -> AccountResult<Option<ReInitPhase2Hold>> {
        let measured = self.session.measure_reinit_phase2_before_commit(
            group_id,
            target,
            transition,
            !self
                .ratchet_tree_upload_endpoints(Some(group_id))
                .is_empty(),
        )?;
        let inline = &measured.inline.welcomes;
        let recipients = inline
            .iter()
            .map(|welcome| welcome.recipient.clone())
            .collect::<Vec<_>>();
        let inline_decision = self.evaluate_inline_welcomes(&recipients, inline).await;
        if let Some(referenced) = &measured.by_reference
            && (inline_decision.exceeds_threshold || !inline_decision.inline_fits_known_relays)
        {
            let referenced_fits = self
                .welcome_oversized_for_relays(&recipients, referenced)
                .await
                .is_none();
            // `welcome_size_class_over` intentionally falls back to all
            // endpoints when every relay is `welcome_ineligible` (e.g.
            // `auth_required`) so general sends do not misreport auth gates as
            // `EventTooLarge`. Phase 2 Welcomes are always sent anonymously,
            // so preflight must require at least one reachable inbox relay
            // eligible for anonymous delivery before retiring `G_old`. When a
            // recipient's inbox route is missing from this device's cache, ask
            // the host to resolve it via `plan_welcome_route_lookups` so the
            // next preflight retry can proceed after discovery.
            let routes = self.classify_reinit_recipient_routes(referenced);
            let has_missing_route = !routes.missing_routes.is_empty();
            self.note_reinit_preflight_missing_routes(group_id, routes.missing_routes);
            if !referenced_fits {
                return Ok(Some(ReInitPhase2Hold::Undeliverable(
                    ReInitPhase2Undeliverable::ReferencedWelcomeTooLarge,
                )));
            }
            if has_missing_route {
                return Ok(Some(ReInitPhase2Hold::MissingInboxRoutes));
            }
            if routes.has_auth_only_recipient {
                return Ok(Some(ReInitPhase2Hold::InboxRelaysRequireAuth));
            }
            return Ok(None);
        }
        // Above the 64 KiB inline threshold, only explicitly verified relay
        // limits (e.g. a deployment override, never an unverified NIP-11
        // `max_message_length` alone) prove inline Phase 2 Welcomes will fit
        // without retiring `G_old` onto a strfry 64 KiB rejection (mdk#5184).
        let inline_deliverable = if inline_decision.exceeds_threshold {
            inline_decision.inline_fits_known_relays && inline_decision.inline_explicitly_admitted
        } else {
            inline_decision.inline_fits_known_relays
        };
        if inline_deliverable {
            self.clear_reinit_preflight_missing_routes(group_id);
            return Ok(None);
        }
        if inline_decision.exceeds_threshold && inline_decision.inline_fits_known_relays {
            let routes = self.classify_reinit_recipient_routes(inline);
            let has_missing_route = !routes.missing_routes.is_empty();
            self.note_reinit_preflight_missing_routes(group_id, routes.missing_routes);
            if has_missing_route {
                return Ok(Some(ReInitPhase2Hold::MissingInboxRoutes));
            }
            if routes.has_auth_only_recipient {
                return Ok(Some(ReInitPhase2Hold::InboxRelaysRequireAuth));
            }
        } else {
            self.clear_reinit_preflight_missing_routes(group_id);
        }
        Ok(Some(ReInitPhase2Hold::Undeliverable(
            if measured.inline.all_support_ratchet_tree_ref {
                ReInitPhase2Undeliverable::NoRatchetTreeEndpoint
            } else {
                ReInitPhase2Undeliverable::MemberCannotTakeTreeByReference
            },
        )))
    }

    /// When a step that did not go out retries: a new random delay from
    /// `now`, at least a second.
    fn reinit_auto_upgrade_retry_at(&self, now: Timestamp) -> Timestamp {
        let delay_max_ms = self.maintenance_timing.reinit_auto_upgrade_delay_max_ms();
        Timestamp(
            now.0.saturating_add(
                self.entropy
                    .sample_inclusive(0, delay_max_ms)
                    .div_ceil(1_000)
                    .max(1),
            ),
        )
    }

    /// Record the request under its id, then send it. A request recorded by
    /// a pass that stopped before the send returned goes out again under the
    /// same id.
    async fn send_reinit_auto_upgrade_request(
        &mut self,
        group_id: &GroupId,
        schedule: &mut ReInitAutoUpgrade,
        now: Timestamp,
    ) -> AccountResult<AccountDeviceEffects> {
        let epoch = self.session.epoch(group_id)?;
        let request_id = match schedule.request.as_ref() {
            Some(request) if request.sent_at.is_none() => request.request_id.clone(),
            _ => {
                let mut bytes = [0u8; 32];
                self.entropy.fill_bytes(&mut bytes);
                hex::encode(bytes)
            }
        };
        schedule.request = Some(ReInitAutoUpgradeRequest {
            request_id: request_id.clone(),
            epoch,
            sent_at: None,
        });
        self.store_reinit_auto_upgrade(group_id, Some(schedule.clone()))?;
        let effects = self
            .session
            .send_reinit_key_package_request(group_id, schedule.target_ciphersuite, request_id)
            .await?;
        let effects = self.publish_session_effects(effects).await?;
        if let Some(request) = schedule.request.as_mut() {
            request.sent_at = Some(now);
        }
        schedule.due_at = Timestamp(now.0.saturating_add(REINIT_OFFER_REREQUEST_SECS));
        // The request went out: a failed write only costs a resend
        // under the same id.
        if let Err(error) = self.store_reinit_auto_upgrade(group_id, Some(schedule.clone())) {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "send_reinit_auto_upgrade_request",
                error_kind = error
                    .as_engine_error()
                    .map_or("other", EngineError::privacy_safe_kind),
                "sent ReInit request was not recorded; it is sent again"
            );
        }
        Ok(effects)
    }

    /// Note what the published `events` owe this module: a received
    /// `kind 462` this device can answer, and a group that settled
    /// `Reinitialized` or left quarantine, whose Phase 2 this device may owe.
    pub(super) fn note_reinit_events(&mut self, events: &[GroupEvent]) {
        for event in events {
            match event {
                GroupEvent::MessageReceived {
                    group_id,
                    sender,
                    sender_leaf_index: Some(sender_leaf_index),
                    payload,
                    ..
                } => {
                    let Ok(event) = cgka_traits::MarmotAppEvent::decode(payload) else {
                        continue;
                    };
                    if event.kind != cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST {
                        continue;
                    }
                    let Ok(request) =
                        cgka_engine::reinit::ReInitKeyPackageRequestV1::decode(&event.content)
                    else {
                        continue;
                    };
                    if !self
                        .session
                        .supported_ciphersuite_ids()
                        .contains(&request.target_ciphersuite)
                    {
                        continue;
                    }
                    let due_at = self
                        .reinit_offers_owed
                        .get(group_id)
                        .filter(|existing| {
                            existing.request_id == request.request_id
                                && existing.target_ciphersuite == request.target_ciphersuite
                        })
                        .map(|existing| existing.due_at)
                        .unwrap_or_else(|| {
                            let max_secs = self
                                .maintenance_timing
                                .reinit_auto_upgrade_delay_max
                                .as_secs()
                                .min(REINIT_OFFER_RESPONSE_JITTER_MAX_SECS);
                            let delay_secs = if max_secs == 0 {
                                0
                            } else {
                                let min_secs = REINIT_OFFER_RESPONSE_JITTER_MIN_SECS.min(max_secs);
                                self.entropy.sample_inclusive(min_secs, max_secs)
                            };
                            Timestamp(self.wall_clock.now().0.saturating_add(delay_secs))
                        });
                    self.reinit_offers_owed.insert(
                        group_id.clone(),
                        OwedReInitOffer {
                            request_id: request.request_id,
                            target_ciphersuite: request.target_ciphersuite,
                            sender_leaf_index: *sender_leaf_index,
                            sender: sender.clone(),
                            event,
                            due_at,
                        },
                    );
                }
                GroupEvent::GroupStateChanged {
                    change: cgka_traits::engine::GroupStateChange::GroupReinitialized { .. },
                    ..
                }
                | GroupEvent::GroupHydrationRecovered { .. } => self.reinit_phase2_owed = true,
                _ => {}
            }
        }
    }

    /// Answer each owed `kind 462` with this device's `kind 463` offer once its
    /// randomized 5–60 s response jitter elapses. Owed offers are kept in
    /// memory only: if the process exits during that jitter window, the admin's
    /// next `kind 462` request (after the 24 h cooldown or an epoch change)
    /// re-triggers the offer. A group that cannot send yet keeps its answer for
    /// a later pass; any other failure drops it, and the admin asks again.
    /// While the host holds post-quantum upgrades, a request toward one is
    /// dropped unanswered, so another admin cannot upgrade the group under this
    /// device either.
    pub(super) async fn answer_owed_reinit_requests(
        &mut self,
        output: &mut AccountDeviceEffects,
    ) -> AccountResult<()> {
        if self.maintenance_is_paused() || self.reinit_offers_owed.is_empty() {
            return Ok(());
        }
        let now = self.wall_clock.now();
        let owed = std::mem::take(&mut self.reinit_offers_owed);
        let mut deferred = Vec::new();
        for (group_id, owed) in owed {
            if self.post_quantum_upgrade_hold.is_some()
                && crate::is_post_quantum_ciphersuite_id(owed.target_ciphersuite)
            {
                continue;
            }
            if owed.due_at > now {
                deferred.push((group_id, owed));
                continue;
            }
            let answered = boxed(|| async {
                match self
                    .session
                    .respond_to_reinit_request(
                        &group_id,
                        owed.sender_leaf_index,
                        &owed.sender,
                        &owed.event,
                    )
                    .await?
                {
                    Some(effects) => self.publish_session_effects(effects).await.map(Some),
                    None => Ok(None),
                }
            })
            .await;
            match answered {
                Ok(Some(effects)) => output.absorb_account_effects(effects),
                Ok(None) => {}
                Err(error)
                    if matches!(
                        error.as_engine_error(),
                        Some(EngineError::InvalidTransition(_))
                    ) =>
                {
                    self.reinit_offers_owed.entry(group_id).or_insert(owed);
                }
                Err(error) => tracing::warn!(
                    target: TRACE_TARGET,
                    method = "answer_owed_reinit_requests",
                    error_kind = error
                        .as_engine_error()
                        .map_or("other", EngineError::privacy_safe_kind),
                    "ReInit KeyPackage offer was not sent; the admin asks again"
                ),
            }
        }
        for (group_id, owed) in deferred {
            self.reinit_offers_owed.entry(group_id).or_insert(owed);
        }
        Ok(())
    }

    /// Complete Phase 2 of every settled `ReInit` this device won, while one
    /// may be owed, using the unified Policy A ratchet-tree delivery
    /// coordinator (inline up to 64 KiB when relays admit it, otherwise out-of-band
    /// via the configured `RatchetTreeBlobUploader`). A failed read or Phase 2
    /// stays owed and is retried on the next pass.
    pub(super) async fn complete_owed_reinit_phase2(
        &mut self,
        output: &mut AccountDeviceEffects,
    ) -> AccountResult<()> {
        let owed = self.take_owed_reinit_phase2();
        if owed.is_empty() {
            return Ok(());
        }
        // Keep the wake armed across every `.await` so cancelling this future
        // mid-upload does not drop remaining owed Phase 2 completions.
        self.reinit_phase2_owed = true;
        let mut any_failed = false;
        for group_id in owed {
            match boxed(|| self.complete_reinit_phase2(&group_id)).await {
                Ok(effects) => output.absorb_account_effects(effects),
                Err(error) => {
                    any_failed = true;
                    let kind = match &error {
                        AccountError::RatchetTreeBlobUploadFailed => {
                            "ratchet_tree_blob_upload_failed"
                        }
                        other => other
                            .as_engine_error()
                            .map_or("other", EngineError::privacy_safe_kind),
                    };
                    self.reinit_phase2_failed(kind);
                }
            }
        }
        if !any_failed {
            self.reinit_phase2_owed = false;
        }
        Ok(())
    }

    /// The groups whose Phase 2 this device owes, if one may be: taking them
    /// ends the wake, so the caller reports each failure through
    /// [`Self::reinit_phase2_failed`] to have it retried. A failed read, or
    /// paused maintenance, stays owed and returns none.
    pub fn take_owed_reinit_phase2(&mut self) -> Vec<GroupId> {
        if !self.reinit_phase2_owed || self.maintenance_is_paused() {
            return Vec::new();
        }
        match self.session.reinit_phase2_owed_group_ids() {
            Ok(owed) => {
                self.reinit_phase2_owed = false;
                owed
            }
            Err(error) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "take_owed_reinit_phase2",
                    error_kind = error.as_engine_error().privacy_safe_kind(),
                    "owed ReInit Phase 2s could not be read"
                );
                Vec::new()
            }
        }
    }

    /// A Phase 2 taken from [`Self::take_owed_reinit_phase2`] failed with
    /// `error_kind` (a privacy-safe kind): retry it on the next pass.
    pub fn reinit_phase2_failed(&mut self, error_kind: &'static str) {
        self.reinit_phase2_owed = true;
        tracing::warn!(
            target: TRACE_TARGET,
            method = "reinit_phase2_failed",
            error_kind,
            "ReInit Phase 2 remains owed"
        );
    }

    /// Complete `old_group_id`'s Phase 2 and publish `G_new`'s Welcomes,
    /// delivering the ratchet tree out-of-band via the configured uploader
    /// when Policy A (64 KiB cap) or relay limits require it.
    pub async fn complete_reinit_phase2(
        &mut self,
        old_group_id: &GroupId,
    ) -> AccountResult<AccountDeviceEffects> {
        self.complete_reinit_phase2_with_ratchet_tree_delivery(old_group_id)
            .await
    }

    /// Complete `old_group_id`'s Phase 2 strictly inline and publish `G_new`'s
    /// Welcomes (internal helper used when Policy A selects inline delivery or
    /// after an explicit-room fallback).
    pub(super) async fn complete_reinit_phase2_inline(
        &mut self,
        old_group_id: &GroupId,
    ) -> AccountResult<AccountDeviceEffects> {
        let effects = self.session.complete_reinit_phase2(old_group_id).await?;
        self.note_founding_welcomes(&effects);
        self.publish_session_effects(effects).await
    }

    /// `old_group_id`'s Phase 2 Welcomes with the ratchet tree inline,
    /// measured without creating `G_new`; `None` once it exists.
    pub fn measure_reinit_phase2_inline_welcomes(
        &mut self,
        old_group_id: &GroupId,
    ) -> AccountResult<Option<ReInitPhase2InlineMeasurement>> {
        Ok(self
            .session
            .measure_reinit_phase2_inline_welcomes(old_group_id)?)
    }

    /// Stage `old_group_id`'s Phase 2 with the ratchet tree by reference, for
    /// the host to upload its blob, attach the locators
    /// ([`Self::ratchet_tree_custody`]) and commit.
    pub fn prepare_reinit_phase2_reference(
        &mut self,
        old_group_id: &GroupId,
    ) -> AccountResult<SessionPreparedReInitPhase2> {
        Ok(self.session.prepare_reinit_phase2_reference(old_group_id)?)
    }

    /// Create `G_new` from `prepared`, whose blob is uploaded, refusing
    /// Welcomes the relays could not carry, and publish them with the
    /// ratchet tree reference.
    pub async fn commit_prepared_reinit_phase2(
        &mut self,
        prepared: SessionPreparedReInitPhase2,
    ) -> AccountResult<AccountDeviceEffects> {
        let recipients = prepared
            .welcomes()
            .iter()
            .map(|welcome| welcome.recipient.clone())
            .collect::<Vec<_>>();
        let welcome_check = self.prepare_welcome_size_check(&recipients).await;
        let welcome_sizes = welcome_check.sizes(&self.routing);
        let effects = self
            .session
            .commit_prepared_reinit_phase2(
                prepared,
                crate::session::FoundingWelcomeOptions {
                    size_check: Some(&welcome_sizes),
                    pow_targets: &welcome_check.pow_targets,
                },
            )
            .await?;
        self.note_founding_welcomes(&effects);
        self.publish_session_effects(effects).await
    }

    /// Abandon `prepared`, condemning its blob; the Phase 2 stays owed.
    pub fn abort_prepared_reinit_phase2(
        &self,
        prepared: SessionPreparedReInitPhase2,
        reason: &str,
    ) -> AccountResult<()> {
        Ok(self
            .session
            .abort_prepared_reinit_phase2(prepared, reason)?)
    }

    /// Whether this module owes work with no stored time, for
    /// [`Self::maintenance_due`]: an owed Phase 2.
    pub(super) fn reinit_work_owed(&self) -> bool {
        self.reinit_phase2_owed
    }

    /// Record when owed `kind 463` ReInit offers come due, for
    /// [`Self::maintenance_due`].
    pub(super) fn reinit_offers_due(&self, now: Timestamp, due: &mut super::MaintenanceDue) {
        for offer in self.reinit_offers_owed.values() {
            if (self.post_quantum_upgrade_hold.is_some()
                && crate::is_post_quantum_ciphersuite_id(offer.target_ciphersuite))
                || offer.due_at <= now
            {
                due.owed();
            } else {
                due.at(offer.due_at);
            }
        }
    }

    /// The stored due time of `group_id`'s `schedule`, for
    /// [`Self::maintenance_due`], while any tier is on. A group the caller
    /// holds (`held`) takes no Commit until its hold ends, so its step is due
    /// no earlier than that.
    pub(super) fn reinit_auto_upgrade_due_at(
        &self,
        group_id: &GroupId,
        schedule: Option<&ReInitAutoUpgrade>,
        held: &[(GroupId, Timestamp)],
    ) -> Option<Timestamp> {
        if !self.reinit_auto_upgrade_tiers.any() {
            return None;
        }
        let hold = held
            .iter()
            .find(|(held, _)| held == group_id)
            .map(|(_, until)| *until);
        schedule.map(|schedule| hold.map_or(schedule.due_at, |until| until.max(schedule.due_at)))
    }
}

impl MaintenanceTiming {
    fn reinit_auto_upgrade_delay_max_ms(self) -> u64 {
        u64::try_from(self.reinit_auto_upgrade_delay_max.as_millis()).unwrap_or(u64::MAX)
    }
}

/// The strongest of the `supported` ciphersuite ids a `ReInit` may upgrade a
/// group on `group_ciphersuite` to, if any. A device whose configured suites
/// give the classical default no target never upgrades a group (#3973).
pub fn reinit_upgrade_target(group_ciphersuite: u16, supported: &[u16]) -> Option<u16> {
    use cgka_engine::ciphersuite_security_rank;
    use cgka_engine::reinit::is_allowed_reinit_upgrade;
    let current = cgka_engine::Ciphersuite::try_from(group_ciphersuite).ok()?;
    supported
        .iter()
        .filter_map(|&id| {
            let suite = cgka_engine::Ciphersuite::try_from(id).ok()?;
            is_allowed_reinit_upgrade(current, suite)
                .then(|| ciphersuite_security_rank(suite).map(|rank| (rank, id)))
                .flatten()
        })
        .max()
        .map(|(_, id)| id)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: u16 = 0x0020;
    const NOW: Timestamp = Timestamp(1_000);
    const DELAY: u64 = 60;

    fn next(
        current: Option<&ReInitAutoUpgrade>,
        caps: bool,
        offers: bool,
        epoch: u64,
    ) -> Option<ReInitAutoUpgrade> {
        next_reinit_auto_upgrade(current, TARGET, caps, offers, EpochId(epoch), NOW, || DELAY)
    }

    fn schedule(step: ReInitAutoUpgradeStep, request: Option<(u64, bool)>) -> ReInitAutoUpgrade {
        ReInitAutoUpgrade {
            target_ciphersuite: TARGET,
            step,
            due_at: Timestamp(5_000),
            request: request.map(|(epoch, sent)| ReInitAutoUpgradeRequest {
                request_id: "ab".repeat(32),
                epoch: EpochId(epoch),
                sent_at: sent.then_some(Timestamp(900)),
            }),
            undeliverable: None,
        }
    }

    /// A leaf without the target capability (a member joined without it)
    /// cancels any schedule, whatever its step.
    #[test]
    fn a_leaf_without_the_capability_cancels_the_schedule() {
        for step in [
            ReInitAutoUpgradeStep::RequestOffers,
            ReInitAutoUpgradeStep::Commit,
        ] {
            assert_eq!(next(Some(&schedule(step, None)), false, true, 3), None);
        }
        assert_eq!(next(None, false, false, 3), None);
    }

    /// A capable group first asks for offers, then commits once every offer
    /// is in, each after its own random delay.
    #[test]
    fn a_capable_group_requests_offers_then_commits_after_new_delays() {
        let requested = next(None, true, false, 3).unwrap();
        assert_eq!(requested.step, ReInitAutoUpgradeStep::RequestOffers);
        assert_eq!(requested.due_at, Timestamp(NOW.0 + DELAY));
        let waiting = schedule(ReInitAutoUpgradeStep::RequestOffers, Some((3, true)));
        let commit = next(Some(&waiting), true, true, 3).unwrap();
        assert_eq!(commit.step, ReInitAutoUpgradeStep::Commit);
        assert_eq!(commit.due_at, Timestamp(NOW.0 + DELAY));
        assert_eq!(commit.request, waiting.request);
        // An unchanged ready group keeps its countdown.
        let reread = next_reinit_auto_upgrade(
            Some(&commit),
            TARGET,
            true,
            true,
            EpochId(3),
            Timestamp(NOW.0 + 10),
            || 90,
        );
        assert_eq!(reread, Some(commit));
    }

    /// A missing or lapsed offer during the commit countdown sends the
    /// group back to a fresh request.
    #[test]
    fn a_missing_offer_during_the_commit_countdown_requests_again() {
        let commit = schedule(ReInitAutoUpgradeStep::Commit, Some((3, true)));
        let again = next(Some(&commit), true, false, 3).unwrap();
        assert_eq!(again.step, ReInitAutoUpgradeStep::RequestOffers);
        assert_eq!(again.request, None);
        assert_eq!(again.due_at, Timestamp(NOW.0 + DELAY));
    }

    /// A request sent before the epoch changed is made again after a new
    /// delay, since a member who joined since never read it; one sent in the
    /// current epoch, or recorded but not yet sent, keeps its due time.
    #[test]
    fn a_request_from_an_older_epoch_is_made_again() {
        let sent = schedule(ReInitAutoUpgradeStep::RequestOffers, Some((3, true)));
        let again = next(Some(&sent), true, false, 4).unwrap();
        assert_eq!(again.request, None);
        assert_eq!(again.due_at, Timestamp(NOW.0 + DELAY));
        assert_eq!(next(Some(&sent), true, false, 3), Some(sent));
        let unsent = schedule(ReInitAutoUpgradeStep::RequestOffers, Some((3, false)));
        assert_eq!(next(Some(&unsent), true, false, 4), Some(unsent));
    }

    /// A schedule for another target is replaced.
    #[test]
    fn a_schedule_for_another_target_starts_over() {
        let mut other = schedule(ReInitAutoUpgradeStep::RequestOffers, Some((3, true)));
        other.target_ciphersuite = 0x0021;
        let fresh = next(Some(&other), true, false, 3).unwrap();
        assert_eq!(fresh.target_ciphersuite, TARGET);
        assert_eq!(fresh.step, ReInitAutoUpgradeStep::RequestOffers);
        assert_eq!(fresh.request, None);
        assert_eq!(fresh.due_at, Timestamp(NOW.0 + DELAY));
    }

    /// Tier 1 is one or two accounts (notes to self, 1:1 direct messages),
    /// Tier 2 more.
    #[test]
    fn tiers_split_groups_by_account_count() {
        let direct = ReInitAutoUpgradeTiers {
            direct_messages: true,
            multi_member_groups: false,
        };
        let multi = ReInitAutoUpgradeTiers {
            direct_messages: false,
            multi_member_groups: true,
        };
        for (accounts, direct_in, multi_in) in
            [(1, true, false), (2, true, false), (3, false, true)]
        {
            assert_eq!(direct.includes(accounts), direct_in);
            assert_eq!(multi.includes(accounts), multi_in);
            assert!(!ReInitAutoUpgradeTiers::default().includes(accounts));
        }
        assert!(!ReInitAutoUpgradeTiers::all().includes(0));
    }
}
