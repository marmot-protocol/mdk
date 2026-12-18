//! Account-addressed recovery of halted copies. MLS authorization stays in the engine.

use super::*;
use cgka_traits::EpochState;
use cgka_traits::engine::CgkaEngine;
use cgka_traits::group_recovery::{
    AuthenticatedGroupRecovery, GroupMemberRecovery, GroupRecoveryBody, GroupRecoveryMessage,
    GroupRecoverySource,
};
use cgka_traits::storage::{GroupStorage, MessageStorage, OutboundFanoutStorage, StorageProvider};
use storage_sqlite::{
    GroupRecoveryPhase as Phase, GroupRecoveryRecord as Record, GroupRecoveryRole as Role,
};

const REQUEST_LIFETIME_SECS: u64 = 10 * 60;
const MAX_RECIPIENT_JOBS: usize = 64;
const MAX_RECOVERY_BATCH: usize = 16;
const RECOVERY_RETRY_SECS: [u64; 5] = [5, 15, 30, 60, 120];
const MAX_RECIPIENT_ATTEMPTS: u32 = 32;
const COMMIT_COOLDOWN_SECS: u64 = 600;

/// Automatic replacement-Welcome progress for this device's group copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupRejoinStatus {
    /// No automatic rejoin episode is active for this copy.
    Inactive,
    /// Automatic work is pending; reservations include cancelled lookups.
    Pending { attempts: u32 },
    /// Automatic work stopped until fresh evidence or an explicit user retry.
    Parked { attempts: u32 },
}

struct RecipientState {
    token: [u8; 32],
    epoch: EpochId,
    candidate_set_hash: [u8; 32],
    leaf_index: u32,
    device_key_hash: [u8; 32],
    coordinators: Vec<MemberId>,
}

/// Sample a ±25% jittered retry delay around [`RECOVERY_RETRY_SECS`] for
/// `attempts` (1-indexed), avoiding fixed-cadence recovery retry fingerprints.
fn jittered_recovery_retry_secs(entropy: &dyn cgka_traits::EntropySource, attempts: u32) -> u64 {
    let index = usize::try_from(attempts.saturating_sub(1))
        .unwrap_or(usize::MAX)
        .min(RECOVERY_RETRY_SECS.len() - 1);
    let base = RECOVERY_RETRY_SECS[index];
    let delta = base.div_ceil(4);
    let min = base.saturating_sub(delta).max(1);
    let max = base.saturating_add(delta);
    entropy.sample_inclusive(min, max)
}

/// Whether `state` brings fresh coordinator-set or epoch evidence relative to
/// `record`, which unparks a parked recipient episode or resets an active one.
fn recipient_recovery_fresh_evidence(record: &Record, state: &RecipientState) -> bool {
    record.candidate_set_hash != Some(state.candidate_set_hash)
        || record.native_epoch.is_none_or(|epoch| state.epoch > epoch)
}

/// Whether `prepare_group_recovery` must immediately replace `record` without
/// waiting for `record.expires_at`: fresh evidence arrived (even if parked), or
/// the local branch token moved on an unparked episode with attempts left.
fn recipient_recovery_needs_immediate_replacement(record: &Record, state: &RecipientState) -> bool {
    recipient_recovery_fresh_evidence(record, state)
        || (record.phase != Phase::Parked
            && Some(state.token) != record.local_state_token
            && record.total_attempts < MAX_RECIPIENT_ATTEMPTS)
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    /// Read durable automatic rejoin progress without scheduling network work.
    pub fn group_rejoin_status(&self, group_id: &GroupId) -> AccountResult<GroupRejoinStatus> {
        let group = self.session.group_record(group_id)?;
        if !group.unrecoverable || group.is_terminal() {
            return Ok(GroupRejoinStatus::Inactive);
        }
        let record = self
            .session
            .storage
            .list_group_recoveries()
            .map_err(SessionError::from)?
            .into_iter()
            .find(|record| record.role == Role::Recipient && &record.group_id == group_id);
        Ok(match record {
            Some(record) if record.phase == Phase::Parked => GroupRejoinStatus::Parked {
                attempts: record.total_attempts,
            },
            Some(record) => GroupRejoinStatus::Pending {
                attempts: record.total_attempts,
            },
            None => GroupRejoinStatus::Inactive,
        })
    }

    /// Explicit user retry starts a fresh bounded episode, owned by this runtime.
    /// It does not authorize replacing a usable copy or publishing any Commit.
    pub fn retry_group_rejoin(&mut self, group_id: &GroupId) -> AccountResult<GroupRejoinStatus> {
        if !self.session.ensure_group_hydrated(group_id)? {
            return Ok(GroupRejoinStatus::Inactive);
        }
        let now = self.wall_clock.now().0;
        let old = self
            .session
            .storage
            .list_group_recoveries()
            .map_err(SessionError::from)?;
        let live = old.iter().find(|record| {
            record.role == Role::Recipient
                && &record.group_id == group_id
                && record.expires_at > now
                && matches!(
                    record.phase,
                    Phase::Request | Phase::Challenge | Phase::Grant | Phase::AwaitWelcome
                )
        });
        let record = match live {
            Some(previous)
                if self
                    .recipient_recovery_state(group_id)?
                    .is_some_and(|state| Some(state.token) == previous.local_state_token) =>
            {
                // A live handshake still belongs to its original coordinator.
                // Retry renews its budget without invalidating an in-flight reply.
                let mut record = previous.clone();
                record.total_attempts = 0;
                record.observed_epoch = None;
                record.remote_rearmed = false;
                record.attempts = 0;
                record.retry_at = now;
                record
            }
            _ => {
                let Some(record) = self.new_recipient_recovery(group_id, None, now)? else {
                    return Ok(GroupRejoinStatus::Inactive);
                };
                record
            }
        };
        if !old
            .iter()
            .any(|previous| previous.role == Role::Recipient && &previous.group_id == group_id)
            && old
                .iter()
                .filter(|previous| previous.role == Role::Recipient)
                .count()
                >= MAX_RECIPIENT_JOBS
        {
            return Err(SessionError::from(StorageError::Capacity(
                "group rejoin recipient journal is full".into(),
            ))
            .into());
        }
        self.session
            .storage
            .with_transaction(|storage| {
                for previous in &old {
                    if previous.role == Role::Recipient && &previous.group_id == group_id {
                        storage.delete_group_recovery(
                            group_id,
                            previous.role,
                            &previous.request_id,
                        )?;
                    }
                }
                storage.put_group_recovery(&record)
            })
            .map_err(SessionError::from)?;
        self.recovery_turn
            .retain(|record| record.role != Role::Recipient || &record.group_id != group_id);
        Ok(GroupRejoinStatus::Pending { attempts: 0 })
    }

    /// When group recovery next has work, in unix seconds (mdk#3265), and
    /// whether immediate preparation or coordination is owed (retried every
    /// 15 s while it lasts). It mirrors what [`Self::prepare_group_recovery`]
    /// does with each record: a live request is retried at its `retry_at`, and
    /// one past its expiry still has work then — a recipient is renewed, or
    /// parked once out of attempts, and a coordinator is deleted once its
    /// commit cooldown has also passed. A recipient record wakes immediately
    /// when its group has recovered (stale cleanup), when fresh evidence
    /// arrives (even while parked), or when its local state token changes with
    /// attempts remaining, and a newly `Unrecoverable` group with no recipient
    /// record wakes immediately while below `MAX_RECIPIENT_JOBS`. A truly
    /// parked recipient with no fresh evidence stays quiescent. A publication
    /// is retried at its `retry_at` whatever its expiry, and a completed
    /// commit that was withdrawn is owed until it is published again. `None`
    /// when no record has a scheduled time.
    pub(super) fn group_recovery_due(
        &self,
        held: &[(GroupId, Timestamp)],
    ) -> AccountResult<(Option<u64>, bool)> {
        if self.maintenance_paused {
            return Ok((None, false));
        }
        let now = self.wall_clock.now().0;
        let challenge_hold_until = self.recipient_challenge_hold_until(held, Timestamp(now))?;
        let records = self
            .session
            .storage
            .list_group_recoveries()
            .map_err(SessionError::from)?;
        let mut next = None::<u64>;
        let mut coordinating = false;
        let mut recipient_count = 0usize;
        for record in &records {
            // The run retries a request only before it expires, and never
            // one that is complete, parked or out of attempts.
            let retried = record.expires_at > now
                && record.retry_at < record.expires_at
                && !matches!(record.phase, Phase::Complete | Phase::Parked);
            let at = match record.role {
                Role::Recipient => {
                    recipient_count += 1;
                    match self.session.engine.check_group_live(&record.group_id) {
                        Err(EngineError::GroupNotHydrated(_)) => {
                            if record.phase == Phase::Parked {
                                continue;
                            }
                        }
                        Err(EngineError::UnknownGroup(_)) => continue,
                        Err(error) => return Err(error.into()),
                        Ok(()) => match self.recipient_recovery_state(&record.group_id)? {
                            None => {
                                coordinating = true;
                                continue;
                            }
                            Some(state) => {
                                if recipient_recovery_needs_immediate_replacement(record, &state) {
                                    coordinating = true;
                                    continue;
                                }
                                if record.phase == Phase::Parked {
                                    continue;
                                }
                            }
                        },
                    }
                    if record.phase == Phase::Challenge
                        && let Some(hold_until) = challenge_hold_until
                        && hold_until > now
                    {
                        record.retry_at.max(hold_until)
                    } else if record.total_attempts >= MAX_RECIPIENT_ATTEMPTS {
                        record.expires_at
                    } else if retried {
                        record.retry_at
                    } else {
                        record.expires_at
                    }
                }
                // Quarantine keeps publication debt, but the run neither
                // retries nor deletes the record.
                Role::Coordinator if self.recovery_group_quarantined(&record.group_id) => continue,
                Role::Coordinator if record.phase == Phase::Publishing => {
                    coordinating = true;
                    record.retry_at
                }
                Role::Coordinator => {
                    // Only a live grant is staged, so only it is under way.
                    // A completed commit that was withdrawn is published
                    // again on the next run, until the record is deleted.
                    coordinating |= (record.phase == Phase::Grant && record.expires_at > now)
                        || (record.phase == Phase::Complete
                            && self.recovery_commit_withdrawn(record)?);
                    if retried {
                        record.retry_at
                    } else {
                        record.expires_at.max(
                            record
                                .commit_started_at
                                .map_or(0, |start| start.saturating_add(COMMIT_COOLDOWN_SECS)),
                        )
                    }
                }
            };
            next = Some(next.map_or(at, |next| next.min(at)));
        }
        if !coordinating && recipient_count < MAX_RECIPIENT_JOBS {
            for group_id in self.session.engine.unrecoverable_group_ids() {
                if records
                    .iter()
                    .any(|record| record.role == Role::Recipient && record.group_id == group_id)
                {
                    continue;
                }
                if self.recipient_recovery_state(&group_id)?.is_some() {
                    coordinating = true;
                    break;
                }
            }
        }
        Ok((next, coordinating))
    }

    /// Active pending KeyPackage replacement ref that must be announced in
    /// `key_package_announcement_group`, or `None` when none is ready/live.
    fn active_pending_key_package_ref(&self, now: Timestamp) -> AccountResult<Option<Vec<u8>>> {
        let Some(lifecycle) = self.session.key_package_lifecycle()? else {
            return Ok(None);
        };
        let Some(pending) = lifecycle.pending_replacement.as_ref() else {
            return Ok(None);
        };
        if self.pending_replacement_obsolete(&lifecycle, pending, now) {
            return Ok(None);
        }
        Ok(Some(pending.key_package_ref.clone()))
    }

    /// When any active device-group hold blocking a recipient `Phase::Challenge`
    /// ends, using the same unsettled-tag-key / unannounced-KeyPackage predicate
    /// as [`Self::recipient_challenge_held`] (read-only over hydrated state).
    fn recipient_challenge_hold_until(
        &self,
        held: &[(GroupId, Timestamp)],
        now: Timestamp,
    ) -> AccountResult<Option<u64>> {
        if held.is_empty() {
            return Ok(None);
        }
        let mut until = None::<u64>;
        if let Some(group) = self.device_tag_group.as_ref()
            && let Some((_, hold_until)) = held.iter().find(|(g, _)| g == group)
            && !self.device_tag_key_settled_hydrated()?
        {
            until = Some(until.map_or(hold_until.0, |prior| prior.max(hold_until.0)));
        }
        if let Some(group) = self.key_package_announcement_group.as_ref()
            && let Some((_, hold_until)) = held.iter().find(|(g, _)| g == group)
        {
            let announced_ready = match self.active_pending_key_package_ref(now)? {
                Some(kp_ref) => self.own_device_slot()?.is_some_and(|slot| {
                    self.merged_device_roster_hydrated(group)
                        .and_then(|mut roster| roster.devices.remove(&slot))
                        .is_some_and(|entry| {
                            entry.announced_key_package.as_deref() == Some(kp_ref.as_slice())
                        })
                }),
                None => false,
            };
            if !announced_ready {
                until = Some(until.map_or(hold_until.0, |prior| prior.max(hold_until.0)));
            }
        }
        Ok(until)
    }

    /// Whether a recipient `Phase::Challenge` cannot advance right now because
    /// the device group that must carry its tag-key commit or KeyPackage
    /// announcement is held (e.g. by an active epoch gap). Checking this before
    /// reserving prevents held ticks from burning `MAX_RECIPIENT_ATTEMPTS`.
    ///
    /// Hydrates any matching held device group first, then delegates directly
    /// to [`Self::recipient_challenge_hold_until`] so both paths evaluate the
    /// exact same predicate.
    fn recipient_challenge_held(
        &mut self,
        held: &[GroupId],
        now: Timestamp,
    ) -> AccountResult<bool> {
        if held.is_empty() {
            return Ok(false);
        }
        let mut to_hydrate = Vec::with_capacity(2);
        if let Some(group) = self.device_tag_group.as_ref()
            && held.contains(group)
        {
            to_hydrate.push(group.clone());
        }
        if let Some(group) = self.key_package_announcement_group.as_ref()
            && held.contains(group)
            && !to_hydrate.contains(group)
        {
            to_hydrate.push(group.clone());
        }
        for group in to_hydrate {
            let _ = self.session.ensure_group_hydrated(&group);
        }
        let held_with_until = held
            .iter()
            .map(|group| (group.clone(), Timestamp(0)))
            .collect::<Vec<_>>();
        Ok(self
            .recipient_challenge_hold_until(&held_with_until, now)?
            .is_some())
    }

    /// Reserve one bounded recovery turn before the host resolves inbox routes.
    /// Cancellation retains the durable retry deadline, never a reusable permit.
    pub fn prepare_group_recovery(&mut self) -> AccountResult<Vec<MemberId>> {
        self.prepare_group_recovery_holding(&[])
    }

    /// Like [`Self::prepare_group_recovery`], while respecting host-held groups
    /// (`held`): a recipient `Phase::Challenge` whose device group is held and
    /// still owes a tag-key or KeyPackage-announcement commit is deferred
    /// without incrementing `attempts` or `total_attempts`.
    pub fn prepare_group_recovery_holding(
        &mut self,
        held: &[GroupId],
    ) -> AccountResult<Vec<MemberId>> {
        self.recovery_turn.clear();
        if self.maintenance_paused {
            return Ok(Vec::new());
        }
        let now = self.wall_clock.now().0;
        let mut records = self
            .session
            .storage
            .list_group_recoveries()
            .map_err(SessionError::from)?;
        // Quarantine retains publication debt, but grants no scheduling authority.
        records.retain(|record| {
            record.role != Role::Coordinator || !self.recovery_group_quarantined(&record.group_id)
        });
        let mut evolutions = Vec::new();
        let mut inspected = HashSet::new();
        for record in &records {
            if record.role != Role::Coordinator
                || !matches!(record.phase, Phase::Grant | Phase::Publishing)
                || !inspected.insert(&record.group_id)
            {
                continue;
            }
            if !self.session.ensure_group_hydrated(&record.group_id)?
                || self.recovery_group_quarantined(&record.group_id)
            {
                continue;
            }
            evolutions.extend(self.session.group_evolutions_for_group(&record.group_id)?);
        }
        let mut publications = HashMap::new();
        for evolution in &evolutions {
            if !matches!(
                evolution.phase,
                GroupEvolutionPhase::Prepared
                    | GroupEvolutionPhase::Attempting
                    | GroupEvolutionPhase::Confirmed
            ) {
                continue;
            }
            let GroupEvolutionSemantic::RecoverMembers {
                request_ids,
                source_authenticator_hash,
            } = &evolution.semantic
            else {
                continue;
            };
            let Some(commit_id) = &evolution.signed_message_id else {
                continue;
            };
            let fanout = self
                .session
                .storage
                .outbound_fanout(commit_id)
                .map_err(SessionError::from)?;
            if fanout.is_some_and(|fanout| fanout.mls_state() == FanoutMlsState::RolledBack) {
                continue;
            }
            let message = match self.session.storage.get_message(commit_id) {
                Ok(message) => message,
                Err(StorageError::NotFound) => continue,
                Err(error) => return Err(SessionError::from(error).into()),
            };
            if matches!(
                message.state,
                MessageState::ConvergenceDeferred | MessageState::EpochInvalidated
            ) {
                continue;
            }
            for request_id in request_ids {
                publications.insert(
                    (
                        evolution.group_id.as_slice(),
                        evolution.source_epoch,
                        source_authenticator_hash,
                        request_id,
                    ),
                    commit_id,
                );
            }
        }
        for record in &mut records {
            if record.role != Role::Coordinator
                || !matches!(record.phase, Phase::Grant | Phase::Publishing)
            {
                continue;
            }
            let GroupRecoveryBody::Grant { source, .. } = &record.message.body else {
                continue;
            };
            if let Some(&commit_id) = publications.get(&(
                record.group_id.as_slice(),
                source.epoch,
                &source.epoch_authenticator_hash,
                &record.request_id,
            )) && (record.commit_id.as_ref() != Some(commit_id)
                || record.phase != Phase::Publishing)
            {
                record.commit_started_at.get_or_insert(now);
                record.commit_id = Some(commit_id.clone());
                record.phase = Phase::Publishing;
                record.retry_at = now;
                self.session
                    .storage
                    .put_group_recovery(record)
                    .map_err(SessionError::from)?;
            }
        }
        let challenge_held = records
            .iter()
            .any(|record| record.role == Role::Recipient && record.phase == Phase::Challenge)
            && self.recipient_challenge_held(held, Timestamp(now))?;
        for record in &records {
            if record.role == Role::Recipient {
                if !self.session.ensure_group_hydrated(&record.group_id)? {
                    continue;
                }
                let state = self.recipient_recovery_state(&record.group_id)?;
                if state.is_none() {
                    self.session
                        .storage
                        .delete_group_recovery(&record.group_id, record.role, &record.request_id)
                        .map_err(SessionError::from)?;
                } else if let Some(state) = state {
                    let evidence = recipient_recovery_fresh_evidence(record, &state);
                    let defer_held_challenge = record.phase == Phase::Challenge && challenge_held;
                    if recipient_recovery_needs_immediate_replacement(record, &state)
                        || (!defer_held_challenge
                            && record.phase != Phase::Parked
                            && record.expires_at <= now
                            && record.total_attempts < MAX_RECIPIENT_ATTEMPTS)
                    {
                        if let Some(mut replacement) =
                            self.new_recipient_recovery(&record.group_id, Some(&record.peer), now)?
                        {
                            replacement.total_attempts =
                                if evidence { 0 } else { record.total_attempts };
                            replacement.native_epoch =
                                Some(record.native_epoch.unwrap_or(state.epoch).max(state.epoch));
                            // A new nonce can select a lower winning source.
                            // Keep its cost and spent refill, not the old claim.
                            replacement.observed_epoch = None;
                            replacement.remote_rearmed = !evidence && record.remote_rearmed;
                            self.session
                                .storage
                                .with_transaction(|storage| {
                                    storage.delete_group_recovery(
                                        &record.group_id,
                                        record.role,
                                        &record.request_id,
                                    )?;
                                    storage.put_group_recovery(&replacement)
                                })
                                .map_err(SessionError::from)?;
                        }
                    } else if !defer_held_challenge
                        && record.phase != Phase::Parked
                        && record.total_attempts >= MAX_RECIPIENT_ATTEMPTS
                        && record.expires_at <= now
                    {
                        let mut parked = record.clone();
                        parked.phase = Phase::Parked;
                        self.session
                            .storage
                            .put_group_recovery(&parked)
                            .map_err(SessionError::from)?;
                    }
                }
            } else if is_prunable_coordinator_record(record, now, false) {
                self.session
                    .storage
                    .delete_group_recovery(&record.group_id, record.role, &record.request_id)
                    .map_err(SessionError::from)?;
            } else if record.phase == Phase::Complete && self.recovery_commit_withdrawn(record)? {
                let mut retry = record.clone();
                retry.phase = Phase::Publishing;
                retry.retry_at = now;
                self.session
                    .storage
                    .put_group_recovery(&retry)
                    .map_err(SessionError::from)?;
            }
        }
        records = self
            .session
            .storage
            .list_group_recoveries()
            .map_err(SessionError::from)?;
        let recipient_count = records
            .iter()
            .filter(|record| record.role == Role::Recipient)
            .count();
        if recipient_count < MAX_RECIPIENT_JOBS {
            for group_id in self.session.engine.unrecoverable_group_ids() {
                if records
                    .iter()
                    .any(|record| record.role == Role::Recipient && record.group_id == group_id)
                {
                    continue;
                }
                if !self.session.ensure_group_hydrated(&group_id)? {
                    continue;
                }
                if let Some(record) = self.new_recipient_recovery(&group_id, None, now)? {
                    self.session
                        .storage
                        .put_group_recovery(&record)
                        .map_err(SessionError::from)?;
                    records.push(record);
                    // Start one new recipient per turn; existing jobs retain priority.
                    break;
                }
            }
        }
        records.retain(|record| {
            record.phase != Phase::Complete
                && record.phase != Phase::Parked
                && !(record.role == Role::Recipient
                    && record.phase == Phase::Challenge
                    && challenge_held)
                && (record.role != Role::Coordinator
                    || !self.recovery_group_quarantined(&record.group_id))
                && (record.role != Role::Recipient
                    || record.total_attempts < MAX_RECIPIENT_ATTEMPTS)
                && record.retry_at <= now
                && (record.expires_at > now || record.phase == Phase::Publishing)
        });
        records.sort_by_key(|record| record.retry_at);
        let Some(first) = records.first() else {
            return Ok(Vec::new());
        };
        let group_id = first.group_id.clone();
        let batch_source = match (&first.role, &first.phase, &first.message.body) {
            (Role::Coordinator, Phase::Grant, GroupRecoveryBody::Grant { source, .. }) => {
                Some(source.clone())
            }
            _ => None,
        };
        let mut selected = Vec::new();
        let mut peers = Vec::new();
        for mut record in records {
            if !selected.is_empty() {
                let Some(source) = &batch_source else {
                    break;
                };
                if record.role != Role::Coordinator
                    || record.phase != Phase::Grant
                    || record.group_id != group_id
                    || !matches!(&record.message.body, GroupRecoveryBody::Grant { source: other, .. }
                        if other.epoch == source.epoch && other.epoch_authenticator_hash == source.epoch_authenticator_hash)
                {
                    continue;
                }
                if selected
                    .iter()
                    .any(|prior: &Record| prior.leaf_index == record.leaf_index)
                {
                    continue;
                }
            }
            record.attempts = record.attempts.saturating_add(1);
            if record.role == Role::Recipient {
                record.total_attempts = record.total_attempts.saturating_add(1);
            }
            record.retry_at = now.saturating_add(jittered_recovery_retry_secs(
                self.entropy.as_ref(),
                record.attempts,
            ));
            if !peers.contains(&record.peer) {
                peers.push(record.peer.clone());
            }
            selected.push(record);
            if selected.len() == MAX_RECOVERY_BATCH {
                break;
            }
        }
        self.session
            .storage
            .with_transaction(|storage| {
                for record in &selected {
                    storage.put_group_recovery(record)?;
                }
                Ok::<_, StorageError>(())
            })
            .map_err(SessionError::from)?;
        self.recovery_turn = selected;
        Ok(peers)
    }

    /// Advance only work reserved by `prepare_group_recovery` on this owner.
    /// Host-held device groups cannot change their tag key or announcement.
    /// Observe appended effects even when a later recovery step returns an error.
    pub async fn advance_group_recovery(
        &mut self,
        held: &[GroupId],
        output: &mut AccountDeviceEffects,
    ) -> AccountResult<()> {
        let reserved = std::mem::take(&mut self.recovery_turn);
        if self.maintenance_paused {
            return Ok(());
        }
        let restored = self.session.drain();
        if !restored.is_empty() {
            output.extend(self.publish_session_effects(restored).await?);
        }
        let mut ready = Vec::new();
        for record in reserved {
            if record.role == Role::Coordinator && self.recovery_group_quarantined(&record.group_id)
            {
                continue;
            }
            let current = self
                .session
                .storage
                .group_recovery(&record.group_id, record.role, &record.request_id)
                .map_err(SessionError::from)?;
            if let Some(current) = current
                && current.message == record.message
                && current.phase == record.phase
            {
                ready.push(current);
            }
        }
        // A live Challenge or Grant can reopen before background hydration.
        if let Some(record) = ready.first()
            && record.role == Role::Coordinator
            && !self.session.ensure_group_hydrated(&record.group_id)?
        {
            return Ok(());
        }
        if ready
            .first()
            .is_some_and(|record| record.role == Role::Coordinator && record.phase == Phase::Grant)
        {
            self.stage_recovery_batch(ready, output).await?;
            return Ok(());
        }
        for mut record in ready {
            if record.role == Role::Recipient {
                let state = self.recipient_recovery_state(&record.group_id)?;
                if state.is_none() {
                    self.session
                        .storage
                        .delete_group_recovery(&record.group_id, record.role, &record.request_id)
                        .map_err(SessionError::from)?;
                    continue;
                }
                if state.is_some_and(|state| Some(state.token) != record.local_state_token) {
                    // Maintenance replaces this stale nonce without discarding
                    // its episode budget; never publish an old-copy grant.
                    continue;
                }
                if record.phase == Phase::Challenge {
                    let GroupRecoveryBody::Challenge { source } = &record.message.body else {
                        return Err(EngineError::Backend(
                            "invalid durable recovery challenge".into(),
                        )
                        .into());
                    };
                    let source = source.clone();
                    output.extend(self.set_device_tag_key_holding(held).await?);
                    if !self.device_tag_key_settled()? {
                        continue;
                    }
                    // The grant's KeyPackage must be in the group's suite,
                    // signed by this device's leaf key there.
                    let ciphersuite = self.session.group_ciphersuite_id(&record.group_id)?;
                    if ciphersuite != DEFAULT_CIPHERSUITE_ID {
                        if !self.secondary_publish_permitted(ciphersuite)? {
                            continue;
                        }
                    } else if self.key_package_announcement_group().is_some() {
                        output.extend(self.announce_fresh_key_package_holding(held).await?);
                        if let Some(pending) = self
                            .session
                            .key_package_lifecycle()?
                            .and_then(|state| state.pending_replacement)
                            && !self.key_package_announced(&pending.key_package_ref)?
                        {
                            continue;
                        }
                    }
                    let mut key_package = self.publish_fresh_key_package_for(ciphersuite).await?;
                    let event_id = self
                        .key_package_maintenance_status_for(ciphersuite)?
                        .and_then(|state| state.authored_event_id)
                        .ok_or_else(|| {
                            EngineError::Backend(
                                "published recovery KeyPackage has no event provenance".into(),
                            )
                        })?;
                    // Direct grants bypass directory decoding, which normally
                    // attaches the event reference required by a NIP-59 Welcome.
                    key_package.source = Some(cgka_traits::KeyPackageSource { event_id });
                    record.message.body = GroupRecoveryBody::Grant {
                        source,
                        key_package,
                        device_signature: Vec::new(),
                    };
                    let signature = self.session.engine.sign_group_recovery(
                        &record.group_id,
                        &record.peer,
                        &record.message,
                    )?;
                    if let GroupRecoveryBody::Grant {
                        device_signature, ..
                    } = &mut record.message.body
                    {
                        *device_signature = signature;
                    }
                    record.phase = Phase::Grant;
                    record.outbound = None;
                    self.session
                        .storage
                        .put_group_recovery(&record)
                        .map_err(SessionError::from)?;
                }
            } else if record.phase == Phase::Publishing {
                if !self.recovery_commit_withdrawn(&record)? {
                    let restored = self.session.drain();
                    if !restored.is_empty() {
                        output.extend(self.publish_session_effects(restored).await?);
                    }
                    let (resumed, _) = self
                        .resume_outbound_fanouts_for_group(Some(&record.group_id))
                        .await?;
                    output.extend(resumed);
                }
                self.reconcile_recovery_commit(&mut record)?;
                self.session
                    .storage
                    .put_group_recovery(&record)
                    .map_err(SessionError::from)?;
                if record.phase != Phase::Challenge {
                    continue;
                }
            }
            if record.role == Role::Coordinator && record.phase == Phase::Challenge {
                let ready = self.refresh_recovery_challenge(&mut record)?;
                self.session
                    .storage
                    .put_group_recovery(&record)
                    .map_err(SessionError::from)?;
                if !ready {
                    continue;
                }
            }
            self.publish_recovery_control(&mut record).await?;
        }
        Ok(())
    }

    fn recovery_group_quarantined(&self, group_id: &GroupId) -> bool {
        matches!(
            self.session.engine.check_group_live(group_id),
            Err(EngineError::UnknownGroup(_))
        )
    }

    fn recipient_recovery_state(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<Option<RecipientState>> {
        match self.session.engine.check_group_live(group_id) {
            Ok(()) => {}
            Err(EngineError::UnknownGroup(_) | EngineError::GroupNotHydrated(_)) => {
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        }
        let group = self
            .session
            .storage
            .get_group(group_id)
            .map_err(SessionError::from)?;
        if !group.unrecoverable
            || group.is_terminal()
            || group.protocol_profile != self.session.new_protocol_profile()
            || !matches!(
                self.session.epoch_state(group_id),
                Some(EpochState::Unrecoverable { .. })
            )
            || self.session.leave_in_progress(group_id)?
            || self.session.disbanding_in_progress(group_id)?
        {
            return Ok(None);
        }
        let context = self.session.engine.group_context(group_id)?;
        let secret = context
            .exporter_secret("marmot/group-event", 32)
            .ok_or_else(|| EngineError::Backend("recovery source exporter unavailable".into()))?;
        let token = Sha256::digest(secret.as_slice()).into();
        let leaf_index = self.session.own_leaf_index(group_id)?;
        let device_key_hash = self.session.engine.own_recovery_key_hash(group_id)?;
        let self_id = self.session.self_id();
        let mut coordinators = self
            .session
            .admin_pubkeys(group_id)?
            .into_iter()
            .map(|key| MemberId::new(key.to_vec()))
            .collect::<Vec<_>>();
        coordinators.sort_by(|left, right| left.as_slice().cmp(right.as_slice()));
        coordinators.dedup();
        // Hash the actual administrator set before appending the own-account
        // fallback, so gaining/losing our admin role is still fresh evidence.
        let candidate_set_hash = candidate_hash(&coordinators);
        if !coordinators.contains(&self_id) {
            coordinators.push(self_id.clone());
        }
        // Another account's admin is tried first; a healthy sibling device can
        // also coordinate through this account's own inbox.
        coordinators.sort_by(|left, right| {
            (left == &self_id)
                .cmp(&(right == &self_id))
                .then_with(|| left.as_slice().cmp(right.as_slice()))
        });
        coordinators.dedup();
        Ok(Some(RecipientState {
            token,
            epoch: group.epoch,
            candidate_set_hash,
            leaf_index,
            device_key_hash,
            coordinators,
        }))
    }

    fn new_recipient_recovery(
        &self,
        group_id: &GroupId,
        previous: Option<&MemberId>,
        now: u64,
    ) -> AccountResult<Option<Record>> {
        let Some(state) = self.recipient_recovery_state(group_id)? else {
            return Ok(None);
        };
        if state.coordinators.is_empty() {
            return Ok(None);
        }
        let next = previous
            .and_then(|peer| {
                state
                    .coordinators
                    .iter()
                    .position(|candidate| candidate == peer)
            })
            .map_or(0, |index| (index + 1) % state.coordinators.len());
        let peer = state.coordinators[next].clone();
        let request_id = rand::random();
        let expires_at = now.saturating_add(REQUEST_LIFETIME_SECS);
        let message = GroupRecoveryMessage {
            group_id: group_id.clone(),
            request_id,
            expires_at,
            body: GroupRecoveryBody::Request {
                device_key_hash: state.device_key_hash,
            },
        };
        Ok(Some(Record {
            group_id: group_id.clone(),
            request_id,
            role: Role::Recipient,
            peer,
            leaf_index: state.leaf_index,
            local_state_token: Some(state.token),
            expires_at,
            retry_at: now,
            attempts: 0,
            phase: Phase::Request,
            total_attempts: 0,
            candidate_set_hash: Some(state.candidate_set_hash),
            native_epoch: Some(state.epoch),
            observed_epoch: None,
            remote_rearmed: false,
            commit_started_at: None,
            message,
            outbound: None,
            commit_id: None,
        }))
    }

    pub(super) async fn ingest_group_recovery(
        &mut self,
        carrier: &TransportMessage,
        authenticated: &AuthenticatedGroupRecovery,
    ) -> AccountResult<bool> {
        if !matches!(&carrier.envelope, TransportEnvelope::Welcome { recipient }
            if recipient == &self.session.self_id())
        {
            return Ok(false);
        }
        let AuthenticatedGroupRecovery { sender, message } = authenticated;
        let now = self.wall_clock.now().0;
        if message.expires_at <= now
            || message.expires_at
                > now.saturating_add(REQUEST_LIFETIME_SECS + KEY_PACKAGE_MAX_FUTURE_SKEW_SECS)
        {
            return Ok(false);
        }
        match self.session.ensure_group_hydrated(&message.group_id) {
            Ok(true) => {}
            Ok(false)
            | Err(SessionError::Engine(
                EngineError::UnknownGroup(_) | EngineError::GroupNotHydrated(_),
            )) => {
                return Ok(false);
            }
            Err(error) => return Err(error.into()),
        }
        match &message.body {
            GroupRecoveryBody::Request { device_key_hash } => {
                self.receive_recovery_request(sender, message, device_key_hash, now)
            }
            GroupRecoveryBody::Challenge { source } => {
                self.receive_recovery_challenge(sender, message, source, now)
            }
            GroupRecoveryBody::Grant { source, .. } => {
                self.receive_recovery_grant(sender, message, source, now)
            }
        }
    }

    fn receive_recovery_request(
        &mut self,
        sender: &MemberId,
        message: &GroupRecoveryMessage,
        device_key_hash: &[u8; 32],
        now: u64,
    ) -> AccountResult<bool> {
        let old = self
            .session
            .storage
            .group_recovery(&message.group_id, Role::Coordinator, &message.request_id)
            .map_err(SessionError::from)?;
        if let Some(old) = old {
            return Ok(old.peer == *sender
                && old.expires_at == message.expires_at
                && matches!(&old.message.body, GroupRecoveryBody::Challenge { source } | GroupRecoveryBody::Grant { source, .. }
                    if source.device_key_hash == *device_key_hash));
        }
        let source = match self.session.engine.group_recovery_source(
            &message.group_id,
            sender,
            device_key_hash,
        ) {
            Ok(source) => source,
            Err(error) if recovery_expected_refusal(&error) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let leaf_index = source.leaf_index;
        let retained = self
            .session
            .storage
            .list_group_recoveries()
            .map_err(SessionError::from)?;
        if retained.iter().any(|record| {
            record.role == Role::Coordinator
                && record.group_id == message.group_id
                && ((record.peer == *sender
                    && record
                        .commit_started_at
                        .is_some_and(|start| start.saturating_add(COMMIT_COOLDOWN_SECS) > now))
                    || (record.leaf_index == leaf_index
                        && record.expires_at > now
                        && record.phase != Phase::Complete))
        }) {
            return Ok(false);
        }
        let mut challenge = message.clone();
        challenge.body = GroupRecoveryBody::Challenge { source };
        let record = Record {
            group_id: message.group_id.clone(),
            request_id: message.request_id,
            role: Role::Coordinator,
            peer: sender.clone(),
            leaf_index,
            local_state_token: None,
            expires_at: message.expires_at,
            retry_at: now,
            attempts: 0,
            phase: Phase::Challenge,
            total_attempts: 0,
            candidate_set_hash: None,
            native_epoch: None,
            observed_epoch: None,
            remote_rearmed: false,
            commit_started_at: None,
            message: challenge,
            outbound: None,
            commit_id: None,
        };
        let prunable: Vec<_> = retained
            .iter()
            .filter(|existing| {
                is_prunable_coordinator_record(
                    existing,
                    now,
                    self.recovery_group_quarantined(&existing.group_id),
                )
            })
            .collect();
        let stored = self.session.storage.with_transaction(|storage| {
            for stale in &prunable {
                storage.delete_group_recovery(&stale.group_id, stale.role, &stale.request_id)?;
            }
            storage.put_group_recovery(&record)
        });
        match stored {
            Ok(()) => Ok(true),
            Err(StorageError::Capacity(_)) => Ok(false),
            Err(error) => Err(SessionError::from(error).into()),
        }
    }

    fn receive_recovery_challenge(
        &mut self,
        sender: &MemberId,
        message: &GroupRecoveryMessage,
        source: &GroupRecoverySource,
        now: u64,
    ) -> AccountResult<bool> {
        let Some(mut record) = self
            .session
            .storage
            .group_recovery(&message.group_id, Role::Recipient, &message.request_id)
            .map_err(SessionError::from)?
        else {
            return Ok(false);
        };
        let Some(state) = self.recipient_recovery_state(&message.group_id)? else {
            return Ok(false);
        };
        if record.peer != *sender
            || record.expires_at != message.expires_at
            || Some(state.token) != record.local_state_token
            || state.device_key_hash != source.device_key_hash
            || record
                .observed_epoch
                .is_some_and(|epoch| source.epoch < epoch)
        {
            return Ok(false);
        }
        // The account inbox can fan out to several healthy devices. The first
        // challenge selects one native MLS signer for this request; only that
        // device may refresh the source after its group advances.
        if matches!(&record.message.body,
            GroupRecoveryBody::Challenge { source: old } | GroupRecoveryBody::Grant { source: old, .. }
                if old.coordinator_key_hash != source.coordinator_key_hash)
        {
            return Ok(false);
        }
        if matches!(&record.message.body,
            GroupRecoveryBody::Challenge { source: old } | GroupRecoveryBody::Grant { source: old, .. } if old == source)
        {
            return Ok(true);
        }
        let newer = record
            .observed_epoch
            .or(record.native_epoch)
            .is_some_and(|epoch| source.epoch > epoch);
        // An authenticated account can invent epochs. Permit one refill, not
        // an unlimited sequence of fresh packages from ever-higher claims.
        let rearm = newer && !record.remote_rearmed;
        if record.phase == Phase::Parked && !rearm {
            return Ok(false);
        }
        if rearm {
            record.total_attempts = 0;
            record.remote_rearmed = true;
        }
        record.observed_epoch = Some(source.epoch);
        record.leaf_index = source.leaf_index;
        record.phase = Phase::Challenge;
        record.message = message.clone();
        record.outbound = None;
        record.retry_at = now;
        record.attempts = 0;
        self.session
            .storage
            .put_group_recovery(&record)
            .map_err(SessionError::from)?;
        Ok(true)
    }

    fn receive_recovery_grant(
        &mut self,
        sender: &MemberId,
        message: &GroupRecoveryMessage,
        source: &GroupRecoverySource,
        now: u64,
    ) -> AccountResult<bool> {
        let Some(mut record) = self
            .session
            .storage
            .group_recovery(&message.group_id, Role::Coordinator, &message.request_id)
            .map_err(SessionError::from)?
        else {
            return Ok(false);
        };
        if record.peer != *sender
            || record.leaf_index != source.leaf_index
            || record.expires_at != message.expires_at
        {
            return Ok(false);
        }
        if matches!(
            record.phase,
            Phase::Grant | Phase::Publishing | Phase::Complete
        ) {
            return Ok(record.message == *message);
        }
        if !matches!(&record.message.body, GroupRecoveryBody::Challenge { source: old } if old == source)
        {
            return Ok(false);
        }
        let GroupRecoveryBody::Grant {
            key_package,
            device_signature,
            ..
        } = &message.body
        else {
            return Ok(false);
        };
        let recovery = GroupMemberRecovery {
            member: sender.clone(),
            source: source.clone(),
            key_package: key_package.clone(),
            request_id: message.request_id,
            expires_at: message.expires_at,
            device_signature: device_signature.clone(),
        };
        match self
            .session
            .engine
            .validate_member_recovery(&message.group_id, &recovery)
        {
            Ok(()) => {}
            Err(error) if recovery_expected_refusal(&error) => return Ok(false),
            Err(error) => return Err(error.into()),
        }
        // KeyPackage ownership and exact live source are checked again by the
        // engine immediately before staging; no inbound packet mutates MLS here.
        record.message = message.clone();
        record.phase = Phase::Grant;
        record.retry_at = now;
        record.attempts = 0;
        self.session
            .storage
            .put_group_recovery(&record)
            .map_err(SessionError::from)?;
        Ok(true)
    }

    async fn publish_recovery_control(&mut self, record: &mut Record) -> AccountResult<()> {
        if record.expires_at <= self.wall_clock.now().0 {
            return Ok(());
        }
        if record.outbound.is_none() {
            let wrapped = self
                .session
                .sealer
                .seal_group_recovery(&record.message, &record.peer)
                .await
                .map_err(EngineError::Peeler)?;
            record.outbound = Some(wrapped);
            self.session
                .storage
                .put_group_recovery(record)
                .map_err(SessionError::from)?;
        }
        let message = record
            .outbound
            .as_ref()
            .expect("outbound recovery artifact is durable");
        let target = self.routing.publish_target(message)?;
        let request = TransportPublishRequest {
            account_id: self.session.self_id(),
            message: message.clone(),
            required_acks: self.routing.required_acks(&target),
            target,
        };
        request.validate_envelope_matches_target()?;
        let report = self.adapter.publish(request).await?;
        if report.met_required_acks()
            && record.role == Role::Recipient
            && record.phase == Phase::Grant
        {
            record.phase = Phase::AwaitWelcome;
            self.session
                .storage
                .put_group_recovery(record)
                .map_err(SessionError::from)?;
        }
        Ok(())
    }

    async fn stage_recovery_batch(
        &mut self,
        mut records: Vec<Record>,
        output: &mut AccountDeviceEffects,
    ) -> AccountResult<()> {
        let now = self.wall_clock.now().0;
        let retained = self
            .session
            .storage
            .list_group_recoveries()
            .map_err(SessionError::from)?;
        // A batch admitted before any Commit reservation may include several
        // leaves of one account. Later arrivals cannot bypass that account's
        // cooldown, while every already-owned continuation remains resumable.
        records.retain(|record| {
            record.commit_started_at.is_some()
                || !retained.iter().any(|old| {
                    old.role == Role::Coordinator
                        && old.group_id == record.group_id
                        && old.peer == record.peer
                        && old.request_id != record.request_id
                        && old
                            .commit_started_at
                            .is_some_and(|start| start.saturating_add(COMMIT_COOLDOWN_SECS) > now)
                })
        });
        if records.is_empty() {
            return Ok(());
        }
        let mut members = Vec::with_capacity(records.len());
        let mut eligible_records = Vec::with_capacity(records.len());
        for record in records {
            let member_recovery = {
                let GroupRecoveryBody::Grant {
                    source,
                    key_package,
                    device_signature,
                } = &record.message.body
                else {
                    return Err(
                        EngineError::Backend("invalid durable recovery grant".into()).into(),
                    );
                };
                if record.expires_at <= now {
                    continue;
                }
                // The retained challenge already has the correct inbox envelope;
                // skip an unroutable carrier rather than poisoning sibling peers.
                if let Some(carrier) = &record.outbound
                    && self.routing.publish_target(carrier).is_err()
                {
                    continue;
                }
                GroupMemberRecovery {
                    member: record.peer.clone(),
                    source: source.clone(),
                    key_package: key_package.clone(),
                    request_id: record.request_id,
                    expires_at: record.expires_at,
                    device_signature: device_signature.clone(),
                }
            };
            members.push(member_recovery);
            eligible_records.push(record);
        }
        let mut records = eligible_records;
        let Some(first) = records.first() else {
            return Ok(());
        };
        let group_id = first.group_id.clone();
        let staged = self
            .session
            .send(SendIntent::RecoverMembers { group_id, members })
            .await;
        let effects = match staged {
            Ok(effects) => effects,
            Err(error) if recovery_expected_refusal(error.as_engine_error()) => {
                for record in &mut records {
                    self.refresh_recovery_challenge(record)?;
                    self.session
                        .storage
                        .put_group_recovery(record)
                        .map_err(SessionError::from)?;
                }
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        let Some((commit_id, pending)) = effects.publish.iter().find_map(|work| match work {
            PublishWork::GroupEvolution { msg, pending, .. } => Some((msg.id.clone(), *pending)),
            _ => None,
        }) else {
            return Err(
                EngineError::Backend("recovery did not stage a group evolution".into()).into(),
            );
        };
        for record in &mut records {
            record.commit_started_at.get_or_insert(now);
            record.commit_id = Some(commit_id.clone());
            record.phase = Phase::Publishing;
        }
        let saved = self.session.storage.with_transaction(|storage| {
            for record in &records {
                storage.put_group_recovery(record)?;
            }
            Ok::<_, StorageError>(())
        });
        if let Err(error) = saved {
            // No transport call has occurred. Roll back the staged MLS change.
            let rollback = self.session.publish_failed(pending).await?;
            output.extend(self.publish_session_effects(rollback).await?);
            return Err(SessionError::from(error).into());
        }
        output.extend(self.publish_session_effects(effects).await?);
        for record in &mut records {
            self.reconcile_recovery_commit(record)?;
            self.session
                .storage
                .put_group_recovery(record)
                .map_err(SessionError::from)?;
        }
        Ok(())
    }

    fn recovery_commit_withdrawn(&self, record: &Record) -> AccountResult<bool> {
        let Some(commit_id) = &record.commit_id else {
            return Ok(false);
        };
        match self.session.storage.get_message(commit_id) {
            Ok(message) => Ok(matches!(
                message.state,
                MessageState::ConvergenceDeferred | MessageState::EpochInvalidated
            )),
            Err(StorageError::NotFound) => Ok(false),
            Err(error) => Err(SessionError::from(error).into()),
        }
    }

    fn reconcile_recovery_commit(&mut self, record: &mut Record) -> AccountResult<()> {
        let Some(commit_id) = &record.commit_id else {
            return Err(EngineError::Backend("recovery publication has no commit".into()).into());
        };
        if self.recovery_commit_withdrawn(record)? {
            return self.refresh_recovery_challenge(record).map(|_| ());
        }
        let fanout = self
            .session
            .storage
            .outbound_fanout(commit_id)
            .map_err(SessionError::from)?;
        match fanout.as_ref().map(OutboundFanout::mls_state) {
            Some(FanoutMlsState::Pending(_)) => return Ok(()),
            Some(FanoutMlsState::Confirmed) => {
                record.phase = Phase::Complete;
                return Ok(());
            }
            Some(FanoutMlsState::RolledBack) => {
                return self.refresh_recovery_challenge(record).map(|_| ());
            }
            _ => {}
        }
        match self.session.storage.get_message(commit_id) {
            Ok(message) if message.state == MessageState::Processed => {
                record.phase = Phase::Complete;
                Ok(())
            }
            Ok(_) | Err(StorageError::NotFound) => {
                self.refresh_recovery_challenge(record).map(|_| ())
            }
            Err(error) => Err(SessionError::from(error).into()),
        }
    }

    fn refresh_recovery_challenge(&mut self, record: &mut Record) -> AccountResult<bool> {
        if record.expires_at <= self.wall_clock.now().0 {
            record.phase = Phase::Complete;
            record.commit_id = None;
            return Ok(false);
        }
        let old = match &record.message.body {
            GroupRecoveryBody::Challenge { source } | GroupRecoveryBody::Grant { source, .. } => {
                source
            }
            GroupRecoveryBody::Request { .. } => {
                return Err(
                    EngineError::Backend("coordinator has no recovery challenge".into()).into(),
                );
            }
        };
        let source = match self.session.engine.group_recovery_source(
            &record.group_id,
            &record.peer,
            &old.device_key_hash,
        ) {
            Ok(source) => source,
            Err(EngineError::GroupRecoveryUnsettled { .. }) => return Ok(false),
            Err(error) if recovery_expected_refusal(&error) => {
                record.phase = Phase::Complete;
                record.commit_id = None;
                return Ok(false);
            }
            Err(error) => return Err(error.into()),
        };
        if record.phase == Phase::Challenge && *old == source {
            return Ok(true);
        }
        record.leaf_index = source.leaf_index;
        record.message.body = GroupRecoveryBody::Challenge { source };
        record.phase = Phase::Challenge;
        record.commit_id = None;
        record.outbound = None;
        record.retry_at = record.retry_at.max(self.wall_clock.now().0);
        record.attempts = 0;
        Ok(true)
    }
}

fn candidate_hash(candidates: &[MemberId]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for candidate in candidates {
        hash.update((candidate.as_slice().len() as u64).to_be_bytes());
        hash.update(candidate.as_slice());
    }
    hash.finalize().into()
}

fn is_prunable_coordinator_record(record: &Record, now: u64, quarantined: bool) -> bool {
    record.role == Role::Coordinator
        && record.phase != Phase::Publishing
        && !quarantined
        && record.expires_at.max(
            record
                .commit_started_at
                .map_or(0, |start| start.saturating_add(COMMIT_COOLDOWN_SECS)),
        ) <= now
}

fn recovery_expected_refusal(error: &EngineError) -> bool {
    matches!(
        error,
        EngineError::UnknownGroup(_)
            | EngineError::GroupNotHydrated(_)
            | EngineError::NotAMember { .. }
            | EngineError::NotGroupAdmin { .. }
            | EngineError::UnknownMember { .. }
            | EngineError::GroupUnrecoverableRepairRequired { .. }
            | EngineError::GroupRecoveryUnsettled { .. }
            | EngineError::GroupRecoverySourceMismatch { .. }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedEntropy(u64);

    impl cgka_traits::EntropySource for FixedEntropy {
        fn fill_bytes(&self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                chunk.copy_from_slice(&self.0.to_le_bytes()[..chunk.len()]);
            }
        }
    }

    #[test]
    fn recovery_retry_schedule_jitters_each_tier_by_25_percent() {
        let expected_bounds = [
            (1, 3, 7),
            (2, 11, 19),
            (3, 22, 38),
            (4, 45, 75),
            (5, 90, 150),
            (9, 90, 150),
        ];
        for (attempts, min, max) in expected_bounds {
            assert_eq!(
                jittered_recovery_retry_secs(&FixedEntropy(0), attempts),
                min,
                "min bound mismatch for attempt {attempts}"
            );
            assert_eq!(
                jittered_recovery_retry_secs(&FixedEntropy(max - min), attempts),
                max,
                "max bound mismatch for attempt {attempts}"
            );
        }
    }
}
