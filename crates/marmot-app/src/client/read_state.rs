//! A: the account's published read state (mdk#3273).
//!
//! At each quiescent point the account worker publishes an immutable,
//! versioned copy of the answers that moved host reads give, behind a
//! `watch` of `Arc`s. Each answer is computed by today's read code on the
//! writer at the moment of publishing, so a read that answers from one
//! version never mixes two states. The account reads answer from it (PR 3):
//! a host takes the worker's lane as before, then reads one version through
//! its [`ReadStateReader`] instead of queueing on the worker.
//!
//! Cost: a publish reads only what is marked (mdk#3805). With nothing
//! marked, no moved memory input, no group-mirror change, both clocks inside
//! the published window and every kept answer settled, it reads nothing. A
//! mark on groups (or a recheck) checks every entry against its validity in
//! memory and keeps the account answers; any other mark is a full build.
//! A full build rebuilds the account answers, except the owned
//! KeyPackages, whose read re-checks every stored bundle's signatures. That
//! list, and each group entry, is reused only while its validity holds: a
//! typed value the build returns with the answers, recording what they were
//! read at and how long they hold (`KeyPackagesValidity`, `EntryValidity`).
//! The list is keyed on its own write count, which only its inputs move, so a
//! send keeps it. The account's recovery answer (R9, mdk#3273 PR 8) is reused
//! too: its read while the recovery-notice write count, the routing version
//! and the runner's survey hold, and the status built from it while every
//! group it asked a fact of holds its change stamp ([`RecoveryAnswer`]).
//! Each group's recovery status is part of its entry, rebuilt when the
//! group's notices in the account's read change as well as when its
//! generation moves.
//! Reuse checks that value alone, so every input of a reused answer must be
//! either a write those counts see or a field of its validity. App components
//! are reused while the group's hydrated generation holds. A publish whose
//! answers all equal the published ones keeps the current version, rebuilt
//! group entries included: a rebuild that finds its answers unchanged keeps
//! the published entry. Writes are counted across every connection this
//! process has open on the account database; another process's writes are
//! not, and the root runtime lease keeps other runtimes off the database
//! while this one runs.
//!
//! Each version carries `valid_until`, the earliest time an answer in it can
//! change with no write. The worker publishes when it passes
//! ([`AppClient::read_state_deadline`]); a deadline that passes inside a long
//! unit is published at that unit's next quiescent point, as a write in it
//! would be.
//!
//! Left out: profiles, which a read attaches at read time, and secrets.
//! Errors are kept as `Arc<AppError>`: `AppError` is not `Clone`. A read
//! serves an exact copy of a failure it can rebuild ([`reissue`]); any other
//! published failure is answered by the worker, as before.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use cgka_traits::app_components::AppComponentId;
use cgka_traits::engine::KeyPackage;
use cgka_traits::error::EngineError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::storage::{
    CommittedMembers, CommittedRosterStorage, LeaveRequest, LeaveRequestStorage, RosterRevision,
};
use cgka_traits::types::{GroupId, MemberId};
use cgka_traits::{
    GroupMaintenanceStatus, KeyPackageLifecycleState, PeriodicMaintenancePolicy, StorageError,
    Timestamp,
};
use marmot_session::{ChangeStamp, GroupChangeGeneration, GroupMaintenanceRows, WallClockWindow};
use storage_sqlite::{SelfMembership, StoredGroupStanding, StoredReInitSuccessorWait};
use tokio::sync::watch;

use super::AppClient;
use super::history_recovery::history_notices::reuse::{RecoveryAnswer, RecoveryInputs};
use super::history_recovery::history_notices::{
    Fact, GroupFacts, GroupNotices, LiveFacts, RecoveryRead,
};
use super::invite_recovery::InvitationRows;
use crate::group_mirror::MirrorChanges;
use crate::groups::AppGroupRosterSession;
use crate::{
    AccountRecoveryStatus, AppError, AppGroupMemberIds, AppGroupMemberRecord, AppGroupMlsState,
    AppGroupRecord, AppPreparedGroupImageUpload, AppPreparedGroupImageUploadState,
    AppQuarantinedGroup, BackupRestoreStatus, BackupRestoreWatch, ChatHistoryImport,
    GroupCommitDelivery, GroupRecoveryStatus, HistoryNotice, PeerPqKeyAlert,
};

const TRACE_TARGET: &str = "marmot_app::read_state";

/// An answer as A holds it.
pub(crate) type ReadAnswer<T> = Result<T, Arc<AppError>>;

/// The in-flight prepared group image uploads, shared with the worker's media
/// context; their statuses read `Uploading`.
pub(crate) type UploadsInFlight = Arc<Mutex<HashSet<String>>>;

/// One published version of A.
#[derive(Debug)]
pub(crate) struct ReadState {
    /// Moves with every published change; never reused.
    pub(crate) version: u64,
    /// The earliest time an answer in this version can change with no
    /// write: a commit-delivery deadline (on the account's wall clock) or an
    /// owned KeyPackage's lifetime bound (on the system clock OpenMLS checks
    /// lifetimes against). The account's wall clock is that system clock
    /// except where a test injects one. The worker publishes when it passes.
    pub(crate) valid_until: Option<Timestamp>,
    pub(crate) account: Arc<AccountAnswers>,
    /// One entry per group in the account's group mirror.
    pub(crate) groups: Arc<HashMap<GroupId, Arc<GroupAnswers>>>,
    /// Authenticated `predecessor -> terminal head` lineage map from stitched app
    /// continuity so published snapshots resolve legacy group ids in memory.
    pub(crate) reinit_lineage_heads: Arc<HashMap<GroupId, GroupId>>,
}

/// The worker's answer to a hydration request (mdk#3273 PR 4): the version
/// it published after it hydrated the named groups, and the first failure a
/// hydration returned, which the reads that return that failure today hand
/// back.
#[derive(Debug)]
pub(crate) struct HydrationAck {
    pub(crate) state: Arc<ReadState>,
    pub(crate) failure: Option<AppError>,
}

impl HydrationAck {
    /// The acknowledging version, checked as [`ReadStateReader::version`]
    /// checks the version it takes: storage closed is checked now that the
    /// acknowledgement has arrived, before any of its answers is read.
    pub(crate) fn version(&self, storage_closed: &AtomicBool) -> Result<Arc<ReadState>, AppError> {
        if storage_closed.load(Ordering::Acquire) {
            return Err(storage_closed_error());
        }
        Ok(Arc::clone(&self.state))
    }
}

/// The per-account answers.
#[derive(Clone, Debug)]
pub(crate) struct AccountAnswers {
    pub(crate) quarantined_groups: Vec<AppQuarantinedGroup>,
    pub(crate) key_package_maintenance_status: ReadAnswer<Option<KeyPackageLifecycleState>>,
    pub(crate) durably_owned_key_packages: ReadAnswer<Vec<KeyPackage>>,
    pub(crate) periodic_maintenance_policy: ReadAnswer<PeriodicMaintenancePolicy>,
    pub(crate) maintenance_paused: bool,
    pub(crate) backup_restore_status: BackupRestoreStatus,
    /// A receiver of the client's backup-restore progress channel, which
    /// `WatchBackupRestore` hands out a copy of.
    pub(crate) backup_restore_updates: watch::Receiver<BackupRestoreStatus>,
    /// With the in-flight upload overlay applied: the worker's set as it
    /// stood at the publish, which only the worker changes.
    pub(crate) prepared_group_images: ReadAnswer<Vec<AppPreparedGroupImageUpload>>,
    /// The listed uploads whose record the worker's status read fails to read
    /// (a column only it decodes holds another type), from the list's own
    /// statement: their status goes to the worker. Empty when the list failed.
    pub(crate) prepared_group_image_records_unread: HashSet<String>,
    pub(crate) device_link_activity: Option<Vec<crate::DeviceLinkAttempt>>,
    pub(crate) started_fresh: ReadAnswer<bool>,
    pub(crate) chat_history_imports: ReadAnswer<Vec<ChatHistoryImport>>,
    /// `Ok(None)` while the trusted device group is still unhydrated, so
    /// `ReadStatePublisher::unsettled_account` stays true until hydration
    /// finishes and host reads fall back to the hydrating worker command.
    pub(crate) pending_post_link_sender_work: ReadAnswer<Option<bool>>,
    /// The peer key alerts the user has not dismissed (mdk#4819).
    pub(crate) peer_pq_key_alerts: ReadAnswer<Vec<PeerPqKeyAlert>>,
    /// The account's recovery status, whose notices `HistoryNotices` lists
    /// (mdk#3273 PR 8). Shared with the publisher's kept answer.
    pub(crate) recovery_status: ReadAnswer<Arc<AccountRecoveryStatus>>,
}

impl AccountAnswers {
    /// Whether every read behind these answers succeeded: a failed one can
    /// clear with no write, so it is read again at every publish.
    fn settled(&self) -> bool {
        let Self {
            quarantined_groups: _,
            key_package_maintenance_status,
            durably_owned_key_packages,
            periodic_maintenance_policy,
            maintenance_paused: _,
            backup_restore_status: _,
            backup_restore_updates: _,
            prepared_group_images,
            prepared_group_image_records_unread: _,
            device_link_activity: _,
            started_fresh,
            chat_history_imports,
            pending_post_link_sender_work,
            peer_pq_key_alerts,
            recovery_status,
        } = self;
        key_package_maintenance_status.is_ok()
            && durably_owned_key_packages.is_ok()
            && periodic_maintenance_policy.is_ok()
            && prepared_group_images.is_ok()
            && started_fresh.is_ok()
            && chat_history_imports.is_ok()
            && pending_post_link_sender_work
                .as_ref()
                .is_ok_and(Option::is_some)
            && peer_pq_key_alerts.is_ok()
            && recovery_status.is_ok()
    }

    /// Whether every answer equals `other`'s, failures compared by their
    /// debug form as the oracle compares them.
    fn same_as(&self, other: &Self) -> bool {
        let Self {
            quarantined_groups,
            key_package_maintenance_status,
            durably_owned_key_packages,
            periodic_maintenance_policy,
            maintenance_paused,
            backup_restore_status,
            backup_restore_updates,
            prepared_group_images,
            prepared_group_image_records_unread,
            device_link_activity,
            started_fresh,
            chat_history_imports,
            pending_post_link_sender_work,
            peer_pq_key_alerts,
            recovery_status,
        } = self;
        *quarantined_groups == other.quarantined_groups
            && same_answer(
                key_package_maintenance_status,
                &other.key_package_maintenance_status,
            )
            && same_answer_by(
                durably_owned_key_packages,
                &other.durably_owned_key_packages,
                |ours, theirs| {
                    // `KeyPackage` equality leaves out the transport source.
                    ours == theirs
                        && ours
                            .iter()
                            .zip(theirs)
                            .all(|(ours, theirs)| ours.source == theirs.source)
                },
            )
            && same_answer(
                periodic_maintenance_policy,
                &other.periodic_maintenance_policy,
            )
            && *maintenance_paused == other.maintenance_paused
            && *backup_restore_status == other.backup_restore_status
            && backup_restore_updates.same_channel(&other.backup_restore_updates)
            && same_answer(prepared_group_images, &other.prepared_group_images)
            && *prepared_group_image_records_unread == other.prepared_group_image_records_unread
            && *device_link_activity == other.device_link_activity
            && same_answer(started_fresh, &other.started_fresh)
            && same_answer(chat_history_imports, &other.chat_history_imports)
            && same_answer(
                pending_post_link_sender_work,
                &other.pending_post_link_sender_work,
            )
            && same_answer(peer_pq_key_alerts, &other.peer_pq_key_alerts)
            && same_recovery_status(recovery_status, &other.recovery_status)
    }
}

fn same_recovery_status(
    ours: &ReadAnswer<Arc<AccountRecoveryStatus>>,
    theirs: &ReadAnswer<Arc<AccountRecoveryStatus>>,
) -> bool {
    same_answer_by(ours, theirs, |a, b| Arc::ptr_eq(a, b) || a == b)
}

fn same_answer<T: PartialEq>(ours: &ReadAnswer<T>, theirs: &ReadAnswer<T>) -> bool {
    same_answer_by(ours, theirs, PartialEq::eq)
}

/// Whether two answers are the same: two successes `equal`, or two failures
/// with the same debug form.
fn same_answer_by<T>(
    ours: &ReadAnswer<T>,
    theirs: &ReadAnswer<T>,
    equal: impl FnOnce(&T, &T) -> bool,
) -> bool {
    match (ours, theirs) {
        (Ok(ours), Ok(theirs)) => equal(ours, theirs),
        (Err(ours), Err(theirs)) => format!("{ours:?}") == format!("{theirs:?}"),
        _ => false,
    }
}

/// The answers for one group in the mirror.
#[cfg_attr(test, derive(Clone))]
#[derive(Debug)]
pub(crate) struct GroupAnswers {
    /// The group's mirror record.
    pub(crate) record: AppGroupRecord,
    /// Whether the host may see the group: false for a device group.
    pub(crate) host_may_see: bool,
    /// Whether the engine has seeded the group without hydrating it yet: a
    /// read that hydrates on demand asks the worker to hydrate it first.
    pub(crate) awaits_hydration: bool,
    /// Whether the engine serves the group's gated reads: it is neither
    /// quarantined nor awaiting hydration. Its committed roster is trusted
    /// only while this holds (mdk#3273 PR 6).
    pub(crate) serves_reads: bool,
    /// The group's committed roster revision, `None` when it has none
    /// (mdk#3273 PR 6). A read of the roster tables matches the group only
    /// at this revision ([`ReadState::trusted_rosters`]).
    pub(crate) roster_revision: ReadAnswer<Option<RosterRevision>>,
    /// Member accounts and their device counts, without profiles.
    pub(crate) members: ReadAnswer<Vec<(MemberId, u32)>>,
    /// The saved row's standing, `None` when the group has no saved row:
    /// the roster overlays its self membership on the mirror record, and
    /// co-members judge the group by it alone.
    pub(crate) standing: ReadAnswer<Option<StoredGroupStanding>>,
    pub(crate) mls_state: ReadAnswer<AppGroupMlsState>,
    pub(crate) commit_delivery: ReadAnswer<Option<GroupCommitDelivery>>,
    pub(crate) maintenance_status: ReadAnswer<GroupMaintenanceStatus>,
    /// Every app-owned component the group holds, in id order.
    pub(crate) app_components: ReadAnswer<Vec<(AppComponentId, Vec<u8>)>>,
    /// `GroupRecoveryStatus`, from the publish's recovery read (mdk#3273
    /// PR 8).
    pub(crate) recovery_status: ReadAnswer<GroupRecoveryStatus>,
    /// The group's durable leave request, `None` when none is outstanding.
    /// The roster stamps it on the mirror record, as `MarmotApp::group` does.
    pub(crate) leave_request: ReadAnswer<Option<LeaveRequest>>,
    /// The group's wait for its `ReInit` successor, from its engine record:
    /// `None` unless it was reinitialized and no successor is recorded. The
    /// roster stamps it on the mirror record, as `MarmotApp::group` does.
    pub(crate) reinit_successor_wait: ReadAnswer<Option<StoredReInitSuccessorWait>>,
}

impl GroupAnswers {
    /// Whether every answer equals `other`'s, failures compared by their
    /// debug form as the oracle compares them: a rebuilt entry that is the
    /// same keeps the published one, and the version (mdk#3273 PR 3).
    fn same_as(&self, other: &Self) -> bool {
        let Self {
            record,
            host_may_see,
            awaits_hydration,
            serves_reads,
            roster_revision,
            members,
            standing,
            mls_state,
            commit_delivery,
            maintenance_status,
            app_components,
            recovery_status,
            leave_request,
            reinit_successor_wait,
        } = self;
        *record == other.record
            && *host_may_see == other.host_may_see
            && *awaits_hydration == other.awaits_hydration
            && *serves_reads == other.serves_reads
            && same_answer(roster_revision, &other.roster_revision)
            && same_answer(members, &other.members)
            && same_answer(standing, &other.standing)
            && same_answer(mls_state, &other.mls_state)
            && same_answer(commit_delivery, &other.commit_delivery)
            && same_answer(maintenance_status, &other.maintenance_status)
            && same_answer(app_components, &other.app_components)
            && same_answer(recovery_status, &other.recovery_status)
            && same_answer(leave_request, &other.leave_request)
            && same_answer(reinit_successor_wait, &other.reinit_successor_wait)
    }
}

/// Whether `group` counts toward co-members, by its saved row alone: the
/// local account is a member and no invite awaits its confirmation, as
/// [`crate::runtime::group_contributes_co_members`] judges a saved row
/// (mdk#3273 PR 4). A group with no saved row counts nobody. The saved row
/// keeps no `unrecoverable` mark, so that term of the judgement never
/// excludes a saved row, and there is nothing here to read for it. No fact
/// of the mirror decides, so a crash after a failed save cannot take an
/// answer back.
fn counts_toward_co_members(group: &GroupAnswers) -> ReadAnswer<bool> {
    Ok(group
        .standing
        .as_ref()
        .map_err(Arc::clone)?
        .is_some_and(|standing| {
            !standing.pending_confirmation
                && matches!(standing.self_membership, SelfMembership::Member)
        }))
}

fn unknown_group(group_id: &GroupId) -> Arc<AppError> {
    Arc::new(AppError::UnknownGroup(hex::encode(group_id.as_slice())))
}

fn with_profiles(
    members: &[(MemberId, u32)],
    profiles: &HashMap<String, String>,
) -> Vec<AppGroupMemberRecord> {
    members
        .iter()
        .map(|(member_id, device_count)| {
            let member_id_hex = hex::encode(member_id.as_slice());
            let account = profiles.get(&member_id_hex).cloned();
            AppGroupMemberRecord {
                member_id_hex,
                local: account.is_some(),
                account,
                device_count: *device_count,
            }
        })
        .collect()
}

/// The answers the moved reads give, from this version alone.
impl ReadState {
    fn resolve_group_id<'a>(&'a self, group_id: &'a GroupId) -> &'a GroupId {
        self.reinit_lineage_heads
            .get(group_id)
            .filter(|head| self.groups.contains_key(head))
            .unwrap_or(group_id)
    }

    pub(crate) fn contains_group(&self, group_id: &GroupId) -> bool {
        self.groups.contains_key(self.resolve_group_id(group_id))
    }

    fn group(&self, group_id: &GroupId) -> ReadAnswer<&GroupAnswers> {
        let resolved = self.resolve_group_id(group_id);
        self.groups
            .get(resolved)
            .map(Arc::as_ref)
            .ok_or_else(|| unknown_group(resolved))
    }

    /// `Members`: `profiles` is loaded at read time, before anything else.
    pub(crate) fn members(
        &self,
        group_id: &GroupId,
        profiles: &HashMap<String, String>,
    ) -> ReadAnswer<Vec<AppGroupMemberRecord>> {
        let members = self.group(group_id)?.members.as_ref().map_err(Arc::clone)?;
        Ok(with_profiles(members, profiles))
    }

    /// `MemberIdsPage`.
    pub(crate) fn member_ids_page(
        &self,
        group_ids: &[GroupId],
    ) -> ReadAnswer<Vec<AppGroupMemberIds>> {
        group_ids
            .iter()
            .map(|group_id| {
                let resolved = self.resolve_group_id(group_id);
                let group = self.group(resolved)?;
                let members = group.members.as_ref().map_err(Arc::clone)?;
                Ok(AppGroupMemberIds {
                    group_id_hex: hex::encode(resolved.as_slice()),
                    member_ids_hex: members
                        .iter()
                        .map(|(member_id, _)| hex::encode(member_id.as_slice()))
                        .collect(),
                    admin_ids_hex: group.record.admin_policy.admins.clone(),
                })
            })
            .collect()
    }

    /// `GroupRoster`: `profiles` runs once the group is known, as today.
    pub(crate) fn group_roster(
        &self,
        group_id: &GroupId,
        now_secs: u64,
        profiles: impl FnOnce() -> Result<HashMap<String, String>, AppError>,
    ) -> ReadAnswer<AppGroupRosterSession> {
        let group = self.group(group_id)?;
        let profiles = profiles().map_err(Arc::new)?;
        let members = with_profiles(group.members.as_ref().map_err(Arc::clone)?, &profiles);
        let mut group_record = group.record.clone();
        if let Some(standing) = group.standing.as_ref().map_err(Arc::clone)? {
            group_record.self_membership = standing.self_membership;
        }
        let leave_request = group.leave_request.as_ref().map_err(Arc::clone)?;
        group_record.stamp_leave_request(leave_request.as_ref());
        let wait = group.reinit_successor_wait.as_ref().map_err(Arc::clone)?;
        group_record.stamp_reinit_successor_wait(wait.as_ref(), now_secs);
        let mls_state = group.mls_state.clone()?;
        Ok(AppGroupRosterSession {
            group_record,
            members,
            mls_state,
        })
    }

    /// `GroupMlsState`.
    pub(crate) fn group_mls_state(&self, group_id: &GroupId) -> ReadAnswer<AppGroupMlsState> {
        self.group(group_id)?.mls_state.clone()
    }

    /// `GroupAppComponent`.
    pub(crate) fn group_app_component(
        &self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> ReadAnswer<Option<Vec<u8>>> {
        super::validate_app_component(component_id, &[]).map_err(Arc::new)?;
        let components = self
            .group(group_id)?
            .app_components
            .as_ref()
            .map_err(Arc::clone)?;
        Ok(components
            .iter()
            .find(|(id, _)| *id == component_id)
            .map(|(_, data)| data.clone()))
    }

    /// `GroupCommitDelivery`.
    pub(crate) fn group_commit_delivery(
        &self,
        group_id: &GroupId,
    ) -> ReadAnswer<Option<GroupCommitDelivery>> {
        self.group(group_id)?.commit_delivery.clone()
    }

    /// `MaintenanceStatus`.
    pub(crate) fn maintenance_status(
        &self,
        group_id: &GroupId,
    ) -> ReadAnswer<GroupMaintenanceStatus> {
        self.group(group_id)?.maintenance_status.clone()
    }

    /// Whether the host may see a group in the mirror; `None` outside it,
    /// where every group read already answers `UnknownGroup`.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn host_may_see(&self, group_id: &GroupId) -> Option<bool> {
        self.groups
            .get(self.resolve_group_id(group_id))
            .map(|group| group.host_may_see)
    }

    /// The groups of `group_ids`, in order, that this version shows seeded
    /// but not hydrated: a read that hydrates on demand today sends them to
    /// the worker first. A group outside the mirror awaits nothing; every
    /// read answers it `UnknownGroup`.
    pub(crate) fn awaiting_hydration(&self, group_ids: &[GroupId]) -> Vec<GroupId> {
        let mut seen = HashSet::with_capacity(group_ids.len());
        let mut awaiting = Vec::new();
        for group_id in group_ids {
            let resolved = self.resolve_group_id(group_id);
            if seen.insert(resolved)
                && self
                    .groups
                    .get(resolved)
                    .is_some_and(|group| group.awaits_hydration)
            {
                awaiting.push(resolved.clone());
            }
        }
        awaiting
    }

    /// Whether this version holds every group in `group_ids` or lists it
    /// quarantined. Every stored group is in the mirror, so a group whose
    /// chat-list row has committed is held by the first version published
    /// after it (mdk#3273 PR 4; the oracle checks it at every publish).
    pub(crate) fn holds(&self, group_ids: &[GroupId]) -> bool {
        group_ids.iter().all(|group_id| {
            if self.contains_group(group_id) {
                return true;
            }
            let quarantined = |id: &GroupId| {
                let hex = hex::encode(id.as_slice());
                self.account
                    .quarantined_groups
                    .iter()
                    .any(|group| group.group_id_hex == hex)
            };
            !self.account.quarantined_groups.is_empty()
                && (quarantined(group_id)
                    || self
                        .reinit_lineage_heads
                        .get(group_id)
                        .is_some_and(quarantined))
        })
    }

    /// The groups [`Self::co_members`] reads, in id order: those whose saved
    /// row [`counts_toward_co_members`]. A read hydrates the ones awaiting
    /// hydration first, as each member read hydrated its group.
    pub(crate) fn co_member_groups(&self) -> Vec<GroupId> {
        let mut groups = self
            .groups
            .iter()
            .filter(|(_, group)| matches!(counts_toward_co_members(group), Ok(true)))
            .map(|(group_id, _)| group_id.clone())
            .collect::<Vec<_>>();
        groups.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
        groups
    }

    /// `GroupCoMembers`: every other account that shares with
    /// `local_account_id_hex` one of [`Self::co_member_groups`], from
    /// this version alone (mdk#3273 PR 4). A group this version doesn't hold
    /// yet counts from the version that does. A failed read of a saved row
    /// fails the read, as it failed the saved group listing; otherwise the
    /// first group in id order whose members failed gives the failure.
    pub(crate) fn co_members(&self, local_account_id_hex: &str) -> ReadAnswer<Vec<String>> {
        for group in self.groups.values() {
            group.standing.as_ref().map_err(Arc::clone)?;
        }
        let mut co_members = BTreeSet::new();
        for group_id in self.co_member_groups() {
            let members = self
                .group(&group_id)?
                .members
                .as_ref()
                .map_err(Arc::clone)?;
            for (member_id, _) in members {
                let member_id_hex = hex::encode(member_id.as_slice());
                if member_id_hex != local_account_id_hex {
                    co_members.insert(member_id_hex);
                }
            }
        }
        Ok(co_members.into_iter().collect())
    }

    /// The committed rosters this version trusts (mdk#3273 PR 6), in group
    /// id order: each group it holds that the engine serves (neither
    /// quarantined nor awaiting hydration) and the host may see, at the
    /// committed roster revision it recorded. A group with no roster, or
    /// whose revision read failed, is not trusted.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "people search (mdk#2983 slice 6) reads it; only tests do so far"
        )
    )]
    pub(crate) fn trusted_rosters(&self) -> Vec<(GroupId, RosterRevision)> {
        let mut trusted: Vec<(GroupId, RosterRevision)> = self
            .groups
            .iter()
            .filter(|(_, group)| group.serves_reads && group.host_may_see)
            .filter_map(|(group_id, group)| {
                let revision = (*group.roster_revision.as_ref().ok()?)?;
                Some((group_id.clone(), revision))
            })
            .collect();
        trusted.sort_by(|(left, _), (right, _)| left.as_slice().cmp(right.as_slice()));
        trusted
    }

    /// The members of each roster this version trusts, read from `storage`
    /// at the revisions it recorded alone (mdk#3273 PR 6): a roster written
    /// since, which no version has published yet, never matches.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "people search (mdk#2983 slice 6) reads it; only tests do so far"
        )
    )]
    pub(crate) fn trusted_roster_members(
        &self,
        storage: &storage_sqlite::SqliteAppStorage,
    ) -> Result<Vec<(GroupId, CommittedMembers)>, AppError> {
        Ok(storage.trusted_roster_members(&self.trusted_rosters())?)
    }
}

/// The account reads that answer from A (mdk#3273 PR 3), from this version
/// alone.
impl ReadState {
    /// `QuarantinedGroups`.
    pub(crate) fn quarantined_groups(&self) -> Vec<AppQuarantinedGroup> {
        self.account.quarantined_groups.clone()
    }

    /// `KeyPackageMaintenanceStatus`.
    pub(crate) fn key_package_maintenance_status(
        &self,
    ) -> ReadAnswer<Option<KeyPackageLifecycleState>> {
        self.account.key_package_maintenance_status.clone()
    }

    /// `DurablyOwnedKeyPackages`.
    pub(crate) fn durably_owned_key_packages(&self) -> ReadAnswer<Vec<KeyPackage>> {
        self.account.durably_owned_key_packages.clone()
    }

    /// `PeriodicMaintenancePolicy`.
    pub(crate) fn periodic_maintenance_policy(&self) -> ReadAnswer<PeriodicMaintenancePolicy> {
        self.account.periodic_maintenance_policy.clone()
    }

    /// `BackupRestoreStatus`.
    pub(crate) fn backup_restore_status(&self) -> BackupRestoreStatus {
        self.account.backup_restore_status.clone()
    }

    /// `WatchBackupRestore`: a watch of the client's progress channel that
    /// has seen the status published here, even before the channel
    /// announces it. A change sent since then is still news to it.
    pub(crate) fn watch_backup_restore(&self) -> BackupRestoreWatch {
        BackupRestoreWatch {
            receiver: self.account.backup_restore_updates.clone(),
            seen: self.account.backup_restore_status.clone(),
        }
    }
}

/// The prepared group image reads (R1) and the account's device-group
/// history reads (R2), from this version alone (mdk#3273 PR 5).
impl ReadState {
    /// `PreparedGroupImages`, with the in-flight overlay applied.
    pub(crate) fn prepared_group_images(&self) -> ReadAnswer<Vec<AppPreparedGroupImageUpload>> {
        self.account.prepared_group_images.clone()
    }

    /// `PreparedGroupImageStatus`: the listed upload's status, or today's
    /// not-found failure for an id the list does not hold. Both storage
    /// reads decode the same status columns, so where both succeed they
    /// agree. `None` while the list failed, or for an upload whose record
    /// the worker's read fails on a column the list does not decode: this
    /// version then holds no answer for it, which the worker's read of that
    /// one row gives, since another row's failure does not fail it.
    pub(crate) fn prepared_group_image_status(
        &self,
        upload_id: &str,
    ) -> Option<ReadAnswer<AppPreparedGroupImageUpload>> {
        let statuses = self.account.prepared_group_images.as_ref().ok()?;
        if self
            .account
            .prepared_group_image_records_unread
            .contains(upload_id)
        {
            return None;
        }
        Some(
            statuses
                .iter()
                .find(|status| status.upload_id == upload_id)
                .cloned()
                .ok_or_else(|| {
                    Arc::new(AppError::InvalidEncryptedMedia(
                        "prepared group image upload was not found".into(),
                    ))
                }),
        )
    }

    /// `StartedFresh`.
    pub(crate) fn started_fresh(&self) -> ReadAnswer<bool> {
        self.account.started_fresh.clone()
    }

    /// `ChatHistoryImports`.
    pub(crate) fn chat_history_imports(&self) -> ReadAnswer<Vec<ChatHistoryImport>> {
        self.account.chat_history_imports.clone()
    }

    /// Whether outbound post-link sender work is pending or in flight. `None`
    /// while the trusted device group is still unhydrated, so the host read
    /// falls back to the worker command.
    pub(crate) fn pending_post_link_sender_work(&self) -> Option<ReadAnswer<bool>> {
        match &self.account.pending_post_link_sender_work {
            Ok(Some(has_pending)) => Some(Ok(*has_pending)),
            Ok(None) => None,
            Err(error) => Some(Err(Arc::clone(error))),
        }
    }

    /// The peer key alerts the user has not dismissed, the earliest first.
    pub(crate) fn peer_pq_key_alerts(&self) -> ReadAnswer<Vec<PeerPqKeyAlert>> {
        self.account.peer_pq_key_alerts.clone()
    }
}

/// The account's recovery reads (R9, mdk#3273 PR 8), from this version
/// alone.
impl ReadState {
    /// `HistoryNotices`: the recovery status's notices, which today's read
    /// computes from the same read, so it gives the same success and the
    /// same failure.
    pub(crate) fn history_notices(&self) -> ReadAnswer<Vec<HistoryNotice>> {
        Ok(self
            .account
            .recovery_status
            .as_ref()
            .map_err(Arc::clone)?
            .notices
            .clone())
    }

    /// `AccountRecoveryStatus`.
    pub(crate) fn account_recovery_status(&self) -> ReadAnswer<AccountRecoveryStatus> {
        Ok(AccountRecoveryStatus::clone(
            self.account.recovery_status.as_ref().map_err(Arc::clone)?,
        ))
    }

    /// `GroupRecoveryStatus` of a group in the mirror. `None` for any other
    /// id, which the worker answers as it did before A: today's read
    /// answers a locally deleted group, outside the mirror, from its kept
    /// MLS state (mdk#3273 decision 1).
    pub(crate) fn group_recovery_status(
        &self,
        group_id: &GroupId,
    ) -> Option<ReadAnswer<GroupRecoveryStatus>> {
        self.groups
            .get(self.resolve_group_id(group_id))
            .map(|group| group.recovery_status.clone())
    }
}

/// An exact copy of a published answer for the host, or `None` when it is a
/// failure [`reissue_error`] cannot copy: the caller then asks the worker.
pub(crate) fn reissue<T>(answer: ReadAnswer<T>) -> Option<Result<T, AppError>> {
    match answer {
        Ok(value) => Some(Ok(value)),
        Err(error) => reissue_error(&error).map(Err),
    }
}

/// An exact copy of `error`, for the failures the moved reads give whose
/// payloads can be copied: an unknown group in the mirror or the engine, a
/// group not hydrated yet, a storage failure, from the app or the engine,
/// a KeyPackage outside its lifetime (a group's recovery status judges
/// its reinvites' KeyPackages), and an encrypted-media failure, whose payload
/// is its message (a prepared group image upload the list does not hold).
/// An engine failure keeps its wrapping, whether
/// the app's session, the account or the account's session raised it. Any
/// other failure (SQLite, I/O, JSON, the rest of the engine's) has no copy,
/// so it is never rebuilt into a different error.
pub(crate) fn reissue_error(error: &AppError) -> Option<AppError> {
    use marmot_session::{AccountError, SessionError};
    fn copy_engine(engine: &EngineError) -> Option<EngineError> {
        match engine {
            EngineError::UnknownGroup(group) => Some(EngineError::UnknownGroup(group.clone())),
            EngineError::GroupNotHydrated(group) => {
                Some(EngineError::GroupNotHydrated(group.clone()))
            }
            EngineError::Storage(storage) => Some(EngineError::Storage(storage.clone())),
            EngineError::InvalidKeyPackageLifetime {
                not_before,
                not_after,
            } => Some(EngineError::InvalidKeyPackageLifetime {
                not_before: *not_before,
                not_after: *not_after,
            }),
            _ => None,
        }
    }
    match error {
        AppError::UnknownGroup(group) => Some(AppError::UnknownGroup(group.clone())),
        AppError::Storage(storage) => Some(AppError::Storage(storage.clone())),
        AppError::InvalidEncryptedMedia(message) => {
            Some(AppError::InvalidEncryptedMedia(message.clone()))
        }
        AppError::Session(SessionError::Engine(engine)) => {
            copy_engine(engine).map(|engine| AppError::Session(SessionError::Engine(engine)))
        }
        AppError::Account(AccountError::Engine(engine)) => {
            copy_engine(engine).map(|engine| AppError::Account(AccountError::Engine(engine)))
        }
        AppError::Account(AccountError::Session(SessionError::Engine(engine))) => {
            copy_engine(engine).map(|engine| {
                AppError::Account(AccountError::Session(SessionError::Engine(engine)))
            })
        }
        _ => None,
    }
}

/// The failure every moved read gives once account storage is closed.
fn storage_closed_error() -> AppError {
    AppError::Storage(StorageError::Closed(
        "account read state unavailable: app storage is closed".to_owned(),
    ))
}

/// A host's handle on one account worker's A, carried by the worker's lane.
#[derive(Clone, Debug)]
pub(crate) struct ReadStateReader {
    receiver: watch::Receiver<Arc<ReadState>>,
    /// The publisher's counts, which a test reads without a turn of the
    /// worker.
    #[cfg(test)]
    counts: Arc<PublishCounts>,
}

/// The worker's half of A's channel, which its publisher sends on.
pub(crate) struct ReadStateSender {
    sender: watch::Sender<Arc<ReadState>>,
    #[cfg(test)]
    counts: Arc<PublishCounts>,
}

/// How a publisher's publishes went, for tests (mdk#3805): shared with the
/// lane's reader, so a test observes the worker without asking it anything
/// (a command would be a worker turn, and so a publish, of its own).
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct PublishCounts {
    /// Publishes that found nothing marked and read nothing.
    skipped: std::sync::atomic::AtomicU64,
    /// Publishes that rebuilt every account answer (`account_clean == false`).
    full_builds: std::sync::atomic::AtomicU64,
    /// Publishes that ran a scoped build with account answers kept
    /// (`account_clean == true`, without falling back to a full build).
    scoped_builds: std::sync::atomic::AtomicU64,
    /// Set by the receive or native-admission path when a delivery yields
    /// incoming messages; the next publish takes it and counts whether it
    /// kept the account answers (`delivery_account_clean`) or fell back to a
    /// full build.
    delivery_pending: AtomicBool,
    delivery_account_clean: std::sync::atomic::AtomicU64,
    delivery_full: std::sync::atomic::AtomicU64,
    /// Set by a worker turn a test tags as a pure wake; the next publish
    /// takes it and counts whether it read nothing (`wake_skipped`).
    wake_pending: AtomicBool,
    wake_skipped: std::sync::atomic::AtomicU64,
    /// Publishes right after a tagged wake turn that read: work of the same
    /// turn (a recovery runner turn, say) opened the unit.
    wake_read: std::sync::atomic::AtomicU64,
    /// Set by a recovery-runner turn or `recovery_catching_up` arm; the next
    /// publish takes it and classifies whether it skipped, stayed scoped, or
    /// rebuilt every account answer (mdk#3941).
    runner_turn_pending: AtomicBool,
    runner_turn_skipped: std::sync::atomic::AtomicU64,
    runner_turn_scoped: std::sync::atomic::AtomicU64,
    runner_turn_full: std::sync::atomic::AtomicU64,
    /// Whether the latest publish's recovery read saw an idle runner survey
    /// (`Some` empty set) with no later survey landed since.
    recovery_surveyed_idle: AtomicBool,
    /// Set by a test that holds the store: the oracle reads it at every publish,
    /// where the app may read nothing.
    oracle_paused: AtomicBool,
    /// Woken at every publish.
    published: tokio::sync::Notify,
}

#[cfg(test)]
impl PublishCounts {
    fn note(&self, counter: &std::sync::atomic::AtomicU64) {
        counter.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn skipped(&self) -> u64 {
        self.skipped.load(Ordering::Acquire)
    }

    /// Publishes that rebuilt every account answer (`Scope::All` or fallback).
    pub(crate) fn full_builds(&self) -> u64 {
        self.full_builds.load(Ordering::Acquire)
    }

    /// Publishes that ran a scoped build while keeping account answers clean.
    pub(crate) fn scoped_builds(&self) -> u64 {
        self.scoped_builds.load(Ordering::Acquire)
    }

    /// Tagged message-delivery publishes that kept the account answers.
    pub(crate) fn delivery_account_clean(&self) -> u64 {
        self.delivery_account_clean.load(Ordering::Acquire)
    }

    /// Tagged message-delivery publishes that rebuilt every account answer.
    pub(crate) fn delivery_full(&self) -> u64 {
        self.delivery_full.load(Ordering::Acquire)
    }

    /// Publishes right after a tagged wake turn that read nothing.
    pub(crate) fn wake_skipped(&self) -> u64 {
        self.wake_skipped.load(Ordering::Acquire)
    }

    /// Publishes right after a tagged wake turn that read.
    pub(crate) fn wake_read(&self) -> u64 {
        self.wake_read.load(Ordering::Acquire)
    }

    /// Tagged runner-turn publishes that skipped without reading.
    pub(crate) fn runner_turn_skipped(&self) -> u64 {
        self.runner_turn_skipped.load(Ordering::Acquire)
    }

    /// Tagged runner-turn publishes that stayed scoped with account answers kept.
    pub(crate) fn runner_turn_scoped(&self) -> u64 {
        self.runner_turn_scoped.load(Ordering::Acquire)
    }

    /// Tagged runner-turn publishes that rebuilt every account answer (`Scope::All`).
    pub(crate) fn runner_turn_full(&self) -> u64 {
        self.runner_turn_full.load(Ordering::Acquire)
    }

    /// Whether the latest publish reflects a settled idle recovery survey.
    pub(crate) fn recovery_surveyed_idle(&self) -> bool {
        self.recovery_surveyed_idle.load(Ordering::Acquire)
    }

    /// Leaves out the oracle's own reads from here on.
    pub(crate) fn pause_oracle(&self) {
        self.oracle_paused.store(true, Ordering::Release);
    }

    /// Resolves at the next publish after it is called, or at once if
    /// `done` already holds.
    #[cfg(test)]
    pub(crate) async fn until(&self, done: impl Fn(&Self) -> bool) {
        loop {
            let published = self.published.notified();
            tokio::pin!(published);
            published.as_mut().enable();
            if done(self) {
                return;
            }
            published.await;
        }
    }
}

/// A new channel for one account worker's A, holding the empty version 0
/// until the worker's first publish.
pub(crate) fn read_state_channel() -> (ReadStateSender, ReadStateReader) {
    let (sender, receiver) = watch::channel(Arc::new(ReadState {
        version: 0,
        valid_until: None,
        account: Arc::new(empty_account_answers()),
        groups: Arc::new(HashMap::new()),
        reinit_lineage_heads: Arc::default(),
    }));
    #[cfg(test)]
    let counts = Arc::<PublishCounts>::default();
    (
        ReadStateSender {
            sender,
            #[cfg(test)]
            counts: Arc::clone(&counts),
        },
        ReadStateReader {
            receiver,
            #[cfg(test)]
            counts,
        },
    )
}

/// The account answers of version 0, before the worker's first publish.
fn empty_account_answers() -> AccountAnswers {
    AccountAnswers {
        quarantined_groups: Vec::new(),
        key_package_maintenance_status: Ok(None),
        durably_owned_key_packages: Ok(Vec::new()),
        periodic_maintenance_policy: Ok(PeriodicMaintenancePolicy::default()),
        maintenance_paused: false,
        backup_restore_status: BackupRestoreStatus::default(),
        backup_restore_updates: watch::channel(BackupRestoreStatus::default()).1,
        prepared_group_images: Ok(Vec::new()),
        prepared_group_image_records_unread: HashSet::new(),
        device_link_activity: None,
        started_fresh: Ok(false),
        chat_history_imports: Ok(Vec::new()),
        pending_post_link_sender_work: Ok(Some(false)),
        peer_pq_key_alerts: Ok(Vec::new()),
        recovery_status: Ok(Arc::default()),
    }
}

#[cfg(test)]
impl ReadStateSender {
    /// Publish the next version, holding the empty account answers as `edit`
    /// leaves them and no groups: for tests that hand-build a worker's lane.
    pub(crate) fn publish_for_test(&self, edit: impl FnOnce(&mut AccountAnswers)) {
        let mut account = empty_account_answers();
        edit(&mut account);
        let version = self.sender.borrow().version + 1;
        self.sender.send_replace(Arc::new(ReadState {
            version,
            valid_until: None,
            account: Arc::new(account),
            groups: Arc::default(),
            reinit_lineage_heads: Arc::default(),
        }));
    }
}

/// A reader whose worker never publishes, so every read is sent to the
/// worker: for tests that hand-build a worker's lane.
#[cfg(test)]
impl Default for ReadStateReader {
    fn default() -> Self {
        read_state_channel().1
    }
}

impl ReadStateReader {
    /// The publisher's counts, read with no turn of the worker.
    #[cfg(test)]
    pub(crate) fn counts(&self) -> Arc<PublishCounts> {
        Arc::clone(&self.counts)
    }

    /// A receiver of every version this reader sees, for tests that await
    /// one.
    #[cfg(test)]
    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<ReadState>> {
        self.receiver.clone()
    }

    /// Resolves once a version [`ReadState::holds`] every group in
    /// `group_ids` still stored, or before the worker's first publish (the
    /// reads then go to the worker). When a version does not hold them,
    /// `still_stored` narrows them to the ones whose stored rows remain: a
    /// group forgotten or deleted since the caller read its row is in no
    /// later version, so it is not waited for. Waits on the caller's task;
    /// the caller bounds it; `still_stored` reads storage, so it returns a
    /// future that can run that read off the caller's task (mdk#3805).
    /// Fails as [`Self::version`] does, or as `still_stored` does.
    pub(crate) async fn holding<F, Fut>(
        &self,
        storage_closed: &AtomicBool,
        group_ids: &[GroupId],
        mut still_stored: F,
    ) -> Result<(), AppError>
    where
        F: FnMut(Vec<GroupId>) -> Fut,
        Fut: std::future::Future<Output = Result<Vec<GroupId>, AppError>>,
    {
        let mut waiting = group_ids.to_vec();
        let mut receiver = self.receiver.clone();
        loop {
            let state = Arc::clone(&receiver.borrow_and_update());
            if storage_closed.load(Ordering::Acquire) {
                return Err(storage_closed_error());
            }
            if state.version == 0 || state.holds(&waiting) {
                return Ok(());
            }
            waiting = still_stored(waiting).await?;
            if state.holds(&waiting) {
                return Ok(());
            }
            receiver
                .changed()
                .await
                .map_err(|_| AppError::TransportClosed)?;
        }
    }

    /// The version a moved read answers from, or `None` before the worker's
    /// first publish, when the read is sent to the worker. Storage closed is
    /// checked after the version is taken and before any of its answers is
    /// read: `close_storage` sets `storage_closed` before it closes any
    /// database, so a version that holds a closed-storage failure was
    /// published after the flag, and a check made after taking it sees the
    /// flag. Checked first, a close starting between the check and the take
    /// would let a version published across it through, some answers read
    /// open and some closed. A worker that has exited, its publisher gone,
    /// answers `TransportClosed`, as a send to its closed lane does.
    pub(crate) fn version(
        &self,
        storage_closed: &AtomicBool,
    ) -> Result<Option<Arc<ReadState>>, AppError> {
        let state = Arc::clone(&self.receiver.borrow());
        if storage_closed.load(Ordering::Acquire) {
            return Err(storage_closed_error());
        }
        if state.version == 0 {
            return Ok(None);
        }
        if self.receiver.has_changed().is_err() {
            return Err(AppError::TransportClosed);
        }
        Ok(Some(state))
    }
}

/// What a group entry was read at and how long it holds. The build returns it
/// with the entry. The entry itself holds the mirror record used to build it.
struct EntryValidity {
    /// The group's change generation, read before the entry was built.
    generation: GroupChangeGeneration,
    /// The account-wide maintenance pause the maintenance status projects,
    /// held in memory.
    maintenance_paused: bool,
    /// The wall-clock window the commit-delivery answer holds in: from the
    /// clock reading it was computed at until a delivery deadline passes.
    window: WallClockWindow,
    /// The system-clock window the recovery status's KeyPackage lifetimes
    /// leave it in: a retained reinvite's KeyPackage past its `not_after`
    /// fails the status, with no write.
    key_packages: WallClockWindow,
    /// The group's notices in the recovery read its recovery status was
    /// built from, `None` when that read failed: a park, a dismissal or a
    /// route gone moves them and no write of the group (mdk#3273 PR 8).
    notices: Option<GroupNotices>,
    /// The group's facts the account's recovery status takes from the
    /// entry: both read only what the generation counts.
    recovery_facts: OwnFacts,
    /// False when a read failed on something other than a fact about the
    /// group ([`settled_failure`]), whether its answer keeps the failure or
    /// swallows it (the device-group check, which hides the group). Such a
    /// failure can clear with no write.
    reusable: bool,
}

impl EntryValidity {
    /// Whether the entry built from `published` still holds for the live
    /// mirror `record`, `generation` and `maintenance_paused`. Both the
    /// account clock (`now`) and the system clock (`system_now`) matter:
    /// moving either back can bring an expired bound back into force.
    fn holds(
        &self,
        generation: &GroupChangeGeneration,
        published: &AppGroupRecord,
        record: &AppGroupRecord,
        maintenance_paused: bool,
        now: Timestamp,
        system_now: Timestamp,
    ) -> bool {
        self.reusable
            && generation.state.unchanged_since(&self.generation.state)
            && record == published
            && maintenance_paused == self.maintenance_paused
            && self.window.contains(now)
            && self.key_packages.contains(system_now)
    }

    /// Whether the entry's recovery status still holds for the group's
    /// notices in this publish's recovery read, `None` when it failed.
    fn notices_hold(&self, notices: Option<&GroupNotices>) -> bool {
        self.notices.as_ref() == notices
    }

    /// Whether the entry's app components still hold for a group now at
    /// `generation`: they read only the loaded group.
    fn components_hold(&self, generation: &GroupChangeGeneration) -> bool {
        self.reusable
            && generation
                .hydrated
                .unchanged_since(&self.generation.hydrated)
    }
}

/// Whether a failed answer is a fact about the group that only a move of the
/// entry's inputs can change: the engine does not know the group, or has not
/// hydrated it yet. Any other failure, a busy or failing database above all,
/// can clear without a write. The account's recovery answer judges the
/// group facts it uses by the same rule.
pub(crate) fn settled_failure(error: &AppError) -> bool {
    use cgka_traits::error::EngineError;
    matches!(error, AppError::UnknownGroup(_))
        || matches!(
            error.as_engine_error(),
            Some(EngineError::UnknownGroup(_) | EngineError::GroupNotHydrated(_))
        )
}

/// Whether `answer` is a success or a settled failure.
fn settled<T>(answer: &Result<T, impl std::ops::Deref<Target = AppError>>) -> bool {
    answer
        .as_ref()
        .err()
        .is_none_or(|error| settled_failure(error))
}

/// One group's recovery facts as its entry read them: whether the host may
/// see it (the device-group check, a failure hiding it) and whether its copy
/// is Unrecoverable (the engine record, a failure reading as recoverable),
/// each with whether its check settled.
#[derive(Clone, Copy)]
struct OwnFacts {
    host_may_see: Fact,
    unrecoverable: Fact,
}

/// An entry's own status asks facts of its own group only.
impl GroupFacts for OwnFacts {
    fn host_may_see(&self, _: &[u8]) -> Fact {
        self.host_may_see
    }

    fn unrecoverable(&self, _: &[u8]) -> Fact {
        self.unrecoverable
    }

    fn stamp(&self, _: &[u8]) -> Option<ChangeStamp> {
        None
    }
}

/// The account recovery status's group facts, from each mirror group's entry
/// in this publish, at the generation the entry was built at. A group
/// outside the mirror has no entry: its facts are read live, at no stamp, so
/// a status that used them is never kept (mdk#3273 decision 3, condition 2).
struct EntryFacts<'a> {
    client: &'a AppClient,
    entries: &'a HashMap<GroupId, EntryValidity>,
}

impl EntryFacts<'_> {
    fn entry(&self, group_id: &[u8]) -> Option<&EntryValidity> {
        self.entries.get(&GroupId::new(group_id.to_vec()))
    }
}

impl GroupFacts for EntryFacts<'_> {
    fn host_may_see(&self, group_id: &[u8]) -> Fact {
        self.entry(group_id).map_or_else(
            || LiveFacts(self.client).host_may_see(group_id),
            |entry| entry.recovery_facts.host_may_see,
        )
    }

    fn unrecoverable(&self, group_id: &[u8]) -> Fact {
        self.entry(group_id).map_or_else(
            || LiveFacts(self.client).unrecoverable(group_id),
            |entry| entry.recovery_facts.unrecoverable,
        )
    }

    fn stamp(&self, group_id: &[u8]) -> Option<ChangeStamp> {
        self.entry(group_id)
            .map(|entry| entry.generation.state.clone())
    }
}

/// A publish's recovery read: the kept answer's while it holds, else a
/// fresh one.
enum PublishRecoveryRead {
    Kept(RecoveryAnswer),
    Fresh(Result<RecoveryRead, Arc<AppError>>),
}

impl PublishRecoveryRead {
    fn read(&self) -> Result<&RecoveryRead, &Arc<AppError>> {
        match self {
            Self::Kept(answer) => answer.read(),
            Self::Fresh(read) => read.as_ref(),
        }
    }
}

/// What the owned KeyPackage list was read at and how long it holds. The
/// build returns it with the list, and reuse checks it alone. The list reads
/// the stored bundles and the private KeyPackages issued to siblings, both in
/// the account database, keeps the bundles of the engine's protocol profile,
/// and checks each bundle's lifetime against the system clock.
struct KeyPackagesValidity {
    /// The account database's KeyPackage write count before the read: every
    /// write to a stored bundle or an issued private KeyPackage, through any
    /// connection this process has open on it, and every change of the file
    /// it cannot attribute to a row. `None` once the database is closed.
    key_package_writes: Option<u64>,
    /// The engine's protocol profile, read before the read.
    profile: ProtocolProfile,
    /// The system-clock window the lifetimes leave the list in: from the one
    /// reading every lifetime was judged at until the first bound ahead.
    window: WallClockWindow,
    /// Whether the read fully succeeded: no failure, no lifetime check on the
    /// other side of a bound from the window's reading, and no stored bundle
    /// skipped because it did not decode.
    reusable: bool,
}

impl KeyPackagesValidity {
    /// Whether a list read at `self` still holds with the database's
    /// KeyPackage write count at `key_package_writes`, the engine's protocol
    /// profile at `profile` and the system clock at `now`.
    fn holds(
        &self,
        key_package_writes: Option<u64>,
        profile: ProtocolProfile,
        now: Timestamp,
    ) -> bool {
        self.reusable
            && self.key_package_writes.is_some()
            && self.key_package_writes == key_package_writes
            && self.profile == profile
            && self.window.contains(now)
    }
}

/// The answer and validity of a KeyPackage list `read` with the database's
/// KeyPackage write count at `key_package_writes` and the engine's protocol
/// profile at `profile`: it holds from the clock reading its lifetimes were
/// judged at until the first lifetime bound ahead, and only a full success,
/// with no lifetime check on the other side of a bound from that reading, is
/// reused.
fn key_package_answer(
    read: Result<marmot_session::OwnedKeyPackages, AppError>,
    key_package_writes: Option<u64>,
    profile: ProtocolProfile,
) -> (ReadAnswer<Vec<KeyPackage>>, KeyPackagesValidity) {
    match read {
        Ok(owned) => (
            Ok(owned.key_packages),
            KeyPackagesValidity {
                key_package_writes,
                profile,
                window: WallClockWindow {
                    from: owned.checked_at,
                    until: owned.changes_at,
                },
                reusable: !owned.skipped_undecodable && !owned.clock_moved,
            },
        ),
        Err(error) => (
            Err(Arc::new(error)),
            KeyPackagesValidity {
                key_package_writes,
                profile,
                window: WallClockWindow::ALWAYS,
                reusable: false,
            },
        ),
    }
}

/// Seconds since the Unix epoch on the system clock, which OpenMLS checks
/// KeyPackage lifetimes against.
pub(crate) fn system_clock_now() -> Timestamp {
    Timestamp(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
}

/// The earlier of two optional times; `None` is never.
fn earliest(ours: Option<Timestamp>, theirs: Option<Timestamp>) -> Option<Timestamp> {
    ours.into_iter().chain(theirs).min()
}

fn intersect(left: WallClockWindow, right: WallClockWindow) -> WallClockWindow {
    WallClockWindow {
        from: left.from.max(right.from),
        until: earliest(left.until, right.until),
    }
}

/// What changed since the last publish (mdk#3805). Every seam that may
/// change an answer marks it: the account worker marks every answer for each
/// unit that may write, a plain message batch marks only its groups, and the
/// group mirror's change log names each group whose record was borrowed to
/// change. Marks are monotonic until a publish takes them.
#[derive(Debug, Default)]
struct Dirty {
    /// Every answer: the account's and every group's.
    all: bool,
    /// These groups' entries.
    groups: HashSet<GroupId>,
    /// The group entries, each against its validity, with the account
    /// answers kept: a unit whose writes can move only what entries and the
    /// recovery and KeyPackage counts cover.
    recheck: bool,
    /// Recovery read inputs only (runner `Debt` turn or `catching_up` change):
    /// skips when `recovery.read_holds` still holds; otherwise runs a scoped
    /// build that refreshes `read_recovery()` and notice-changed group entries
    /// while keeping the other account answers (mdk#3941).
    recovery: bool,
}

/// What one publish looks at.
enum Scope {
    All,
    Groups {
        marked: usize,
        recovery_inputs: Option<RecoveryInputs>,
    },
}

/// The inputs a publish reads from memory, which move with no mark: a
/// publish that finds one moved rebuilds every answer.
#[derive(Debug, PartialEq)]
struct MemoryInputs {
    maintenance_paused: bool,
    routes: u64,
    profile: ProtocolProfile,
    storage_closed: bool,
    engine_closed: bool,
    reinit_lineage_revision: u64,
    backup_restore: BackupRestoreStatus,
    uploads_in_flight: Option<HashSet<String>>,
    active_history_upload_owed_at: Option<u64>,
}

impl MemoryInputs {
    fn read(client: &AppClient, publisher: &ReadStatePublisher) -> Self {
        Self {
            maintenance_paused: client.runtime.maintenance_is_paused(),
            routes: client.routing.version(),
            profile: client.runtime.new_protocol_profile(),
            storage_closed: client.app.inner.storage_closed.load(Ordering::Acquire),
            engine_closed: client.engine_storage.is_closed(),
            reinit_lineage_revision: client.reinit_lineage_revision,
            backup_restore: client.backup_restore_status(),
            uploads_in_flight: publisher.uploads_in_flight(),
            active_history_upload_owed_at: client.active_history_upload_owed_at(),
        }
    }
}

/// Exponential retry state while `unsettled` or `unsettled_account` is set
/// (mdk#2923, mdk#3265). Starts at `RETRY_WHILE_OWED` (15 s) and doubles on
/// each retry that reaches its deadline without settling, capped at
/// `LONGEST_WALL_SLEEP` (15 m).
#[derive(Clone, Copy, Debug)]
struct UnsettledRetry {
    next_at: tokio::time::Instant,
    delay: Duration,
}

/// Builds and publishes A on the account worker. A directly owned client
/// has none and publishes nothing.
pub(crate) struct ReadStatePublisher {
    sender: watch::Sender<Arc<ReadState>>,
    uploads_in_flight: UploadsInFlight,
    /// Validity of the owned KeyPackage list in the published account answers.
    key_packages: Option<KeyPackagesValidity>,
    entries: HashMap<GroupId, EntryValidity>,
    /// The account's recovery answer the last publish read or kept.
    recovery: Option<RecoveryAnswer>,
    /// Common validity of all entries: commit delivery on the account's wall
    /// clock and recovery KeyPackage lifetimes on the system clock.
    groups_window: WallClockWindow,
    groups_key_packages: WallClockWindow,
    /// Wall-clock validity of account-level time-bounded answers
    /// (`pending_post_link_sender_work`).
    account_window: WallClockWindow,
    /// Whether a group entry the last build kept may change with no write
    /// (it is not reusable): every publish then checks the entries again.
    unsettled: bool,
    /// Whether an account answer the last build kept failed, or the
    /// KeyPackage list or recovery read did not settle: every publish then
    /// rebuilds every answer, as before marks, so a transient failure heals.
    unsettled_account: bool,
    /// Exponential retry deadline while `unsettled || unsettled_account` is
    /// set so an idle worker heals transient read failures without a host
    /// command or periodic maintenance tick.
    unsettled_retry: Option<UnsettledRetry>,
    /// What changed since the last publish (mdk#3805): a publish with no mark
    /// and unchanged [`MemoryInputs`] reads nothing.
    dirty: Dirty,
    /// While a worker unit that may write runs, its marks stay through the
    /// publishes inside it: a write after one of them still publishes.
    unit_open: bool,
    /// The memory inputs the last publish read.
    inputs: Option<MemoryInputs>,
    /// The `client.reinit_lineage_revision` at which `reinit_lineage_heads`
    /// was last built; `None` until populated or after `forget_inputs()`.
    reinit_lineage_heads_revision: Option<u64>,
    /// The group mirror's revision at the last publish: the mirror's change
    /// log names the groups changed since.
    mirror_revision: u64,
    /// How its publishes went, shared with the lane's reader, for tests.
    #[cfg(test)]
    counts: Arc<PublishCounts>,
    /// Whether the last publish kept answers it read nothing for: it found
    /// nothing marked, or it kept the account answers. The oracle then checks
    /// every published answer against live reads, so a missed mark fails a
    /// test rather than leaving A stale.
    #[cfg(any(test, feature = "test-support"))]
    kept_unread: bool,
    /// Whether any account handle the publish reads was still open when the
    /// last publish began: the oracle's window for a terminal close.
    #[cfg(any(test, feature = "test-support"))]
    storage_open_at_publish: bool,
    /// Whether the last publish reused the owned KeyPackage list, which the
    /// oracle then checks even when nothing changed.
    #[cfg(any(test, feature = "test-support"))]
    key_packages_reused: bool,
    /// The owned KeyPackage list's raw inputs, read before its build: the
    /// oracle's check of the list while it is reused.
    #[cfg(any(test, feature = "test-support"))]
    key_package_inputs: Option<oracle::KeyPackageInputs>,
    /// Whether the oracle read the owned KeyPackage list afresh after the
    /// last publish.
    #[cfg(any(test, feature = "test-support"))]
    key_packages_read_afresh: bool,
}

impl ReadStatePublisher {
    fn key_packages_until(&self) -> Option<Timestamp> {
        earliest(
            self.key_packages
                .as_ref()
                .and_then(|validity| validity.window.until),
            self.groups_key_packages.until,
        )
    }

    /// How long until an answer in the published version can change with no
    /// write or needs an unsettled retry:
    /// - KeyPackage lifetimes (the owned list's and the recovery statuses') on
    ///   the system clock and commit-delivery bounds on the account's wall
    ///   clock, never under a second (the clocks' resolution) and capped at
    ///   `LONGEST_WALL_SLEEP` (15 m) so system suspend delays an overdue
    ///   wall-clock expiry by at most that bound.
    /// - While `unsettled` or `unsettled_account` is set, an exponential retry
    ///   starting at `RETRY_WHILE_OWED` (15 s) and backing off to
    ///   `LONGEST_WALL_SLEEP` (15 m), measured on the worker's monotonic clock.
    fn deadline(
        &self,
        wall_now: Timestamp,
        system_now: Timestamp,
        mono_now: tokio::time::Instant,
    ) -> Option<Duration> {
        let max_sleep = crate::runtime::account_worker::LONGEST_WALL_SLEEP;
        let remaining = |until: Timestamp, now: Timestamp| until.0.saturating_sub(now.0);
        let key_packages = self
            .key_packages_until()
            .map(|until| remaining(until, system_now));
        let groups = earliest(self.groups_window.until, self.account_window.until)
            .map(|until| remaining(until, wall_now));
        let time_bound = key_packages
            .into_iter()
            .chain(groups)
            .min()
            .map(|seconds| Duration::from_secs(seconds.max(1)).min(max_sleep));
        let unsettled = self
            .unsettled_retry
            .map(|retry| retry.next_at.saturating_duration_since(mono_now));
        time_bound.into_iter().chain(unsettled).min()
    }

    /// Update the exponential retry schedule after `build` refreshes
    /// `unsettled` and `unsettled_account`. Keeping an already-armed future
    /// deadline intact ensures unrelated worker turns neither push the retry
    /// back nor advance its backoff before the deadline is reached.
    fn update_unsettled_retry(&mut self, now: tokio::time::Instant) {
        if !self.unsettled && !self.unsettled_account {
            self.unsettled_retry = None;
            return;
        }
        let base = crate::runtime::account_worker::RETRY_WHILE_OWED;
        let max_sleep = crate::runtime::account_worker::LONGEST_WALL_SLEEP;
        self.unsettled_retry = Some(match self.unsettled_retry {
            Some(retry) if now < retry.next_at => retry,
            Some(retry) => {
                let delay = retry.delay.saturating_mul(2).min(max_sleep);
                UnsettledRetry {
                    next_at: now + delay,
                    delay,
                }
            }
            None => UnsettledRetry {
                next_at: now + base,
                delay: base,
            },
        });
    }

    pub(crate) fn new(sender: ReadStateSender, uploads_in_flight: UploadsInFlight) -> Self {
        let ReadStateSender {
            sender,
            #[cfg(test)]
            counts,
        } = sender;
        Self {
            sender,
            uploads_in_flight,
            key_packages: None,
            entries: HashMap::new(),
            recovery: None,
            groups_window: WallClockWindow::ALWAYS,
            groups_key_packages: WallClockWindow::ALWAYS,
            account_window: WallClockWindow::ALWAYS,
            unsettled: false,
            unsettled_account: false,
            unsettled_retry: None,
            dirty: Dirty {
                all: true,
                ..Dirty::default()
            },
            // Open until the worker's loop first closes it: every publish
            // before the loop (and every publish of a client no worker
            // drives) rebuilds as it did before marks (mdk#3805).
            unit_open: true,
            inputs: None,
            reinit_lineage_heads_revision: None,
            mirror_revision: 0,
            #[cfg(test)]
            counts,
            #[cfg(any(test, feature = "test-support"))]
            kept_unread: false,
            #[cfg(any(test, feature = "test-support"))]
            storage_open_at_publish: true,
            #[cfg(any(test, feature = "test-support"))]
            key_packages_reused: false,
            #[cfg(any(test, feature = "test-support"))]
            key_package_inputs: None,
            #[cfg(any(test, feature = "test-support"))]
            key_packages_read_afresh: false,
        }
    }

    /// Rebuild every answer at the next publish.
    fn forget_inputs(&mut self) {
        self.key_packages = None;
        self.entries.clear();
        self.recovery = None;
        self.groups_window = WallClockWindow::ALWAYS;
        self.groups_key_packages = WallClockWindow::ALWAYS;
        self.account_window = WallClockWindow::ALWAYS;
        self.unsettled = false;
        self.unsettled_account = false;
        self.unsettled_retry = None;
        self.dirty.all = true;
        self.inputs = None;
        self.reinit_lineage_heads_revision = None;
        #[cfg(any(test, feature = "test-support"))]
        {
            self.key_package_inputs = None;
        }
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<ReadState>> {
        self.sender.subscribe()
    }

    pub(crate) fn current(&self) -> Arc<ReadState> {
        self.sender.borrow().clone()
    }

    /// Publish the current version without its incoming link activity, and
    /// every other answer as it is; whether there was activity to withdraw.
    /// The worker calls it when it drops the client whose pairing sessions
    /// the activity lists, so hosts read it as unavailable until a reopened
    /// client publishes its own.
    pub(crate) fn withdraw_device_link_activity(&mut self) -> bool {
        let current = self.current();
        if current.version == 0 || current.account.device_link_activity.is_none() {
            return false;
        }
        let mut account = AccountAnswers::clone(&current.account);
        account.device_link_activity = None;
        self.sender.send_replace(Arc::new(ReadState {
            version: current.version + 1,
            valid_until: current.valid_until,
            account: Arc::new(account),
            groups: Arc::clone(&current.groups),
            reinit_lineage_heads: Arc::clone(&current.reinit_lineage_heads),
        }));
        true
    }

    fn uploads_in_flight(&self) -> Option<HashSet<String>> {
        self.uploads_in_flight
            .lock()
            .ok()
            .map(|uploads| uploads.clone())
    }

    /// Whether either clock left the window the published answers hold in:
    /// past a bound ahead, or set back before the reading they were judged
    /// at, which can bring an expired bound back into force.
    fn deadline_passed(&self, wall_now: Timestamp, system_now: Timestamp) -> bool {
        !self.groups_window.contains(wall_now)
            || !self.account_window.contains(wall_now)
            || !self.groups_key_packages.contains(system_now)
            || self
                .key_packages
                .as_ref()
                .is_some_and(|validity| !validity.window.contains(system_now))
    }

    fn changed_recovery_inputs(&self, client: &AppClient) -> Option<RecoveryInputs> {
        let inputs = client.recovery_inputs();
        (!self
            .recovery
            .as_ref()
            .is_some_and(|answer| answer.read_holds(&inputs)))
        .then_some(inputs)
    }

    /// What this publish must look at: `None` when nothing is marked, no
    /// memory input moved, no bound passed and every kept answer settled, so
    /// it reads nothing; else every answer, or the group entries alone (each
    /// checked against its validity, the account answers kept).
    // Keep dirty-mark conditions in sync with `AppClient::publish_pending_read_state`.
    fn scope(&mut self, client: &AppClient, inputs: &MemoryInputs) -> Option<Scope> {
        // Opening a unit marks everything. Only a closed unit consumes marks.
        if self.unit_open {
            return Some(Scope::All);
        }
        let Dirty {
            all,
            mut groups,
            recheck,
            recovery,
        } = std::mem::take(&mut self.dirty);
        let current = self.current();
        if all
            || self.unsettled_account
            || current.version == 0
            || self.inputs.as_ref() != Some(inputs)
            || self.deadline_passed(client.runtime.wall_clock_now(), system_clock_now())
        {
            return Some(Scope::All);
        }
        match client.state.groups.changes_since(self.mirror_revision) {
            MirrorChanges::Every => return Some(Scope::All),
            MirrorChanges::Groups(changed) => groups.extend(changed),
        }
        // A group entering or leaving the mirror changes account answers
        // (the held chats a history import lists), so it rebuilds them all.
        if groups.iter().any(|group_id| {
            client.state.groups.contains(group_id) != current.contains_group(group_id)
        }) {
            return Some(Scope::All);
        }
        let recovery_inputs = if self.unsettled || recheck || !groups.is_empty() {
            None
        } else if recovery {
            Some(self.changed_recovery_inputs(client)?)
        } else {
            return None;
        };
        Some(Scope::Groups {
            marked: groups.len(),
            recovery_inputs,
        })
    }

    /// Publish a new version if any marked input changed; whether one did.
    fn publish(&mut self, client: &AppClient) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        {
            // `close_storage` sets the app's flag, which refuses the app's
            // handle openers, and then latches each database closed. So the
            // engine's connection (which the session shares) can still read
            // after the flag is set; storage is closed for the publish only
            // once both are.
            self.storage_open_at_publish = !(client
                .app
                .inner
                .storage_closed
                .load(std::sync::atomic::Ordering::Acquire)
                && client.engine_storage.is_closed());
            self.kept_unread = false;
        }
        let inputs = MemoryInputs::read(client, self);
        let scope = self.scope(client, &inputs);
        self.inputs = Some(inputs);
        self.mirror_revision = client.state.groups.revision();
        #[cfg(test)]
        if self.counts.wake_pending.swap(false, Ordering::AcqRel) {
            self.counts.note(if scope.is_none() {
                &self.counts.wake_skipped
            } else {
                &self.counts.wake_read
            });
        }
        #[cfg(test)]
        let message_delivery = self.counts.delivery_pending.swap(false, Ordering::AcqRel);
        #[cfg(test)]
        let runner_turn = self
            .counts
            .runner_turn_pending
            .swap(false, Ordering::AcqRel);
        #[cfg(test)]
        let skipped_scope = scope.is_none();
        let changed = match scope {
            None => {
                #[cfg(any(test, feature = "test-support"))]
                {
                    #[cfg(test)]
                    self.counts.note(&self.counts.skipped);
                    self.kept_unread = true;
                }
                false
            }
            Some(Scope::All) => self.build(client, false, 0, None),
            Some(Scope::Groups {
                marked,
                recovery_inputs,
            }) => self.build(client, true, marked, recovery_inputs),
        };
        #[cfg(test)]
        if message_delivery {
            self.counts.note(if self.kept_unread {
                &self.counts.delivery_account_clean
            } else {
                &self.counts.delivery_full
            });
        }
        #[cfg(test)]
        if runner_turn {
            self.counts.note(if skipped_scope {
                &self.counts.runner_turn_skipped
            } else if self.kept_unread {
                &self.counts.runner_turn_scoped
            } else {
                &self.counts.runner_turn_full
            });
        }
        #[cfg(test)]
        {
            let surveyed_idle = self
                .recovery
                .as_ref()
                .is_some_and(|answer| answer.read().is_ok_and(|read| read.survey().settled_idle()));
            self.counts
                .recovery_surveyed_idle
                .store(surveyed_idle, Ordering::Release);
            self.counts.published.notify_waiters();
        }
        changed
    }

    /// Build and publish a version: every answer, or with `account_clean`
    /// every group entry checked against its validity and the account
    /// answers kept except their recovery status (`marked` groups named the
    /// build, for the trace). A scoped build refreshes the recovery read in
    /// place when its inputs moved, and falls back to building every answer
    /// only when the owned KeyPackage list no longer holds.
    fn build(
        &mut self,
        client: &AppClient,
        account_clean: bool,
        marked: usize,
        recovery_inputs: Option<RecoveryInputs>,
    ) -> bool {
        let started = Instant::now();
        let current = self.current();
        let uploads_in_flight = self.uploads_in_flight();
        let maintenance_paused = client.runtime.maintenance_is_paused();
        let now = client.runtime.wall_clock_now();
        // Read before every recovery status's KeyPackage check, so a check on
        // the other side of a bound shows as a moved clock.
        let system_now = system_clock_now();

        // Read before the build, so a write that lands during it ends the
        // reuse at the next publish.
        let recovery_inputs = recovery_inputs.unwrap_or_else(|| client.recovery_inputs());
        let key_package_writes = (!client.engine_storage.is_closed())
            .then(|| client.engine_storage.key_package_write_count());
        let profile = client.runtime.new_protocol_profile();
        // A KeyPackage write moves the KeyPackage answers, so a scoped build
        // whose list no longer holds rebuilds the account answers too.
        let key_packages_reused = self
            .key_packages
            .as_ref()
            .is_some_and(|validity| validity.holds(key_package_writes, profile, system_now));
        if account_clean && !key_packages_reused {
            return self.build(client, false, marked, Some(recovery_inputs));
        }
        #[cfg(test)]
        self.counts.note(if account_clean {
            &self.counts.scoped_builds
        } else {
            &self.counts.full_builds
        });
        let fresh_key_packages = (!key_packages_reused).then(|| {
            // Read the oracle's inputs first so it sees writes during the build.
            #[cfg(any(test, feature = "test-support"))]
            {
                self.key_package_inputs = oracle::enabled()
                    .then(|| oracle::KeyPackageInputs::read(client).ok())
                    .flatten();
            }
            let (answer, validity) = key_package_answer(
                client.durably_owned_key_packages_with_validity(),
                key_package_writes,
                profile,
            );
            self.key_packages = Some(validity);
            answer
        });
        #[cfg(any(test, feature = "test-support"))]
        {
            self.key_packages_reused = key_packages_reused;
        }

        // The account's recovery read, kept while it holds. Every group's
        // recovery status below is built from it, and the account status
        // after them from the facts their entries hold.
        let recovery_read = match self.recovery.take() {
            Some(answer) if answer.read_holds(&recovery_inputs) => {
                PublishRecoveryRead::Kept(answer)
            }
            _ => PublishRecoveryRead::Fresh(client.read_recovery().map_err(Arc::new)),
        };
        // A kept read is the one every entry carried over was last checked
        // against, so their notices in it hold.
        let recovery_read_kept = matches!(recovery_read, PublishRecoveryRead::Kept(_));

        let mut reinit_lineage_heads = Arc::clone(&current.reinit_lineage_heads);
        let revision = Some(client.reinit_lineage_revision);
        if self.reinit_lineage_heads_revision != revision
            && let Ok(heads) = build_reinit_lineage_heads(client)
        {
            self.reinit_lineage_heads_revision = revision;
            if heads != *reinit_lineage_heads {
                reinit_lineage_heads = Arc::new(heads);
            }
        }
        // A mark opens the gate, but writes through another connection can
        // change any group. Check them all using the IDs we already own.
        // Equal lengths and a mirror hit for each distinct ID rule out
        // missing, duplicate and malformed records. Lineages still need
        // the eligibility filter below, and a fresh read its notice checks.
        let entries = self.entries.iter();
        let ids = entries.clone().map(|(id, _)| id);
        let keep_groups = recovery_read_kept
            && reinit_lineage_heads.is_empty()
            && self.entries.len() == client.state.groups.len()
            && self.entries.len() == current.groups.len()
            && entries
                .zip(client.runtime.group_change_generations(ids))
                .all(|((id, validity), generation)| {
                    current
                        .groups
                        .get(id)
                        .zip(client.state.groups.get(id))
                        .is_some_and(|(answers, record)| {
                            validity.holds(
                                &generation,
                                &answers.record,
                                record,
                                maintenance_paused,
                                now,
                                system_now,
                            )
                        })
                });
        let (groups, rebuilt, changed, dropped) = if keep_groups {
            (Arc::clone(&current.groups), 0, 0, false)
        } else {
            let quarantined_ids: HashSet<GroupId> = client
                .runtime
                .quarantined_groups()
                .into_iter()
                .map(|(group_id, _)| group_id)
                .collect();
            // Check every entry, even on a scoped build. Only a rebuilt entry
            // copies its record (two fifths of an unchanged publish, mdk#3273).
            let mirror: Vec<_> = client
                .state
                .groups
                .iter()
                .filter_map(|record| {
                    let id = GroupId::new(hex::decode(&record.group_id_hex).ok()?);
                    Some((id, record))
                })
                .filter(|(group_id, _)| {
                    reinit_lineage_heads.get(group_id).is_none_or(|head| {
                        head == group_id
                            || (!client.state.groups.contains(head)
                                && !quarantined_ids.contains(head))
                    })
                })
                .collect();
            let generations = client
                .runtime
                .group_change_generations(mirror.iter().map(|(group_id, _)| group_id));
            let mut earlier_entries = std::mem::take(&mut self.entries);
            let mut groups = HashMap::with_capacity(mirror.len());
            let mut entries = HashMap::with_capacity(mirror.len());
            let mut rebuilt = 0usize;
            let mut changed = 0usize;
            // Loaded once, for the first entry rebuilt. A failed load leaves each
            // entry to the per-group reads, so its errors are theirs.
            let mut maintenance_rows = None;
            let mut invitation_rows = None;
            for ((group_id, record), generation) in mirror.into_iter().zip(generations) {
                let published = current.groups.get(&group_id);
                let earlier = earlier_entries.remove(&group_id).zip(published);
                let (answers, validity) = match earlier {
                    Some((validity, answers))
                        if validity.holds(
                            &generation,
                            &answers.record,
                            record,
                            maintenance_paused,
                            now,
                            system_now,
                        ) && (recovery_read_kept
                            || validity.notices_hold(
                                recovery_read
                                    .read()
                                    .ok()
                                    .map(|read| read.group_notices(&group_id)),
                            )) =>
                    {
                        (Arc::clone(answers), validity)
                    }
                    earlier => {
                        rebuilt += 1;
                        let rows = maintenance_rows
                            .get_or_insert_with(|| client.runtime.group_maintenance_rows())
                            .as_ref()
                            .ok();
                        let invitations = invitation_rows
                            .get_or_insert_with(|| client.invitation_rows())
                            .as_ref()
                            .ok();
                        let (answers, validity) = group_entry(
                            client,
                            &group_id,
                            record.clone(),
                            generation,
                            maintenance_paused,
                            earlier
                                .as_ref()
                                .map(|(validity, answers)| (validity, *answers)),
                            rows,
                            invitations,
                            recovery_read.read(),
                            system_now,
                        );
                        // A rebuild whose answers are the published ones keeps
                        // them, and so does not by itself move the version.
                        match published {
                            Some(published) if answers.same_as(published) => {
                                (Arc::clone(published), validity)
                            }
                            _ => {
                                changed += 1;
                                (Arc::new(answers), validity)
                            }
                        }
                    }
                };
                entries.insert(group_id.clone(), validity);
                groups.insert(group_id, answers);
            }
            self.groups_window = WallClockWindow::ALWAYS;
            self.groups_key_packages = WallClockWindow::ALWAYS;
            self.unsettled = false;
            for validity in entries.values() {
                self.groups_window = intersect(self.groups_window, validity.window);
                self.groups_key_packages =
                    intersect(self.groups_key_packages, validity.key_packages);
                self.unsettled |= !validity.reusable;
            }
            let dropped = current
                .groups
                .keys()
                .any(|group_id| !groups.contains_key(group_id));

            self.entries = entries;
            (Arc::new(groups), rebuilt, changed, dropped)
        };
        let facts = EntryFacts {
            client,
            entries: &self.entries,
        };
        let (recovery, recovery_status_kept) = match recovery_read {
            PublishRecoveryRead::Kept(answer)
                if answer.status_holds(&|group_id: &[u8]| facts.stamp(group_id)) =>
            {
                (answer, true)
            }
            PublishRecoveryRead::Kept(answer) => (answer.refresh(&facts), false),
            PublishRecoveryRead::Fresh(read) => {
                (RecoveryAnswer::build(recovery_inputs, read, &facts), false)
            }
        };
        #[cfg(any(test, feature = "test-support"))]
        if account_clean {
            self.kept_unread = true;
        }
        let updated_account = if !account_clean {
            let active_history_upload_owed_at = self
                .inputs
                .as_ref()
                .and_then(|inputs| inputs.active_history_upload_owed_at);
            let (answers, account_window) = account_answers(
                client,
                maintenance_paused,
                uploads_in_flight.as_ref(),
                active_history_upload_owed_at,
                fresh_key_packages.unwrap_or_else(|| current.durably_owned_key_packages()),
                recovery.status().clone(),
            );
            self.account_window = account_window;
            (!answers.same_as(&current.account)).then_some(answers)
        } else if same_recovery_status(recovery.status(), &current.account.recovery_status) {
            None
        } else {
            Some(AccountAnswers {
                recovery_status: recovery.status().clone(),
                ..AccountAnswers::clone(&current.account)
            })
        };
        let account_changed = updated_account.is_some();
        let account = updated_account.map_or_else(|| Arc::clone(&current.account), Arc::new);
        // An entry that may change with no write, or a failed account read,
        // is read again at every publish until it settles, as before marks.
        self.unsettled_account = !account.settled()
            || !self
                .key_packages
                .as_ref()
                .is_some_and(|validity| validity.reusable)
            || recovery.read().is_err()
            || self.reinit_lineage_heads_revision != revision;
        self.update_unsettled_retry(tokio::time::Instant::now());
        self.recovery = Some(recovery);
        let valid_until = earliest(
            self.key_packages_until(),
            earliest(self.groups_window.until, self.account_window.until),
        );
        // Version 0 is the channel's empty state, never a publish.
        let first = current.version == 0;
        if !first
            && !account_changed
            && changed == 0
            && !dropped
            && Arc::ptr_eq(&reinit_lineage_heads, &current.reinit_lineage_heads)
            && valid_until == current.valid_until
        {
            return false;
        }
        let version = current.version + 1;
        let group_count = groups.len();
        self.sender.send_replace(Arc::new(ReadState {
            version,
            valid_until,
            account,
            groups,
            reinit_lineage_heads,
        }));
        let elapsed = started.elapsed();
        if let Some(telemetry) = client.runtime_telemetry.as_ref() {
            telemetry.record_runtime(
                marmot_observability::RuntimePerformanceOperation::ReadStatePublish,
                elapsed,
                marmot_observability::Outcome::Success,
            );
        }
        tracing::debug!(
            target: TRACE_TARGET,
            method = "publish",
            version,
            scoped = account_clean,
            groups_marked = marked,
            account_changed,
            key_packages_reused,
            recovery_read_kept,
            recovery_status_kept,
            groups = group_count,
            groups_rebuilt = rebuilt,
            groups_changed = changed,
            elapsed_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
            "published read state"
        );
        true
    }
}

fn arc_err<T>(result: Result<T, AppError>) -> ReadAnswer<T> {
    result.map_err(Arc::new)
}

/// Build the `predecessor -> terminal head` lineage map from stitched app
/// continuity (`app_group_reinit_continuity`) so published snapshots resolve
/// legacy group ids consistently with `AppClient::resolve_group_id` and
/// `MarmotApp::groups()`.
fn build_reinit_lineage_heads(client: &AppClient) -> Result<HashMap<GroupId, GroupId>, AppError> {
    if client.engine_storage.is_closed()
        || client
            .app
            .inner
            .storage_closed
            .load(std::sync::atomic::Ordering::Acquire)
    {
        return Ok(HashMap::new());
    }
    let edges = client
        .app
        .account_storage(&client.state.label)?
        .app_storage()
        .list_reinit_continuity_edges()?;
    if edges.is_empty() {
        return Ok(HashMap::new());
    }
    let mut next: HashMap<GroupId, GroupId> = HashMap::with_capacity(edges.len());
    for edge in edges {
        let Ok(pred_bytes) = hex::decode(&edge.predecessor_group_id_hex) else {
            continue;
        };
        let Ok(succ_bytes) = hex::decode(&edge.successor_group_id_hex) else {
            continue;
        };
        next.insert(GroupId::new(pred_bytes), GroupId::new(succ_bytes));
    }
    let mut heads = HashMap::with_capacity(next.len());
    for predecessor in next.keys() {
        let mut visited = HashSet::new();
        visited.insert(predecessor);
        let mut cursor = predecessor;
        while let Some(successor) = next.get(cursor) {
            if !visited.insert(successor) {
                return Err(AppError::Storage(StorageError::Corruption(
                    "cycle detected in app_group_reinit_continuity".into(),
                )));
            }
            cursor = successor;
        }
        if cursor != predecessor {
            heads.insert(predecessor.clone(), cursor.clone());
        }
    }
    Ok(heads)
}

/// The account answers, by today's read code, around the owned KeyPackage
/// list and the recovery status the caller read or kept.
fn account_answers(
    client: &AppClient,
    maintenance_paused: bool,
    uploads_in_flight: Option<&HashSet<String>>,
    active_history_upload_owed_at: Option<u64>,
    durably_owned_key_packages: ReadAnswer<Vec<KeyPackage>>,
    recovery_status: ReadAnswer<Arc<AccountRecoveryStatus>>,
) -> (AccountAnswers, WallClockWindow) {
    let (prepared_group_images, prepared_group_image_records_unread) =
        match client.prepared_initial_group_images_with_record_check() {
            Ok((statuses, unread)) => (
                Ok(with_uploads_in_flight(statuses, uploads_in_flight)),
                unread,
            ),
            Err(error) => (Err(Arc::new(error)), HashSet::new()),
        };
    let (pending_post_link_sender_work, account_window) = match client
        .pending_post_link_sender_work_with_window_for_upload(active_history_upload_owed_at)
    {
        Ok((work, window)) => (Ok(work), window),
        Err(error) => (Err(Arc::new(error)), WallClockWindow::ALWAYS),
    };
    (
        AccountAnswers {
            quarantined_groups: client.quarantined_groups(),
            key_package_maintenance_status: arc_err(client.key_package_maintenance_status()),
            durably_owned_key_packages,
            periodic_maintenance_policy: arc_err(client.periodic_maintenance_policy()),
            maintenance_paused,
            backup_restore_status: client.backup_restore_status(),
            backup_restore_updates: client.watch_backup_restore().receiver,
            prepared_group_images,
            prepared_group_image_records_unread,
            device_link_activity: client.device_link_activity(),
            started_fresh: arc_err(client.started_fresh()),
            chat_history_imports: arc_err(client.chat_history_imports()),
            pending_post_link_sender_work,
            peer_pq_key_alerts: arc_err(client.peer_pq_key_alerts()),
            recovery_status,
        },
        account_window,
    )
}

/// Mark each status whose upload is in flight `Uploading`, as the worker's
/// image reads do. A set that cannot be read marks none.
pub(crate) fn with_uploads_in_flight(
    mut statuses: Vec<AppPreparedGroupImageUpload>,
    uploads_in_flight: Option<&HashSet<String>>,
) -> Vec<AppPreparedGroupImageUpload> {
    for status in &mut statuses {
        if uploads_in_flight.is_some_and(|uploads| uploads.contains(&status.upload_id)) {
            status.state = AppPreparedGroupImageUploadState::Uploading;
        }
    }
    statuses
}

/// One mirror group's answers, by today's read code past its mirror gate,
/// with what they were read at. `earlier` is the entry this one replaces,
/// whose app components are kept while they hold; `recovery` is the
/// publish's recovery read.
#[expect(
    clippy::too_many_arguments,
    reason = "each input is a separately read part of the group entry"
)]
fn group_entry(
    client: &AppClient,
    group_id: &GroupId,
    record: AppGroupRecord,
    generation: GroupChangeGeneration,
    maintenance_paused: bool,
    earlier: Option<(&EntryValidity, &Arc<GroupAnswers>)>,
    maintenance_rows: Option<&GroupMaintenanceRows>,
    invitation_rows: Option<&InvitationRows>,
    recovery: Result<&RecoveryRead, &Arc<AppError>>,
    system_now: Timestamp,
) -> (GroupAnswers, EntryValidity) {
    let app_components = match earlier {
        Some((validity, answers)) if validity.components_hold(&generation) => {
            answers.app_components.clone()
        }
        _ => client
            .runtime
            .app_owned_components(group_id)
            .map_err(|error| Arc::new(AppError::from(error))),
    };
    // `host_may_see_group`, which hides the group when the check fails,
    // keeping whether it did: the entry is then not reusable.
    let device_group = client.is_device_group(group_id);
    // The engine record gives whether the group's copy is Unrecoverable (a
    // group not hydrated yet reads its stored record) and its recovery
    // status, which reads it once, as `group_recovery_status`.
    let engine_record = client
        .runtime
        .group_record(group_id)
        .map_err(AppError::from);
    // A failed record read fails the recovery status below, so the entry is
    // never reused; the wait reads as absent meanwhile.
    let reinit_successor_wait = match engine_record.as_ref() {
        Ok(group) => client
            .reinit_successor_wait(group_id, group)
            .map_err(Arc::new),
        Err(_) => Ok(None),
    };
    let recovery_facts = OwnFacts {
        host_may_see: Fact {
            value: matches!(device_group, Ok(false)),
            settled: device_group.is_ok(),
        },
        unrecoverable: client.unrecoverable_fact(group_id, engine_record.as_ref()),
    };
    // The recovery read fails first, then the record, as today's read. A
    // failed status depends on no clock reading, and is never reused.
    let (recovery_status, recovery_inputs) = match (recovery, engine_record) {
        (Err(error), _) => (Err(Arc::clone(error)), None),
        (Ok(_), Err(error)) => (Err(Arc::new(error)), None),
        (Ok(read), Ok(group)) => match client.group_recovery_status_in(
            group_id,
            &group,
            read,
            &recovery_facts,
            invitation_rows,
            system_now,
        ) {
            Ok((status, inputs)) => (Ok(status), Some(inputs)),
            Err(error) => (Err(Arc::new(error)), None),
        },
    };
    // A failed read depends on no clock reading, and is never reused.
    let (commit_delivery, window) =
        match client.group_commit_delivery_until(group_id, maintenance_rows) {
            Ok((delivery, window)) => (Ok(delivery), window),
            Err(error) => (Err(Arc::new(error)), WallClockWindow::ALWAYS),
        };
    let answers = GroupAnswers {
        host_may_see: matches!(device_group, Ok(false)),
        awaits_hydration: generation.awaits_hydration(),
        serves_reads: generation.serves_reads(),
        roster_revision: client
            .engine_storage
            .committed_roster_revision(group_id)
            .map_err(|error| Arc::new(AppError::from(error))),
        members: client
            .runtime
            .members(group_id)
            .map(|members| crate::groups::member_accounts(&members))
            .map_err(|error| Arc::new(AppError::from(error))),
        standing: arc_err(
            client
                .app
                .stored_group_standing(&client.state.label, &record.group_id_hex),
        ),
        mls_state: arc_err(client.group_mls_state_unchecked(group_id)),
        commit_delivery,
        maintenance_status: client
            .runtime
            .maintenance_status_in(group_id, maintenance_rows)
            .map_err(|error| Arc::new(AppError::from(error))),
        app_components,
        recovery_status,
        leave_request: client
            .engine_storage
            .leave_request(group_id)
            .map_err(|error| Arc::new(AppError::from(error))),
        reinit_successor_wait,
        record,
    };
    let reusable = device_group.is_ok()
        && recovery_facts.unrecoverable.settled
        && settled(&answers.roster_revision)
        && settled(&answers.members)
        && settled(&answers.standing)
        && settled(&answers.mls_state)
        && settled(&answers.commit_delivery)
        && settled(&answers.maintenance_status)
        && settled(&answers.app_components)
        && settled(&answers.recovery_status)
        && settled(&answers.leave_request)
        && settled(&answers.reinit_successor_wait)
        && recovery_inputs
            .as_ref()
            .is_none_or(|inputs| inputs.reusable);
    let validity = EntryValidity {
        generation,
        maintenance_paused,
        window,
        key_packages: recovery_inputs.map_or(WallClockWindow::ALWAYS, |inputs| inputs.key_packages),
        notices: recovery
            .ok()
            .map(|read| read.group_notices(group_id).clone()),
        recovery_facts,
        reusable,
    };
    (answers, validity)
}

/// Where the account worker keeps its publisher. A lock, so a publish needs
/// only a shared borrow of the client: the worker publishes from wherever it
/// replies or emits an event.
pub(crate) type ReadStateSlot = Mutex<ReadStatePublisher>;

fn lock_publisher(slot: &ReadStateSlot) -> MutexGuard<'_, ReadStatePublisher> {
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl AppClient {
    /// Start publishing A from this client: the account worker calls this
    /// once, before its first unit.
    pub(crate) fn start_read_state(
        &mut self,
        sender: ReadStateSender,
        uploads_in_flight: UploadsInFlight,
    ) {
        self.read_state = Some(Box::new(Mutex::new(ReadStatePublisher::new(
            sender,
            uploads_in_flight,
        ))));
        self.publish_read_state();
    }

    fn read_state_publisher(&self) -> Option<MutexGuard<'_, ReadStatePublisher>> {
        self.read_state.as_deref().map(lock_publisher)
    }

    /// How long until the published version's `valid_until` passes or an
    /// unsettled retry is due, when either is armed: the worker wakes then
    /// and republishes at the loop top (mdk#3273, mdk#2923).
    pub(crate) fn read_state_deadline(&self) -> Option<Duration> {
        self.read_state_publisher()?.deadline(
            self.runtime.wall_clock_now(),
            system_clock_now(),
            tokio::time::Instant::now(),
        )
    }

    /// Return the published `pending_post_link_sender_work` in O(1) without
    /// querying storage when A is published and this field's own value and
    /// wall-clock window hold — independent of whether an unrelated account
    /// read (such as `prepared_group_images`) is unsettled.
    pub(crate) fn clean_read_state_pending_post_link_sender_work(&self) -> Option<bool> {
        let publisher = self.read_state_publisher()?;
        let current = publisher.current();
        if current.version == 0
            || publisher.unit_open
            || publisher.dirty.all
            || self.state.groups.revision() != publisher.mirror_revision
            || !publisher
                .account_window
                .contains(self.runtime.wall_clock_now())
        {
            return None;
        }
        let inputs = MemoryInputs::read(self, &publisher);
        if publisher.inputs.as_ref() != Some(&inputs) {
            return None;
        }
        current
            .account
            .pending_post_link_sender_work
            .as_ref()
            .ok()
            .copied()
            .flatten()
    }

    /// Publish A at a quiescent point: the end of a unit, before a reply or
    /// a host event, and on a catch-up drain turn. A no-op without a
    /// publisher, and when nothing changed since the last publish.
    pub(crate) fn publish_read_state(&self) {
        let Some(mut publisher) = self.read_state_publisher() else {
            return;
        };
        let _changed = publisher.publish(self);
        // Every changed publish checks every answer, reused entries included,
        // and so does every publish that kept answers it read nothing for
        // (mdk#3805): one that found nothing marked, or a scoped build that
        // kept the account answers. A missed mark then fails the check
        // instead of leaving A stale. A full build that found every answer
        // equal to the published ones skips the full check (the oracle's
        // live reads are costly, and a worker answering a tight poll would
        // spend its time here). A reused KeyPackage list is still checked at
        // every publish: against a fresh read, unless its raw inputs are the
        // ones read before its build and the clock has reached none of their
        // lifetime bounds.
        #[cfg(test)]
        if publisher.counts.oracle_paused.load(Ordering::Acquire) {
            return;
        }
        #[cfg(any(test, feature = "test-support"))]
        if oracle::enabled() {
            // The recovery answers, kept or rebuilt, at every publish
            // (mdk#3273 decision 3).
            oracle::recovery(
                self,
                &publisher.current(),
                publisher.recovery.as_ref(),
                publisher.storage_open_at_publish,
            );
            let active_history_upload_owed_at = publisher
                .inputs
                .as_ref()
                .and_then(|inputs| inputs.active_history_upload_owed_at);
            let read_afresh = if _changed {
                oracle::note_check();
                oracle::check(
                    self,
                    &publisher.current(),
                    publisher.uploads_in_flight().as_ref(),
                    active_history_upload_owed_at,
                    publisher.storage_open_at_publish,
                );
                true
            } else if publisher.kept_unread {
                oracle::note_check();
                let current = publisher.current();
                let reused_key_packages = current
                    .account
                    .durably_owned_key_packages
                    .is_ok()
                    .then_some(publisher.key_package_inputs.as_ref())
                    .flatten();
                oracle::check_with_reused_key_packages(
                    self,
                    &current,
                    publisher.uploads_in_flight().as_ref(),
                    active_history_upload_owed_at,
                    publisher.storage_open_at_publish,
                    reused_key_packages,
                )
            } else if publisher.key_packages_reused {
                oracle::note_check();
                oracle::check_reused_key_packages(
                    self,
                    &publisher.current(),
                    publisher.storage_open_at_publish,
                    publisher.key_package_inputs.as_ref(),
                )
            } else {
                false
            };
            publisher.key_packages_read_afresh = read_afresh;
        }
    }

    /// Mark every answer changed: the next publish rebuilds them all
    /// (mdk#3805). Call it before any write whose effect on A no narrower
    /// mark names.
    pub(crate) fn mark_read_state_dirty(&self) {
        if let Some(mut publisher) = self.read_state_publisher() {
            publisher.dirty.all = true;
        }
    }

    /// Mark these groups' entries changed, and nothing else: the caller's
    /// writes change no account answer and no other group's.
    pub(crate) fn mark_read_state_groups_dirty<'a>(
        &self,
        group_ids: impl IntoIterator<Item = &'a GroupId>,
    ) {
        if let Some(mut publisher) = self.read_state_publisher() {
            publisher
                .dirty
                .groups
                .extend(group_ids.into_iter().cloned());
        }
    }

    /// Mark the group entries for a check against their validities, keeping
    /// the account answers: the caller's writes can move only what the
    /// entries' change generations and the recovery and KeyPackage counts
    /// cover (mdk#3805).
    pub(crate) fn mark_read_state_recheck(&self) {
        if let Some(mut publisher) = self.read_state_publisher() {
            publisher.dirty.recheck = true;
        }
    }

    /// Mark recovery read inputs for a check (runner `Debt` turns and
    /// `catching_up` updates): skips with zero reads when `recovery_inputs`
    /// still holds, and refreshes only recovery status and notice-changed
    /// group entries when it moved (mdk#3941).
    pub(crate) fn mark_read_state_recovery(&self) {
        if let Some(mut publisher) = self.read_state_publisher() {
            publisher.dirty.recovery = true;
        }
    }

    /// Open a worker unit that may write anything: every answer is marked,
    /// and the marks stay through the unit's own publishes, so a write after
    /// one of them is still published (mdk#3805). The next
    /// [`Self::close_read_state_unit`] lets a publish take them.
    pub(crate) fn open_read_state_unit(&self) {
        if let Some(mut publisher) = self.read_state_publisher() {
            publisher.dirty.all = true;
            publisher.unit_open = true;
        }
    }

    /// Whether a worker unit is open.
    pub(crate) fn read_state_unit_is_open(&self) -> bool {
        self.read_state_publisher()
            .is_some_and(|publisher| publisher.unit_open)
    }

    /// Close and publish only when a pre-select step left an open unit, a
    /// pending mark, or a mirror change (mdk#3805). When only `dirty.recovery`
    /// is pending and the kept recovery read still holds, clear the mark
    /// without invoking a no-op publish (mdk#3941).
    pub(crate) fn publish_pending_read_state(&self) {
        let pending = self.read_state_publisher().is_some_and(|mut publisher| {
            if publisher.unit_open
                || publisher.dirty.all
                || publisher.dirty.recheck
                || !publisher.dirty.groups.is_empty()
                || self.state.groups.revision() != publisher.mirror_revision
                || (publisher.dirty.recovery && publisher.changed_recovery_inputs(self).is_some())
            {
                return true;
            }
            publisher.dirty.recovery = false;
            #[cfg(test)]
            if publisher
                .counts
                .runner_turn_pending
                .swap(false, Ordering::AcqRel)
            {
                publisher.counts.note(&publisher.counts.runner_turn_skipped);
            }
            false
        });
        if pending {
            self.close_read_state_unit();
            self.publish_read_state();
        }
    }

    /// Close the open worker unit: the next publish takes its marks.
    pub(crate) fn close_read_state_unit(&self) {
        if let Some(mut publisher) = self.read_state_publisher() {
            publisher.unit_open = false;
        }
    }

    /// Publish A as the worker does, without the oracle's own reads, so a
    /// test can count what the publish alone reads; whether it published.
    #[cfg(test)]
    pub(crate) fn publish_read_state_without_oracle(&self) -> bool {
        self.read_state_publisher()
            .is_some_and(|mut publisher| publisher.publish(self))
    }

    /// Tag this worker turn as a pure wake, for a test: the next publish
    /// counts whether it read nothing.
    #[cfg(test)]
    pub(crate) fn note_read_state_wake(&self) {
        if let Some(publisher) = self.read_state_publisher() {
            publisher.counts.wake_pending.store(true, Ordering::Release);
        }
    }

    /// Tag the next publish as a message delivery's own publish, for a test:
    /// counts whether it kept the account answers or fell back to a full build.
    #[cfg(test)]
    pub(crate) fn note_read_state_message_delivery(&self) {
        if let Some(publisher) = self.read_state_publisher() {
            publisher
                .counts
                .delivery_pending
                .store(true, Ordering::Release);
        }
    }

    /// Tag the next publish as a recovery-runner turn or `recovery_catching_up`
    /// publish, for a test: counts whether it skipped, stayed scoped, or fell
    /// back to a full build.
    #[cfg(test)]
    pub(crate) fn note_read_state_runner_turn(&self) {
        if let Some(publisher) = self.read_state_publisher() {
            publisher
                .counts
                .runner_turn_pending
                .store(true, Ordering::Release);
        }
    }

    /// Publishes that found nothing marked and read nothing.
    #[cfg(test)]
    pub(crate) fn read_state_skipped_publishes(&self) -> u64 {
        self.read_state_publisher()
            .map_or(0, |publisher| publisher.counts.skipped())
    }

    /// Take the publisher off a client the worker is about to drop, so the
    /// client that replaces it continues A's versions.
    pub(crate) fn take_read_state(&mut self) -> Option<Box<ReadStateSlot>> {
        self.read_state.take()
    }

    /// Continue publishing A on a client that replaced the one `slot` was
    /// taken from. Every answer rebuilds at the next publish: the new
    /// client's write counts start over, so no stamp taken on the old one
    /// may be compared with them. The worker resumes A only on a client
    /// whose deferred hydration it has drained, so A never shows a group a
    /// reopen only seeded.
    pub(crate) fn resume_read_state(&mut self, slot: Option<Box<ReadStateSlot>>) {
        if let Some(slot) = slot {
            lock_publisher(&slot).forget_inputs();
            self.read_state = Some(slot);
            self.publish_read_state();
        }
    }

    /// Whether the oracle read the owned KeyPackage list afresh after this
    /// client's last publish.
    #[cfg(test)]
    pub(crate) fn read_state_read_key_packages_afresh(&self) -> bool {
        self.read_state_publisher()
            .is_some_and(|publisher| publisher.key_packages_read_afresh)
    }

    /// Whether this client's last publish reused the owned KeyPackage list.
    #[cfg(test)]
    pub(crate) fn read_state_reused_key_packages(&self) -> bool {
        self.read_state_publisher()
            .is_some_and(|publisher| publisher.key_packages_reused)
    }

    /// The account recovery status this client's last publish read or kept:
    /// the same `Arc` while the answer is kept.
    #[cfg(test)]
    pub(crate) fn read_state_recovery_status(
        &self,
    ) -> Option<ReadAnswer<Arc<AccountRecoveryStatus>>> {
        self.read_state_publisher()?
            .recovery
            .as_ref()
            .map(|answer| answer.status().clone())
    }

    /// A receiver of every version this client publishes, if it publishes:
    /// a long unit that holds the client acknowledges a hydration request
    /// that needs no hydration from its latest version (mdk#3273 PR 4).
    pub(crate) fn subscribe_read_state(&self) -> Option<watch::Receiver<Arc<ReadState>>> {
        Some(self.read_state_publisher()?.subscribe())
    }

    /// The version this client published last, if it publishes.
    pub(crate) fn published_read_state(&self) -> Option<Arc<ReadState>> {
        Some(self.read_state_publisher()?.current())
    }
}

/// The differential: after every publish, every published answer equals
/// today's read code called live on the writer at the same point. For a
/// group that is not hydrated, the oracle runs without on-demand hydration.
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod oracle {
    use std::cell::OnceCell;
    use std::collections::BTreeSet;

    use cgka_traits::StorageError;
    use storage_sqlite::StoredKeyPackageInputSummary;

    use super::*;

    /// Publishes the oracle checked in this process.
    static CHECKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// Whether this process runs the oracle: only marmot-app's own tests do.
    /// Its unit tests always do. Its integration tests, the `marmot-app-tests`
    /// package, do because Cargo and nextest start each test process with
    /// `CARGO_PKG_NAME` set to the test's package, archived runs included. A
    /// downstream crate's tests link this crate with `test-support` too (a
    /// dev-dependency turns it on, and workspace feature unification turns it
    /// on for every crate built with it), so the feature alone cannot scope
    /// the oracle. Their processes carry their own package's name and run
    /// without it, as does a test binary started directly, with no runner to
    /// name its package.
    pub(crate) fn enabled() -> bool {
        #[cfg(test)]
        {
            true
        }
        #[cfg(not(test))]
        {
            static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            *ENABLED.get_or_init(|| {
                std::env::var_os("CARGO_PKG_NAME").is_some_and(|package| {
                    package == env!("CARGO_PKG_NAME") || package == "marmot-app-tests"
                })
            })
        }
    }

    pub(crate) fn note_check() {
        CHECKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn checks() -> u64 {
        CHECKS.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether `error` is a closed-storage error, at any depth.
    fn closed(error: &AppError) -> bool {
        format!("{error:?}").contains("Storage(Closed(")
    }

    /// The span from the publish to this check. Terminal storage close runs
    /// off the worker (`MarmotAppRuntime::shutdown_and_close`), so it can land
    /// inside it: a publish that read open storage then meets a live read of
    /// closed storage. Close never reverts, so only open-then-closed spans.
    #[derive(Clone, Copy)]
    pub(super) struct Window<'a> {
        pub(super) storage_open_at_publish: bool,
        pub(super) storage_closed: &'a std::sync::atomic::AtomicBool,
    }

    impl Window<'_> {
        fn closed_inside(&self) -> bool {
            self.storage_open_at_publish
                && self
                    .storage_closed
                    .load(std::sync::atomic::Ordering::Acquire)
        }
    }

    /// Assert that a published answer equals the live one. The only pair
    /// let through unequal is one where storage closed inside the window
    /// and a side is a closed-storage error: the two sides read either side
    /// of the close. Ok against Ok, or two other errors, compare strictly.
    pub(super) fn same<T: PartialEq + std::fmt::Debug>(
        window: Window<'_>,
        name: &str,
        published: &ReadAnswer<T>,
        live: &Result<T, AppError>,
    ) {
        let equal = match (published, live) {
            (Ok(published), Ok(live)) => published == live,
            (Err(published), Err(live)) => format!("{published:?}") == format!("{live:?}"),
            _ => false,
        };
        let across_close = window.closed_inside()
            && (published.as_ref().err().is_some_and(|error| closed(error))
                || live.as_ref().err().is_some_and(closed));
        assert!(
            equal || across_close,
            "read state differs from the live read for {name}: published {published:?}, live {live:?}"
        );
    }

    /// The recovery answers against the live reads, at every publish,
    /// changed or not (mdk#3273 decision 3, condition 1): the account status
    /// as `answer` holds it, under decision 2's window for a survey that
    /// landed since its read, and every mirror group's status, strictly.
    /// A closed-storage failure on either side inside the close window is
    /// let through, as [`same`] lets it.
    pub(crate) fn recovery(
        client: &AppClient,
        state: &ReadState,
        answer: Option<&RecoveryAnswer>,
        storage_open_at_publish: bool,
    ) {
        let window = Window {
            storage_open_at_publish,
            storage_closed: &client.app.inner.storage_closed,
        };
        if let Some(answer) = answer {
            let published = &state.account.recovery_status;
            assert!(
                same_answer(published, answer.status()),
                "the published recovery status is not the kept answer's"
            );
            let live = client.account_recovery_status();
            let across_close = window.closed_inside()
                && (published.as_ref().err().is_some_and(|error| closed(error))
                    || live.as_ref().err().is_some_and(closed));
            if let Some(field) = answer.differs_from_live(published, &live)
                && !across_close
            {
                panic!(
                    "read state differs from the live read for the account recovery status \
                     ({field}): published {published:?}, live {live:?}"
                );
            }
        }
        for (group_id, group) in state.groups.iter() {
            same(
                window,
                "group recovery status",
                &group.recovery_status,
                &client.group_recovery_status(group_id),
            );
        }
    }

    /// A group id no account holds.
    fn unknown_group_id() -> GroupId {
        GroupId::new(vec![0xa5; 16])
    }

    /// An app-owned component id no group in these tests sets.
    const ABSENT_APP_COMPONENT: AppComponentId = 0xfffe;
    /// A protocol-space id the component read refuses.
    const PROTOCOL_COMPONENT: AppComponentId = 0x0001;

    /// The owned KeyPackage list against a fresh read.
    fn key_packages(client: &AppClient, state: &ReadState, window: Window<'_>) {
        let published = state
            .account
            .durably_owned_key_packages
            .as_ref()
            .map(|packages| format!("{packages:?}"))
            .map_err(Arc::clone);
        let live = client
            .durably_owned_key_packages()
            .map(|packages| format!("{packages:?}"));
        same(window, "durably owned key packages", &published, &live);
    }

    /// A reused owned KeyPackage list, at a publish that changed nothing
    /// else. The full check reads the list afresh, which re-validates every
    /// stored bundle. It is skipped only when the list's raw inputs, read
    /// now, are `built_from`, the ones read before its build, and the clock
    /// has reached none of their lifetime bounds since: a fresh read would
    /// then decide every bundle as the build did. A failed read, or no
    /// inputs, checks in full. Returns whether it read the list afresh.
    pub(crate) fn check_reused_key_packages(
        client: &AppClient,
        state: &ReadState,
        storage_open_at_publish: bool,
        built_from: Option<&KeyPackageInputs>,
    ) -> bool {
        if let Some(built_from) = built_from
            && KeyPackageInputs::read(client).is_ok_and(|now| built_from.holds_at(&now))
        {
            return false;
        }
        let window = Window {
            storage_open_at_publish,
            storage_closed: &client.app.inner.storage_closed,
        };
        key_packages(client, state, window);
        true
    }

    /// What the owned KeyPackage list is a function of, read from storage
    /// without invoking the engine's ownership rules: each stored bundle row's
    /// key, value digest, and decoded lifetime (decoded through storage's
    /// shared OpenMLS value codec); the refs of private KeyPackages issued to
    /// siblings, which the list leaves out; and the protocol profile. With the
    /// system-clock reading taken before them.
    pub(crate) struct KeyPackageInputs {
        pub(crate) taken_at: Timestamp,
        rows: Vec<StoredKeyPackageInputSummary>,
        private_refs: BTreeSet<Vec<u8>>,
        profile: ProtocolProfile,
        /// [`Self::first_bound`], computed at its first use.
        first_bound: OnceCell<LifetimeBound>,
    }

    /// The first lifetime bound after an input reading.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum LifetimeBound {
        At(Timestamp),
        /// No stored bundle has a bound ahead.
        Never,
        /// A stored row's lifetime could not be found, so no clock reading
        /// is known to decide as this one did.
        Unknown,
    }

    impl KeyPackageInputs {
        pub(crate) fn read(client: &AppClient) -> Result<Self, StorageError> {
            use cgka_traits::storage::StorageProvider as _;

            let taken_at = system_clock_now();
            let storage = &client.engine_storage;
            let private_refs = match storage.private_key_package_storage() {
                Some(private) => private
                    .list_issued_private_key_packages()?
                    .into_iter()
                    .map(|record| record.key_package_ref)
                    .collect(),
                None => BTreeSet::new(),
            };
            Ok(Self {
                taken_at,
                rows: storage.stored_key_package_input_summaries_for_test()?,
                private_refs,
                profile: client.runtime.new_protocol_profile(),
                first_bound: OnceCell::new(),
            })
        }

        /// Whether a list built from these inputs is what a full read at
        /// `now` would give: the same inputs, and the clock at or after this
        /// reading and short of the first lifetime bound after it, so every
        /// stored bundle's lifetime decides as it did here.
        pub(crate) fn holds_at(&self, now: &Self) -> bool {
            now.rows == self.rows
                && now.private_refs == self.private_refs
                && now.profile == self.profile
                && now.taken_at >= self.taken_at
                && match self.first_bound() {
                    LifetimeBound::At(bound) => now.taken_at < bound,
                    LifetimeBound::Never => true,
                    LifetimeBound::Unknown => false,
                }
        }

        /// The soonest `not_before` or `not_after` after this reading of any
        /// stored bundle, read directly from storage without invoking the
        /// engine's ownership rules: a bound of a bundle the list leaves out
        /// for another reason counts too.
        pub(crate) fn first_bound(&self) -> LifetimeBound {
            *self.first_bound.get_or_init(|| {
                let mut first: Option<u64> = None;
                for row in &self.rows {
                    let Some((not_before, not_after)) = row.lifetime else {
                        return LifetimeBound::Unknown;
                    };
                    for bound in [not_before, not_after] {
                        if bound > self.taken_at.0 {
                            first = Some(first.map_or(bound, |first| first.min(bound)));
                        }
                    }
                }
                first.map_or(LifetimeBound::Never, |bound| {
                    LifetimeBound::At(Timestamp(bound))
                })
            })
        }
    }

    pub(crate) fn check(
        client: &AppClient,
        state: &ReadState,
        uploads_in_flight: Option<&HashSet<String>>,
        active_history_upload_owed_at: Option<u64>,
        storage_open_at_publish: bool,
    ) {
        check_with_reused_key_packages(
            client,
            state,
            uploads_in_flight,
            active_history_upload_owed_at,
            storage_open_at_publish,
            None,
        );
    }

    pub(crate) fn check_with_reused_key_packages(
        client: &AppClient,
        state: &ReadState,
        uploads_in_flight: Option<&HashSet<String>>,
        active_history_upload_owed_at: Option<u64>,
        storage_open_at_publish: bool,
        reused_key_packages: Option<&KeyPackageInputs>,
    ) -> bool {
        let window = Window {
            storage_open_at_publish,
            storage_closed: &client.app.inner.storage_closed,
        };
        // Account answers.
        assert_eq!(
            state.account.quarantined_groups,
            client.quarantined_groups(),
            "read state differs from the live read for quarantined groups"
        );
        same(
            window,
            "key package maintenance status",
            &state.account.key_package_maintenance_status,
            &client.key_package_maintenance_status(),
        );
        let read_afresh = match reused_key_packages {
            Some(built_from) => {
                check_reused_key_packages(client, state, storage_open_at_publish, Some(built_from))
            }
            None => {
                key_packages(client, state, window);
                true
            }
        };
        same(
            window,
            "periodic maintenance policy",
            &state.account.periodic_maintenance_policy,
            &client.periodic_maintenance_policy(),
        );
        assert_eq!(
            state.account.maintenance_paused,
            client.runtime.maintenance_is_paused(),
            "read state differs from the live read for the maintenance pause"
        );
        assert_eq!(
            state.account.backup_restore_status,
            client.backup_restore_status(),
            "read state differs from the live read for backup restore status"
        );
        assert!(
            state
                .account
                .backup_restore_updates
                .same_channel(&client.watch_backup_restore().receiver),
            "read state holds another backup restore channel than the client's"
        );
        let images = client
            .prepared_initial_group_images()
            .map(|statuses| with_uploads_in_flight(statuses, uploads_in_flight));
        same(
            window,
            "prepared group images",
            &state.account.prepared_group_images,
            &images,
        );
        let mut upload_ids: Vec<String> = images
            .as_ref()
            .map(|statuses| {
                statuses
                    .iter()
                    .map(|status| status.upload_id.clone())
                    .collect()
            })
            .unwrap_or_default();
        upload_ids.push("no-such-upload".to_owned());
        for upload_id in &upload_ids {
            let live = client
                .prepared_initial_group_image_status(upload_id)
                .map(|status| {
                    with_uploads_in_flight(vec![status], uploads_in_flight)
                        .pop()
                        .expect("one status in, one out")
                });
            // A version whose list failed, or whose list holds the upload
            // with a record that does not read, sends the read to the
            // worker, whose single read is the live one.
            let unread = state
                .account
                .prepared_group_image_records_unread
                .contains(upload_id);
            match state.prepared_group_image_status(upload_id) {
                Some(published) => {
                    same(window, "prepared group image status", &published, &live);
                }
                None if unread => assert!(
                    live.is_err(),
                    "a record the version marks unread reads: {live:?}"
                ),
                None => assert!(
                    state.account.prepared_group_images.is_err(),
                    "a version with a list answers every upload id"
                ),
            }
        }
        same(
            window,
            "started fresh",
            &state.account.started_fresh,
            &client.started_fresh(),
        );
        assert_eq!(
            state.account.device_link_activity,
            client.device_link_activity(),
            "device link activity"
        );
        same(
            window,
            "chat history imports",
            &state.account.chat_history_imports,
            &client.chat_history_imports(),
        );
        same(
            window,
            "pending post link sender work",
            &state.account.pending_post_link_sender_work,
            &client
                .pending_post_link_sender_work_with_window_for_upload(active_history_upload_owed_at)
                .map(|(work, _)| work),
        );
        same(
            window,
            "peer key alerts",
            &state.account.peer_pq_key_alerts,
            &client.peer_pq_key_alerts(),
        );

        // Every stored group is in this version or listed quarantined: a
        // read whose groups come from stored rows waits for the first
        // version published after its rows commit (mdk#3273 PR 4).
        if let Ok(storage) = client.app.account_storage(&client.state.label)
            && let Ok(stored) = storage.app_storage().account_groups(None)
        {
            for row in stored {
                let group_id = GroupId::new(hex::decode(&row.group_id_hex).expect("stored hex"));
                assert!(
                    state.holds(std::slice::from_ref(&group_id)),
                    "a stored group is outside the read state"
                );
            }
        }
        // Co-members: this version's saved-row standings and members against
        // the saved group listing, judged as `group_co_members` judged it
        // before it answered from A, and the live engine reads. When the
        // mirror holds no groups, `ReadState::co_members` loops zero times
        // and answers `Ok([])` from memory while live `co_member_groups()`
        // still opens account storage (returning `Storage(Closed)` once
        // closed); production callers never observe that `Ok([])` because
        // `ReadStateReader::version` fails closed first.
        if let Ok(local) = client.app.account_home().account(&client.state.label) {
            let published = state.co_members(&local.account_id_hex);
            let live = client
                .co_member_groups()
                .and_then(|groups| client.co_members(&groups));
            let empty_after_close = state.groups.is_empty()
                && published.as_ref().is_ok_and(Vec::is_empty)
                && window.storage_closed.load(Ordering::Acquire)
                && live.as_ref().err().is_some_and(closed);
            if !empty_after_close {
                same(window, "co members", &published, &live);
            }
            if let Ok(live) = client.co_member_groups()
                && state.groups.values().all(|group| group.standing.is_ok())
            {
                assert_eq!(
                    state.co_member_groups(),
                    live,
                    "read state differs from the live read for co-member groups"
                );
            }
        }

        // Group answers: every group in the mirror, every group the engine
        // or the device-group table knows (hidden, unhydrated, quarantined,
        // a failed rewind restore), and an id no one holds.
        let mut group_ids: Vec<GroupId> = client
            .state
            .groups
            .iter()
            .filter_map(|record| hex::decode(&record.group_id_hex).ok().map(GroupId::new))
            .collect();
        group_ids.extend(client.runtime.live_group_ids().unwrap_or_default());
        group_ids.extend(client.runtime.unhydrated_group_ids());
        group_ids.extend(
            client
                .runtime
                .quarantined_groups()
                .into_iter()
                .map(|(group_id, _)| group_id),
        );
        if let Ok(storage) = client.app.account_storage(&client.state.label) {
            group_ids.extend(
                storage
                    .app_storage()
                    .device_groups()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|record| hex::decode(&record.group_id_hex).ok().map(GroupId::new)),
            );
        }
        group_ids.push(unknown_group_id());
        let mut seen = HashSet::new();
        group_ids.retain(|group_id| seen.insert(group_id.clone()));

        let profiles = client.app.profiles_by_id();
        let unhydrated: HashSet<GroupId> =
            client.runtime.unhydrated_group_ids().into_iter().collect();
        let quarantined: HashSet<GroupId> = client
            .runtime
            .quarantined_groups()
            .into_iter()
            .map(|(group_id, _)| group_id)
            .collect();
        for group_id in &group_ids {
            if let Some(group) = state.groups.get(group_id) {
                assert_eq!(
                    group.awaits_hydration,
                    unhydrated.contains(group_id),
                    "read state differs from the live read for awaiting hydration"
                );
                // What the trusted rosters are built from (mdk#3273 PR 6).
                assert_eq!(
                    group.serves_reads,
                    !unhydrated.contains(group_id) && !quarantined.contains(group_id),
                    "read state differs from the live read for serving reads"
                );
                same(
                    window,
                    "committed roster revision",
                    &group.roster_revision,
                    &client
                        .engine_storage
                        .committed_roster_revision(group_id)
                        .map_err(AppError::from),
                );
            }
            if let Ok(profiles) = &profiles {
                same(
                    window,
                    "members",
                    &state.members(group_id, profiles),
                    &client.members(group_id),
                );
            }
            same(
                window,
                "member ids page",
                &state.member_ids_page(std::slice::from_ref(group_id)),
                &client.member_ids_page(std::slice::from_ref(group_id)),
            );
            same(
                window,
                "group roster",
                &state.group_roster(group_id, client.wall_now_seconds(), || {
                    client.app.profiles_by_id()
                }),
                &client.group_roster_session(group_id),
            );
            same(
                window,
                "group MLS state",
                &state.group_mls_state(group_id),
                &client.group_mls_state(group_id),
            );
            same(
                window,
                "group commit delivery",
                &state.group_commit_delivery(group_id),
                &client.group_commit_delivery(group_id),
            );
            same(
                window,
                "maintenance status",
                &state.maintenance_status(group_id),
                &client.maintenance_status(group_id),
            );
            let mut component_ids = vec![ABSENT_APP_COMPONENT, PROTOCOL_COMPONENT];
            if let Some(Ok(components)) = state
                .groups
                .get(group_id)
                .map(|group| group.app_components.as_ref())
            {
                component_ids.extend(components.iter().map(|(id, _)| *id));
            }
            for component_id in component_ids {
                same(
                    window,
                    "group app component",
                    &state.group_app_component(group_id, component_id),
                    &client.group_app_component(group_id, component_id),
                );
            }
            if let Some(host_may_see) = state.host_may_see(group_id) {
                // `host_may_see_group`, which folds a failed lookup into
                // `false`, except a closed-storage failure inside the close
                // window, kept for `same`.
                let live = match client.is_device_group(group_id) {
                    Ok(is_device_group) => Ok(!is_device_group),
                    Err(error) if window.closed_inside() && closed(&error) => Err(error),
                    Err(_) => Ok(false),
                };
                same(window, "device-group visibility", &Ok(host_may_see), &live);
            }
        }
        read_afresh
    }
}

#[cfg(test)]
mod tests {
    use cgka_traits::StorageError;
    use cgka_traits::error::EngineError;

    use super::*;
    use crate::AccountError;

    /// A KeyPackage list is reused only while the database's KeyPackage
    /// write count and the engine's protocol profile are the ones it was read
    /// at, the system clock is inside its window (not moved back before the
    /// reading its lifetimes were judged at, not past the next lifetime
    /// bound), and the read fully succeeded with every lifetime check
    /// agreeing with that reading.
    #[test]
    fn a_key_package_list_holds_only_inside_its_validity() {
        use ProtocolProfile::{Current, Legacy};
        let owned = marmot_session::OwnedKeyPackages {
            key_packages: Vec::new(),
            checked_at: Timestamp(100),
            changes_at: Some(Timestamp(200)),
            skipped_undecodable: false,
            clock_moved: false,
        };
        let (_, validity) = key_package_answer(Ok(owned.clone()), Some(5), Current);
        assert!(validity.holds(Some(5), Current, Timestamp(150)));
        assert!(!validity.holds(Some(6), Current, Timestamp(150)));
        assert!(!validity.holds(None, Current, Timestamp(150)));
        assert!(!validity.holds(Some(5), Legacy, Timestamp(150)));
        assert!(!validity.holds(Some(5), Current, Timestamp(99)));
        assert!(!validity.holds(Some(5), Current, Timestamp(200)));
        let (_, closed) = key_package_answer(Ok(owned.clone()), None, Current);
        assert!(!closed.holds(None, Current, Timestamp(150)));
        let (_, skipped) = key_package_answer(
            Ok(marmot_session::OwnedKeyPackages {
                skipped_undecodable: true,
                ..owned.clone()
            }),
            Some(5),
            Current,
        );
        assert!(!skipped.holds(Some(5), Current, Timestamp(150)));
        let (_, moved) = key_package_answer(
            Ok(marmot_session::OwnedKeyPackages {
                clock_moved: true,
                ..owned
            }),
            Some(5),
            Current,
        );
        assert!(!moved.holds(Some(5), Current, Timestamp(150)));
        let (_, failed) = key_package_answer(Err(closed_storage()), Some(5), Current);
        assert!(!failed.holds(Some(5), Current, Timestamp(150)));
    }

    /// Only a fact about the group keeps a failed answer in a reused entry;
    /// a busy database clears without a write, so it never does.
    #[test]
    fn only_a_fact_about_the_group_settles_a_failure() {
        let group = GroupId::new(vec![0x11; 16]);
        let engine = |error| AppError::Account(AccountError::Engine(error));
        assert!(settled_failure(&engine(EngineError::GroupNotHydrated(
            group.clone()
        ))));
        assert!(settled_failure(&engine(EngineError::UnknownGroup(group))));
        assert!(settled_failure(&AppError::UnknownGroup("11".to_owned())));
        assert!(!settled_failure(&engine(EngineError::Storage(
            StorageError::Busy("locked".to_owned())
        ))));
        assert!(!settled_failure(&AppError::Storage(StorageError::Busy(
            "locked".to_owned()
        ))));
    }

    fn closed_storage() -> AppError {
        AppError::Account(AccountError::Engine(EngineError::Storage(
            StorageError::Closed("sqlite account storage is closed".to_owned()),
        )))
    }

    /// Whether the oracle rejects `published` against `live` in a window
    /// where storage was open at the publish (`open_at_publish`) and is
    /// closed now (`closed_now`).
    fn rejects(
        open_at_publish: bool,
        closed_now: bool,
        published: ReadAnswer<u8>,
        live: Result<u8, AppError>,
    ) -> bool {
        let storage_closed = std::sync::atomic::AtomicBool::new(closed_now);
        let window = oracle::Window {
            storage_open_at_publish: open_at_publish,
            storage_closed: &storage_closed,
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            oracle::same(window, "answer", &published, &live)
        }))
        .is_err()
    }

    /// Storage closing between the publish and the check lets through only
    /// a pair with a closed-storage error on one side: two successes still
    /// compare strictly.
    #[test]
    fn a_close_inside_the_window_still_compares_two_successes() {
        assert!(rejects(true, true, Ok(1), Ok(2)));
        assert!(!rejects(true, true, Ok(1), Err(closed_storage())));
        assert!(!rejects(true, true, Err(Arc::new(closed_storage())), Ok(1)));
    }

    /// Without a close inside the window, a closed-storage error on one side
    /// is a mismatch: storage already closed at the publish, or never closed.
    #[test]
    fn a_one_sided_closed_error_without_a_close_in_the_window_is_a_mismatch() {
        assert!(rejects(false, true, Ok(1), Err(closed_storage())));
        assert!(rejects(true, false, Ok(1), Err(closed_storage())));
    }

    /// The worker wakes when the first time-bound answer can change, each
    /// bound measured on its own clock, never sooner than a second and capped
    /// at `LONGEST_WALL_SLEEP` (15 m) so suspend delays expiries by at most
    /// that bound.
    #[test]
    fn the_deadline_measures_each_bound_on_its_own_clock() {
        let (sender, _) = read_state_channel();
        let mut publisher = ReadStatePublisher::new(sender, UploadsInFlight::default());
        let mono = tokio::time::Instant::now();
        assert_eq!(publisher.deadline(Timestamp(0), Timestamp(0), mono), None);
        publisher.groups_window.until = Some(Timestamp(1_100));
        assert_eq!(
            publisher.deadline(Timestamp(1_000), Timestamp(50_000), mono),
            Some(Duration::from_secs(100))
        );
        let owned = marmot_session::OwnedKeyPackages {
            key_packages: Vec::new(),
            checked_at: Timestamp(50_000),
            changes_at: Some(Timestamp(50_030)),
            skipped_undecodable: false,
            clock_moved: false,
        };
        let (_, validity) = key_package_answer(Ok(owned), Some(1), ProtocolProfile::Current);
        publisher.key_packages = Some(validity);
        assert_eq!(
            publisher.deadline(Timestamp(1_000), Timestamp(50_000), mono),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            publisher.deadline(Timestamp(1_100), Timestamp(50_000), mono),
            Some(Duration::from_secs(1)),
            "a bound the clock reached waits a second, not zero"
        );
        publisher.groups_window.until = None;
        assert_eq!(
            publisher.deadline(Timestamp(0), Timestamp(50_010), mono),
            Some(Duration::from_secs(20))
        );
        // A recovery status's KeyPackage bound is on the system clock too.
        publisher.groups_key_packages.until = Some(Timestamp(50_015));
        assert_eq!(
            publisher.deadline(Timestamp(50_014), Timestamp(50_010), mono),
            Some(Duration::from_secs(5))
        );
        // Far-future wall/system bounds cap at LONGEST_WALL_SLEEP (15 m) so a
        // wall-clock jump while the monotonic clock pauses during suspend
        // rechecks within 15 m.
        publisher.key_packages = None;
        publisher.groups_key_packages.until = None;
        publisher.groups_window.until = Some(Timestamp(10_000));
        assert_eq!(
            publisher.deadline(Timestamp(1_000), Timestamp(1_000), mono),
            Some(crate::runtime::account_worker::LONGEST_WALL_SLEEP)
        );
        assert!(
            publisher.deadline_passed(Timestamp(10_000), Timestamp(1_000)),
            "once wall time jumps past the expiry during suspend, the recheck rebuilds"
        );
    }

    /// While `unsettled` or `unsettled_account` is set, `ReadStatePublisher::deadline`
    /// retries starting at 15 s and backs off exponentially to `LONGEST_WALL_SLEEP`
    /// (15 m). Unrelated publishes before the armed retry deadline neither push
    /// it back nor advance the backoff early, and settling or `forget_inputs`
    /// clears it immediately (mdk#2923, mdk#3265).
    #[test]
    fn unsettled_read_state_deadline_backs_off_exponentially_and_resets_on_settle() {
        let (sender, _) = read_state_channel();
        let mut publisher = ReadStatePublisher::new(sender, UploadsInFlight::default());
        let mut now = tokio::time::Instant::now();

        // Both flags clear -> no retry deadline.
        publisher.update_unsettled_retry(now);
        assert_eq!(publisher.deadline(Timestamp(0), Timestamp(0), now), None);

        // `unsettled_account` arms 15 s, then doubles up to LONGEST_WALL_SLEEP (900 s).
        publisher.unsettled_account = true;
        let expected_secs = [15, 30, 60, 120, 240, 480, 900, 900];
        for secs in expected_secs {
            publisher.update_unsettled_retry(now);
            assert_eq!(
                publisher.deadline(Timestamp(0), Timestamp(0), now),
                Some(Duration::from_secs(secs)),
                "expected {secs} s backoff step"
            );
            // An unrelated publish mid-wait keeps the remaining time and delay intact.
            let mid = now + Duration::from_secs(5);
            publisher.update_unsettled_retry(mid);
            assert_eq!(
                publisher.deadline(Timestamp(0), Timestamp(0), mid),
                Some(Duration::from_secs(secs - 5)),
                "unrelated publish mid-wait must preserve deadline and backoff step"
            );
            now += Duration::from_secs(secs);
        }

        // Settling clears the retry immediately; a later failure starts at 15 s again.
        publisher.unsettled_account = false;
        publisher.update_unsettled_retry(now);
        assert_eq!(publisher.deadline(Timestamp(0), Timestamp(0), now), None);

        // Group-level `unsettled` also arms the 15 s retry and takes `min` with time bounds.
        publisher.unsettled = true;
        publisher.update_unsettled_retry(now);
        assert_eq!(
            publisher.deadline(Timestamp(0), Timestamp(0), now),
            Some(Duration::from_secs(15))
        );
        publisher.groups_window.until = Some(Timestamp(1_005));
        assert_eq!(
            publisher.deadline(Timestamp(1_000), Timestamp(0), now),
            Some(Duration::from_secs(5)),
            "an earlier time-bound deadline still wins over the 15 s unsettled retry"
        );
        publisher.groups_window.until = Some(Timestamp(1_100));
        assert_eq!(
            publisher.deadline(Timestamp(1_000), Timestamp(0), now),
            Some(Duration::from_secs(15)),
            "the 15 s unsettled retry wins over a later time-bound deadline"
        );

        // `forget_inputs` resets unsettled state and backoff on client reopen.
        publisher.forget_inputs();
        publisher.groups_window.until = None;
        assert!(!publisher.unsettled);
        assert!(!publisher.unsettled_account);
        assert_eq!(publisher.deadline(Timestamp(0), Timestamp(0), now), None);
    }

    /// A skip holds only while both clocks stay inside the window the
    /// published answers were judged in (mdk#3805): a bound ahead that the
    /// clock reaches, and a clock set back before the reading, which can
    /// bring an expired bound (a KeyPackage's `not_before`) back into force,
    /// both make the next publish rebuild.
    #[test]
    fn a_clock_set_back_or_past_a_bound_ends_the_skip() {
        let (sender, _) = read_state_channel();
        let mut publisher = ReadStatePublisher::new(sender, UploadsInFlight::default());
        assert!(!publisher.deadline_passed(Timestamp(0), Timestamp(0)));
        publisher.groups_window.from = Timestamp(1_000);
        publisher.groups_window.until = Some(Timestamp(1_100));
        assert!(!publisher.deadline_passed(Timestamp(1_050), Timestamp(0)));
        assert!(publisher.deadline_passed(Timestamp(1_100), Timestamp(0)));
        assert!(publisher.deadline_passed(Timestamp(999), Timestamp(0)));
        publisher.groups_window.until = None;
        assert!(!publisher.deadline_passed(Timestamp(5_000), Timestamp(0)));
        assert!(publisher.deadline_passed(Timestamp(999), Timestamp(0)));

        publisher.groups_window.from = Timestamp(0);
        let owned = marmot_session::OwnedKeyPackages {
            key_packages: Vec::new(),
            checked_at: Timestamp(50_000),
            changes_at: Some(Timestamp(50_030)),
            skipped_undecodable: false,
            clock_moved: false,
        };
        let (_, validity) = key_package_answer(Ok(owned), Some(1), ProtocolProfile::Current);
        publisher.key_packages = Some(validity);
        assert!(!publisher.deadline_passed(Timestamp(0), Timestamp(50_010)));
        assert!(publisher.deadline_passed(Timestamp(0), Timestamp(49_999)));
        assert!(publisher.deadline_passed(Timestamp(0), Timestamp(50_030)));
        publisher.groups_key_packages.from = Timestamp(50_020);
        assert!(publisher.deadline_passed(Timestamp(0), Timestamp(50_010)));
    }

    fn read_fixture() -> impl Future<Output = (tempfile::TempDir, crate::MarmotApp, AppClient)> {
        crate::client::boxed(|| async {
            let dir = tempfile::tempdir().unwrap();
            marmot_account::AccountHome::open(dir.path())
                .create_account("alice")
                .unwrap();
            let app = crate::MarmotApp::with_relay(dir.path(), "wss://relay.example")
                .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()));
            let client = app.client("alice").await.unwrap();
            (dir, app, client)
        })
    }

    fn create_group<'a>(
        client: &'a mut AppClient,
        name: &'a str,
    ) -> impl Future<Output = GroupId> + 'a {
        crate::client::boxed(|| async move {
            client
                .create_group(name, &[])
                .await
                .unwrap()
                .operation
                .unwrap()
        })
    }

    /// A mark opens the gate for the whole account, but unchanged groups
    /// should keep the validity map as well as the subscriber's snapshot.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn steady_rechecks_keep_the_first_snapshots_group_maps() {
        let (_dir, _app, mut client) = read_fixture().await;
        let marked = create_group(&mut client, "marked").await;
        for size in [36, 64] {
            for _ in client.state.groups.len()..size {
                create_group(&mut client, "other").await;
            }
            let (sender, reader) = read_state_channel();
            client.start_read_state(sender, UploadsInFlight::default());
            client.close_read_state_unit();
            client.publish_read_state();
            let state = client.subscribe_read_state().unwrap();
            let first = Arc::clone(&state.borrow());
            assert_eq!(first.version, 1);
            assert_eq!(first.groups.len(), size);
            // A replacement map must allocate while the old one still owns
            // this slot. Compare addresses without dereferencing a stale one.
            let validity = || {
                let publisher = client.read_state_publisher().unwrap();
                std::ptr::from_ref(&publisher.entries[&marked])
            };
            let original = validity();
            let check = || {
                client.publish_read_state();
                assert!(!state.has_changed().unwrap());
                assert!(Arc::ptr_eq(&first, &state.borrow()));
                assert_eq!(original, validity());
            };
            client.mark_read_state_groups_dirty([&marked]);
            check();
            client.mark_read_state_recheck();
            check();
            assert_eq!(reader.counts().scoped_builds(), 2);
            client.mark_read_state_dirty();
            check();
        }
    }

    /// A group entry holds only while the system clock is inside the window
    /// its recovery status's reinvite KeyPackages leave it in: from the
    /// reading they were judged at until the first `not_after`, exclusive.
    /// Nothing else about the group moves here, so the window alone decides
    /// (mdk#3273 PR 8).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_entry_holds_only_inside_its_key_package_window() {
        let (_dir, _app, mut client) = read_fixture().await;
        let group = create_group(&mut client, "windowed").await;
        let record = client
            .state
            .groups
            .iter()
            .find(|record| record.group_id_hex == hex::encode(group.as_slice()))
            .unwrap()
            .clone();
        let generation = client
            .runtime
            .group_change_generations(std::iter::once(&group))
            .remove(0);
        let settled = |value| Fact {
            value,
            settled: true,
        };
        let validity = EntryValidity {
            generation: generation.clone(),
            maintenance_paused: false,
            window: WallClockWindow::ALWAYS,
            key_packages: WallClockWindow {
                from: Timestamp(1_000),
                until: Some(Timestamp(2_000)),
            },
            notices: None,
            recovery_facts: OwnFacts {
                host_may_see: settled(true),
                unrecoverable: settled(false),
            },
            reusable: true,
        };
        let holds_at = |system_now| {
            validity.holds(
                &generation,
                &record,
                &record,
                false,
                Timestamp(0),
                Timestamp(system_now),
            )
        };
        assert!(holds_at(1_000));
        assert!(holds_at(1_999), "just before not_after");
        assert!(!holds_at(2_000), "at not_after");
        assert!(
            !holds_at(999),
            "a system clock moved back before the reading"
        );
    }

    /// A publish judges a kept group entry's KeyPackage window against the
    /// system-clock reading it took, and rebuilds the group's answers once
    /// that reading is past the window (mdk#3273 PR 8). The window is planted
    /// to end no later than that reading and to hold every other time the
    /// publish has at hand: the account's wall clock, an hour back; the owned
    /// KeyPackage list's judged reading, two hours back; and the window's
    /// own start. The published answers carry a marker no rebuild gives, so
    /// they stay only while the entry is kept. Readings are whole seconds,
    /// so this says nothing of a system reading kept from an earlier publish
    /// in the same second.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_publish_rebuilds_an_entry_once_its_key_package_window_ends() {
        use cgka_traits::engine::SendIntent;
        use cgka_traits::storage::{
            OutboundIntentStorage as _, OwnCommitBaseline, OwnCommitIntent, ReinviteRetry,
        };

        let (_dir, app, mut client) = read_fixture().await;
        client.publish_key_package().await.unwrap();
        let group = create_group(&mut client, "windowed").await;
        // A retained reinvite of Alice's own live KeyPackage, which the
        // group's recovery status judges against the system clock.
        let key_package = client.durably_owned_key_packages().unwrap().remove(0);
        app.account_storage("alice")
            .unwrap()
            .put_own_commit_intent(&OwnCommitIntent {
                commit_id: cgka_traits::MessageId::new(vec![0xc1; 32]),
                group_id: group.clone(),
                source_epoch: cgka_traits::EpochId(0),
                intent: SendIntent::Invite {
                    group_id: group.clone(),
                    key_packages: vec![key_package],
                    initial_admins: vec![],
                },
                baseline: OwnCommitBaseline::None,
                reinvite: Some(ReinviteRetry::default()),
                reissue_attempts: 0,
                created_at_ms: 0,
            })
            .unwrap();
        // The account's wall clock, an hour behind the system clock from
        // the first publish on, so the entry's wall-clock window holds it.
        struct BehindClock(u64);
        impl marmot_session::WallClock for BehindClock {
            fn now(&self) -> Timestamp {
                Timestamp(self.0)
            }
            fn now_ms(&self) -> u64 {
                self.0 * 1_000
            }
        }
        *client.runtime = client.runtime.with_maintenance_sources(
            Arc::new(BehindClock(system_clock_now().0 - 3_600)),
            Arc::new(marmot_session::SystemMonotonicClock::default()),
            Arc::new(marmot_session::OsEntropy),
        );

        let (sender, _reader) = read_state_channel();
        let mut publisher = ReadStatePublisher::new(sender, UploadsInFlight::default());
        assert!(publisher.publish(&client));
        let window = publisher.entries[&group].key_packages;
        assert!(
            window.until.is_some_and(|until| until > system_clock_now()),
            "the live reinvite bounds the entry: {window:?}"
        );
        assert!(publisher.current().groups[&group].recovery_status.is_ok());

        let mut marked = None;
        publisher.sender.send_modify(|state| {
            let published = &state.groups[&group];
            let mut answers = GroupAnswers::clone(published);
            answers.recovery_status = Err(Arc::new(AppError::UnknownGroup("marker".to_owned())));
            let answers = Arc::new(answers);
            let mut groups = HashMap::clone(&state.groups);
            groups.insert(group.clone(), Arc::clone(&answers));
            marked = Some(answers);
            *state = Arc::new(ReadState {
                version: state.version,
                valid_until: state.valid_until,
                account: Arc::clone(&state.account),
                groups: Arc::new(groups),
                reinit_lineage_heads: Arc::clone(&state.reinit_lineage_heads),
            });
        });
        let marked = marked.unwrap();
        let keeps_marker = |publisher: &ReadStatePublisher| {
            Arc::ptr_eq(&publisher.current().groups[&group], &marked)
        };

        publisher.publish(&client);
        assert!(
            keeps_marker(&publisher),
            "an entry inside its window is kept"
        );

        // The window ends at or before the reading the next publish takes,
        // and holds every earlier time: the owned list's judged reading is
        // moved two hours back, where the list still holds.
        let reading = system_clock_now();
        publisher.entries.get_mut(&group).unwrap().key_packages = WallClockWindow {
            from: Timestamp(0),
            until: Some(reading),
        };
        publisher.key_packages.as_mut().unwrap().window.from = Timestamp(reading.0 - 7_200);
        assert!(publisher.publish(&client));
        assert!(
            publisher.key_packages_reused,
            "the owned list is kept with its earlier reading"
        );
        assert!(
            !keeps_marker(&publisher),
            "an entry past its window is rebuilt"
        );
        assert!(publisher.current().groups[&group].recovery_status.is_ok());
        assert_eq!(
            publisher.entries[&group].key_packages.until, window.until,
            "the rebuilt entry is bounded by the live KeyPackage again"
        );
    }

    /// Before the worker's first publish a read is sent to the worker; once
    /// storage is closed every read answers so, whatever was published; and
    /// a worker gone answers as its closed lane would.
    #[test]
    fn a_reader_answers_from_a_published_version_only() {
        let open = AtomicBool::new(false);
        let closed = AtomicBool::new(true);
        let (ReadStateSender { sender, .. }, reader) = read_state_channel();
        assert!(reader.version(&open).unwrap().is_none());
        assert!(matches!(
            reader.version(&closed),
            Err(AppError::Storage(StorageError::Closed(_)))
        ));
        let published = {
            let empty = reader.receiver.borrow();
            Arc::new(ReadState {
                version: 1,
                valid_until: None,
                account: Arc::clone(&empty.account),
                groups: Arc::clone(&empty.groups),
                reinit_lineage_heads: Arc::default(),
            })
        };
        sender.send_replace(Arc::clone(&published));
        let state = reader.version(&open).unwrap().unwrap();
        assert!(Arc::ptr_eq(&state, &published));
        assert!(matches!(
            reader.version(&closed),
            Err(AppError::Storage(StorageError::Closed(_)))
        ));
        drop(sender);
        assert!(matches!(
            reader.version(&open),
            Err(AppError::TransportClosed)
        ));
    }

    /// A watch handed out from A has seen the status published there and no
    /// more, as a subscription made at that publish would have: a change sent
    /// since that publish wakes it.
    #[tokio::test]
    async fn a_backup_restore_watch_wakes_for_a_change_since_its_publish() {
        let published = BackupRestoreStatus {
            revision: 1,
            ..Default::default()
        };
        let (updates, _) = watch::channel(published.clone());
        let snapshot = |version, backup_restore_status| ReadState {
            version,
            valid_until: None,
            account: Arc::new(AccountAnswers {
                backup_restore_status,
                backup_restore_updates: updates.subscribe(),
                ..empty_account_answers()
            }),
            groups: Arc::default(),
            reinit_lineage_heads: Arc::default(),
        };
        let state = snapshot(1, published.clone());
        assert!(!state.watch_backup_restore().receiver.has_changed().unwrap());

        let later = BackupRestoreStatus {
            phase: crate::BackupRestorePhase::Discovering,
            revision: 2,
            ..Default::default()
        };
        updates.send_replace(later.clone());
        assert_eq!(state.backup_restore_status(), published);
        let mut watch = state.watch_backup_restore();
        assert!(watch.receiver.has_changed().unwrap());
        assert_eq!(watch.changed().await.unwrap(), later);

        // A version is published before the channel announces its status.
        // A watch handed out from it in between has seen that status: it
        // shows it, and its announcement is no news. Only a later one is.
        use futures::FutureExt as _;
        let announced = BackupRestoreStatus {
            phase: crate::BackupRestorePhase::Cancelled,
            revision: 3,
            ..Default::default()
        };
        let state = snapshot(2, announced.clone());
        let mut watch = state.watch_backup_restore();
        assert_eq!(watch.snapshot(), announced);
        updates.send_replace(announced.clone());
        assert!(watch.changed().now_or_never().is_none());
        assert_eq!(watch.snapshot(), announced);
        let next = BackupRestoreStatus {
            phase: crate::BackupRestorePhase::Discovering,
            revision: 4,
            ..Default::default()
        };
        updates.send_replace(next.clone());
        assert_eq!(watch.changed().await.unwrap(), next);
    }

    /// A read whose groups come from stored rows waits for a version that
    /// holds them, here by listing them quarantined, and for no group whose
    /// stored row is gone: resolving at once before the first publish and
    /// for a forgotten group, and on the publish that holds a stored one.
    #[tokio::test]
    async fn a_wait_for_stored_groups_ends_on_the_version_that_holds_them() {
        use futures::FutureExt as _;
        let open = AtomicBool::new(false);
        let group = GroupId::new(vec![0x31; 16]);
        let quarantined = |account: &mut AccountAnswers| {
            account.quarantined_groups = vec![AppQuarantinedGroup {
                group_id_hex: hex::encode(group.as_slice()),
                reason: crate::AppGroupHydrationQuarantineReason::OpenMlsGroupMissing,
            }];
        };
        let (publisher, reader) = read_state_channel();
        let group_ids = std::slice::from_ref(&group);
        let unexpected = |_: Vec<GroupId>| -> std::future::Ready<Result<Vec<GroupId>, AppError>> {
            panic!("a held group needs no storage read")
        };
        reader
            .holding(&open, group_ids, unexpected)
            .now_or_never()
            .expect("no wait before the first publish")
            .expect("before the first publish the reads go to the worker");

        publisher.publish_for_test(|_| {});
        reader
            .holding(&open, group_ids, |_| std::future::ready(Ok(Vec::new())))
            .now_or_never()
            .expect("no wait for a group whose stored row is gone")
            .expect("a group whose stored row is gone is not waited for");

        let mut waiting =
            Box::pin(reader.holding(&open, group_ids, |waiting| std::future::ready(Ok(waiting))));
        assert!(
            futures::poll!(&mut waiting).is_pending(),
            "a stored group not yet in A is waited for"
        );
        publisher.publish_for_test(|_| {});
        assert!(futures::poll!(&mut waiting).is_pending());
        publisher.publish_for_test(quarantined);
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("the version that holds it ends the wait")
            .unwrap();
        reader
            .holding(&open, group_ids, unexpected)
            .now_or_never()
            .expect("no wait for a held group")
            .expect("a quarantined group is held");

        let closed = AtomicBool::new(true);
        assert!(matches!(
            reader
                .holding(&closed, group_ids, unexpected)
                .now_or_never()
                .expect("no wait once storage closes"),
            Err(AppError::Storage(StorageError::Closed(_)))
        ));
    }

    /// `mark_read_state_recovery()` skips with zero reads when recovery inputs
    /// still hold, refreshes only `read_recovery()` and notice-changed group
    /// entries when an epoch gap parks (zero account-answer reads, unrelated
    /// group entries kept, oracle green), and keeps `AccountAnswers` untouched
    /// on non-notice epoch-gap writes (mdk#3941).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_recovery_mark_skips_when_unchanged_and_updates_only_recovery_when_notices_change() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

        static ACCOUNT_READS: AtomicUsize = AtomicUsize::new(0);
        fn trace(event: rusqlite::trace::TraceEvent<'_>) {
            if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event
                && (sql.contains("app_prepared_group_image_upload")
                    || sql.contains("chat_history_imports"))
            {
                ACCOUNT_READS.fetch_add(1, AtomicOrdering::Relaxed);
            }
        }

        let (_dir, app, mut client) = read_fixture().await;
        let affected = create_group(&mut client, "affected-gap").await;
        let unaffected = create_group(&mut client, "unaffected-gap").await;
        let (sender, reader) = read_state_channel();
        let counts = reader.counts();
        client.start_read_state(sender, UploadsInFlight::default());
        let state = client.subscribe_read_state().unwrap();
        client.close_read_state_unit();
        client.publish_read_state_without_oracle();
        let initial = Arc::clone(&state.borrow());

        let traced = [
            client.engine_storage.clone(),
            app.account_storage("alice").unwrap(),
        ];
        let trace_all = |on: bool| {
            for storage in &traced {
                storage
                    .trace_queries_for_test(
                        if on {
                            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT
                        } else {
                            rusqlite::trace::TraceEventCodes::empty()
                        },
                        on.then_some(trace as fn(rusqlite::trace::TraceEvent<'_>)),
                    )
                    .unwrap();
            }
        };

        // 1. Unchanged recovery inputs: `mark_read_state_recovery` skips without
        // running either a full or scoped build.
        let (skipped_before, full_before, scoped_before) = (
            counts.skipped(),
            counts.full_builds(),
            counts.scoped_builds(),
        );
        ACCOUNT_READS.store(0, AtomicOrdering::Relaxed);
        client.mark_read_state_recovery();
        trace_all(true);
        assert!(!client.publish_read_state_without_oracle());
        trace_all(false);
        assert_eq!(ACCOUNT_READS.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(counts.skipped(), skipped_before + 1);
        assert_eq!(counts.full_builds(), full_before);
        assert_eq!(counts.scoped_builds(), scoped_before);
        assert!(Arc::ptr_eq(&initial, &state.borrow()));

        // `publish_pending_read_state` also counts a tagged runner turn when it
        // fast-skips (either with no mark or with an unchanged recovery mark)
        // without calling `publish_read_state`, and clears the tag so it cannot
        // spill into a later publish (mdk#4264).
        let runner_skipped_before = counts.runner_turn_skipped();
        let runner_full_before = counts.runner_turn_full();
        let runner_scoped_before = counts.runner_turn_scoped();
        ACCOUNT_READS.store(0, AtomicOrdering::Relaxed);
        client.note_read_state_runner_turn();
        client.mark_read_state_recovery();
        trace_all(true);
        client.publish_pending_read_state();
        client.note_read_state_runner_turn();
        client.publish_pending_read_state();
        trace_all(false);
        assert_eq!(ACCOUNT_READS.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(counts.runner_turn_skipped(), runner_skipped_before + 2);
        assert_eq!(counts.runner_turn_full(), runner_full_before);
        assert_eq!(counts.runner_turn_scoped(), runner_scoped_before);
        assert_eq!(counts.skipped(), skipped_before + 1);

        // 2. Non-notice write to `account_recovery_epoch_gaps` (arming an active
        // gap): bumps `recovery_notice_write_count`, runs a scoped build with 0
        // account-answer reads and 0 group-entry rebuilds, and keeps the version.
        let storage = app.account_storage("alice").unwrap();
        let epoch = client.runtime.group_record(&affected).unwrap().epoch.0;
        storage
            .app_storage()
            .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
                group_id_hex: hex::encode(affected.as_slice()),
                stalled_epoch: epoch,
            }])
            .unwrap();
        ACCOUNT_READS.store(0, AtomicOrdering::Relaxed);
        client.mark_read_state_recovery();
        trace_all(true);
        assert!(!client.publish_read_state_without_oracle());
        trace_all(false);
        assert_eq!(ACCOUNT_READS.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(counts.full_builds(), full_before);
        assert_eq!(counts.scoped_builds(), scoped_before + 1);
        assert_eq!(counts.runner_turn_skipped(), runner_skipped_before + 2);
        assert_eq!(counts.runner_turn_scoped(), runner_scoped_before);
        assert_eq!(counts.runner_turn_full(), runner_full_before);
        assert!(Arc::ptr_eq(&initial, &state.borrow()));

        // Subsequent `mark_read_state_recovery` skips again once the new count is held.
        client.mark_read_state_recovery();
        assert!(!client.publish_read_state_without_oracle());
        assert_eq!(counts.skipped(), skipped_before + 2);

        // 3. Parking the epoch gap updates both `AccountRecoveryStatus` and the
        // affected group's `GroupRecoveryStatus` via a scoped build (0 full
        // builds, 0 account-answer reads, unaffected group Arc kept, oracle green).
        let gap_id = storage
            .app_storage()
            .pending_recovery_demands()
            .unwrap()
            .into_iter()
            .find(|demand| demand.cause == storage_sqlite::RecoveryCause::EpochGap)
            .expect("armed epoch gap")
            .ticket
            .id;
        crate::client::history_recovery::history_notices::park_recovery_for_test(&storage, gap_id);
        ACCOUNT_READS.store(0, AtomicOrdering::Relaxed);
        client.mark_read_state_recovery();
        trace_all(true);
        assert!(client.publish_read_state_without_oracle());
        trace_all(false);
        let parked = Arc::clone(&state.borrow());
        assert_eq!(ACCOUNT_READS.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(counts.full_builds(), full_before);
        assert_eq!(counts.scoped_builds(), scoped_before + 2);
        assert!(parked.version > initial.version);
        assert!(
            !parked.account_recovery_status().unwrap().notices.is_empty(),
            "parked notice must publish into AccountRecoveryStatus"
        );
        assert!(
            parked
                .group_recovery_status(&affected)
                .unwrap()
                .unwrap()
                .history_may_be_incomplete,
            "parked notice must publish into affected GroupRecoveryStatus"
        );
        assert!(
            !Arc::ptr_eq(&initial.groups[&affected], &parked.groups[&affected]),
            "affected group entry must rebuild"
        );
        assert!(
            Arc::ptr_eq(&initial.groups[&unaffected], &parked.groups[&unaffected]),
            "unrelated group entry must be kept"
        );
        oracle::check(&client, &parked, None, None, true);
        let recovery_answer = client.read_state.as_ref().unwrap().lock().unwrap();
        oracle::recovery(&client, &parked, recovery_answer.recovery.as_ref(), true);
    }

    /// Publishing read state after `close_storage()` completes on a 0-group
    /// account (both as an initial publish and as a subsequent publish) and on
    /// a 1-group account satisfies the oracle: on a 0-group account
    /// `ReadState::co_members` answers `Ok([])` from memory while live
    /// `co_member_groups()` hits closed account storage, and production
    /// readers fail closed in `ReadStateReader::version` before reaching it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn publish_after_close_storage_satisfies_oracle_with_and_without_groups() {
        // 0-group account: initial publish while open, then publish after close.
        let (_dir, app, mut client) = read_fixture().await;
        let (sender, reader) = read_state_channel();
        client.start_read_state(sender, UploadsInFlight::default());
        app.close_storage().unwrap();
        client.publish_read_state();
        assert!(matches!(
            reader.version(&app.inner.storage_closed),
            Err(AppError::Storage(StorageError::Closed(_)))
        ));

        // 0-group account: first publish happens after storage is already closed.
        let (_dir, app, mut client) = read_fixture().await;
        app.close_storage().unwrap();
        let (sender, reader) = read_state_channel();
        client.start_read_state(sender, UploadsInFlight::default());
        assert!(matches!(
            reader.version(&app.inner.storage_closed),
            Err(AppError::Storage(StorageError::Closed(_)))
        ));

        // 1-group account: publish after close also satisfies every per-group check.
        let (_dir, app, mut client) = read_fixture().await;
        let _group = create_group(&mut client, "closed").await;
        let (sender, reader) = read_state_channel();
        client.start_read_state(sender, UploadsInFlight::default());
        app.close_storage().unwrap();
        client.publish_read_state();
        assert!(matches!(
            reader.version(&app.inner.storage_closed),
            Err(AppError::Storage(StorageError::Closed(_)))
        ));
    }
}
