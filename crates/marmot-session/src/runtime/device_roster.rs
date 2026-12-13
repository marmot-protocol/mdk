//! This device's reads and writes of its device group's roster (mdk#2628):
//! its slot there, the roster as the merged group state holds it, the gate
//! its roster commits wait behind, and the sends.
//!
//! Device entries have one write path (3.4, 3.6, 3.1d):
//! [`AccountDeviceRuntime::edit_device_roster_entry`], a commit that replaces
//! one entry. Slot announcements, the tag signature key and the host's device
//! edits all use it. Rejected-slot records (3.1d's expiry and 3.2's sign-in
//! rejections) go through [`AccountDeviceRuntime::send_device_roster_update`]
//! and never touch a device entry.
//!
//! `SetDevice` replaces an entry whole, so a commit computed from an older
//! read would put back whatever a sibling or an earlier commit of this device
//! changed in that entry. The edit is sent as
//! [`SendIntent::ReplaceDeviceEntry`], which names the entry it read: the
//! engine stages it only while the slot still holds that entry, whenever it
//! prepares the commit (after the send settles convergence input, when a
//! queued copy drains, or when it re-issues the edit after a lost fork). The
//! edit is also sent only while the device group is stable and nothing else
//! of this device's is in flight there. A blocked edit sends nothing; the
//! caller retries or reports it.
//!
//! A device keeps its own entry's `client` and `platform` current itself
//! ([`DeviceSelfReport`]), and its `history_key` (4.1, generated on first
//! use); each announcement of its KeyPackage writes them.
//!
//! The account entry (4.4a: the backup writer and the recovery key's public
//! half) has its own write path the same way,
//! [`AccountDeviceRuntime::edit_roster_account_entry`], sent as
//! [`SendIntent::ReplaceAccountEntry`] naming the entry it read.

use cgka_traits::app_components::{
    AccountEntryV1, AppComponentData, DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1,
    DeviceRosterOperationV1, DeviceRosterUpdateV1, DeviceRosterV1, DeviceSlotId,
    decode_device_roster_v1, encode_device_roster_update_v1,
};
use cgka_traits::engine::SendIntent;
use cgka_traits::{EngineError, EpochState, FanoutMlsState, GroupId, TransportAdapter};

use marmot_forensics::AuditEventContext;

use super::{AccountDeviceEffects, AccountDeviceRuntime, TRACE_TARGET};
use crate::error::{AccountError, AccountResult};
use crate::key_package::KeyPackagePublisher;
use crate::routing::TransportRoutingPolicy;
use crate::session::SessionError;

/// What [`AccountDeviceRuntime::edit_device_roster_entry`] or
/// [`AccountDeviceRuntime::edit_roster_account_entry`] did.
#[derive(Debug)]
pub enum DeviceRosterEdit {
    /// The roster commit was staged and sent, or queued until the device
    /// group settles.
    Committed(Box<AccountDeviceEffects>),
    /// The entry already reads as edited; nothing was sent.
    Unchanged,
    /// Nothing was sent.
    Blocked(DeviceRosterEditBlocked),
}

/// Why a roster edit sent nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceRosterEditBlocked {
    /// The device group's roster cannot be read.
    Unreadable,
    /// The roster holds no entry for the slot.
    NoEntry,
    /// The device group cannot take a commit from this device now: it is
    /// not stable, is held, quarantined or settling, an earlier change of
    /// this device's there is still queued or unconfirmed, or a commit the
    /// send settled first changed the entry this edit read.
    Busy,
}

/// What this device says about itself in its own roster entry (mdk#2628
/// 3.6): the client it runs and the platform it runs on. Empty says nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceSelfReport {
    pub client: String,
    pub platform: String,
}

impl DeviceSelfReport {
    pub(super) fn apply(&self, entry: &mut DeviceEntryV1) {
        entry.client.clone_from(&self.client);
        entry.platform.clone_from(&self.platform);
    }
}

impl DeviceRosterEditBlocked {
    /// A privacy-safe name for traces and errors.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Unreadable => "device_group_unreadable",
            Self::NoEntry => "no_roster_entry",
            Self::Busy => "device_group_busy",
        }
    }
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    /// Set what this device says about itself in its own roster entry. The
    /// next announcement writes it when it differs; each value must fit the
    /// roster's 64-byte bound.
    pub fn set_device_self_report(&mut self, report: DeviceSelfReport) {
        self.device_self_report = report;
    }

    /// Replace the entry of `slot` in the roster of `group_id` with `edit`
    /// applied to it, in one commit. Every other field, and every other
    /// entry, stays as the roster holds it. `held` lists groups the host is
    /// holding back from commits. A label/settings change must supply a
    /// present fresh rename id; other edits preserve the id. The caller's
    /// supplied id is preserved for its write-ahead recovery record (D86).
    /// Invalid marker changes return [`AccountError::InvalidDeviceRosterEdit`]
    /// before staging or publication.
    pub async fn edit_device_roster_entry(
        &mut self,
        group_id: &GroupId,
        slot: &DeviceSlotId,
        held: &[GroupId],
        edit: impl FnOnce(&mut DeviceEntryV1),
    ) -> AccountResult<DeviceRosterEdit> {
        let Some(mut roster) = self.merged_device_roster(group_id) else {
            return Ok(DeviceRosterEdit::Blocked(
                DeviceRosterEditBlocked::Unreadable,
            ));
        };
        let Some(current) = roster.devices.remove(slot) else {
            return Ok(DeviceRosterEdit::Blocked(DeviceRosterEditBlocked::NoEntry));
        };
        let mut entry = current.clone();
        edit(&mut entry);
        // D86: user edits must carry the fresh id their caller retained before
        // publication. Never invent one here or let a generic caller bypass it.
        let user_values_changed =
            entry.label != current.label || entry.settings != current.settings;
        if user_values_changed
            && (entry.rename_id.is_none() || entry.rename_id == current.rename_id)
        {
            return Err(AccountError::InvalidDeviceRosterEdit);
        }
        if !user_values_changed && entry.rename_id != current.rename_id {
            return Err(AccountError::InvalidDeviceRosterEdit);
        }
        if entry == current {
            return Ok(DeviceRosterEdit::Unchanged);
        }
        if let Some(blocker) = self.device_group_commit_blocker(group_id, held)? {
            // A device-entry edit that keeps waiting here holds back what it
            // carries, such as a KeyPackage announcement, so say why.
            tracing::debug!(
                target: TRACE_TARGET,
                method = "edit_device_roster_entry",
                blocker,
                "the device group takes no commit from this device yet"
            );
            return Ok(DeviceRosterEdit::Blocked(DeviceRosterEditBlocked::Busy));
        }
        let intent = SendIntent::ReplaceDeviceEntry {
            group_id: group_id.clone(),
            slot: *slot,
            expected: Box::new(current),
            entry: Box::new(entry),
        };
        let staged = match self.session.send(intent).await {
            Ok(staged) => staged,
            Err(SessionError::Engine(EngineError::DeviceEntryChanged { .. })) => {
                return Ok(DeviceRosterEdit::Blocked(DeviceRosterEditBlocked::Busy));
            }
            Err(error) => return Err(error.into()),
        };
        Ok(DeviceRosterEdit::Committed(Box::new(
            self.publish_session_effects(staged).await?,
        )))
    }

    /// Replace the account entry in the roster of `group_id` with `edit`
    /// applied to it, in one commit, as [`Self::edit_device_roster_entry`]
    /// replaces a device entry: only while the roster still holds the entry
    /// this edit read, and only while the device group takes a commit from
    /// this device. Every device entry and rejection stays as it is.
    pub async fn edit_roster_account_entry(
        &mut self,
        group_id: &GroupId,
        held: &[GroupId],
        edit: impl FnOnce(&mut AccountEntryV1),
    ) -> AccountResult<DeviceRosterEdit> {
        let Some(roster) = self.merged_device_roster(group_id) else {
            return Ok(DeviceRosterEdit::Blocked(
                DeviceRosterEditBlocked::Unreadable,
            ));
        };
        let current = roster.account;
        let mut entry = current.clone();
        edit(&mut entry);
        if entry == current {
            return Ok(DeviceRosterEdit::Unchanged);
        }
        if !self.device_group_takes_commit(group_id, held)? {
            return Ok(DeviceRosterEdit::Blocked(DeviceRosterEditBlocked::Busy));
        }
        let intent = SendIntent::ReplaceAccountEntry {
            group_id: group_id.clone(),
            expected: Box::new(current),
            entry: Box::new(entry),
        };
        let staged = match self.session.send(intent).await {
            Ok(staged) => staged,
            Err(SessionError::Engine(
                EngineError::AccountEntryChanged { .. } | EngineError::AccountEntryUnsettled { .. },
            )) => {
                return Ok(DeviceRosterEdit::Blocked(DeviceRosterEditBlocked::Busy));
            }
            Err(error) => return Err(error.into()),
        };
        Ok(DeviceRosterEdit::Committed(Box::new(
            self.publish_session_effects(staged).await?,
        )))
    }

    /// The public half of this device's history key for `group_id`, for its
    /// own roster entry, or `None` when the group's ciphersuite or key cannot
    /// be read or stored now. A history key never holds back the roster edit it
    /// rides on; a later edit of this device's own entry writes it.
    pub(super) fn own_history_key_for_group(
        &self,
        group_id: &GroupId,
        method: &'static str,
    ) -> Option<Vec<u8>> {
        let ciphersuite = self
            .session
            .group_ciphersuite_id(group_id)
            .inspect_err(|_| {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = method,
                    error_kind = "history_key",
                    "could not read this device group's ciphersuite; a later roster edit writes its history key"
                );
            })
            .ok()?;
        self.session
            .history_public_key_for_ciphersuite(ciphersuite)
            .inspect_err(|_| {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = method,
                    error_kind = "history_key",
                    "could not read this device's history key; a later roster edit writes it"
                );
            })
            .ok()
    }

    /// Whether this device may commit in the device group `group_id` now:
    /// it is stable and not held, quarantined or settling, and nothing of
    /// this device's is queued, unconfirmed or owed a re-issue there (a
    /// commit a fork dropped whose announcement was lost waits for
    /// maintenance to re-derive it). Every commit this device made there has
    /// then reached its outcome.
    pub fn device_group_takes_commit(
        &mut self,
        group_id: &GroupId,
        held: &[GroupId],
    ) -> AccountResult<bool> {
        Ok(self.device_group_commit_blocker(group_id, held)?.is_none())
    }

    /// What stops this device committing in the device group `group_id`
    /// now ([`Self::device_group_takes_commit`]), as a privacy-safe reason,
    /// or `None` when nothing does.
    pub(super) fn device_group_commit_blocker(
        &mut self,
        group_id: &GroupId,
        held: &[GroupId],
    ) -> AccountResult<Option<&'static str>> {
        if !matches!(
            self.session.epoch_state(group_id),
            Some(EpochState::Stable { .. })
        ) {
            return Ok(Some("not_stable"));
        }
        if held.contains(group_id) {
            return Ok(Some("held"));
        }
        if self
            .session
            .quarantined_groups()
            .iter()
            .any(|(quarantined, _)| quarantined == group_id)
        {
            return Ok(Some("quarantined"));
        }
        if self.session.has_pending_convergence_inputs(group_id)? {
            return Ok(Some("convergence_pending"));
        }
        if self.session.has_queued_outbound_intents(group_id)? {
            return Ok(Some("intent_queued"));
        }
        if self.session.owes_superseded_own_commit_reissue(group_id)? {
            return Ok(Some("reissue_owed"));
        }
        if self
            .session
            .outbound_fanouts_for_group(group_id)?
            .iter()
            .any(|fanout| matches!(fanout.mls_state(), FanoutMlsState::Pending(_)))
        {
            return Ok(Some("commit_unconfirmed"));
        }
        Ok(None)
    }

    /// `group_id`'s roster as its merged state holds it, or `None` when it
    /// cannot be read.
    pub(super) fn merged_device_roster_hydrated(
        &self,
        group_id: &GroupId,
    ) -> Option<DeviceRosterV1> {
        self.session
            .app_component(group_id, DEVICE_ROSTER_COMPONENT_ID)
            .ok()
            .flatten()
            .and_then(|bytes| decode_device_roster_v1(&bytes).ok())
    }

    pub(super) fn merged_device_roster(&mut self, group_id: &GroupId) -> Option<DeviceRosterV1> {
        self.session
            .ensure_group_hydrated(group_id)
            .ok()
            .and_then(|_| self.merged_device_roster_hydrated(group_id))
    }

    /// This device's KeyPackage slot as the roster keys it, if it has one
    /// that is 32 bytes.
    pub(super) fn own_device_slot(&self) -> AccountResult<Option<DeviceSlotId>> {
        Ok(self
            .session
            .key_package_lifecycle()?
            .and_then(|lifecycle| hex::decode(lifecycle.stable_slot_id).ok())
            .and_then(|bytes| DeviceSlotId::try_from(bytes).ok()))
    }

    /// Commit rejected-slot `operations` to `group_id`'s roster as one
    /// update, audited with `context` when the host gives one. The returned
    /// effects carry the commit. A device entry is never written here:
    /// [`Self::edit_device_roster_entry`] replaces one only while it is still
    /// the entry it read.
    pub(super) async fn send_device_roster_update(
        &mut self,
        group_id: GroupId,
        operations: Vec<DeviceRosterOperationV1>,
        context: Option<AuditEventContext>,
    ) -> AccountResult<AccountDeviceEffects> {
        debug_assert!(operations.iter().all(|operation| matches!(
            operation,
            DeviceRosterOperationV1::SetRejectedSlot(..)
                | DeviceRosterOperationV1::RemoveRejectedSlot(_)
        )));
        let update = DeviceRosterUpdateV1::new(operations)
            .and_then(|update| encode_device_roster_update_v1(&update))
            .map_err(|error| AccountError::Engine(cgka_traits::EngineError::Serialize(error)))?;
        let intent = SendIntent::UpdateAppComponents {
            group_id,
            updates: vec![AppComponentData {
                component_id: DEVICE_ROSTER_COMPONENT_ID,
                data: update,
            }],
        };
        match context {
            Some(context) => self.send_with_audit_context(intent, context).await,
            None => self.send(intent).await,
        }
    }
}
