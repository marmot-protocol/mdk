//! Turning on `marmot.group.account-devices.v1` in an existing group, for
//! `SendIntent::EnableAccountDevices` (account-devices-v1.md, "Activation in an
//! existing group"; mdk#2628 item 2.4).
//!
//! Activation is one admin Commit that adds `0x800d` to the GroupContext
//! `app_components` required list. The component has no initial state. If the
//! GroupContext still carries an entry under its id, which only an earlier
//! client could have left there, the same Commit removes it ("Data").
//!
//! [`account_devices_activation_refusal`] is the one eligibility answer: the
//! host's read before offering the action and the intent's check before
//! staging both call it, on the state the Commit is prepared on. A detail
//! read can also collect the blocking member accounts. The resulting-state rules
//! that 2.1 enforces on every staged Commit stay the backstop
//! ([`crate::app_components::validate_current_profile_invariants_for_staged_commit`]).
//!
//! A send that has to wait for convergence is checked before it is queued,
//! so a refusal the current state already shows is answered at once. The
//! drain checks again on the settled state; a refusal there retires the
//! queued intent like any other refused queued intent
//! ([`crate::queued_intent_refusal`]).
//!
//! The Commit goes through the generic AppDataUpdate path, which does not
//! commit proposals by reference: in normal operation retained inbound
//! proposals live in message storage, not OpenMLS's proposal store. Like
//! `EnableDisbanding`, the intent keeps no `OwnCommitIntent`, so when branch
//! selection supersedes it nothing re-issues it. The user asks again, and the
//! checks then run on the winning branch: an activation that lost to an Add
//! of an unsupported device is refused there instead of committed.

use std::collections::BTreeMap;

use crate::engine::Engine;
use cgka_traits::MemberId;
use cgka_traits::app_components::{
    ACCOUNT_DEVICES_COMPONENT_ID, APP_COMPONENTS_COMPONENT_ID, AppComponentData,
    MAX_LEAVES_PER_ACCOUNT, encode_components_list,
};
use cgka_traits::engine::SendResult;
use cgka_traits::error::{AccountDevicesActivationRefusal, EngineError};
use cgka_traits::group::ProtocolProfile;
use cgka_traits::storage::StorageProvider;
use cgka_traits::types::GroupId;
use openmls::group::MlsGroup;
use openmls::prelude::BasicCredential;

/// Activation eligibility and the blocking member accounts from one group read.
pub struct AccountDevicesReport {
    pub refusal: Option<AccountDevicesActivationRefusal>,
    pub blockers: Vec<(Vec<u8>, AccountDevicesActivationRefusal)>,
}

#[derive(Default)]
struct AccountLeaves {
    count: usize,
    unsupported: bool,
    carries_data: bool,
}

/// Why `self_id` cannot activate account-devices in `group` now, or `None`
/// when it can. Report at most one blocker per account.
///
/// The admin check comes first, so a member that may not activate learns
/// nothing else about the group's leaves. The leaf checks walk the ratchet
/// tree, so one device's support never stands in for a sibling's; the first
/// failing rule, in the order the reasons are listed, is reported.
fn account_devices_activation_refusal(
    group: &MlsGroup,
    self_id: &MemberId,
    mut blockers: Option<&mut AccountDevicesReport>,
) -> Result<Option<AccountDevicesActivationRefusal>, EngineError> {
    let account = crate::app_components::admin_pubkey_from_member_id(self_id)?;
    if !crate::app_components::admins_of_group(group)?.contains(&account) {
        return Ok(Some(AccountDevicesActivationRefusal::NotAdmin));
    }
    if crate::account_identity_proof::protocol_profile_of_group(group)? == ProtocolProfile::Legacy {
        return Ok(Some(AccountDevicesActivationRefusal::LegacyProfile));
    }
    if crate::app_components::required_app_components_of_group(group)?
        .contains(ACCOUNT_DEVICES_COMPONENT_ID)
    {
        return Ok(Some(AccountDevicesActivationRefusal::AlreadyRequired));
    }

    let mut leaves_per_account: BTreeMap<Vec<u8>, AccountLeaves> = BTreeMap::new();
    for leaf in crate::app_components::ratchet_tree_leaves(group.export_ratchet_tree())? {
        let credential = BasicCredential::try_from(leaf.credential().clone())
            .map_err(|_| EngineError::Other("a leaf has no basic credential".into()))?;
        let identity = credential.identity();
        let account = match leaves_per_account.get_mut(identity) {
            Some(account) => account,
            None => leaves_per_account.entry(identity.to_vec()).or_default(),
        };
        account.count += 1;
        account.unsupported |= !crate::app_components::app_components_of_leaf(&leaf)?
            .contains(ACCOUNT_DEVICES_COMPONENT_ID);
        account.carries_data |= crate::app_components::carries_account_devices_data(
            leaf.extensions().app_data_dictionary(),
        );
    }
    let mut first = None;
    let mut first_rank = u8::MAX;
    for (identity, account) in leaves_per_account {
        use AccountDevicesActivationRefusal as Refusal;
        let (rank, reason) = if account.unsupported {
            (0, Refusal::UnsupportedLeaves)
        } else if account.carries_data {
            (1, Refusal::LeafCarriesData)
        } else if account.count > MAX_LEAVES_PER_ACCOUNT {
            (2, Refusal::LeafLimitExceeded)
        } else {
            continue;
        };
        if rank < first_rank {
            first = Some(reason);
            first_rank = rank;
        }
        if let Some(report) = &mut blockers {
            report.blockers.push((identity, reason));
        }
    }
    Ok(first)
}

/// The error a refused activation returns: a non-admin gets the same answer
/// as for any other admin action, every other reason the typed refusal.
fn refusal_error(group_id: GroupId, reason: AccountDevicesActivationRefusal) -> EngineError {
    match reason {
        AccountDevicesActivationRefusal::NotAdmin => EngineError::NotGroupAdmin { group_id },
        reason => EngineError::AccountDevicesActivationRefused { group_id, reason },
    }
}

impl<S: StorageProvider> Engine<S> {
    /// Refuse an activation the current state already rules out, before the
    /// send is queued behind convergence. The drain checks again on the
    /// settled state.
    pub(crate) fn check_account_devices_activation(
        &self,
        group_id: &GroupId,
    ) -> Result<(), EngineError> {
        match self.account_devices_activation_refusal(group_id)? {
            None => Ok(()),
            Some(reason) => Err(refusal_error(group_id.clone(), reason)),
        }
    }

    /// Why this device cannot turn on account-devices in `group_id` now, or
    /// `None` when it can. An advisory read for a host deciding whether to
    /// offer the action; the intent repeats the check under the engine
    /// mutation lock, so a roster change in between stays safe.
    pub fn account_devices_activation_refusal(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<AccountDevicesActivationRefusal>, EngineError> {
        self.read_devices_activation(group_id, None)
    }

    /// Report the first refusal and, for admins, each blocking member account.
    pub fn account_devices_report(
        &self,
        group_id: &GroupId,
    ) -> Result<AccountDevicesReport, EngineError> {
        let mut report = AccountDevicesReport {
            refusal: None,
            blockers: Vec::new(),
        };
        report.refusal = self.read_devices_activation(group_id, Some(&mut report))?;
        Ok(report)
    }

    fn read_devices_activation(
        &self,
        group_id: &GroupId,
        blockers: Option<&mut AccountDevicesReport>,
    ) -> Result<Option<AccountDevicesActivationRefusal>, EngineError> {
        self.ensure_group_live(group_id)?;
        self.with_mls_group(group_id, |group| {
            account_devices_activation_refusal(group, self.identity.self_id(), blockers)
        })
    }

    pub(crate) async fn do_enable_account_devices(
        &mut self,
        group_id: GroupId,
    ) -> Result<SendResult, EngineError> {
        let mls_group = self.load_mls_group(&group_id)?;
        if let Some(reason) =
            account_devices_activation_refusal(&mls_group, self.identity.self_id(), None)?
        {
            return Err(refusal_error(group_id, reason));
        }

        let mut required = crate::app_components::required_app_components_of_group(&mls_group)?;
        required.insert(ACCOUNT_DEVICES_COMPONENT_ID);
        let updates = vec![AppComponentData {
            component_id: APP_COMPONENTS_COMPONENT_ID,
            data: encode_components_list(&required.ids),
        }];
        let removals = if crate::app_components::carries_account_devices_data(
            mls_group.extensions().app_data_dictionary(),
        ) {
            vec![ACCOUNT_DEVICES_COMPONENT_ID]
        } else {
            Vec::new()
        };
        drop(mls_group);
        self.do_send_app_data_updates(group_id, updates, removals)
            .await
    }
}
