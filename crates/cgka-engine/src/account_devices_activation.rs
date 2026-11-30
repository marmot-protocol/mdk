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
//! host's read before offering the action, or before showing any member what
//! the group waits on, and the intent's check before staging both call it, on
//! the state the Commit is prepared on. Its reasons are about the whole
//! group. [`Engine::account_devices_activation_blockers`] names the accounts
//! that hold activation back, one reason each, never which device; the host
//! shows that only to whom the disclosure rule allows (mdk#3858).
//! The checks only name the reason for a refusal; the resulting-state rules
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
//! selection supersedes it nothing re-issues it. The user asks again, or the
//! session's automatic activation finds the winning branch eligible after a
//! new delay, and the checks then run on that branch: an activation that lost
//! to an Add of an unsupported device is refused there instead of committed.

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

/// Why `self_id` cannot activate account-devices in `group` now, or `None`
/// when it can.
///
/// The group checks come first, so every member, admin or not, learns what
/// the group waits on; `NotAdmin` is the answer only when nothing else holds
/// activation back. A leaf reason is the first, in the order
/// [`blocking_accounts`] tries them, that any account has.
pub(crate) fn account_devices_activation_refusal(
    group: &MlsGroup,
    self_id: &MemberId,
) -> Result<Option<AccountDevicesActivationRefusal>, EngineError> {
    use AccountDevicesActivationRefusal as Refusal;
    if let Some(reason) = group_state_refusal(group)? {
        return Ok(Some(reason));
    }
    let blockers = blocking_accounts(group)?;
    for reason in [
        Refusal::UnsupportedLeaves,
        Refusal::LeafCarriesData,
        Refusal::LeafLimitExceeded,
    ] {
        if blockers.iter().any(|(_, blocks)| *blocks == reason) {
            return Ok(Some(reason));
        }
    }
    let account = crate::app_components::admin_pubkey_from_member_id(self_id)?;
    Ok(
        (!crate::app_components::admins_of_group(group)?.contains(&account))
            .then_some(Refusal::NotAdmin),
    )
}

/// The refusal the group's own state gives, whatever its leaves: a legacy
/// group never gets the component, and a group that requires it already
/// has it.
fn group_state_refusal(
    group: &MlsGroup,
) -> Result<Option<AccountDevicesActivationRefusal>, EngineError> {
    if crate::account_identity_proof::protocol_profile_of_group(group)? == ProtocolProfile::Legacy {
        return Ok(Some(AccountDevicesActivationRefusal::LegacyProfile));
    }
    Ok(
        crate::app_components::required_app_components_of_group(group)?
            .contains(ACCOUNT_DEVICES_COMPONENT_ID)
            .then_some(AccountDevicesActivationRefusal::AlreadyRequired),
    )
}

/// Each account whose leaves hold activation back, with the first reason
/// that applies to it: a leaf that does not advertise the component, then a
/// leaf that carries data under its id, then more leaves than the limit. The
/// walk covers every leaf, so one device's support never stands in for a
/// sibling's. It says nothing about which of an account's leaves block.
fn blocking_accounts(
    group: &MlsGroup,
) -> Result<Vec<(MemberId, AccountDevicesActivationRefusal)>, EngineError> {
    #[derive(Default)]
    struct Leaves {
        count: usize,
        unsupported: bool,
        carries_data: bool,
    }
    let mut accounts: BTreeMap<Vec<u8>, Leaves> = BTreeMap::new();
    for leaf in crate::app_components::ratchet_tree_leaves(group.export_ratchet_tree())? {
        let identity = BasicCredential::try_from(leaf.credential().clone())
            .map_err(|_| EngineError::Other("a leaf has no basic credential".into()))?
            .identity()
            .to_vec();
        let account = accounts.entry(identity).or_default();
        account.count += 1;
        account.unsupported |= !crate::app_components::app_components_of_leaf(&leaf)?
            .contains(ACCOUNT_DEVICES_COMPONENT_ID);
        account.carries_data |= crate::app_components::carries_account_devices_data(
            leaf.extensions().app_data_dictionary(),
        );
    }
    Ok(accounts
        .into_iter()
        .filter_map(|(identity, leaves)| {
            let reason = if leaves.unsupported {
                AccountDevicesActivationRefusal::UnsupportedLeaves
            } else if leaves.carries_data {
                AccountDevicesActivationRefusal::LeafCarriesData
            } else if leaves.count > MAX_LEAVES_PER_ACCOUNT {
                AccountDevicesActivationRefusal::LeafLimitExceeded
            } else {
                return None;
            };
            Some((MemberId::new(identity), reason))
        })
        .collect())
}

/// The error a refused activation returns: a non-admin in a group nothing
/// else holds back gets the same answer as for any other admin action, every
/// other reason the typed refusal.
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
    /// offer the action, or showing any member what the group waits on; the
    /// intent repeats the check under the engine mutation lock, so a roster
    /// change in between stays safe.
    pub fn account_devices_activation_refusal(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<AccountDevicesActivationRefusal>, EngineError> {
        self.ensure_group_live(group_id)?;
        self.with_mls_group(group_id, |group| {
            account_devices_activation_refusal(group, self.identity.self_id())
        })
    }

    /// Each account whose devices hold account-devices activation back in
    /// `group_id`, with one reason for that account: `UnsupportedLeaves`,
    /// `LeafCarriesData` or `LeafLimitExceeded`. Empty when the group is
    /// legacy or already requires the component, since then no account's
    /// devices are the reason. An advisory read with every blocking account:
    /// the host decides who may see which (app-components "Telling users what
    /// activation waits on").
    pub fn account_devices_activation_blockers(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(MemberId, AccountDevicesActivationRefusal)>, EngineError> {
        self.ensure_group_live(group_id)?;
        self.with_mls_group(group_id, |group| {
            if group_state_refusal(group)?.is_some() {
                return Ok(Vec::new());
            }
            blocking_accounts(group)
        })
    }

    pub(crate) async fn do_enable_account_devices(
        &mut self,
        group_id: GroupId,
    ) -> Result<SendResult, EngineError> {
        let mls_group = self.load_mls_group(&group_id)?;
        if let Some(reason) =
            account_devices_activation_refusal(&mls_group, self.identity.self_id())?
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
