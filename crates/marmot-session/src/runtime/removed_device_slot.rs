//! Deleting a removed sibling's KeyPackage slot (mdk#2628 item 3.6b, D22).
//!
//! A device manages only its own KeyPackages, with one exception: a device
//! that removed a sibling from the device group deletes that sibling's
//! public slot, so inviters stop adding a removed device to new chats. It
//! names the slot by the `d` the roster recorded, as a deletion of
//! `30443:<account>:<d>`. Nothing else here deletes another device's slot.
//!
//! The deletion goes out only while the device group is settled and its
//! merged state no longer lists the slot as a device: it records the slot as
//! `removed`, or that record has expired since. Branch selection can still
//! drop the removal after that; the device that decided it then removes the
//! device again and deletes the slot again. The deletion is cleanup, not
//! revocation: a relay may keep serving the KeyPackage until it expires.

use cgka_traits::app_components::{DeviceSlotId, RejectedSlotReasonV1, derive_suite_slot};
use cgka_traits::{EpochState, GroupId, Timestamp, TransportAdapter};

use super::{AccountDeviceRuntime, KEY_PACKAGE_MAX_FUTURE_SKEW_SECS, TRACE_TARGET};
use crate::error::AccountResult;
use crate::key_package::{KeyPackagePublishError, KeyPackagePublisher, KeyPackageSlotWithdrawal};
use crate::routing::TransportRoutingPolicy;

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    /// Ask the relays to stop serving the KeyPackage slots of `slot`, a
    /// device removed from `group_id`, the device group this device tags
    /// from. Deletes `slot` (`d_primary`) and every derived secondary slot for
    /// locally supported secondary ciphersuites; callers that also observed
    /// additional derived slots should call
    /// [`Self::withdraw_removed_device_slot_with_secondary_slots`].
    pub async fn withdraw_removed_device_slot(
        &mut self,
        group_id: &GroupId,
        slot: &DeviceSlotId,
    ) -> AccountResult<Option<usize>> {
        self.withdraw_removed_device_slot_with_secondary_slots(group_id, slot, &[])
            .await
    }

    /// Withdraw `slot`'s primary KeyPackage slot, its derived slots for every
    /// locally supported secondary ciphersuite, and any additional observed
    /// `extra_secondary_slots`. Fails if any endpoint withdrawal receives zero
    /// relay acceptances so the caller retries until every slot is withdrawn.
    pub async fn withdraw_removed_device_slot_with_secondary_slots(
        &mut self,
        group_id: &GroupId,
        slot: &DeviceSlotId,
        extra_secondary_slots: &[String],
    ) -> AccountResult<Option<usize>> {
        if self.device_tag_group.as_ref() != Some(group_id)
            || self.own_device_slot()?.as_ref() == Some(slot)
            || !matches!(
                self.session.epoch_state(group_id),
                Some(EpochState::Stable { .. })
            )
            || self.session.has_pending_convergence_inputs(group_id)?
        {
            return Ok(None);
        }
        let not_listed = self.merged_device_roster(group_id).is_some_and(|roster| {
            !roster.devices.contains_key(slot)
                && roster
                    .rejected_slots
                    .get(slot)
                    .is_none_or(|record| record.reason != RejectedSlotReasonV1::NotMe)
        });
        if !not_listed {
            return Ok(None);
        }
        let endpoints = self.routing.key_package_endpoints().to_vec();
        if endpoints.is_empty() {
            return Err(KeyPackagePublishError::unexposed(
                "no KeyPackage publication endpoints are configured",
            )
            .into());
        }
        let mut slot_ids = vec![hex::encode(slot)];
        for ciphersuite in self.session.secondary_ciphersuite_ids() {
            let derived = hex::encode(derive_suite_slot(slot, ciphersuite));
            if !slot_ids.contains(&derived) {
                slot_ids.push(derived);
            }
        }
        for extra in extra_secondary_slots {
            if !extra.is_empty() && !slot_ids.contains(extra) {
                slot_ids.push(extra.clone());
            }
        }
        let created_at = Timestamp(
            self.wall_clock
                .now()
                .0
                .saturating_add(KEY_PACKAGE_MAX_FUTURE_SKEW_SECS),
        );
        let endpoint_count = endpoints.len();
        let mut total_accepted = 0usize;
        let mut first_error = None;
        for slot_id in slot_ids {
            let withdrawal = KeyPackageSlotWithdrawal {
                account_id: self.session.self_id().clone(),
                slot_id,
                created_at,
                endpoints: endpoints.clone(),
            };
            match self
                .key_packages
                .withdraw_key_package_slot(&withdrawal)
                .await
            {
                Ok(receipt) if !receipt.accepted.is_empty() => {
                    total_accepted += receipt.accepted.len();
                }
                Ok(_) => {
                    first_error.get_or_insert_with(|| {
                        KeyPackagePublishError::unexposed(
                            "no KeyPackage relay accepted the slot withdrawal",
                        )
                        .into()
                    });
                }
                Err(error) => {
                    first_error.get_or_insert_with(|| error.into());
                }
            }
        }
        if let Some(error) = first_error {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "withdraw_removed_device_slot",
                endpoint_count,
                "a removed device's slot withdrawal was not accepted by any endpoint"
            );
            return Err(error);
        }
        tracing::info!(
            target: TRACE_TARGET,
            method = "withdraw_removed_device_slot",
            endpoint_count,
            accepted_count = total_accepted,
            "withdrew a removed device's key package slots"
        );
        Ok(Some(total_accepted))
    }
}
