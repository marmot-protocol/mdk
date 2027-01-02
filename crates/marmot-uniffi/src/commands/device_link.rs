//! Linking a new device of this account: the code both screens show, then
//! joining or moving to the answering device's group.

use crate::Marmot;
use crate::conversions::{DeviceLinkAttemptFfi, DeviceLinkSnapshotFfi, convert_vec};
use crate::errors::MarmotKitError;

#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Marmot {
    /// On a new device: ask a device of this account already signed in to
    /// link this one. With existing trust, this moves only this device;
    /// `snapshot.moves` distinguishes Joining from Made. Show "waiting"
    /// until the snapshot's `new_device` shows
    /// the code. Refresh on `DeviceLinkChanged`.
    pub async fn start_device_link(
        &self,
        account_ref: String,
    ) -> Result<DeviceLinkSnapshotFfi, MarmotKitError> {
        Ok(self.runtime.start_device_link(&account_ref).await?.into())
    }

    /// User-controlled local device-group reset before fresh code pairing.
    /// Keeps credentials, slot and ordinary data; abandons old link-bound
    /// preparation, not shared state/security sync. No membership repair/removal. Busy
    /// native work/pairing/Move can refuse indefinitely; cancellation after
    /// reset does not restore old trust.
    pub async fn reset_device_group_for_repair(
        &self,
        account_ref: String,
    ) -> Result<DeviceLinkSnapshotFfi, MarmotKitError> {
        Ok(self
            .runtime
            .reset_device_group_for_repair(&account_ref)
            .await?
            .into())
    }

    /// On the new device: the user says both screens show the same emoji.
    pub async fn confirm_device_link_match(
        &self,
        account_ref: String,
    ) -> Result<DeviceLinkSnapshotFfi, MarmotKitError> {
        Ok(self
            .runtime
            .confirm_device_link_match(&account_ref)
            .await?
            .into())
    }

    /// On the new device: the user says the emoji differ, which can mean that
    /// someone is interfering. Both devices then show `CodesDiffer`.
    pub async fn report_device_link_mismatch(
        &self,
        account_ref: String,
    ) -> Result<DeviceLinkSnapshotFfi, MarmotKitError> {
        Ok(self
            .runtime
            .report_device_link_mismatch(&account_ref)
            .await?
            .into())
    }

    /// On the new device: cancel the link.
    pub async fn cancel_device_link(
        &self,
        account_ref: String,
    ) -> Result<DeviceLinkSnapshotFfi, MarmotKitError> {
        Ok(self.runtime.cancel_device_link(&account_ref).await?.into())
    }

    /// On a device already signed in: Link device. `label` is the name the
    /// user gave the new device, at most 64 bytes. Offer both settings on by
    /// default: `add_to_all_chats` adds it to the chats this account's
    /// devices are in, and `bring_history` brings it those chats' history.
    pub async fn link_device(
        &self,
        account_ref: String,
        prompt_id: String,
        label: String,
        add_to_all_chats: bool,
        bring_history: bool,
    ) -> Result<DeviceLinkSnapshotFfi, MarmotKitError> {
        let choices = marmot_app::DeviceLinkChoices {
            label,
            add_to_all_chats,
            bring_history,
        };
        Ok(self
            .runtime
            .link_device(&account_ref, &prompt_id, choices)
            .await?
            .into())
    }

    /// On a device already signed in: the user says the emoji differ. The
    /// prompt stays and shows `CodesDiffer`, like the new device.
    pub async fn report_device_link_prompt_mismatch(
        &self,
        account_ref: String,
        prompt_id: String,
    ) -> Result<DeviceLinkSnapshotFfi, MarmotKitError> {
        Ok(self
            .runtime
            .report_device_link_prompt_mismatch(&account_ref, &prompt_id)
            .await?
            .into())
    }

    /// On a device already signed in: Not now.
    pub async fn decline_device_link(
        &self,
        account_ref: String,
        prompt_id: String,
    ) -> Result<DeviceLinkSnapshotFfi, MarmotKitError> {
        Ok(self
            .runtime
            .decline_device_link(&account_ref, &prompt_id)
            .await?
            .into())
    }

    /// Dismiss one old-sibling recognition hint from `snapshot.moves`.
    /// Local presentation only; never links or rejects that slot.
    pub async fn dismiss_device_group_move_sibling(
        &self,
        account_ref: String,
        move_id: String,
        slot_id_hex: String,
    ) -> Result<DeviceLinkSnapshotFfi, MarmotKitError> {
        Ok(self
            .runtime
            .dismiss_device_group_move_sibling(&account_ref, &move_id, &slot_id_hex)
            .await?
            .into())
    }

    /// Linking as this device shows it now: its own new-device link, if
    /// any, and the prompts for sign-ins it can link. Re-read on
    /// `DeviceLinkChanged`.
    pub async fn device_link_snapshot(
        &self,
        account_ref: String,
    ) -> Result<DeviceLinkSnapshotFfi, MarmotKitError> {
        Ok(self
            .runtime
            .device_link_snapshot(&account_ref)
            .await?
            .into())
    }

    /// Read the account worker's published incoming link activity. Re-read on
    /// `DeviceLinkActivityChanged`. A missing value means unavailable. This call does
    /// not start a worker, advance pairing, or ask the signer to do anything.
    pub async fn device_link_activity(
        &self,
        account_ref: String,
    ) -> Result<Option<Vec<DeviceLinkAttemptFfi>>, MarmotKitError> {
        Ok(self
            .runtime
            .device_link_activity(&account_ref)
            .await?
            .map(convert_vec))
    }

    /// Whether outbound post-link sender work is currently pending or in
    /// flight on this device: owed sibling Welcomes (`kind:461`) or outbound
    /// chat history deliveries (unsent, queued/unresolved in-flight sends, or
    /// Blossom uploads). Host apps that pause maintenance in the background
    /// should keep maintenance resumed while this returns `true`, even after
    /// `LinkChatProgressFfi.remaining` drops to `0`, subject to a host-side
    /// time cap: this value can stay `true` for days while a relay or Blossom
    /// server is unreachable, so hosts must bound how long they stay awake
    /// for it. Always `false` while device groups are off or no device group
    /// is trusted (except while an already-started detached Blossom upload is
    /// still winding down). Refresh on
    /// `PendingPostLinkSenderWorkChanged` (when device groups are enabled,
    /// fires once each time the worker opens or reconnects and on active/idle
    /// transitions; when device groups are disabled, no event is emitted). The
    /// answer itself is read from local state without a network round-trip,
    /// though a cold read before the account's worker is running starts the
    /// worker and activates its relay transport.
    pub async fn pending_post_link_sender_work(
        &self,
        account_ref: String,
    ) -> Result<bool, MarmotKitError> {
        Ok(self
            .runtime
            .pending_post_link_sender_work(&account_ref)
            .await?)
    }
}
