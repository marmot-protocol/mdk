//! `ReInit` Phase 2 as the primary creator (mdk#3976, mdk#4191): create the
//! successor `G_new` and send its Epoch-1 Welcomes, with the ratchet tree
//! inline when the Welcomes fit the relays, as a founding create chooses,
//! and otherwise by reference to an encrypted blob uploaded to Blossom first.
//! The session runtime leaves owed Phase 2s to this pass
//! (`set_reinit_phase2_by_host`), because only the app uploads to Blossom.

use cgka_traits::MemberId;
use cgka_traits::ratchet_tree_reference::RATCHET_TREE_INLINE_THRESHOLD_BYTES;

use super::{AppClient, boxed};
use crate::AppError;

impl AppClient {
    /// Complete every Phase 2 this device owes, adding each one's effects to
    /// `effects`. A failed one stays owed and is retried on the next pass.
    pub(crate) async fn complete_owed_reinit_phase2(
        &mut self,
        effects: &mut marmot_session::AccountDeviceEffects,
    ) {
        for group_id in self.runtime.take_owed_reinit_phase2() {
            match boxed(|| self.complete_reinit_phase2(&group_id)).await {
                Ok(completed) => effects.absorb_account_effects(completed),
                Err(error) => self.runtime.reinit_phase2_failed(error.privacy_safe_kind()),
            }
        }
    }

    /// Phase 2 of `old_group_id`: inline unless its inline Welcomes pass the
    /// 64 KiB threshold or a relay's limit, every offer can take the tree by
    /// reference, and a Blossom endpoint is configured. A failed upload falls
    /// back to inline only when inline fits the relays.
    async fn complete_reinit_phase2(
        &mut self,
        old_group_id: &cgka_traits::GroupId,
    ) -> Result<marmot_session::AccountDeviceEffects, AppError> {
        let endpoints = self.ratchet_tree_upload_endpoints(Some(old_group_id));
        let measured = if endpoints.is_empty() {
            None
        } else {
            self.runtime
                .measure_reinit_phase2_inline_welcomes(old_group_id)?
        };
        let Some(measured) = measured.filter(|measured| measured.all_support_ratchet_tree_ref)
        else {
            // No choice to make, or `G_new` already exists and this sends
            // its stored Welcomes.
            return Ok(self.runtime.complete_reinit_phase2(old_group_id).await?);
        };
        let recipients: Vec<MemberId> = measured
            .welcomes
            .iter()
            .map(|welcome| welcome.recipient.clone())
            .collect();
        self.runtime
            .warm_size_check_limits_for_group_and_recipients(None, &recipients)
            .await;
        let exceeds = measured
            .welcomes
            .iter()
            .map(|welcome| self.runtime.sealed_welcome_len(welcome))
            .max()
            .is_some_and(|len| len > RATCHET_TREE_INLINE_THRESHOLD_BYTES);
        let inline_fits_relays = self
            .runtime
            .welcome_oversized_for_relays(&recipients, &measured.welcomes)
            .await
            .is_none();
        if !exceeds && inline_fits_relays {
            return Ok(self.runtime.complete_reinit_phase2(old_group_id).await?);
        }

        let prepared = self.runtime.prepare_reinit_phase2_reference(old_group_id)?;
        let blob_sha256 = *prepared.blob_sha256();
        let uploaded = match self.runtime.outbound_ratchet_tree_blob(&blob_sha256)? {
            Some(blob) => self
                .upload_ratchet_tree_blob_to_endpoints(&endpoints, &blob)
                .await
                .and_then(|locators| {
                    Ok(self
                        .runtime
                        .attach_staged_ratchet_tree_locators(&blob_sha256, &locators)?)
                }),
            None => Err(AppError::RatchetTreeBlobUploadFailed),
        };
        let result = match uploaded {
            Ok(()) => self
                .runtime
                .commit_prepared_reinit_phase2(prepared)
                .await
                .map_err(AppError::from),
            Err(error) => {
                let _ = self
                    .runtime
                    .abort_prepared_reinit_phase2(prepared, "upload_failed");
                if inline_fits_relays {
                    self.runtime
                        .complete_reinit_phase2(old_group_id)
                        .await
                        .map_err(AppError::from)
                } else {
                    Err(error)
                }
            }
        };
        self.note_ratchet_tree_custody_changed();
        result
    }
}
