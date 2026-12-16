//! `ReInit` Phase 2 as the primary creator (mdk#3976, mdk#4191): create the
//! successor `G_new` and send its Epoch-1 Welcomes, with the ratchet tree
//! inline when the Welcomes fit the relays, as a founding create chooses,
//! and otherwise by reference to an encrypted blob uploaded to Blossom first.
//! The session runtime leaves owed Phase 2s to this pass
//! (`set_reinit_phase2_by_host`), because only the app uploads to Blossom.

use std::collections::HashSet;

use cgka_traits::MemberId;

use super::ratchet_tree_custody::deployment_ratchet_tree_upload_endpoints;
use super::{AppClient, boxed};
use crate::AppError;

fn split_reinit_upload_endpoints(
    predecessor_endpoints: Vec<String>,
    deployment_endpoints: Vec<String>,
) -> (Vec<String>, Vec<String>) {
    if predecessor_endpoints.is_empty() {
        return (deployment_endpoints, Vec::new());
    }
    let tried: HashSet<&str> = predecessor_endpoints.iter().map(String::as_str).collect();
    let fallback: Vec<String> = deployment_endpoints
        .into_iter()
        .filter(|ep| !tried.contains(ep.as_str()))
        .collect();
    (predecessor_endpoints, fallback)
}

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
    /// inline threshold or a relay's limit, every offer can take the tree by
    /// reference, and a Blossom endpoint is configured. Uploads try the
    /// predecessor tombstone's authenticated `encrypted-media.v2` endpoints
    /// first so cross-deployment members auto-fetch, falling back to the
    /// creator's deployment endpoints if that upload fails (`mdk#4432`), and
    /// falling back to inline only when inline fits the relays.
    async fn complete_reinit_phase2(
        &mut self,
        old_group_id: &cgka_traits::GroupId,
    ) -> Result<marmot_session::AccountDeviceEffects, AppError> {
        let predecessor_endpoints =
            self.reinit_predecessor_ratchet_tree_upload_endpoints(old_group_id);
        let deployment_endpoints = deployment_ratchet_tree_upload_endpoints(&self.app);
        let (primary_endpoints, fallback_endpoints) =
            split_reinit_upload_endpoints(predecessor_endpoints, deployment_endpoints);
        let measured = if primary_endpoints.is_empty() {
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
            .is_some_and(|len| len > self.inline_welcome_threshold_for(&recipients));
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
            Some(blob) => {
                let uploaded_locators = match self
                    .upload_ratchet_tree_blob_to_endpoints(&primary_endpoints, &blob)
                    .await
                {
                    Ok(locators) => Ok(locators),
                    Err(AppError::RatchetTreeBlobUploadFailed)
                        if !fallback_endpoints.is_empty() =>
                    {
                        self.upload_ratchet_tree_blob_to_endpoints(&fallback_endpoints, &blob)
                            .await
                    }
                    Err(err) => Err(err),
                };
                uploaded_locators.and_then(|locators| {
                    Ok(self
                        .runtime
                        .attach_staged_ratchet_tree_locators(&blob_sha256, &locators)?)
                })
            }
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

#[cfg(test)]
mod tests {
    use super::split_reinit_upload_endpoints;

    #[test]
    fn reinit_upload_fallback_preserves_case_distinct_canonical_paths() {
        let predecessor = vec!["https://media.example/Trees".to_owned()];
        let deployment = vec![
            "https://media.example/Trees".to_owned(),
            "https://media.example/trees".to_owned(),
        ];
        let (primary, fallback) = split_reinit_upload_endpoints(predecessor, deployment);
        assert_eq!(primary, vec!["https://media.example/Trees"]);
        assert_eq!(
            fallback,
            vec!["https://media.example/trees"],
            "distinct case-sensitive URL paths on the same host must remain available as fallback"
        );
    }
}
