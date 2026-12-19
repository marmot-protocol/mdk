//! `upgrade_group_capabilities` — produces a commit that promotes every
//! currently-upgradeable capability into the group's required set.
//!
//! Mirrors `do_send_invite`'s shape (parse, stage commit, wrap with
//! pre-stage exporter, transition to `PendingPublish`, return
//! `GroupEvolution`). Publish-before-apply defers merge and Marmot record
//! updates to `do_confirm_published`.

use crate::engine::Engine;
use crate::epoch_manager::PendingKind;
use crate::provider::EngineOpenMlsProvider;
use crate::publish::EvolutionCommit;
use cgka_traits::engine::SendResult;
use cgka_traits::error::EngineError;
use cgka_traits::storage::StorageProvider;
use cgka_traits::types::{EpochId, GroupId};
use openmls::extensions::{Extension, Extensions, RequiredCapabilitiesExtension};
use openmls::messages::proposals::{AppDataUpdateProposal, Proposal};
use openmls::prelude::{ExtensionType, ProposalType};
use openmls_traits::OpenMlsProvider as _;

impl<S: StorageProvider> Engine<S> {
    pub(crate) fn do_upgrade_group_capabilities(
        &mut self,
        group_id: &GroupId,
    ) -> Result<SendResult, EngineError> {
        self.epoch_manager.ensure_pending_space()?;
        self.resume_unfinished_staging_cleanup(group_id)?;
        // Must be Stable to upgrade.
        self.require_stable_epoch(group_id, "Upgrade", "upgrade requires Stable")?;

        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        let mut mls_group = self.load_mls_group(group_id)?;
        crate::app_components::require_admin(&mls_group, group_id, self.identity.self_id())?;

        // Compute upgradeable capabilities only after the admin gate so
        // non-admin callers get the policy error instead of a cache-shaped
        // "nothing to upgrade" result.
        let upgradeable = self.do_upgradeable_capabilities(group_id)?;
        if upgradeable.is_empty() {
            return Err(EngineError::Other(
                "no upgradeable capabilities to apply".into(),
            ));
        }

        // Build new RequiredCapabilities = existing ∪ upgradeable MLS
        // primitives. App components are negotiated in the upstream
        // `app_components` component, not in MLS RequiredCapabilities.
        let upgrades_required_capabilities =
            !upgradeable.extensions.is_empty() || !upgradeable.proposals.is_empty();
        let new_extensions = if upgrades_required_capabilities {
            let mut required =
                crate::capability_manager::required_capabilities_from_group(&mls_group);
            required.extensions.extend(upgradeable.extensions);
            required.proposals.extend(upgradeable.proposals);
            let new_rc = RequiredCapabilitiesExtension::new(
                &required
                    .extensions
                    .into_iter()
                    .map(ExtensionType::from)
                    .collect::<Vec<_>>(),
                &required
                    .proposals
                    .into_iter()
                    .map(ProposalType::from)
                    .collect::<Vec<_>>(),
                &[],
            );

            let mut new_ext_vec: Vec<Extension> = mls_group
                .extensions()
                .iter()
                .filter(|e| !matches!(e, Extension::RequiredCapabilities(_)))
                .cloned()
                .collect();
            new_ext_vec.push(Extension::RequiredCapabilities(new_rc));
            Some(
                Extensions::from_vec(new_ext_vec)
                    .map_err(|e| EngineError::Backend(format!("extensions: {e:?}")))?,
            )
        } else {
            None
        };

        let mut app_component_updates = Vec::new();
        if !upgradeable.app_components.is_empty() {
            let mut required_components =
                crate::app_components::required_app_components_of_group(&mls_group)?;
            let previous_len = required_components.ids.len();
            required_components
                .ids
                .extend(upgradeable.app_components.ids);
            if required_components.ids.len() != previous_len {
                app_component_updates.push(Proposal::AppDataUpdate(Box::new(
                    AppDataUpdateProposal::update(
                        cgka_traits::app_components::APP_COMPONENTS_COMPONENT_ID,
                        cgka_traits::app_components::encode_components_list(
                            &required_components.ids,
                        ),
                    ),
                )));
            }
        }

        let pre_commit_epoch = EpochId(mls_group.epoch().as_u64());
        let pending_commit_guard = self.arm_pending_commit_guard(group_id.clone());
        let pre_commit_ctx =
            crate::group_lifecycle::build_group_context_snapshot(&mls_group, &provider)?;

        // Produce + stage the upgrade commit. Under publish-before-apply we
        // do NOT call `merge_pending_commit` here — the merge + Marmot
        // record's required capability update both defer to
        // `do_confirm_published` (which reads the post-merge group state).
        crate::app_components::validate_app_data_update_batch(
            &mls_group,
            app_component_updates
                .iter()
                .filter_map(|proposal| match proposal {
                    Proposal::AppDataUpdate(update) => Some(update.as_ref()),
                    _ => None,
                }),
        )?;
        let roster_required = crate::app_components::group_requires_device_roster(&mls_group)?;
        let leaf_node_parameters =
            self.own_commit_leaf_parameters(&mls_group, &app_component_updates)?;
        let prepared_pending = self.prepare_commit_publication(
            group_id,
            pre_commit_epoch,
            PendingKind::GroupEvolution,
        )?;
        let signer = self.signer_for_ciphersuite(mls_group.ciphersuite())?;
        let (wrapped, content_id) = self.storage.with_transaction(|storage| {
            let tx_provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
            let mut commit_builder = mls_group
                .commit_builder()
                .leaf_node_parameters(leaf_node_parameters);
            if let Some(new_extensions) = new_extensions {
                commit_builder = commit_builder
                    .propose_group_context_extensions(new_extensions)
                    .map_err(|e| EngineError::Backend(format!("upgrade_gce: {e:?}")))?;
            }
            if !app_component_updates.is_empty() {
                commit_builder = commit_builder.add_proposals(app_component_updates);
            }
            let mut builder = commit_builder
                .load_psks(tx_provider.storage())
                .map_err(|e| EngineError::Backend(format!("upgrade load_psks: {e:?}")))?;
            let mut app_data = builder.app_data_dictionary_updater();
            crate::app_components::apply_app_data_updates(
                roster_required,
                &mut app_data,
                builder.app_data_update_proposals(),
            )?;
            builder.with_app_data_dictionary_updates(app_data.changes());
            let commit_bundle = builder
                .build(tx_provider.crypto(), &signer, |_| true)
                .map_err(|e| EngineError::Backend(format!("upgrade build: {e:?}")))?
                .stage_commit(&tx_provider)
                .map_err(|e| EngineError::Backend(format!("upgrade stage: {e:?}")))?;
            let (commit_out, _welcome_opt, _gi) = commit_bundle.into_contents();
            // Self-check the staged GroupContextExtensions commit against the same
            // integrity rule inbound processing enforces: the resulting
            // GroupContext must keep the app_data_dictionary and may only change
            // component state through this commit's AppDataUpdate proposals.
            let (wrapped, commit_bytes) = self.wrap_evolution_commit(
                &mls_group,
                group_id,
                &commit_out,
                &pre_commit_ctx,
                EvolutionCommit::Upgrade,
            )?;
            let content_id = self.persist_sent_openmls_message_with_application_stamp(
                &wrapped,
                commit_bytes.as_slice(),
                group_id,
                pre_commit_epoch,
                None,
            )?;
            Ok::<_, EngineError>((wrapped, content_id))
        })?;
        Ok(self.finish_component_commit(
            group_id,
            prepared_pending,
            wrapped,
            content_id,
            pending_commit_guard,
        ))
    }
}
