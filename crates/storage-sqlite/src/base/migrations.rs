#[path = "migrations/baseline.rs"]
mod baseline;
#[cfg(test)]
#[path = "migrations/media_open_upgrade_tests.rs"]
mod media_open_upgrade_tests;
#[cfg(test)]
pub(crate) use baseline::BASELINE_VERSION;
#[cfg(any(test, feature = "test-support"))]
pub(crate) use baseline::RENEWED_PER_DATABASE;
#[path = "migrations/0001_initial_schema.rs"]
mod migration_0001_initial_schema;
#[path = "migrations/0002_account_device_signers.rs"]
mod migration_0002_account_device_signers;
#[path = "migrations/0003_group_foreign_keys.rs"]
mod migration_0003_group_foreign_keys;
#[path = "migrations/0004_app_timeline.rs"]
mod migration_0004_app_timeline;
#[path = "migrations/0005_account_projection.rs"]
mod migration_0005_account_projection;
#[path = "migrations/0006_chat_list_projection.rs"]
mod migration_0006_chat_list_projection;
#[path = "migrations/0007_timeline_projection_indexes.rs"]
mod migration_0007_timeline_projection_indexes;
#[path = "migrations/0008_timeline_invalidation_status.rs"]
mod migration_0008_timeline_invalidation_status;
#[path = "migrations/0009_app_event_source_epoch.rs"]
mod migration_0009_app_event_source_epoch;
#[path = "migrations/0010_encrypted_media_epoch_secrets.rs"]
mod migration_0010_encrypted_media_epoch_secrets;
#[path = "migrations/0011_chat_list_avatar_url.rs"]
mod migration_0011_chat_list_avatar_url;
#[path = "migrations/0012_app_event_origin_commit.rs"]
mod migration_0012_app_event_origin_commit;
#[path = "migrations/0013_app_event_kind_order_index.rs"]
mod migration_0013_app_event_kind_order_index;
#[path = "migrations/0014_message_timeline_reply_lookup_index.rs"]
mod migration_0014_message_timeline_reply_lookup_index;
#[path = "migrations/0015_member_validation_cache.rs"]
mod migration_0015_member_validation_cache;
#[path = "migrations/0016_leave_requests.rs"]
mod migration_0016_leave_requests;
#[path = "migrations/0017_notification_settings_default_on.rs"]
mod migration_0017_notification_settings_default_on;
#[path = "migrations/0018_account_group_self_membership.rs"]
mod migration_0018_account_group_self_membership;
#[path = "migrations/0019_chat_list_unread_mention_count.rs"]
mod migration_0019_chat_list_unread_mention_count;
#[path = "migrations/0020_message_modifier_edges.rs"]
mod migration_0020_message_modifier_edges;
#[path = "migrations/0021_push_token_owner_signatures.rs"]
mod migration_0021_push_token_owner_signatures;
#[path = "migrations/0022_chat_list_self_membership.rs"]
mod migration_0022_chat_list_self_membership;
#[path = "migrations/0023_chat_list_projection_version.rs"]
mod migration_0023_chat_list_projection_version;
#[path = "migrations/0024_pending_welcome_delivery.rs"]
mod migration_0024_pending_welcome_delivery;
#[path = "migrations/0025_chat_notification_settings.rs"]
mod migration_0025_chat_notification_settings;
#[path = "migrations/0026_message_drafts.rs"]
mod migration_0026_message_drafts;
#[path = "migrations/0027_app_event_moderation_grant.rs"]
mod migration_0027_app_event_moderation_grant;
#[path = "migrations/0028_ingress_dedup.rs"]
mod migration_0028_ingress_dedup;
#[path = "migrations/0029_app_event_retention_decision.rs"]
mod migration_0029_app_event_retention_decision;
#[path = "migrations/0030_prior_nostr_routes.rs"]
mod migration_0030_prior_nostr_routes;
#[path = "migrations/0031_outbound_fanout.rs"]
mod migration_0031_outbound_fanout;
#[path = "migrations/0032_encrypted_media_secret_references.rs"]
mod migration_0032_encrypted_media_secret_references;
#[path = "migrations/0033_push_registration_gossip_outbox.rs"]
mod migration_0033_push_registration_gossip_outbox;
#[path = "migrations/0034_maintenance_publication.rs"]
mod migration_0034_maintenance_publication;
#[path = "migrations/0035_durable_convergence_passes.rs"]
mod migration_0035_durable_convergence_passes;
#[path = "migrations/0036_agent_stream_publisher_sequences.rs"]
mod migration_0036_agent_stream_publisher_sequences;
#[path = "migrations/0037_chat_list_semantic_timestamps.rs"]
mod migration_0037_chat_list_semantic_timestamps;
#[path = "migrations/0038_chat_list_interaction_state.rs"]
mod migration_0038_chat_list_interaction_state;
#[path = "migrations/0039_chat_pin_positions.rs"]
mod migration_0039_chat_pin_positions;
#[path = "migrations/0040_disband_requests.rs"]
mod migration_0040_disband_requests;
#[path = "migrations/0041_secure_delete_checkpoint_intents.rs"]
mod migration_0041_secure_delete_checkpoint_intents;
#[path = "migrations/0042_group_state_checkpoints.rs"]
mod migration_0042_group_state_checkpoints;
#[path = "migrations/0043_transport_group_routes.rs"]
mod migration_0043_transport_group_routes;
#[path = "migrations/0044_local_group_deletion_frontiers.rs"]
mod migration_0044_local_group_deletion_frontiers;
#[path = "migrations/0045_timeline_canonical_order.rs"]
mod migration_0045_timeline_canonical_order;
#[path = "migrations/0046_message_group_state_epoch_index.rs"]
mod migration_0046_message_group_state_epoch_index;
#[path = "migrations/0047_normalized_message_records.rs"]
mod migration_0047_normalized_message_records;
#[path = "migrations/0048_deferred_peel_generations.rs"]
mod migration_0048_deferred_peel_generations;
#[path = "migrations/0049_pending_invite_index.rs"]
mod migration_0049_pending_invite_index;
#[path = "migrations/0050_direct_conversation_members.rs"]
mod migration_0050_direct_conversation_members;
#[path = "migrations/0051_prepared_group_image_uploads.rs"]
mod migration_0051_prepared_group_image_uploads;
#[path = "migrations/0052_epoch_backfill_intents.rs"]
mod migration_0052_epoch_backfill_intents;
#[path = "migrations/0053_account_delivery_recovery.rs"]
mod migration_0053_account_delivery_recovery;
#[path = "migrations/0054_transport_reconciliation_items.rs"]
mod migration_0054_transport_reconciliation_items;
#[path = "migrations/0055_epoch_stall_evidence.rs"]
mod migration_0055_epoch_stall_evidence;
#[path = "migrations/0056_chat_list_accepted_activity_high_water.rs"]
mod migration_0056_chat_list_accepted_activity_high_water;
#[path = "migrations/0057_openmls_values_msgpack.rs"]
mod migration_0057_openmls_values_msgpack;
#[path = "migrations/0058_processed_transport_ids.rs"]
mod migration_0058_processed_transport_ids;
#[path = "migrations/0059_chat_list_unread_membership.rs"]
mod migration_0059_chat_list_unread_membership;
#[path = "migrations/0060_released_transport_receipts.rs"]
mod migration_0060_released_transport_receipts;
#[path = "migrations/0061_transport_reconciliation_replay_cursor.rs"]
mod migration_0061_transport_reconciliation_replay_cursor;
#[path = "migrations/0062_chat_list_preview_indexes.rs"]
mod migration_0062_chat_list_preview_indexes;
#[path = "migrations/0063_query_indexes.rs"]
mod migration_0063_query_indexes;
#[path = "migrations/0064_own_commit_intents.rs"]
mod migration_0064_own_commit_intents;
#[path = "migrations/0065_chat_presentation.rs"]
mod migration_0065_chat_presentation;
#[path = "migrations/0066_chat_presentation_maintenance.rs"]
mod migration_0066_chat_presentation_maintenance;
#[path = "migrations/0067_invitation_recovery.rs"]
mod migration_0067_invitation_recovery;
#[path = "migrations/0068_media_epoch_index.rs"]
mod migration_0068_media_epoch_index;
#[path = "migrations/0069_chat_readiness_index.rs"]
mod migration_0069_chat_readiness_index;
#[path = "migrations/0070_forgotten_groups.rs"]
mod migration_0070_forgotten_groups;
#[path = "migrations/0071_group_reset_cutoff.rs"]
mod migration_0071_group_reset_cutoff;
#[path = "migrations/0072_chat_list_pages.rs"]
mod migration_0072_chat_list_pages;
#[cfg(test)]
#[path = "migrations/query_work_tests.rs"]
mod query_work_tests;

#[cfg(test)]
#[path = "migrations/test_support.rs"]
mod test_support;
#[cfg(test)]
#[path = "migrations/upgrade_era_fixtures_tests.rs"]
mod upgrade_era_fixtures_tests;
#[cfg(test)]
#[path = "migrations/upgrade_v0_10_4_tests.rs"]
mod upgrade_v0_10_4_tests;

use crate::SqliteResultExt;
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

#[path = "migrations/0073_message_draft_revisions.rs"]
mod migration_0073_message_draft_revisions;

#[path = "migrations/0074_chat_list_invite_attention.rs"]
mod migration_0074_chat_list_invite_attention;
#[path = "migrations/0075_user_blocks.rs"]
mod migration_0075_user_blocks;
#[path = "migrations/0076_accepted_edits.rs"]
mod migration_0076_accepted_edits;
#[path = "migrations/0077_avatar_cache.rs"]
mod migration_0077_avatar_cache;
#[path = "migrations/0078_avatar_acquisition.rs"]
mod migration_0078_avatar_acquisition;
#[path = "migrations/0079_content_reports.rs"]
mod migration_0079_content_reports;
#[path = "migrations/0080_avatar_target_lookup.rs"]
mod migration_0080_avatar_target_lookup;
#[path = "migrations/0081_attachment_history.rs"]
mod migration_0081_attachment_history;
#[path = "migrations/0083_attachment_acquisition.rs"]
mod migration_0083_attachment_acquisition;
#[path = "migrations/0084_attachment_worker_demand.rs"]
mod migration_0084_attachment_worker_demand;
#[path = "migrations/0085_attachment_partials.rs"]
mod migration_0085_attachment_partials;
#[path = "migrations/0086_attachment_controls.rs"]
mod migration_0086_attachment_controls;
#[path = "migrations/0089_local_submissions.rs"]
mod migration_0089_local_submissions;
#[path = "migrations/0090_poll_response_edges.rs"]
mod migration_0090_poll_response_edges;
#[path = "migrations/0091_account_local_identity.rs"]
mod migration_0091_account_local_identity;
#[path = "migrations/0092_account_recovery_owner.rs"]
mod migration_0092_account_recovery_owner;
#[path = "migrations/0093_recovery_route_snapshot.rs"]
mod migration_0093_recovery_route_snapshot;
#[path = "migrations/0094_qualified_stall_observations.rs"]
mod migration_0094_qualified_stall_observations;
#[path = "migrations/0095_recovery_comparison.rs"]
mod migration_0095_recovery_comparison;
#[path = "migrations/0096_account_delivery_spill.rs"]
mod migration_0096_account_delivery_spill;
#[path = "migrations/0097_loss_created_at_bound.rs"]
mod migration_0097_loss_created_at_bound;
#[path = "migrations/0098_recovery_history_notices.rs"]
mod migration_0098_recovery_history_notices;
#[path = "migrations/0099_attachment_preparation_deferrals.rs"]
mod migration_0099_attachment_preparation_deferrals;
#[path = "migrations/0100_attachment_explicit_priority.rs"]
mod migration_0100_attachment_explicit_priority;
#[path = "migrations/0101_outgoing_attachment_uploads.rs"]
mod migration_0101_outgoing_attachment_uploads;
#[path = "migrations/0102_attachment_emoji_role.rs"]
mod migration_0102_attachment_emoji_role;
#[path = "migrations/0103_outgoing_attachment_upload_bodies.rs"]
mod migration_0103_outgoing_attachment_upload_bodies;
#[path = "migrations/0104_file_attachment_retention.rs"]
mod migration_0104_file_attachment_retention;
#[path = "migrations/0105_file_attachment_partials.rs"]
mod migration_0105_file_attachment_partials;
#[path = "migrations/0106_retained_attachment_chunks.rs"]
mod migration_0106_retained_attachment_chunks;
#[path = "migrations/0107_moderation_report_outbox.rs"]
mod migration_0107_moderation_report_outbox;
#[path = "migrations/0108_account_attachment_history.rs"]
mod migration_0108_account_attachment_history;
#[path = "migrations/0109_attachment_storage_block.rs"]
mod migration_0109_attachment_storage_block;
#[path = "migrations/0110_media_files.rs"]
mod migration_0110_media_files;
#[path = "migrations/0111_message_openmls_content.rs"]
mod migration_0111_message_openmls_content;
#[path = "migrations/0112_wire_partials.rs"]
mod migration_0112_wire_partials;
#[path = "migrations/0113_staged_media.rs"]
mod migration_0113_staged_media;
#[path = "migrations/0114_avatar_media_files.rs"]
mod migration_0114_avatar_media_files;
#[path = "migrations/0115_recovery_replay_admission.rs"]
mod migration_0115_recovery_replay_admission;
#[path = "migrations/0116_attachment_keep_media.rs"]
mod migration_0116_attachment_keep_media;
#[path = "migrations/0117_push_token_reshare_repair.rs"]
mod migration_0117_push_token_reshare_repair;
#[path = "migrations/0118_push_token_gossip_state.rs"]
mod migration_0118_push_token_gossip_state;
#[path = "migrations/0119_push_snapshot_owed.rs"]
mod migration_0119_push_snapshot_owed;
#[path = "migrations/0120_member_count_accounts.rs"]
mod migration_0120_member_count_accounts;
#[path = "migrations/0121_drop_member_capabilities.rs"]
mod migration_0121_drop_member_capabilities;
#[path = "migrations/0122_push_join_window.rs"]
mod migration_0122_push_join_window;
#[path = "migrations/0123_recovery_coverage_ledger.rs"]
mod migration_0123_recovery_coverage_ledger;
#[path = "migrations/0124_recovery_attempt_cap.rs"]
mod migration_0124_recovery_attempt_cap;
#[path = "migrations/0125_device_groups.rs"]
mod migration_0125_device_groups;
#[path = "migrations/0126_recovery_coverage_uncovers.rs"]
mod migration_0126_recovery_coverage_uncovers;
#[path = "migrations/0127_recovery_units.rs"]
mod migration_0127_recovery_units;
#[path = "migrations/0128_loss_evidence_routes.rs"]
mod migration_0128_loss_evidence_routes;
#[path = "migrations/0129_device_group_welcome_expectations.rs"]
mod migration_0129_device_group_welcome_expectations;
#[path = "migrations/0130_recovery_coverage_remainders.rs"]
mod migration_0130_recovery_coverage_remainders;
#[path = "migrations/0131_account_sign_ins.rs"]
mod migration_0131_account_sign_ins;
#[path = "migrations/0132_loss_import_revision.rs"]
mod migration_0132_loss_import_revision;
#[path = "migrations/0133_device_links.rs"]
mod migration_0133_device_links;
#[path = "migrations/0134_recovery_recheck_revision.rs"]
mod migration_0134_recovery_recheck_revision;
#[path = "migrations/0135_recovery_unit_fences.rs"]
mod migration_0135_recovery_unit_fences;
#[path = "migrations/0136_recovery_conversion.rs"]
mod migration_0136_recovery_conversion;
#[path = "migrations/0137_device_renames.rs"]
mod migration_0137_device_renames;
#[path = "migrations/0138_account_device_history_keys.rs"]
mod migration_0138_account_device_history_keys;
#[path = "migrations/0139_app_event_imports.rs"]
mod migration_0139_app_event_imports;
#[path = "migrations/0140_private_key_packages.rs"]
mod migration_0140_private_key_packages;
#[path = "migrations/0141_sonar_stickers.rs"]
mod migration_0141_sonar_stickers;
#[path = "migrations/0142_sticker_asset_history.rs"]
mod migration_0142_sticker_asset_history;
#[path = "migrations/0143_device_activity.rs"]
mod migration_0143_device_activity;
#[path = "migrations/0144_announced_key_packages.rs"]
mod migration_0144_announced_key_packages;
#[path = "migrations/0145_roster_tag_keys.rs"]
mod migration_0145_roster_tag_keys;
#[path = "migrations/0146_device_removals.rs"]
mod migration_0146_device_removals;
#[path = "migrations/0147_device_removed_membership.rs"]
mod migration_0147_device_removed_membership;
#[path = "migrations/0148_compromise_warning.rs"]
mod migration_0148_compromise_warning;
#[path = "migrations/0149_history_deliveries.rs"]
mod migration_0149_history_deliveries;
#[path = "migrations/0150_epoch_gap_retries.rs"]
mod migration_0150_epoch_gap_retries;
#[path = "migrations/0151_recovery_unit_saturated_second.rs"]
mod migration_0151_recovery_unit_saturated_second;
#[path = "migrations/0152_reopened_epoch_gaps.rs"]
mod migration_0152_reopened_epoch_gaps;
#[path = "migrations/0153_recovery_copies.rs"]
mod migration_0153_recovery_copies;
#[path = "migrations/0160_sibling_welcomes.rs"]
mod migration_0160_sibling_welcomes;
#[path = "migrations/0161_small_state.rs"]
mod migration_0161_small_state;
#[path = "migrations/0162_imported_media_file_keys.rs"]
mod migration_0162_imported_media_file_keys;
#[path = "migrations/0163_backup_recovery_key.rs"]
mod migration_0163_backup_recovery_key;
#[path = "migrations/0164_backup_ledger.rs"]
mod migration_0164_backup_ledger;
#[path = "migrations/0165_drop_announced_key_packages.rs"]
mod migration_0165_drop_announced_key_packages;
#[path = "migrations/0166_blossom_history_deliveries.rs"]
mod migration_0166_blossom_history_deliveries;
#[path = "migrations/0168_backup_restore.rs"]
mod migration_0168_backup_restore;
#[path = "migrations/0169_sibling_welcome_resends.rs"]
mod migration_0169_sibling_welcome_resends;
#[path = "migrations/0170_invitation_decisions.rs"]
mod migration_0170_invitation_decisions;
#[path = "migrations/0172_group_rejoin.rs"]
mod migration_0172_group_rejoin;
#[path = "migrations/0175_pending_ref_watermark.rs"]
mod migration_0175_pending_ref_watermark;

#[path = "migrations/0082_deletion_provenance.rs"]
mod migration_0082_deletion_provenance;

#[path = "migrations/0087_attachment_automatic_history.rs"]
mod migration_0087_attachment_automatic_history;
#[path = "migrations/0088_draft_attachment_descriptors.rs"]
mod migration_0088_draft_attachment_descriptors;

#[derive(Clone, Copy)]
pub(crate) struct Migration {
    pub(crate) version: i64,
    pub(crate) name: &'static str,
    /// Tables whose references must be checked while foreign keys are suspended before BEGIN.
    pub(crate) suspend_foreign_keys: &'static [&'static str],
    pub(crate) apply: fn(&Transaction<'_>) -> StorageResult<()>,
}

#[path = "migrations/0167_reaction_attachment_sources.rs"]
mod migration_0167_reaction_attachment_sources;
#[path = "migrations/0171_device_edit_settings.rs"]
mod migration_0171_device_edit_settings;
#[path = "migrations/0173_recipient_confirmed_sends.rs"]
mod migration_0173_recipient_confirmed_sends;

#[path = "migrations/0174_heartbeat_welcome_repair.rs"]
mod migration_0174_heartbeat_welcome_repair;
#[path = "migrations/0176_device_group_moves.rs"]
mod migration_0176_device_group_moves;
#[path = "migrations/0177_welcome_failure_size_class.rs"]
mod migration_0177_welcome_failure_size_class;
#[path = "migrations/0178_emoji_sets.rs"]
mod migration_0178_emoji_sets;
#[path = "migrations/0179_chat_list_kind.rs"]
mod migration_0179_chat_list_kind;
#[path = "migrations/0180_removal_validation.rs"]
mod migration_0180_removal_validation;
#[path = "migrations/0200_chat_list_search_text.rs"]
mod migration_0200_chat_list_search_text;
#[path = "migrations/0201_device_inactivity_clock.rs"]
mod migration_0201_device_inactivity_clock;
#[path = "migrations/0202_sticker_pack_relays.rs"]
mod migration_0202_sticker_pack_relays;
#[path = "migrations/0203_prepared_group_member_outcomes.rs"]
mod migration_0203_prepared_group_member_outcomes;
#[path = "migrations/0204_deleted_failed_sends.rs"]
mod migration_0204_deleted_failed_sends;
#[path = "migrations/0205_attachment_storage_readmitted.rs"]
mod migration_0205_attachment_storage_readmitted;
#[path = "migrations/0206_committed_rosters.rs"]
mod migration_0206_committed_rosters;
#[path = "migrations/0207_commit_refusals.rs"]
mod migration_0207_commit_refusals;
#[path = "migrations/0208_nip22_comments.rs"]
mod migration_0208_nip22_comments;
#[path = "migrations/0209_file_backed_draft_attachments.rs"]
mod migration_0209_file_backed_draft_attachments;
#[path = "migrations/0210_changes_not_delivered.rs"]
mod migration_0210_changes_not_delivered;
#[path = "migrations/0211_sign_in_removals.rs"]
mod migration_0211_sign_in_removals;
#[path = "migrations/0212_attachment_body_removals.rs"]
mod migration_0212_attachment_body_removals;
#[path = "migrations/0213_epoch_gap_visit_window.rs"]
mod migration_0213_epoch_gap_visit_window;
#[path = "migrations/0214_link_chat_progress.rs"]
mod migration_0214_link_chat_progress;
#[path = "migrations/0215_released_receipt_stall_evidence.rs"]
mod migration_0215_released_receipt_stall_evidence;
#[path = "migrations/0216_welcome_key_package_event_id.rs"]
mod migration_0216_welcome_key_package_event_id;
#[path = "migrations/0217_untyped_thread_messages.rs"]
mod migration_0217_untyped_thread_messages;
#[path = "migrations/0218_retired_agent_text_streams.rs"]
mod migration_0218_retired_agent_text_streams;
#[path = "migrations/0219_agent_item_order.rs"]
mod migration_0219_agent_item_order;
#[path = "migrations/0220_chat_activity_creation_fallback.rs"]
mod migration_0220_chat_activity_creation_fallback;
#[path = "migrations/0221_agent_item_expired_targets.rs"]
mod migration_0221_agent_item_expired_targets;
#[path = "migrations/0222_small_state_broadcast_devices.rs"]
mod migration_0222_small_state_broadcast_devices;
#[path = "migrations/0223_local_deletion_invitation.rs"]
mod migration_0223_local_deletion_invitation;
#[path = "migrations/0224_epoch_gap_evidence_floor.rs"]
mod migration_0224_epoch_gap_evidence_floor;
#[path = "migrations/0225_welcome_delivery_ledger.rs"]
mod migration_0225_welcome_delivery_ledger;
#[path = "migrations/0226_local_submission_refused.rs"]
mod migration_0226_local_submission_refused;
#[path = "migrations/0227_welcome_expiry_mark.rs"]
mod migration_0227_welcome_expiry_mark;
#[path = "migrations/0228_canonicalize_group_id_hex.rs"]
mod migration_0228_canonicalize_group_id_hex;
#[path = "migrations/0229_unsealed_welcome.rs"]
mod migration_0229_unsealed_welcome;
#[path = "migrations/0230_recovery_hot_path_indexes.rs"]
mod migration_0230_recovery_hot_path_indexes;
#[path = "migrations/0231_link_chat_closed_count.rs"]
mod migration_0231_link_chat_closed_count;
#[path = "migrations/0232_epoch_gap_gen3.rs"]
mod migration_0232_epoch_gap_gen3;
#[path = "migrations/0233_drop_gen2_recovery_tables.rs"]
mod migration_0233_drop_gen2_recovery_tables;
#[path = "migrations/0234_chat_list_unread_mentions.rs"]
mod migration_0234_chat_list_unread_mentions;
#[path = "migrations/0235_openmls_write_epoch.rs"]
mod migration_0235_openmls_write_epoch;
#[path = "migrations/0236_recovery_route_pacing.rs"]
mod migration_0236_recovery_route_pacing;
#[path = "migrations/0237_transport_fanout_schedule.rs"]
mod migration_0237_transport_fanout_schedule;
#[path = "migrations/0238_local_submission_media_receipt.rs"]
mod migration_0238_local_submission_media_receipt;
#[path = "migrations/0239_multi_suite_lifecycle_and_history_keys.rs"]
mod migration_0239_multi_suite_lifecycle_and_history_keys;
#[path = "migrations/0240_durable_invite_plans.rs"]
mod migration_0240_durable_invite_plans;
#[path = "migrations/0241_drop_legacy_attachment_partials.rs"]
mod migration_0241_drop_legacy_attachment_partials;
#[path = "migrations/0242_cache_schema_versions.rs"]
mod migration_0242_cache_schema_versions;
#[path = "migrations/0243_chat_activity_anchors.rs"]
mod migration_0243_chat_activity_anchors;
#[path = "migrations/0244_sign_in_ciphersuite.rs"]
mod migration_0244_sign_in_ciphersuite;
#[path = "migrations/0245_ratchet_tree_reference_receive.rs"]
mod migration_0245_ratchet_tree_reference_receive;
#[path = "migrations/0246_widen_backup_recovery_keys.rs"]
mod migration_0246_widen_backup_recovery_keys;
#[path = "migrations/0247_ratchet_tree_reference_send.rs"]
mod migration_0247_ratchet_tree_reference_send;
#[path = "migrations/0248_group_reinit_lineage.rs"]
mod migration_0248_group_reinit_lineage;
#[path = "migrations/0249_app_event_retention_expiry_index.rs"]
mod migration_0249_app_event_retention_expiry_index;
#[path = "migrations/0250_account_groups_reinitialized.rs"]
mod migration_0250_account_groups_reinitialized;
#[path = "migrations/0251_app_group_reinit_continuity.rs"]
mod migration_0251_app_group_reinit_continuity;
#[path = "migrations/0252_push_v2_state.rs"]
mod migration_0252_push_v2_state;
#[path = "migrations/0253_held_chat_avatars.rs"]
mod migration_0253_held_chat_avatars;
#[path = "migrations/0254_peer_pq_key_pins.rs"]
mod migration_0254_peer_pq_key_pins;
#[path = "migrations/0255_sign_in_pq_key.rs"]
mod migration_0255_sign_in_pq_key;
#[path = "migrations/0256_leaf_pq_key_incarnation.rs"]
mod migration_0256_leaf_pq_key_incarnation;
#[path = "migrations/0257_leaf_pq_key_held.rs"]
mod migration_0257_leaf_pq_key_held;
#[path = "migrations/0258_peer_pq_key_pin_sets.rs"]
mod migration_0258_peer_pq_key_pin_sets;
#[path = "migrations/0259_external_tree_invite_consent.rs"]
mod migration_0259_external_tree_invite_consent;
#[path = "migrations/0260_automatic_fetch_policy.rs"]
mod migration_0260_automatic_fetch_policy;
#[path = "migrations/0261_salted_push_token_fingerprints.rs"]
mod migration_0261_salted_push_token_fingerprints;
#[path = "migrations/0262_app_event_content_scrubbed.rs"]
mod migration_0262_app_event_content_scrubbed;
#[path = "migrations/0263_openmls_values_v3.rs"]
mod migration_0263_openmls_values_v3;
#[path = "migrations/0264_binary_group_fanout_records.rs"]
mod migration_0264_binary_group_fanout_records;
#[path = "migrations/0265_declined_invitation_routes.rs"]
mod migration_0265_declined_invitation_routes;

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "0001_initial_schema",
        suspend_foreign_keys: &[],
        apply: migration_0001_initial_schema::apply,
    },
    Migration {
        version: 2,
        name: "0002_account_device_signers",
        suspend_foreign_keys: &[],
        apply: migration_0002_account_device_signers::apply,
    },
    Migration {
        version: 3,
        name: "0003_group_foreign_keys",
        suspend_foreign_keys: &[],
        apply: migration_0003_group_foreign_keys::apply,
    },
    Migration {
        version: 4,
        name: "0004_app_timeline",
        suspend_foreign_keys: &[],
        apply: migration_0004_app_timeline::apply,
    },
    Migration {
        version: 5,
        name: "0005_account_projection",
        suspend_foreign_keys: &[],
        apply: migration_0005_account_projection::apply,
    },
    Migration {
        version: 6,
        name: "0006_chat_list_projection",
        suspend_foreign_keys: &[],
        apply: migration_0006_chat_list_projection::apply,
    },
    Migration {
        version: 7,
        name: "0007_timeline_projection_indexes",
        suspend_foreign_keys: &[],
        apply: migration_0007_timeline_projection_indexes::apply,
    },
    Migration {
        version: 8,
        name: "0008_timeline_invalidation_status",
        suspend_foreign_keys: &[],
        apply: migration_0008_timeline_invalidation_status::apply,
    },
    Migration {
        version: 9,
        name: "0009_app_event_source_epoch",
        suspend_foreign_keys: &[],
        apply: migration_0009_app_event_source_epoch::apply,
    },
    Migration {
        version: 10,
        name: "0010_encrypted_media_epoch_secrets",
        suspend_foreign_keys: &[],
        apply: migration_0010_encrypted_media_epoch_secrets::apply,
    },
    Migration {
        version: 11,
        name: "0011_chat_list_avatar_url",
        suspend_foreign_keys: &[],
        apply: migration_0011_chat_list_avatar_url::apply,
    },
    Migration {
        version: 12,
        name: "0012_app_event_origin_commit",
        suspend_foreign_keys: &[],
        apply: migration_0012_app_event_origin_commit::apply,
    },
    Migration {
        version: 13,
        name: "0013_app_event_kind_order_index",
        suspend_foreign_keys: &[],
        apply: migration_0013_app_event_kind_order_index::apply,
    },
    Migration {
        version: 14,
        name: "0014_message_timeline_reply_lookup_index",
        suspend_foreign_keys: &[],
        apply: migration_0014_message_timeline_reply_lookup_index::apply,
    },
    Migration {
        version: 15,
        name: "0015_member_validation_cache",
        suspend_foreign_keys: &[],
        apply: migration_0015_member_validation_cache::apply,
    },
    Migration {
        version: 16,
        name: "0016_leave_requests",
        suspend_foreign_keys: &[],
        apply: migration_0016_leave_requests::apply,
    },
    Migration {
        version: 17,
        name: "0017_notification_settings_default_on",
        suspend_foreign_keys: &[],
        apply: migration_0017_notification_settings_default_on::apply,
    },
    Migration {
        version: 18,
        name: "0018_account_group_self_membership",
        suspend_foreign_keys: &[],
        apply: migration_0018_account_group_self_membership::apply,
    },
    Migration {
        version: 19,
        name: "0019_chat_list_unread_mention_count",
        suspend_foreign_keys: &[],
        apply: migration_0019_chat_list_unread_mention_count::apply,
    },
    Migration {
        version: 20,
        name: "0020_message_modifier_edges",
        suspend_foreign_keys: &[],
        apply: migration_0020_message_modifier_edges::apply,
    },
    Migration {
        version: 21,
        name: "0021_push_token_owner_signatures",
        suspend_foreign_keys: &[],
        apply: migration_0021_push_token_owner_signatures::apply,
    },
    Migration {
        version: 22,
        name: "0022_chat_list_self_membership",
        suspend_foreign_keys: &[],
        apply: migration_0022_chat_list_self_membership::apply,
    },
    Migration {
        version: 23,
        name: "0023_chat_list_projection_version",
        suspend_foreign_keys: &[],
        apply: migration_0023_chat_list_projection_version::apply,
    },
    Migration {
        version: 24,
        name: "0024_pending_welcome_delivery",
        suspend_foreign_keys: &[],
        apply: migration_0024_pending_welcome_delivery::apply,
    },
    Migration {
        version: 25,
        name: "0025_chat_notification_settings",
        suspend_foreign_keys: &[],
        apply: migration_0025_chat_notification_settings::apply,
    },
    Migration {
        version: 26,
        name: "0026_message_drafts",
        suspend_foreign_keys: &[],
        apply: migration_0026_message_drafts::apply,
    },
    Migration {
        version: 27,
        name: "0027_app_event_moderation_grant",
        suspend_foreign_keys: &[],
        apply: migration_0027_app_event_moderation_grant::apply,
    },
    Migration {
        version: 28,
        name: "0028_ingress_dedup",
        suspend_foreign_keys: &[],
        apply: migration_0028_ingress_dedup::apply,
    },
    Migration {
        version: 29,
        name: "0029_app_event_retention_decision",
        suspend_foreign_keys: &[],
        apply: migration_0029_app_event_retention_decision::apply,
    },
    Migration {
        version: 30,
        name: "0030_prior_nostr_routes",
        suspend_foreign_keys: &[],
        apply: migration_0030_prior_nostr_routes::apply,
    },
    Migration {
        version: 31,
        name: "0031_outbound_fanout",
        suspend_foreign_keys: &[],
        apply: migration_0031_outbound_fanout::apply,
    },
    Migration {
        version: 32,
        name: "0032_encrypted_media_secret_references",
        suspend_foreign_keys: &[],
        apply: migration_0032_encrypted_media_secret_references::apply,
    },
    Migration {
        version: 33,
        name: "0033_push_registration_gossip_outbox",
        suspend_foreign_keys: &[],
        apply: migration_0033_push_registration_gossip_outbox::apply,
    },
    Migration {
        version: 34,
        name: "0034_maintenance_publication",
        suspend_foreign_keys: &[],
        apply: migration_0034_maintenance_publication::apply,
    },
    Migration {
        version: 35,
        name: "0035_durable_convergence_passes",
        suspend_foreign_keys: &[],
        apply: migration_0035_durable_convergence_passes::apply,
    },
    Migration {
        version: 36,
        name: "0036_agent_stream_publisher_sequences",
        suspend_foreign_keys: &[],
        apply: migration_0036_agent_stream_publisher_sequences::apply,
    },
    Migration {
        version: 37,
        name: "0037_chat_list_semantic_timestamps",
        suspend_foreign_keys: &[],
        apply: migration_0037_chat_list_semantic_timestamps::apply,
    },
    Migration {
        version: 38,
        name: "0038_chat_list_interaction_state",
        suspend_foreign_keys: &[],
        apply: migration_0038_chat_list_interaction_state::apply,
    },
    Migration {
        version: 39,
        name: "0039_chat_pin_positions",
        suspend_foreign_keys: &[],
        apply: migration_0039_chat_pin_positions::apply,
    },
    Migration {
        version: 40,
        name: "0040_disband_requests",
        suspend_foreign_keys: &[],
        apply: migration_0040_disband_requests::apply,
    },
    Migration {
        version: 41,
        name: "0041_secure_delete_checkpoint_intents",
        suspend_foreign_keys: &[],
        apply: migration_0041_secure_delete_checkpoint_intents::apply,
    },
    Migration {
        version: 42,
        name: "0042_group_state_checkpoints",
        suspend_foreign_keys: &[],
        apply: migration_0042_group_state_checkpoints::apply,
    },
    Migration {
        version: 43,
        name: "0043_transport_group_routes",
        suspend_foreign_keys: &[],
        apply: migration_0043_transport_group_routes::apply,
    },
    Migration {
        version: 44,
        name: "0044_local_group_deletion_frontiers",
        suspend_foreign_keys: &[],
        apply: migration_0044_local_group_deletion_frontiers::apply,
    },
    Migration {
        version: 45,
        name: "0045_timeline_canonical_order",
        suspend_foreign_keys: &[],
        apply: migration_0045_timeline_canonical_order::apply,
    },
    Migration {
        version: 46,
        name: "0046_message_group_state_epoch_index",
        suspend_foreign_keys: &[],
        apply: migration_0046_message_group_state_epoch_index::apply,
    },
    Migration {
        version: 47,
        name: "0047_normalized_message_records",
        suspend_foreign_keys: &[],
        apply: migration_0047_normalized_message_records::apply,
    },
    Migration {
        version: 48,
        name: "0048_deferred_peel_generations",
        suspend_foreign_keys: &[],
        apply: migration_0048_deferred_peel_generations::apply,
    },
    Migration {
        version: 49,
        name: "0049_pending_invite_index",
        suspend_foreign_keys: &[],
        apply: migration_0049_pending_invite_index::apply,
    },
    Migration {
        version: 50,
        name: "0050_direct_conversation_members",
        suspend_foreign_keys: &[],
        apply: migration_0050_direct_conversation_members::apply,
    },
    Migration {
        version: 51,
        name: "0051_prepared_group_image_uploads",
        suspend_foreign_keys: &[],
        apply: migration_0051_prepared_group_image_uploads::apply,
    },
    Migration {
        version: 52,
        name: "0052_epoch_backfill_intents",
        suspend_foreign_keys: &[],
        apply: migration_0052_epoch_backfill_intents::apply,
    },
    Migration {
        version: 53,
        name: "0053_account_delivery_recovery",
        suspend_foreign_keys: &[],
        apply: migration_0053_account_delivery_recovery::apply,
    },
    Migration {
        version: 54,
        name: "0054_transport_reconciliation_items",
        suspend_foreign_keys: &[],
        apply: migration_0054_transport_reconciliation_items::apply,
    },
    Migration {
        version: 55,
        name: "0055_epoch_stall_evidence",
        suspend_foreign_keys: &[],
        apply: migration_0055_epoch_stall_evidence::apply,
    },
    Migration {
        version: 56,
        name: "0056_chat_list_accepted_activity_high_water",
        suspend_foreign_keys: &[],
        apply: migration_0056_chat_list_accepted_activity_high_water::apply,
    },
    Migration {
        version: 57,
        name: "0057_openmls_values_msgpack",
        suspend_foreign_keys: &[],
        apply: migration_0057_openmls_values_msgpack::apply,
    },
    Migration {
        version: 58,
        name: "0058_processed_transport_ids",
        suspend_foreign_keys: &[],
        apply: migration_0058_processed_transport_ids::apply,
    },
    Migration {
        version: 59,
        name: "0059_chat_list_unread_membership",
        suspend_foreign_keys: &[],
        apply: migration_0059_chat_list_unread_membership::apply,
    },
    Migration {
        version: 60,
        name: "0060_released_transport_receipts",
        suspend_foreign_keys: &[],
        apply: migration_0060_released_transport_receipts::apply,
    },
    Migration {
        version: 61,
        name: "0061_transport_reconciliation_replay_cursor",
        suspend_foreign_keys: &[],
        apply: migration_0061_transport_reconciliation_replay_cursor::apply,
    },
    Migration {
        version: 62,
        name: "0062_chat_list_preview_indexes",
        suspend_foreign_keys: &[],
        apply: migration_0062_chat_list_preview_indexes::apply,
    },
    Migration {
        version: 63,
        name: "0063_query_indexes",
        suspend_foreign_keys: &[],
        apply: migration_0063_query_indexes::apply,
    },
    Migration {
        version: 64,
        name: "0064_own_commit_intents",
        suspend_foreign_keys: &[],
        apply: migration_0064_own_commit_intents::apply,
    },
    Migration {
        version: 65,
        name: "0065_chat_presentation",
        suspend_foreign_keys: &[],
        apply: migration_0065_chat_presentation::apply,
    },
    Migration {
        version: 66,
        name: "0066_chat_presentation_maintenance",
        suspend_foreign_keys: &[],
        apply: migration_0066_chat_presentation_maintenance::apply,
    },
    Migration {
        version: 67,
        name: "0067_invitation_recovery",
        suspend_foreign_keys: &[],
        apply: migration_0067_invitation_recovery::apply,
    },
    Migration {
        version: 68,
        name: "0068_media_epoch_index",
        suspend_foreign_keys: &[],
        apply: migration_0068_media_epoch_index::apply,
    },
    Migration {
        version: 69,
        name: "0069_chat_readiness_index",
        suspend_foreign_keys: &[],
        apply: migration_0069_chat_readiness_index::apply,
    },
    Migration {
        version: 70,
        name: "0070_forgotten_groups",
        suspend_foreign_keys: &[],
        apply: migration_0070_forgotten_groups::apply,
    },
    Migration {
        version: 71,
        name: "0071_group_reset_cutoff",
        suspend_foreign_keys: &[],
        apply: migration_0071_group_reset_cutoff::apply,
    },
    Migration {
        version: 72,
        name: "0072_chat_list_pages",
        suspend_foreign_keys: &[],
        apply: migration_0072_chat_list_pages::apply,
    },
    Migration {
        version: 73,
        name: "0073_message_draft_revisions",
        suspend_foreign_keys: &[],
        apply: migration_0073_message_draft_revisions::apply,
    },
    Migration {
        version: 74,
        name: "0074_chat_list_invite_attention",
        suspend_foreign_keys: &[],
        apply: migration_0074_chat_list_invite_attention::apply,
    },
    Migration {
        version: 75,
        name: "0075_user_blocks",
        suspend_foreign_keys: &[],
        apply: migration_0075_user_blocks::apply,
    },
    Migration {
        version: 76,
        name: "0076_accepted_edits",
        suspend_foreign_keys: &[],
        apply: migration_0076_accepted_edits::apply,
    },
    Migration {
        version: 77,
        name: "0077_avatar_cache",
        suspend_foreign_keys: &[],
        apply: migration_0077_avatar_cache::apply,
    },
    Migration {
        version: 78,
        name: "0078_avatar_acquisition",
        suspend_foreign_keys: &[],
        apply: migration_0078_avatar_acquisition::apply,
    },
    Migration {
        version: 79,
        name: "0079_content_reports",
        suspend_foreign_keys: &[],
        apply: migration_0079_content_reports::apply,
    },
    Migration {
        version: 80,
        name: "0080_avatar_target_lookup",
        suspend_foreign_keys: &[],
        apply: migration_0080_avatar_target_lookup::apply,
    },
    Migration {
        version: 81,
        name: "0081_attachment_history",
        suspend_foreign_keys: &[],
        apply: migration_0081_attachment_history::apply,
    },
    Migration {
        version: 82,
        name: "0082_deletion_provenance",
        suspend_foreign_keys: &[],
        apply: migration_0082_deletion_provenance::apply,
    },
    Migration {
        version: 83,
        name: "0083_attachment_acquisition",
        suspend_foreign_keys: &[],
        apply: migration_0083_attachment_acquisition::apply,
    },
    Migration {
        version: 84,
        name: "0084_attachment_worker_demand",
        suspend_foreign_keys: &[],
        apply: migration_0084_attachment_worker_demand::apply,
    },
    Migration {
        version: 85,
        name: "0085_attachment_partials",
        suspend_foreign_keys: &[],
        apply: migration_0085_attachment_partials::apply,
    },
    Migration {
        version: 86,
        name: "0086_attachment_controls",
        suspend_foreign_keys: &[],
        apply: migration_0086_attachment_controls::apply,
    },
    Migration {
        version: 87,
        name: "0087_attachment_automatic_history",
        suspend_foreign_keys: &[],
        apply: migration_0087_attachment_automatic_history::apply,
    },
    Migration {
        version: 88,
        name: "0088_draft_attachment_descriptors",
        suspend_foreign_keys: &[],
        apply: migration_0088_draft_attachment_descriptors::apply,
    },
    Migration {
        version: 89,
        name: "0089_local_submissions",
        suspend_foreign_keys: &[],
        apply: migration_0089_local_submissions::apply,
    },
    Migration {
        version: 90,
        name: "0090_poll_response_edges",
        suspend_foreign_keys: &[],
        apply: migration_0090_poll_response_edges::apply,
    },
    Migration {
        version: 91,
        name: "0091_account_local_identity",
        suspend_foreign_keys: &[],
        apply: migration_0091_account_local_identity::apply,
    },
    Migration {
        version: 92,
        name: "0092_account_recovery_owner",
        suspend_foreign_keys: &[],
        apply: migration_0092_account_recovery_owner::apply,
    },
    Migration {
        version: 93,
        name: "0093_recovery_route_snapshot",
        suspend_foreign_keys: &[],
        apply: migration_0093_recovery_route_snapshot::apply,
    },
    Migration {
        version: 94,
        name: "0094_qualified_stall_observations",
        suspend_foreign_keys: &[],
        apply: migration_0094_qualified_stall_observations::apply,
    },
    Migration {
        version: 95,
        name: "0095_recovery_comparison",
        suspend_foreign_keys: &[],
        apply: migration_0095_recovery_comparison::apply,
    },
    Migration {
        version: 96,
        name: "0096_account_delivery_spill",
        suspend_foreign_keys: &[],
        apply: migration_0096_account_delivery_spill::apply,
    },
    Migration {
        version: 97,
        name: "0097_loss_created_at_bound",
        suspend_foreign_keys: &[],
        apply: migration_0097_loss_created_at_bound::apply,
    },
    Migration {
        version: 98,
        name: "0098_recovery_history_notices",
        suspend_foreign_keys: &[],
        apply: migration_0098_recovery_history_notices::apply,
    },
    Migration {
        version: 99,
        name: "0099_attachment_preparation_deferrals",
        suspend_foreign_keys: &[],
        apply: migration_0099_attachment_preparation_deferrals::apply,
    },
    Migration {
        version: 100,
        name: "0100_attachment_explicit_priority",
        suspend_foreign_keys: &[],
        apply: migration_0100_attachment_explicit_priority::apply,
    },
    Migration {
        version: 101,
        name: "0101_outgoing_attachment_uploads",
        suspend_foreign_keys: &[],
        apply: migration_0101_outgoing_attachment_uploads::apply,
    },
    Migration {
        version: 102,
        name: "0102_attachment_emoji_role",
        suspend_foreign_keys: &[],
        apply: migration_0102_attachment_emoji_role::apply,
    },
    Migration {
        version: 103,
        name: "0103_outgoing_attachment_upload_bodies",
        suspend_foreign_keys: &[],
        apply: migration_0103_outgoing_attachment_upload_bodies::apply,
    },
    Migration {
        version: 104,
        name: "0104_file_attachment_retention",
        suspend_foreign_keys: &[],
        apply: migration_0104_file_attachment_retention::apply,
    },
    Migration {
        version: 105,
        name: "0105_file_attachment_partials",
        suspend_foreign_keys:
            crate::base::migrations::migration_0105_file_attachment_partials::SUSPEND_FOREIGN_KEYS,
        apply: migration_0105_file_attachment_partials::apply,
    },
    Migration {
        version: 106,
        name: "0106_retained_attachment_chunks",
        suspend_foreign_keys: &[],
        apply: migration_0106_retained_attachment_chunks::apply,
    },
    Migration {
        version: 107,
        name: "0107_moderation_report_outbox",
        suspend_foreign_keys: &[],
        apply: migration_0107_moderation_report_outbox::apply,
    },
    Migration {
        version: 108,
        name: "0108_account_attachment_history",
        suspend_foreign_keys: &[],
        apply: migration_0108_account_attachment_history::apply,
    },
    Migration {
        version: 109,
        name: "0109_attachment_storage_block",
        suspend_foreign_keys: &[],
        apply: migration_0109_attachment_storage_block::apply,
    },
    Migration {
        version: 110,
        name: "0110_media_files",
        suspend_foreign_keys: &[],
        apply: migration_0110_media_files::apply,
    },
    Migration {
        version: 111,
        name: "0111_message_openmls_content",
        suspend_foreign_keys: &[],
        apply: migration_0111_message_openmls_content::apply,
    },
    Migration {
        version: 112,
        name: "0112_wire_partials",
        suspend_foreign_keys: &[],
        apply: migration_0112_wire_partials::apply,
    },
    Migration {
        version: 113,
        name: "0113_staged_media",
        suspend_foreign_keys:
            crate::base::migrations::migration_0113_staged_media::SUSPEND_FOREIGN_KEYS,
        apply: migration_0113_staged_media::apply,
    },
    Migration {
        version: 114,
        name: "0114_avatar_media_files",
        suspend_foreign_keys:
            crate::base::migrations::migration_0114_avatar_media_files::SUSPEND_FOREIGN_KEYS,
        apply: migration_0114_avatar_media_files::apply,
    },
    Migration {
        version: 115,
        name: "0115_recovery_replay_admission",
        suspend_foreign_keys: migration_0115_recovery_replay_admission::SUSPEND_FOREIGN_KEYS,
        apply: migration_0115_recovery_replay_admission::apply,
    },
    Migration {
        version: 116,
        name: "0116_attachment_keep_media",
        suspend_foreign_keys: &[],
        apply: migration_0116_attachment_keep_media::apply,
    },
    Migration {
        version: 117,
        name: "0117_push_token_reshare_repair",
        suspend_foreign_keys: &[],
        apply: migration_0117_push_token_reshare_repair::apply,
    },
    Migration {
        version: 118,
        name: "0118_push_token_gossip_state",
        suspend_foreign_keys: &[],
        apply: migration_0118_push_token_gossip_state::apply,
    },
    Migration {
        version: 119,
        name: "0119_push_snapshot_owed",
        suspend_foreign_keys: &[],
        apply: migration_0119_push_snapshot_owed::apply,
    },
    Migration {
        version: 120,
        name: "0120_member_count_accounts",
        suspend_foreign_keys: &[],
        apply: migration_0120_member_count_accounts::apply,
    },
    Migration {
        version: 121,
        name: "0121_drop_member_capabilities",
        suspend_foreign_keys: &[],
        apply: migration_0121_drop_member_capabilities::apply,
    },
    Migration {
        version: 122,
        name: "0122_push_join_window",
        suspend_foreign_keys: &[],
        apply: migration_0122_push_join_window::apply,
    },
    Migration {
        version: 123,
        name: "0123_recovery_coverage_ledger",
        suspend_foreign_keys: &[],
        apply: migration_0123_recovery_coverage_ledger::apply,
    },
    Migration {
        version: 124,
        name: "0124_recovery_attempt_cap",
        suspend_foreign_keys: &[],
        apply: migration_0124_recovery_attempt_cap::apply,
    },
    Migration {
        version: 125,
        name: "0125_device_groups",
        suspend_foreign_keys: &[],
        apply: migration_0125_device_groups::apply,
    },
    Migration {
        version: 126,
        name: "0126_recovery_coverage_uncovers",
        suspend_foreign_keys: &[],
        apply: migration_0126_recovery_coverage_uncovers::apply,
    },
    Migration {
        version: 127,
        name: "0127_recovery_units",
        suspend_foreign_keys: &[],
        apply: migration_0127_recovery_units::apply,
    },
    Migration {
        version: 128,
        name: "0128_loss_evidence_routes",
        suspend_foreign_keys: &[],
        apply: migration_0128_loss_evidence_routes::apply,
    },
    Migration {
        version: 129,
        name: "0129_device_group_welcome_expectations",
        suspend_foreign_keys: &[],
        apply: migration_0129_device_group_welcome_expectations::apply,
    },
    Migration {
        version: 130,
        name: "0130_recovery_coverage_remainders",
        suspend_foreign_keys: &[],
        apply: migration_0130_recovery_coverage_remainders::apply,
    },
    Migration {
        version: 131,
        name: "0131_account_sign_ins",
        suspend_foreign_keys: &[],
        apply: migration_0131_account_sign_ins::apply,
    },
    Migration {
        version: 132,
        name: "0132_loss_import_revision",
        suspend_foreign_keys: &[],
        apply: migration_0132_loss_import_revision::apply,
    },
    Migration {
        version: 133,
        name: "0133_device_links",
        suspend_foreign_keys: &[],
        apply: migration_0133_device_links::apply,
    },
    Migration {
        version: 134,
        name: "0134_recovery_recheck_revision",
        suspend_foreign_keys: &[],
        apply: migration_0134_recovery_recheck_revision::apply,
    },
    Migration {
        version: 135,
        name: "0135_recovery_unit_fences",
        suspend_foreign_keys: &[],
        apply: migration_0135_recovery_unit_fences::apply,
    },
    Migration {
        version: 136,
        name: "0136_recovery_conversion",
        suspend_foreign_keys: &[],
        apply: migration_0136_recovery_conversion::apply,
    },
    Migration {
        version: 137,
        name: "0137_device_renames",
        suspend_foreign_keys: &[],
        apply: migration_0137_device_renames::apply,
    },
    Migration {
        version: 138,
        name: "0138_account_device_history_keys",
        suspend_foreign_keys: &[],
        apply: migration_0138_account_device_history_keys::apply,
    },
    Migration {
        version: 139,
        name: "0139_app_event_imports",
        suspend_foreign_keys: &[],
        apply: migration_0139_app_event_imports::apply,
    },
    Migration {
        version: 140,
        name: "0140_private_key_packages",
        suspend_foreign_keys: &[],
        apply: migration_0140_private_key_packages::apply,
    },
    Migration {
        version: 141,
        name: "0141_sonar_stickers",
        suspend_foreign_keys: &[],
        apply: migration_0141_sonar_stickers::apply,
    },
    Migration {
        version: 142,
        name: "0142_sticker_asset_history",
        suspend_foreign_keys: &[],
        apply: migration_0142_sticker_asset_history::apply,
    },
    Migration {
        version: 143,
        name: "0143_device_activity",
        suspend_foreign_keys: &[],
        apply: migration_0143_device_activity::apply,
    },
    Migration {
        version: 144,
        name: "0144_announced_key_packages",
        suspend_foreign_keys: &[],
        apply: migration_0144_announced_key_packages::apply,
    },
    Migration {
        version: 145,
        name: "0145_roster_tag_keys",
        suspend_foreign_keys: &[],
        apply: migration_0145_roster_tag_keys::apply,
    },
    Migration {
        version: 146,
        name: "0146_device_removals",
        suspend_foreign_keys: &[],
        apply: migration_0146_device_removals::apply,
    },
    Migration {
        version: 147,
        name: "0147_device_removed_membership",
        suspend_foreign_keys: &[],
        apply: migration_0147_device_removed_membership::apply,
    },
    Migration {
        version: 148,
        name: "0148_compromise_warning",
        suspend_foreign_keys: &[],
        apply: migration_0148_compromise_warning::apply,
    },
    Migration {
        version: 149,
        name: "0149_history_deliveries",
        suspend_foreign_keys: &[],
        apply: migration_0149_history_deliveries::apply,
    },
    Migration {
        version: 150,
        name: "0150_epoch_gap_retries",
        suspend_foreign_keys: &[],
        apply: migration_0150_epoch_gap_retries::apply,
    },
    Migration {
        version: 151,
        name: "0151_recovery_unit_saturated_second",
        suspend_foreign_keys: &[],
        apply: migration_0151_recovery_unit_saturated_second::apply,
    },
    Migration {
        version: 152,
        name: "0152_reopened_epoch_gaps",
        suspend_foreign_keys: &[],
        apply: migration_0152_reopened_epoch_gaps::apply,
    },
    Migration {
        version: 153,
        name: "0153_recovery_copies",
        suspend_foreign_keys: &[],
        apply: migration_0153_recovery_copies::apply,
    },
    Migration {
        version: 160,
        name: "0160_sibling_welcomes",
        suspend_foreign_keys: &[],
        apply: migration_0160_sibling_welcomes::apply,
    },
    Migration {
        version: 161,
        name: "0161_small_state",
        suspend_foreign_keys: &[],
        apply: migration_0161_small_state::apply,
    },
    Migration {
        version: 162,
        name: "0162_imported_media_file_keys",
        suspend_foreign_keys: &[],
        apply: migration_0162_imported_media_file_keys::apply,
    },
    Migration {
        version: 163,
        name: "0163_backup_recovery_key",
        suspend_foreign_keys: &[],
        apply: migration_0163_backup_recovery_key::apply,
    },
    Migration {
        version: 164,
        name: "0164_backup_ledger",
        suspend_foreign_keys: &[],
        apply: migration_0164_backup_ledger::apply,
    },
    Migration {
        version: 165,
        name: "0165_drop_announced_key_packages",
        suspend_foreign_keys: &[],
        apply: migration_0165_drop_announced_key_packages::apply,
    },
    Migration {
        version: 166,
        name: "0166_blossom_history_deliveries",
        suspend_foreign_keys: &[],
        apply: migration_0166_blossom_history_deliveries::apply,
    },
    Migration {
        version: 167,
        name: "0167_reaction_attachment_sources",
        suspend_foreign_keys: &[],
        apply: migration_0167_reaction_attachment_sources::apply,
    },
    Migration {
        version: 168,
        name: "0168_backup_restore",
        suspend_foreign_keys: &[],
        apply: migration_0168_backup_restore::apply,
    },
    Migration {
        version: 169,
        name: "0169_sibling_welcome_resends",
        suspend_foreign_keys: &[],
        apply: migration_0169_sibling_welcome_resends::apply,
    },
    Migration {
        version: 170,
        name: "0170_invitation_decisions",
        suspend_foreign_keys: &[],
        apply: migration_0170_invitation_decisions::apply,
    },
    Migration {
        version: 171,
        name: "0171_device_edit_settings",
        suspend_foreign_keys: &[],
        apply: migration_0171_device_edit_settings::apply,
    },
    Migration {
        version: 172,
        name: "0172_group_rejoin",
        suspend_foreign_keys: &[],
        apply: migration_0172_group_rejoin::apply,
    },
    Migration {
        version: 173,
        name: "0173_recipient_confirmed_sends",
        suspend_foreign_keys: &[],
        apply: migration_0173_recipient_confirmed_sends::apply,
    },
    Migration {
        version: 174,
        name: "0174_heartbeat_welcome_repair",
        suspend_foreign_keys: &[],
        apply: migration_0174_heartbeat_welcome_repair::apply,
    },
    Migration {
        version: 175,
        name: "0175_pending_ref_watermark",
        suspend_foreign_keys: &[],
        apply: migration_0175_pending_ref_watermark::apply,
    },
    Migration {
        version: 176,
        name: "0176_device_group_moves",
        suspend_foreign_keys: &[],
        apply: migration_0176_device_group_moves::apply,
    },
    Migration {
        version: 177,
        name: "0177_welcome_failure_size_class",
        suspend_foreign_keys: &[],
        apply: migration_0177_welcome_failure_size_class::apply,
    },
    Migration {
        version: 178,
        name: "0178_emoji_sets",
        suspend_foreign_keys: &[],
        apply: migration_0178_emoji_sets::apply,
    },
    Migration {
        version: 179,
        name: "0179_chat_list_kind",
        suspend_foreign_keys: &[],
        apply: migration_0179_chat_list_kind::apply,
    },
    Migration {
        version: 180,
        name: "0180_removal_validation",
        suspend_foreign_keys: &[],
        apply: migration_0180_removal_validation::apply,
    },
    Migration {
        version: 200,
        name: "0200_chat_list_search_text",
        suspend_foreign_keys: &[],
        apply: migration_0200_chat_list_search_text::apply,
    },
    Migration {
        version: 201,
        name: "0201_device_inactivity_clock",
        suspend_foreign_keys: &[],
        apply: migration_0201_device_inactivity_clock::apply,
    },
    Migration {
        version: 202,
        name: "0202_sticker_pack_relays",
        suspend_foreign_keys: &[],
        apply: migration_0202_sticker_pack_relays::apply,
    },
    Migration {
        version: 203,
        name: "0203_prepared_group_member_outcomes",
        suspend_foreign_keys: &[],
        apply: migration_0203_prepared_group_member_outcomes::apply,
    },
    Migration {
        version: 204,
        name: "0204_deleted_failed_sends",
        suspend_foreign_keys: &[],
        apply: migration_0204_deleted_failed_sends::apply,
    },
    Migration {
        version: 205,
        name: "0205_attachment_storage_readmitted",
        suspend_foreign_keys: &[],
        apply: migration_0205_attachment_storage_readmitted::apply,
    },
    Migration {
        version: 206,
        name: "0206_committed_rosters",
        suspend_foreign_keys: &[],
        apply: migration_0206_committed_rosters::apply,
    },
    Migration {
        version: 207,
        name: "0207_commit_refusals",
        suspend_foreign_keys: &[],
        apply: migration_0207_commit_refusals::apply,
    },
    Migration {
        version: 208,
        name: "0208_nip22_comments",
        suspend_foreign_keys: &[],
        apply: migration_0208_nip22_comments::apply,
    },
    Migration {
        version: 209,
        name: "0209_file_backed_draft_attachments",
        suspend_foreign_keys: &[],
        apply: migration_0209_file_backed_draft_attachments::apply,
    },
    Migration {
        version: 210,
        name: "0210_changes_not_delivered",
        suspend_foreign_keys: &[],
        apply: migration_0210_changes_not_delivered::apply,
    },
    Migration {
        version: 211,
        name: "0211_sign_in_removals",
        suspend_foreign_keys: &[],
        apply: migration_0211_sign_in_removals::apply,
    },
    Migration {
        version: 212,
        name: "0212_attachment_body_removals",
        suspend_foreign_keys: &[],
        apply: migration_0212_attachment_body_removals::apply,
    },
    Migration {
        version: 213,
        name: "0213_epoch_gap_visit_window",
        suspend_foreign_keys: &[],
        apply: migration_0213_epoch_gap_visit_window::apply,
    },
    Migration {
        version: 214,
        name: "0214_link_chat_progress",
        suspend_foreign_keys: &[],
        apply: migration_0214_link_chat_progress::apply,
    },
    Migration {
        version: 215,
        name: "0215_released_receipt_stall_evidence",
        suspend_foreign_keys: &[],
        apply: migration_0215_released_receipt_stall_evidence::apply,
    },
    Migration {
        version: 216,
        name: "0216_welcome_key_package_event_id",
        suspend_foreign_keys: &[],
        apply: migration_0216_welcome_key_package_event_id::apply,
    },
    Migration {
        version: 217,
        name: "0217_untyped_thread_messages",
        suspend_foreign_keys: &[],
        apply: migration_0217_untyped_thread_messages::apply,
    },
    Migration {
        version: 218,
        name: "0218_retired_agent_text_streams",
        suspend_foreign_keys: &[],
        apply: migration_0218_retired_agent_text_streams::apply,
    },
    Migration {
        version: 219,
        name: "0219_agent_item_order",
        suspend_foreign_keys: &[],
        apply: migration_0219_agent_item_order::apply,
    },
    Migration {
        version: 220,
        name: "0220_chat_activity_creation_fallback",
        suspend_foreign_keys: &[],
        apply: migration_0220_chat_activity_creation_fallback::apply,
    },
    Migration {
        version: 221,
        name: "0221_agent_item_expired_targets",
        suspend_foreign_keys: &[],
        apply: migration_0221_agent_item_expired_targets::apply,
    },
    Migration {
        version: 222,
        name: "0222_small_state_broadcast_devices",
        suspend_foreign_keys: &[],
        apply: migration_0222_small_state_broadcast_devices::apply,
    },
    Migration {
        version: 223,
        name: "0223_local_deletion_invitation",
        suspend_foreign_keys: &[],
        apply: migration_0223_local_deletion_invitation::apply,
    },
    Migration {
        version: 224,
        name: "0224_epoch_gap_evidence_floor",
        suspend_foreign_keys: &[],
        apply: migration_0224_epoch_gap_evidence_floor::apply,
    },
    Migration {
        version: 225,
        name: "0225_welcome_delivery_ledger",
        suspend_foreign_keys: &[],
        apply: migration_0225_welcome_delivery_ledger::apply,
    },
    Migration {
        version: 226,
        name: "0226_local_submission_refused",
        suspend_foreign_keys: &[],
        apply: migration_0226_local_submission_refused::apply,
    },
    Migration {
        version: 227,
        name: "0227_welcome_expiry_mark",
        suspend_foreign_keys: &[],
        apply: migration_0227_welcome_expiry_mark::apply,
    },
    Migration {
        version: 228,
        name: "0228_canonicalize_group_id_hex",
        suspend_foreign_keys: &[],
        apply: migration_0228_canonicalize_group_id_hex::apply,
    },
    Migration {
        version: 229,
        name: "0229_unsealed_welcome",
        suspend_foreign_keys: &[],
        apply: migration_0229_unsealed_welcome::apply,
    },
    Migration {
        version: 230,
        name: "0230_recovery_hot_path_indexes",
        suspend_foreign_keys: &[],
        apply: migration_0230_recovery_hot_path_indexes::apply,
    },
    Migration {
        version: 231,
        name: "0231_link_chat_closed_count",
        suspend_foreign_keys: &[],
        apply: migration_0231_link_chat_closed_count::apply,
    },
    Migration {
        version: 232,
        name: "0232_epoch_gap_gen3",
        suspend_foreign_keys: &[],
        apply: migration_0232_epoch_gap_gen3::apply,
    },
    Migration {
        version: 233,
        name: "0233_drop_gen2_recovery_tables",
        suspend_foreign_keys: &[],
        apply: migration_0233_drop_gen2_recovery_tables::apply,
    },
    Migration {
        version: 234,
        name: "0234_chat_list_unread_mentions",
        suspend_foreign_keys: &[],
        apply: migration_0234_chat_list_unread_mentions::apply,
    },
    Migration {
        version: 235,
        name: "0235_openmls_write_epoch",
        suspend_foreign_keys: &[],
        apply: migration_0235_openmls_write_epoch::apply,
    },
    Migration {
        version: 236,
        name: "0236_recovery_route_pacing",
        suspend_foreign_keys: &[],
        apply: migration_0236_recovery_route_pacing::apply,
    },
    Migration {
        version: 237,
        name: "0237_transport_fanout_schedule",
        suspend_foreign_keys: &[],
        apply: migration_0237_transport_fanout_schedule::apply,
    },
    Migration {
        version: 238,
        name: "0238_local_submission_media_receipt",
        suspend_foreign_keys: &[],
        apply: migration_0238_local_submission_media_receipt::apply,
    },
    Migration {
        version: 239,
        name: "0239_multi_suite_lifecycle_and_history_keys",
        suspend_foreign_keys: &[],
        apply: migration_0239_multi_suite_lifecycle_and_history_keys::apply,
    },
    Migration {
        version: 240,
        name: "0240_durable_invite_plans",
        suspend_foreign_keys: &[],
        apply: migration_0240_durable_invite_plans::apply,
    },
    Migration {
        version: 241,
        name: "0241_drop_legacy_attachment_partials",
        suspend_foreign_keys: &[],
        apply: migration_0241_drop_legacy_attachment_partials::apply,
    },
    Migration {
        version: 242,
        name: "0242_cache_schema_versions",
        suspend_foreign_keys: &[],
        apply: migration_0242_cache_schema_versions::apply,
    },
    Migration {
        version: 243,
        name: "0243_chat_activity_anchors",
        suspend_foreign_keys: &[],
        apply: migration_0243_chat_activity_anchors::apply,
    },
    Migration {
        version: 244,
        name: "0244_sign_in_ciphersuite",
        suspend_foreign_keys: &[],
        apply: migration_0244_sign_in_ciphersuite::apply,
    },
    Migration {
        version: 245,
        name: "0245_ratchet_tree_reference_receive",
        suspend_foreign_keys: &[],
        apply: migration_0245_ratchet_tree_reference_receive::apply,
    },
    Migration {
        version: 246,
        name: "0246_widen_backup_recovery_keys",
        suspend_foreign_keys: migration_0246_widen_backup_recovery_keys::SUSPEND_FOREIGN_KEYS,
        apply: migration_0246_widen_backup_recovery_keys::apply,
    },
    Migration {
        version: 247,
        name: "0247_ratchet_tree_reference_send",
        suspend_foreign_keys: &[],
        apply: migration_0247_ratchet_tree_reference_send::apply,
    },
    Migration {
        version: 248,
        name: "0248_group_reinit_lineage",
        suspend_foreign_keys: &[],
        apply: migration_0248_group_reinit_lineage::apply,
    },
    Migration {
        version: 249,
        name: "0249_app_event_retention_expiry_index",
        suspend_foreign_keys: &[],
        apply: migration_0249_app_event_retention_expiry_index::apply,
    },
    Migration {
        version: 250,
        name: "0250_account_groups_reinitialized",
        suspend_foreign_keys: &[],
        apply: migration_0250_account_groups_reinitialized::apply,
    },
    Migration {
        version: 251,
        name: "0251_app_group_reinit_continuity",
        suspend_foreign_keys: &[],
        apply: migration_0251_app_group_reinit_continuity::apply,
    },
    Migration {
        version: 252,
        name: "0252_push_v2_state",
        suspend_foreign_keys: &[],
        apply: migration_0252_push_v2_state::apply,
    },
    Migration {
        version: 253,
        name: "0253_held_chat_avatars",
        suspend_foreign_keys: &[],
        apply: migration_0253_held_chat_avatars::apply,
    },
    Migration {
        version: 254,
        name: "0254_peer_pq_key_pins",
        suspend_foreign_keys: &[],
        apply: migration_0254_peer_pq_key_pins::apply,
    },
    Migration {
        version: 255,
        name: "0255_sign_in_pq_key",
        suspend_foreign_keys: &[],
        apply: migration_0255_sign_in_pq_key::apply,
    },
    Migration {
        version: 256,
        name: "0256_leaf_pq_key_incarnation",
        suspend_foreign_keys: &[],
        apply: migration_0256_leaf_pq_key_incarnation::apply,
    },
    Migration {
        version: 257,
        name: "0257_leaf_pq_key_held",
        suspend_foreign_keys: &[],
        apply: migration_0257_leaf_pq_key_held::apply,
    },
    Migration {
        version: 258,
        name: "0258_peer_pq_key_pin_sets",
        suspend_foreign_keys: &[],
        apply: migration_0258_peer_pq_key_pin_sets::apply,
    },
    Migration {
        version: 259,
        name: "0259_external_tree_invite_consent",
        suspend_foreign_keys: &[],
        apply: migration_0259_external_tree_invite_consent::apply,
    },
    Migration {
        version: 260,
        name: "0260_automatic_fetch_policy",
        suspend_foreign_keys: &[],
        apply: migration_0260_automatic_fetch_policy::apply,
    },
    Migration {
        version: 261,
        name: "0261_salted_push_token_fingerprints",
        suspend_foreign_keys: &[],
        apply: migration_0261_salted_push_token_fingerprints::apply,
    },
    Migration {
        version: 262,
        name: "0262_app_event_content_scrubbed",
        suspend_foreign_keys: &[],
        apply: migration_0262_app_event_content_scrubbed::apply,
    },
    Migration {
        version: 263,
        name: "0263_openmls_values_v3",
        suspend_foreign_keys: &[],
        apply: migration_0263_openmls_values_v3::apply,
    },
    Migration {
        version: 264,
        name: "0264_binary_group_fanout_records",
        suspend_foreign_keys: &[],
        apply: migration_0264_binary_group_fanout_records::apply,
    },
    Migration {
        version: 265,
        name: "0265_declined_invitation_routes",
        suspend_foreign_keys: &[],
        apply: migration_0265_declined_invitation_routes::apply,
    },
];

/// Run migration 0204's deleted-failed-send settle and drop on an open database,
/// so a test can compare it with the live projector. Test support only.
#[cfg(test)]
pub(crate) fn rerun_deleted_failed_sends(connection: &Connection) -> StorageResult<()> {
    migration_0204_deleted_failed_sends::settle_and_drop_deleted_failed_sends(connection)
}

/// Run migration 0173's recipient-confirmed backfill on an open database, so a
/// test can compare it with the live projector. Test support only.
#[cfg(test)]
pub(crate) fn rerun_recipient_confirmed_settle(connection: &Connection) -> StorageResult<()> {
    migration_0173_recipient_confirmed_sends::settle_recipient_confirmed_sends(connection)
}

/// Run migration 0117's push-token share repair on an open database. Test
/// support only.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn rerun_push_token_reshare_repair(tx: &Transaction<'_>) -> StorageResult<()> {
    migration_0117_push_token_reshare_repair::apply(tx)
}

/// Test fixtures use the same default-registry entry point as production with observation disabled.
#[cfg(test)]
pub(crate) fn run_all(connection: &mut Connection) -> StorageResult<usize> {
    run_all_observed(connection, None)
}

#[cfg(test)]
pub(crate) fn run(connection: &mut Connection, migrations: &[Migration]) -> StorageResult<()> {
    run_with_summary(connection, migrations).map(|_| ())
}

/// Leave the schema as a build whose last migration was `version` did.
#[cfg(test)]
pub(crate) fn run_through(connection: &mut Connection, version: i64) -> StorageResult<()> {
    let applied = MIGRATIONS
        .iter()
        .take_while(|migration| migration.version <= version)
        .count();
    run(connection, &MIGRATIONS[..applied])
}

/// Run a registry with the same validation and transaction rules but no progress callback.
#[cfg(test)]
fn run_with_summary(connection: &mut Connection, migrations: &[Migration]) -> StorageResult<usize> {
    run_with_summary_observed(connection, migrations, false, None)
}

/// Observe inspection and pending migration boundaries; already-recorded versions emit no apply events.
pub(crate) fn run_all_observed(
    connection: &mut Connection,
    observer: Option<&dyn Fn(crate::StorageOpenProgress)>,
) -> StorageResult<usize> {
    run_with_summary_observed(connection, MIGRATIONS, true, observer)
}
/// Validate ledger history before any body runs, then report each migration's returned outcome.
/// Observation faults cannot replace a storage error or allow a failed ledger entry to commit.
/// `use_baseline` lets an empty database start from [`baseline`] instead of replaying the covered migrations.
fn run_with_summary_observed(
    connection: &mut Connection,
    migrations: &[Migration],
    use_baseline: bool,
    observer: Option<&dyn Fn(crate::StorageOpenProgress)>,
) -> StorageResult<usize> {
    crate::base::open_progress::observe(
        observer,
        crate::StorageOpenProgress::Phase(crate::StorageOpenPhase::MigrationInspection),
    );
    ensure_migration_table(connection)?;
    ensure_ordered(migrations)?;
    let mut applied_versions = applied_versions(connection)?;
    reconcile_legacy_migration_names(connection, migrations, &mut applied_versions)?;
    reject_unknown_future_migrations(&applied_versions, migrations)?;
    if applied_versions.is_empty() {
        record_empty_creation(connection)?;
    }

    let attempted_baseline = use_baseline && applied_versions.is_empty();
    let mut applied = if attempted_baseline {
        baseline::apply(connection, migrations, observer)?
    } else {
        0
    };
    if attempted_baseline && applied == 0 {
        // Another opener won the baseline race. Its ledger is authoritative;
        // don't report its migrations as our own work or emit per-body progress.
        applied_versions = self::applied_versions(connection)?;
        reject_unknown_future_migrations(&applied_versions, migrations)?;
    }
    let baseline_applied = applied > 0;
    for migration in migrations {
        if baseline_applied && migration.version <= baseline::BASELINE_VERSION {
            continue;
        }
        match applied_versions.get(&migration.version) {
            Some(name) if name == migration.name => continue,
            Some(name) => {
                return Err(StorageError::Backend(format!(
                    "migration {} was applied as {name}, expected {}",
                    migration.version, migration.name
                )));
            }
            None => {
                applied += usize::from(apply_migration(connection, migration, observer)?);
            }
        }
    }

    Ok(applied)
}

fn applied_versions(
    connection: &Connection,
) -> StorageResult<std::collections::BTreeMap<i64, String>> {
    connection
        .prepare("SELECT version, name FROM cgka_schema_migrations")
        .storage()?
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .storage()?
        .collect::<Result<_, _>>()
        .storage()
}

fn ensure_migration_table(connection: &Connection) -> StorageResult<()> {
    connection
        .execute_batch(
            r#"
CREATE TABLE IF NOT EXISTS cgka_schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at_unix_seconds INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cgka_database_origin (
    id INTEGER PRIMARY KEY CHECK (id = 1)
);
"#,
        )
        .storage()
}

/// Record, before the first migration commits, that this database was created
/// empty. Its one row says so; a database first migrated by a build that did
/// not record this has an empty table, whatever it holds, so callers treat it
/// as possibly older than any rule they key on creation. An open that ends
/// between this commit and the first migration's finds the ledger still empty
/// and writes nothing new.
fn record_empty_creation(connection: &mut Connection) -> StorageResult<()> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .storage()?;
    tx.execute(
        "INSERT OR IGNORE INTO cgka_database_origin (id)
         SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM cgka_schema_migrations)",
        [],
    )
    .storage()?;
    tx.commit().storage()
}

/// Whether `connection`'s database was created empty by a build that records
/// it ([`record_empty_creation`]).
pub(crate) fn created_empty(connection: &Connection) -> StorageResult<bool> {
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM cgka_database_origin WHERE id = 1)",
            [],
            |row| row.get(0),
        )
        .storage()
}

fn ensure_ordered(migrations: &[Migration]) -> StorageResult<()> {
    let mut previous = None;
    for migration in migrations {
        if migration.version <= 0 {
            return Err(StorageError::Backend(format!(
                "migration versions must be positive: {}",
                migration.version
            )));
        }
        if let Some(previous) = previous
            && migration.version <= previous
        {
            return Err(StorageError::Backend(format!(
                "migrations must be strictly ordered: {previous} then {}",
                migration.version
            )));
        }
        previous = Some(migration.version);
    }
    Ok(())
}

fn reject_unknown_future_migrations(
    applied_versions: &std::collections::BTreeMap<i64, String>,
    migrations: &[Migration],
) -> StorageResult<()> {
    let latest_known = migrations.last().map(|m| m.version).unwrap_or(0);
    if let Some((&version, _)) = applied_versions.last_key_value()
        && version > latest_known
    {
        return Err(StorageError::UnsupportedSchemaVersion {
            found: version,
            latest_supported: latest_known,
        });
    }
    Ok(())
}

fn reconcile_legacy_migration_names(
    connection: &mut Connection,
    migrations: &[Migration],
    applied_versions: &mut std::collections::BTreeMap<i64, String>,
) -> StorageResult<()> {
    const LEGACY_CHAT_LIST_AVATAR_URL: &str = "0009_chat_list_avatar_url";
    const APP_EVENT_SOURCE_EPOCH: &str = "0009_app_event_source_epoch";

    let expects_app_event_source_epoch = migrations
        .iter()
        .any(|migration| migration.version == 9 && migration.name == APP_EVENT_SOURCE_EPOCH);
    if !expects_app_event_source_epoch {
        return Ok(());
    }

    let Some(applied) = applied_versions.get(&9) else {
        return Ok(());
    };
    if applied != LEGACY_CHAT_LIST_AVATAR_URL {
        return Ok(());
    }

    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .storage()?;
    add_column_if_missing(&tx, "app_events", "source_epoch", "INTEGER")?;
    add_column_if_missing(&tx, "message_timeline", "source_epoch", "INTEGER")?;
    tx.execute(
        "UPDATE cgka_schema_migrations
            SET name = ?1
          WHERE version = 9
            AND name = ?2",
        params![APP_EVENT_SOURCE_EPOCH, LEGACY_CHAT_LIST_AVATAR_URL],
    )
    .storage()?;
    tx.commit().storage()?;
    applied_versions.insert(9, APP_EVENT_SOURCE_EPOCH.to_owned());
    Ok(())
}

fn add_column_if_missing(
    tx: &Transaction<'_>,
    table: &str,
    column: &str,
    definition: &str,
) -> StorageResult<()> {
    if table_has_column(tx, table, column)? {
        return Ok(());
    }
    tx.execute_batch(&format!(
        "ALTER TABLE {table} ADD COLUMN {column} {definition};"
    ))
    .storage()
}

fn table_has_column(tx: &Transaction<'_>, table: &str, column: &str) -> StorageResult<bool> {
    let mut statement = tx
        .prepare(&format!("PRAGMA table_info({table})"))
        .storage()?;
    let mut rows = statement.query([]).storage()?;
    while let Some(row) = rows.next().storage()? {
        let name: String = row.get("name").storage()?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn applied_name(connection: &Connection, version: i64) -> StorageResult<Option<String>> {
    connection
        .query_row(
            "SELECT name FROM cgka_schema_migrations WHERE version = ?1",
            params![version],
            |row| row.get(0),
        )
        .optional()
        .storage()
}

/// Record `migration` in the ledger as applied now, inside the caller's transaction.
fn record_applied(connection: &Connection, migration: &Migration) -> StorageResult<()> {
    connection
        .prepare_cached(
            "INSERT INTO cgka_schema_migrations (version, name, applied_at_unix_seconds)
             VALUES (?1, ?2, CAST(strftime('%s', 'now') AS INTEGER))",
        )
        .storage()?
        .execute(params![migration.version, migration.name])
        .storage()?;
    Ok(())
}

/// Honor each migration's declared connection-local FK scope before BEGIN and validate it before ledger commit.
fn apply_migration(
    connection: &mut Connection,
    migration: &Migration,
    observer: Option<&dyn Fn(crate::StorageOpenProgress)>,
) -> StorageResult<bool> {
    let mut mode =
        MigrationForeignKeys::new(connection, !migration.suspend_foreign_keys.is_empty())?;
    let mut started = false;
    let result = (|| {
        let tx = mode
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .storage()?;
        if let Some(name) = applied_name(&tx, migration.version)? {
            if name == migration.name {
                return tx.commit().storage().map(|()| false);
            }
            return Err(StorageError::Backend(format!(
                "migration {} was applied as {name}, expected {}",
                migration.version, migration.name
            )));
        }
        started = true;
        crate::base::open_progress::observe(
            observer,
            crate::StorageOpenProgress::MigrationStarted(migration.version as u32),
        );
        (migration.apply)(&tx)?;
        for table in migration.suspend_foreign_keys {
            let violations: i64 = tx
                .query_row(
                    "SELECT count(*) FROM pragma_foreign_key_check(?1)",
                    [table],
                    |r| r.get(0),
                )
                .storage()?;
            if violations != 0 {
                return Err(StorageError::Backend(
                    "migration would violate foreign keys".into(),
                ));
            }
        }
        record_applied(&tx, migration)?;
        #[cfg(test)]
        migration_crash_pause(migration.version);
        tx.commit().storage().map(|()| true)
    })();
    let restored = mode.restore();
    let result = result.and_then(|applied| restored.map(|()| applied));
    if started {
        crate::base::open_progress::observe(
            observer,
            crate::StorageOpenProgress::MigrationFinished {
                version: migration.version as u32,
                success: result.is_ok(),
            },
        );
    }
    result
}

/// A panic or transaction error also restores the original connection setting.
struct MigrationForeignKeys<'a> {
    connection: &'a mut Connection,
    restore_enabled: bool,
}
impl<'a> MigrationForeignKeys<'a> {
    /// Suspend enabled enforcement for a declared migration scope before starting its transaction.
    fn new(connection: &'a mut Connection, suspend: bool) -> StorageResult<Self> {
        let enabled = suspend
            && connection
                .pragma_query_value(None, "foreign_keys", |r| r.get::<_, bool>(0))
                .storage()?;
        if enabled {
            connection
                .pragma_update(None, "foreign_keys", false)
                .storage()?;
        }
        Ok(Self {
            connection,
            restore_enabled: enabled,
        })
    }
    /// Restore and verify the original enabled setting after the transaction has committed or rolled back.
    fn restore(&mut self) -> StorageResult<()> {
        if self.restore_enabled {
            self.connection
                .pragma_update(None, "foreign_keys", true)
                .storage()?;
            let enabled = self
                .connection
                .pragma_query_value(None, "foreign_keys", |r| r.get::<_, bool>(0))
                .storage()?;
            if !enabled {
                return Err(StorageError::Backend(
                    "migration foreign keys could not be restored".into(),
                ));
            }
            self.restore_enabled = false;
        }
        Ok(())
    }
}
impl Drop for MigrationForeignKeys<'_> {
    /// Make a best-effort restoration during unwinding; the transaction is dropped before this guard.
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
fn migration_crash_pause(version: i64) {
    let expected = version.to_string();
    if std::env::var("MDK_STORAGE_TEST_MIGRATION_CRASH_VERSION").as_deref() != Ok(expected.as_str())
    {
        return;
    }
    let ready = std::env::var_os("MDK_STORAGE_TEST_CRASH_READY_FILE")
        .expect("migration crash ready-file path");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(ready)
        .expect("create migration crash ready file");
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
mod tests {
    use super::*;
    use crate::base::test_support::{gid, mid, sample_group, sample_message};
    use crate::{
        SqlCipherHardening, SqlCipherKey, SqliteAccountStorage, SqliteAppStorage, epoch_to_i64,
        message_state_to_i64, open_hardened_sqlcipher, serialize,
    };
    use cgka_traits::message::{MessageRecord, MessageState, StoredMessagePayload};
    use cgka_traits::storage::{GroupStorage, MessageStorage};
    use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
    use std::io::{Read, Write};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    /// Reopening a current encrypted database inspects the ledger once and
    /// reserves no write transaction (mdk#3807).
    #[test]
    fn current_database_reopen_reads_migration_ledger_once_without_write_transactions() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::cell::Cell;
        thread_local! { static WORK: Cell<(usize, usize)> = const { Cell::new((0, 0)) }; }
        fn trace(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(statement, _) = event {
                let sql = statement.sql();
                let sql = sql.trim_start();
                WORK.with(|work| {
                    let (selects, writes) = work.get();
                    work.set((
                        selects + usize::from(sql.starts_with("SELECT")),
                        writes + usize::from(sql.starts_with("BEGIN")),
                    ));
                });
            }
        }
        crate::base::connection::use_production_storage_for_test_process();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("migration-reopen.sqlite");
        let mut conn = keyed_connection(&path);
        run_all(&mut conn).unwrap();
        drop(conn);
        let mut conn = keyed_connection(&path);
        WORK.set((0, 0));
        conn.trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace))
            .unwrap();
        assert_eq!(run_all(&mut conn).unwrap(), 0);
        conn.trace_v2(
            TraceEventCodes::empty(),
            None::<fn(rusqlite::trace::TraceEvent<'_>)>,
        )
        .unwrap();
        assert_eq!(WORK.get(), (1, 0), "SELECTs and BEGINs on current reopen");
    }

    const CRASH_CHILD_ENV: &str = "MDK_STORAGE_TEST_CRASH_CHILD";

    const CRASH_DATABASE_ENV: &str = "MDK_STORAGE_TEST_CRASH_DATABASE";
    const CRASH_READY_FILE_ENV: &str = "MDK_STORAGE_TEST_CRASH_READY_FILE";
    const TEST_DATABASE_KEY: &str = "storage format migration crash key";
    const V0_9_12_FIXTURE_KEY: &str = "mdk storage v1 fixture key";
    const V0_9_12_FIXTURE: &[u8] = include_bytes!("../../fixtures/storage-v1-v0.9.12.bin");

    /// Regression for #3798: migration transactions (`record_empty_creation` and
    /// `apply_migration`) must use `BEGIN IMMEDIATE` so a read-then-write body
    /// waits on `busy_timeout`/busy handler under concurrent WAL writes instead
    /// of aborting immediately with `SQLITE_BUSY_SNAPSHOT`.
    #[test]
    fn migration_runner_transactions_take_immediate_write_lock_under_wal_contention() {
        use std::cell::RefCell;
        use std::sync::mpsc;

        thread_local! {
            static HANDSHAKE: RefCell<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> =
                const { RefCell::new(None) };
        }
        fn release_on_busy(_calls: i32) -> bool {
            HANDSHAKE.with_borrow_mut(|pair| {
                if let Some((release_tx, done_rx)) = pair.take() {
                    let _ = release_tx.send(());
                    let _ = done_rx.recv_timeout(Duration::from_secs(5));
                }
            });
            true
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("migration-immediate.sqlite");
        let mut conn = Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE lock_probe(v INTEGER);")
            .unwrap();
        ensure_migration_table(&conn).unwrap();
        conn.busy_handler(Some(release_on_busy)).unwrap();

        let mut run_with_wal_writer = |op: &mut dyn FnMut(&mut Connection) -> StorageResult<()>| {
            let (held_tx, held_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let (done_tx, done_rx) = mpsc::channel();
            HANDSHAKE.set(Some((release_tx, done_rx)));
            let holder_path = path.clone();
            let holder = thread::spawn(move || {
                let holder_conn = Connection::open(&holder_path).unwrap();
                holder_conn
                    .execute_batch("BEGIN IMMEDIATE; INSERT INTO lock_probe VALUES (1);")
                    .unwrap();
                held_tx.send(()).unwrap();
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
                holder_conn.execute_batch("COMMIT;").unwrap();
                let _ = done_tx.send(());
            });
            held_rx.recv().unwrap();
            let result = op(&mut conn);
            let leftover = HANDSHAKE.take();
            let contended = leftover.is_none();
            if let Some((release_tx, _)) = leftover {
                let _ = release_tx.send(());
            }
            holder.join().unwrap();
            assert!(
                contended,
                "migration transaction must wait on the busy handler via BEGIN IMMEDIATE; result={result:?}"
            );
            result.expect("BEGIN IMMEDIATE should succeed once concurrent WAL writer commits");
        };

        run_with_wal_writer(&mut |c| record_empty_creation(c));

        let read_then_write = Migration {
            version: 1,
            name: "0001_read_then_write_probe",
            suspend_foreign_keys: &[],
            apply: |tx| {
                let _: i64 = tx
                    .query_row("SELECT count(*) FROM lock_probe", [], |r| r.get(0))
                    .storage()?;
                tx.execute("INSERT INTO lock_probe VALUES (2)", [])
                    .storage()?;
                Ok(())
            },
        };
        run_with_wal_writer(&mut |c| apply_migration(c, &read_then_write, None).map(|_| ()));
    }

    /// A database records that it was created empty before its first migration
    /// commits, so opens that end before or after that migration leave the
    /// record for the open that finishes the schema (mdk#3486). The v0.10.4
    /// upgrade test proves an older database gains no record.
    #[test]
    fn empty_creation_is_recorded_before_an_interrupted_first_open_ends() {
        let mut conn = Connection::open_in_memory().unwrap();
        run(&mut conn, &[]).unwrap();
        assert!(created_empty(&conn).unwrap());
        run(&mut conn, &MIGRATIONS[..1]).unwrap();
        run(&mut conn, MIGRATIONS).unwrap();
        assert!(created_empty(&conn).unwrap());
    }

    /// Legacy provenance remains label-only; settings were not part of its
    /// intention and must never be synthesized by upgrading a database.
    #[test]
    fn migration_0171_keeps_legacy_renames_label_only() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 166).unwrap();
        conn.execute(
            "INSERT INTO device_renames VALUES ('aa', 'Laptop', ?1, ?2)",
            params![vec![3_u8; 16], vec![0_u8; 17]],
        )
        .unwrap();
        run_through(&mut conn, 171).unwrap();
        let row: (String, Vec<u8>, Vec<u8>, Option<u8>) = conn
            .query_row(
                "SELECT label, written, replaced, settings FROM device_renames WHERE slot_id_hex = 'aa'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(row, ("Laptop".into(), vec![3; 16], vec![0; 17], None));
        conn.execute("UPDATE device_renames SET settings = 5", [])
            .unwrap();
        let error = conn
            .execute("UPDATE device_renames SET settings = 8", [])
            .expect_err("settings above the three-bit mask must fail");
        assert!(matches!(
            error,
            rusqlite::Error::SqliteFailure(ref inner, _)
                if inner.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK
        ));
    }

    /// D91 makes unknown pre-upgrade activity ineligible until a later source
    /// epoch, while a freshly installed local group qualifies immediately.
    #[test]
    fn migration_0169_freezes_existing_group_activity_floor_without_changing_initial_delivery() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 166).unwrap();
        conn.execute_batch(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES(x'aa', 7, x'00');
            INSERT INTO cgka_processed_transport_ids(id, group_id) VALUES(x'bb', x'aa');",
        )
        .unwrap();
        run_through(&mut conn, 169).unwrap();
        conn.execute_batch(
            "UPDATE cgka_groups SET epoch = 8 WHERE id = x'aa';
            INSERT INTO cgka_groups(id, epoch, record) VALUES(x'cc', 0, x'00');",
        )
        .unwrap();
        let floors: Vec<i64> = conn
            .prepare("SELECT sibling_resend_after_epoch FROM cgka_groups ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(floors, vec![7, -1]);
        let legacy: (Option<Vec<u8>>, Option<i64>) = conn.query_row(
            "SELECT content_id, source_observed_order FROM cgka_processed_transport_ids WHERE id = x'bb'", [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(legacy, (None, None));
    }

    /// D81 retires the unused announcement history without changing the
    /// device group's authoritative record. Exercise a populated upgrade.
    #[test]
    fn migration_0165_drops_announced_key_packages_and_keeps_the_group() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 164).unwrap();
        conn.execute_batch(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES (x'aa', 7, x'00');
             INSERT INTO cgka_announced_key_packages
                 (group_id, slot, key_package_ref, last_seen_at)
                 VALUES (x'aa', zeroblob(32), x'bb', 100);",
        )
        .unwrap();

        run_through(&mut conn, 165).unwrap();

        let objects: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name IN
                 ('cgka_announced_key_packages', 'cgka_announced_key_packages_by_age')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            objects, 0,
            "the retired table and its age index must be gone"
        );
        let group: (i64, Vec<u8>) = conn
            .query_row(
                "SELECT epoch, record FROM cgka_groups WHERE id = x'aa'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(group, (7, vec![0]));
    }

    /// Migration 0173 settles a failed, unaccepted send a peer reacted to and
    /// nothing else: pending sends, relay-accepted failures, own reactions,
    /// convergence withdrawals, accepted sends, received rows and unreadable
    /// summaries keep their state.
    #[test]
    fn migration_0173_settles_only_sends_a_peer_reacted_to() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 172).unwrap();
        let reactions = |senders: &[&str]| {
            let user_reactions = senders
                .iter()
                .map(|sender| serde_json::json!({ "sender": sender, "emoji": "+" }))
                .collect::<Vec<_>>();
            serde_json::json!({ "by_emoji": {}, "user_reactions": user_reactions }).to_string()
        };
        let rows = [
            (
                "failed_peer",
                "sent",
                None,
                Some("local_publish_failed"),
                reactions(&["peer"]),
            ),
            (
                "pending_peer",
                "sent",
                None,
                None,
                reactions(&["me", "peer"]),
            ),
            (
                "accepted_failed_peer",
                "sent",
                Some("wrapper-f"),
                Some("local_publish_failed"),
                reactions(&["peer"]),
            ),
            (
                "failed_self",
                "sent",
                None,
                Some("local_publish_failed"),
                reactions(&["me"]),
            ),
            (
                "failed_none",
                "sent",
                None,
                Some("local_publish_failed"),
                reactions(&[]),
            ),
            (
                "losing_peer",
                "sent",
                None,
                Some("LosingBranch"),
                reactions(&["peer"]),
            ),
            (
                "accepted_peer",
                "sent",
                Some("wrapper-a"),
                None,
                reactions(&["peer"]),
            ),
            (
                "received_peer",
                "received",
                Some("wrapper-r"),
                None,
                reactions(&["peer"]),
            ),
            (
                "damaged",
                "sent",
                None,
                Some("local_publish_failed"),
                "not json".to_owned(),
            ),
        ];
        for (index, (id, direction, source, status, reactions_json)) in rows.iter().enumerate() {
            conn.execute(
                "INSERT INTO message_timeline
                    (group_id_hex, message_id_hex, source_message_id_hex, direction, sender,
                     plaintext, kind, tags_json, timeline_at, received_at, reactions_json,
                     invalidation_status)
                 VALUES ('g', ?1, ?2, ?3, 'me', 'hi', 9, '[]', ?4, ?4, ?5, ?6)",
                rusqlite::params![id, source, direction, index as i64, reactions_json, status],
            )
            .unwrap();
        }

        run_through(&mut conn, 173).unwrap();

        let state = |id: &str| -> (Option<String>, i64) {
            conn.query_row(
                "SELECT invalidation_status, recipient_confirmed FROM message_timeline
                 WHERE message_id_hex = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
        };
        let failed = Some("local_publish_failed".to_owned());
        assert_eq!(state("failed_peer"), (None, 1));
        assert_eq!(state("pending_peer"), (None, 0));
        assert_eq!(state("accepted_failed_peer"), (failed.clone(), 0));
        assert_eq!(state("failed_self"), (failed.clone(), 0));
        assert_eq!(state("failed_none"), (failed.clone(), 0));
        assert_eq!(state("losing_peer"), (Some("LosingBranch".to_owned()), 0));
        assert_eq!(state("accepted_peer"), (None, 0));
        assert_eq!(state("received_peer"), (None, 0));
        assert_eq!(state("damaged"), (failed, 0));
        let index_sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE name = 'idx_message_timeline_chat_preview'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(index_sql.contains("recipient_confirmed = 1"));
    }

    #[test]
    fn presentation_upgrade_adds_durable_storage_without_rewriting_group_names() {
        let mut conn = Connection::open_in_memory().unwrap();
        run(&mut conn, &MIGRATIONS[..64]).unwrap();
        conn.execute_batch(
            "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at)
                            VALUES ('aa', 'fixture', 'Deliberately chosen name', 7);
             INSERT INTO chat_list_rows(group_id_hex, activity_sort_at, updated_at) VALUES ('aa', 19, 7);
             INSERT INTO direct_conversation_members VALUES ('aa', 'bb'), ('aa', 'cc');",
        )
        .unwrap();
        // Simulate interruption after the DDL/data work but before commit.
        {
            let tx = conn.transaction().unwrap();
            super::migration_0065_chat_presentation::apply(&tx).unwrap();
            tx.rollback().unwrap();
        }
        let columns: i64 = conn.query_row("SELECT COUNT(*) FROM pragma_table_info('chat_list_rows') WHERE name = 'presentation_json'", [], |r| r.get(0)).unwrap();
        assert_eq!(columns, 0);
        run_all(&mut conn).unwrap();
        run_all(&mut conn).unwrap();
        let present: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('chat_list_rows') WHERE name = 'presentation_json')",
            [], |row| row.get(0),
        ).unwrap();
        assert!(
            present,
            "chat rows must persist selected presentation in the account database"
        );
        let name: String = conn
            .query_row(
                "SELECT profile_name FROM account_groups WHERE group_id_hex = 'aa'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(name, "Deliberately chosen name");
        let preserved: (i64, i64, bool) = conn.query_row("SELECT activity_sort_at, length(presentation_row_epoch), presentation_json IS NULL FROM chat_list_rows WHERE group_id_hex = 'aa'", [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(preserved, (19, 16, true));
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM chat_presentation_members", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
            2
        );
    }

    /// 0141 adds a nullable chat-list tag column next to populated rows and
    /// creates the sticker tables; 0142 backfills exact-hash history from the
    /// stickers already stored. Neither may disturb existing chat rows.
    #[test]
    fn sticker_migrations_upgrade_populated_schema() {
        let through = |version: i64| {
            MIGRATIONS
                .iter()
                .position(|migration| migration.version == version)
                .unwrap()
                + 1
        };
        let mut conn = Connection::open_in_memory().unwrap();
        run(&mut conn, &MIGRATIONS[..through(140)]).unwrap();
        conn.execute_batch(
            "INSERT INTO account_groups(group_id_hex, endpoint, updated_at)
                VALUES ('aa', 'fixture', 1);
             INSERT INTO chat_list_rows(
                group_id_hex, updated_at, last_message_id_hex,
                last_message_preview, last_message_timeline_at
             ) VALUES ('aa', 1, 'message', 'hello', 1);",
        )
        .unwrap();

        run(&mut conn, &MIGRATIONS[..through(141)]).unwrap();
        let (preview, tags): (String, Option<String>) = conn
            .query_row(
                "SELECT last_message_preview, last_message_tags_json
                 FROM visible_chat_list_rows WHERE group_id_hex = 'aa'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(preview, "hello");
        assert_eq!(tags, None, "an existing preview has no tags until rebuilt");
        conn.execute_batch(
            "INSERT INTO app_sticker_packs(
                coordinate, author_pubkey_hex, identifier, event_id_hex, created_at, title
             ) VALUES ('pack', 'ab', 'cats', 'ee', 1, 'Cats');
             INSERT INTO app_stickers(
                pack_coordinate, shortcode, url, sha256, mime, position
             ) VALUES ('pack', 'wave', 'https://cdn.example/h', 'hash', 'image/webp', 0);",
        )
        .unwrap();

        run_all(&mut conn).unwrap();
        run_all(&mut conn).unwrap();
        let copied: (String, String, String) = conn
            .query_row(
                "SELECT shortcode, sha256, url FROM app_sticker_assets
                 WHERE pack_coordinate = 'pack'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            copied,
            (
                "wave".to_owned(),
                "hash".to_owned(),
                "https://cdn.example/h".to_owned()
            )
        );
        let chat_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM chat_list_rows", [], |row| row.get(0))
            .unwrap();
        assert_eq!(chat_rows, 1);
    }

    #[test]
    fn sticker_relays_upgrade() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 201).unwrap();
        conn.execute_batch(
            "INSERT INTO app_sticker_packs(
                coordinate, author_pubkey_hex, identifier, event_id_hex, created_at, title
             ) VALUES ('pack', 'ab', 'cats', 'ee', 42, 'Cats');",
        )
        .unwrap();
        run_through(&mut conn, 202).unwrap();
        let row: (String, i64, String, String) = conn
            .query_row(
                "SELECT event_id_hex, created_at, title, relays_json
                 FROM app_sticker_packs WHERE coordinate = 'pack'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            row,
            ("ee".to_owned(), 42, "Cats".to_owned(), "[]".to_owned())
        );
    }

    #[test]
    fn seen_recency_index_upgrade() {
        let mut conn = Connection::open_in_memory().unwrap();
        run(&mut conn, &MIGRATIONS[..62]).unwrap();
        conn.execute_batch(
            "INSERT INTO seen_events(rowid, event_id, seen_at) VALUES
             (2, 'old', 1), (5, 'tie-first', 9), (11, 'tie-last', 9);",
        )
        .unwrap();
        run_all(&mut conn).unwrap();
        run_all(&mut conn).unwrap();
        let mut statement = conn
            .prepare("SELECT event_id FROM seen_events ORDER BY seen_at DESC, rowid DESC")
            .unwrap();
        let ids = statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(ids, ["tie-last", "tie-first", "old"]);
        assert_eq!(statement.get_status(rusqlite::StatementStatus::Sort), 0);
    }

    fn recovery_completion_rows(
        conn: &Connection,
        table: &str,
    ) -> Vec<Vec<rusqlite::types::Value>> {
        let mut statement = conn
            .prepare(&format!("SELECT * FROM {table} ORDER BY 1,2"))
            .unwrap();
        let columns = statement.column_count();
        statement
            .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn recovery_completion_migration_preserves_populated_state() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 91).unwrap();
        conn.execute_batch(
            "INSERT INTO account_state(label,updated_at) VALUES ('alice',100);
            INSERT INTO cgka_groups(id,epoch,record) VALUES (x'aa',7,x'00');
            INSERT INTO app_epoch_backfill_intents VALUES (x'aa',7,123);
            INSERT INTO account_delivery_recovery VALUES ('alice',42,124,0);
            INSERT INTO app_epoch_stall_evidence VALUES (x'aa',7,2,0,123000,123);
            INSERT INTO cgka_released_transport_receipts VALUES (x'bb',x'aa',7);
            INSERT INTO cgka_maintenance_obligations VALUES (x'01',x'aa',1,x'1234');
            INSERT INTO transport_reconciliation_items VALUES (0,x'',zeroblob(32),120);
            INSERT INTO transport_reconciliation_route_state VALUES (0,x'',119,zeroblob(32));
            INSERT INTO transport_reconciliation_scheduler VALUES (1,0,x'');",
        )
        .unwrap();
        run_through(&mut conn, 92).unwrap();
        conn.execute_batch("UPDATE account_recovery_state SET next_attempt=9,retry_ordinal=4,
            retry_recorded_at_ms=1000,retry_delay_ms=15000,retry_not_before_ms=16000;
            INSERT INTO account_recovery_obligations(demand_key,cause,created_at_ms,updated_at_ms,caller_origin,urgency)
            VALUES ('explicit:existing',3,1000,1000,1,1);").unwrap();
        let preserved = [
            "account_recovery_obligations",
            "account_recovery_scopes",
            "account_delivery_loss_evidence",
            "app_epoch_stall_evidence",
            "cgka_released_transport_receipts",
            "cgka_maintenance_obligations",
            "transport_reconciliation_items",
            "transport_reconciliation_route_state",
            "transport_reconciliation_scheduler",
        ];
        let before: Vec<_> = preserved
            .iter()
            .map(|table| recovery_completion_rows(&conn, table))
            .collect();
        let state_before = recovery_completion_rows(&conn, "account_recovery_state");
        run_through(&mut conn, 95).unwrap();
        use rusqlite::types::Value::{Integer, Null};
        for (table, expected) in preserved.iter().zip(&before) {
            let added = match *table {
                // Existing journals have no proof that invalidation ran.
                "cgka_released_transport_receipts" => vec![Integer(0)],
                // Preserve every legacy counter and warning, but never promote
                // old EOSE observations into qualified stagnation evidence.
                "app_epoch_stall_evidence" => vec![Null, Integer(0), Integer(0), Null],
                _ => Vec::new(),
            };
            let upgraded: Vec<_> = expected
                .iter()
                .cloned()
                .map(|mut row| {
                    row.extend(added.iter().cloned());
                    row
                })
                .collect();
            assert_eq!(
                recovery_completion_rows(&conn, table),
                upgraded,
                "{table} changed during the upgrade"
            );
        }
        let mut state = state_before[0].clone();
        state.extend([Null, Integer(0), Integer(0)]);
        assert_eq!(
            recovery_completion_rows(&conn, "account_recovery_state"),
            [state],
            "route identity and qualified observation allocators must start empty"
        );
    }

    #[test]
    fn recovery_completion_migration_refuses_duplicate_explicit_rows_without_losing_debt() {
        let mut conn = Connection::open_in_memory().unwrap();
        run(&mut conn, &MIGRATIONS[..92]).unwrap();
        // The published foundation has no explicit-demand writer. Unexpected
        // preexisting rows still fail closed rather than silently discarding debt.
        conn.execute_batch(
            "INSERT INTO account_recovery_obligations(demand_key,cause,created_at_ms,updated_at_ms)
            VALUES ('explicit:first',3,1000,1000),('explicit:second',3,1001,1001);",
        )
        .unwrap();
        let before = recovery_completion_rows(&conn, "account_recovery_obligations");
        assert!(run_all(&mut conn).is_err());
        assert_eq!(applied_name(&conn, 93).unwrap(), None);
        assert!(
            conn.prepare("SELECT route_snapshot FROM account_recovery_state")
                .is_err()
        );
        assert_eq!(
            recovery_completion_rows(&conn, "account_recovery_obligations"),
            before
        );
    }

    #[test]
    fn recovery_owner_migration_preserves_populated_demand_and_evidence() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 91).unwrap();
        conn.execute_batch(
            "INSERT INTO account_state(label, updated_at) VALUES ('alice', 100);
             INSERT INTO cgka_groups(id, epoch, record) VALUES (x'aa', 7, x'00');
             INSERT INTO app_epoch_backfill_intents VALUES (x'aa', 7, 123);
             INSERT INTO cgka_groups(id, epoch, record) VALUES (x'abcd', 3, x'01');
             INSERT INTO app_epoch_backfill_intents VALUES (x'abcd', 3, 122);
             INSERT INTO account_delivery_recovery VALUES ('alice', 42, 124, 9);
             INSERT INTO app_epoch_stall_evidence VALUES (x'aa', 7, 2, 0, 123000, 123);
             INSERT INTO cgka_released_transport_receipts VALUES (x'bb', x'aa', 7);
             INSERT INTO cgka_maintenance_obligations VALUES (x'01', x'aa', 1, x'1234');
             INSERT INTO transport_reconciliation_items VALUES (0, x'', zeroblob(32), 120);
             INSERT INTO transport_reconciliation_route_state VALUES (0, x'', 119, zeroblob(32));
             INSERT INTO transport_reconciliation_scheduler VALUES (1, 0, x'');",
        )
        .unwrap();
        let preserved = [
            "app_epoch_stall_evidence",
            "cgka_released_transport_receipts",
            "cgka_maintenance_obligations",
            "transport_reconciliation_items",
            "transport_reconciliation_route_state",
            "transport_reconciliation_scheduler",
        ];
        fn rows(conn: &Connection, table: &str) -> Vec<Vec<rusqlite::types::Value>> {
            let mut statement = conn
                .prepare(&format!("SELECT * FROM {table} ORDER BY 1"))
                .unwrap();
            let columns = statement.column_count();
            statement
                .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        }
        let before: Vec<_> = preserved.iter().map(|table| rows(&conn, table)).collect();
        run_through(&mut conn, 92).unwrap();
        for (table, expected) in preserved.iter().zip(&before) {
            assert_eq!(
                &rows(&conn, table),
                expected,
                "{table} changed during migration"
            );
        }
        let demands: Vec<(i64, Option<i64>, Option<i64>)> = conn
            .prepare("SELECT cause, stalled_epoch, marker_token FROM account_recovery_obligations ORDER BY cause, stalled_epoch")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            demands,
            vec![(0, None, Some(42)), (1, Some(3), None), (1, Some(7), None)]
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM account_recovery_scopes WHERE snapshot_state = 0",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            3
        );
        assert_eq!(
            conn.query_row(
                "SELECT dropped_count FROM account_delivery_loss_evidence",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            9
        );
    }

    #[test]
    fn history_notice_migration_preserves_parked_debt() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 97).unwrap();
        // A parked queue loss and a pending epoch gap written by 0097.
        conn.execute_batch(
            "INSERT INTO account_state(label,updated_at) VALUES ('alice',100);
            INSERT INTO cgka_groups(id,epoch,record) VALUES (x'aa',7,x'00');
            INSERT INTO account_recovery_obligations
                (demand_key,cause,account_label,marker_token,pending_since,dropped_count,
                 created_at_ms,updated_at_ms,eligibility)
                VALUES ('overflow:alice',0,'alice',42,124,9,124000,124000,4);
            INSERT INTO account_recovery_obligations
                (demand_key,cause,group_id,stalled_epoch,created_at_ms,updated_at_ms)
                VALUES ('epoch:aa',1,x'aa',7,125000,125000);
            INSERT INTO account_delivery_loss_evidence
                (account_label,cause,marker_token,pending_since,dropped_count,imported_count,
                 bound_state,bound_seconds)
                VALUES ('alice',0,42,124,9,9,1,120);",
        )
        .unwrap();
        let before = [
            recovery_completion_rows(&conn, "account_recovery_obligations"),
            recovery_completion_rows(&conn, "account_delivery_loss_evidence"),
        ];
        run_through(&mut conn, 98).unwrap();
        for (table, expected) in [
            "account_recovery_obligations",
            "account_delivery_loss_evidence",
        ]
        .iter()
        .zip(before)
        {
            // Existing rows gain an unknown parking time, no dismissal and no
            // retirement.
            let added = if *table == "account_recovery_obligations" {
                2
            } else {
                1
            };
            let upgraded: Vec<_> = expected
                .into_iter()
                .map(|mut row| {
                    row.extend(std::iter::repeat_n(rusqlite::types::Value::Null, added));
                    row
                })
                .collect();
            assert_eq!(recovery_completion_rows(&conn, table), upgraded, "{table}");
        }
        let check_error = |sql: &str| {
            let error = conn.execute(sql, []).unwrap_err().to_string();
            assert!(error.contains("CHECK constraint failed"), "{sql}: {error}");
        };
        // A retirement watermark cannot exceed the imported count.
        check_error("UPDATE account_delivery_loss_evidence SET retired_count=10");
        check_error("UPDATE account_recovery_obligations SET parked_at_ms=-1");
    }

    #[test]
    fn invitation_recovery_upgrade_preserves_existing_data() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 66).unwrap();
        conn.execute_batch(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES (x'aa', 1, x'00');
            INSERT INTO cgka_own_commit_intents(commit_id, group_id, insert_order, record)
            VALUES (x'01', x'aa', 1, x'bb');",
        )
        .unwrap();
        conn.execute_batch(
            "UPDATE chat_presentation_checkpoint SET generation=7, state=x'cafe' WHERE id=1;",
        )
        .unwrap();
        run_through(&mut conn, 67).unwrap();
        let intent: Vec<u8> = conn
            .query_row("SELECT record FROM cgka_own_commit_intents", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(intent, [0xbb]);
        let checkpoint: (i64, Vec<u8>) = conn
            .query_row(
                "SELECT generation, state FROM chat_presentation_checkpoint WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(checkpoint, (7, vec![0xca, 0xfe]));
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM app_group_recovery_failures",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "upgrading must not invent recovery failures");
    }

    fn applied_migrations(store: &SqliteAccountStorage) -> Vec<(i64, String)> {
        let conn = store.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT version, name FROM cgka_schema_migrations ORDER BY version")
            .unwrap();
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    fn expected_migrations() -> Vec<(i64, String)> {
        MIGRATIONS
            .iter()
            .map(|migration| (migration.version, migration.name.to_string()))
            .collect()
    }

    #[test]
    fn avatar_cache_upgrade_preserves_existing_account_and_store_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("avatar-upgrade.db");
        let mut conn = keyed_connection(&path);
        run(&mut conn, &MIGRATIONS[..76]).unwrap();
        conn.execute_batch(
            "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at, member_count)
             VALUES('aabb', 'fixture', 'Retained group', 7, 2);"
        ).unwrap();
        let before: Vec<u8> = conn
            .query_row(
                "SELECT store_epoch FROM chat_presentation_meta WHERE id=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        run_all(&mut conn).unwrap();
        assert_eq!(run_all(&mut conn).unwrap(), 0);
        let count: i64 = conn
            .query_row("SELECT count(*) FROM avatar_assets", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        drop(conn);
        let mut reopened = keyed_connection(&path);
        assert_eq!(run_all(&mut reopened).unwrap(), 0);
        let after: Vec<u8> = reopened
            .query_row(
                "SELECT store_epoch FROM chat_presentation_meta WHERE id=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(before, after);
        let name: String = reopened
            .query_row(
                "SELECT profile_name FROM account_groups WHERE group_id_hex='aabb'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(name, "Retained group");
    }

    #[test]
    fn avatar_acquisition_upgrade_bootstraps_once_and_preserves_cached_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("avatar-acquisition-upgrade.db");
        let mut conn = keyed_connection(&path);
        run(&mut conn, &MIGRATIONS[..77]).unwrap();
        let value = crate::StoredChatPresentation {
            presentation: crate::ConversationPresentation {
                title: crate::PresentationText::Literal("Chat".into()),
                avatar: crate::SelectedAvatar::RemoteImage {
                    url: "https://example.com/avatar.png".into(),
                    cache_key: "source".into(),
                },
                title_source: crate::PresentationSource::Group,
                avatar_source: crate::PresentationSource::Group,
                peer_id: None,
                resolution: crate::PresentationResolution::Cached,
            },
            profile_version: None,
        };
        let bytes = serde_json::to_vec(&serde_json::json!({"format": 1, "value": value})).unwrap();
        conn.execute_batch("INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at, member_count) VALUES('aabb', 'fixture', 'Chat', 7, 3);
            INSERT INTO chat_list_rows(group_id_hex, activity_sort_at, updated_at) VALUES('aabb', 19, 7);").unwrap();
        conn.execute("UPDATE chat_list_rows SET presentation_json = ?1, presentation_applied_source_revision = presentation_source_revision WHERE group_id_hex = 'aabb'", [bytes]).unwrap();
        run_all(&mut conn).unwrap();
        drop(conn);
        let key = SqlCipherKey::new(TEST_DATABASE_KEY).unwrap();
        let storage = crate::SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let app = storage.app_storage();
        assert!(!app.bootstrap_avatar_acquisition().unwrap());
        let job = app.claim_avatar_acquisition(0).unwrap().unwrap();
        let image =
            crate::AvatarImage::new(vec![1; 8], crate::AvatarImageFormat::Png, 1, 1).unwrap();
        app.complete_avatar_acquisition(&job, &image, None).unwrap();
        storage.close().unwrap();
        let reopened = crate::SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        assert_eq!(
            reopened
                .app_storage()
                .read_avatar(&job.reference, 0)
                .unwrap()
                .image,
            Some(image)
        );
        reopened
            .app_storage()
            .remove_avatar_source(&job.reference)
            .unwrap();
        reopened.close().unwrap();
        let reopened = crate::SqliteAccountStorage::open_encrypted(&path, &key)
            .unwrap()
            .app_storage();
        assert!(!reopened.bootstrap_avatar_acquisition().unwrap());
        assert!(reopened.claim_avatar_acquisition(0).unwrap().is_none());
    }

    fn keyed_connection(path: &Path) -> rusqlite::Connection {
        let connection = rusqlite::Connection::open(path).unwrap();
        let key = SqlCipherKey::new(TEST_DATABASE_KEY).unwrap();
        open_hardened_sqlcipher(&connection, &key, SqlCipherHardening::live_cache()).unwrap();
        connection.busy_timeout(Duration::from_secs(1)).unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        let _: String = connection
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .unwrap();
        connection
    }

    fn seed_file_backed_v1_database(path: &Path, message_count: u8) -> Vec<MessageRecord> {
        let mut connection = keyed_connection(path);
        run(&mut connection, &MIGRATIONS[..46]).unwrap();
        let group = sample_group(gid(1), 0, 0);
        connection
            .execute(
                "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, ?2, ?3)",
                params![
                    group.id.as_slice(),
                    epoch_to_i64(group.epoch).unwrap(),
                    serialize(&group).unwrap()
                ],
            )
            .unwrap();
        let messages = (1..=message_count)
            .map(|id| {
                let mut message = sample_message(mid(id), group.id.clone(), 0);
                message.payload = vec![id; 16_727];
                connection
                    .execute(
                        "INSERT INTO cgka_messages (id, group_id, epoch, state, record)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![
                            message.id.as_slice(),
                            message.group_id.as_slice(),
                            epoch_to_i64(message.epoch).unwrap(),
                            message_state_to_i64(message.state),
                            serialize(&message).unwrap(),
                        ],
                    )
                    .unwrap();
                message
            })
            .collect();
        drop(connection);
        messages
    }

    fn benchmark_message_id(index: usize) -> cgka_traits::MessageId {
        cgka_traits::MessageId::new(index.to_be_bytes().to_vec())
    }

    fn benchmark_legacy_message(index: usize, group_id: &cgka_traits::GroupId) -> MessageRecord {
        let message_id = benchmark_message_id(index);
        let transport = TransportMessage {
            id: message_id.clone(),
            payload: vec![u8::try_from(index % 251).unwrap(); 16_727],
            timestamp: Timestamp(u64::try_from(index).unwrap()),
            causal_deps: Vec::new(),
            source: TransportSource("storage-format-ops".into()),
            envelope: TransportEnvelope::Welcome {
                recipient: cgka_traits::MemberId::new(vec![0x44; 32]),
            },
        };
        // Call serde_json directly to pin the v1 envelope. The current
        // `StoredMessagePayload::encode` intentionally emits binary v2.
        let payload = serde_json::to_vec(&StoredMessagePayload::outbound_welcome(
            transport, None, None, None,
        ))
        .unwrap();
        MessageRecord {
            id: message_id,
            group_id: group_id.clone(),
            epoch: cgka_traits::EpochId(u64::try_from(index).unwrap()),
            state: MessageState::Sent,
            payload,
            deferred_peel: None,
        }
    }

    fn seed_file_backed_v1_benchmark_database(path: &Path, message_count: usize) -> usize {
        let mut connection = keyed_connection(path);
        run(&mut connection, &MIGRATIONS[..46]).unwrap();
        let group = sample_group(gid(1), 0, 0);
        connection
            .execute(
                "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, ?2, ?3)",
                params![
                    group.id.as_slice(),
                    epoch_to_i64(group.epoch).unwrap(),
                    serialize(&group).unwrap()
                ],
            )
            .unwrap();
        let tx = connection.transaction().unwrap();
        let mut representative_record_bytes = 0;
        for index in 1..=message_count {
            let message = benchmark_legacy_message(index, &group.id);
            let record = serialize(&message).unwrap();
            representative_record_bytes = record.len();
            tx.execute(
                "INSERT INTO cgka_messages (id, group_id, epoch, state, record)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    message.id.as_slice(),
                    message.group_id.as_slice(),
                    epoch_to_i64(message.epoch).unwrap(),
                    message_state_to_i64(message.state),
                    record,
                ],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        drop(connection);
        representative_record_bytes
    }

    fn database_footprint(path: &Path) -> u64 {
        [
            path.to_path_buf(),
            path.with_extension("sqlite3-wal"),
            path.with_extension("sqlite3-shm"),
        ]
        .into_iter()
        .filter_map(|artifact| std::fs::metadata(artifact).ok())
        .map(|metadata| metadata.len())
        .sum()
    }

    fn measure_database_operation<T>(
        path: &Path,
        operation: impl FnOnce() -> T,
    ) -> (T, Duration, u64) {
        let stop = Arc::new(AtomicBool::new(false));
        let sampler_stop = Arc::clone(&stop);
        let sampler_path = path.to_path_buf();
        let sampler = thread::spawn(move || {
            let mut peak = database_footprint(&sampler_path);
            while !sampler_stop.load(Ordering::Relaxed) {
                peak = peak.max(database_footprint(&sampler_path));
                thread::sleep(Duration::from_millis(1));
            }
            peak.max(database_footprint(&sampler_path))
        });
        let started = Instant::now();
        let result = operation();
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        let peak = sampler.join().unwrap();
        (result, elapsed, peak)
    }

    fn checkpoint_database(path: &Path) {
        let connection = keyed_connection(path);
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
    }

    fn kill_child_at(
        test_name: &str,
        child_mode: &str,
        crash_env: &str,
        crash_value: &str,
        database: &Path,
        ready_suffix: &str,
    ) {
        let ready_file = database.with_extension(format!("{ready_suffix}.ready"));
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", test_name, "--nocapture"])
            .env(CRASH_CHILD_ENV, child_mode)
            .env(CRASH_DATABASE_ENV, database)
            .env(CRASH_READY_FILE_ENV, &ready_file)
            .env(crash_env, crash_value)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !ready_file.exists() && std::time::Instant::now() < deadline {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        if !ready_file.exists() {
            let _ = child.kill();
            let _ = child.wait();
            let mut stderr = String::new();
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            panic!("child did not reach {ready_suffix}; stderr:\n{stderr}");
        }
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
    }

    #[test]
    #[ignore = "spawned by file-backed migration crash test"]
    fn storage_format_migration_crash_child() {
        if std::env::var(CRASH_CHILD_ENV).as_deref() != Ok("migration") {
            return;
        }
        let path = std::env::var_os(CRASH_DATABASE_ENV).unwrap();
        let mut connection = keyed_connection(Path::new(&path));
        run(&mut connection, MIGRATIONS).unwrap();
        panic!("migration crash point was not reached");
    }

    #[test]
    #[ignore = "spawned by file-backed promotion crash test"]
    fn storage_format_promotion_crash_child() {
        if std::env::var(CRASH_CHILD_ENV).as_deref() != Ok("promotion") {
            return;
        }
        let path = std::env::var_os(CRASH_DATABASE_ENV).unwrap();
        let key = SqlCipherKey::new(TEST_DATABASE_KEY).unwrap();
        let store = SqliteAccountStorage::open_encrypted(Path::new(&path), &key).unwrap();
        store.promote_legacy_message_rows(3).unwrap();
        panic!("promotion crash point was not reached");
    }

    fn semantic_chat_list_timestamps(store: &SqliteAppStorage) -> Vec<(String, u64, u64)> {
        let mut rows = store
            .chat_list_rows(crate::ChatListQuery {
                include_archived: true,
            })
            .unwrap()
            .into_iter()
            .map(|row| {
                (
                    row.group_id_hex,
                    row.conversation_created_at,
                    row.activity_sort_at,
                )
            })
            .collect::<Vec<_>>();
        rows.sort_by(|left, right| left.0.cmp(&right.0));
        rows
    }

    fn no_mentions(_plaintext: &str, _tags: &[Vec<String>]) -> bool {
        false
    }

    #[test]
    fn replay_cursor_migration_preserves_existing_route_inventory() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = keyed_connection(&dir.path().join("replay-upgrade.db"));
        run(&mut conn, &MIGRATIONS[..60]).unwrap();
        conn.execute(
            "INSERT INTO transport_reconciliation_route_state
            (route_kind, route_id, inventory_since) VALUES (0, X'', 123)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO transport_reconciliation_items
            (route_kind, route_id, event_id, created_at) VALUES (0, X'', ?1, 124)",
            params![[7_u8; 32].as_slice()],
        )
        .unwrap();
        run(&mut conn, MIGRATIONS).unwrap();
        let state: (i64, Option<Vec<u8>>) = conn
            .query_row(
                "SELECT inventory_since, replay_after FROM transport_reconciliation_route_state",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(state, (123, None));
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM transport_reconciliation_items",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        conn.execute(
            "UPDATE transport_reconciliation_route_state SET replay_after = ?1",
            params![[8_u8; 32].as_slice()],
        )
        .unwrap();
        run(&mut conn, MIGRATIONS).unwrap();
        let cursor: Vec<u8> = conn
            .query_row(
                "SELECT replay_after FROM transport_reconciliation_route_state",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(cursor, [8; 32]);
        assert!(
            conn.execute(
                "UPDATE transport_reconciliation_route_state SET replay_after = X'01'",
                []
            )
            .is_err()
        );
        conn.close().unwrap();
    }

    #[test]
    fn file_backed_v1_database_upgrades_once_and_refuses_downgrade() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("v1-upgrade.sqlite3");
        let expected = seed_file_backed_v1_database(&database, 1);
        let key = SqlCipherKey::new(TEST_DATABASE_KEY).unwrap();

        let store = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
        assert_eq!(
            store.get_group(&gid(1)).unwrap(),
            sample_group(gid(1), 0, 0)
        );
        assert_eq!(store.get_message(&mid(1)).unwrap(), expected[0]);
        assert_eq!(applied_migrations(&store), expected_migrations());
        store.close().unwrap();

        let mut older_connection = keyed_connection(&database);
        let before: i64 = older_connection
            .query_row("SELECT count(*) FROM cgka_messages", [], |row| row.get(0))
            .unwrap();
        let error = run(&mut older_connection, &MIGRATIONS[..46]).unwrap_err();
        assert!(matches!(
            error,
            StorageError::UnsupportedSchemaVersion {
                found,
                latest_supported: 46,
            } if found == MIGRATIONS.last().unwrap().version
        ));
        let after: i64 = older_connection
            .query_row("SELECT count(*) FROM cgka_messages", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            after, before,
            "downgrade refusal must not touch account rows"
        );
    }

    #[test]
    fn exact_v0_9_12_database_upgrades_and_promotes_without_semantic_change() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("v0.9.12-upgrade.sqlite3");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        fs_private::set_private_file_mode(&mut options);
        let mut fixture_copy = options.open(&database).unwrap();
        fixture_copy.write_all(V0_9_12_FIXTURE).unwrap();
        fixture_copy.sync_all().unwrap();
        drop(fixture_copy);
        let key = SqlCipherKey::new(V0_9_12_FIXTURE_KEY).unwrap();

        let store = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
        let group = store
            .get_group(&cgka_traits::GroupId::new(vec![0x11; 16]))
            .unwrap();
        assert_eq!(group.name, "storage-v1-fixture");
        assert_eq!(group.epoch, cgka_traits::EpochId(7));

        let message_id = cgka_traits::MessageId::new(vec![0x22; 32]);
        let before = store.get_message(&message_id).unwrap();
        assert_eq!(before.state, cgka_traits::message::MessageState::Sent);
        let decoded = StoredMessagePayload::decode(&before.payload).unwrap();
        let welcome = decoded.as_outbound_welcome().unwrap();
        assert_eq!(welcome.payload.len(), 16_727);
        assert_eq!(welcome.source.0, "fixture");

        let progress = store.promote_legacy_message_rows(1).unwrap();
        assert_eq!(progress.promoted, 1);
        assert!(!progress.has_more);
        assert_eq!(store.get_message(&message_id).unwrap(), before);
        store.close().unwrap();

        let mut older_connection = {
            let connection = rusqlite::Connection::open(&database).unwrap();
            open_hardened_sqlcipher(&connection, &key, SqlCipherHardening::live_cache()).unwrap();
            connection
        };
        let error = run(&mut older_connection, &MIGRATIONS[..46]).unwrap_err();
        assert!(matches!(
            error,
            StorageError::UnsupportedSchemaVersion {
                found,
                latest_supported: 46,
            } if found == MIGRATIONS.last().unwrap().version
        ));
    }

    #[test]
    #[ignore = "large file-backed storage-format benchmark; run via `just bench-storage-upgrade`"]
    fn storage_format_upgrade_benchmark() {
        crate::base::connection::use_production_storage_for_test_process();
        let message_count = std::env::var("MDK_STORAGE_OPS_ROWS")
            .ok()
            .map(|value| value.parse::<usize>().expect("MDK_STORAGE_OPS_ROWS usize"))
            .unwrap_or(512);
        assert!((1..=100_000).contains(&message_count));

        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("storage-format-upgrade.sqlite3");
        let representative_record_bytes =
            seed_file_backed_v1_benchmark_database(&database, message_count);
        let before_bytes = database_footprint(&database);
        let key = SqlCipherKey::new(TEST_DATABASE_KEY).unwrap();

        let (store, migration_duration, migration_peak_bytes) =
            measure_database_operation(&database, || {
                SqliteAccountStorage::open_encrypted(&database, &key).unwrap()
            });
        let legacy_after_migration = usize::try_from(
            store
                .lock()
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM cgka_messages WHERE storage_format = 1",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(legacy_after_migration, message_count);
        let after_migration_bytes = database_footprint(&database);

        let (
            (promotion_batches, promoted, promotion_max_batch_ms),
            promotion_duration,
            promotion_peak_bytes,
        ) = measure_database_operation(&database, || {
            let mut batches = 0usize;
            let mut promoted = 0usize;
            let mut max_batch = Duration::ZERO;
            loop {
                let batch_started = Instant::now();
                let progress = store.promote_legacy_message_rows(32).unwrap();
                max_batch = max_batch.max(batch_started.elapsed());
                batches += 1;
                promoted += progress.promoted;
                if !progress.has_more {
                    break;
                }
            }
            (batches, promoted, max_batch.as_millis())
        });
        assert_eq!(promoted, message_count);
        assert_eq!(
            store.get_message(&benchmark_message_id(1)).unwrap().payload,
            benchmark_legacy_message(1, &gid(1)).payload
        );
        assert_eq!(
            store
                .get_message(&benchmark_message_id(message_count))
                .unwrap()
                .payload,
            benchmark_legacy_message(message_count, &gid(1)).payload
        );
        store.close().unwrap();
        checkpoint_database(&database);
        let after_promotion_bytes = database_footprint(&database);

        let (reopened, reopen_duration, _) = measure_database_operation(&database, || {
            SqliteAccountStorage::open_encrypted(&database, &key).unwrap()
        });
        reopened.close().unwrap();
        checkpoint_database(&database);

        let (_, vacuum_duration, vacuum_peak_bytes) = measure_database_operation(&database, || {
            let connection = keyed_connection(&database);
            connection.execute_batch("VACUUM").unwrap();
        });
        checkpoint_database(&database);
        let after_vacuum_bytes = database_footprint(&database);

        let promotion_rows_per_second = u64::try_from(
            u128::try_from(message_count)
                .unwrap()
                .saturating_mul(1_000_000_000)
                / promotion_duration.as_nanos().max(1),
        )
        .unwrap_or(u64::MAX);
        super::test_support::emit_benchmark_line(format!(
            "MDK_BENCH storage_format_upgrade rows={message_count} \
             representative_record_bytes={representative_record_bytes} \
             before_bytes={before_bytes} migration_ms={} \
             migration_peak_bytes={migration_peak_bytes} migration_extra_bytes={} \
             after_migration_bytes={after_migration_bytes} \
             promotion_batches={promotion_batches} promotion_ms={} \
             promotion_max_batch_ms={promotion_max_batch_ms} \
             promotion_rows_per_second={promotion_rows_per_second} \
             promotion_peak_bytes={promotion_peak_bytes} \
             after_promotion_bytes={after_promotion_bytes} reopen_ms={} \
             vacuum_ms={} vacuum_peak_bytes={vacuum_peak_bytes} \
             after_vacuum_bytes={after_vacuum_bytes}",
            migration_duration.as_millis(),
            migration_peak_bytes.saturating_sub(before_bytes),
            promotion_duration.as_millis(),
            reopen_duration.as_millis(),
            vacuum_duration.as_millis(),
        ));
    }

    #[test]
    fn process_kill_mid_migration_reopens_and_upgrades_once() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("migration-kill.sqlite3");
        let expected = seed_file_backed_v1_database(&database, 2);

        kill_child_at(
            "base::migrations::tests::storage_format_migration_crash_child",
            "migration",
            "MDK_STORAGE_TEST_MIGRATION_CRASH_VERSION",
            "47",
            &database,
            "migration-47",
        );

        let connection = keyed_connection(&database);
        assert_eq!(applied_name(&connection, 47).unwrap(), None);
        let storage_format_columns: i64 = connection
            .query_row(
                "SELECT count(*) FROM pragma_table_info('cgka_messages') WHERE name = 'storage_format'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(storage_format_columns, 0);
        let count: i64 = connection
            .query_row("SELECT count(*) FROM cgka_messages", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 2, "killed migration must retain every v1 row");
        drop(connection);

        let key = SqlCipherKey::new(TEST_DATABASE_KEY).unwrap();
        let store = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
        assert_eq!(store.get_message(&mid(1)).unwrap(), expected[0]);
        assert_eq!(store.get_message(&mid(2)).unwrap(), expected[1]);
        assert_eq!(applied_migrations(&store), expected_migrations());
    }

    #[test]
    fn process_kill_mid_promotion_rolls_back_and_retry_converges() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("promotion-kill.sqlite3");
        let expected = seed_file_backed_v1_database(&database, 3);
        let key = SqlCipherKey::new(TEST_DATABASE_KEY).unwrap();
        SqliteAccountStorage::open_encrypted(&database, &key)
            .unwrap()
            .close()
            .unwrap();

        kill_child_at(
            "base::migrations::tests::storage_format_promotion_crash_child",
            "promotion",
            "MDK_STORAGE_TEST_PROMOTION_CRASH_AFTER",
            "1",
            &database,
            "promotion-1",
        );

        let connection = keyed_connection(&database);
        let legacy: i64 = connection
            .query_row(
                "SELECT count(*) FROM cgka_messages WHERE storage_format = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(legacy, 3, "killed promotion batch must roll back every row");
        drop(connection);

        let store = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
        let progress = store.promote_legacy_message_rows(3).unwrap();
        assert_eq!(progress.promoted, 3);
        assert!(!progress.has_more);
        for (index, message) in expected.iter().enumerate() {
            assert_eq!(&store.get_message(&mid(index as u8 + 1)).unwrap(), message);
        }
        let normalized: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM cgka_messages WHERE storage_format = 2",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(normalized, 3);
    }

    #[test]
    fn normalized_message_migration_preserves_legacy_rows_without_backfill() {
        let mut connection = rusqlite::Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        run(&mut connection, &MIGRATIONS[..46]).unwrap();
        connection
            .execute(
                "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, 0, ?2)",
                params![&[0xaa_u8], b"group"],
            )
            .unwrap();
        let legacy = br#"{"payload":[1,2,3]}"#;
        connection
            .execute(
                "INSERT INTO cgka_messages (id, group_id, epoch, state, record)
                 VALUES (?1, ?2, 3, 4, ?3)",
                params![&[0x01_u8], &[0xaa_u8], legacy],
            )
            .unwrap();

        run(&mut connection, MIGRATIONS).unwrap();

        let migrated = connection
            .query_row(
                "SELECT storage_format, record, payload, deferred_peel
                 FROM cgka_messages WHERE id = ?1",
                params![&[0x01_u8]],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(migrated, (1, legacy.to_vec(), None, None));
    }

    #[test]
    fn pre_format_v2_binary_refuses_current_database() {
        let mut connection = rusqlite::Connection::open_in_memory().unwrap();
        run(&mut connection, MIGRATIONS).unwrap();

        let error = run(&mut connection, &MIGRATIONS[..46]).unwrap_err();
        assert!(matches!(
            error,
            StorageError::UnsupportedSchemaVersion {
                found,
                latest_supported: 46,
            } if found == MIGRATIONS.last().unwrap().version
        ));
        assert_eq!(
            applied_migrations_from_connection(&connection),
            expected_migrations(),
            "downgrade refusal must not mutate migration state"
        );
    }

    #[test]
    fn local_group_deletion_frontier_migration_preserves_absent_live_groups() {
        let mut connection = rusqlite::Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        run(&mut connection, &MIGRATIONS[..43]).unwrap();
        connection
            .execute(
                "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, 0, ?2)",
                params![&[0xaa_u8], &[0_u8]],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO cgka_messages (id, group_id, epoch, state, record)
                 VALUES (?1, ?2, 0, 0, ?3)",
                params![&[1_u8], &[0xaa_u8], &[0_u8]],
            )
            .unwrap();

        run(&mut connection, MIGRATIONS).unwrap();

        let frontier: i64 = connection
            .query_row(
                "SELECT message_insert_order
                 FROM local_group_deletion_frontiers
                 WHERE group_id_hex = 'aa'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(frontier, 1);
        let retained_routes: String = connection
            .query_row(
                "SELECT prior_nostr_routes_json
                 FROM local_group_deletion_frontiers
                 WHERE group_id_hex = 'aa'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retained_routes, "[]");
        let pending_application_event_columns = connection
            .prepare("PRAGMA table_info(pending_application_events)")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            pending_application_event_columns,
            vec!["message_id", "group_id", "message_insert_order", "record"],
            "serialized application events follow the storage record-blob convention",
        );
    }

    #[test]
    fn canonical_timeline_order_migration_backfills_read_anchor_and_virtual_keys() {
        let mut connection = rusqlite::Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        run(&mut connection, &MIGRATIONS[..44]).unwrap();
        connection
            .execute(
                "INSERT INTO account_groups (group_id_hex, endpoint, updated_at)
                 VALUES ('aa', 'relay', 1)",
                [],
            )
            .unwrap();
        for (id, source_id, epoch, timeline_at, invalidation) in [
            ("marker", Some("source-marker"), Some(8_i64), 150_i64, None),
            ("pending", None, None, 999, None),
            ("failed", None, None, 1_000, Some("local_publish_failed")),
        ] {
            connection
                .execute(
                    "INSERT INTO message_timeline (
                         group_id_hex, message_id_hex, source_message_id_hex, source_epoch,
                         direction, sender, plaintext, kind, tags_json, timeline_at,
                         received_at, reactions_json, invalidation_status
                     ) VALUES ('aa', ?1, ?2, ?3, 'received', 'sender', '', 9, '[]', ?4,
                         ?4, '[]', ?5)",
                    params![id, source_id, epoch, timeline_at, invalidation],
                )
                .unwrap();
        }
        connection
            .execute(
                "INSERT INTO conversation_read_state (
                     group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                     initialized_at, updated_at
                 ) VALUES ('aa', 'marker', 150, 1, 1)",
                [],
            )
            .unwrap();

        run(&mut connection, MIGRATIONS).unwrap();

        let read_anchor: (i64, i64) = connection
            .query_row(
                "SELECT last_read_order_class, last_read_order_primary
                 FROM conversation_read_state WHERE group_id_hex = 'aa'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(read_anchor, (1, 8));
        let keys = connection
            .prepare(
                "SELECT message_id_hex, timeline_order_class, timeline_order_primary,
                        timeline_order_phase, timeline_order_at
                 FROM message_timeline ORDER BY message_id_hex",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            keys,
            vec![
                ("failed".to_owned(), 2, 1_000, 1, 1_000),
                ("marker".to_owned(), 1, 8, 1, 150),
                ("pending".to_owned(), 2, 999, 1, 999),
            ]
        );
    }

    #[test]
    fn media_secret_reference_migration_backfills_known_rows_conservatively() {
        let mut connection = rusqlite::Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        run(&mut connection, &MIGRATIONS[..28]).unwrap();
        let media_tags =
            serde_json::to_string(&[vec!["imeta".to_owned(), "v encrypted-media-v1".to_owned()]])
                .unwrap();
        connection
            .execute(
                "INSERT INTO app_events (
                     group_id_hex, message_id_hex, source_message_id_hex, source_epoch,
                     direction, sender, plaintext, kind, tags_json, recorded_at, received_at
                 ) VALUES ('aa', 'media', 'source-media', 7, 'received', 'sender', '', 9, ?1, 10, 10)",
                params![media_tags],
            )
            .unwrap();
        for (epoch, secret) in [(7_i64, vec![1_u8, 2, 3]), (8, vec![4_u8, 5, 6])] {
            connection
                .execute(
                    "INSERT INTO encrypted_media_epoch_secrets (
                         group_id_hex, component_id, source_epoch, secret,
                         created_at_unix_seconds
                     ) VALUES ('aa', 32776, ?1, ?2, 10)",
                    params![epoch, secret],
                )
                .unwrap();
        }

        run(&mut connection, MIGRATIONS).unwrap();

        let references: i64 = connection
            .query_row(
                "SELECT count(*) FROM encrypted_media_epoch_secret_references
                 WHERE group_id_hex = 'aa' AND message_id_hex = 'media'
                   AND component_id = 32776 AND source_epoch = 7",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(references, 1);
        let managed = connection
            .prepare(
                "SELECT source_epoch, retention_managed
                 FROM encrypted_media_epoch_secrets
                 ORDER BY source_epoch",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(managed, vec![(7, 1), (8, 0)]);
    }

    #[test]
    fn chat_list_semantic_timestamps_backfill_from_durable_history() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run(&mut conn, &MIGRATIONS[..35]).unwrap();
        conn.execute(
            "INSERT INTO account_groups (group_id_hex, endpoint, updated_at)
             VALUES ('never-messaged', 'relay', 100),
                    ('active', 'relay', 200),
                    ('pruned-read', 'relay', 300),
                    ('zero-updated', 'relay', 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO app_events (
                group_id_hex, message_id_hex, direction, sender, plaintext, kind,
                tags_json, recorded_at, received_at
             ) VALUES ('active', 'origin', 'received', 'sender', 'origin', 9, '[]', 140, 140)",
            [],
        )
        .unwrap();
        // `zero-updated` exercises the `ag.updated_at = 0` sentinel branch: the
        // group has app events but no persisted group timestamp, so
        // `conversation_created_at` must fall back to the earliest event time
        // (250) rather than collapsing to `MIN(0, 250) = 0`.
        conn.execute(
            "INSERT INTO app_events (
                group_id_hex, message_id_hex, direction, sender, plaintext, kind,
                tags_json, recorded_at, received_at
             ) VALUES
                ('zero-updated', 'first', 'received', 'sender', 'first', 9, '[]', 250, 250),
                ('zero-updated', 'later', 'received', 'sender', 'later', 9, '[]', 275, 275)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message_timeline (
                group_id_hex, message_id_hex, direction, sender, plaintext, kind,
                tags_json, timeline_at, received_at, reactions_json
             ) VALUES ('active', 'latest', 'received', 'sender', 'latest', 9, '[]', 150, 150, '[]')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message_timeline (
                group_id_hex, message_id_hex, direction, sender, plaintext, kind,
                tags_json, timeline_at, received_at, reactions_json, invalidation_status
             ) VALUES (
                'active', 'invalidated', 'received', 'sender', 'losing branch',
                9, '[]', 160, 160, '[]', 'LosingBranch'
             )",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_read_state (
                group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                initialized_at, updated_at
             ) VALUES ('pruned-read', 'pruned-message', 350, 0, 400)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message_timeline (
                group_id_hex, message_id_hex, direction, sender, plaintext, kind,
                tags_json, timeline_at, received_at, reactions_json
             ) VALUES (
                'pruned-read', 'older-survivor', 'received', 'sender', 'older',
                9, '[]', 310, 310, '[]'
             )",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chat_list_rows (group_id_hex, updated_at)
             VALUES ('never-messaged', 500), ('active', 500), ('pruned-read', 500),
                    ('zero-updated', 500)",
            [],
        )
        .unwrap();

        run(&mut conn, MIGRATIONS).unwrap();

        let rows = conn
            .prepare(
                "SELECT group_id_hex, conversation_created_at, activity_sort_at
                 FROM chat_list_rows ORDER BY group_id_hex",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                ("active".to_owned(), 140, 150),
                ("never-messaged".to_owned(), 100, 100),
                ("pruned-read".to_owned(), 300, 350),
                ("zero-updated".to_owned(), 250, 250),
            ]
        );

        run(&mut conn, MIGRATIONS).unwrap();
        let after_second_run: Vec<(String, i64, i64)> = conn
            .prepare(
                "SELECT group_id_hex, conversation_created_at, activity_sort_at
                 FROM chat_list_rows ORDER BY group_id_hex",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(after_second_run, rows);

        let store = SqliteAccountStorage::from_connection_with_options(
            conn,
            crate::SqliteStorageOptions::default(),
        )
        .unwrap();
        let app = store.app_storage();
        let expected = rows
            .into_iter()
            .map(|(group_id, created_at, activity_at)| {
                (
                    group_id,
                    u64::try_from(created_at).unwrap(),
                    u64::try_from(activity_at).unwrap(),
                )
            })
            .collect::<Vec<_>>();

        app.refresh_chat_list_rows("local-account", &no_mentions)
            .unwrap();
        assert_eq!(semantic_chat_list_timestamps(&app), expected);

        app.refresh_chat_list_rows("local-account", &no_mentions)
            .unwrap();
        assert_eq!(semantic_chat_list_timestamps(&app), expected);
    }

    #[test]
    fn accepted_activity_high_water_migration_backfills_existing_chat_history() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        // Versions 1-55 are the schema immediately before the durable preview
        // demotion boundary.
        run(&mut conn, &MIGRATIONS[..55]).unwrap();
        conn.execute(
            "INSERT INTO account_groups (group_id_hex, endpoint, profile_name, updated_at)
             VALUES ('active', 'relay', 'Migration group', 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO app_events (
                group_id_hex, message_id_hex, source_message_id_hex, direction,
                sender, plaintext, kind, tags_json, recorded_at, received_at
             ) VALUES
                ('active', 'pending', NULL, 'sent', 'alice', 'pending', 9, '[]', 20, 20),
                ('active', 'accepted', 'source-accepted', 'received', 'bob',
                 'accepted', 9, '[]', 10, 10)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message_timeline (
                group_id_hex, message_id_hex, source_message_id_hex, direction,
                sender, plaintext, kind, tags_json, timeline_at, received_at,
                reactions_json
             ) VALUES
                ('active', 'pending', NULL, 'sent', 'alice', 'pending', 9, '[]', 20, 20, '[]'),
                ('active', 'accepted', 'source-accepted', 'received', 'bob',
                 'accepted', 9, '[]', 10, 10, '[]')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chat_list_rows (group_id_hex, updated_at)
             VALUES ('active', 1)",
            [],
        )
        .unwrap();
        let accepted_insert_order: i64 = conn
            .query_row(
                "SELECT insert_order FROM app_events
                 WHERE group_id_hex = 'active' AND message_id_hex = 'accepted'",
                [],
                |row| row.get(0),
            )
            .unwrap();

        run(&mut conn, MIGRATIONS).unwrap();

        // Migration 0243 moved the high water to `chat_activity_anchors`.
        let high_water: i64 = conn
            .query_row(
                "SELECT accepted_activity_insert_order FROM chat_activity_anchors
                 WHERE group_id_hex = 'active'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(high_water, accepted_insert_order);
    }

    #[test]
    fn message_timeline_reply_lookup_index_is_migrated() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let conn = store.lock().unwrap();
        assert!(connection_has_index(
            &conn,
            "message_timeline",
            "idx_message_timeline_reply_lookup"
        ));
    }

    #[test]
    fn chat_pin_positions_are_migrated_with_archive_cleanup() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run(&mut conn, &MIGRATIONS[..38]).unwrap();
        conn.execute(
            "INSERT INTO account_groups
                (group_id_hex, endpoint, archived, updated_at)
             VALUES ('existing-group', 'wss://relay.example', 0, 1)",
            [],
        )
        .unwrap();
        run(&mut conn, MIGRATIONS).unwrap();

        assert!(connection_has_column(
            &conn,
            "chat_pin_positions",
            "ordinal"
        ));
        assert_eq!(
            foreign_key(&conn, "chat_pin_positions", "group_id_hex"),
            Some(("account_groups".to_owned(), "CASCADE".to_owned()))
        );
        assert!(connection_has_index(
            &conn,
            "chat_pin_positions",
            "idx_chat_pin_positions_order"
        ));
        let trigger_exists = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_master
                    WHERE type = 'trigger' AND name = 'unpin_chat_when_archived'
                 )",
                [],
                |row| row.get::<_, bool>(0),
            )
            .unwrap();
        assert!(trigger_exists);

        conn.execute(
            "INSERT INTO chat_pin_positions (group_id_hex, ordinal)
             VALUES ('existing-group', 7)",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE account_groups SET archived = 1 WHERE group_id_hex = 'existing-group'",
            [],
        )
        .unwrap();
        let pin_count = conn
            .query_row("SELECT COUNT(*) FROM chat_pin_positions", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap();
        assert_eq!(pin_count, 0);
    }

    #[test]
    fn chat_list_interaction_state_columns_are_migrated_with_safe_defaults() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let conn = store.lock().unwrap();
        assert_eq!(
            column_default(&conn, "conversation_read_state", "manually_marked_unread").as_deref(),
            Some("0")
        );
        assert!(connection_has_column(
            &conn,
            "account_groups",
            "member_count"
        ));
        assert_eq!(
            column_default(&conn, "chat_list_rows", "manually_marked_unread").as_deref(),
            Some("0")
        );
        assert!(connection_has_column(
            &conn,
            "chat_list_rows",
            "last_message_media_json"
        ));
        assert_eq!(
            column_default(&conn, "chat_list_rows", "last_message_delivery_state").as_deref(),
            Some("'not_applicable'")
        );
    }

    #[test]
    fn secure_delete_checkpoint_intents_table_is_migrated() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let conn = store.lock().unwrap();
        let exists: i64 = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_master
                    WHERE type = 'table' AND name = 'secure_delete_checkpoint_intents'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(exists, 1);
        let columns = conn
            .prepare("PRAGMA table_info(secure_delete_checkpoint_intents)")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(columns.iter().any(|column| column == "intent_nonce"));
        assert!(!columns.iter().any(|column| column == "generation"));
        assert!(
            !columns
                .iter()
                .any(|column| column == "checkpoint_completed")
        );
        assert!(
            !columns
                .iter()
                .any(|column| column == "created_at_unix_seconds")
        );
    }

    #[test]
    fn notification_settings_default_migration_preserves_existing_choices() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        // Versions 1-16 are the schema state immediately before
        // 0017_notification_settings_default_on.
        run(&mut conn, &MIGRATIONS[..16]).unwrap();
        assert_eq!(
            column_default(
                &conn,
                "notification_settings",
                "local_notifications_enabled"
            )
            .as_deref(),
            Some("0")
        );
        conn.execute(
            "INSERT INTO notification_settings (
                account_label, account_id_hex, native_push_enabled, updated_at_ms
             )
             VALUES ('legacy-default', 'aa', 0, 10)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO notification_settings (
                account_label, account_id_hex, local_notifications_enabled,
                native_push_enabled, updated_at_ms
             )
             VALUES ('explicit-on', 'bb', 1, 0, 11)",
            [],
        )
        .unwrap();

        run(&mut conn, MIGRATIONS).unwrap();

        assert_eq!(
            column_default(
                &conn,
                "notification_settings",
                "local_notifications_enabled"
            )
            .as_deref(),
            Some("1")
        );
        let preserved_disabled: i64 = conn
            .query_row(
                "SELECT local_notifications_enabled
                 FROM notification_settings
                 WHERE account_label = 'legacy-default'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(preserved_disabled, 0);
        let preserved_enabled: i64 = conn
            .query_row(
                "SELECT local_notifications_enabled
                 FROM notification_settings
                 WHERE account_label = 'explicit-on'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(preserved_enabled, 1);

        conn.execute(
            "INSERT INTO notification_settings (
                account_label, account_id_hex, native_push_enabled, updated_at_ms
             )
             VALUES ('new-default', 'cc', 0, 12)",
            [],
        )
        .unwrap();
        let new_default: i64 = conn
            .query_row(
                "SELECT local_notifications_enabled
                 FROM notification_settings
                 WHERE account_label = 'new-default'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(new_default, 1);
    }

    #[test]
    fn account_group_self_membership_migration_defaults_existing_rows_to_member() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        // Versions 1-17 are the schema state immediately before
        // 0018_account_group_self_membership.
        run(&mut conn, &MIGRATIONS[..17]).unwrap();
        assert!(!connection_has_column(
            &conn,
            "account_groups",
            "self_membership"
        ));
        conn.execute(
            "INSERT INTO account_groups (group_id_hex, endpoint, updated_at)
             VALUES ('11', 'relay', 1)",
            [],
        )
        .unwrap();

        run(&mut conn, MIGRATIONS).unwrap();

        assert!(connection_has_column(
            &conn,
            "account_groups",
            "self_membership"
        ));
        assert_eq!(
            column_default(&conn, "account_groups", "self_membership").as_deref(),
            Some("'member'")
        );
        let legacy_membership: String = conn
            .query_row(
                "SELECT self_membership FROM account_groups WHERE group_id_hex = '11'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(legacy_membership, "member");
    }

    #[test]
    fn prior_nostr_routes_migration_defaults_existing_groups_to_empty_history() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run(&mut conn, &MIGRATIONS[..29]).unwrap();
        conn.execute(
            "INSERT INTO account_groups (group_id_hex, endpoint, updated_at)
             VALUES ('11', 'relay', 1)",
            [],
        )
        .unwrap();

        run(&mut conn, MIGRATIONS).unwrap();

        assert_eq!(
            column_default(&conn, "account_groups", "prior_nostr_routes_json").as_deref(),
            Some("'[]'")
        );
        assert_eq!(
            column_default(&conn, "account_groups", "nostr_routing_last_epoch").as_deref(),
            Some("0")
        );
        let history: String = conn
            .query_row(
                "SELECT prior_nostr_routes_json FROM account_groups WHERE group_id_hex = '11'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(history, "[]");
    }

    #[test]
    fn chat_list_self_membership_migration_adds_member_defaulted_column() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        // Versions 1-21 are the schema state immediately before
        // 0022_chat_list_self_membership.
        run(&mut conn, &MIGRATIONS[..21]).unwrap();
        assert!(!connection_has_column(
            &conn,
            "chat_list_rows",
            "self_membership"
        ));

        run(&mut conn, MIGRATIONS).unwrap();

        assert!(connection_has_column(
            &conn,
            "chat_list_rows",
            "self_membership"
        ));
        assert_eq!(
            column_default(&conn, "chat_list_rows", "self_membership").as_deref(),
            Some("'member'")
        );
    }

    #[test]
    fn message_modifier_edges_migration_backfills_existing_reaction_and_delete_rows() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        // Versions 1-19 are the schema state immediately before
        // 0020_message_modifier_edges.
        run(&mut conn, &MIGRATIONS[..19]).unwrap();

        let group = "11".repeat(32);
        // A reaction app_event referencing one target via an "e" tag.
        conn.execute(
            "INSERT INTO app_events (
                group_id_hex, message_id_hex, source_message_id_hex, direction, sender,
                plaintext, kind, tags_json, recorded_at, received_at
             )
             VALUES (?1, 'reaction-1', 'source-reaction-1', 'received', 'bob',
                     '+', 7, ?2, 2, 2)",
            params![group, r#"[["e","target"]]"#],
        )
        .unwrap();
        // A delete app_event referencing two targets, producing two edges.
        conn.execute(
            "INSERT INTO app_events (
                group_id_hex, message_id_hex, source_message_id_hex, direction, sender,
                plaintext, kind, tags_json, recorded_at, received_at
             )
             VALUES (?1, 'delete-1', 'source-delete-1', 'received', 'alice',
                     '', 5, ?2, 3, 3)",
            params![group, r#"[["e","target"],["e","other"]]"#],
        )
        .unwrap();
        // A non-modifier chat event must NOT produce any edge.
        conn.execute(
            "INSERT INTO app_events (
                group_id_hex, message_id_hex, source_message_id_hex, direction, sender,
                plaintext, kind, tags_json, recorded_at, received_at
             )
             VALUES (?1, 'chat-1', 'source-chat-1', 'received', 'alice',
                     'hello', 9, '[]', 1, 1)",
            params![group],
        )
        .unwrap();

        run(&mut conn, MIGRATIONS).unwrap();

        let edges: Vec<(String, String, i64, String)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT modifier_message_id_hex, target_message_id_hex, kind, sender
                     FROM message_modifier_edges
                     ORDER BY modifier_message_id_hex, target_message_id_hex",
                )
                .unwrap();
            stmt.query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
        };

        assert_eq!(
            edges,
            vec![
                (
                    "delete-1".to_owned(),
                    "other".to_owned(),
                    5,
                    "alice".to_owned()
                ),
                (
                    "delete-1".to_owned(),
                    "target".to_owned(),
                    5,
                    "alice".to_owned()
                ),
                (
                    "reaction-1".to_owned(),
                    "target".to_owned(),
                    7,
                    "bob".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn encrypted_reopen_does_not_reapply_migrations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marmot.sqlite");
        let key = SqlCipherKey::new("migration key").unwrap();
        let group = sample_group(gid(1), 0, 0);

        {
            let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
            assert_eq!(applied_migrations(&store).len(), MIGRATIONS.len());
            store.put_group(&group).unwrap();
            store.close().unwrap();
        }

        let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        assert_eq!(applied_migrations(&reopened), expected_migrations());
        assert_eq!(reopened.get_group(&group.id).unwrap(), group);
        reopened.close().unwrap();

        // This is the registry the preceding 179 writer knew. Excluding the
        // validation entry by name keeps that historical boundary faithful
        // even if its new version is accidentally moved below 179 again.
        let old179: Vec<Migration> = MIGRATIONS
            .iter()
            .filter(|migration| {
                migration.version <= 179 && !migration.name.ends_with("_removal_validation")
            })
            .map(|migration| Migration {
                version: migration.version,
                name: migration.name,
                suspend_foreign_keys: migration.suspend_foreign_keys,
                apply: migration.apply,
            })
            .collect();
        assert_eq!(old179.last().unwrap().version, 179);
        fs_private::ensure_private_db_files(&path).unwrap();
        let mut older = Connection::open(&path).unwrap();
        open_hardened_sqlcipher(&older, &key, SqlCipherHardening::live_cache()).unwrap();
        let before_group: Vec<u8> = older
            .query_row(
                "SELECT record FROM cgka_groups WHERE id=?1",
                [group.id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        let before_ledger = applied_migrations_from_connection(&older);
        let error = run(&mut older, &old179)
            .expect_err("the old writer must refuse validation-bearing storage");
        assert!(
            matches!(error, StorageError::UnsupportedSchemaVersion { found, latest_supported: 179 }
            if found == MIGRATIONS.last().unwrap().version)
        );
        let after_group: Vec<u8> = older
            .query_row(
                "SELECT record FROM cgka_groups WHERE id=?1",
                [group.id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            after_group, before_group,
            "downgrade refusal preserves the account's group"
        );
        assert_eq!(applied_migrations_from_connection(&older), before_ledger);
        older.close().unwrap();
    }

    #[test]
    fn migration_0264_refuses_downgrade_to_schema_263_before_reading_binary_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("binary-records-0264.sqlite");
        let key = SqlCipherKey::new("binary-records-0264-key").unwrap();

        let group = sample_group(gid(0x64), 0, 0);
        {
            let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
            storage.put_group(&group).unwrap();
            storage.close().unwrap();
        }

        let old_263: Vec<Migration> = MIGRATIONS
            .iter()
            .filter(|migration| migration.version <= 263)
            .map(|migration| Migration {
                version: migration.version,
                name: migration.name,
                suspend_foreign_keys: migration.suspend_foreign_keys,
                apply: migration.apply,
            })
            .collect();
        assert_eq!(old_263.last().unwrap().version, 263);

        let mut older = Connection::open(&path).unwrap();
        open_hardened_sqlcipher(&older, &key, SqlCipherHardening::live_cache()).unwrap();
        let before_record: Vec<u8> = older
            .query_row(
                "SELECT record FROM cgka_groups WHERE id = ?1",
                [group.id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(before_record.starts_with(b"MDKGR\0\x01"));
        let before_ledger = applied_migrations_from_connection(&older);

        let error = run(&mut older, &old_263)
            .expect_err("a schema-263 binary must refuse a schema-264 binary-record database");
        assert!(matches!(
            error,
            StorageError::UnsupportedSchemaVersion {
                found,
                latest_supported: 263,
            } if found == MIGRATIONS.last().unwrap().version
        ));

        let after_record: Vec<u8> = older
            .query_row(
                "SELECT record FROM cgka_groups WHERE id = ?1",
                [group.id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(after_record, before_record);
        assert_eq!(applied_migrations_from_connection(&older), before_ledger);
        older.close().unwrap();
    }

    #[test]
    fn migration_0264_backfills_unreleased_post_confirmation_welcomes_index() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        run_through(&mut conn, 263).unwrap();

        let pending_json = serde_json::json!({
            "post_confirmation_welcomes_pending": true,
            "post_confirmation_welcomes": [
                { "id": [1, 2, 3, 4] },
                { "id": [5, 6, 7, 8] }
            ]
        });
        let released_json = serde_json::json!({
            "post_confirmation_welcomes_pending": false,
            "post_confirmation_welcomes": [
                { "id": [9, 9, 9, 9] }
            ]
        });
        conn.execute(
            "INSERT INTO cgka_outbound_fanout (message_id, group_id, record) VALUES (?1, NULL, ?2)",
            params![
                &[0xaa_u8; 4][..],
                serde_json::to_vec(&pending_json).unwrap()
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cgka_outbound_fanout (message_id, group_id, record) VALUES (?1, NULL, ?2)",
            params![
                &[0xbb_u8; 4][..],
                serde_json::to_vec(&released_json).unwrap()
            ],
        )
        .unwrap();
        // A corrupt row must not fail migration or block account open; per-group
        // hydration quarantine owns corrupt artifact isolation.
        conn.execute(
            "INSERT INTO cgka_outbound_fanout (message_id, group_id, record) VALUES (?1, NULL, ?2)",
            params![&[0xcc_u8; 4][..], &[0xff_u8][..]],
        )
        .unwrap();

        run_through(&mut conn, 264).unwrap();

        let indexed: Vec<(Vec<u8>, Vec<u8>)> = conn
            .prepare(
                "SELECT outbound_message_id, welcome_id
                 FROM cgka_outbound_fanout_pending_welcomes
                 ORDER BY outbound_message_id, welcome_id",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            indexed,
            vec![
                (vec![0xaa; 4], vec![1, 2, 3, 4]),
                (vec![0xaa; 4], vec![5, 6, 7, 8]),
            ]
        );
        let corrupt_row: Vec<u8> = conn
            .query_row(
                "SELECT record FROM cgka_outbound_fanout WHERE message_id = ?1",
                params![&[0xcc_u8; 4][..]],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(corrupt_row, vec![0xff]);
    }

    #[test]
    fn canonical_pre_avatar_database_upgrades_through_current_migrations() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        run(&mut conn, &MIGRATIONS[..8]).unwrap();
        assert_eq!(
            applied_name(&conn, 8).unwrap().as_deref(),
            Some("0008_timeline_invalidation_status")
        );
        assert_eq!(applied_name(&conn, 9).unwrap(), None);
        assert!(!connection_has_column(&conn, "app_events", "source_epoch"));
        assert!(!connection_has_column(
            &conn,
            "chat_list_rows",
            "avatar_url"
        ));

        run(&mut conn, MIGRATIONS).unwrap();

        assert_eq!(
            applied_name(&conn, 9).unwrap().as_deref(),
            Some("0009_app_event_source_epoch")
        );
        assert_eq!(
            applied_name(&conn, 11).unwrap().as_deref(),
            Some("0011_chat_list_avatar_url")
        );
        assert!(connection_has_column(&conn, "app_events", "source_epoch"));
        assert!(connection_has_column(
            &conn,
            "encrypted_media_epoch_secrets",
            "secret"
        ));
        assert!(connection_has_column(&conn, "chat_list_rows", "avatar_url"));
        assert_eq!(
            applied_migrations_from_connection(&conn),
            expected_migrations()
        );
    }

    #[test]
    fn legacy_chat_list_avatar_migration_slot_is_reconciled() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        let legacy_migrations = [
            Migration {
                version: 1,
                name: "0001_initial_schema",
                suspend_foreign_keys: &[],
                apply: migration_0001_initial_schema::apply,
            },
            Migration {
                version: 2,
                name: "0002_account_device_signers",
                suspend_foreign_keys: &[],
                apply: migration_0002_account_device_signers::apply,
            },
            Migration {
                version: 3,
                name: "0003_group_foreign_keys",
                suspend_foreign_keys: &[],
                apply: migration_0003_group_foreign_keys::apply,
            },
            Migration {
                version: 4,
                name: "0004_app_timeline",
                suspend_foreign_keys: &[],
                apply: migration_0004_app_timeline::apply,
            },
            Migration {
                version: 5,
                name: "0005_account_projection",
                suspend_foreign_keys: &[],
                apply: migration_0005_account_projection::apply,
            },
            Migration {
                version: 6,
                name: "0006_chat_list_projection",
                suspend_foreign_keys: &[],
                apply: migration_0006_chat_list_projection::apply,
            },
            Migration {
                version: 7,
                name: "0007_timeline_projection_indexes",
                suspend_foreign_keys: &[],
                apply: migration_0007_timeline_projection_indexes::apply,
            },
            Migration {
                version: 8,
                name: "0008_timeline_invalidation_status",
                suspend_foreign_keys: &[],
                apply: migration_0008_timeline_invalidation_status::apply,
            },
            Migration {
                version: 9,
                name: "0009_chat_list_avatar_url",
                suspend_foreign_keys: &[],
                apply: |tx| {
                    tx.execute_batch("ALTER TABLE chat_list_rows ADD COLUMN avatar_url TEXT;")
                        .storage()
                },
            },
        ];
        run(&mut conn, &legacy_migrations).unwrap();
        assert_eq!(
            applied_name(&conn, 9).unwrap().as_deref(),
            Some("0009_chat_list_avatar_url")
        );
        assert!(connection_has_column(&conn, "chat_list_rows", "avatar_url"));
        assert!(!connection_has_column(&conn, "app_events", "source_epoch"));
        assert!(!connection_has_column(
            &conn,
            "message_timeline",
            "source_epoch"
        ));

        run(&mut conn, MIGRATIONS).unwrap();

        assert_eq!(
            applied_name(&conn, 9).unwrap().as_deref(),
            Some("0009_app_event_source_epoch")
        );
        assert!(connection_has_column(&conn, "app_events", "source_epoch"));
        assert!(connection_has_column(
            &conn,
            "message_timeline",
            "source_epoch"
        ));
        assert!(connection_has_column(&conn, "chat_list_rows", "avatar_url"));
        let applied = applied_migrations_from_connection(&conn);
        assert_eq!(applied, expected_migrations());
    }

    /// A version the ledger records under another name, such as one a
    /// different build registered there, refuses the open instead of being
    /// skipped as applied.
    #[test]
    fn a_version_applied_under_another_name_refuses_the_upgrade() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        run_through(&mut conn, 2).unwrap();
        conn.execute(
            "UPDATE cgka_schema_migrations SET name = '0002_other_build' WHERE version = 2",
            [],
        )
        .unwrap();
        let error = run_through(&mut conn, 3).unwrap_err().to_string();
        assert!(
            error.contains("migration 2 was applied as 0002_other_build"),
            "{error}"
        );
        assert_eq!(applied_name(&conn, 3).unwrap(), None);
    }

    #[test]
    fn group_owned_tables_have_cascading_foreign_keys() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let conn = store.lock().unwrap();

        for (table, column) in [
            ("cgka_messages", "group_id"),
            ("cgka_queued_outbound", "group_id"),
            ("cgka_convergence_policies", "group_id"),
            ("cgka_member_validation_cache", "group_id"),
            ("cgka_group_snapshots", "group_id"),
            ("cgka_group_state_checkpoints", "group_id"),
            ("cgka_processed_transport_ids", "group_id"),
        ] {
            assert_eq!(
                foreign_key(&conn, table, column),
                Some(("cgka_groups".to_owned(), "CASCADE".to_owned())),
                "{table}.{column} should cascade when a group is deleted"
            );
        }
        assert_eq!(
            foreign_key(&conn, "pending_push_registration_shares", "group_id_hex"),
            Some(("account_groups".to_owned(), "CASCADE".to_owned())),
            "pending shares should cascade when a projection group is deleted"
        );
        assert_eq!(
            foreign_key(&conn, "pending_push_registration_removals", "group_id_hex"),
            None,
            "durable removal intent must survive projection group deletion"
        );

        // An opened store enforces these declarations.
        assert_foreign_key_error(conn.execute(
            "INSERT INTO cgka_messages (id, group_id, epoch, state, record)
             VALUES (?1, ?2, 0, 0, ?3)",
            params![vec![0x01_u8; 4], vec![0x99_u8; 4], vec![0xAA_u8]],
        ));
        conn.execute(
            "INSERT INTO pending_push_registration_removals (
                group_id_hex, account_label, account_id_hex, platform,
                token_fingerprint, server_pubkey_hex,
                registration_created_at_ms, registration_updated_at_ms,
                queued_at_ms
             ) VALUES ('orphan', 'alice', 'aa', 1, 'fingerprint', 'bb', 1, 1, 1)",
            [],
        )
        .expect("removal intent must not depend on a projection group row");
    }

    #[test]
    fn retention_migration_keeps_legacy_app_events_unknown_and_safe() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        run(&mut conn, &MIGRATIONS[..28]).unwrap();
        conn.execute(
            "INSERT INTO app_events (
                group_id_hex, message_id_hex, direction, sender, plaintext,
                kind, tags_json, recorded_at, received_at
             ) VALUES ('aa', 'legacy', 'received', 'sender', 'plaintext',
                       9, '[]', 10, 11)",
            [],
        )
        .unwrap();

        run(&mut conn, MIGRATIONS).unwrap();

        let decision = conn
            .query_row(
                "SELECT retention_seconds, retention_expires_at
                 FROM app_events
                 WHERE group_id_hex = 'aa' AND message_id_hex = 'legacy'",
                [],
                |row| Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, Option<i64>>(1)?)),
            )
            .unwrap();
        assert_eq!(decision, (None, None));
        assert!(connection_has_index(
            &conn,
            "app_events",
            "idx_app_events_group_retention_expiry"
        ));
    }

    #[test]
    fn push_registration_gossip_outbox_migration_backfills_joined_groups() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run(&mut conn, &MIGRATIONS[..32]).unwrap();
        conn.execute(
            "INSERT INTO account_groups (
                group_id_hex, endpoint, self_membership, updated_at
             ) VALUES ('joined', 'relay', 'member', 1),
                      ('left', 'relay', 'left', 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO push_registration (
                account_label, account_id_hex, platform, token_fingerprint,
                token_bytes, server_pubkey_hex, created_at_ms, updated_at_ms,
                last_shared_at_ms
             ) VALUES ('alice', 'aa', 1, 'fingerprint', X'01', 'bb', 10, 11, 12)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO push_registration (
                account_label, account_id_hex, platform, token_fingerprint,
                token_bytes, server_pubkey_hex, created_at_ms, updated_at_ms,
                last_shared_at_ms
             ) VALUES (
                'stale-label', 'cc', 1, 'stale-fingerprint',
                X'02', 'dd', 8, 9, 10
             )",
            [],
        )
        .unwrap();

        run(&mut conn, MIGRATIONS).unwrap();

        let pending = conn
            .query_row(
                "SELECT group_id_hex, token_fingerprint, registration_updated_at_ms,
                        queued_at_ms
                 FROM pending_push_registration_shares",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            pending,
            ("joined".to_owned(), "fingerprint".to_owned(), 11, 11)
        );
        let last_shared_at_ms: Option<i64> = conn
            .query_row(
                "SELECT last_shared_at_ms FROM push_registration WHERE account_label = 'alice'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(last_shared_at_ms, None);
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM pending_push_registration_removals",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn foreign_key_migration_fails_hard_on_existing_orphans() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run(
            &mut conn,
            &[Migration {
                version: 1,
                name: "0001_initial_schema",
                suspend_foreign_keys: &[],
                apply: migration_0001_initial_schema::apply,
            }],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cgka_messages (id, group_id, epoch, state, record)
             VALUES (?1, ?2, 0, 0, ?3)",
            params![vec![0x01_u8; 4], vec![0x99_u8; 4], vec![0xAA_u8]],
        )
        .unwrap();

        let result = run(
            &mut conn,
            &[
                Migration {
                    version: 1,
                    name: "0001_initial_schema",
                    suspend_foreign_keys: &[],
                    apply: migration_0001_initial_schema::apply,
                },
                Migration {
                    version: 2,
                    name: "0002_account_device_signers",
                    suspend_foreign_keys: &[],
                    apply: migration_0002_account_device_signers::apply,
                },
                Migration {
                    version: 3,
                    name: "0003_group_foreign_keys",
                    suspend_foreign_keys: &[],
                    apply: migration_0003_group_foreign_keys::apply,
                },
            ],
        );

        assert!(result.is_err());
        assert_eq!(applied_name(&conn, 3).unwrap(), None);
    }

    #[test]
    fn rust_migrations_can_transform_existing_data() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        let migrations = [
            Migration {
                version: 1,
                name: "0001_create_fixture",
                suspend_foreign_keys: &[],
                apply: |tx| {
                    tx.execute_batch(
                        "CREATE TABLE transform_fixture (id INTEGER PRIMARY KEY, value TEXT NOT NULL);
                         INSERT INTO transform_fixture (id, value) VALUES (1, 'needs-transform');",
                    )
                    .storage()
                },
            },
            Migration {
                version: 2,
                name: "0002_transform_fixture",
                suspend_foreign_keys: &[],
                apply: |tx| {
                    let value: String = tx
                        .query_row(
                            "SELECT value FROM transform_fixture WHERE id = 1",
                            [],
                            |row| row.get(0),
                        )
                        .storage()?;
                    tx.execute(
                        "UPDATE transform_fixture SET value = ?1 WHERE id = 1",
                        [value.replace("needs", "did")],
                    )
                    .storage()?;
                    Ok(())
                },
            },
        ];

        run(&mut conn, &migrations).unwrap();

        let transformed: String = conn
            .query_row(
                "SELECT value FROM transform_fixture WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(transformed, "did-transform");
    }

    type MigrationBody = fn(&Transaction<'_>) -> StorageResult<()>;

    thread_local! {
        static WALKED_BODY: std::cell::Cell<Option<MigrationBody>> =
            const { std::cell::Cell::new(None) };
    }

    const WALK_INTERRUPTION: &str = "the walk interrupts this migration before its commit";

    /// The walked migration's body, then a failure before the runner commits.
    fn walked_body_then_interrupted(tx: &Transaction<'_>) -> StorageResult<()> {
        let body = WALKED_BODY.with(std::cell::Cell::get).expect("walked body");
        body(tx)?;
        Err(StorageError::Backend(WALK_INTERRUPTION.into()))
    }

    /// Every schema object, including the connection's temporary ones.
    fn schema_objects(conn: &Connection) -> Vec<[Option<String>; 5]> {
        conn.prepare(
            "SELECT 'main', type, name, tbl_name, sql FROM sqlite_master
             UNION ALL
             SELECT 'temp', type, name, tbl_name, sql FROM sqlite_temp_master
             ORDER BY 1, 2, 3",
        )
        .unwrap()
        .query_map([], |row| {
            Ok([
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ])
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    }

    /// Each migration, interrupted by the runner after its body ran and before
    /// its commit, leaves the schema, the ledger and foreign-key enforcement as
    /// they were, and applies on the next attempt. The walk runs every body on
    /// the schema before it, as an upgrade does.
    #[test]
    fn every_migration_body_rolls_back_completely() {
        let foreign_keys = |conn: &Connection| -> bool {
            conn.pragma_query_value(None, "foreign_keys", |row| row.get(0))
                .unwrap()
        };
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        ensure_migration_table(&conn).unwrap();
        for migration in MIGRATIONS {
            let before = schema_objects(&conn);
            WALKED_BODY.with(|body| body.set(Some(migration.apply)));
            let interrupted = Migration {
                version: migration.version,
                name: migration.name,
                suspend_foreign_keys: migration.suspend_foreign_keys,
                apply: walked_body_then_interrupted,
            };
            let error = apply_migration(&mut conn, &interrupted, None).unwrap_err();
            assert!(
                matches!(&error, StorageError::Backend(message) if message == WALK_INTERRUPTION),
                "{}: {error:?}",
                migration.name
            );
            assert_eq!(schema_objects(&conn), before, "{}", migration.name);
            assert_eq!(applied_name(&conn, migration.version).unwrap(), None);
            assert!(foreign_keys(&conn), "{}", migration.name);
            apply_migration(&mut conn, migration, None).unwrap();
        }
        assert_eq!(
            applied_migrations_from_connection(&conn),
            expected_migrations()
        );
    }

    fn foreign_key(
        conn: &rusqlite::Connection,
        table: &str,
        column: &str,
    ) -> Option<(String, String)> {
        let mut stmt = conn
            .prepare(&format!("PRAGMA foreign_key_list({table})"))
            .unwrap();
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(6)?,
            ))
        })
        .unwrap()
        .filter_map(Result::ok)
        .find_map(|(parent_table, from_column, on_delete)| {
            if from_column == column {
                Some((parent_table, on_delete))
            } else {
                None
            }
        })
    }

    fn assert_foreign_key_error(result: rusqlite::Result<usize>) {
        let err = result.expect_err("orphan insert should fail");
        assert!(
            err.to_string().contains("FOREIGN KEY constraint failed"),
            "unexpected error: {err}"
        );
    }

    fn applied_migrations_from_connection(conn: &rusqlite::Connection) -> Vec<(i64, String)> {
        let mut stmt = conn
            .prepare("SELECT version, name FROM cgka_schema_migrations ORDER BY version")
            .unwrap();
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    #[test]
    fn migration_263_gates_v3_openmls_values_against_older_binaries() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        run_through(&mut conn, 263).unwrap();

        let pre_v3: Vec<Migration> = MIGRATIONS
            .iter()
            .filter(|m| m.version <= 262)
            .map(|m| Migration {
                version: m.version,
                name: m.name,
                suspend_foreign_keys: m.suspend_foreign_keys,
                apply: m.apply,
            })
            .collect();
        assert_eq!(pre_v3.last().unwrap().version, 262);

        let before_ledger = applied_migrations_from_connection(&conn);
        let error = run(&mut conn, &pre_v3)
            .expect_err("a build ending at migration 262 must refuse a v3 openmls_values database");
        assert!(
            matches!(
                error,
                StorageError::UnsupportedSchemaVersion {
                    found: 263,
                    latest_supported: 262
                }
            ),
            "{error:?}"
        );
        assert_eq!(applied_migrations_from_connection(&conn), before_ledger);
    }

    fn connection_has_column(conn: &rusqlite::Connection, table: &str, column: &str) -> bool {
        let mut stmt = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap();
        stmt.query_map([], |row| row.get::<_, String>("name"))
            .unwrap()
            .any(|name| name.as_deref() == Ok(column))
    }

    fn column_default(conn: &rusqlite::Connection, table: &str, column: &str) -> Option<String> {
        let mut stmt = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap();
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>("name")?,
                row.get::<_, Option<String>>("dflt_value")?,
            ))
        })
        .unwrap()
        .filter_map(Result::ok)
        .find_map(|(name, default)| if name == column { default } else { None })
    }

    fn connection_has_index(conn: &rusqlite::Connection, table: &str, index: &str) -> bool {
        let mut stmt = conn
            .prepare(&format!("PRAGMA index_list({table})"))
            .unwrap();
        stmt.query_map([], |row| row.get::<_, String>("name"))
            .unwrap()
            .any(|name| name.as_deref() == Ok(index))
    }
}

#[cfg(test)]
mod group_reset_tests {
    use super::*;

    #[test]
    fn permanent_forget_marker_migrates_to_awaiting_fresh_welcome() {
        let mut conn = Connection::open_in_memory().unwrap();
        run(&mut conn, &MIGRATIONS[..70]).unwrap();
        conn.execute(
            "INSERT INTO locally_forgotten_groups(group_id) VALUES (x'aa')",
            [],
        )
        .unwrap();
        let before = crate::base::codec::unix_now_seconds_i64();
        run(&mut conn, MIGRATIONS).unwrap();
        let (cutoff, awaiting): (i64, bool) = conn.query_row(
            "SELECT forgotten_at, awaiting_welcome FROM locally_forgotten_groups WHERE group_id = x'aa'",
            [], |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert!(cutoff >= before && cutoff <= crate::base::codec::unix_now_seconds_i64());
        assert!(awaiting);
        assert!(
            conn.execute(
                "INSERT INTO cgka_groups(id, epoch, record) VALUES (x'aa', 0, x'00')",
                []
            )
            .is_err()
        );
        // Upgrading/reopening again must not advance the user's reset boundary.
        run(&mut conn, MIGRATIONS).unwrap();
        let unchanged: i64 = conn
            .query_row(
                "SELECT forgotten_at FROM locally_forgotten_groups WHERE group_id = x'aa'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(unchanged, cutoff);
    }
}

#[cfg(test)]
mod content_reports_tests {
    use super::*;
    #[test]
    fn adds_reports_without_resetting_history_or_legacy_deletions() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
        run(&mut conn, &MIGRATIONS[..78]).unwrap();
        for (id, kind, grant) in [
            ("chat", 9, 0),
            ("report", 1984, 0),
            ("label", 1985, 1),
            ("removal", 4891, 1),
            ("legacy-delete", 5, 1),
        ] {
            conn.execute("INSERT INTO app_events(group_id_hex,message_id_hex,direction,sender,plaintext,kind,tags_json,recorded_at,received_at,moderation_grant)
                VALUES('group',?1,'received','author','retained history',?2,'[]',1,1,?3)",rusqlite::params![id,kind,grant]).unwrap();
        }
        run(&mut conn, MIGRATIONS).unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM app_events WHERE plaintext='retained history'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 5);
        let legacy:(i64,i64)=conn.query_row("SELECT moderation_grant,authority_state FROM app_events WHERE message_id_hex='legacy-delete'",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert_eq!(legacy, (1, 0));
        for id in ["label", "removal"] {
            let verdict: (i64, i64, Option<Vec<u8>>) = conn.query_row(
                "SELECT moderation_grant,authority_state,authority_context FROM app_events WHERE message_id_hex=?1",
                [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            ).unwrap();
            assert_eq!(verdict, (0, 1, None));
        }
        let report_state: i64 = conn
            .query_row(
                "SELECT authority_state FROM app_events WHERE message_id_hex='report'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(report_state, 0);
        let progress: (i64, i64) = conn
            .query_row(
                "SELECT after_order,through_order FROM content_report_backfill",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(progress, (0, 5));
        assert!(conn.prepare("SELECT * FROM content_moderation").is_err());
        assert!(
            conn.prepare("SELECT revision_id_hex FROM content_reports")
                .is_err()
        );
        assert!(
            conn.prepare("SELECT reporting_allowed FROM app_events")
                .is_err()
        );
        run(&mut conn, MIGRATIONS).unwrap();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM app_events", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            5
        );
    }
}

#[cfg(test)]
mod deletion_provenance_tests {
    use super::*;

    #[test]
    fn deletion_provenance_migration_preserves_legacy_tombstones() {
        let mut conn = Connection::open_in_memory().unwrap();
        run(&mut conn, &MIGRATIONS[..81]).unwrap();
        conn.execute_batch(
            "INSERT INTO message_timeline (
                group_id_hex, message_id_hex, direction, sender, plaintext, kind,
                tags_json, timeline_at, received_at, reactions_json, deleted,
                deleted_by_message_id_hex
            ) VALUES (
                'group', 'message', 'received', 'author', '', 9,
                '[]', 1, 1, '{}', 1, 'missing-evidence'
            );",
        )
        .unwrap();
        run(&mut conn, MIGRATIONS).unwrap();
        let row: (bool, String, String, String) = conn
            .query_row(
                "SELECT deleted, plaintext, deleted_by_message_id_hex, deletion_source
             FROM message_timeline",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            row,
            (
                true,
                String::new(),
                "missing-evidence".into(),
                "unknown".into()
            )
        );
        run(&mut conn, MIGRATIONS).unwrap();
    }
}

#[cfg(test)]
mod attachment_history_tests {
    use super::*;

    #[test]
    fn attachment_history_upgrade_indexes_existing_delivered_slots_and_tracks_removal() {
        let mut conn = Connection::open_in_memory().unwrap();
        run(&mut conn, &MIGRATIONS[..80]).unwrap();
        conn.execute_batch(r#"
            INSERT INTO message_timeline(group_id_hex,message_id_hex,source_message_id_hex,
                direction,sender,plaintext,kind,tags_json,timeline_at,received_at,reactions_json,media_json)
            VALUES('aa','old','source','received','alice','',9,'[]',1,2,'[]',
                '{"imeta":[["imeta","url https://example.com/a"],null]}');
        "#).unwrap();
        run(&mut conn, MIGRATIONS).unwrap();
        let count: i64 = conn
            .query_row("SELECT count(*) FROM attachment_history", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            count, 2,
            "legacy delivered slots, including a rejected slot, stay discoverable"
        );
        conn.execute(
            "UPDATE message_timeline SET deleted=1 WHERE message_id_hex='old'",
            [],
        )
        .unwrap();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM attachment_history", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}

#[cfg(test)]
mod poll_response_edge_tests {
    use super::*;

    #[test]
    fn poll_response_upgrade_backfills_edges_and_removes_legacy_timeline_rows() {
        let mut conn = Connection::open_in_memory().unwrap();
        let poll_migration = MIGRATIONS
            .iter()
            .position(|migration| migration.version == 90)
            .unwrap();
        run(&mut conn, &MIGRATIONS[..poll_migration]).unwrap();
        conn.execute_batch(
            "INSERT INTO app_events (
                group_id_hex, message_id_hex, direction, sender, plaintext, kind,
                tags_json, recorded_at, received_at
             ) VALUES (
                'group', 'response', 'received', 'alice', '', 1018,
                '[[\"e\",\"poll\"],[\"response\",\"0\"]]', 2, 2
             );
             INSERT INTO message_timeline (
                group_id_hex, message_id_hex, direction, sender, plaintext, kind,
                tags_json, timeline_at, received_at, reactions_json
             ) VALUES (
                'group', 'response', 'received', 'alice', '', 1018,
                '[[\"e\",\"poll\"],[\"response\",\"0\"]]', 2, 2, '[]'
             );",
        )
        .unwrap();

        run(&mut conn, MIGRATIONS).unwrap();

        let edge: (String, String, i64) = conn
            .query_row(
                "SELECT modifier_message_id_hex, target_message_id_hex, kind
                 FROM message_modifier_edges",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(edge, ("response".into(), "poll".into(), 1018));
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM message_timeline WHERE kind = 1018",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM app_events WHERE kind = 1018",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn migration_0245_creates_ratchet_tree_reference_tables_at_version_245() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 245).unwrap();
        for table in [
            "held_ratchet_tree_welcomes",
            "ratchet_tree_blobs",
            "expired_ratchet_tree_invites",
        ] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    params![table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "missing table {table} after run_through(245)");
        }
    }

    #[test]
    fn migration_0247_creates_ratchet_tree_custody_tables_at_version_247() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 247).unwrap();
        for table in [
            "cgka_outbound_ratchet_tree_blobs",
            "cgka_ratchet_tree_invite_custody",
        ] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    params![table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "missing table {table} after run_through(247)");
        }
    }

    #[test]
    fn migration_0248_creates_and_backfills_group_reinit_lineage_at_version_248() {
        use crate::base::test_support::gid;
        use crate::epoch_to_i64;
        use cgka_traits::app_components::DEVICE_ROSTER_COMPONENT_ID;
        use cgka_traits::capabilities::GroupCapabilities;
        use cgka_traits::group::{
            AcceptedReInitWelcome, Group, GroupReInitLineage, ProtocolProfile, ReInitTombstone,
        };
        use cgka_traits::types::{EpochId, MemberId};

        let make_tomb =
            |new_id: cgka_traits::types::GroupId,
             old_suite: u16,
             epoch: u64,
             suite: u16,
             at: u64,
             local_creator: bool,
             erased: bool,
             accepted: Vec<AcceptedReInitWelcome>| ReInitTombstone {
                old_group_epoch: EpochId(epoch),
                old_ciphersuite: old_suite,
                new_group_id: new_id,
                new_version: 1,
                new_ciphersuite: suite,
                new_extensions_tls: Vec::new(),
                primary_creator: MemberId::new(vec![0x11; 32]),
                old_creator_leaf_index: 0,
                primary_creator_signature_key: vec![0x22; 32],
                local_was_committer_leaf: local_creator,
                old_leaf_keys: Vec::new(),
                former_members: Vec::new(),
                origin_commit_id: None,
                commit_digest: [0u8; 32],
                openmls_reinit_info: None,
                resumption_psk_erased: erased,
                staged_creator_offers: None,
                settled_at: at,
                abandonment_deadline: at + 100,
                dismissed: false,
                announced: true,
                accepted_reinit_welcomes: accepted,
            };
        let make_group = |id: cgka_traits::types::GroupId,
                          epoch: u64,
                          is_device: bool,
                          reinitialized: Option<ReInitTombstone>,
                          reinit_origin: Option<GroupReInitLineage>| {
            let mut required_capabilities = GroupCapabilities::default();
            if is_device {
                required_capabilities
                    .app_components
                    .insert(DEVICE_ROSTER_COMPONENT_ID);
            }
            Group {
                id,
                name: String::new(),
                description: String::new(),
                epoch: EpochId(epoch),
                members: Vec::new(),
                required_capabilities,
                protocol_profile: ProtocolProfile::Current,
                removed: false,
                unrecoverable: false,
                disbanded: None,
                join_epoch: EpochId(1),
                local_copy_install_epoch: EpochId(1),
                self_removed_sibling_slots: Default::default(),
                local_copy_welcome_created_at: None,
                local_copy_welcome_created_at_is_lower_bound: false,
                device_roster_departures: Vec::new(),
                leaf_incarnations: Default::default(),
                reinit_offers: Vec::new(),
                reinitialized,
                reinit_origin,
            }
        };
        let insert_group_context = |conn: &Connection,
                                    gid_val: &cgka_traits::types::GroupId,
                                    suite_name: &str,
                                    v2: bool| {
            let mls_gid = openmls::group::GroupId::from_slice(gid_val.as_slice());
            let group_key = serde_json::to_vec(&mls_gid).unwrap();
            let mut storage_key = b"mdk.openmls.value-key.v1".to_vec();
            storage_key.extend_from_slice(&(12u64).to_be_bytes());
            storage_key.extend_from_slice(b"GroupContext");
            storage_key.extend_from_slice(&(u64::try_from(group_key.len()).unwrap()).to_be_bytes());
            storage_key.extend_from_slice(&group_key);
            storage_key.extend_from_slice(&openmls_traits::storage::CURRENT_VERSION.to_be_bytes());
            let value = if v2 {
                let mut out = vec![0x00, 0x02];
                let payload = (
                    "Mls10",
                    suite_name,
                    gid_val.as_slice().to_vec(),
                    1u64,
                    vec![0xaa_u8; 32],
                    vec![0xbb_u8; 32],
                    Vec::<u8>::new(),
                );
                rmp_serde::encode::write(&mut out, &payload).unwrap();
                out
            } else {
                serde_json::to_vec(&serde_json::json!({
                    "protocol_version": "Mls10",
                    "ciphersuite": suite_name,
                    "group_id": { "value": { "vec": gid_val.as_slice() } },
                    "epoch": 1,
                    "tree_hash": [],
                    "confirmed_transcript_hash": [],
                    "extensions": []
                }))
                .unwrap()
            };
            conn.execute(
                "INSERT INTO openmls_values(provider_version, label, storage_key, group_key, value)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    openmls_traits::storage::CURRENT_VERSION,
                    b"GroupContext".as_slice(),
                    storage_key,
                    group_key,
                    value,
                ],
            )
            .unwrap();
        };

        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 247).unwrap();

        let g1 = gid(1);
        let g2 = gid(2);
        let g3 = gid(3);
        let g4_unjoined = gid(4);
        let g4_missing = gid(0x44);
        let g5_no_origin = gid(5);
        let g6_no_origin = gid(6);
        let d1 = gid(7);
        let d2 = gid(8);
        let g10_json = gid(10);
        let g11_json = gid(11);
        let g_abandoned = gid(12);
        let g_delivery = gid(13);
        let g_bad_suite_old = gid(14);
        let g_bad_suite_new = gid(15);
        let g_missing_ctx_old = gid(16);
        let g_missing_ctx_new = gid(17);

        let digest_23 = [0x23; 32];
        let digest_10_11 = [0x11; 32];
        let digest_abandoned = [0xab; 32];
        let digest_bad_suite = [0x55; 32];
        let digest_missing_ctx = [0x66; 32];

        let seed_groups = [
            // Positive Case A: creator Phase 2 (`G1 -> G2`) + settled intermediate hop (`G2.old_ciphersuite = 0x0020`).
            make_group(
                g1.clone(),
                4,
                false,
                Some(make_tomb(
                    g2.clone(),
                    0x0001,
                    4,
                    0x0020,
                    100,
                    true,
                    true,
                    Vec::new(),
                )),
                None,
            ),
            // Positive Case B: accepted ReInit/Sibling Welcome (`G2 -> G3`) + MessagePack v2 GroupContext (0x0021).
            make_group(
                g2.clone(),
                9,
                false,
                Some(make_tomb(
                    g3.clone(),
                    0x0020,
                    9,
                    0x0021,
                    200,
                    false,
                    true,
                    vec![AcceptedReInitWelcome {
                        new_group_id: g3.clone(),
                        welcome_digest: digest_23,
                    }],
                )),
                Some(GroupReInitLineage {
                    old_group_id: g1.clone(),
                    old_group_epoch: EpochId(4),
                    welcome_digest: None,
                    epoch1_external_ratchet_tree: None,
                    reinit_welcome_verified: false,
                }),
            ),
            make_group(
                g3.clone(),
                1,
                false,
                None,
                Some(GroupReInitLineage {
                    old_group_id: g2.clone(),
                    old_group_epoch: EpochId(9),
                    welcome_digest: Some(digest_23),
                    epoch1_external_ratchet_tree: None,
                    reinit_welcome_verified: true,
                }),
            ),
            // Positive Case C: accepted Welcome + legacy JSON GroupContext (`0x0003`).
            make_group(
                g10_json.clone(),
                2,
                false,
                Some(make_tomb(
                    g11_json.clone(),
                    0x0001,
                    2,
                    0x0003,
                    250,
                    false,
                    true,
                    vec![AcceptedReInitWelcome {
                        new_group_id: g11_json.clone(),
                        welcome_digest: digest_10_11,
                    }],
                )),
                None,
            ),
            make_group(
                g11_json.clone(),
                1,
                false,
                None,
                Some(GroupReInitLineage {
                    old_group_id: g10_json.clone(),
                    old_group_epoch: EpochId(2),
                    welcome_digest: Some(digest_10_11),
                    epoch1_external_ratchet_tree: None,
                    reinit_welcome_verified: true,
                }),
            ),
            // Negative Case 1 (codex #2 attack): ordinary Epoch >= 2 Delivery after abandonment
            // (matching origin & suite, created_locally = 0, accepted_reinit_welcomes = []) -> MUST NOT backfill.
            make_group(
                g_abandoned.clone(),
                3,
                false,
                Some(make_tomb(
                    g_delivery.clone(),
                    0x0001,
                    3,
                    0x0020,
                    260,
                    false,
                    true,
                    Vec::new(),
                )),
                None,
            ),
            make_group(
                g_delivery.clone(),
                2,
                false,
                None,
                Some(GroupReInitLineage {
                    old_group_id: g_abandoned,
                    old_group_epoch: EpochId(3),
                    welcome_digest: Some(digest_abandoned),
                    epoch1_external_ratchet_tree: None,
                    reinit_welcome_verified: false,
                }),
            ),
            // Negative Case 2 (codex #2 suite mismatch): verified Welcome, but GroupContext has 0x0001 instead of 0x0020.
            make_group(
                g_bad_suite_old.clone(),
                5,
                false,
                Some(make_tomb(
                    g_bad_suite_new.clone(),
                    0x0001,
                    5,
                    0x0020,
                    270,
                    false,
                    true,
                    vec![AcceptedReInitWelcome {
                        new_group_id: g_bad_suite_new.clone(),
                        welcome_digest: digest_bad_suite,
                    }],
                )),
                None,
            ),
            make_group(
                g_bad_suite_new.clone(),
                1,
                false,
                None,
                Some(GroupReInitLineage {
                    old_group_id: g_bad_suite_old,
                    old_group_epoch: EpochId(5),
                    welcome_digest: Some(digest_bad_suite),
                    epoch1_external_ratchet_tree: None,
                    reinit_welcome_verified: true,
                }),
            ),
            // Negative Case 3: verified Welcome, but missing GroupContext and not settled intermediate -> MUST NOT backfill.
            make_group(
                g_missing_ctx_old.clone(),
                6,
                false,
                Some(make_tomb(
                    g_missing_ctx_new.clone(),
                    0x0001,
                    6,
                    0x0020,
                    280,
                    false,
                    true,
                    vec![AcceptedReInitWelcome {
                        new_group_id: g_missing_ctx_new.clone(),
                        welcome_digest: digest_missing_ctx,
                    }],
                )),
                None,
            ),
            make_group(
                g_missing_ctx_new,
                1,
                false,
                None,
                Some(GroupReInitLineage {
                    old_group_id: g_missing_ctx_old,
                    old_group_epoch: EpochId(6),
                    welcome_digest: Some(digest_missing_ctx),
                    epoch1_external_ratchet_tree: None,
                    reinit_welcome_verified: true,
                }),
            ),
            // Unjoined predecessor: has tombstone, no G_new row in cgka_groups -> must not backfill.
            make_group(
                g4_unjoined,
                3,
                false,
                Some(make_tomb(
                    g4_missing,
                    0x0001,
                    3,
                    0x0021,
                    300,
                    true,
                    false,
                    Vec::new(),
                )),
                None,
            ),
            // Mismatched pair: G6 lacks reinit_origin pointing to G5 -> must not backfill.
            make_group(
                g5_no_origin,
                2,
                false,
                Some(make_tomb(
                    g6_no_origin.clone(),
                    0x0001,
                    2,
                    0x0021,
                    400,
                    true,
                    true,
                    Vec::new(),
                )),
                None,
            ),
            make_group(g6_no_origin, 1, false, None, None),
            // Device group pair (0x800e) -> excluded from lineage table.
            make_group(
                d1.clone(),
                5,
                true,
                Some(make_tomb(
                    d2.clone(),
                    0x0001,
                    5,
                    0x0021,
                    500,
                    true,
                    true,
                    Vec::new(),
                )),
                None,
            ),
            make_group(
                d2,
                1,
                true,
                None,
                Some(GroupReInitLineage {
                    old_group_id: d1,
                    old_group_epoch: EpochId(5),
                    welcome_digest: None,
                    epoch1_external_ratchet_tree: None,
                    reinit_welcome_verified: false,
                }),
            ),
        ];
        for g in &seed_groups {
            let encoded = serde_json::to_vec(g).unwrap();
            conn.execute(
                "INSERT INTO cgka_groups(id, epoch, record) VALUES (?1, ?2, ?3)",
                params![g.id.as_slice(), epoch_to_i64(g.epoch).unwrap(), encoded],
            )
            .unwrap();
        }
        // Admission rows: creator local admission for G2; non-creator welcome admission for G_delivery.
        conn.execute(
            "INSERT INTO cgka_invitation_admissions(group_id, generation, created_locally, via_welcome)
             VALUES (?1, ?2, 1, NULL), (?3, ?2, 0, x'aa')",
            params![g2.as_slice(), vec![0x77_u8; 32], g_delivery.as_slice()],
        )
        .unwrap();
        insert_group_context(
            &conn,
            &g3,
            "MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65",
            true,
        );
        insert_group_context(
            &conn,
            &g11_json,
            "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519",
            false,
        );
        insert_group_context(
            &conn,
            &g_delivery,
            "MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44",
            true,
        );
        insert_group_context(
            &conn,
            &g_bad_suite_new,
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            true,
        );

        // Synthetic unparseable legacy blob row must be skipped cleanly without aborting migration.
        conn.execute(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES (x'99999999999999999999999999999999', 1, x'00')",
            [],
        )
        .unwrap();

        run_through(&mut conn, 248).unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'cgka_group_reinit_lineage'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            count, 1,
            "missing cgka_group_reinit_lineage after run_through(248)"
        );

        #[derive(Debug, PartialEq)]
        struct BackfilledRow {
            pred: Vec<u8>,
            succ: Vec<u8>,
            epoch: i64,
            suite: i64,
            at: i64,
        }
        let mut stmt = conn
            .prepare(
                "SELECT predecessor_group_id, successor_group_id, old_group_epoch, new_ciphersuite, authenticated_at
                 FROM cgka_group_reinit_lineage
                 ORDER BY authenticated_at ASC",
            )
            .unwrap();
        let rows: Vec<BackfilledRow> = stmt
            .query_map([], |row| {
                Ok(BackfilledRow {
                    pred: row.get(0)?,
                    succ: row.get(1)?,
                    epoch: row.get(2)?,
                    suite: row.get(3)?,
                    at: row.get(4)?,
                })
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                BackfilledRow {
                    pred: g1.as_slice().to_vec(),
                    succ: g2.as_slice().to_vec(),
                    epoch: 4,
                    suite: 0x0020,
                    at: 100,
                },
                BackfilledRow {
                    pred: g2.as_slice().to_vec(),
                    succ: g3.as_slice().to_vec(),
                    epoch: 9,
                    suite: 0x0021,
                    at: 200,
                },
                BackfilledRow {
                    pred: g10_json.as_slice().to_vec(),
                    succ: g11_json.as_slice().to_vec(),
                    epoch: 2,
                    suite: 0x0003,
                    at: 250,
                },
            ]
        );
    }

    /// Migration 0249 adds the expiry-leading partial index, then group, that
    /// the account-wide retention reads seek (mdk#3986).
    #[test]
    fn migration_0249_creates_the_expiry_leading_retention_index_at_version_249() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 249).unwrap();
        let index_sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master
                 WHERE type = 'index' AND name = 'idx_app_events_retention_expiry'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            index_sql.contains("app_events(retention_expires_at, group_id_hex)")
                && index_sql.contains("WHERE retention_expires_at IS NOT NULL"),
            "the index leads with the expiry and stays partial: {index_sql}"
        );
    }

    #[test]
    fn migration_0250_adds_reinitialized_and_backfills_and_retires_push_at_version_250() {
        use crate::base::test_support::gid;
        use cgka_traits::app_components::DEVICE_ROSTER_COMPONENT_ID;
        use cgka_traits::capabilities::GroupCapabilities;
        use cgka_traits::group::{DisbandTombstone, Group, ProtocolProfile, ReInitTombstone};
        use cgka_traits::types::{EpochId, MemberId};

        let make_tomb = |new_id: cgka_traits::types::GroupId| ReInitTombstone {
            old_group_epoch: EpochId(3),
            old_ciphersuite: 0x0001,
            new_group_id: new_id,
            new_version: 1,
            new_ciphersuite: 0x0020,
            new_extensions_tls: Vec::new(),
            primary_creator: MemberId::new(vec![0x11; 32]),
            old_creator_leaf_index: 0,
            primary_creator_signature_key: vec![0x22; 32],
            local_was_committer_leaf: false,
            old_leaf_keys: Vec::new(),
            former_members: Vec::new(),
            origin_commit_id: None,
            commit_digest: [0u8; 32],
            openmls_reinit_info: None,
            resumption_psk_erased: false,
            staged_creator_offers: None,
            settled_at: 100,
            abandonment_deadline: 200,
            dismissed: false,
            announced: true,
            accepted_reinit_welcomes: Vec::new(),
        };
        let make_group = |id: cgka_traits::types::GroupId,
                          is_device: bool,
                          disbanded: bool,
                          reinitialized: Option<ReInitTombstone>| {
            let mut required_capabilities = GroupCapabilities::default();
            if is_device {
                required_capabilities
                    .app_components
                    .insert(DEVICE_ROSTER_COMPONENT_ID);
            }
            Group {
                id,
                name: String::new(),
                description: String::new(),
                epoch: EpochId(3),
                members: Vec::new(),
                required_capabilities,
                protocol_profile: ProtocolProfile::Current,
                removed: false,
                unrecoverable: false,
                disbanded: disbanded.then_some(DisbandTombstone {
                    epoch: EpochId(3),
                    actor: MemberId::new(vec![0x11; 32]),
                    origin_commit_id: None,
                    commit_digest: [0u8; 32],
                    local_was_committer_leaf: false,
                    former_members: Vec::new(),
                    announced: true,
                }),
                join_epoch: EpochId(1),
                local_copy_install_epoch: EpochId(1),
                self_removed_sibling_slots: Default::default(),
                local_copy_welcome_created_at: None,
                local_copy_welcome_created_at_is_lower_bound: false,
                device_roster_departures: Vec::new(),
                leaf_incarnations: Default::default(),
                reinit_offers: Vec::new(),
                reinitialized,
                reinit_origin: None,
            }
        };

        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 249).unwrap();

        let g1_wiped_pred = gid(1);
        let g1_succ = gid(2);
        let g2_unjoined_pred = gid(3);
        let g2_succ = gid(4);
        let g3_active = gid(5);
        let g4_disbanded = gid(6);
        let g5_device = gid(7);
        let g6_malformed = gid(8);

        let g1_hex = hex::encode(g1_wiped_pred.as_slice()).to_ascii_uppercase();
        let g2_hex = hex::encode(g2_unjoined_pred.as_slice());
        let g3_hex = hex::encode(g3_active.as_slice());
        let g4_hex = hex::encode(g4_disbanded.as_slice());
        let g5_hex = hex::encode(g5_device.as_slice());
        let g6_hex = hex::encode(g6_malformed.as_slice());

        // Seed lineage edge for already-wiped predecessor G1.
        conn.execute(
            "INSERT INTO cgka_group_reinit_lineage (
                predecessor_group_id, successor_group_id, old_group_epoch, new_ciphersuite, authenticated_at
             ) VALUES (?1, ?2, 3, 32, 100)",
            params![g1_wiped_pred.as_slice(), g1_succ.as_slice()],
        )
        .unwrap();

        // Seed cgka_groups rows for G2..G6 (G1 was wiped from cgka_groups).
        conn.execute(
            "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, 3, ?2)",
            params![
                g2_unjoined_pred.as_slice(),
                serde_json::to_vec(&make_group(
                    g2_unjoined_pred.clone(),
                    false,
                    false,
                    Some(make_tomb(g2_succ)),
                ))
                .unwrap(),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, 3, ?2)",
            params![
                g3_active.as_slice(),
                serde_json::to_vec(&make_group(g3_active.clone(), false, false, None)).unwrap(),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, 3, ?2)",
            params![
                g4_disbanded.as_slice(),
                serde_json::to_vec(&make_group(
                    g4_disbanded.clone(),
                    false,
                    true,
                    Some(make_tomb(gid(99))),
                ))
                .unwrap(),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cgka_disband_tombstones (group_id, record) VALUES (?1, x'01')",
            params![g4_disbanded.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, 3, ?2)",
            params![
                g5_device.as_slice(),
                serde_json::to_vec(&make_group(
                    g5_device.clone(),
                    true,
                    false,
                    Some(make_tomb(gid(100))),
                ))
                .unwrap(),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, 3, ?2)",
            params![g6_malformed.as_slice(), b"{not-json".as_slice()],
        )
        .unwrap();

        for g_hex in [&g1_hex, &g2_hex, &g3_hex, &g4_hex, &g5_hex, &g6_hex] {
            conn.execute(
                "INSERT INTO account_groups (group_id_hex, endpoint, updated_at) VALUES (?1, '', 0)",
                params![g_hex],
            )
            .unwrap();
        }
        // Seed stale push state across all 4 tables for G1, G2, and active G3.
        for g_hex in [&g1_hex, &g2_hex, &g3_hex] {
            conn.execute(
                "INSERT INTO pending_push_registration_shares (
                    group_id_hex, token_fingerprint, registration_updated_at_ms, queued_at_ms
                 ) VALUES (?1, 'fp', 1, 1)",
                params![g_hex],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO pending_push_registration_removals (
                    group_id_hex, account_label, account_id_hex, platform,
                    token_fingerprint, server_pubkey_hex, registration_created_at_ms,
                    registration_updated_at_ms, queued_at_ms
                 ) VALUES (?1, 'alice', 'aa', 1, 'fp', 'bb', 1, 1, 1)",
                params![g_hex],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO group_push_gossip_state (group_id_hex, joined_at_ms) VALUES (?1, 1)",
                params![g_hex],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO group_push_tokens (
                    group_id_hex, member_id_hex, leaf_index, platform,
                    token_fingerprint, server_pubkey_hex, relay_hint, encrypted_token,
                    owner_ts, owner_sig, record_digest, updated_at_ms
                 ) VALUES (?1, 'cc', 0, 1, 'fp', 'bb', NULL, x'01', 1, 'sig', 'dig', 1)",
                params![g_hex],
            )
            .unwrap();
        }

        run_through(&mut conn, 250).unwrap();

        let is_reinit = |g_hex: &str| -> i64 {
            conn.query_row(
                "SELECT reinitialized FROM account_groups WHERE group_id_hex = ?1",
                params![g_hex],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert_eq!(is_reinit(&g1_hex), 1);
        assert_eq!(is_reinit(&g2_hex), 1);
        assert_eq!(is_reinit(&g3_hex), 0);
        assert_eq!(is_reinit(&g4_hex), 0);
        assert_eq!(is_reinit(&g5_hex), 0);
        assert_eq!(is_reinit(&g6_hex), 0);

        for table in [
            "pending_push_registration_shares",
            "pending_push_registration_removals",
            "group_push_gossip_state",
            "group_push_tokens",
        ] {
            let remaining: Vec<String> = conn
                .prepare(&format!(
                    "SELECT group_id_hex FROM {table} ORDER BY group_id_hex"
                ))
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(remaining, vec![g3_hex.clone()], "table {table}");
        }
    }

    #[test]
    fn migration_0251_creates_app_reinit_continuity_and_updates_chat_list_triggers_at_version_251()
    {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 250).unwrap();

        let g_reinit_hex = hex::encode([0xab; 16]);
        let g_active_hex = hex::encode([0xcd; 16]);
        let g_succ_hex = hex::encode([0xef; 16]);
        conn.execute(
            "INSERT INTO account_groups (group_id_hex, endpoint, reinitialized, updated_at)
             VALUES (?1, '', 1, 100), (?2, '', 0, 100), (?3, '', 0, 100)",
            params![&g_reinit_hex, &g_active_hex, &g_succ_hex],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chat_list_rows (group_id_hex, unread_count, updated_at)
             VALUES (?1, 3, 100), (?2, 2, 100), (?3, 1, 100)",
            params![&g_reinit_hex, &g_active_hex, &g_succ_hex],
        )
        .unwrap();

        run_through(&mut conn, 251).unwrap();

        let scope = |conn: &Connection, group_hex: &str| -> (i64, i64) {
            conn.query_row(
                "SELECT list_scope, list_unread FROM chat_list_rows WHERE group_id_hex = ?1",
                params![group_hex],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
        };
        // Pre-existing reinitialized account group backfills list_scope = 2 (no stitched successor yet).
        assert_eq!(scope(&conn, &g_reinit_hex), (2, 1));
        assert_eq!(scope(&conn, &g_active_hex), (0, 1));

        // Constraint checks: self-loop, uppercase hex, out-of-range suite, duplicate successor fail.
        assert!(conn.execute(
            "INSERT INTO app_group_reinit_continuity
             (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
             VALUES (?1, ?1, 1, 33, 200)",
            params![&g_reinit_hex],
        ).is_err());
        assert!(conn.execute(
            "INSERT INTO app_group_reinit_continuity
             (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
             VALUES (?1, ?2, 1, 33, 200)",
            params![g_reinit_hex.to_ascii_uppercase(), &g_succ_hex],
        ).is_err());

        // Inserting continuity edge moves predecessor to superseded (list_scope = 3, list_unread = 0).
        conn.execute(
            "INSERT INTO app_group_reinit_continuity
             (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
             VALUES (?1, ?2, 4, 33, 200)",
            params![&g_reinit_hex, &g_succ_hex],
        )
        .unwrap();
        assert_eq!(scope(&conn, &g_reinit_hex), (3, 0));

        // Duplicate successor rejects.
        assert!(conn.execute(
            "INSERT INTO app_group_reinit_continuity
             (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
             VALUES (?1, ?2, 1, 33, 201)",
            params![&g_active_hex, &g_succ_hex],
        ).is_err());

        // Deleting continuity edge recomputes scope from account_groups (`2` for reinitialized=1).
        conn.execute(
            "DELETE FROM app_group_reinit_continuity WHERE predecessor_group_id_hex = ?1",
            params![&g_reinit_hex],
        )
        .unwrap();
        assert_eq!(scope(&conn, &g_reinit_hex), (2, 1));

        // Active group transitions to 2 -> 3 -> 0 cleanly via reinitialized + continuity triggers.
        conn.execute(
            "INSERT INTO app_group_reinit_continuity
             (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
             VALUES (?1, ?2, 4, 33, 202)",
            params![&g_active_hex, &g_succ_hex],
        )
        .unwrap();
        assert_eq!(scope(&conn, &g_active_hex), (3, 0));
        conn.execute(
            "DELETE FROM app_group_reinit_continuity WHERE predecessor_group_id_hex = ?1",
            params![&g_active_hex],
        )
        .unwrap();
        assert_eq!(scope(&conn, &g_active_hex), (0, 1));

        // Detached tombstone table checks: rejects empty / uppercase hex, accepts canonical lowercase hex.
        assert!(
            conn.execute(
                "INSERT INTO app_group_reinit_detached (predecessor_group_id_hex) VALUES ('')",
                [],
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO app_group_reinit_detached (predecessor_group_id_hex) VALUES (?1)",
                params![g_reinit_hex.to_ascii_uppercase()],
            )
            .is_err()
        );
        conn.execute(
            "INSERT INTO app_group_reinit_detached (predecessor_group_id_hex) VALUES (?1)",
            params![&g_reinit_hex],
        )
        .unwrap();
    }

    #[test]
    fn migration_0253_drops_avatar_work_queued_for_held_chats() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 252).unwrap();
        // A pending invitation, a chat this account left, and an accepted chat,
        // each with its chat avatar queued as before this migration.
        for (index, (group, pending, membership)) in
            [("aa", 1, "member"), ("bb", 0, "left"), ("cc", 0, "member")]
                .into_iter()
                .enumerate()
        {
            conn.execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at,
                     pending_confirmation, self_membership)
                 VALUES (?1, 'fixture', '', 7, ?2, ?3)",
                params![group, pending, membership],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO chat_list_rows(group_id_hex, activity_sort_at, updated_at,
                     pending_confirmation, self_membership)
                 VALUES (?1, 19, 7, ?2, ?3)",
                params![group, pending, membership],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO avatar_assets(owner_key, source_key, token)
                 SELECT 'chat:' || lower(hex(presentation_row_epoch)), 'source', ?2
                 FROM chat_list_rows WHERE group_id_hex = ?1",
                params![group, vec![index as u8; 16]],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO avatar_acquisition(token, descriptor, due) VALUES (?1, X'01', 0)",
                [vec![index as u8; 16]],
            )
            .unwrap();
        }
        // Registered identities: a member of the pending invitation, a blocked
        // member of the accepted chat, and an unblocked one there.
        conn.execute(
            "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES ('blocked', 0, 1)",
            [],
        )
        .unwrap();
        for (token, group, member) in [
            (3_u8, "aa", "member"),
            (4, "cc", "blocked"),
            (5, "cc", "member"),
        ] {
            let owner: String = conn
                .query_row(
                    "SELECT 'identity:chat:' || lower(hex(presentation_row_epoch)) || ':' || ?2
                     FROM chat_list_rows WHERE group_id_hex = ?1",
                    params![group, member],
                    |row| row.get(0),
                )
                .unwrap();
            conn.execute(
                "INSERT INTO avatar_assets(owner_key, source_key, token) VALUES (?1, 'source', ?2)",
                params![owner, vec![token; 16]],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO avatar_identity_demand(owner_key, group_id_hex, member_id_hex,
                     profile_epoch, profile_revision, accessed)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5)",
                params![owner, group, member, vec![9_u8; 16], token],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO avatar_acquisition(token, descriptor, due) VALUES (?1, X'01', 0)",
                [vec![token; 16]],
            )
            .unwrap();
        }
        run_through(&mut conn, 253).unwrap();
        let queued: Vec<Vec<u8>> = conn
            .prepare("SELECT token FROM avatar_acquisition ORDER BY token")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(queued, vec![vec![2_u8; 16], vec![5_u8; 16]]);
        let assets: i64 = conn
            .query_row("SELECT count(*) FROM avatar_assets", [], |row| row.get(0))
            .unwrap();
        assert_eq!(assets, 6, "held chats keep their bound sources");
    }

    #[test]
    fn migration_0252_creates_push_v2_tables_and_enforces_checks_at_version_252() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 251).unwrap();
        run_through(&mut conn, 252).unwrap();

        let hex_32 = "aa".repeat(32);
        let hex_32_b = "bb".repeat(32);
        let hex_8 = "cc".repeat(8);
        let valid_blob = vec![0x42_u8; 2_170];
        let valid_kem = vec![0x11_u8; 1_216];
        let valid_sig = vec![0x22_u8; 64];

        // Server KEM config checks: wrong key length or uppercase pubkey/key_id rejected.
        assert!(
            conn.execute(
                "INSERT INTO push_server_kem_configs (server_pubkey_hex, server_kem_pk, server_key_id_hex, updated_at_ms)
                 VALUES (?1, ?2, ?3, 1)",
                params![&hex_32, vec![0x11_u8; 1_215], &hex_8],
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO push_server_kem_configs (server_pubkey_hex, server_kem_pk, server_key_id_hex, updated_at_ms)
                 VALUES (?1, ?2, ?3, 1)",
                params![hex_32.to_ascii_uppercase(), &valid_kem, &hex_8],
            )
            .is_err()
        );
        conn.execute(
            "INSERT INTO push_server_kem_configs (server_pubkey_hex, server_kem_pk, server_key_id_hex, updated_at_ms)
             VALUES (?1, ?2, ?3, 1)",
            params![&hex_32, &valid_kem, &hex_8],
        )
        .unwrap();

        // v2 token checks: invalid blob length or empty sig rejected; valid 6-tuple inserts.
        assert!(
            conn.execute(
                "INSERT INTO group_push_tokens_v2 (
                    group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex, leaf_sig_key_hash_hex,
                    platform, server_pubkey_hex, token_fingerprint, relay_hint, encrypted_token,
                    owner_ts, owner_sig, record_digest, updated_at_ms, inactive_since_epoch
                 ) VALUES (?1, ?2, 0, ?3, ?4, 1, ?5, 'sha256:00', NULL, ?6, 10, ?7, ?8, 10, NULL)",
                params![&hex_32, &hex_32, &hex_32_b, &hex_32_b, &hex_32, vec![0_u8; 1084], &valid_sig, &hex_32],
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO group_push_tokens_v2 (
                    group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex, leaf_sig_key_hash_hex,
                    platform, server_pubkey_hex, token_fingerprint, relay_hint, encrypted_token,
                    owner_ts, owner_sig, record_digest, updated_at_ms, inactive_since_epoch
                 ) VALUES (?1, ?2, 0, ?3, ?4, 1, ?5, 'sha256:00', NULL, ?6, 10, ?7, ?8, 10, NULL)",
                params![&hex_32, &hex_32, &hex_32_b, &hex_32_b, &hex_32, &valid_blob, Vec::<u8>::new(), &hex_32],
            )
            .is_err()
        );
        conn.execute(
            "INSERT INTO group_push_tokens_v2 (
                group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex, leaf_sig_key_hash_hex,
                platform, server_pubkey_hex, token_fingerprint, relay_hint, encrypted_token,
                owner_ts, owner_sig, record_digest, updated_at_ms, inactive_since_epoch
             ) VALUES (?1, ?2, 0, ?3, ?4, 1, ?5, 'sha256:00', NULL, ?6, 10, ?7, ?8, 10, 4)",
            params![&hex_32, &hex_32, &hex_32_b, &hex_32_b, &hex_32, &valid_blob, &valid_sig, &hex_32],
        )
        .unwrap();

        // v2 tombstone checks: negative inactive_since_epoch rejected; valid inserts.
        assert!(
            conn.execute(
                "INSERT INTO group_push_token_tombstones_v2 (
                    group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex, leaf_sig_key_hash_hex,
                    platform, server_pubkey_hex, token_fingerprint, owner_ts, owner_sig,
                    record_digest, created_at_ms, inactive_since_epoch
                 ) VALUES (?1, ?2, 0, ?3, ?4, 1, ?5, 'sha256:00', 11, ?6, ?7, 11, -1)",
                params![&hex_32, &hex_32, &hex_32_b, &hex_32_b, &hex_32, &valid_sig, &hex_32],
            )
            .is_err()
        );
        conn.execute(
            "INSERT INTO group_push_token_tombstones_v2 (
                group_id_hex, member_id_hex, leaf_index, leaf_instance_id_hex, leaf_sig_key_hash_hex,
                platform, server_pubkey_hex, token_fingerprint, owner_ts, owner_sig,
                record_digest, created_at_ms, inactive_since_epoch
             ) VALUES (?1, ?2, 0, ?3, ?4, 1, ?5, 'sha256:00', 11, ?6, ?7, 11, 4)",
            params![&hex_32, &hex_32, &hex_32_b, &hex_32_b, &hex_32, &valid_sig, &hex_32],
        )
        .unwrap();
    }
}
