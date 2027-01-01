//! The owning side and class of every table in the account database. A new
//! table needs an entry here; `boundary_tests` fails until the registry
//! matches a freshly migrated database. One that holds a group's rows also
//! needs an entry in [`GROUP_DELETES`].

/// Which side of the crate a table, file or method belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Side {
    /// The connection and migration ledger both sides build on.
    Base,
    /// The engine's storage: the `StorageProvider` traits and OpenMLS values.
    Protocol,
    /// App storage, including the transport-specific tables in `app/transport/`.
    App,
}

/// What a table holds, and so what dropping it loses. No code reads the class
/// yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableClass {
    /// The engine's and the migration runner's state. A drop loses group
    /// state and keys for good.
    Truth,
    /// What the user settled on this device. A drop loses settings, drafts and
    /// decisions for good.
    LocalState,
    /// What arrived and what is still owed. A drop loses history, evidence or
    /// queued work; some rows can be fetched again.
    Ledger,
    /// Rows its cache in `app::caches` rebuilds in full. A drop loses nothing,
    /// except a gap the table's entry names.
    Cache,
}

/// Every table, its owning side and its class. A table takes the class of the
/// first question it answers yes:
///
/// 1. Is its side `Base` or `Protocol`? `Truth`, whatever its name or content.
/// 2. Does a function in this crate rebuild every stored column of every row,
///    reading only tables that are not `Cache` or that a cache installed
///    before it holds? `Cache`.
/// 3. Does it hold something the user settled on this device (a setting, a
///    decision, a draft or a trust grant), or only bookkeeping for such a
///    table? `LocalState`.
/// 4. Otherwise `Ledger`: events, evidence, queued work, cursors, counters,
///    fetched copies and stored bytes.
///
/// A table derived from other tables is not `Cache` until a function rebuilds
/// it. Until then it keeps the class its content gives it, and a comment names
/// its source. `message_timeline` is `Cache` with gaps its cache names.
#[rustfmt::skip]
pub(crate) const TABLE_OWNERS: &[(&str, Side, TableClass)] = &[
    // The migration ledger, whether the database was created empty, and the
    // version each cache was built at.
    ("cache_schema_versions", Side::Base, TableClass::Truth),
    ("cgka_database_origin", Side::Base, TableClass::Truth),
    ("cgka_schema_migrations", Side::Base, TableClass::Truth),
    // The engine: `cgka_*`, OpenMLS values, the engine-to-app outbox and local forgets.
    // `cgka_convergence_policies` and `cgka_features` are empty: no shipped version filled them, no code reads them.
    ("cgka_account_device_history_keys", Side::Protocol, TableClass::Truth),
    ("cgka_account_device_signers", Side::Protocol, TableClass::Truth),
    ("cgka_changes_not_delivered", Side::Protocol, TableClass::Truth),
    ("cgka_commit_refusals", Side::Protocol, TableClass::Truth),
    ("cgka_committed_roster_members", Side::Protocol, TableClass::Truth),
    ("cgka_committed_roster_revision", Side::Protocol, TableClass::Truth),
    ("cgka_committed_rosters", Side::Protocol, TableClass::Truth),
    ("cgka_convergence_passes", Side::Protocol, TableClass::Truth),
    ("cgka_convergence_policies", Side::Protocol, TableClass::Truth),
    ("cgka_deferred_peel_generations", Side::Protocol, TableClass::Truth),
    ("cgka_device_group_welcome_expectations", Side::Protocol, TableClass::Truth),
    ("cgka_disband_candidates", Side::Protocol, TableClass::Truth),
    ("cgka_disband_requests", Side::Protocol, TableClass::Truth),
    ("cgka_disband_tombstones", Side::Protocol, TableClass::Truth),
    ("cgka_features", Side::Protocol, TableClass::Truth),
    ("cgka_group_evolutions", Side::Protocol, TableClass::Truth),
    ("cgka_group_local_mutations", Side::Protocol, TableClass::Truth),
    ("cgka_group_maintenance", Side::Protocol, TableClass::Truth),
    ("cgka_group_other_account_activity", Side::Protocol, TableClass::Truth),
    ("cgka_group_reinit_lineage", Side::Protocol, TableClass::Truth),
    ("cgka_group_rejoin", Side::Protocol, TableClass::Truth),
    ("cgka_group_snapshots", Side::Protocol, TableClass::Truth),
    ("cgka_group_state_checkpoints", Side::Protocol, TableClass::Truth),
    ("cgka_groups", Side::Protocol, TableClass::Truth),
    ("cgka_invitation_admissions", Side::Protocol, TableClass::Truth),
    ("invitation_decisions", Side::App, TableClass::LocalState),
    ("cgka_ingress_dedup", Side::Protocol, TableClass::Truth),
    ("cgka_key_package_lifecycle", Side::Protocol, TableClass::Truth),
    ("cgka_leave_requests", Side::Protocol, TableClass::Truth),
    ("cgka_maintenance_obligations", Side::Protocol, TableClass::Truth),
    ("cgka_maintenance_settings", Side::Protocol, TableClass::Truth),
    ("cgka_member_validation_cache", Side::Protocol, TableClass::Truth),
    ("cgka_messages", Side::Protocol, TableClass::Truth),
    ("cgka_openmls_write_epoch", Side::Protocol, TableClass::Truth),
    ("cgka_outbound_fanout", Side::Protocol, TableClass::Truth),
    ("cgka_outbound_fanout_pending_welcomes", Side::Protocol, TableClass::Truth),
    ("cgka_outbound_ratchet_tree_blobs", Side::Protocol, TableClass::Truth),
    ("cgka_own_commit_intents", Side::Protocol, TableClass::Truth),
    ("cgka_pending_ref_watermark", Side::Protocol, TableClass::Truth),
    ("cgka_private_key_packages", Side::Protocol, TableClass::Truth),
    ("cgka_processed_transport_ids", Side::Protocol, TableClass::Truth),
    ("cgka_queued_outbound", Side::Protocol, TableClass::Truth),
    ("cgka_ratchet_tree_invite_custody", Side::Protocol, TableClass::Truth),
    ("cgka_released_transport_receipts", Side::Protocol, TableClass::Truth),
    ("cgka_roster_tag_keys", Side::Protocol, TableClass::Truth),
    ("cgka_sibling_adds", Side::Protocol, TableClass::Truth),
    ("cgka_sibling_recovery_grants", Side::Protocol, TableClass::Truth),
    ("cgka_transport_fanout", Side::Protocol, TableClass::Truth),
    ("cgka_transport_group_routes", Side::Protocol, TableClass::Truth),
    ("cgka_welcome_delivery_ledger", Side::Protocol, TableClass::Truth),
    ("cgka_welcomes", Side::Protocol, TableClass::Truth),
    ("locally_forgotten_groups", Side::Protocol, TableClass::Truth),
    ("openmls_values", Side::Protocol, TableClass::Truth),
    ("pending_application_authority", Side::Protocol, TableClass::Truth),
    ("pending_application_events", Side::Protocol, TableClass::Truth),
    // Everything else, including the transport-specific tables.
    ("account_attachment_history_version", Side::App, TableClass::Ledger),
    ("account_compromise_warning_baseline", Side::App, TableClass::LocalState),
    ("account_compromise_warning_items", Side::App, TableClass::LocalState),
    ("account_delivery_loss_evidence", Side::App, TableClass::Ledger),
    ("account_delivery_loss_evidence_routes", Side::App, TableClass::Ledger),
    ("account_delivery_spill", Side::App, TableClass::Ledger),
    ("account_group_app_components", Side::App, TableClass::Ledger),
    ("account_groups", Side::App, TableClass::LocalState),
    ("account_import_markers", Side::App, TableClass::Ledger),
    ("account_recovery_budget", Side::App, TableClass::Ledger),
    ("account_recovery_conversion_loss", Side::App, TableClass::Ledger),
    ("account_recovery_copies", Side::App, TableClass::Ledger),
    ("account_recovery_copy_routes", Side::App, TableClass::Ledger),
    ("account_recovery_copy_units", Side::App, TableClass::Ledger),
    ("account_recovery_coverage", Side::App, TableClass::Ledger),
    ("account_recovery_coverage_goals", Side::App, TableClass::Ledger),
    ("account_recovery_coverage_released", Side::App, TableClass::Ledger),
    ("account_recovery_coverage_remainders", Side::App, TableClass::Ledger),
    ("account_recovery_coverage_uncover_state", Side::App, TableClass::Ledger),
    ("account_recovery_coverage_uncovers", Side::App, TableClass::Ledger),
    ("account_recovery_epoch_gaps", Side::App, TableClass::Ledger),
    ("account_recovery_park_revision", Side::App, TableClass::Ledger),
    ("account_recovery_relays", Side::App, TableClass::Ledger),
    ("account_recovery_route_budget", Side::App, TableClass::Ledger),
    ("account_recovery_route_pacing", Side::App, TableClass::Ledger),
    ("account_recovery_staged", Side::App, TableClass::Ledger),
    ("account_recovery_unit_fences", Side::App, TableClass::Ledger),
    ("account_recovery_unit_spans", Side::App, TableClass::Ledger),
    ("account_recovery_units", Side::App, TableClass::Ledger),
    ("account_sign_in_baseline", Side::App, TableClass::LocalState),
    ("account_sign_in_baseline_slots", Side::App, TableClass::LocalState),
    ("account_sign_in_removals", Side::App, TableClass::LocalState),
    ("account_sign_ins", Side::App, TableClass::LocalState),
    ("account_state", Side::App, TableClass::Ledger),
    ("agent_item_expired_targets", Side::App, TableClass::Ledger),
    ("app_chat_list_write_epoch", Side::App, TableClass::LocalState),
    ("app_emoji_set_entries", Side::App, TableClass::Ledger),
    ("app_emoji_sets", Side::App, TableClass::Ledger),
    ("app_event_imports", Side::App, TableClass::Ledger),
    ("app_events", Side::App, TableClass::Ledger),
    ("app_group_reinit_continuity", Side::App, TableClass::Ledger),
    ("app_group_reinit_detached", Side::App, TableClass::LocalState),
    ("app_installed_emoji", Side::App, TableClass::LocalState),
    ("app_installed_emoji_sets", Side::App, TableClass::LocalState),
    ("app_installed_sticker_packs", Side::App, TableClass::LocalState),
    ("app_invite_plan_members", Side::App, TableClass::Ledger),
    ("app_invite_plans", Side::App, TableClass::Ledger),
    ("app_pending_welcome_delivery", Side::App, TableClass::Ledger),
    ("app_prepared_group_image_upload", Side::App, TableClass::Ledger),
    ("app_sticker_assets", Side::App, TableClass::Ledger),
    ("app_sticker_install_operations", Side::App, TableClass::LocalState),
    ("app_sticker_install_state", Side::App, TableClass::LocalState),
    ("app_sticker_outbox_events", Side::App, TableClass::Ledger),
    ("app_sticker_packs", Side::App, TableClass::Ledger),
    ("app_stickers", Side::App, TableClass::Ledger),
    ("approved_avatar_owners", Side::App, TableClass::LocalState),
    ("attachment_acquisition", Side::App, TableClass::Ledger),
    ("attachment_body_removal_meta", Side::App, TableClass::Ledger),
    ("attachment_body_removals", Side::App, TableClass::Ledger),
    // The body identity that `retained_attachment_files` and
    // `outgoing_attachment_upload_files` reference; its rows repeat their nonces.
    ("attachment_chunk_bodies", Side::App, TableClass::Ledger),
    ("attachment_download_policy", Side::App, TableClass::LocalState),
    // Derived from `message_timeline` by three triggers.
    ("attachment_history", Side::App, TableClass::Ledger),
    ("attachment_history_versions", Side::App, TableClass::Ledger),
    ("attachment_keep_media", Side::App, TableClass::LocalState),
    ("attachment_partial", Side::App, TableClass::Ledger),
    ("attachment_removal_suppression", Side::App, TableClass::LocalState),
    // The bytes of `retained_attachment_bytes`, `retained_attachment_files`,
    // `outgoing_attachment_uploads`, `outgoing_attachment_upload_bodies` and
    // `outgoing_attachment_upload_files`, summed by triggers.
    ("attachment_retention_usage", Side::App, TableClass::Ledger),
    // Derived from the view `attachment_worker_eligible`, except its generation.
    ("attachment_worker_demand", Side::App, TableClass::Ledger),
    ("automatic_fetch_policy", Side::App, TableClass::LocalState),
    ("avatar_access", Side::App, TableClass::Ledger),
    ("avatar_acquisition", Side::App, TableClass::Ledger),
    ("avatar_acquisition_bootstrap", Side::App, TableClass::Ledger),
    ("avatar_assets", Side::App, TableClass::Ledger),
    ("avatar_cache_meta", Side::App, TableClass::Ledger),
    ("avatar_file_refs", Side::App, TableClass::Ledger),
    ("avatar_identity_demand", Side::App, TableClass::Ledger),
    ("backup_condemned_blobs", Side::App, TableClass::Ledger),
    ("backup_recovery_key", Side::App, TableClass::LocalState),
    ("backup_restore_catalog", Side::App, TableClass::Ledger),
    ("backup_restore_catalog_chats", Side::App, TableClass::Ledger),
    ("backup_run_blobs", Side::App, TableClass::Ledger),
    ("backup_runs", Side::App, TableClass::Ledger),
    ("backup_schedule", Side::App, TableClass::Ledger),
    ("blocked_notification_suppressions", Side::App, TableClass::LocalState),
    // Derived from `account_groups` and `user_blocks` by five triggers.
    ("blocked_pending_invites", Side::App, TableClass::Ledger),
    ("blocked_welcome_dismissals", Side::App, TableClass::LocalState),
    // The latest pruned activity and the accepted-activity high water of each
    // chat: what the chat list's order keeps after its history is gone.
    ("chat_activity_anchors", Side::App, TableClass::Ledger),
    ("chat_list_navigation_meta", Side::App, TableClass::Cache),
    // Derived from `account_groups`, `message_timeline`,
    // `conversation_read_state`, `chat_activity_anchors` and `chat_pin_positions`,
    // except its presentation columns (`presentation_json`, its revisions and
    // epoch, `search_text`): the runtime fills those from the shared directory.
    ("chat_list_rows", Side::App, TableClass::Ledger),
    ("chat_list_unread_dirty_messages", Side::App, TableClass::Cache),
    ("chat_list_unread_messages", Side::App, TableClass::Cache),
    ("chat_list_unread_ready_groups", Side::App, TableClass::Cache),
    ("chat_notification_modes", Side::App, TableClass::LocalState),
    ("chat_notification_settings", Side::App, TableClass::LocalState),
    ("chat_pin_positions", Side::App, TableClass::LocalState),
    ("chat_presentation_checkpoint", Side::App, TableClass::Ledger),
    // Derived from `chat_list_rows.presentation_json`.
    ("chat_presentation_dependencies", Side::App, TableClass::Ledger),
    ("chat_presentation_members", Side::App, TableClass::Ledger),
    ("chat_presentation_meta", Side::App, TableClass::Ledger),
    // Derived: the `account_groups` rows with no `chat_list_rows` row.
    ("chat_presentation_row_work", Side::App, TableClass::Ledger),
    ("content_expired_targets", Side::App, TableClass::Ledger),
    ("content_pruned_controls", Side::App, TableClass::Ledger),
    ("content_removal_legacy_holds", Side::App, TableClass::Ledger),
    ("content_removal_validation", Side::App, TableClass::Ledger),
    ("content_report_backfill", Side::App, TableClass::Ledger),
    // Derived from `app_events` and `message_modifier_edges`; `reports::refresh`
    // rebuilds one target at a time.
    ("content_reports", Side::App, TableClass::Ledger),
    ("conversation_read_state", Side::App, TableClass::LocalState),
    ("sibling_welcome_resends", Side::App, TableClass::Ledger),
    ("device_activity", Side::App, TableClass::Ledger),
    ("device_group_joins", Side::App, TableClass::Ledger),
    ("device_group_moves", Side::App, TableClass::Ledger),
    ("device_group_messages", Side::App, TableClass::Ledger),
    ("device_groups", Side::App, TableClass::LocalState),
    ("device_heartbeat_sent", Side::App, TableClass::Ledger),
    ("device_inactivity_clock", Side::App, TableClass::Ledger),
    ("device_links", Side::App, TableClass::LocalState),
    ("device_removals", Side::App, TableClass::LocalState),
    ("device_renames", Side::App, TableClass::LocalState),
    // Derived from the engine's roster, which no app table holds.
    ("direct_conversation_members", Side::App, TableClass::Ledger),
    // Derived from the epoch, kind and tags of `app_events`, one event at a time.
    ("encrypted_media_epoch_secret_references", Side::App, TableClass::Ledger),
    ("encrypted_media_epoch_secret_retirement_watermarks", Side::App, TableClass::Ledger),
    ("encrypted_media_epoch_secrets", Side::App, TableClass::Ledger),
    ("expired_ratchet_tree_invites", Side::App, TableClass::Ledger),
    // Each slot's baseline peer leaf, for telling a lost `0x8011` from one never carried.
    ("group_leaf_pq_keys", Side::App, TableClass::Ledger),
    // Groups scanned at least once, so an empty scan still sets the baseline.
    ("group_pq_key_scans", Side::App, TableClass::Ledger),
    ("group_push_gossip_state", Side::App, TableClass::Ledger),
    ("group_push_repair_asks", Side::App, TableClass::Ledger),
    ("group_push_repair_replies", Side::App, TableClass::Ledger),
    ("group_push_token_tombstones", Side::App, TableClass::Ledger),
    ("group_push_token_tombstones_v2", Side::App, TableClass::Ledger),
    ("group_push_tokens", Side::App, TableClass::Ledger),
    ("group_push_tokens_v2", Side::App, TableClass::Ledger),
    ("held_ratchet_tree_welcomes", Side::App, TableClass::Ledger),
    ("history_deliveries_owed", Side::App, TableClass::Ledger),
    ("history_deliveries_parked", Side::App, TableClass::Ledger),
    ("history_delivery_sends", Side::App, TableClass::Ledger),
    ("imported_media_file_keys", Side::App, TableClass::Ledger),
    ("kept_recipient_receipts", Side::App, TableClass::Ledger),
    ("link_chat_reports", Side::App, TableClass::Ledger),
    ("link_chat_report_pages", Side::App, TableClass::Ledger),
    ("local_group_deletion_frontiers", Side::App, TableClass::LocalState),
    ("local_message_submissions", Side::App, TableClass::Ledger),
    ("media_file_refs", Side::App, TableClass::Ledger),
    ("media_files", Side::App, TableClass::Ledger),
    ("message_draft_attachments", Side::App, TableClass::LocalState),
    ("message_draft_revision_clock", Side::App, TableClass::LocalState),
    ("message_draft_revisions", Side::App, TableClass::LocalState),
    ("message_draft_submissions", Side::App, TableClass::LocalState),
    ("message_drafts", Side::App, TableClass::LocalState),
    // Derived from the `e` tags of `app_events`, one event at a time; no rebuild
    // derives it yet. It holds the only copy of tags that no longer decode.
    ("message_modifier_edges", Side::App, TableClass::Ledger),
    // The `timeline` cache in `app::caches` maintains it from `app_events`
    // (schema-only trigger/index bumps may upgrade in place). That cache's doc
    // names the gaps to settle before any future bump that drops and rebuilds
    // every group.
    ("message_timeline", Side::App, TableClass::Cache),
    ("moderation_report_outbox", Side::App, TableClass::Ledger),
    ("notification_settings", Side::App, TableClass::LocalState),
    ("outgoing_attachment_recovery_cursor", Side::App, TableClass::Ledger),
    ("outgoing_attachment_upload_bodies", Side::App, TableClass::Ledger),
    ("outgoing_attachment_upload_files", Side::App, TableClass::Ledger),
    // Derived from the tags of `app_events` and `outgoing_attachment_uploads`,
    // one event at a time.
    ("outgoing_attachment_upload_owners", Side::App, TableClass::Ledger),
    ("outgoing_attachment_uploads", Side::App, TableClass::Ledger),
    ("peer_pq_key_alerts", Side::App, TableClass::Ledger),
    // The key the user trusts for each peer account.
    ("peer_pq_key_pins", Side::App, TableClass::LocalState),
    ("pending_push_registration_removals", Side::App, TableClass::Ledger),
    ("pending_push_registration_shares", Side::App, TableClass::Ledger),
    ("private_key_package_deferred_requests", Side::App, TableClass::Ledger),
    ("private_key_package_hand_off_events", Side::App, TableClass::Ledger),
    ("private_key_package_requests", Side::App, TableClass::Ledger),
    ("private_key_packages_received", Side::App, TableClass::Ledger),
    ("push_registration", Side::App, TableClass::Ledger),
    ("push_server_kem_configs", Side::App, TableClass::LocalState),
    ("ratchet_tree_blobs", Side::App, TableClass::Ledger),
    ("retained_attachment_bytes", Side::App, TableClass::Ledger),
    ("retained_attachment_chunks", Side::App, TableClass::Ledger),
    ("retained_attachment_files", Side::App, TableClass::Ledger),
    ("secure_delete_checkpoint_intents", Side::App, TableClass::Ledger),
    ("seen_events", Side::App, TableClass::Ledger),
    ("sibling_recovery_auto_state", Side::App, TableClass::Ledger),
    ("sibling_recovery_coordinator_state", Side::App, TableClass::Ledger),
    ("sibling_recovery_episodes", Side::App, TableClass::Ledger),
    ("sibling_recovery_group_commits", Side::App, TableClass::Ledger),
    ("sibling_recovery_welcomes_stashed", Side::App, TableClass::Ledger),
    ("sibling_welcomes_received", Side::App, TableClass::Ledger),
    ("small_state_broadcast_devices", Side::App, TableClass::LocalState),
    ("small_state_items", Side::App, TableClass::LocalState),
    ("small_state_sync", Side::App, TableClass::LocalState),
    ("transport_reconciliation_items", Side::App, TableClass::Ledger),
    ("transport_reconciliation_route_state", Side::App, TableClass::Ledger),
    ("transport_reconciliation_scheduler", Side::App, TableClass::Ledger),
    ("trusted_fetch_senders", Side::App, TableClass::LocalState),
    ("user_block_list", Side::App, TableClass::LocalState),
    ("user_block_publication", Side::App, TableClass::LocalState),
    // Derived from `user_block_list`, except `created_at_ms`.
    ("user_blocks", Side::App, TableClass::LocalState),
];

pub(crate) fn owner(table: &str) -> Option<Side> {
    TABLE_OWNERS
        .iter()
        .find(|(name, ..)| *name == table)
        .map(|(_, side, _)| *side)
}

/// When a group's rows leave a table: a chat can be deleted
/// (`delete_local_group_data`), and a group forgotten (`forget_group_local_data`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GroupDelete {
    /// With the chat, so with every delete and every forget.
    WithChat,
    /// With the engine's copy of the group: when the chat of a group that has
    /// ended is deleted, and with every forget. Otherwise the delete of a chat
    /// leaves the group joined.
    WithGroup,
    /// Only when the group is forgotten.
    OnForget,
    /// With neither, for this reason.
    Never(&'static str),
}

/// When each table that holds a group's rows loses them. A table that refers to a
/// listed one by foreign key follows it and needs no entry.
///
/// Forgetting the active trusted device group also restarts the account's device
/// sync: `cross::wipe::retire_device_sync_preparations` then empties tables of that
/// sync for every group, whatever they say here.
///
/// `cross::group_delete_tests` fails for a table without an answer and for an
/// answer that `cross::wipe` does not give. It knows the tables by their foreign
/// keys and by the names of their columns, so add one that names a group in
/// another way by hand.
#[rustfmt::skip]
pub(crate) const GROUP_DELETES: &[(&str, GroupDelete)] = &[
    ("account_groups", GroupDelete::WithChat),
    ("agent_item_expired_targets", GroupDelete::WithChat),
    ("app_events", GroupDelete::WithChat),
    ("app_group_reinit_continuity", GroupDelete::WithChat),
    ("attachment_history", GroupDelete::WithChat),
    ("attachment_history_versions", GroupDelete::WithChat),
    ("blocked_notification_suppressions", GroupDelete::WithChat),
    ("blocked_pending_invites", GroupDelete::WithChat),
    ("content_expired_targets", GroupDelete::WithChat),
    ("content_pruned_controls", GroupDelete::WithChat),
    ("encrypted_media_epoch_secrets", GroupDelete::WithChat),
    ("group_leaf_pq_keys", GroupDelete::WithChat),
    ("group_pq_key_scans", GroupDelete::WithChat),
    ("group_push_token_tombstones", GroupDelete::WithChat),
    ("group_push_token_tombstones_v2", GroupDelete::WithChat),
    ("group_push_tokens", GroupDelete::WithChat),
    ("group_push_tokens_v2", GroupDelete::WithChat),
    ("message_timeline", GroupDelete::WithChat),
    ("peer_pq_key_alerts", GroupDelete::WithChat),
    ("pending_application_events", GroupDelete::WithChat),
    // These name no group: triggers delete what the last chat used.
    ("attachment_chunk_bodies", GroupDelete::WithChat),
    ("avatar_assets", GroupDelete::WithChat),
    ("media_files", GroupDelete::WithChat),

    ("account_delivery_loss_evidence_routes", GroupDelete::WithGroup),
    ("account_recovery_copies", GroupDelete::WithGroup),
    ("account_recovery_copy_routes", GroupDelete::WithGroup),
    ("account_recovery_copy_units", GroupDelete::WithGroup),
    ("account_recovery_coverage", GroupDelete::WithGroup),
    ("account_recovery_coverage_goals", GroupDelete::WithGroup),
    ("account_recovery_coverage_released", GroupDelete::WithGroup),
    ("account_recovery_coverage_remainders", GroupDelete::WithGroup),
    ("account_recovery_coverage_uncovers", GroupDelete::WithGroup),
    ("account_recovery_epoch_gaps", GroupDelete::WithGroup),
    ("account_recovery_route_budget", GroupDelete::WithGroup),
    ("account_recovery_route_pacing", GroupDelete::WithGroup),
    ("account_recovery_staged", GroupDelete::WithGroup),
    ("account_recovery_unit_fences", GroupDelete::WithGroup),
    ("account_recovery_unit_spans", GroupDelete::WithGroup),
    ("account_recovery_units", GroupDelete::WithGroup),
    ("app_invite_plans", GroupDelete::WithGroup),
    ("cgka_groups", GroupDelete::WithGroup),
    ("cgka_ratchet_tree_invite_custody", GroupDelete::WithGroup),
    // Written by the delete of a chat whose group stays joined.
    ("local_group_deletion_frontiers", GroupDelete::WithGroup),
    ("sibling_recovery_auto_state", GroupDelete::WithGroup),
    ("sibling_recovery_coordinator_state", GroupDelete::WithGroup),
    ("sibling_recovery_episodes", GroupDelete::WithGroup),
    ("sibling_recovery_group_commits", GroupDelete::WithGroup),
    ("sibling_recovery_welcomes_stashed", GroupDelete::WithGroup),
    ("sibling_welcome_resends", GroupDelete::WithGroup),
    ("transport_reconciliation_items", GroupDelete::WithGroup),
    ("transport_reconciliation_route_state", GroupDelete::WithGroup),
    ("transport_reconciliation_scheduler", GroupDelete::WithGroup),

    ("app_group_reinit_detached", GroupDelete::OnForget),
    ("app_pending_welcome_delivery", GroupDelete::OnForget),
    ("app_prepared_group_image_upload", GroupDelete::OnForget),
    // Goes for every group at once.
    ("attachment_body_removals", GroupDelete::OnForget),
    ("cgka_disband_tombstones", GroupDelete::OnForget),
    // The edge to the group's successor. The one from its predecessor stays.
    ("cgka_group_reinit_lineage", GroupDelete::OnForget),
    // The offers to re-initialize the group; their records name it.
    ("cgka_private_key_packages", GroupDelete::OnForget),
    ("cgka_welcomes", GroupDelete::OnForget),
    ("device_group_joins", GroupDelete::OnForget),
    ("device_group_messages", GroupDelete::OnForget),
    ("device_groups", GroupDelete::OnForget),
    ("device_links", GroupDelete::OnForget),
    ("device_removals", GroupDelete::OnForget),
    ("history_deliveries_owed", GroupDelete::OnForget),
    ("history_deliveries_parked", GroupDelete::OnForget),
    ("history_delivery_sends", GroupDelete::OnForget),
    ("invitation_decisions", GroupDelete::OnForget),
    ("openmls_values", GroupDelete::OnForget),
    ("pending_application_authority", GroupDelete::OnForget),
    ("pending_push_registration_removals", GroupDelete::OnForget),
    ("private_key_package_deferred_requests", GroupDelete::OnForget),
    ("private_key_package_hand_off_events", GroupDelete::OnForget),
    ("small_state_items", GroupDelete::OnForget),

    ("account_compromise_warning_baseline", GroupDelete::Never("the account has one, and the next baseline replaces it")),
    ("account_delivery_spill", GroupDelete::Never("a delivery that nobody has read yet, for any group")),
    ("backup_restore_catalog_chats", GroupDelete::Never("what a backup holds, whether this device has the chat or not")),
    ("cgka_device_group_welcome_expectations", GroupDelete::Never("a device group that is still to be joined")),
    ("cgka_outbound_ratchet_tree_blobs", GroupDelete::Never("condemned, until the copy on the server is deleted")),
    ("chat_presentation_checkpoint", GroupDelete::Never("the account has one scan position")),
    ("device_group_moves", GroupDelete::Never("the account's record of its moves between device groups")),
    ("device_heartbeat_sent", GroupDelete::Never("the account has one, and the next heartbeat replaces it")),
    ("encrypted_media_epoch_secret_retirement_watermarks", GroupDelete::Never("keeps deleted media keys from being derived again")),
    ("held_ratchet_tree_welcomes", GroupDelete::Never("a Welcome that waits for its ratchet tree, so its group is unverified")),
    ("link_chat_report_pages", GroupDelete::Never("expires by itself")),
    ("link_chat_reports", GroupDelete::Never("expires by itself")),
    ("locally_forgotten_groups", GroupDelete::Never("the mark that a forget leaves")),
    ("outgoing_attachment_recovery_cursor", GroupDelete::Never("the account has one scan position")),
    ("secure_delete_checkpoint_intents", GroupDelete::Never("a delete's own note, until its pages are overwritten")),
    ("sibling_welcomes_received", GroupDelete::Never("a Welcome that waits for this copy of the chat to go")),
];
