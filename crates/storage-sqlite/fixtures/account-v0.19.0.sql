PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE cgka_schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at_unix_seconds INTEGER NOT NULL
);
INSERT INTO cgka_schema_migrations VALUES(1,'0001_initial_schema',1796296923);
INSERT INTO cgka_schema_migrations VALUES(2,'0002_account_device_signers',1796296923);
INSERT INTO cgka_schema_migrations VALUES(3,'0003_group_foreign_keys',1796296923);
INSERT INTO cgka_schema_migrations VALUES(4,'0004_app_timeline',1796296923);
INSERT INTO cgka_schema_migrations VALUES(5,'0005_account_projection',1796296923);
INSERT INTO cgka_schema_migrations VALUES(6,'0006_chat_list_projection',1796296923);
INSERT INTO cgka_schema_migrations VALUES(7,'0007_timeline_projection_indexes',1796296923);
INSERT INTO cgka_schema_migrations VALUES(8,'0008_timeline_invalidation_status',1796296923);
INSERT INTO cgka_schema_migrations VALUES(9,'0009_app_event_source_epoch',1796296923);
INSERT INTO cgka_schema_migrations VALUES(10,'0010_encrypted_media_epoch_secrets',1796296923);
INSERT INTO cgka_schema_migrations VALUES(11,'0011_chat_list_avatar_url',1796296923);
INSERT INTO cgka_schema_migrations VALUES(12,'0012_app_event_origin_commit',1796296923);
INSERT INTO cgka_schema_migrations VALUES(13,'0013_app_event_kind_order_index',1796296923);
INSERT INTO cgka_schema_migrations VALUES(14,'0014_message_timeline_reply_lookup_index',1796296923);
INSERT INTO cgka_schema_migrations VALUES(15,'0015_member_validation_cache',1796296923);
INSERT INTO cgka_schema_migrations VALUES(16,'0016_leave_requests',1796296923);
INSERT INTO cgka_schema_migrations VALUES(17,'0017_notification_settings_default_on',1796296923);
INSERT INTO cgka_schema_migrations VALUES(18,'0018_account_group_self_membership',1796296923);
INSERT INTO cgka_schema_migrations VALUES(19,'0019_chat_list_unread_mention_count',1796296923);
INSERT INTO cgka_schema_migrations VALUES(20,'0020_message_modifier_edges',1796296923);
INSERT INTO cgka_schema_migrations VALUES(21,'0021_push_token_owner_signatures',1796296923);
INSERT INTO cgka_schema_migrations VALUES(22,'0022_chat_list_self_membership',1796296923);
INSERT INTO cgka_schema_migrations VALUES(23,'0023_chat_list_projection_version',1796296923);
INSERT INTO cgka_schema_migrations VALUES(24,'0024_pending_welcome_delivery',1796296923);
INSERT INTO cgka_schema_migrations VALUES(25,'0025_chat_notification_settings',1796296923);
INSERT INTO cgka_schema_migrations VALUES(26,'0026_message_drafts',1796296923);
INSERT INTO cgka_schema_migrations VALUES(27,'0027_app_event_moderation_grant',1796296923);
INSERT INTO cgka_schema_migrations VALUES(28,'0028_ingress_dedup',1796296923);
INSERT INTO cgka_schema_migrations VALUES(29,'0029_app_event_retention_decision',1796296923);
INSERT INTO cgka_schema_migrations VALUES(30,'0030_prior_nostr_routes',1796296923);
INSERT INTO cgka_schema_migrations VALUES(31,'0031_outbound_fanout',1796296923);
INSERT INTO cgka_schema_migrations VALUES(32,'0032_encrypted_media_secret_references',1796296923);
INSERT INTO cgka_schema_migrations VALUES(33,'0033_push_registration_gossip_outbox',1796296923);
INSERT INTO cgka_schema_migrations VALUES(34,'0034_maintenance_publication',1796296923);
INSERT INTO cgka_schema_migrations VALUES(35,'0035_durable_convergence_passes',1796296923);
INSERT INTO cgka_schema_migrations VALUES(36,'0036_agent_stream_publisher_sequences',1796296923);
INSERT INTO cgka_schema_migrations VALUES(37,'0037_chat_list_semantic_timestamps',1796296923);
INSERT INTO cgka_schema_migrations VALUES(38,'0038_chat_list_interaction_state',1796296923);
INSERT INTO cgka_schema_migrations VALUES(39,'0039_chat_pin_positions',1796296923);
INSERT INTO cgka_schema_migrations VALUES(40,'0040_disband_requests',1796296923);
INSERT INTO cgka_schema_migrations VALUES(41,'0041_secure_delete_checkpoint_intents',1796296923);
INSERT INTO cgka_schema_migrations VALUES(42,'0042_group_state_checkpoints',1796296923);
INSERT INTO cgka_schema_migrations VALUES(43,'0043_transport_group_routes',1796296923);
INSERT INTO cgka_schema_migrations VALUES(44,'0044_local_group_deletion_frontiers',1796296923);
INSERT INTO cgka_schema_migrations VALUES(45,'0045_timeline_canonical_order',1796296923);
INSERT INTO cgka_schema_migrations VALUES(46,'0046_message_group_state_epoch_index',1796296923);
INSERT INTO cgka_schema_migrations VALUES(47,'0047_normalized_message_records',1796296923);
INSERT INTO cgka_schema_migrations VALUES(48,'0048_deferred_peel_generations',1796296923);
INSERT INTO cgka_schema_migrations VALUES(49,'0049_pending_invite_index',1796296923);
INSERT INTO cgka_schema_migrations VALUES(50,'0050_direct_conversation_members',1796296923);
INSERT INTO cgka_schema_migrations VALUES(51,'0051_prepared_group_image_uploads',1796296923);
INSERT INTO cgka_schema_migrations VALUES(52,'0052_epoch_backfill_intents',1796296923);
INSERT INTO cgka_schema_migrations VALUES(53,'0053_account_delivery_recovery',1796296923);
INSERT INTO cgka_schema_migrations VALUES(54,'0054_transport_reconciliation_items',1796296923);
INSERT INTO cgka_schema_migrations VALUES(55,'0055_epoch_stall_evidence',1796296923);
INSERT INTO cgka_schema_migrations VALUES(56,'0056_chat_list_accepted_activity_high_water',1796296923);
INSERT INTO cgka_schema_migrations VALUES(57,'0057_openmls_values_msgpack',1796296923);
INSERT INTO cgka_schema_migrations VALUES(58,'0058_processed_transport_ids',1796296923);
INSERT INTO cgka_schema_migrations VALUES(59,'0059_chat_list_unread_membership',1796296923);
INSERT INTO cgka_schema_migrations VALUES(60,'0060_released_transport_receipts',1796296923);
INSERT INTO cgka_schema_migrations VALUES(61,'0061_transport_reconciliation_replay_cursor',1796296923);
INSERT INTO cgka_schema_migrations VALUES(62,'0062_chat_list_preview_indexes',1796296923);
INSERT INTO cgka_schema_migrations VALUES(63,'0063_query_indexes',1796296923);
INSERT INTO cgka_schema_migrations VALUES(64,'0064_own_commit_intents',1796296923);
INSERT INTO cgka_schema_migrations VALUES(65,'0065_chat_presentation',1796296923);
INSERT INTO cgka_schema_migrations VALUES(66,'0066_chat_presentation_maintenance',1796296923);
INSERT INTO cgka_schema_migrations VALUES(67,'0067_invitation_recovery',1796296923);
INSERT INTO cgka_schema_migrations VALUES(68,'0068_media_epoch_index',1796296923);
INSERT INTO cgka_schema_migrations VALUES(69,'0069_chat_readiness_index',1796296923);
INSERT INTO cgka_schema_migrations VALUES(70,'0070_forgotten_groups',1796296923);
INSERT INTO cgka_schema_migrations VALUES(71,'0071_group_reset_cutoff',1796296923);
INSERT INTO cgka_schema_migrations VALUES(72,'0072_chat_list_pages',1796296923);
INSERT INTO cgka_schema_migrations VALUES(73,'0073_message_draft_revisions',1796296923);
INSERT INTO cgka_schema_migrations VALUES(74,'0074_chat_list_invite_attention',1796296923);
INSERT INTO cgka_schema_migrations VALUES(75,'0075_user_blocks',1796296923);
INSERT INTO cgka_schema_migrations VALUES(76,'0076_accepted_edits',1796296923);
INSERT INTO cgka_schema_migrations VALUES(77,'0077_avatar_cache',1796296923);
INSERT INTO cgka_schema_migrations VALUES(78,'0078_avatar_acquisition',1796296923);
INSERT INTO cgka_schema_migrations VALUES(79,'0079_content_reports',1796296923);
INSERT INTO cgka_schema_migrations VALUES(80,'0080_avatar_target_lookup',1796296923);
INSERT INTO cgka_schema_migrations VALUES(81,'0081_attachment_history',1796296923);
INSERT INTO cgka_schema_migrations VALUES(82,'0082_deletion_provenance',1796296923);
INSERT INTO cgka_schema_migrations VALUES(83,'0083_attachment_acquisition',1796296923);
INSERT INTO cgka_schema_migrations VALUES(84,'0084_attachment_worker_demand',1796296923);
INSERT INTO cgka_schema_migrations VALUES(85,'0085_attachment_partials',1796296923);
INSERT INTO cgka_schema_migrations VALUES(86,'0086_attachment_controls',1796296923);
INSERT INTO cgka_schema_migrations VALUES(87,'0087_attachment_automatic_history',1796296923);
INSERT INTO cgka_schema_migrations VALUES(88,'0088_draft_attachment_descriptors',1796296923);
INSERT INTO cgka_schema_migrations VALUES(89,'0089_local_submissions',1796296923);
INSERT INTO cgka_schema_migrations VALUES(90,'0090_poll_response_edges',1796296923);
INSERT INTO cgka_schema_migrations VALUES(91,'0091_account_local_identity',1796296923);
INSERT INTO cgka_schema_migrations VALUES(92,'0092_account_recovery_owner',1796296923);
INSERT INTO cgka_schema_migrations VALUES(93,'0093_recovery_route_snapshot',1796296923);
INSERT INTO cgka_schema_migrations VALUES(94,'0094_qualified_stall_observations',1796296923);
INSERT INTO cgka_schema_migrations VALUES(95,'0095_recovery_comparison',1796296923);
INSERT INTO cgka_schema_migrations VALUES(96,'0096_account_delivery_spill',1796296923);
INSERT INTO cgka_schema_migrations VALUES(97,'0097_loss_created_at_bound',1796296923);
INSERT INTO cgka_schema_migrations VALUES(98,'0098_recovery_history_notices',1796296923);
INSERT INTO cgka_schema_migrations VALUES(99,'0099_attachment_preparation_deferrals',1796296923);
INSERT INTO cgka_schema_migrations VALUES(100,'0100_attachment_explicit_priority',1796296923);
INSERT INTO cgka_schema_migrations VALUES(101,'0101_outgoing_attachment_uploads',1796296923);
INSERT INTO cgka_schema_migrations VALUES(102,'0102_attachment_emoji_role',1796296923);
INSERT INTO cgka_schema_migrations VALUES(103,'0103_outgoing_attachment_upload_bodies',1796296923);
INSERT INTO cgka_schema_migrations VALUES(104,'0104_file_attachment_retention',1796296923);
INSERT INTO cgka_schema_migrations VALUES(105,'0105_file_attachment_partials',1796296923);
INSERT INTO cgka_schema_migrations VALUES(106,'0106_retained_attachment_chunks',1796296923);
INSERT INTO cgka_schema_migrations VALUES(107,'0107_moderation_report_outbox',1796296923);
INSERT INTO cgka_schema_migrations VALUES(108,'0108_account_attachment_history',1796296923);
INSERT INTO cgka_schema_migrations VALUES(109,'0109_attachment_storage_block',1796296923);
INSERT INTO cgka_schema_migrations VALUES(110,'0110_media_files',1796296923);
INSERT INTO cgka_schema_migrations VALUES(111,'0111_message_openmls_content',1796296923);
INSERT INTO cgka_schema_migrations VALUES(112,'0112_wire_partials',1796296923);
INSERT INTO cgka_schema_migrations VALUES(113,'0113_staged_media',1796296923);
INSERT INTO cgka_schema_migrations VALUES(114,'0114_avatar_media_files',1796296923);
INSERT INTO cgka_schema_migrations VALUES(115,'0115_recovery_replay_admission',1796296923);
INSERT INTO cgka_schema_migrations VALUES(116,'0116_attachment_keep_media',1796296923);
INSERT INTO cgka_schema_migrations VALUES(117,'0117_push_token_reshare_repair',1796296923);
INSERT INTO cgka_schema_migrations VALUES(118,'0118_push_token_gossip_state',1796296923);
INSERT INTO cgka_schema_migrations VALUES(119,'0119_push_snapshot_owed',1796296923);
INSERT INTO cgka_schema_migrations VALUES(120,'0120_member_count_accounts',1796296923);
INSERT INTO cgka_schema_migrations VALUES(121,'0121_drop_member_capabilities',1796296923);
INSERT INTO cgka_schema_migrations VALUES(122,'0122_push_join_window',1796296924);
INSERT INTO cgka_schema_migrations VALUES(123,'0123_recovery_coverage_ledger',1796296924);
INSERT INTO cgka_schema_migrations VALUES(124,'0124_recovery_attempt_cap',1796296924);
INSERT INTO cgka_schema_migrations VALUES(125,'0125_device_groups',1796296924);
INSERT INTO cgka_schema_migrations VALUES(126,'0126_recovery_coverage_uncovers',1796296924);
INSERT INTO cgka_schema_migrations VALUES(127,'0127_recovery_units',1796296924);
INSERT INTO cgka_schema_migrations VALUES(128,'0128_loss_evidence_routes',1796296924);
INSERT INTO cgka_schema_migrations VALUES(129,'0129_device_group_welcome_expectations',1796296924);
INSERT INTO cgka_schema_migrations VALUES(130,'0130_recovery_coverage_remainders',1796296924);
INSERT INTO cgka_schema_migrations VALUES(131,'0131_account_sign_ins',1796296924);
INSERT INTO cgka_schema_migrations VALUES(132,'0132_loss_import_revision',1796296924);
INSERT INTO cgka_schema_migrations VALUES(133,'0133_device_links',1796296924);
INSERT INTO cgka_schema_migrations VALUES(134,'0134_recovery_recheck_revision',1796296924);
INSERT INTO cgka_schema_migrations VALUES(135,'0135_recovery_unit_fences',1796296924);
INSERT INTO cgka_schema_migrations VALUES(136,'0136_recovery_conversion',1796296924);
INSERT INTO cgka_schema_migrations VALUES(137,'0137_device_renames',1796296924);
INSERT INTO cgka_schema_migrations VALUES(138,'0138_account_device_history_keys',1796296924);
INSERT INTO cgka_schema_migrations VALUES(139,'0139_app_event_imports',1796296924);
INSERT INTO cgka_schema_migrations VALUES(140,'0140_private_key_packages',1796296924);
INSERT INTO cgka_schema_migrations VALUES(141,'0141_sonar_stickers',1796296924);
INSERT INTO cgka_schema_migrations VALUES(142,'0142_sticker_asset_history',1796296924);
INSERT INTO cgka_schema_migrations VALUES(143,'0143_device_activity',1796296924);
INSERT INTO cgka_schema_migrations VALUES(144,'0144_announced_key_packages',1796296924);
INSERT INTO cgka_schema_migrations VALUES(145,'0145_roster_tag_keys',1796296924);
INSERT INTO cgka_schema_migrations VALUES(146,'0146_device_removals',1796296924);
INSERT INTO cgka_schema_migrations VALUES(147,'0147_device_removed_membership',1796296924);
INSERT INTO cgka_schema_migrations VALUES(148,'0148_compromise_warning',1796296924);
INSERT INTO cgka_schema_migrations VALUES(149,'0149_history_deliveries',1796296924);
INSERT INTO cgka_schema_migrations VALUES(150,'0150_epoch_gap_retries',1796296924);
INSERT INTO cgka_schema_migrations VALUES(151,'0151_recovery_unit_saturated_second',1796296924);
INSERT INTO cgka_schema_migrations VALUES(152,'0152_reopened_epoch_gaps',1796296924);
INSERT INTO cgka_schema_migrations VALUES(153,'0153_recovery_copies',1796296924);
INSERT INTO cgka_schema_migrations VALUES(160,'0160_sibling_welcomes',1796296924);
INSERT INTO cgka_schema_migrations VALUES(161,'0161_small_state',1796296924);
INSERT INTO cgka_schema_migrations VALUES(162,'0162_imported_media_file_keys',1796296924);
INSERT INTO cgka_schema_migrations VALUES(163,'0163_backup_recovery_key',1796296924);
INSERT INTO cgka_schema_migrations VALUES(164,'0164_backup_ledger',1796296924);
INSERT INTO cgka_schema_migrations VALUES(165,'0165_drop_announced_key_packages',1796296924);
INSERT INTO cgka_schema_migrations VALUES(166,'0166_blossom_history_deliveries',1796296924);
INSERT INTO cgka_schema_migrations VALUES(167,'0167_reaction_attachment_sources',1796296924);
INSERT INTO cgka_schema_migrations VALUES(168,'0168_backup_restore',1796296924);
INSERT INTO cgka_schema_migrations VALUES(169,'0169_sibling_welcome_resends',1796296924);
INSERT INTO cgka_schema_migrations VALUES(170,'0170_invitation_decisions',1796296924);
INSERT INTO cgka_schema_migrations VALUES(171,'0171_device_edit_settings',1796296924);
INSERT INTO cgka_schema_migrations VALUES(172,'0172_group_rejoin',1796296924);
INSERT INTO cgka_schema_migrations VALUES(173,'0173_recipient_confirmed_sends',1796296924);
INSERT INTO cgka_schema_migrations VALUES(174,'0174_heartbeat_welcome_repair',1796296924);
INSERT INTO cgka_schema_migrations VALUES(175,'0175_pending_ref_watermark',1796296924);
INSERT INTO cgka_schema_migrations VALUES(176,'0176_device_group_moves',1796296924);
INSERT INTO cgka_schema_migrations VALUES(177,'0177_welcome_failure_size_class',1796296924);
INSERT INTO cgka_schema_migrations VALUES(178,'0178_emoji_sets',1796296924);
INSERT INTO cgka_schema_migrations VALUES(179,'0179_chat_list_kind',1796296924);
INSERT INTO cgka_schema_migrations VALUES(180,'0180_removal_validation',1796296924);
INSERT INTO cgka_schema_migrations VALUES(200,'0200_chat_list_search_text',1796296924);
INSERT INTO cgka_schema_migrations VALUES(201,'0201_device_inactivity_clock',1796296924);
INSERT INTO cgka_schema_migrations VALUES(202,'0202_sticker_pack_relays',1796296924);
INSERT INTO cgka_schema_migrations VALUES(203,'0203_prepared_group_member_outcomes',1796296924);
INSERT INTO cgka_schema_migrations VALUES(204,'0204_deleted_failed_sends',1796296924);
INSERT INTO cgka_schema_migrations VALUES(205,'0205_attachment_storage_readmitted',1796296924);
INSERT INTO cgka_schema_migrations VALUES(206,'0206_committed_rosters',1796296924);
INSERT INTO cgka_schema_migrations VALUES(207,'0207_commit_refusals',1796296924);
INSERT INTO cgka_schema_migrations VALUES(208,'0208_nip22_comments',1796296924);
INSERT INTO cgka_schema_migrations VALUES(209,'0209_file_backed_draft_attachments',1796296924);
INSERT INTO cgka_schema_migrations VALUES(210,'0210_changes_not_delivered',1796296924);
INSERT INTO cgka_schema_migrations VALUES(211,'0211_sign_in_removals',1796296924);
INSERT INTO cgka_schema_migrations VALUES(212,'0212_attachment_body_removals',1796296924);
INSERT INTO cgka_schema_migrations VALUES(213,'0213_epoch_gap_visit_window',1796296925);
INSERT INTO cgka_schema_migrations VALUES(214,'0214_link_chat_progress',1796296925);
INSERT INTO cgka_schema_migrations VALUES(215,'0215_released_receipt_stall_evidence',1796296925);
INSERT INTO cgka_schema_migrations VALUES(216,'0216_welcome_key_package_event_id',1796296925);
INSERT INTO cgka_schema_migrations VALUES(217,'0217_untyped_thread_messages',1796296925);
INSERT INTO cgka_schema_migrations VALUES(218,'0218_retired_agent_text_streams',1796296925);
CREATE TABLE cgka_database_origin (
    id INTEGER PRIMARY KEY CHECK (id = 1)
);
INSERT INTO cgka_database_origin VALUES(1);
CREATE TABLE cgka_groups (
    id BLOB PRIMARY KEY,
    epoch INTEGER NOT NULL,
    record BLOB NOT NULL
, sibling_resend_after_epoch INTEGER DEFAULT -1);
INSERT INTO cgka_groups VALUES(x'19191919191919191919191919191919',5,x'7b226964223a5b32352c32352c32352c32352c32352c32352c32352c32352c32352c32352c32352c32352c32352c32352c32352c32355d2c226e616d65223a2276302e31392e3020466978747572652043686174222c226465736372697074696f6e223a2253796e746865746963207265616c2d7772697465722076302e31392e3020657261206163636f756e74222c2265706f6368223a352c226d656d62657273223a5b7b226964223a5b31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31372c31375d2c2263726564656e7469616c223a5b39392c3131342c3130312c3130302c34352c39372c3130382c3130352c39392c3130312c34352c3131382c34382c34392c35375d7d2c7b226964223a5b33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33345d2c2263726564656e7469616c223a5b39392c3131342c3130312c3130302c34352c39382c3131312c39382c34352c3131382c34382c34392c35375d7d5d2c2272657175697265645f6361706162696c6974696573223a7b2270726f706f73616c73223a5b5d2c22657874656e73696f6e73223a5b5d2c226170705f636f6d706f6e656e7473223a7b22696473223a5b5d7d7d2c2270726f746f636f6c5f70726f66696c65223a2263757272656e74222c2272656d6f766564223a66616c73652c22756e7265636f76657261626c65223a66616c73652c226a6f696e5f65706f6368223a312c226c6f63616c5f636f70795f696e7374616c6c5f65706f6368223a317d',-1);
CREATE TABLE cgka_welcomes (
    message_id BLOB PRIMARY KEY,
    group_id BLOB NOT NULL,
    record BLOB NOT NULL
);
CREATE TABLE cgka_features (
    feature TEXT PRIMARY KEY,
    requirement BLOB NOT NULL
);
CREATE TABLE openmls_values (
    provider_version INTEGER NOT NULL,
    label BLOB NOT NULL,
    storage_key BLOB NOT NULL,
    group_key BLOB,
    value BLOB NOT NULL,
    PRIMARY KEY (provider_version, storage_key)
);
CREATE TABLE cgka_account_device_signers (
    marmot_identity BLOB PRIMARY KEY,
    record BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS "cgka_queued_outbound" (
    insert_order INTEGER PRIMARY KEY AUTOINCREMENT,
    id BLOB NOT NULL UNIQUE,
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    created_at_ms INTEGER NOT NULL,
    record BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS "cgka_convergence_policies" (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    policy BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS "cgka_group_snapshots" (
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    snapshot BLOB NOT NULL,
    PRIMARY KEY (group_id, name)
);
CREATE TABLE app_events (
    insert_order INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    source_message_id_hex TEXT,
    direction TEXT NOT NULL,
    sender TEXT NOT NULL,
    plaintext TEXT NOT NULL,
    kind INTEGER NOT NULL,
    tags_json TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    invalidated INTEGER NOT NULL DEFAULT 0,
    invalidation_reason TEXT, source_epoch INTEGER, origin_commit_id TEXT, moderation_grant INTEGER NOT NULL DEFAULT 0, retention_seconds INTEGER, retention_expires_at INTEGER, authority_state INTEGER NOT NULL DEFAULT 0, authority_context BLOB,
    UNIQUE (group_id_hex, message_id_hex)
);
INSERT INTO app_events VALUES(1,'19191919191919191919191919191919','b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9',NULL,'inbound','2222222222222222222222222222222222222222222222222222222222222222','root message in v0.19.0',9,'[["h","3939393939393939393939393939393939393939393939393939393939393939"]]',1770000050,1770000055,0,NULL,5,NULL,0,NULL,NULL,0,NULL);
INSERT INTO app_events VALUES(2,'19191919191919191919191919191919','c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9',NULL,'inbound','2222222222222222222222222222222222222222222222222222222222222222','typed nip22 comment in v0.19.0',1111,'[["h","3939393939393939393939393939393939393939393939393939393939393939"],["k","1"],["e","b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9"]]',1770000060,1770000065,0,NULL,5,NULL,0,NULL,NULL,0,NULL);
INSERT INTO app_events VALUES(3,'19191919191919191919191919191919','d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9',NULL,'inbound','2222222222222222222222222222222222222222222222222222222222222222','untyped e-only thread reply (0217)',1111,'[["h","3939393939393939393939393939393939393939393939393939393939393939"],["e","b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9"]]',1770000066,1770000067,0,NULL,5,NULL,0,NULL,NULL,0,NULL);
CREATE TABLE message_timeline (
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    source_message_id_hex TEXT,
    direction TEXT NOT NULL,
    sender TEXT NOT NULL,
    plaintext TEXT NOT NULL,
    kind INTEGER NOT NULL,
    tags_json TEXT NOT NULL,
    timeline_at INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    reply_to_message_id_hex TEXT,
    media_json TEXT,
    reactions_json TEXT NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0,
    deleted_by_message_id_hex TEXT, invalidation_status TEXT, source_epoch INTEGER, timeline_order_class INTEGER GENERATED ALWAYS AS (
    CASE
        WHEN source_epoch IS NOT NULL THEN 1
        WHEN source_message_id_hex IS NULL THEN 2
        ELSE 0
    END
) VIRTUAL, timeline_order_primary INTEGER GENERATED ALWAYS AS (
    CASE
        WHEN source_epoch IS NOT NULL THEN source_epoch
        ELSE timeline_at
    END
) VIRTUAL, timeline_order_phase INTEGER GENERATED ALWAYS AS (
    CASE
        WHEN kind = 1210
         AND source_message_id_hex IS NULL
         AND source_epoch IS NOT NULL THEN 0
        ELSE 1
    END
) VIRTUAL, timeline_order_at INTEGER GENERATED ALWAYS AS (
    CASE
        WHEN kind = 1210
         AND source_message_id_hex IS NULL
         AND source_epoch IS NOT NULL THEN 0
        ELSE timeline_at
    END
) VIRTUAL, edit_json TEXT, deletion_source TEXT NOT NULL DEFAULT 'unknown', recipient_confirmed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (group_id_hex, message_id_hex)
);
INSERT INTO message_timeline VALUES('19191919191919191919191919191919','b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9',NULL,'inbound','2222222222222222222222222222222222222222222222222222222222222222','root message in v0.19.0',9,'[["h","3939393939393939393939393939393939393939393939393939393939393939"]]',1770000050,1770000055,NULL,NULL,'{"by_emoji":{},"user_reactions":[]}',0,NULL,NULL,5,NULL,'unknown',0);
INSERT INTO message_timeline VALUES('19191919191919191919191919191919','c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9',NULL,'inbound','2222222222222222222222222222222222222222222222222222222222222222','typed nip22 comment in v0.19.0',1111,'[["h","3939393939393939393939393939393939393939393939393939393939393939"],["k","1"],["e","b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9"]]',1770000060,1770000065,'b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9',NULL,'{"by_emoji":{},"user_reactions":[]}',0,NULL,NULL,5,NULL,'unknown',0);
INSERT INTO message_timeline VALUES('19191919191919191919191919191919','d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9',NULL,'inbound','2222222222222222222222222222222222222222222222222222222222222222','untyped e-only thread reply (0217)',1111,'[["h","3939393939393939393939393939393939393939393939393939393939393939"],["e","b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9"]]',1770000066,1770000067,'b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9',NULL,'{"by_emoji":{},"user_reactions":[]}',0,NULL,NULL,5,NULL,'unknown',0);
CREATE TABLE account_state (
    label TEXT PRIMARY KEY NOT NULL,
    updated_at INTEGER NOT NULL,
    last_transport_timestamp INTEGER
, local_account_id_hex TEXT);
INSERT INTO account_state VALUES('v019-account',1796296925,1770000300,NULL);
CREATE TABLE seen_events (
    event_id TEXT PRIMARY KEY NOT NULL,
    seen_at INTEGER NOT NULL
);
INSERT INTO seen_events VALUES('a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9',1796296925);
CREATE TABLE account_groups (
    group_id_hex TEXT PRIMARY KEY NOT NULL,
    endpoint TEXT NOT NULL,
    profile_name TEXT NOT NULL DEFAULT '',
    profile_description TEXT NOT NULL DEFAULT '',
    image_hash_hex TEXT NOT NULL DEFAULT '',
    image_key_hex TEXT NOT NULL DEFAULT '',
    image_nonce_hex TEXT NOT NULL DEFAULT '',
    image_upload_key_hex TEXT NOT NULL DEFAULT '',
    image_media_type TEXT,
    admin_keys_hex TEXT NOT NULL DEFAULT '',
    archived INTEGER NOT NULL DEFAULT 0,
    pending_confirmation INTEGER NOT NULL DEFAULT 0,
    welcomer_account_id_hex TEXT,
    via_welcome_message_id_hex TEXT,
    updated_at INTEGER NOT NULL
, self_membership TEXT NOT NULL DEFAULT 'member', nostr_routing_last_epoch INTEGER NOT NULL DEFAULT 0, prior_nostr_routes_json TEXT NOT NULL DEFAULT '[]', conversation_created_at INTEGER NOT NULL DEFAULT 0, member_count INTEGER);
INSERT INTO account_groups VALUES('19191919191919191919191919191919','wss://relay.example','v0.19.0 Fixture Chat','Synthetic v0.19.0 era chat','','','','',NULL,'1111111111111111111111111111111111111111111111111111111111111111',0,0,NULL,NULL,1796296925,'member',5,'[]',1796296925,2);
CREATE TABLE account_group_app_components (
    group_id_hex TEXT NOT NULL,
    component_id INTEGER NOT NULL,
    component_name TEXT NOT NULL,
    component_data_hex TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (group_id_hex, component_id),
    FOREIGN KEY (group_id_hex) REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
);
CREATE TABLE push_registration (
    account_label TEXT PRIMARY KEY NOT NULL,
    account_id_hex TEXT NOT NULL,
    platform INTEGER NOT NULL,
    token_fingerprint TEXT NOT NULL,
    token_bytes BLOB NOT NULL,
    server_pubkey_hex TEXT NOT NULL,
    relay_hint TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    last_shared_at_ms INTEGER
);
CREATE TABLE account_import_markers (
    name TEXT PRIMARY KEY NOT NULL,
    completed_at_unix_seconds INTEGER NOT NULL
);
CREATE TABLE conversation_read_state (
    group_id_hex TEXT PRIMARY KEY NOT NULL,
    last_read_message_id_hex TEXT,
    last_read_timeline_at INTEGER,
    initialized_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL, manually_marked_unread INTEGER NOT NULL DEFAULT 0, last_read_order_class INTEGER, last_read_order_primary INTEGER, last_read_order_phase INTEGER, last_read_order_at INTEGER,
    FOREIGN KEY (group_id_hex) REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
);
CREATE TABLE chat_list_rows (
    group_id_hex TEXT PRIMARY KEY NOT NULL,
    archived INTEGER NOT NULL DEFAULT 0,
    pending_confirmation INTEGER NOT NULL DEFAULT 0,
    title TEXT NOT NULL DEFAULT '',
    group_name TEXT NOT NULL DEFAULT '',
    avatar_image_hash_hex TEXT NOT NULL DEFAULT '',
    avatar_image_key_hex TEXT NOT NULL DEFAULT '',
    avatar_image_nonce_hex TEXT NOT NULL DEFAULT '',
    avatar_image_upload_key_hex TEXT NOT NULL DEFAULT '',
    avatar_media_type TEXT,
    last_message_id_hex TEXT,
    last_message_sender TEXT,
    last_message_preview TEXT,
    last_message_kind INTEGER,
    last_message_timeline_at INTEGER,
    last_message_deleted INTEGER NOT NULL DEFAULT 0,
    unread_count INTEGER NOT NULL DEFAULT 0,
    first_unread_message_id_hex TEXT,
    last_read_message_id_hex TEXT,
    last_read_timeline_at INTEGER,
    updated_at INTEGER NOT NULL, avatar_url TEXT, unread_mention_count INTEGER NOT NULL DEFAULT 0, self_membership TEXT NOT NULL DEFAULT 'member', conversation_created_at INTEGER NOT NULL DEFAULT 0, activity_sort_at INTEGER NOT NULL DEFAULT 0, retained_activity_sort_at INTEGER NOT NULL DEFAULT 0, manually_marked_unread INTEGER NOT NULL DEFAULT 0, last_message_media_json TEXT, last_message_delivery_state TEXT NOT NULL DEFAULT 'not_applicable', accepted_activity_insert_order INTEGER NOT NULL DEFAULT 0, presentation_json BLOB, presentation_row_epoch BLOB NOT NULL DEFAULT X'', presentation_source_revision INTEGER NOT NULL DEFAULT 0
    CHECK(typeof(presentation_source_revision) = 'integer' AND presentation_source_revision >= 0), presentation_applied_source_revision INTEGER NOT NULL DEFAULT -1
    CHECK(typeof(presentation_applied_source_revision) = 'integer' AND presentation_applied_source_revision >= -1), list_scope INTEGER NOT NULL DEFAULT 0, list_unread INTEGER NOT NULL DEFAULT 0, list_pin_ordinal INTEGER NOT NULL DEFAULT -1, list_pin_position INTEGER, list_pin_section INTEGER
             GENERATED ALWAYS AS (list_pin_ordinal < 0) VIRTUAL, list_pin_order INTEGER
             GENERATED ALWAYS AS (max(list_pin_ordinal, 0)) VIRTUAL, list_activity_order INTEGER
             GENERATED ALWAYS AS (-max(activity_sort_at, 0)) VIRTUAL, list_pending_invite INTEGER NOT NULL DEFAULT 0, last_message_deletion_source TEXT NOT NULL DEFAULT 'unknown', last_message_tags_json TEXT, list_kind INTEGER NOT NULL DEFAULT 0
             CHECK(list_kind IN (0, 1, 2)), search_text TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (group_id_hex) REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
);
INSERT INTO chat_list_rows VALUES('19191919191919191919191919191919',0,0,'v0.19.0 Fixture Chat','v0.19.0 Fixture Chat','','','','',NULL,'d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9','2222222222222222222222222222222222222222222222222222222222222222','untyped e-only thread reply (0217)',1111,1770000066,0,0,NULL,NULL,NULL,1796296925,NULL,0,'member',1796296925,1796296925,0,0,NULL,'not_applicable',3,NULL,x'676e644293b38e5b797cd7aee4069593',0,-1,0,0,0,0,0,'unknown','[["h","3939393939393939393939393939393939393939393939393939393939393939"],["e","b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9"]]',2,'');
CREATE TABLE encrypted_media_epoch_secrets (
    group_id_hex TEXT NOT NULL,
    component_id INTEGER NOT NULL,
    source_epoch INTEGER NOT NULL,
    secret BLOB NOT NULL,
    created_at_unix_seconds INTEGER NOT NULL, retention_managed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (group_id_hex, component_id, source_epoch)
);
CREATE TABLE cgka_member_validation_cache (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    marker BLOB NOT NULL
);
CREATE TABLE cgka_leave_requests (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    record BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS "notification_settings" (
    account_label TEXT PRIMARY KEY NOT NULL,
    account_id_hex TEXT NOT NULL,
    local_notifications_enabled INTEGER NOT NULL DEFAULT 1,
    native_push_enabled INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE message_modifier_edges (
    group_id_hex TEXT NOT NULL,
    modifier_message_id_hex TEXT NOT NULL,
    target_message_id_hex TEXT NOT NULL,
    kind INTEGER NOT NULL,
    sender TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (group_id_hex, modifier_message_id_hex, target_message_id_hex),
    FOREIGN KEY (group_id_hex, modifier_message_id_hex)
        REFERENCES app_events (group_id_hex, message_id_hex) ON DELETE CASCADE
);
CREATE TABLE group_push_tokens (
    group_id_hex TEXT NOT NULL,
    member_id_hex TEXT NOT NULL,
    leaf_index INTEGER NOT NULL,
    platform INTEGER NOT NULL,
    token_fingerprint TEXT NOT NULL,
    server_pubkey_hex TEXT NOT NULL,
    relay_hint TEXT,
    encrypted_token BLOB NOT NULL,
    owner_ts INTEGER NOT NULL,
    owner_sig TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (group_id_hex, member_id_hex, leaf_index, platform, server_pubkey_hex)
);
CREATE TABLE group_push_token_tombstones (
    group_id_hex TEXT NOT NULL,
    member_id_hex TEXT NOT NULL,
    leaf_index INTEGER NOT NULL,
    platform INTEGER NOT NULL,
    server_pubkey_hex TEXT NOT NULL,
    owner_ts INTEGER NOT NULL,
    record_digest TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL, token_fingerprint TEXT, owner_sig TEXT
            CHECK((owner_sig IS NULL) = (token_fingerprint IS NULL)),
    PRIMARY KEY (group_id_hex, member_id_hex, leaf_index, platform, server_pubkey_hex)
);
CREATE TABLE chat_list_projection_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mention_counts_version INTEGER NOT NULL DEFAULT 0
);
INSERT INTO chat_list_projection_meta VALUES(1,5);
CREATE TABLE app_pending_welcome_delivery (
    message_id_hex TEXT PRIMARY KEY,
    group_id_hex   TEXT NOT NULL,
    recipient_hex  TEXT NOT NULL,
    recorded_at    INTEGER NOT NULL
, size_class TEXT);
CREATE TABLE chat_notification_settings (
    group_id_hex TEXT PRIMARY KEY NOT NULL,
    muted_until_ms INTEGER,
    updated_at_ms INTEGER NOT NULL,
    FOREIGN KEY (group_id_hex) REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
);
INSERT INTO chat_notification_settings VALUES('19191919191919191919191919191919',NULL,1796296925145);
CREATE TABLE message_drafts (
    group_id_hex TEXT PRIMARY KEY NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    reply_to_message_id_hex TEXT
        CHECK (
            reply_to_message_id_hex IS NULL OR (
                length(reply_to_message_id_hex) = 64
                AND reply_to_message_id_hex NOT GLOB '*[^0-9a-f]*'
            )
        ),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    FOREIGN KEY (group_id_hex) REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
);
INSERT INTO message_drafts VALUES('19191919191919191919191919191919','',NULL,1796296925162,1796296925162);
CREATE TABLE message_draft_attachments (
    group_id_hex TEXT NOT NULL,
    position INTEGER NOT NULL CHECK (position >= 0),
    attachment_id TEXT NOT NULL,
    file_name TEXT NOT NULL,
    media_type TEXT NOT NULL,
    plaintext BLOB NOT NULL,
    dim TEXT,
    thumbhash TEXT,
    duration_seconds REAL,
    waveform_samples_json TEXT NOT NULL DEFAULT '[]', file_id BLOB
            REFERENCES media_files(id) ON DELETE CASCADE
            CHECK(file_id IS NULL OR (length(file_id)=16 AND length(plaintext)=0)),
    PRIMARY KEY (group_id_hex, position),
    UNIQUE (group_id_hex, attachment_id),
    FOREIGN KEY (group_id_hex) REFERENCES message_drafts(group_id_hex) ON DELETE CASCADE
);
INSERT INTO message_draft_attachments VALUES('19191919191919191919191919191919',0,'att-v019-file-1','staged.bin','application/octet-stream',x'',NULL,NULL,NULL,'[]',x'3c26ce541762399638203b78a3b6284c');
CREATE TABLE cgka_ingress_dedup (
    insert_order INTEGER PRIMARY KEY AUTOINCREMENT,
    id BLOB NOT NULL UNIQUE
);
INSERT INTO cgka_ingress_dedup VALUES(1,x'd9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9');
CREATE TABLE cgka_outbound_fanout (
    insert_order INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id BLOB NOT NULL UNIQUE,
    group_id BLOB,
    record BLOB NOT NULL,
    FOREIGN KEY(group_id) REFERENCES cgka_groups(id) ON DELETE CASCADE
);
CREATE TABLE encrypted_media_epoch_secret_references (
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    component_id INTEGER NOT NULL,
    source_epoch INTEGER NOT NULL,
    PRIMARY KEY (group_id_hex, message_id_hex, component_id, source_epoch),
    FOREIGN KEY (group_id_hex, message_id_hex)
        REFERENCES app_events (group_id_hex, message_id_hex) ON DELETE CASCADE
);
CREATE TABLE encrypted_media_epoch_secret_retirement_watermarks (
    group_id_hex TEXT PRIMARY KEY,
    retired_through_epoch INTEGER NOT NULL CHECK(retired_through_epoch >= 0),
    retired_at_unix_seconds INTEGER NOT NULL CHECK(retired_at_unix_seconds >= 0)
) WITHOUT ROWID;
CREATE TABLE pending_push_registration_shares (
    group_id_hex TEXT PRIMARY KEY
        REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
    token_fingerprint TEXT NOT NULL,
    registration_updated_at_ms INTEGER NOT NULL,
    queued_at_ms INTEGER NOT NULL,
    last_attempted_at_ms INTEGER
);
CREATE TABLE pending_push_registration_removals (
    -- Removal intent must outlive app-local projection deletion. Unlike update
    -- shares, these rows deliberately do not reference account_groups.
    group_id_hex TEXT NOT NULL,
    account_label TEXT NOT NULL,
    account_id_hex TEXT NOT NULL,
    platform INTEGER NOT NULL,
    token_fingerprint TEXT NOT NULL,
    server_pubkey_hex TEXT NOT NULL,
    relay_hint TEXT,
    registration_created_at_ms INTEGER NOT NULL,
    registration_updated_at_ms INTEGER NOT NULL,
    queued_at_ms INTEGER NOT NULL,
    last_attempted_at_ms INTEGER,
    PRIMARY KEY (
        group_id_hex, platform, server_pubkey_hex,
        token_fingerprint, registration_updated_at_ms
    )
);
CREATE TABLE cgka_key_package_lifecycle (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    record BLOB NOT NULL
);
CREATE TABLE cgka_group_maintenance (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    record BLOB NOT NULL
);
CREATE TABLE cgka_maintenance_obligations (
    id BLOB PRIMARY KEY,
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    insert_order INTEGER NOT NULL UNIQUE,
    record BLOB NOT NULL
);
CREATE TABLE cgka_group_evolutions (
    id BLOB PRIMARY KEY,
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    insert_order INTEGER NOT NULL UNIQUE,
    record BLOB NOT NULL
);
CREATE TABLE cgka_transport_fanout (
    id BLOB PRIMARY KEY,
    group_id BLOB REFERENCES cgka_groups(id) ON DELETE CASCADE,
    insert_order INTEGER NOT NULL UNIQUE,
    record BLOB NOT NULL
);
CREATE TABLE cgka_maintenance_settings (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    periodic_policy INTEGER NOT NULL
);
INSERT INTO cgka_maintenance_settings VALUES(1,1);
CREATE TABLE cgka_convergence_passes (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    record BLOB NOT NULL
);
CREATE TABLE chat_pin_positions (
    group_id_hex TEXT PRIMARY KEY NOT NULL,
    ordinal INTEGER NOT NULL UNIQUE CHECK (ordinal >= 0),
    FOREIGN KEY (group_id_hex) REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
);
INSERT INTO chat_pin_positions VALUES('19191919191919191919191919191919',0);
CREATE TABLE cgka_disband_requests (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    record BLOB NOT NULL
);
CREATE TABLE cgka_disband_candidates (
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    commit_id BLOB NOT NULL,
    record BLOB NOT NULL,
    PRIMARY KEY (group_id, commit_id)
);
CREATE TABLE cgka_disband_tombstones (
    group_id BLOB PRIMARY KEY,
    record BLOB NOT NULL
);
CREATE TABLE secure_delete_checkpoint_intents (
    operation_kind TEXT NOT NULL,
    scope TEXT NOT NULL,
    intent_nonce BLOB NOT NULL,
    result_json TEXT NOT NULL,
    PRIMARY KEY (operation_kind, scope)
);
CREATE TABLE cgka_group_state_checkpoints (
    group_id BLOB NOT NULL,
    checkpoint_id TEXT NOT NULL,
    resulting_epoch INTEGER NOT NULL,
    checkpoint BLOB NOT NULL,
    PRIMARY KEY (group_id, checkpoint_id),
    FOREIGN KEY (group_id) REFERENCES cgka_groups(id) ON DELETE CASCADE
);
CREATE TABLE cgka_transport_group_routes (
    transport_group_id BLOB PRIMARY KEY,
    group_id BLOB NOT NULL,
    source_epoch INTEGER NOT NULL,
    FOREIGN KEY (group_id) REFERENCES cgka_groups(id) ON DELETE CASCADE
);
INSERT INTO cgka_transport_group_routes VALUES(x'3939393939393939393939393939393939393939393939393939393939393939',x'19191919191919191919191919191919',5);
CREATE TABLE local_group_deletion_frontiers (
    group_id_hex TEXT PRIMARY KEY NOT NULL,
    message_insert_order INTEGER NOT NULL CHECK(message_insert_order >= 0),
    prior_nostr_routes_json TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE pending_application_events (
    message_id BLOB PRIMARY KEY NOT NULL,
    group_id BLOB NOT NULL,
    message_insert_order INTEGER NOT NULL CHECK(message_insert_order >= 0),
    record BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS "cgka_messages" (
    insert_order INTEGER PRIMARY KEY AUTOINCREMENT,
    id BLOB NOT NULL UNIQUE,
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL,
    state INTEGER NOT NULL,
    storage_format INTEGER NOT NULL DEFAULT 1,
    record BLOB,
    payload BLOB,
    deferred_peel BLOB, openmls_content INTEGER NOT NULL DEFAULT -1, openmls_epoch INTEGER,
    CHECK (
        (storage_format = 1 AND record IS NOT NULL AND payload IS NULL)
        OR
        (storage_format = 2 AND record IS NULL AND payload IS NOT NULL)
    )
);
CREATE TABLE cgka_deferred_peel_generations (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    record BLOB NOT NULL
);
CREATE TABLE direct_conversation_members (
    group_id_hex TEXT NOT NULL,
    member_id_hex TEXT NOT NULL,
    PRIMARY KEY (group_id_hex, member_id_hex),
    FOREIGN KEY (group_id_hex) REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
);
CREATE TABLE app_prepared_group_image_upload (
    upload_id          TEXT PRIMARY KEY,
    state              TEXT NOT NULL CHECK (state IN ('staged', 'uploaded', 'failed', 'consumed')),
    component_data     BLOB NOT NULL,
    encrypted_blob     BLOB,
    upload_secret      BLOB,
    group_id_hex       TEXT,
    attempt_count      INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_error_kind    TEXT,
    recorded_at        INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL, member_outcomes_json TEXT,
    CHECK (
        (state = 'consumed' AND group_id_hex IS NOT NULL)
        OR (state != 'consumed' AND group_id_hex IS NULL)
    ),
    CHECK (
        (state = 'consumed' AND length(component_data) = 0
            AND encrypted_blob IS NULL AND upload_secret IS NULL)
        OR (state != 'consumed' AND length(component_data) > 0
            AND length(encrypted_blob) > 0 AND length(upload_secret) = 32)
    )
);
CREATE TABLE transport_reconciliation_items (
    route_kind  INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
    route_id    BLOB NOT NULL CHECK (
                    (route_kind = 0 AND length(route_id) = 0) OR
                    (route_kind = 1 AND length(route_id) = 32)
                ),
    event_id    BLOB NOT NULL CHECK (length(event_id) = 32),
    created_at  INTEGER NOT NULL CHECK (created_at >= 0),
    PRIMARY KEY (route_kind, route_id, event_id)
) WITHOUT ROWID;
CREATE TABLE transport_reconciliation_route_state (
    route_kind      INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
    route_id        BLOB NOT NULL CHECK (
                        (route_kind = 0 AND length(route_id) = 0) OR
                        (route_kind = 1 AND length(route_id) = 32)
                    ),
    inventory_since INTEGER NOT NULL CHECK (inventory_since >= 0), replay_after BLOB
         CHECK (replay_after IS NULL OR (typeof(replay_after) = 'blob' AND length(replay_after) = 32)),
    PRIMARY KEY (route_kind, route_id)
) WITHOUT ROWID;
CREATE TABLE transport_reconciliation_scheduler (
    singleton       INTEGER PRIMARY KEY CHECK (singleton = 1),
    route_kind      INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
    route_id        BLOB NOT NULL CHECK (
                        (route_kind = 0 AND length(route_id) = 0) OR
                        (route_kind = 1 AND length(route_id) = 32)
                    )
);
CREATE TABLE app_epoch_stall_evidence (
    group_id              BLOB PRIMARY KEY
                          REFERENCES cgka_groups(id) ON DELETE CASCADE,
    stalled_epoch         INTEGER NOT NULL CHECK (stalled_epoch >= 0),
    fruitless_completions INTEGER NOT NULL CHECK (fruitless_completions >= 0),
    fruitless_reported    INTEGER NOT NULL CHECK (fruitless_reported IN (0, 1)),
    last_arm_at_ms        INTEGER NOT NULL CHECK (last_arm_at_ms >= 0),
    updated_at            INTEGER NOT NULL
, qualified_certificate BLOB, last_engine_observation INTEGER NOT NULL DEFAULT 0 CHECK(typeof(last_engine_observation)='integer' AND last_engine_observation >= 0), last_sample_sequence INTEGER NOT NULL DEFAULT 0 CHECK(typeof(last_sample_sequence)='integer' AND last_sample_sequence >= 0), last_sample_at_ms INTEGER);
INSERT INTO app_epoch_stall_evidence VALUES(x'19191919191919191919191919191919',4,1,0,1770000090,1796296925,NULL,0,0,NULL);
CREATE TABLE cgka_processed_transport_ids (
    id       BLOB PRIMARY KEY,
    group_id BLOB NOT NULL
             REFERENCES cgka_groups(id) ON DELETE CASCADE
, content_id BLOB, source_observed_order INTEGER, source_epoch INTEGER, source_observed_at_ms INTEGER, source_proof BLOB, source_identity BLOB, source_application_id BLOB, source_has_leaf INTEGER, source_slot_hint BLOB, source_resolved INTEGER, qualified_slot BLOB, qualified_tag_key BLOB);
INSERT INTO cgka_processed_transport_ids VALUES(x'e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9',x'19191919191919191919191919191919',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL);
CREATE TABLE chat_list_unread_messages (
    group_id_hex           TEXT NOT NULL
                           REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
    message_id_hex         TEXT NOT NULL,
    mentions_local         INTEGER NOT NULL CHECK (mentions_local IN (0, 1)),
    timeline_order_class   INTEGER NOT NULL,
    timeline_order_primary INTEGER NOT NULL,
    timeline_order_phase   INTEGER NOT NULL,
    timeline_order_at      INTEGER NOT NULL,
    PRIMARY KEY (group_id_hex, message_id_hex)
);
CREATE TABLE chat_list_unread_ready_groups (
    group_id_hex TEXT PRIMARY KEY
                 REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
);
INSERT INTO chat_list_unread_ready_groups VALUES('19191919191919191919191919191919');
CREATE TABLE chat_list_unread_dirty_messages (
    group_id_hex   TEXT NOT NULL
                   REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
    message_id_hex TEXT NOT NULL,
    PRIMARY KEY (group_id_hex, message_id_hex)
);
CREATE TABLE cgka_released_transport_receipts (
    id BLOB PRIMARY KEY,
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL CHECK (epoch >= 0)
, inventory_invalidated INTEGER NOT NULL DEFAULT 0 CHECK(inventory_invalidated IN (0,1)), stall_evidence
         INTEGER NOT NULL DEFAULT 1 CHECK (stall_evidence IN (0,1)));
CREATE TABLE cgka_own_commit_intents (
    commit_id BLOB PRIMARY KEY,
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    insert_order INTEGER NOT NULL UNIQUE,
    record BLOB NOT NULL
);
CREATE TABLE chat_presentation_meta (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    store_epoch BLOB NOT NULL CHECK(length(store_epoch) = 16),
    revision INTEGER NOT NULL DEFAULT 0 CHECK(typeof(revision) = 'integer' AND revision >= 0)
);
INSERT INTO chat_presentation_meta VALUES(1,x'473f4a5343e9a94c679d085f5b64eaed',0);
CREATE TABLE chat_presentation_members (
    group_id_hex TEXT NOT NULL REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
    member_id_hex TEXT NOT NULL,
    PRIMARY KEY(group_id_hex, member_id_hex)
);
INSERT INTO chat_presentation_members VALUES('19191919191919191919191919191919','1111111111111111111111111111111111111111111111111111111111111111');
INSERT INTO chat_presentation_members VALUES('19191919191919191919191919191919','2222222222222222222222222222222222222222222222222222222222222222');
CREATE TABLE chat_presentation_checkpoint (
        id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL DEFAULT 0
            CHECK(typeof(generation)='integer' AND generation>=0), state BLOB);
INSERT INTO chat_presentation_checkpoint VALUES(1,0,NULL);
CREATE TABLE chat_presentation_row_work (
            group_id_hex TEXT PRIMARY KEY REFERENCES account_groups(group_id_hex) ON DELETE CASCADE);
CREATE TABLE app_group_recovery_failures (
             group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE
         );
INSERT INTO app_group_recovery_failures VALUES(x'19191919191919191919191919191919');
CREATE TABLE locally_forgotten_groups (group_id BLOB PRIMARY KEY NOT NULL, forgotten_at INTEGER NOT NULL DEFAULT 0 CHECK(forgotten_at >= 0), awaiting_welcome INTEGER NOT NULL DEFAULT 1 CHECK(awaiting_welcome IN (0, 1)));
CREATE TABLE chat_list_navigation_meta (
             id INTEGER PRIMARY KEY CHECK(id = 1),
             revision INTEGER NOT NULL DEFAULT 0
                 CHECK(typeof(revision) = 'integer' AND revision >= 0),
             pin_rewrite_in_progress INTEGER NOT NULL DEFAULT 0
                 CHECK(pin_rewrite_in_progress IN (0, 1))
         );
INSERT INTO chat_list_navigation_meta VALUES(1,0,0);
CREATE TABLE message_draft_revision_clock (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            revision INTEGER NOT NULL CHECK(typeof(revision) = 'integer' AND revision >= 0)
        );
INSERT INTO message_draft_revision_clock VALUES(1,3);
CREATE TABLE message_draft_revisions (
            group_id_hex TEXT PRIMARY KEY REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
            revision INTEGER NOT NULL CHECK(revision > 0)
        , composition INTEGER NOT NULL DEFAULT 0);
INSERT INTO message_draft_revisions VALUES('19191919191919191919191919191919',3,1);
CREATE TABLE message_draft_submissions (
            group_id_hex TEXT PRIMARY KEY REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
            revision INTEGER NOT NULL,
            app_event_id TEXT NOT NULL,
            payload_hash BLOB NOT NULL CHECK(length(payload_hash) = 32)
        );
CREATE TABLE user_blocks (
            public_key TEXT PRIMARY KEY,
            is_private INTEGER NOT NULL CHECK(is_private IN (0, 1)),
            created_at_ms INTEGER NOT NULL
        );
CREATE TABLE user_block_list (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            revision INTEGER NOT NULL DEFAULT 0,
            event_id TEXT NOT NULL DEFAULT '',
            event_created_at INTEGER NOT NULL DEFAULT 0,
            public_tags TEXT NOT NULL DEFAULT '[]',
            private_tags TEXT NOT NULL DEFAULT '[]',
            unreadable_event_id TEXT NOT NULL DEFAULT '',
            unreadable_event_created_at INTEGER NOT NULL DEFAULT 0
        );
INSERT INTO user_block_list VALUES(1,0,'',0,'[]','[]','',0);
CREATE TABLE user_block_publication (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            target TEXT NOT NULL,
            blocked INTEGER NOT NULL,
            event_json TEXT NOT NULL
        );
CREATE TABLE blocked_notification_suppressions (group_id TEXT NOT NULL, message_id TEXT NOT NULL, PRIMARY KEY(group_id,message_id));
CREATE TABLE blocked_welcome_dismissals (message_id TEXT PRIMARY KEY);
CREATE TABLE blocked_pending_invites (group_id_hex TEXT PRIMARY KEY);
CREATE TABLE avatar_cache_meta (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            access_seq INTEGER NOT NULL DEFAULT 0
                CHECK(typeof(access_seq) = 'integer' AND access_seq >= 0)
        );
INSERT INTO avatar_cache_meta VALUES(1,2);
CREATE TABLE avatar_access (
            token BLOB PRIMARY KEY NOT NULL REFERENCES avatar_assets(token) ON DELETE CASCADE ON UPDATE CASCADE,
            accessed INTEGER NOT NULL CHECK(typeof(accessed) = 'integer' AND accessed >= 0)
        );
INSERT INTO avatar_access VALUES(x'41e42b187bffba80c4acb5473b2d9bb6',2);
CREATE TABLE avatar_acquisition (
            token BLOB PRIMARY KEY NOT NULL REFERENCES avatar_assets(token) ON DELETE CASCADE,
            descriptor BLOB NOT NULL CHECK(typeof(descriptor) = 'blob' AND length(descriptor) BETWEEN 1 AND 16384),
            state INTEGER NOT NULL DEFAULT 1 CHECK(state IN (0, 1, 2, 3, 4)),
            due INTEGER CHECK(due IS NULL OR (typeof(due) = 'integer' AND due >= 0)),
            failures INTEGER NOT NULL DEFAULT 0 CHECK(typeof(failures) = 'integer' AND failures BETWEEN 0 AND 16),
            priority INTEGER NOT NULL DEFAULT 0 CHECK(priority IN (0, 1)),
            attempt BLOB CHECK(attempt IS NULL OR (typeof(attempt) = 'blob' AND length(attempt) = 16))
        );
CREATE TABLE avatar_acquisition_bootstrap (
            group_id_hex TEXT PRIMARY KEY NOT NULL REFERENCES chat_list_rows(group_id_hex) ON DELETE CASCADE
        );
CREATE TABLE avatar_identity_demand (
            owner_key TEXT PRIMARY KEY NOT NULL,
            group_id_hex TEXT NOT NULL REFERENCES chat_list_rows(group_id_hex) ON DELETE CASCADE,
            member_id_hex TEXT NOT NULL,
            profile_epoch BLOB NOT NULL CHECK(typeof(profile_epoch) = 'blob' AND length(profile_epoch) = 16),
            profile_revision INTEGER NOT NULL CHECK(typeof(profile_revision) = 'integer' AND profile_revision >= 0),
            accessed INTEGER NOT NULL CHECK(typeof(accessed) = 'integer' AND accessed >= 0)
        );
CREATE TABLE pending_application_authority (message_id BLOB PRIMARY KEY, group_id BLOB NOT NULL, record BLOB NOT NULL);
CREATE TABLE content_reports (
    group_id_hex TEXT NOT NULL, report_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL, message_author TEXT NOT NULL,
    reporter TEXT NOT NULL, reason TEXT NOT NULL, reported_at INTEGER NOT NULL,
    PRIMARY KEY(group_id_hex, report_id_hex),
    FOREIGN KEY(group_id_hex, report_id_hex) REFERENCES app_events(group_id_hex, message_id_hex) ON DELETE CASCADE
);
CREATE TABLE content_report_backfill (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1), after_order INTEGER NOT NULL, through_order INTEGER NOT NULL
);
INSERT INTO content_report_backfill VALUES(1,0,0);
CREATE TABLE content_expired_targets (group_id_hex TEXT NOT NULL, message_id_hex TEXT NOT NULL, PRIMARY KEY(group_id_hex,message_id_hex));
CREATE TABLE content_pruned_controls (group_id_hex TEXT NOT NULL, message_id_hex TEXT NOT NULL, PRIMARY KEY(group_id_hex,message_id_hex));
CREATE TABLE attachment_history_versions (
    group_id_hex TEXT PRIMARY KEY,
    generation BLOB NOT NULL DEFAULT (randomblob(16)),
    revision INTEGER NOT NULL DEFAULT 0,
    additions INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE attachment_history (
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    attachment_index INTEGER NOT NULL,
    attachment_order INTEGER GENERATED ALWAYS AS (-attachment_index) VIRTUAL,
    source_message_id_hex TEXT NOT NULL,
    source_epoch INTEGER,
    sender TEXT NOT NULL,
    timeline_at INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    order_class INTEGER NOT NULL,
    order_primary INTEGER NOT NULL,
    order_phase INTEGER NOT NULL,
    order_at INTEGER NOT NULL,
    slot_json TEXT NOT NULL,
    visible INTEGER NOT NULL, retention_expires_at INTEGER,
    PRIMARY KEY(group_id_hex,message_id_hex,attachment_index)
);
CREATE TABLE attachment_acquisition (
    token BLOB PRIMARY KEY NOT NULL CHECK(length(token)=16),
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    attachment_index INTEGER NOT NULL CHECK(attachment_index>=0),
    source_message_id_hex TEXT NOT NULL,
    source_epoch INTEGER NOT NULL,
    slot_json TEXT NOT NULL CHECK(length(CAST(slot_json AS BLOB))<=16384),
    plaintext_digest BLOB NOT NULL CHECK(length(plaintext_digest)=32),
    expires_at INTEGER,
    state INTEGER NOT NULL DEFAULT 0 CHECK(state BETWEEN 0 AND 5),
    due INTEGER DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
    attempt BLOB CHECK(attempt IS NULL OR length(attempt)=16), cancelled INTEGER NOT NULL DEFAULT 0 CHECK(cancelled IN (0,1)), explicit_request INTEGER NOT NULL DEFAULT 0 CHECK(explicit_request IN (0,1)), size_blocked_max INTEGER, priority_at INTEGER NOT NULL DEFAULT 0, progress_epoch INTEGER NOT NULL DEFAULT 0 CHECK(progress_epoch>=0), progress_received INTEGER NOT NULL DEFAULT 0 CHECK(progress_received>=0), progress_total INTEGER CHECK(progress_total>=progress_received), progress_phase INTEGER NOT NULL DEFAULT 0 CHECK(progress_phase BETWEEN 0 AND 4), acquisition_attempts INTEGER NOT NULL DEFAULT 0 CHECK(acquisition_attempts>=0), network_attempts INTEGER NOT NULL DEFAULT 0 CHECK(network_attempts>=0), body_completed INTEGER NOT NULL DEFAULT 0 CHECK(body_completed IN (0,1)), automatic_history INTEGER NOT NULL DEFAULT 0 CHECK(automatic_history IN (0,1)), permission_paused INTEGER NOT NULL DEFAULT 0 CHECK(permission_paused IN (0,1)), retry_not_before INTEGER NOT NULL DEFAULT 0 CHECK(retry_not_before>=0), permission_category INTEGER NOT NULL DEFAULT 3 CHECK(permission_category BETWEEN 0 AND 3), preparation_deferrals INTEGER NOT NULL
             DEFAULT 0 CHECK(preparation_deferrals>=0), storage_blocked_headroom INTEGER
             CHECK(storage_blocked_headroom IS NULL OR storage_blocked_headroom>=0), storage_park_count INTEGER NOT NULL DEFAULT 0
             CHECK(storage_park_count>=0), keep_from INTEGER CHECK(keep_from IS NULL OR keep_from>=0), storage_readmitted INTEGER NOT NULL DEFAULT 0
             CHECK(storage_readmitted IN (0,1)),
    UNIQUE(group_id_hex,message_id_hex,attachment_index),
    FOREIGN KEY(group_id_hex,message_id_hex) REFERENCES app_events(group_id_hex,message_id_hex) ON DELETE CASCADE,
    CHECK((state IN (0,1,2) AND due IS NOT NULL AND due>=0)
       OR (state IN (3,4,5) AND due IS NULL)),
    CHECK((state=1 AND attempt IS NOT NULL) OR (state<>1 AND attempt IS NULL))
);
CREATE TABLE attachment_removal_suppression (
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    attachment_index INTEGER NOT NULL CHECK(attachment_index>=0), reason INTEGER NOT NULL DEFAULT 0 CHECK(reason IN (0,1)),
    PRIMARY KEY(group_id_hex,message_id_hex,attachment_index),
    FOREIGN KEY(group_id_hex,message_id_hex) REFERENCES app_events(group_id_hex,message_id_hex) ON DELETE CASCADE
);
CREATE TABLE retained_attachment_bytes (
    token BLOB PRIMARY KEY NOT NULL REFERENCES attachment_acquisition(token) ON DELETE CASCADE,
    bytes BLOB NOT NULL CHECK(typeof(bytes)='blob' AND length(bytes)<=536870912)
, byte_len INTEGER NOT NULL DEFAULT -1);
CREATE TABLE attachment_retention_usage (
    id INTEGER PRIMARY KEY CHECK(id=1),
    byte_count INTEGER NOT NULL DEFAULT 0 CHECK(byte_count>=0)
);
INSERT INTO attachment_retention_usage VALUES(1,0);
CREATE TABLE attachment_worker_demand (
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    attachment_index INTEGER NOT NULL,
    generation BLOB NOT NULL CHECK(length(generation)=16),
    PRIMARY KEY(group_id_hex,message_id_hex,attachment_index),
    FOREIGN KEY(group_id_hex,message_id_hex,attachment_index)
        REFERENCES attachment_history(group_id_hex,message_id_hex,attachment_index) ON DELETE CASCADE,
    FOREIGN KEY(group_id_hex,message_id_hex) REFERENCES app_events(group_id_hex,message_id_hex) ON DELETE CASCADE
);
CREATE TABLE attachment_partial_chunk (
 token BLOB NOT NULL REFERENCES attachment_partial(token) ON DELETE CASCADE,
 offset INTEGER NOT NULL CHECK(offset>=0),
 bytes BLOB NOT NULL CHECK(typeof(bytes)='blob' AND length(bytes) BETWEEN 1 AND 1048576),
 digest BLOB NOT NULL CHECK(length(digest)=32),
 PRIMARY KEY(token,offset)
);
CREATE TABLE attachment_partial_usage (
 id INTEGER PRIMARY KEY CHECK(id=1),
 reserved_bytes INTEGER NOT NULL DEFAULT 0 CHECK(reserved_bytes>=0)
);
INSERT INTO attachment_partial_usage VALUES(1,0);
CREATE TABLE attachment_download_policy (
 id INTEGER PRIMARY KEY CHECK(id=1),
 automatic INTEGER NOT NULL CHECK(automatic IN (0,1)),
 retained_bytes INTEGER NOT NULL CHECK(retained_bytes>0),
 disk_reserve INTEGER NOT NULL CHECK(disk_reserve>=0),
 transfer_limit INTEGER NOT NULL CHECK(transfer_limit BETWEEN 1 AND 536870912)
);
CREATE TABLE local_message_submissions (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id_hex TEXT NOT NULL REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
            client_token TEXT NOT NULL CHECK(length(client_token) BETWEEN 1 AND 128),
            message_id_hex TEXT NOT NULL,
            request_hash BLOB NOT NULL CHECK(length(request_hash) = 32),
            payload_hash BLOB NOT NULL CHECK(length(payload_hash) = 32),
            payload BLOB,
            request_json TEXT,
            state INTEGER NOT NULL DEFAULT 0 CHECK(state IN (0, 1, 3)),
            outcome_json TEXT,
            UNIQUE(group_id_hex, client_token),
            UNIQUE(group_id_hex, message_id_hex)
        );
INSERT INTO local_message_submissions VALUES(1,'19191919191919191919191919191919','token-v019-1','f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9',x'1919191919191919191919191919191919191919191919191919191919191919',x'2929292929292929292929292929292929292929292929292929292929292929',x'70656e64696e672d763031392d7061796c6f6164','{"kind":9}',0,NULL);
CREATE TABLE account_recovery_state (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    next_attempt INTEGER NOT NULL DEFAULT 0 CHECK(typeof(next_attempt) = 'integer' AND next_attempt >= 0),
    loss_revision INTEGER NOT NULL DEFAULT 0 CHECK(typeof(loss_revision) = 'integer' AND loss_revision >= 0),
    route_revision INTEGER NOT NULL DEFAULT 0 CHECK(typeof(route_revision) = 'integer' AND route_revision >= 0),
    inventory_revision INTEGER NOT NULL DEFAULT 0 CHECK(typeof(inventory_revision) = 'integer' AND inventory_revision >= 0),
    retry_ordinal INTEGER NOT NULL DEFAULT 0 CHECK(typeof(retry_ordinal) = 'integer' AND retry_ordinal >= 0),
    retry_recorded_at_ms INTEGER NOT NULL DEFAULT 0 CHECK(typeof(retry_recorded_at_ms) = 'integer' AND retry_recorded_at_ms >= 0),
    retry_delay_ms INTEGER NOT NULL DEFAULT 0 CHECK(typeof(retry_delay_ms) = 'integer' AND retry_delay_ms >= 0),
    retry_not_before_ms INTEGER NOT NULL DEFAULT 0 CHECK(typeof(retry_not_before_ms) = 'integer' AND retry_not_before_ms >= 0)
, route_snapshot BLOB
         CHECK(route_snapshot IS NULL OR (typeof(route_snapshot)='blob' AND length(route_snapshot)=32)), next_engine_observation INTEGER NOT NULL DEFAULT 0 CHECK(typeof(next_engine_observation)='integer' AND next_engine_observation >= 0), next_stall_sample INTEGER NOT NULL DEFAULT 0 CHECK(typeof(next_stall_sample)='integer' AND next_stall_sample >= 0), acknowledged_import_revision INTEGER NOT NULL DEFAULT 0
            CHECK (typeof(acknowledged_import_revision) = 'integer'
                   AND acknowledged_import_revision >= 0));
INSERT INTO account_recovery_state VALUES(1,0,0,0,0,0,0,0,0,NULL,0,0,0);
CREATE TABLE account_recovery_scopes (
    obligation_id BLOB NOT NULL REFERENCES account_recovery_obligations(id) ON DELETE CASCADE,
    scope_id INTEGER NOT NULL CHECK(typeof(scope_id) = 'integer' AND scope_id >= 0),
    route_kind INTEGER CHECK(route_kind BETWEEN 0 AND 2),
    route_role INTEGER CHECK(route_role BETWEEN 0 AND 2),
    group_id BLOB,
    transport_group_id BLOB CHECK(transport_group_id IS NULL OR (typeof(transport_group_id) = 'blob' AND length(transport_group_id) = 32)),
    route_revision INTEGER NOT NULL DEFAULT 0 CHECK(typeof(route_revision) = 'integer' AND route_revision >= 0),
    since_seconds INTEGER CHECK(since_seconds IS NULL OR (typeof(since_seconds) = 'integer' AND since_seconds >= 0)),
    until_seconds INTEGER CHECK(until_seconds IS NULL OR (typeof(until_seconds) = 'integer' AND until_seconds >= 0)),
    known_event_id BLOB CHECK(known_event_id IS NULL OR (typeof(known_event_id) = 'blob' AND length(known_event_id) = 32)),
    scope_revision INTEGER NOT NULL DEFAULT 1 CHECK(typeof(scope_revision) = 'integer' AND scope_revision > 0),
    snapshot_state INTEGER NOT NULL DEFAULT 0 CHECK(snapshot_state IN (0, 1)),
    inventory_floor INTEGER CHECK(inventory_floor IS NULL OR (typeof(inventory_floor) = 'integer' AND inventory_floor >= 0)),
    progress_after BLOB CHECK(progress_after IS NULL OR (typeof(progress_after) = 'blob' AND length(progress_after) = 32)),
    scope_format INTEGER NOT NULL DEFAULT 1 CHECK(scope_format > 0),
    scope_payload BLOB,
    CHECK(snapshot_state = 0 OR (until_seconds IS NOT NULL AND scope_payload IS NOT NULL)),
    CHECK(since_seconds IS NULL OR until_seconds IS NULL OR since_seconds <= until_seconds),
    PRIMARY KEY(obligation_id, scope_id)
);
INSERT INTO account_recovery_scopes VALUES(x'77f51e8ff077cfca12520858ba86b026',0,NULL,NULL,x'19191919191919191919191919191919',NULL,0,NULL,NULL,NULL,1,0,NULL,NULL,1,NULL);
CREATE TABLE account_delivery_loss_evidence (
    account_label TEXT NOT NULL REFERENCES account_state(label) ON DELETE CASCADE,
    cause INTEGER NOT NULL CHECK(cause IN (0, 1)),
    marker_token INTEGER NOT NULL CHECK(typeof(marker_token) = 'integer' AND marker_token >= 0),
    pending_since INTEGER NOT NULL CHECK(typeof(pending_since) = 'integer' AND pending_since >= 0),
    dropped_count INTEGER NOT NULL CHECK(typeof(dropped_count) = 'integer' AND dropped_count >= 0),
    imported_count INTEGER CHECK(imported_count IS NULL OR (imported_count >= 0 AND imported_count <= dropped_count)),
    legacy_retired_count INTEGER CHECK(legacy_retired_count IS NULL OR
        (typeof(legacy_retired_count) = 'integer' AND legacy_retired_count >= 0 AND legacy_retired_count <= imported_count)), bound_state INTEGER NOT NULL
             DEFAULT 2 CHECK(bound_state IN (1, 2)), bound_seconds INTEGER
             CHECK(bound_seconds IS NULL OR (typeof(bound_seconds)='integer' AND bound_seconds>=0)), retired_count INTEGER
             CHECK(retired_count IS NULL OR (typeof(retired_count)='integer' AND retired_count>=0
                 AND retired_count<=imported_count)), route_state INTEGER NOT NULL DEFAULT 0 CHECK (route_state IN (0, 1)), import_revision INTEGER CHECK (import_revision >= 0),
    PRIMARY KEY(account_label, cause, marker_token)
);
INSERT INTO account_delivery_loss_evidence VALUES('v019-account',0,1,1770000070,1,NULL,NULL,2,NULL,NULL,0,NULL);
CREATE TABLE account_recovery_comparison (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            revision INTEGER NOT NULL DEFAULT 0 CHECK(typeof(revision)='integer' AND revision>=0),
            settled_revision INTEGER NOT NULL DEFAULT 0 CHECK(typeof(settled_revision)='integer' AND settled_revision>=0 AND settled_revision<=revision),
            request_key BLOB CHECK(request_key IS NULL OR (typeof(request_key)='blob' AND length(request_key)=16)),
            requested_at_ms INTEGER NOT NULL DEFAULT 0 CHECK(typeof(requested_at_ms)='integer' AND requested_at_ms>=0),
            requested_until_seconds INTEGER NOT NULL DEFAULT 0 CHECK(typeof(requested_until_seconds)='integer' AND requested_until_seconds>=0),
            blocked_route_revision INTEGER CHECK(blocked_route_revision IS NULL OR (typeof(blocked_route_revision)='integer' AND blocked_route_revision>=0)),
            blocked_capability_key BLOB,
            attempt_serial INTEGER NOT NULL DEFAULT 0 CHECK(typeof(attempt_serial)='integer' AND attempt_serial>=0),
            frozen_revision INTEGER NOT NULL DEFAULT 0 CHECK(typeof(frozen_revision)='integer' AND frozen_revision>=0),
            plan_format INTEGER NOT NULL DEFAULT 1,
            plan_payload BLOB,
            last_outcome INTEGER CHECK(last_outcome BETWEEN 0 AND 3),
            CHECK((blocked_route_revision IS NULL)=(blocked_capability_key IS NULL))
        );
INSERT INTO account_recovery_comparison VALUES(1,0,0,NULL,0,0,NULL,NULL,0,0,1,NULL,NULL);
CREATE TABLE account_delivery_spill (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id BLOB NOT NULL UNIQUE CHECK(typeof(event_id)='blob' AND length(event_id)>0),
            payload BLOB NOT NULL CHECK(typeof(payload)='blob'),
            metadata BLOB NOT NULL CHECK(typeof(metadata)='blob'),
            format INTEGER NOT NULL CHECK(format=1),
            bytes INTEGER NOT NULL CHECK(typeof(bytes)='integer' AND bytes>=0),
            spilled_at INTEGER NOT NULL CHECK(typeof(spilled_at)='integer' AND spilled_at>=0),
            attempts INTEGER NOT NULL DEFAULT 0 CHECK(typeof(attempts)='integer' AND attempts>=0),
            not_before INTEGER NOT NULL DEFAULT 0 CHECK(typeof(not_before)='integer' AND not_before>=0)
        );
CREATE TABLE outgoing_attachment_uploads (
        token BLOB PRIMARY KEY NOT NULL CHECK(length(token)=16),
        group_id_hex TEXT NOT NULL REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
        source_epoch INTEGER NOT NULL CHECK(source_epoch>=0),
        plaintext_digest BLOB NOT NULL CHECK(length(plaintext_digest)=32),
        bytes BLOB NOT NULL CHECK(typeof(bytes)='blob' AND length(bytes)<=536870912),
        slot_json TEXT CHECK(length(slot_json)<=16384),
        quarantined INTEGER NOT NULL DEFAULT 0 CHECK(quarantined IN (0,1)),
        recovery_message_id_hex TEXT NOT NULL DEFAULT '',
        recovery_attachment_index INTEGER NOT NULL DEFAULT -1,
        expires_at INTEGER NOT NULL
    , file_id BLOB
            REFERENCES media_files(id) ON DELETE SET NULL);
CREATE TABLE outgoing_attachment_recovery_cursor (
        id INTEGER PRIMARY KEY CHECK(id=1),
        group_id_hex TEXT NOT NULL DEFAULT '',
        message_id_hex TEXT NOT NULL DEFAULT '',
        upload_token BLOB NOT NULL DEFAULT x''
    );
INSERT INTO outgoing_attachment_recovery_cursor VALUES(1,'','',x'');
CREATE TABLE outgoing_attachment_upload_owners (
        token BLOB NOT NULL REFERENCES outgoing_attachment_uploads(token) ON DELETE CASCADE,
        group_id_hex TEXT NOT NULL,
        message_id_hex TEXT NOT NULL,
        PRIMARY KEY(token,group_id_hex,message_id_hex),
        FOREIGN KEY(group_id_hex,message_id_hex) REFERENCES app_events(group_id_hex,message_id_hex) ON DELETE CASCADE
    );
CREATE TABLE outgoing_attachment_upload_bodies (
        token BLOB PRIMARY KEY NOT NULL REFERENCES outgoing_attachment_uploads(token) ON DELETE CASCADE,
        byte_len INTEGER NOT NULL CHECK(byte_len>0 AND byte_len<=943718400),
        bytes BLOB NOT NULL CHECK(typeof(bytes)='blob' AND length(bytes)=byte_len)
    );
CREATE TABLE IF NOT EXISTS "attachment_partial" (
            token BLOB PRIMARY KEY NOT NULL REFERENCES attachment_acquisition(token) ON DELETE CASCADE,
            ciphertext_digest BLOB NOT NULL CHECK(length(ciphertext_digest)=32),
            locator_digest BLOB NOT NULL CHECK(length(locator_digest)=32),
            etag TEXT NOT NULL CHECK(length(CAST(etag AS BLOB)) BETWEEN 2 AND 1024),
            total INTEGER NOT NULL CHECK(total BETWEEN 1 AND 943718400),
            received INTEGER NOT NULL DEFAULT 0 CHECK(received>=0 AND received<=total),
            expires_at INTEGER NOT NULL CHECK(expires_at>=0)
        , wire_file_id BLOB
            CHECK(wire_file_id IS NULL OR length(wire_file_id)=16), progress_floor INTEGER NOT NULL DEFAULT 0
            CHECK(progress_floor>=0));
CREATE TABLE attachment_chunk_bodies (nonce BLOB PRIMARY KEY NOT NULL CHECK(length(nonce)=16));
CREATE TABLE retained_attachment_files (
            token BLOB PRIMARY KEY NOT NULL REFERENCES retained_attachment_bytes(token) ON DELETE CASCADE,
            nonce BLOB NOT NULL REFERENCES attachment_chunk_bodies(nonce),
            attempt BLOB NOT NULL CHECK(length(attempt)=16),
            byte_len INTEGER NOT NULL CHECK(byte_len BETWEEN 0 AND 943718400),
            completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN(0,1))
        );
CREATE TABLE retained_attachment_chunks (
            token BLOB NOT NULL REFERENCES attachment_chunk_bodies(nonce) ON DELETE CASCADE,
            offset INTEGER NOT NULL CHECK(offset>=0),
            bytes BLOB NOT NULL CHECK(typeof(bytes)='blob' AND length(bytes) BETWEEN 1 AND 65536),
            PRIMARY KEY(token,offset)
        ) WITHOUT ROWID;
CREATE TABLE outgoing_attachment_upload_files (
            token BLOB PRIMARY KEY NOT NULL REFERENCES outgoing_attachment_uploads(token) ON DELETE CASCADE,
            nonce BLOB NOT NULL REFERENCES attachment_chunk_bodies(nonce),
            byte_len INTEGER NOT NULL CHECK(byte_len BETWEEN 1 AND 943718400),
            completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN(0,1))
        );
CREATE TABLE moderation_report_outbox (
    report_id TEXT PRIMARY KEY NOT NULL CHECK(length(report_id) = 32),
    dedupe_key TEXT NOT NULL CHECK(length(dedupe_key) = 64),
    recipient_pubkey_hex TEXT NOT NULL CHECK(length(recipient_pubkey_hex) = 64),
    outcome TEXT NOT NULL
        CHECK(outcome IN ('published', 'accepted_pending', 'completion_unknown')),
    -- Signed kind-1059 wrap awaiting acceptance; NULL once a relay accepted it.
    event_json TEXT,
    created_at_ms INTEGER NOT NULL,
    last_attempt_at_ms INTEGER,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    -- Set before relay I/O and cleared when the attempt is recorded. A row left
    -- set was interrupted after the wrap may have left the device.
    in_flight INTEGER NOT NULL DEFAULT 0 CHECK(in_flight IN (0, 1)),
    CHECK((outcome = 'published') = (event_json IS NULL))
);
CREATE TABLE account_attachment_history_version(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL,additions INTEGER NOT NULL);
INSERT INTO account_attachment_history_version VALUES(1,0,0);
CREATE TABLE media_file_refs (
            token BLOB PRIMARY KEY NOT NULL
                REFERENCES attachment_acquisition(token) ON DELETE CASCADE,
            file_id BLOB NOT NULL REFERENCES media_files(id)
        );
CREATE TABLE IF NOT EXISTS "media_files" (
            id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=16),
            file_key BLOB NOT NULL CHECK(length(file_key)=32),
            state INTEGER NOT NULL CHECK(state IN (0,1,2,3)),
            category INTEGER NOT NULL CHECK(category IN (1,2)),
            byte_len INTEGER NOT NULL CHECK(byte_len>=0),
            plaintext_digest BLOB NOT NULL CHECK(length(plaintext_digest)=32),
            created_at INTEGER NOT NULL CHECK(created_at>=0),
            last_used_at INTEGER NOT NULL CHECK(last_used_at>=0)
        );
INSERT INTO media_files VALUES(x'3c26ce541762399638203b78a3b6284c',x'cf82a66bc99b659f85a2b31bce694f0f8bdf178eeb759cdf2446171a6962ddda',3,1,32,x'3a1bc0a154dd59170ec4434e4adf61f504b5d714c7d459ade051efe56cee2c4e',1770000085,1770000085);
INSERT INTO media_files VALUES(x'c59baab18ffd66b338a6dcc4ab5893ed',x'05df8a1b826aa2e5ad475616064a9462044aecf726006f9ceafa5cfd31325d2b',1,2,29,x'0628f269212748fb94cc32bcc3cb836647dd0ef251bc4da12f83630e26a9886c',1770000080,1770000080);
CREATE TABLE IF NOT EXISTS "avatar_assets" (
            owner_key TEXT PRIMARY KEY NOT NULL CHECK(length(owner_key) BETWEEN 1 AND 512),
            source_key TEXT NOT NULL CHECK(length(source_key) BETWEEN 1 AND 512),
            token BLOB NOT NULL UNIQUE CHECK(length(token) = 16),
            content_revision INTEGER NOT NULL DEFAULT 0
                CHECK(typeof(content_revision) = 'integer' AND content_revision >= 0),
            bytes BLOB CHECK(bytes IS NULL OR
                (typeof(bytes) = 'blob' AND length(bytes) BETWEEN 1 AND 10485760)),
            digest BLOB CHECK(digest IS NULL OR
                (typeof(digest) = 'blob' AND length(digest) = 32)),
            media_type TEXT,
            width INTEGER,
            height INTEGER,
            refresh_at INTEGER CHECK(refresh_at IS NULL OR
                (typeof(refresh_at) = 'integer' AND refresh_at >= 0)),
            byte_len INTEGER CHECK(byte_len IS NULL OR
                (typeof(byte_len) = 'integer' AND byte_len BETWEEN 1 AND 10485760
                    AND bytes IS NULL AND digest IS NOT NULL)),
            CHECK((bytes IS NULL AND digest IS NULL AND media_type IS NULL AND width IS NULL
                    AND height IS NULL AND refresh_at IS NULL AND byte_len IS NULL)
                OR (digest IS NOT NULL AND (bytes IS NOT NULL OR byte_len IS NOT NULL)
                    AND media_type IS NOT NULL
                    AND media_type IN ('image/png', 'image/jpeg', 'image/gif', 'image/webp')
                    AND width IS NOT NULL AND height IS NOT NULL
                    AND typeof(width) = 'integer' AND typeof(height) = 'integer'
                    AND width BETWEEN 1 AND 4096 AND height BETWEEN 1 AND 4096))
        );
INSERT INTO avatar_assets VALUES('2222222222222222222222222222222222222222222222222222222222222222','https://cdn.example/avatar-v019.png',x'41e42b187bffba80c4acb5473b2d9bb6',1,NULL,x'0628f269212748fb94cc32bcc3cb836647dd0ef251bc4da12f83630e26a9886c','image/png',32,32,1770010000,29);
CREATE TABLE avatar_file_refs (
            token BLOB PRIMARY KEY NOT NULL
                REFERENCES avatar_assets(token) ON DELETE CASCADE,
            file_id BLOB NOT NULL REFERENCES media_files(id) ON DELETE CASCADE
        );
INSERT INTO avatar_file_refs VALUES(x'41e42b187bffba80c4acb5473b2d9bb6',x'c59baab18ffd66b338a6dcc4ab5893ed');
CREATE TABLE IF NOT EXISTS "account_recovery_obligations" (
    id BLOB PRIMARY KEY NOT NULL DEFAULT(randomblob(16)) CHECK(typeof(id) = 'blob' AND length(id) = 16),
    demand_key TEXT NOT NULL UNIQUE,
    cause INTEGER NOT NULL CHECK(cause BETWEEN 0 AND 7),
    group_id BLOB REFERENCES cgka_groups(id) ON DELETE CASCADE,
    account_label TEXT REFERENCES account_state(label) ON DELETE CASCADE,
    stalled_epoch INTEGER CHECK(stalled_epoch IS NULL OR (typeof(stalled_epoch) = 'integer' AND stalled_epoch >= 0)),
    marker_token INTEGER CHECK(marker_token IS NULL OR (typeof(marker_token) = 'integer' AND marker_token >= 0)),
    pending_since INTEGER CHECK(pending_since IS NULL OR (typeof(pending_since) = 'integer' AND pending_since >= 0)),
    dropped_count INTEGER CHECK(dropped_count IS NULL OR (typeof(dropped_count) = 'integer' AND dropped_count >= 0)),
    revision INTEGER NOT NULL DEFAULT 1 CHECK(typeof(revision) = 'integer' AND revision > 0),
    predicate INTEGER NOT NULL DEFAULT 0 CHECK(predicate BETWEEN 0 AND 3),
    urgency INTEGER NOT NULL DEFAULT 0 CHECK(urgency BETWEEN 0 AND 2),
    created_at_ms INTEGER NOT NULL CHECK(typeof(created_at_ms) = 'integer' AND created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK(typeof(updated_at_ms) = 'integer' AND updated_at_ms >= 0),
    state INTEGER NOT NULL DEFAULT 0 CHECK(state BETWEEN 0 AND 2),
    eligibility INTEGER NOT NULL DEFAULT 0 CHECK(eligibility BETWEEN 0 AND 4),
    incomplete_reason INTEGER CHECK(incomplete_reason BETWEEN 0 AND 7),
    caller_origin INTEGER NOT NULL DEFAULT 0 CHECK(caller_origin IN (0, 1)),
    parked_at_ms INTEGER CHECK(parked_at_ms IS NULL OR (typeof(parked_at_ms)='integer' AND parked_at_ms>=0)),
    dismissed_scopes BLOB CHECK(dismissed_scopes IS NULL OR typeof(dismissed_scopes)='blob'), recovery_attempts INTEGER NOT NULL
            DEFAULT 0 CHECK(typeof(recovery_attempts) = 'integer' AND recovery_attempts >= 0), recovery_admitted_high INTEGER NOT NULL
            DEFAULT 0 CHECK(typeof(recovery_admitted_high) = 'integer' AND recovery_admitted_high >= 0),
    CHECK((cause NOT IN (0, 6)) OR (account_label IS NOT NULL AND marker_token IS NOT NULL
          AND pending_since IS NOT NULL AND dropped_count IS NOT NULL)),
    CHECK((cause != 1) OR (group_id IS NOT NULL AND stalled_epoch IS NOT NULL))
);
INSERT INTO account_recovery_obligations VALUES(x'77f51e8ff077cfca12520858ba86b026','epoch:19191919191919191919191919191919',1,x'19191919191919191919191919191919',NULL,4,NULL,NULL,NULL,1,0,0,1796296925000,1796296925000,0,0,NULL,0,NULL,NULL,0,0);
CREATE TABLE attachment_keep_media (
            id INTEGER PRIMARY KEY CHECK(id=1),
            keep_days INTEGER CHECK(keep_days IS NULL OR keep_days IN (30,183,365))
        );
INSERT INTO attachment_keep_media VALUES(1,30);
CREATE TABLE group_push_gossip_state (
            group_id_hex TEXT PRIMARY KEY
                REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
            joined_at_ms INTEGER,
            last_announced_at_ms INTEGER
        , snapshot_owed_after_epoch INTEGER
            CHECK(snapshot_owed_after_epoch >= 0), joining_since_ms INTEGER, join_window_counted_ms INTEGER NOT NULL DEFAULT 0, announce_owed_at_ms INTEGER);
CREATE TABLE account_recovery_coverage (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            relay TEXT NOT NULL,
            proof INTEGER NOT NULL CHECK (proof BETWEEN 1 AND 4),
            since_seconds INTEGER NOT NULL CHECK (since_seconds >= 0),
            until_seconds INTEGER NOT NULL CHECK (until_seconds >= since_seconds),
            recorded_at_seconds INTEGER NOT NULL,
            PRIMARY KEY (route_kind, route_id, relay, proof, since_seconds)
        ) WITHOUT ROWID;
INSERT INTO account_recovery_coverage VALUES(0,x'','wss://relay.example',3,1769999000,1769999900,1770000080);
INSERT INTO account_recovery_coverage VALUES(1,x'3939393939393939393939393939393939393939393939393939393939393939','wss://relay.example',3,1769999000,1769999900,1770000080);
INSERT INTO account_recovery_coverage VALUES(1,x'4949494949494949494949494949494949494949494949494949494949494949','wss://relay.example',3,1769999000,1769999900,1770000080);
CREATE TABLE account_recovery_coverage_goals (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            since_seconds INTEGER NOT NULL CHECK (since_seconds >= 0), settled_below_seconds
            INTEGER NOT NULL DEFAULT 0 CHECK (settled_below_seconds >= 0),
            PRIMARY KEY (route_kind, route_id)
        ) WITHOUT ROWID;
INSERT INTO account_recovery_coverage_goals VALUES(0,x'',1769999000,0);
INSERT INTO account_recovery_coverage_goals VALUES(1,x'3939393939393939393939393939393939393939393939393939393939393939',1769999000,0);
INSERT INTO account_recovery_coverage_goals VALUES(1,x'4949494949494949494949494949494949494949494949494949494949494949',1769999000,0);
CREATE TABLE device_groups (
            group_id_hex TEXT PRIMARY KEY NOT NULL,
            trust TEXT NOT NULL CHECK(trust IN (
                'creating', 'created', 'awaiting_welcome', 'linked', 'untrusted'
            )),
            key_package_ref_hex TEXT,
            recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0),
            CHECK((trust = 'untrusted') = (key_package_ref_hex IS NULL))
        );
INSERT INTO device_groups VALUES('29292929292929292929292929292929','created','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',1770000015);
INSERT INTO device_groups VALUES('AbCdAbCdAbCdAbCdAbCdAbCdAbCdAbCd','untrusted',NULL,1770000016);
CREATE TABLE account_recovery_coverage_uncovers (
            generation INTEGER NOT NULL CHECK (generation > 0),
            route_kind INTEGER CHECK (route_kind IN (0, 1)),
            route_id BLOB,
            since_seconds INTEGER NOT NULL CHECK (since_seconds >= 0),
            until_seconds INTEGER CHECK (until_seconds >= since_seconds),
            recorded_at_seconds INTEGER NOT NULL,
            CHECK ((route_kind IS NULL) = (route_id IS NULL))
        );
INSERT INTO account_recovery_coverage_uncovers VALUES(1,1,x'3939393939393939393939393939393939393939393939393939393939393939',1770000000,NULL,1796296925);
CREATE TABLE account_recovery_coverage_uncover_state (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            generation INTEGER NOT NULL CHECK (generation >= 0),
            pruned_through INTEGER NOT NULL CHECK (pruned_through BETWEEN 0 AND generation)
        );
INSERT INTO account_recovery_coverage_uncover_state VALUES(1,1,0);
CREATE TABLE account_recovery_coverage_released (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            second INTEGER NOT NULL CHECK (second >= 0),
            PRIMARY KEY (route_kind, route_id, second)
        ) WITHOUT ROWID;
CREATE TABLE account_recovery_units (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            relay TEXT NOT NULL CHECK (length(relay) > 0),
            state INTEGER NOT NULL DEFAULT 0 CHECK (state IN (0, 1, 2)),
            broken_reason INTEGER CHECK (broken_reason IN (0, 1)),
            probe INTEGER NOT NULL DEFAULT 0 CHECK (probe IN (0, 1)),
            no_progress INTEGER NOT NULL DEFAULT 0 CHECK (no_progress >= 0),
            backoff_step INTEGER NOT NULL DEFAULT 0 CHECK (backoff_step >= 0),
            next_attempt_at_seconds INTEGER NOT NULL DEFAULT 0
                CHECK (next_attempt_at_seconds >= 0),
            attempt_minute INTEGER CHECK (attempt_minute >= 0),
            slice_width_seconds INTEGER CHECK (slice_width_seconds > 0),
            observed_cap INTEGER CHECK (observed_cap > 0),
            planned_caps_known INTEGER NOT NULL DEFAULT 0 CHECK (planned_caps_known IN (0, 1)),
            planned_max_limit INTEGER CHECK (planned_max_limit > 0),
            planned_negentropy INTEGER NOT NULL DEFAULT 0 CHECK (planned_negentropy IN (0, 1)),
            park_revision INTEGER NOT NULL DEFAULT 0 CHECK (park_revision >= 0),
            parked_at_seconds INTEGER CHECK (parked_at_seconds >= 0),
            recheck_position_seconds INTEGER CHECK (recheck_position_seconds >= 0),
            recheck_completed_at_seconds INTEGER CHECK (recheck_completed_at_seconds >= 0),
            last_served_at_seconds INTEGER CHECK (last_served_at_seconds >= 0), recheck_revision INTEGER NOT NULL
            DEFAULT 0 CHECK (recheck_revision >= 0), saturated_second INTEGER
            CHECK (saturated_second IS NULL OR saturated_second >= 0),
            PRIMARY KEY (route_kind, route_id, relay),
            CHECK ((state = 1) = (broken_reason IS NOT NULL)),
            CHECK (probe = 0 OR state = 1),
            CHECK (planned_caps_known = 1 OR (planned_max_limit IS NULL AND planned_negentropy = 0))
        ) WITHOUT ROWID;
INSERT INTO account_recovery_units VALUES(0,x'','wss://relay.example',0,NULL,0,0,0,0,29500001,NULL,NULL,1,500,1,0,NULL,NULL,NULL,1770000085,0,NULL);
INSERT INTO account_recovery_units VALUES(1,x'3939393939393939393939393939393939393939393939393939393939393939','wss://relay.example',0,NULL,0,0,0,0,29500001,NULL,NULL,1,500,1,0,NULL,NULL,NULL,1770000085,0,NULL);
INSERT INTO account_recovery_units VALUES(1,x'4949494949494949494949494949494949494949494949494949494949494949','wss://relay.example',0,NULL,0,0,0,0,29500001,NULL,NULL,1,500,1,0,NULL,NULL,NULL,1770000085,0,NULL);
CREATE TABLE account_recovery_unit_spans (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            relay TEXT NOT NULL CHECK (length(relay) > 0),
            kind INTEGER NOT NULL CHECK (kind IN (0, 1)),
            since_seconds INTEGER NOT NULL CHECK (since_seconds >= 0),
            until_seconds INTEGER NOT NULL CHECK (until_seconds >= since_seconds),
            reason INTEGER CHECK (reason IN (0, 1, 2)),
            PRIMARY KEY (route_kind, route_id, relay, kind, since_seconds),
            CHECK ((kind = 1) = (reason IS NOT NULL))
        ) WITHOUT ROWID;
CREATE TABLE account_recovery_relays (
            relay TEXT PRIMARY KEY CHECK (length(relay) > 0),
            unreachable_streak INTEGER NOT NULL DEFAULT 0 CHECK (unreachable_streak >= 0),
            cooldown_step INTEGER NOT NULL DEFAULT 0 CHECK (cooldown_step >= 0),
            cooldown_since_seconds INTEGER CHECK (cooldown_since_seconds >= 0),
            cooldown_until_seconds INTEGER CHECK (cooldown_until_seconds >= 0),
            caps_known INTEGER NOT NULL DEFAULT 0 CHECK (caps_known IN (0, 1)),
            caps_max_limit INTEGER CHECK (caps_max_limit > 0),
            caps_negentropy INTEGER NOT NULL DEFAULT 0 CHECK (caps_negentropy IN (0, 1)),
            caps_fetched_at_seconds INTEGER CHECK (caps_fetched_at_seconds >= 0),
            CHECK (caps_known = 1 OR (caps_max_limit IS NULL AND caps_negentropy = 0)),
            CHECK ((cooldown_until_seconds IS NULL) = (cooldown_since_seconds IS NULL))
        ) WITHOUT ROWID;
CREATE TABLE account_recovery_budget (
            minute INTEGER PRIMARY KEY CHECK (minute >= 0),
            attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
            event_bytes INTEGER NOT NULL DEFAULT 0 CHECK (event_bytes >= 0)
        );
INSERT INTO account_recovery_budget VALUES(29500001,3,0);
CREATE TABLE account_recovery_park_revision (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            revision INTEGER NOT NULL CHECK (revision >= 0)
        );
INSERT INTO account_recovery_park_revision VALUES(1,0);
CREATE TABLE account_recovery_staged (
            event_id BLOB PRIMARY KEY CHECK (typeof(event_id) = 'blob' AND length(event_id) > 0),
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            relay TEXT NOT NULL CHECK (length(relay) > 0),
            created_at_seconds INTEGER NOT NULL CHECK (created_at_seconds >= 0),
            payload BLOB NOT NULL CHECK (typeof(payload) = 'blob'),
            metadata BLOB NOT NULL CHECK (typeof(metadata) = 'blob'),
            format INTEGER NOT NULL CHECK (format = 1),
            bytes INTEGER NOT NULL CHECK (bytes >= 0),
            staged_at_seconds INTEGER NOT NULL CHECK (staged_at_seconds >= 0)
        ) WITHOUT ROWID;
CREATE TABLE account_delivery_loss_evidence_routes (
            account_label TEXT NOT NULL,
            cause INTEGER NOT NULL,
            marker_token INTEGER NOT NULL,
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            bound_seconds INTEGER NOT NULL CHECK (bound_seconds >= 0),
            PRIMARY KEY (account_label, cause, marker_token, route_kind, route_id),
            FOREIGN KEY (account_label, cause, marker_token)
                REFERENCES account_delivery_loss_evidence (account_label, cause, marker_token)
                ON DELETE CASCADE
        ) WITHOUT ROWID;
CREATE TABLE cgka_device_group_welcome_expectations (
    group_id BLOB PRIMARY KEY,
    record BLOB NOT NULL
);
CREATE TABLE account_recovery_coverage_remainders (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            since_seconds INTEGER NOT NULL CHECK (since_seconds >= 0),
            until_seconds INTEGER NOT NULL CHECK (until_seconds >= since_seconds),
            park_revision INTEGER NOT NULL CHECK (park_revision > 0),
            parked_at_seconds INTEGER NOT NULL CHECK (parked_at_seconds >= 0),
            PRIMARY KEY (route_kind, route_id)
        ) WITHOUT ROWID;
CREATE TABLE account_sign_ins (
            slot_id_hex TEXT PRIMARY KEY NOT NULL,
            before_this_device INTEGER NOT NULL CHECK(before_this_device IN (0, 1)),
            client TEXT NOT NULL,
            appeared_at INTEGER NOT NULL CHECK(appeared_at >= 0),
            last_published_at INTEGER NOT NULL CHECK(last_published_at >= 0),
            key_package_event_id_hex TEXT NOT NULL,
            key_package_ref_hex TEXT NOT NULL,
            signed_in INTEGER NOT NULL CHECK(signed_in IN (0, 1)),
            answer TEXT NOT NULL CHECK(answer IN ('none', 'not_now', 'rejected', 'dismissed')),
            answered_at INTEGER CHECK(answered_at IS NULL OR answered_at >= 0),
            roster_pending INTEGER NOT NULL CHECK(roster_pending IN (0, 1)),
            CHECK((answer = 'none') = (answered_at IS NULL)),
            CHECK(roster_pending = 0 OR answer = 'rejected')
        );
CREATE TABLE account_sign_in_baseline (
            id INTEGER PRIMARY KEY NOT NULL CHECK(id = 1),
            taken_at INTEGER NOT NULL CHECK(taken_at >= 0)
        , started_fresh_at INTEGER CHECK(started_fresh_at IS NULL OR started_fresh_at >= 0));
CREATE TABLE account_sign_in_baseline_slots (
            slot_id_hex TEXT PRIMARY KEY NOT NULL
        ) WITHOUT ROWID;
CREATE TABLE device_links (
            group_id_hex TEXT NOT NULL,
            slot_hex TEXT NOT NULL,
            key_package_ref_hex TEXT NOT NULL,
            leaf_signature_key_hex TEXT NOT NULL,
            linked_at INTEGER NOT NULL CHECK(linked_at >= 0),
            outcome TEXT NOT NULL CHECK(outcome IN ('pending', 'linked', 'failed')),
            decided_at INTEGER CHECK(decided_at >= 0),
            welcome_withdrawn INTEGER NOT NULL DEFAULT 0 CHECK(welcome_withdrawn IN (0, 1)),
            CHECK((outcome = 'pending') = (decided_at IS NULL)),
            CHECK(welcome_withdrawn = 0 OR outcome = 'failed'),
            PRIMARY KEY (group_id_hex, slot_hex)
        );
CREATE TABLE device_group_joins (
            group_id_hex TEXT PRIMARY KEY NOT NULL,
            joined_at INTEGER NOT NULL CHECK(joined_at >= 0)
        );
CREATE TABLE account_recovery_unit_fences (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            relay TEXT NOT NULL CHECK (length(relay) > 0),
            since_seconds INTEGER NOT NULL CHECK (since_seconds >= 0),
            until_seconds INTEGER NOT NULL CHECK (until_seconds >= since_seconds),
            PRIMARY KEY (route_kind, route_id, relay, since_seconds)
        ) WITHOUT ROWID;
CREATE TABLE account_recovery_conversion (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            step INTEGER NOT NULL CHECK (step >= 0),
            notices_changed INTEGER NOT NULL DEFAULT 0 CHECK (notices_changed IN (0, 1)),
            report_pending INTEGER NOT NULL DEFAULT 0 CHECK (report_pending IN (0, 1)),
            shadow_ranges INTEGER NOT NULL DEFAULT 0 CHECK (shadow_ranges >= 0),
            shadow_remainders INTEGER NOT NULL DEFAULT 0 CHECK (shadow_remainders >= 0),
            units_broken INTEGER NOT NULL DEFAULT 0 CHECK (units_broken >= 0)
        , epoch_gaps_reopened INTEGER NOT NULL
            DEFAULT 0 CHECK (epoch_gaps_reopened >= 0));
INSERT INTO account_recovery_conversion VALUES(1,0,0,0,0,0,0,0);
CREATE TABLE account_recovery_conversion_counts (
            cause INTEGER NOT NULL CHECK (cause IN (0, 3, 5, 6, 7)),
            disposition INTEGER NOT NULL CHECK (disposition BETWEEN 0 AND 3),
            obligations INTEGER NOT NULL CHECK (obligations > 0),
            PRIMARY KEY (cause, disposition)
        ) WITHOUT ROWID;
CREATE TABLE account_recovery_conversion_loss (
            account_label TEXT NOT NULL,
            cause INTEGER NOT NULL CHECK (cause IN (0, 1)),
            marker_token INTEGER NOT NULL CHECK (marker_token >= 0),
            observed_count INTEGER NOT NULL CHECK (observed_count >= 0),
            PRIMARY KEY (account_label, cause, marker_token)
        ) WITHOUT ROWID;
CREATE TABLE device_renames (
            slot_id_hex TEXT PRIMARY KEY NOT NULL,
            label TEXT NOT NULL,
            written BLOB NOT NULL CHECK(length(written) > 0 AND length(written) % 16 = 0),
            replaced BLOB NOT NULL CHECK(length(replaced) > 0 AND length(replaced) % 17 = 0)
        , settings INTEGER
         CHECK(settings IS NULL OR settings BETWEEN 0 AND 7)) WITHOUT ROWID;
CREATE TABLE cgka_account_device_history_keys (
    marmot_identity BLOB PRIMARY KEY,
    ciphersuite INTEGER NOT NULL CHECK (ciphersuite BETWEEN 0 AND 65535),
    public_key BLOB NOT NULL,
    private_key BLOB NOT NULL
);
CREATE TABLE app_event_imports (
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    imported_at INTEGER NOT NULL CHECK (imported_at >= 0), source_slot BLOB
    CHECK (source_slot IS NULL OR length(source_slot) = 32), backup_recovery_key BLOB
    CHECK (backup_recovery_key IS NULL OR length(backup_recovery_key) = 32), backup_id BLOB
    CHECK (backup_id IS NULL OR length(backup_id) = 16), backup_head_sha256 BLOB
    CHECK (backup_head_sha256 IS NULL OR length(backup_head_sha256) = 32), backup_written_at INTEGER
    CHECK (backup_written_at IS NULL OR backup_written_at >= 0)
    CONSTRAINT history_import_source CHECK (
        (source_slot IS NOT NULL AND backup_recovery_key IS NULL AND backup_id IS NULL
            AND backup_head_sha256 IS NULL AND backup_written_at IS NULL)
        OR
        (source_slot IS NULL AND backup_recovery_key IS NOT NULL AND backup_id IS NOT NULL
            AND backup_head_sha256 IS NOT NULL AND backup_written_at IS NOT NULL)
    ),
    PRIMARY KEY (group_id_hex, message_id_hex),
    FOREIGN KEY (group_id_hex, message_id_hex)
        REFERENCES app_events (group_id_hex, message_id_hex) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE TABLE cgka_private_key_packages (
            key_package_ref BLOB PRIMARY KEY NOT NULL,
            issued_at INTEGER NOT NULL CHECK(issued_at >= 0),
            record BLOB NOT NULL
        );
CREATE TABLE private_key_packages_received (
            key_package_ref_hex TEXT PRIMARY KEY NOT NULL,
            issuer_slot_hex TEXT NOT NULL,
            not_before INTEGER NOT NULL CHECK(not_before >= 0),
            not_after INTEGER NOT NULL CHECK(not_after >= not_before),
            key_package BLOB NOT NULL,
            received_at INTEGER NOT NULL CHECK(received_at >= 0),
            taken_at INTEGER CHECK(taken_at >= 0)
        );
CREATE TABLE private_key_package_requests (
            issuer_slot_hex TEXT PRIMARY KEY NOT NULL,
            need INTEGER NOT NULL CHECK(need BETWEEN 1 AND 100),
            requested_at INTEGER CHECK(requested_at >= 0)
        );
CREATE TABLE app_sticker_packs (
    coordinate TEXT PRIMARY KEY NOT NULL,
    author_pubkey_hex TEXT NOT NULL,
    identifier TEXT NOT NULL,
    event_id_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    cover_json TEXT,
    license TEXT
, relays_json TEXT NOT NULL DEFAULT '[]');
CREATE TABLE app_stickers (
    pack_coordinate TEXT NOT NULL,
    shortcode TEXT NOT NULL,
    url TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    mime TEXT NOT NULL,
    width INTEGER,
    height INTEGER,
    alt TEXT,
    emoji TEXT,
    position INTEGER NOT NULL,
    PRIMARY KEY (pack_coordinate, shortcode),
    FOREIGN KEY (pack_coordinate) REFERENCES app_sticker_packs(coordinate) ON DELETE CASCADE
);
CREATE TABLE app_sticker_install_state (
    singleton INTEGER PRIMARY KEY NOT NULL CHECK (singleton = 1),
    source_event_id_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE app_installed_sticker_packs (
    pack_coordinate TEXT PRIMARY KEY NOT NULL,
    position INTEGER NOT NULL
);
CREATE TABLE app_sticker_install_operations (
    pack_coordinate TEXT PRIMARY KEY NOT NULL,
    installed INTEGER NOT NULL CHECK (installed IN (0, 1)),
    requested_at INTEGER NOT NULL
);
CREATE TABLE app_sticker_outbox_events (
    event_id_hex TEXT PRIMARY KEY NOT NULL,
    kind INTEGER NOT NULL,
    event_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE app_sticker_assets (
    pack_coordinate TEXT NOT NULL,
    shortcode TEXT NOT NULL,
    url TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    mime TEXT NOT NULL,
    width INTEGER,
    height INTEGER,
    alt TEXT,
    emoji TEXT,
    PRIMARY KEY (pack_coordinate, shortcode, sha256),
    FOREIGN KEY (pack_coordinate) REFERENCES app_sticker_packs(coordinate) ON DELETE CASCADE
);
CREATE TABLE device_activity (
            slot_id_hex TEXT PRIMARY KEY NOT NULL,
            linked_at INTEGER NOT NULL,
            first_seen_at INTEGER NOT NULL,
            last_active_at INTEGER
        , clock_from INTEGER, marked_inactive INTEGER NOT NULL DEFAULT 0
            CHECK(marked_inactive IN (0, 1))) WITHOUT ROWID;
CREATE TABLE device_heartbeat_sent (
            singleton INTEGER PRIMARY KEY NOT NULL CHECK(singleton = 1),
            group_id_hex TEXT NOT NULL,
            sent_at INTEGER NOT NULL
        );
CREATE TABLE cgka_roster_tag_keys (
            group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            slot BLOB NOT NULL CHECK(length(slot) = 32),
            tag_signature_key BLOB NOT NULL,
            last_seen_at INTEGER NOT NULL CHECK(last_seen_at >= 0),
            seen_seq INTEGER NOT NULL CHECK(seen_seq > 0),
            held_as_removed INTEGER NOT NULL CHECK(held_as_removed IN (0, 1)),
            PRIMARY KEY (group_id, slot, tag_signature_key)
        );
CREATE TABLE device_removals (
            group_id_hex TEXT NOT NULL,
            slot_hex TEXT NOT NULL,
            requested_at INTEGER NOT NULL CHECK(requested_at >= 0),
            slot_withdrawn_at INTEGER CHECK(slot_withdrawn_at IS NULL OR slot_withdrawn_at >= 0),
            PRIMARY KEY (group_id_hex, slot_hex)
        );
CREATE TABLE account_compromise_warning_items (
            reason TEXT NOT NULL,
            subject TEXT NOT NULL,
            slot_id_hex TEXT NOT NULL,
            occurred_at INTEGER NOT NULL CHECK(occurred_at >= 0),
            recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0),
            seen_at INTEGER CHECK(seen_at IS NULL OR seen_at >= 0),
            PRIMARY KEY (reason, subject)
        ) WITHOUT ROWID;
CREATE TABLE account_compromise_warning_baseline (
            id INTEGER PRIMARY KEY NOT NULL CHECK(id = 1),
            device_group_id_hex TEXT NOT NULL,
            taken_at INTEGER NOT NULL CHECK(taken_at >= 0)
        );
INSERT INTO account_compromise_warning_baseline VALUES(1,'29292929292929292929292929292929',1770000015);
CREATE TABLE cgka_sibling_adds (
            group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            slot BLOB NOT NULL CHECK(length(slot) = 32),
            added_at INTEGER NOT NULL CHECK(added_at >= 0),
            PRIMARY KEY (group_id, slot)
        ) WITHOUT ROWID;
CREATE TABLE history_deliveries_owed (
            group_id_hex TEXT NOT NULL,
            receiver_slot_hex TEXT NOT NULL,
            owed_at INTEGER NOT NULL CHECK(owed_at >= 0),
            sent_at INTEGER CHECK(sent_at IS NULL OR sent_at >= 0),
            revision INTEGER NOT NULL DEFAULT 0 CHECK(revision >= 0), blossom_due_at INTEGER
            CHECK(blossom_due_at IS NULL OR blossom_due_at >= 0), blossom_attempts INTEGER NOT NULL
            DEFAULT 0 CHECK(blossom_attempts >= 0),
            PRIMARY KEY (group_id_hex, receiver_slot_hex)
        ) WITHOUT ROWID;
CREATE TABLE history_delivery_sends (
            app_event_id TEXT PRIMARY KEY NOT NULL,
            group_id_hex TEXT NOT NULL,
            receiver_slot_hex TEXT NOT NULL,
            recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0)
        );
CREATE TABLE account_recovery_epoch_gap_retries (
            obligation_id BLOB PRIMARY KEY NOT NULL
                REFERENCES account_recovery_obligations(id) ON DELETE CASCADE,
            stalled_epoch INTEGER NOT NULL CHECK (stalled_epoch >= 0),
            visits INTEGER NOT NULL CHECK (visits > 0),
            in_progress INTEGER NOT NULL CHECK (in_progress IN (0, 1)),
            exhausted INTEGER NOT NULL CHECK (exhausted IN (0, 1)),
            next_retry_at_seconds INTEGER NOT NULL CHECK (next_retry_at_seconds >= 0)
        , visit_until_seconds
         INTEGER NOT NULL DEFAULT 0 CHECK (visit_until_seconds >= 0)) WITHOUT ROWID;
INSERT INTO account_recovery_epoch_gap_retries VALUES(x'77f51e8ff077cfca12520858ba86b026',4,1,1,0,0,1770000095);
CREATE TABLE account_recovery_copies (
            group_id BLOB PRIMARY KEY CHECK (typeof(group_id) = 'blob' AND length(group_id) > 0),
            install_epoch INTEGER CHECK (install_epoch >= 0),
            floor_seconds INTEGER CHECK (floor_seconds >= 0),
            notice_revision INTEGER CHECK (notice_revision > 0),
            noticed_at_seconds INTEGER CHECK (noticed_at_seconds >= 0),
            CHECK ((notice_revision IS NULL) = (noticed_at_seconds IS NULL)),
            CHECK (notice_revision IS NULL OR floor_seconds IS NOT NULL),
            CHECK (floor_seconds IS NULL OR install_epoch IS NOT NULL)
        ) WITHOUT ROWID;
CREATE TABLE account_recovery_copy_units (
            group_id BLOB NOT NULL CHECK (typeof(group_id) = 'blob' AND length(group_id) > 0),
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            relay TEXT NOT NULL CHECK (length(relay) > 0),
            PRIMARY KEY (group_id, route_kind, route_id, relay)
        ) WITHOUT ROWID;
CREATE TABLE account_recovery_copy_routes (
            group_id BLOB NOT NULL CHECK (typeof(group_id) = 'blob' AND length(group_id) > 0),
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            PRIMARY KEY (group_id, route_kind, route_id)
        ) WITHOUT ROWID;
CREATE TABLE sibling_welcomes_received (
            message_id_hex TEXT PRIMARY KEY NOT NULL,
            content BLOB NOT NULL,
            created_at INTEGER NOT NULL CHECK(created_at >= 0),
            received_at INTEGER NOT NULL CHECK(received_at >= 0),
            held_group_id_hex TEXT
        );
CREATE TABLE small_state_items (
            group_id_hex TEXT NOT NULL,
            item TEXT NOT NULL CHECK(item IN ('read', 'pin', 'mute', 'archive')),
            version INTEGER CHECK(version IS NULL OR version >= 1),
            change_id BLOB CHECK(change_id IS NULL OR length(change_id) = 16),
            flag INTEGER CHECK(flag IS NULL OR flag IN (0, 1)),
            mute_until INTEGER CHECK(mute_until IS NULL OR mute_until >= 0),
            read_epoch INTEGER CHECK(read_epoch IS NULL OR read_epoch >= 0),
            read_at INTEGER CHECK(read_at IS NULL OR read_at >= 0),
            read_message_id_hex TEXT,
            observed TEXT,
            unsent INTEGER NOT NULL CHECK(unsent IN (0, 1)),
            updated_at INTEGER NOT NULL CHECK(updated_at >= 0),
            PRIMARY KEY (group_id_hex, item),
            CHECK(
                (item = 'read'
                    AND version IS NULL AND change_id IS NULL AND flag IS NULL
                    AND mute_until IS NULL
                    AND read_epoch IS NOT NULL AND read_at IS NOT NULL
                    AND read_message_id_hex IS NOT NULL)
                OR (item != 'read'
                    AND version IS NOT NULL AND change_id IS NOT NULL AND flag IS NOT NULL
                    AND read_epoch IS NULL AND read_at IS NULL
                    AND read_message_id_hex IS NULL
                    AND (item = 'mute' OR mute_until IS NULL))
            )
        ) WITHOUT ROWID;
INSERT INTO small_state_items VALUES('19191919191919191919191919191919','mute',1,x'68686868686868686868686868686868',1,NULL,NULL,NULL,NULL,'on',1,1796296925);
INSERT INTO small_state_items VALUES('19191919191919191919191919191919','pin',1,x'61616161616161616161616161616161',1,NULL,NULL,NULL,NULL,'1',1,1796296925);
CREATE TABLE small_state_sync (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            started_at INTEGER NOT NULL CHECK(started_at >= 0),
            broadcast_at INTEGER CHECK(broadcast_at IS NULL OR broadcast_at >= 0),
            broadcast_tip INTEGER CHECK(broadcast_tip IS NULL OR broadcast_tip >= 0),
            request_owed INTEGER NOT NULL CHECK(request_owed IN (0, 1)),
            answer_owed INTEGER NOT NULL CHECK(answer_owed IN (0, 1)),
            CHECK((broadcast_at IS NULL) = (broadcast_tip IS NULL))
        );
INSERT INTO small_state_sync VALUES(1,1796296925,1770000060,5,1,0);
CREATE TABLE device_group_messages (
            group_id_hex TEXT NOT NULL,
            app_event_id TEXT NOT NULL,
            message_id_hex TEXT,
            kind INTEGER NOT NULL CHECK(kind >= 0),
            recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0),
            PRIMARY KEY (group_id_hex, app_event_id)
        );
CREATE TABLE imported_media_file_keys (
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    ciphertext_sha256 TEXT NOT NULL CHECK (length(ciphertext_sha256) = 64),
    file_key BLOB NOT NULL CHECK (length(file_key) = 32),
    PRIMARY KEY (group_id_hex, message_id_hex, ciphertext_sha256),
    FOREIGN KEY (group_id_hex, message_id_hex)
        REFERENCES app_events (group_id_hex, message_id_hex) ON DELETE CASCADE
);
CREATE TABLE backup_recovery_key (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            public_key BLOB NOT NULL CHECK (length(public_key) BETWEEN 1 AND 255)
        );
INSERT INTO backup_recovery_key VALUES(1,x'b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9');
CREATE TABLE backup_runs (
            backup_id BLOB PRIMARY KEY NOT NULL CHECK (length(backup_id) = 16),
            recovery_key BLOB NOT NULL CHECK (length(recovery_key) BETWEEN 1 AND 255),
            written_at INTEGER NOT NULL CHECK (written_at >= 0),
            head_sha256 TEXT CHECK (head_sha256 IS NULL OR length(head_sha256) = 64),
            head_size INTEGER CHECK (head_size IS NULL OR head_size > 0),
            head_server TEXT,
            publish_until INTEGER CHECK (publish_until IS NULL OR publish_until >= 0),
            CHECK ((head_sha256 IS NULL) = (head_size IS NULL)
                AND (head_sha256 IS NULL) = (head_server IS NULL)
                AND (head_sha256 IS NULL) = (publish_until IS NULL))
        );
INSERT INTO backup_runs VALUES(x'59595959595959595959595959595959',x'b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9',1770000030,'d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9',160,'https://blossom.example',1770100000);
CREATE TABLE backup_run_blobs (
            backup_id BLOB NOT NULL CHECK (length(backup_id) = 16),
            sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
            server TEXT NOT NULL,
            PRIMARY KEY (backup_id, sha256, server)
        );
CREATE TABLE backup_condemned_blobs (
            sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
            server TEXT NOT NULL,
            recovery_key BLOB NOT NULL CHECK (length(recovery_key) BETWEEN 1 AND 255),
            backup_id BLOB NOT NULL CHECK (length(backup_id) = 16),
            condemned_at INTEGER NOT NULL CHECK (condemned_at >= 0),
            attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
            next_try_at INTEGER NOT NULL CHECK (next_try_at >= 0),
            PRIMARY KEY (sha256, server)
        );
INSERT INTO backup_condemned_blobs VALUES('e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9','https://blossom.example',x'b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9',x'69696969696969696969696969696969',1770000040,0,1770000050);
CREATE TABLE backup_schedule (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            next_pass_at INTEGER NOT NULL CHECK (next_pass_at >= 0),
            failed_passes INTEGER NOT NULL CHECK (failed_passes >= 0),
            writer_key BLOB CHECK (writer_key IS NULL OR length(writer_key) BETWEEN 1 AND 255),
            writer_slot BLOB CHECK (writer_slot IS NULL OR length(writer_slot) = 32),
            writer_seen_at INTEGER CHECK (writer_seen_at IS NULL OR writer_seen_at >= 0),
            CHECK ((writer_key IS NULL) = (writer_slot IS NULL)
                AND (writer_key IS NULL) = (writer_seen_at IS NULL))
        );
INSERT INTO backup_schedule VALUES(1,1770006000,0,x'b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9',x'3939393939393939393939393939393939393939393939393939393939393939',1770000020);
CREATE TABLE IF NOT EXISTS "history_deliveries_parked" (
            app_event_id TEXT PRIMARY KEY NOT NULL,
            group_id_hex TEXT NOT NULL,
            sender_slot_hex TEXT NOT NULL,
            sealed BLOB NOT NULL,
            bundle BLOB,
            blossom TEXT,
            received_at INTEGER NOT NULL CHECK(received_at >= 0),
            fetch_due_at INTEGER CHECK(fetch_due_at IS NULL OR fetch_due_at >= 0),
            fetch_attempts INTEGER NOT NULL DEFAULT 0 CHECK(fetch_attempts >= 0),
            CHECK((bundle IS NULL) <> (blossom IS NULL)),
            CHECK((blossom IS NULL) = (fetch_due_at IS NULL))
        );
CREATE TABLE backup_restore_catalog (
    recovery_key BLOB NOT NULL CHECK (length(recovery_key) = 32),
    backup_id BLOB NOT NULL CHECK (length(backup_id) = 16),
    head_sha256 BLOB NOT NULL CHECK (length(head_sha256) = 32),
    head_server TEXT NOT NULL,
    head_size INTEGER NOT NULL CHECK (head_size > 0 AND head_size <= 8388608),
    written_at INTEGER NOT NULL CHECK (written_at >= 0),
    PRIMARY KEY (recovery_key, backup_id)
) WITHOUT ROWID;
INSERT INTO backup_restore_catalog VALUES(x'b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9',x'59595959595959595959595959595959',x'd9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9','https://blossom.example',160,1770000030);
CREATE TABLE backup_restore_catalog_chats (
    recovery_key BLOB NOT NULL,
    backup_id BLOB NOT NULL,
    chat_id BLOB NOT NULL CHECK (length(chat_id) BETWEEN 1 AND 256),
    PRIMARY KEY (recovery_key, backup_id, chat_id),
    FOREIGN KEY (recovery_key, backup_id) REFERENCES backup_restore_catalog
        (recovery_key, backup_id) ON DELETE CASCADE
) WITHOUT ROWID;
INSERT INTO backup_restore_catalog_chats VALUES(x'b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9',x'59595959595959595959595959595959',x'19191919191919191919191919191919');
CREATE TABLE sibling_welcome_resends (
             welcome_id BLOB PRIMARY KEY,
             chat_id BLOB NOT NULL,
             device_group_id BLOB NOT NULL,
             target_slot BLOB NOT NULL,
             carrier BLOB NOT NULL,
             prepared_carrier BLOB NOT NULL,
             last_carrier_created_at INTEGER NOT NULL,
             publication_order INTEGER,
             published_at_ms INTEGER,
             activity_id BLOB,
             activity_order INTEGER,
             activity_at_ms INTEGER,
             due_at_ms INTEGER
         );
CREATE TABLE cgka_invitation_admissions (
            group_id BLOB PRIMARY KEY NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            generation BLOB NOT NULL CHECK(length(generation) = 32),
            created_locally INTEGER NOT NULL CHECK(created_locally IN (0, 1)),
            via_welcome BLOB,
            CHECK((created_locally = 1 AND via_welcome IS NULL)
                OR (created_locally = 0 AND via_welcome IS NOT NULL))
        );
CREATE TABLE invitation_decisions (
            group_id_hex TEXT NOT NULL,
            generation BLOB NOT NULL CHECK(length(generation) = 32),
            version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 9007199254740991),
            declined INTEGER NOT NULL CHECK(declined IN (0, 1)),
            unsent INTEGER NOT NULL CHECK(unsent IN (0, 1)),
            apply_owed INTEGER NOT NULL CHECK(apply_owed IN (0, 1)),
            decline_owed INTEGER NOT NULL CHECK(decline_owed IN (0, 1)),
            PRIMARY KEY(group_id_hex, generation)
        );
CREATE TABLE cgka_group_rejoin (
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    role INTEGER NOT NULL CHECK (role IN (0, 1)),
    request_id BLOB NOT NULL CHECK (length(request_id) = 32),
    record BLOB NOT NULL,
    PRIMARY KEY (group_id, role, request_id)
) WITHOUT ROWID;
CREATE TABLE kept_recipient_receipts (
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    PRIMARY KEY (group_id_hex, message_id_hex),
    FOREIGN KEY (group_id_hex, message_id_hex)
        REFERENCES app_events (group_id_hex, message_id_hex) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE TABLE cgka_pending_ref_watermark (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            high_water BLOB NOT NULL CHECK (typeof(high_water) = 'blob' AND length(high_water) = 8)
        );
INSERT INTO cgka_pending_ref_watermark VALUES(1,x'0000000000000000');
CREATE TABLE device_group_moves (
        move_id INTEGER PRIMARY KEY AUTOINCREMENT,
        destination_id BLOB NOT NULL,
        original_id BLOB NOT NULL CHECK(original_id != destination_id),
        original_trust TEXT NOT NULL CHECK(original_trust IN ('created','linked')),
        original_key_package_ref_hex TEXT NOT NULL,
        original_recorded_at INTEGER NOT NULL CHECK(original_recorded_at >= 0),
        sender_signature_key BLOB NOT NULL,
        key_package_ref BLOB NOT NULL,
        expires_at INTEGER NOT NULL CHECK(expires_at >= 0),
        own_slot BLOB NOT NULL CHECK(length(own_slot) = 32),
        siblings BLOB NOT NULL,
        phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 3),
        rejected_slots BLOB
    );
CREATE TABLE app_emoji_sets (
    coordinate TEXT PRIMARY KEY NOT NULL,
    kind INTEGER NOT NULL,
    author_pubkey_hex TEXT NOT NULL,
    identifier TEXT NOT NULL,
    event_id_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    title TEXT,
    description TEXT,
    image_url TEXT,
    skipped_json TEXT NOT NULL,
    skipped_count INTEGER NOT NULL
);
CREATE TABLE app_emoji_set_entries (
    set_coordinate TEXT NOT NULL,
    shortcode TEXT NOT NULL,
    url TEXT NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (set_coordinate, shortcode),
    FOREIGN KEY (set_coordinate) REFERENCES app_emoji_sets(coordinate) ON DELETE CASCADE
);
CREATE TABLE app_installed_emoji_sets (
    coordinate TEXT PRIMARY KEY NOT NULL,
    kind INTEGER NOT NULL,
    author_pubkey_hex TEXT NOT NULL,
    identifier TEXT NOT NULL,
    event_id_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    title TEXT,
    description TEXT,
    installed_at INTEGER NOT NULL,
    position INTEGER NOT NULL
);
CREATE TABLE app_installed_emoji (
    set_coordinate TEXT NOT NULL,
    shortcode TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    mime TEXT NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    frames INTEGER NOT NULL,
    byte_len INTEGER NOT NULL,
    bytes BLOB NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (set_coordinate, shortcode),
    FOREIGN KEY (set_coordinate) REFERENCES app_installed_emoji_sets(coordinate) ON DELETE CASCADE
);
CREATE TABLE content_removal_validation (
        group_id_hex TEXT NOT NULL, message_id_hex TEXT NOT NULL,
        state INTEGER NOT NULL CHECK(state IN (0,1,2)), target_message_id_hex TEXT,
        CHECK((state=2 AND target_message_id_hex IS NOT NULL) OR (state!=2 AND target_message_id_hex IS NULL)),
        PRIMARY KEY(group_id_hex,message_id_hex),
        FOREIGN KEY(group_id_hex,message_id_hex) REFERENCES app_events(group_id_hex,message_id_hex) ON DELETE CASCADE
    );
CREATE TABLE content_removal_legacy_holds (
        group_id_hex TEXT NOT NULL, message_id_hex TEXT NOT NULL, target_message_id_hex TEXT NOT NULL,
        PRIMARY KEY(group_id_hex,message_id_hex,target_message_id_hex),
        FOREIGN KEY(group_id_hex,message_id_hex) REFERENCES content_removal_validation(group_id_hex,message_id_hex) ON DELETE CASCADE
    );
CREATE TABLE IF NOT EXISTS "chat_presentation_dependencies" (
    group_id_hex TEXT NOT NULL REFERENCES chat_list_rows(group_id_hex) ON DELETE CASCADE,
    member_id_hex TEXT NOT NULL,
    roles INTEGER NOT NULL CHECK(roles BETWEEN 1 AND 7),
    PRIMARY KEY(group_id_hex, member_id_hex)
);
CREATE TABLE device_inactivity_clock (
            singleton INTEGER PRIMARY KEY NOT NULL CHECK(singleton = 1),
            caught_up_at INTEGER NOT NULL,
            restarted_at INTEGER NOT NULL
        );
CREATE TABLE cgka_committed_rosters (
            group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
            revision INTEGER NOT NULL CHECK (revision > 0)
        ) WITHOUT ROWID;
INSERT INTO cgka_committed_rosters VALUES(x'19191919191919191919191919191919',1);
CREATE TABLE cgka_committed_roster_members (
            group_id BLOB NOT NULL
                REFERENCES cgka_committed_rosters(group_id) ON DELETE CASCADE,
            member_id BLOB NOT NULL,
            PRIMARY KEY (group_id, member_id)
        ) WITHOUT ROWID;
INSERT INTO cgka_committed_roster_members VALUES(x'19191919191919191919191919191919',x'1111111111111111111111111111111111111111111111111111111111111111');
INSERT INTO cgka_committed_roster_members VALUES(x'19191919191919191919191919191919',x'2222222222222222222222222222222222222222222222222222222222222222');
CREATE TABLE cgka_committed_roster_revision (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            last INTEGER NOT NULL CHECK (last >= 0)
        );
INSERT INTO cgka_committed_roster_revision VALUES(1,1);
CREATE TABLE cgka_commit_refusals (
            fanout_id BLOB PRIMARY KEY,
            group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            record BLOB NOT NULL
        );
CREATE TABLE cgka_changes_not_delivered (
            commit_id BLOB PRIMARY KEY,
            group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            record BLOB NOT NULL
        );
CREATE TABLE account_sign_in_removals (
            slot_id_hex TEXT PRIMARY KEY NOT NULL,
            removed_at INTEGER NOT NULL CHECK(removed_at >= 0)
        ) WITHOUT ROWID;
CREATE TABLE attachment_body_removal_meta (
            id INTEGER PRIMARY KEY CHECK(id=1),
            high_water INTEGER NOT NULL DEFAULT 0 CHECK(high_water>=0)
        );
INSERT INTO attachment_body_removal_meta VALUES(1,0);
CREATE TABLE attachment_body_removals (
            sequence INTEGER PRIMARY KEY,
            group_id_hex TEXT NOT NULL,
            message_id_hex TEXT NOT NULL,
            source_message_id_hex TEXT NOT NULL,
            attachment_index INTEGER NOT NULL CHECK(attachment_index>=0),
            state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 3)
        );
CREATE TABLE link_chat_reports (
            group_id TEXT NOT NULL, slot TEXT NOT NULL, link_ref TEXT NOT NULL,
            digest BLOB NOT NULL, revision INTEGER NOT NULL, total INTEGER NOT NULL,
            remaining INTEGER NOT NULL, expires_at INTEGER NOT NULL,
            PRIMARY KEY(group_id, slot)
         );
CREATE TABLE link_chat_report_pages (
            group_id TEXT NOT NULL, link_ref TEXT NOT NULL, revision INTEGER NOT NULL,
            page INTEGER NOT NULL, total INTEGER NOT NULL, expires_at INTEGER NOT NULL,
            tokens BLOB NOT NULL, message_id BLOB,
            PRIMARY KEY(group_id, page)
         );
PRAGMA writable_schema=ON;
CREATE TABLE IF NOT EXISTS sqlite_sequence(name,seq);
DELETE FROM sqlite_sequence;
INSERT INTO sqlite_sequence VALUES('cgka_queued_outbound',0);
INSERT INTO sqlite_sequence VALUES('cgka_messages',0);
INSERT INTO sqlite_sequence VALUES('cgka_ingress_dedup',1);
INSERT INTO sqlite_sequence VALUES('app_events',3);
INSERT INTO sqlite_sequence VALUES('local_message_submissions',1);
CREATE VIEW visible_message_timeline AS SELECT * FROM message_timeline
            WHERE sender NOT IN (SELECT public_key FROM user_blocks)
            AND group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites);
CREATE VIEW visible_chat_list_rows AS SELECT * FROM chat_list_rows
            WHERE group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites);
CREATE VIEW attachment_worker_eligible AS
    SELECT h.group_id_hex,h.message_id_hex,h.attachment_index FROM attachment_history h
    JOIN account_groups g USING(group_id_hex)
    JOIN app_events a USING(group_id_hex,message_id_hex)
    WHERE h.visible=1 AND h.source_epoch>=0 AND g.pending_confirmation=0;
CREATE VIEW reaction_attachment_history_source AS
SELECT a.group_id_hex,a.message_id_hex,CAST(j.key AS INTEGER) AS attachment_index,
       COALESCE(a.source_message_id_hex,a.message_id_hex) AS source_message_id_hex,
       a.source_epoch,a.sender,a.recorded_at AS timeline_at,a.received_at,
       CASE WHEN a.source_epoch IS NOT NULL THEN 1 ELSE 0 END AS order_class,
       COALESCE(a.source_epoch,a.recorded_at) AS order_primary,1 AS order_phase,a.recorded_at AS order_at,
       j.value AS slot_json,
       (a.sender NOT IN (SELECT public_key FROM user_blocks)
        AND a.group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites)) AS visible
FROM app_events a, json_each(
    (SELECT json_group_array(json(tag.value) ORDER BY CAST(tag.key AS INTEGER))
     FROM json_each(CASE WHEN json_valid(a.tags_json) THEN
         CASE WHEN json_type(a.tags_json)='array' THEN a.tags_json ELSE '[]' END ELSE '[]' END) tag
     WHERE CASE WHEN tag.type='array' THEN json_extract(tag.value,'$[0]')='imeta' ELSE 0 END)
) j
WHERE a.kind=7 AND a.invalidated=0
  AND (a.source_message_id_hex IS NOT NULL OR EXISTS(SELECT 1 FROM app_event_imports i
      WHERE i.group_id_hex=a.group_id_hex AND i.message_id_hex=a.message_id_hex))
  -- This is a candidate index, not a second encrypted-media parser. Only
  -- image slots naming the shortcode's first well-formed emoji URL qualify;
  -- the app's strict parser still rejects malformed named artwork before I/O.
  AND length(CAST(a.tags_json AS BLOB))<=16384 AND length(CAST(a.plaintext AS BLOB))<=64
  AND CAST(j.key AS INTEGER)<100
  AND EXISTS (SELECT 1 FROM json_each(j.value) m WHERE m.type='text'
      AND substr(m.value,1,2)='m '
      AND lower(trim(substr(m.value,3,instr(substr(m.value,3)||'/','/')-1),char(9,10,11,12,13,32,133,160,5760,8192,8193,8194,8195,8196,8197,8198,8199,8200,8201,8202,8232,8233,8239,8287,12288)))='image')
  AND EXISTS (SELECT 1 FROM json_each(j.value) l WHERE l.type='text'
      AND substr(l.value,1,8)='locator ' AND instr(substr(l.value,9),' ')>1
      AND substr(l.value,9+instr(substr(l.value,9),' '))=(
          SELECT json_extract(e.value,'$[2]') FROM json_each(a.tags_json) e
          WHERE CASE WHEN e.type='array' THEN
              json_array_length(e.value) BETWEEN 3 AND 4
              AND json_extract(e.value,'$[0]')='emoji'
              AND NOT EXISTS (SELECT 1 FROM json_each(e.value) field WHERE field.type<>'text')
              AND length(CAST(json_extract(e.value,'$[1]') AS BLOB)) BETWEEN 1 AND 64
              -- SQLite GLOB stops at NUL; Rust's ASCII-byte check does not.
              AND instr(json_extract(e.value,'$[1]'),char(0))=0
              AND json_extract(e.value,'$[1]') NOT GLOB '*[^a-zA-Z0-9_-]*'
              AND ':'||json_extract(e.value,'$[1]')||':'=a.plaintext
              -- Rust str::trim's Unicode White_Space set.
              AND trim(json_extract(e.value,'$[2]'),char(9,10,11,12,13,32,133,160,5760,8192,8193,8194,8195,8196,8197,8198,8199,8200,8201,8202,8232,8233,8239,8287,12288))<>''
          ELSE 0 END ORDER BY CAST(e.key AS INTEGER) LIMIT 1))
  AND EXISTS (SELECT 1 FROM message_timeline t
      WHERE t.group_id_hex=a.group_id_hex AND t.message_id_hex=(
          SELECT json_extract(e.value,'$[1]') FROM json_each(a.tags_json) e
          WHERE CASE WHEN e.type='array' THEN json_extract(e.value,'$[0]')='e' ELSE 0 END
          ORDER BY CAST(e.key AS INTEGER) LIMIT 1)
        AND t.deleted=0 AND t.invalidation_status IS NULL)
  AND NOT EXISTS (SELECT 1 FROM message_modifier_edges e JOIN app_events d
      ON d.group_id_hex=e.group_id_hex AND d.message_id_hex=e.modifier_message_id_hex
      WHERE e.group_id_hex=a.group_id_hex AND e.target_message_id_hex=a.message_id_hex
        AND e.kind=5 AND d.invalidated=0 AND d.sender=a.sender)
;
CREATE VIEW attachment_history_source AS
SELECT * FROM chat_attachment_history_source UNION ALL SELECT * FROM reaction_attachment_history_source;
CREATE VIEW chat_attachment_history_source AS
        SELECT t.group_id_hex,t.message_id_hex,CAST(j.key AS INTEGER) AS attachment_index,
               COALESCE(t.source_message_id_hex,t.message_id_hex) AS source_message_id_hex,
               t.source_epoch,t.sender,t.timeline_at,t.received_at,
               t.timeline_order_class AS order_class,t.timeline_order_primary AS order_primary,
               t.timeline_order_phase AS order_phase,t.timeline_order_at AS order_at,
               CASE WHEN j.type IN ('array','object') THEN j.value
                    WHEN j.type IN ('true','false') THEN j.type
                    ELSE json_quote(j.value) END AS slot_json,
               (t.sender NOT IN (SELECT public_key FROM user_blocks)
                AND t.group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites)) AS visible
        FROM message_timeline t, json_each(
            CASE WHEN t.media_json IS NULL THEN '[]'
                 WHEN NOT json_valid(t.media_json) THEN '[null]'
                 WHEN json_type(t.media_json) != 'object' THEN '[null]'
                 WHEN json_type(t.media_json,'$.imeta') IS NULL THEN '[]'
                 WHEN json_type(t.media_json,'$.imeta') != 'array' THEN '[null]'
                 ELSE json_extract(t.media_json,'$.imeta') END
        ) j
        WHERE t.kind IN (9,1111)
          AND (t.source_message_id_hex IS NOT NULL OR EXISTS(
              SELECT 1 FROM app_event_imports i
              WHERE i.group_id_hex=t.group_id_hex AND i.message_id_hex=t.message_id_hex))
          AND t.deleted=0 AND t.invalidation_status IS NULL;
CREATE TRIGGER unpin_chat_when_archived
AFTER UPDATE OF archived ON account_groups
WHEN NEW.archived = 1
BEGIN
    DELETE FROM chat_pin_positions WHERE group_id_hex = NEW.group_id_hex;
END;
CREATE TRIGGER chat_list_unread_dirty_after_timeline_insert
AFTER INSERT ON message_timeline
BEGIN
    INSERT INTO chat_list_unread_dirty_messages (group_id_hex, message_id_hex)
    SELECT NEW.group_id_hex, NEW.message_id_hex
    WHERE EXISTS (
        SELECT 1 FROM account_groups WHERE group_id_hex = NEW.group_id_hex
    )
    ON CONFLICT(group_id_hex, message_id_hex) DO NOTHING;
END;
CREATE TRIGGER chat_list_unread_dirty_after_timeline_update
AFTER UPDATE ON message_timeline
BEGIN
    INSERT INTO chat_list_unread_dirty_messages (group_id_hex, message_id_hex)
    SELECT NEW.group_id_hex, NEW.message_id_hex
    WHERE EXISTS (
        SELECT 1 FROM account_groups WHERE group_id_hex = NEW.group_id_hex
    )
    ON CONFLICT(group_id_hex, message_id_hex) DO NOTHING;
END;
CREATE TRIGGER chat_list_unread_dirty_after_timeline_delete
AFTER DELETE ON message_timeline
BEGIN
    INSERT INTO chat_list_unread_dirty_messages (group_id_hex, message_id_hex)
    SELECT OLD.group_id_hex, OLD.message_id_hex
    WHERE EXISTS (
        SELECT 1 FROM account_groups WHERE group_id_hex = OLD.group_id_hex
    )
    ON CONFLICT(group_id_hex, message_id_hex) DO NOTHING;
END;
CREATE TRIGGER chat_presentation_row_created AFTER INSERT ON chat_list_rows BEGIN
    UPDATE chat_list_rows SET presentation_row_epoch = randomblob(16)
        WHERE group_id_hex = NEW.group_id_hex;
END;
CREATE TRIGGER chat_presentation_value_removed AFTER DELETE ON chat_list_rows
WHEN OLD.presentation_json IS NOT NULL BEGIN
    UPDATE chat_presentation_meta SET revision = revision + 1 WHERE id = 1;
END;
CREATE TRIGGER chat_presentation_avatar_INSERT AFTER INSERT ON account_group_app_components
             WHEN NEW.component_id = 32775 BEGIN
                UPDATE chat_list_rows SET presentation_json = CASE WHEN 0 THEN NULL ELSE presentation_json END,
                    presentation_source_revision = presentation_source_revision + 1
                    WHERE group_id_hex = NEW.group_id_hex;
             END;
CREATE TRIGGER chat_presentation_avatar_UPDATE AFTER UPDATE ON account_group_app_components
             WHEN NEW.component_id = 32775 AND OLD.component_data_hex IS NOT NEW.component_data_hex BEGIN
                UPDATE chat_list_rows SET presentation_json = CASE WHEN OLD.component_data_hex NOT IN ('', '000000') AND NEW.component_data_hex IN ('', '000000') THEN NULL ELSE presentation_json END,
                    presentation_source_revision = presentation_source_revision + 1
                    WHERE group_id_hex = NEW.group_id_hex;
             END;
CREATE TRIGGER chat_presentation_avatar_DELETE AFTER DELETE ON account_group_app_components
             WHEN OLD.component_id = 32775 BEGIN
                UPDATE chat_list_rows SET presentation_json = CASE WHEN OLD.component_data_hex NOT IN ('', '000000') THEN NULL ELSE presentation_json END,
                    presentation_source_revision = presentation_source_revision + 1
                    WHERE group_id_hex = OLD.group_id_hex;
             END;
CREATE TRIGGER chat_presentation_group_created AFTER INSERT ON account_groups BEGIN
            INSERT OR IGNORE INTO chat_presentation_row_work VALUES(NEW.group_id_hex);
        END;
CREATE TRIGGER chat_presentation_row_prepared AFTER INSERT ON chat_list_rows BEGIN
            DELETE FROM chat_presentation_row_work WHERE group_id_hex=NEW.group_id_hex;
        END;
CREATE TRIGGER reject_forgotten_group_insert BEFORE INSERT ON cgka_groups
         WHEN EXISTS(SELECT 1 FROM locally_forgotten_groups
                     WHERE group_id = NEW.id AND awaiting_welcome = 1)
         BEGIN SELECT RAISE(ABORT, 'group awaiting fresh welcome'); END;
CREATE TRIGGER chat_list_keys_chat_pin_positions_INSERT
                AFTER INSERT ON chat_pin_positions WHEN (SELECT pin_rewrite_in_progress = 0 FROM chat_list_navigation_meta WHERE id = 1) BEGIN  UPDATE chat_list_rows SET list_pin_ordinal = COALESCE((SELECT ordinal FROM chat_pin_positions WHERE group_id_hex = chat_list_rows.group_id_hex), -1),
        list_pin_position = (SELECT (SELECT count(*) FROM chat_pin_positions earlier WHERE earlier.ordinal < pin.ordinal) FROM chat_pin_positions pin WHERE pin.group_id_hex = chat_list_rows.group_id_hex) WHERE group_id_hex = NEW.group_id_hex; END;
CREATE TRIGGER chat_list_keys_chat_pin_positions_UPDATE
                AFTER UPDATE OF group_id_hex, ordinal ON chat_pin_positions WHEN (SELECT pin_rewrite_in_progress = 0 FROM chat_list_navigation_meta WHERE id = 1) AND (OLD.group_id_hex IS NOT NEW.group_id_hex OR OLD.ordinal IS NOT NEW.ordinal) BEGIN  UPDATE chat_list_rows SET list_pin_ordinal = COALESCE((SELECT ordinal FROM chat_pin_positions WHERE group_id_hex = chat_list_rows.group_id_hex), -1),
        list_pin_position = (SELECT (SELECT count(*) FROM chat_pin_positions earlier WHERE earlier.ordinal < pin.ordinal) FROM chat_pin_positions pin WHERE pin.group_id_hex = chat_list_rows.group_id_hex) WHERE group_id_hex IN (OLD.group_id_hex, NEW.group_id_hex); END;
CREATE TRIGGER chat_list_keys_chat_pin_positions_DELETE
                AFTER DELETE ON chat_pin_positions WHEN (SELECT pin_rewrite_in_progress = 0 FROM chat_list_navigation_meta WHERE id = 1) BEGIN  UPDATE chat_list_rows SET list_pin_ordinal = COALESCE((SELECT ordinal FROM chat_pin_positions WHERE group_id_hex = chat_list_rows.group_id_hex), -1),
        list_pin_position = (SELECT (SELECT count(*) FROM chat_pin_positions earlier WHERE earlier.ordinal < pin.ordinal) FROM chat_pin_positions pin WHERE pin.group_id_hex = chat_list_rows.group_id_hex) WHERE group_id_hex = OLD.group_id_hex; END;
CREATE TRIGGER chat_list_pin_rank_insert AFTER INSERT ON chat_pin_positions
        WHEN (SELECT pin_rewrite_in_progress = 0 FROM chat_list_navigation_meta WHERE id = 1) BEGIN
            UPDATE chat_list_rows SET list_pin_position = list_pin_position + 1
                WHERE list_pin_ordinal > NEW.ordinal AND group_id_hex != NEW.group_id_hex;
        END;
CREATE TRIGGER chat_list_pin_rank_delete AFTER DELETE ON chat_pin_positions
        WHEN (SELECT pin_rewrite_in_progress = 0 FROM chat_list_navigation_meta WHERE id = 1) BEGIN
            UPDATE chat_list_rows SET list_pin_position = list_pin_position - 1
                WHERE list_pin_ordinal > OLD.ordinal AND group_id_hex != OLD.group_id_hex;
        END;
CREATE TRIGGER chat_list_pin_rank_update AFTER UPDATE OF ordinal ON chat_pin_positions
        WHEN (SELECT pin_rewrite_in_progress = 0 FROM chat_list_navigation_meta WHERE id = 1) BEGIN
            UPDATE chat_list_rows SET list_pin_position = list_pin_position - 1
                WHERE list_pin_ordinal > OLD.ordinal AND group_id_hex != NEW.group_id_hex;
            UPDATE chat_list_rows SET list_pin_position = list_pin_position + 1
                WHERE list_pin_ordinal > NEW.ordinal AND group_id_hex != NEW.group_id_hex;
        END;
CREATE TRIGGER message_drafts_revision_INSERT AFTER INSERT ON message_drafts BEGIN
                    UPDATE message_draft_revision_clock SET revision = revision + 1;
                    UPDATE message_draft_revisions SET revision =
                        (SELECT revision FROM message_draft_revision_clock)
                        WHERE group_id_hex = NEW.group_id_hex;
                END;
CREATE TRIGGER message_drafts_revision_UPDATE AFTER UPDATE ON message_drafts BEGIN
                    UPDATE message_draft_revision_clock SET revision = revision + 1;
                    UPDATE message_draft_revisions SET revision =
                        (SELECT revision FROM message_draft_revision_clock)
                        WHERE group_id_hex = NEW.group_id_hex;
                END;
CREATE TRIGGER message_drafts_revision_DELETE AFTER DELETE ON message_drafts BEGIN
                    UPDATE message_draft_revision_clock SET revision = revision + 1;
                    UPDATE message_draft_revisions SET revision =
                        (SELECT revision FROM message_draft_revision_clock)
                        WHERE group_id_hex = OLD.group_id_hex;
                END;
CREATE TRIGGER message_draft_attachments_revision_INSERT AFTER INSERT ON message_draft_attachments BEGIN
                    UPDATE message_draft_revision_clock SET revision = revision + 1;
                    UPDATE message_draft_revisions SET revision =
                        (SELECT revision FROM message_draft_revision_clock)
                        WHERE group_id_hex = NEW.group_id_hex;
                END;
CREATE TRIGGER message_draft_attachments_revision_UPDATE AFTER UPDATE ON message_draft_attachments BEGIN
                    UPDATE message_draft_revision_clock SET revision = revision + 1;
                    UPDATE message_draft_revisions SET revision =
                        (SELECT revision FROM message_draft_revision_clock)
                        WHERE group_id_hex = NEW.group_id_hex;
                END;
CREATE TRIGGER message_draft_attachments_revision_DELETE AFTER DELETE ON message_draft_attachments BEGIN
                    UPDATE message_draft_revision_clock SET revision = revision + 1;
                    UPDATE message_draft_revisions SET revision =
                        (SELECT revision FROM message_draft_revision_clock)
                        WHERE group_id_hex = OLD.group_id_hex;
                END;
CREATE TRIGGER chat_list_invite_account_groups_INSERT AFTER INSERT ON account_groups 
                 BEGIN UPDATE chat_list_rows SET list_pending_invite =
        COALESCE((SELECT pending_confirmation FROM account_groups
            WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) != 0 WHERE group_id_hex = NEW.group_id_hex; END;
CREATE TRIGGER chat_list_invite_account_groups_UPDATE AFTER UPDATE OF group_id_hex, pending_confirmation ON account_groups WHEN OLD.group_id_hex IS NOT NEW.group_id_hex OR OLD.pending_confirmation IS NOT NEW.pending_confirmation
                 BEGIN UPDATE chat_list_rows SET list_pending_invite =
        COALESCE((SELECT pending_confirmation FROM account_groups
            WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) != 0 WHERE group_id_hex IN (OLD.group_id_hex, NEW.group_id_hex); END;
CREATE TRIGGER chat_list_invite_account_groups_DELETE AFTER DELETE ON account_groups 
                 BEGIN UPDATE chat_list_rows SET list_pending_invite =
        COALESCE((SELECT pending_confirmation FROM account_groups
            WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) != 0 WHERE group_id_hex = OLD.group_id_hex; END;
CREATE TRIGGER chat_list_invite_chat_list_rows_INSERT AFTER INSERT ON chat_list_rows 
                 BEGIN UPDATE chat_list_rows SET list_pending_invite =
        COALESCE((SELECT pending_confirmation FROM account_groups
            WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) != 0 WHERE group_id_hex = NEW.group_id_hex; END;
CREATE TRIGGER chat_list_invite_chat_list_rows_UPDATE AFTER UPDATE OF group_id_hex, pending_confirmation ON chat_list_rows WHEN OLD.group_id_hex IS NOT NEW.group_id_hex OR OLD.pending_confirmation IS NOT NEW.pending_confirmation
                 BEGIN UPDATE chat_list_rows SET list_pending_invite =
        COALESCE((SELECT pending_confirmation FROM account_groups
            WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) != 0 WHERE group_id_hex IN (OLD.group_id_hex, NEW.group_id_hex); END;
CREATE TRIGGER suppress_blocked_notifications AFTER INSERT ON app_events
        WHEN NEW.sender IN (SELECT public_key FROM user_blocks) BEGIN
            INSERT OR IGNORE INTO blocked_notification_suppressions VALUES (NEW.group_id_hex,NEW.message_id_hex);
        END;
CREATE TRIGGER prune_blocked_notification AFTER DELETE ON app_events BEGIN
            DELETE FROM blocked_notification_suppressions
            WHERE group_id=OLD.group_id_hex AND message_id=OLD.message_id_hex;
        END;
CREATE TRIGGER prune_group_blocked_notifications AFTER DELETE ON account_groups BEGIN
            DELETE FROM blocked_notification_suppressions WHERE group_id=OLD.group_id_hex;
        END;
CREATE TRIGGER block_inviter_added AFTER INSERT ON user_blocks BEGIN
            INSERT OR IGNORE INTO blocked_pending_invites
            SELECT group_id_hex FROM account_groups WHERE pending_confirmation != 0 AND welcomer_account_id_hex=NEW.public_key;
        END;
CREATE TRIGGER block_inviter_removed AFTER DELETE ON user_blocks BEGIN
            DELETE FROM blocked_pending_invites WHERE group_id_hex IN (
                SELECT group_id_hex FROM account_groups WHERE pending_confirmation != 0 AND welcomer_account_id_hex=OLD.public_key);
        END;
CREATE TRIGGER block_invite_inserted AFTER INSERT ON account_groups BEGIN
            DELETE FROM blocked_pending_invites WHERE group_id_hex=NEW.group_id_hex;
            INSERT OR IGNORE INTO blocked_pending_invites SELECT NEW.group_id_hex
            WHERE NEW.pending_confirmation != 0 AND NEW.welcomer_account_id_hex IN (SELECT public_key FROM user_blocks);
        END;
CREATE TRIGGER block_invite_updated AFTER UPDATE OF pending_confirmation,welcomer_account_id_hex ON account_groups BEGIN
            DELETE FROM blocked_pending_invites WHERE group_id_hex=OLD.group_id_hex;
            INSERT OR IGNORE INTO blocked_pending_invites SELECT NEW.group_id_hex
            WHERE NEW.pending_confirmation != 0 AND NEW.welcomer_account_id_hex IN (SELECT public_key FROM user_blocks);
        END;
CREATE TRIGGER block_invite_deleted AFTER DELETE ON account_groups BEGIN
            DELETE FROM blocked_pending_invites WHERE group_id_hex=OLD.group_id_hex;
        END;
CREATE TRIGGER avatar_identity_store_reset AFTER UPDATE OF store_epoch ON chat_presentation_meta
        WHEN OLD.store_epoch IS NOT NEW.store_epoch BEGIN
            DELETE FROM avatar_identity_demand;
            DELETE FROM avatar_acquisition_bootstrap;
        END;
CREATE TRIGGER content_reports_group_deleted AFTER DELETE ON account_groups BEGIN
    DELETE FROM content_expired_targets WHERE group_id_hex = OLD.group_id_hex;
    DELETE FROM content_pruned_controls WHERE group_id_hex = OLD.group_id_hex;
    DELETE FROM content_reports WHERE group_id_hex = OLD.group_id_hex;
END;
CREATE TRIGGER attachment_history_added AFTER INSERT ON attachment_history BEGIN
    -- Even wholly hidden groups need a version row for a later unblock.
    -- Additions advertise a refresh without invalidating a stable older-page seek.
    INSERT INTO attachment_history_versions(group_id_hex,additions) VALUES(NEW.group_id_hex,NEW.visible)
    ON CONFLICT(group_id_hex) DO UPDATE SET additions=additions+NEW.visible;
END
;
CREATE TRIGGER attachment_history_removed AFTER DELETE ON attachment_history
WHEN OLD.visible=1 BEGIN
    UPDATE attachment_history_versions SET revision=revision+1 WHERE group_id_hex=OLD.group_id_hex;
END;
CREATE TRIGGER attachment_history_visibility AFTER UPDATE OF visible ON attachment_history
WHEN OLD.visible IS NOT NEW.visible BEGIN
    UPDATE attachment_history_versions SET revision=revision+1 WHERE group_id_hex=NEW.group_id_hex;
END;
CREATE TRIGGER attachment_source_delete AFTER DELETE ON message_timeline
WHEN OLD.media_json IS NOT NULL BEGIN
    DELETE FROM attachment_history WHERE group_id_hex=OLD.group_id_hex AND message_id_hex=OLD.message_id_hex;
END;
CREATE TRIGGER attachment_source_update AFTER UPDATE ON message_timeline
WHEN (OLD.media_json IS NOT NULL OR NEW.media_json IS NOT NULL) AND (
     OLD.group_id_hex IS NOT NEW.group_id_hex OR OLD.message_id_hex IS NOT NEW.message_id_hex
  OR OLD.source_message_id_hex IS NOT NEW.source_message_id_hex OR OLD.source_epoch IS NOT NEW.source_epoch
  OR OLD.kind IS NOT NEW.kind OR OLD.deleted IS NOT NEW.deleted
  OR OLD.invalidation_status IS NOT NEW.invalidation_status OR OLD.media_json IS NOT NEW.media_json
  OR OLD.sender IS NOT NEW.sender OR OLD.timeline_at IS NOT NEW.timeline_at OR OLD.received_at IS NOT NEW.received_at)
BEGIN
    DELETE FROM attachment_history WHERE group_id_hex=OLD.group_id_hex AND message_id_hex=OLD.message_id_hex;
    INSERT INTO attachment_history(group_id_hex,message_id_hex,attachment_index,source_message_id_hex,
        source_epoch,sender,timeline_at,received_at,order_class,order_primary,order_phase,order_at,slot_json,visible)
    SELECT * FROM attachment_history_source WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex;
END;
CREATE TRIGGER attachment_block_added AFTER INSERT ON user_blocks BEGIN
    UPDATE attachment_history SET visible=0 WHERE sender=NEW.public_key;
END;
CREATE TRIGGER attachment_block_removed AFTER DELETE ON user_blocks BEGIN
    UPDATE attachment_history SET visible=(group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites))
    WHERE sender=OLD.public_key;
END;
CREATE TRIGGER attachment_block_changed AFTER UPDATE OF public_key ON user_blocks BEGIN
    UPDATE attachment_history SET visible=(sender NOT IN (SELECT public_key FROM user_blocks)
        AND group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites))
    WHERE sender IN (OLD.public_key,NEW.public_key);
END;
CREATE TRIGGER attachment_invite_blocked AFTER INSERT ON blocked_pending_invites BEGIN
    UPDATE attachment_history SET visible=0 WHERE group_id_hex=NEW.group_id_hex;
END;
CREATE TRIGGER attachment_invite_unblocked AFTER DELETE ON blocked_pending_invites BEGIN
    UPDATE attachment_history SET visible=(sender NOT IN (SELECT public_key FROM user_blocks)) WHERE group_id_hex=OLD.group_id_hex;
END;
CREATE TRIGGER attachment_group_deleted AFTER DELETE ON account_groups BEGIN
    -- Snapshot reconciliation may drop account_groups while retaining the
    -- timeline. Preserve that source's index, but fence handles across the group
    -- lifecycle boundary. Ordinary local deletion removes the timeline first.
    UPDATE attachment_history_versions SET generation=randomblob(16),revision=revision+1
    WHERE group_id_hex=OLD.group_id_hex;
    DELETE FROM attachment_history_versions WHERE group_id_hex=OLD.group_id_hex
        AND NOT EXISTS(SELECT 1 FROM attachment_history WHERE group_id_hex=OLD.group_id_hex);
END
;
CREATE TRIGGER attachment_acquisition_store_reset AFTER UPDATE OF store_epoch ON chat_presentation_meta
WHEN OLD.store_epoch IS NOT NEW.store_epoch BEGIN
    DELETE FROM attachment_acquisition;
    DELETE FROM attachment_removal_suppression;
END;
CREATE TRIGGER attachment_acquisition_retention AFTER UPDATE OF retention_expires_at ON app_events BEGIN
    UPDATE attachment_acquisition SET expires_at=NEW.retention_expires_at
    WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex;
END;
CREATE TRIGGER attachment_acquisition_source_INSERT AFTER INSERT ON message_timeline BEGIN
    DELETE FROM attachment_acquisition
    WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex
      AND NOT EXISTS(SELECT 1 FROM attachment_history_source s
        WHERE s.group_id_hex=attachment_acquisition.group_id_hex
          AND s.message_id_hex=attachment_acquisition.message_id_hex
          AND s.attachment_index=attachment_acquisition.attachment_index
          AND s.source_message_id_hex=attachment_acquisition.source_message_id_hex
          AND s.source_epoch=attachment_acquisition.source_epoch
          AND s.slot_json=attachment_acquisition.slot_json);
END;
CREATE TRIGGER attachment_acquisition_source_UPDATE AFTER UPDATE ON message_timeline BEGIN
    DELETE FROM attachment_acquisition
    WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex
      AND NOT EXISTS(SELECT 1 FROM attachment_history_source s
        WHERE s.group_id_hex=attachment_acquisition.group_id_hex
          AND s.message_id_hex=attachment_acquisition.message_id_hex
          AND s.attachment_index=attachment_acquisition.attachment_index
          AND s.source_message_id_hex=attachment_acquisition.source_message_id_hex
          AND s.source_epoch=attachment_acquisition.source_epoch
          AND s.slot_json=attachment_acquisition.slot_json);
END;
CREATE TRIGGER attachment_worker_store_reset AFTER UPDATE OF store_epoch ON chat_presentation_meta
WHEN OLD.store_epoch IS NOT NEW.store_epoch BEGIN
    DELETE FROM attachment_worker_demand;
    INSERT INTO attachment_worker_demand SELECT *,randomblob(16) FROM attachment_worker_eligible;
END;
CREATE TRIGGER attachment_worker_source_INSERT AFTER INSERT ON attachment_history BEGIN
    INSERT INTO attachment_worker_demand
        SELECT *,randomblob(16) FROM attachment_worker_eligible
        WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex
          AND attachment_index=NEW.attachment_index
        ON CONFLICT(group_id_hex,message_id_hex,attachment_index)
        DO UPDATE SET generation=excluded.generation;
END;
CREATE TRIGGER attachment_worker_accept_INSERT AFTER INSERT ON account_groups
WHEN NEW.pending_confirmation=0 BEGIN
    INSERT INTO attachment_worker_demand
        SELECT *,randomblob(16) FROM attachment_worker_eligible
        WHERE group_id_hex=NEW.group_id_hex
        ON CONFLICT(group_id_hex,message_id_hex,attachment_index)
        DO UPDATE SET generation=excluded.generation;
END;
CREATE TRIGGER attachment_worker_source_UPDATE AFTER UPDATE ON attachment_history BEGIN
    INSERT INTO attachment_worker_demand
        SELECT *,randomblob(16) FROM attachment_worker_eligible
        WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex
          AND attachment_index=NEW.attachment_index
        ON CONFLICT(group_id_hex,message_id_hex,attachment_index)
        DO UPDATE SET generation=excluded.generation;
END;
CREATE TRIGGER attachment_worker_accept_UPDATE AFTER UPDATE ON account_groups
WHEN NEW.pending_confirmation=0 AND OLD.pending_confirmation<>0 BEGIN
    INSERT INTO attachment_worker_demand
        SELECT *,randomblob(16) FROM attachment_worker_eligible
        WHERE group_id_hex=NEW.group_id_hex
        ON CONFLICT(group_id_hex,message_id_hex,attachment_index)
        DO UPDATE SET generation=excluded.generation;
END;
CREATE TRIGGER attachment_acquisition_priority_insert AFTER INSERT ON attachment_acquisition BEGIN
 UPDATE attachment_acquisition SET priority_at=COALESCE((SELECT received_at FROM attachment_history
 WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex AND attachment_index=NEW.attachment_index),0) WHERE token=NEW.token;
END;
CREATE TRIGGER local_submission_source_deleted AFTER DELETE ON app_events BEGIN
            DELETE FROM local_message_submissions
            WHERE group_id_hex = OLD.group_id_hex AND message_id_hex = OLD.message_id_hex;
        END;
CREATE TRIGGER attachment_acquisition_priority_update AFTER UPDATE OF received_at ON attachment_history BEGIN
            UPDATE attachment_acquisition SET priority_at=NEW.received_at
            WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex
                AND attachment_index=NEW.attachment_index AND explicit_request=0;
        END;
CREATE TRIGGER outgoing_upload_bytes_added AFTER INSERT ON outgoing_attachment_uploads BEGIN
        UPDATE attachment_retention_usage SET byte_count=byte_count+length(NEW.bytes) WHERE id=1;
    END;
CREATE TRIGGER outgoing_upload_bytes_changed AFTER UPDATE OF bytes ON outgoing_attachment_uploads BEGIN
        UPDATE attachment_retention_usage SET byte_count=byte_count-length(OLD.bytes)+length(NEW.bytes) WHERE id=1;
    END;
CREATE TRIGGER outgoing_upload_bytes_removed AFTER DELETE ON outgoing_attachment_uploads BEGIN
        UPDATE attachment_retention_usage SET byte_count=byte_count-length(OLD.bytes) WHERE id=1;
    END;
CREATE TRIGGER attachment_emoji_tags_changed AFTER UPDATE OF tags_json ON message_timeline
        WHEN OLD.tags_json IS NOT NEW.tags_json AND EXISTS (
            SELECT 1 FROM attachment_history WHERE group_id_hex=NEW.group_id_hex
                AND message_id_hex=NEW.message_id_hex AND visible=1
        ) BEGIN
            UPDATE attachment_history_versions SET revision=revision+1 WHERE group_id_hex=NEW.group_id_hex;
        END;
CREATE TRIGGER outgoing_upload_body_added AFTER INSERT ON outgoing_attachment_upload_bodies BEGIN
        UPDATE attachment_retention_usage SET byte_count=byte_count+NEW.byte_len WHERE id=1;
    END;
CREATE TRIGGER outgoing_upload_body_removed AFTER DELETE ON outgoing_attachment_upload_bodies BEGIN
        UPDATE attachment_retention_usage SET byte_count=byte_count-OLD.byte_len WHERE id=1;
    END;
CREATE TRIGGER outgoing_upload_body_immutable BEFORE UPDATE ON outgoing_attachment_upload_bodies BEGIN
        SELECT RAISE(ABORT,'outgoing upload body is immutable');
    END;
CREATE TRIGGER attachment_body_metadata_insert BEFORE INSERT ON retained_attachment_bytes
        WHEN NOT (typeof(NEW.byte_len)='integer' AND NEW.byte_len BETWEEN -1 AND 536870912
            AND (NEW.byte_len=-1 OR length(NEW.bytes)=NEW.byte_len)) BEGIN
            SELECT RAISE(ABORT,'invalid retained body length');
        END;
CREATE TRIGGER attachment_body_metadata_update BEFORE UPDATE OF bytes,byte_len ON retained_attachment_bytes
        WHEN NOT (typeof(NEW.byte_len)='integer' AND NEW.byte_len BETWEEN -1 AND 536870912
            AND (NEW.byte_len=-1 OR length(NEW.bytes)=NEW.byte_len)) BEGIN
            SELECT RAISE(ABORT,'invalid retained body length');
        END;
CREATE TRIGGER attachment_bytes_added AFTER INSERT ON retained_attachment_bytes BEGIN
            UPDATE retained_attachment_bytes SET byte_len=length(NEW.bytes)
                WHERE token=NEW.token AND NEW.byte_len<0;
            UPDATE attachment_retention_usage SET byte_count=byte_count+
                CASE WHEN NEW.byte_len<0 THEN length(NEW.bytes) ELSE NEW.byte_len END WHERE id=1;
        END;
CREATE TRIGGER attachment_bytes_removed BEFORE DELETE ON retained_attachment_bytes BEGIN
            UPDATE attachment_retention_usage SET byte_count=byte_count-
                CASE WHEN OLD.byte_len<0 THEN
                    (SELECT length(bytes) FROM retained_attachment_bytes WHERE token=OLD.token)
                ELSE OLD.byte_len END WHERE id=1;
        END;
CREATE TRIGGER attachment_bytes_updated BEFORE UPDATE OF bytes ON retained_attachment_bytes BEGIN
            UPDATE attachment_retention_usage SET byte_count=byte_count-
                CASE WHEN OLD.byte_len<0 THEN
                    (SELECT length(bytes) FROM retained_attachment_bytes WHERE token=OLD.token)
                ELSE OLD.byte_len END+
                CASE WHEN NEW.byte_len<0 THEN length(NEW.bytes) ELSE NEW.byte_len END WHERE id=1;
        END;
CREATE TRIGGER retained_file_identity_immutable BEFORE UPDATE OF token,nonce,attempt,byte_len ON retained_attachment_files BEGIN
            SELECT RAISE(ABORT,'retained file identity is immutable');
        END;
CREATE TRIGGER outgoing_file_identity_immutable BEFORE UPDATE OF token,nonce,byte_len ON outgoing_attachment_upload_files BEGIN
            SELECT RAISE(ABORT,'outgoing file identity is immutable');
        END;
CREATE TRIGGER attachment_file_chunk_update_immutable BEFORE UPDATE ON retained_attachment_chunks
        WHEN EXISTS(SELECT 1 FROM retained_attachment_files WHERE nonce=OLD.token AND completed=1)
            OR EXISTS(SELECT 1 FROM outgoing_attachment_upload_files WHERE nonce=OLD.token AND completed=1) BEGIN
            SELECT RAISE(ABORT,'verified file chunks are immutable');
        END;
CREATE TRIGGER attachment_file_chunk_insert_immutable BEFORE INSERT ON retained_attachment_chunks
        WHEN EXISTS(SELECT 1 FROM retained_attachment_files WHERE nonce=NEW.token AND completed=1)
            OR EXISTS(SELECT 1 FROM outgoing_attachment_upload_files WHERE nonce=NEW.token AND completed=1) BEGIN
            SELECT RAISE(ABORT,'verified file chunks are immutable');
        END;
CREATE TRIGGER attachment_file_chunk_delete_immutable BEFORE DELETE ON retained_attachment_chunks
        WHEN EXISTS(SELECT 1 FROM retained_attachment_files WHERE nonce=OLD.token AND completed=1)
            OR EXISTS(SELECT 1 FROM outgoing_attachment_upload_files WHERE nonce=OLD.token AND completed=1) BEGIN
            SELECT RAISE(ABORT,'verified file chunks are immutable');
        END;
CREATE TRIGGER outgoing_file_added AFTER INSERT ON outgoing_attachment_upload_files BEGIN
            UPDATE attachment_retention_usage SET byte_count=byte_count+NEW.byte_len WHERE id=1;
        END;
CREATE TRIGGER outgoing_file_removed AFTER DELETE ON outgoing_attachment_upload_files BEGIN
            UPDATE attachment_retention_usage SET byte_count=byte_count-OLD.byte_len WHERE id=1;
            DELETE FROM attachment_chunk_bodies WHERE nonce=OLD.nonce
                AND NOT EXISTS(SELECT 1 FROM retained_attachment_files WHERE nonce=OLD.nonce)
                AND NOT EXISTS(SELECT 1 FROM outgoing_attachment_upload_files WHERE nonce=OLD.nonce);
        END;
CREATE TRIGGER unfinished_file_attempt_changed AFTER UPDATE OF state,attempt ON attachment_acquisition
        WHEN NEW.state<>1 OR NEW.attempt IS NOT OLD.attempt BEGIN
            DELETE FROM retained_attachment_bytes WHERE token=NEW.token AND EXISTS(
                SELECT 1 FROM retained_attachment_files f WHERE f.token=NEW.token AND f.completed=0);
        END;
CREATE TRIGGER retained_file_added AFTER INSERT ON retained_attachment_files BEGIN
            UPDATE attachment_retention_usage SET byte_count=byte_count+NEW.byte_len WHERE id=1;
        END;
CREATE TRIGGER retained_file_removed AFTER DELETE ON retained_attachment_files BEGIN
            UPDATE attachment_retention_usage SET byte_count=byte_count-OLD.byte_len WHERE id=1;
            DELETE FROM attachment_chunk_bodies WHERE nonce=OLD.nonce
                AND NOT EXISTS(SELECT 1 FROM retained_attachment_files WHERE nonce=OLD.nonce)
                AND NOT EXISTS(SELECT 1 FROM outgoing_attachment_upload_files WHERE nonce=OLD.nonce);
        END;
CREATE TRIGGER account_attachment_retention_added AFTER INSERT ON attachment_history BEGIN
            UPDATE attachment_history SET retention_expires_at=(SELECT a.retention_expires_at FROM app_events a WHERE a.group_id_hex=NEW.group_id_hex AND a.message_id_hex=NEW.message_id_hex)
            WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex AND attachment_index=NEW.attachment_index;
        END;
CREATE TRIGGER account_attachment_history_added AFTER INSERT ON attachment_history_versions BEGIN
            UPDATE account_attachment_history_version SET additions=additions+NEW.additions WHERE id=1;
        END;
CREATE TRIGGER account_attachment_history_changed AFTER UPDATE ON attachment_history_versions BEGIN
            UPDATE account_attachment_history_version SET
                revision=revision+CASE WHEN NEW.revision IS NOT OLD.revision OR NEW.generation IS NOT OLD.generation THEN 1 ELSE 0 END,
                additions=additions+CASE WHEN NEW.additions IS NOT OLD.additions THEN 1 ELSE 0 END WHERE id=1;
        END;
CREATE TRIGGER account_attachment_history_removed AFTER DELETE ON attachment_history_versions BEGIN
            UPDATE account_attachment_history_version SET revision=revision+1 WHERE id=1;
        END;
CREATE TRIGGER account_attachment_retention_changed AFTER UPDATE OF retention_expires_at ON app_events
        WHEN OLD.retention_expires_at IS NOT NEW.retention_expires_at AND EXISTS(SELECT 1 FROM attachment_history h
            WHERE h.group_id_hex=NEW.group_id_hex AND h.message_id_hex=NEW.message_id_hex) BEGIN
            UPDATE attachment_history SET retention_expires_at=NEW.retention_expires_at WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex;
            UPDATE account_attachment_history_version SET revision=revision+1 WHERE id=1;
        END;
CREATE TRIGGER attachment_partial_terminal AFTER UPDATE OF state ON attachment_acquisition
        WHEN NEW.state=3 OR (NEW.state=5 AND NEW.permission_paused=0)
            OR (NEW.state=4 AND NEW.cancelled=0 AND NEW.storage_blocked_headroom IS NULL) BEGIN
            DELETE FROM attachment_partial WHERE token=NEW.token;
        END;
CREATE TRIGGER media_file_refs_ready BEFORE INSERT ON media_file_refs
        WHEN (SELECT state FROM media_files WHERE id=NEW.file_id) IS NOT 1 BEGIN
            SELECT RAISE(ABORT,'media file reference requires a ready file');
        END;
CREATE TRIGGER media_files_store_reset AFTER UPDATE OF store_epoch ON chat_presentation_meta
        WHEN OLD.store_epoch IS NOT NEW.store_epoch BEGIN
            DELETE FROM media_file_refs;
            DELETE FROM media_files;
        END;
CREATE TRIGGER outgoing_upload_staged_released AFTER DELETE ON outgoing_attachment_uploads
        WHEN OLD.file_id IS NOT NULL BEGIN
            DELETE FROM media_files WHERE id=OLD.file_id AND (state=3 OR (state IN (1,2)
                AND NOT EXISTS(SELECT 1 FROM media_file_refs WHERE file_id=OLD.file_id)
                AND NOT EXISTS(SELECT 1 FROM outgoing_attachment_uploads WHERE file_id=OLD.file_id)));
        END;
CREATE TRIGGER outgoing_upload_staged_replaced AFTER UPDATE OF file_id ON outgoing_attachment_uploads
        WHEN OLD.file_id IS NOT NULL AND OLD.file_id IS NOT NEW.file_id BEGIN
            DELETE FROM media_files WHERE id=OLD.file_id AND (state=3 OR (state IN (1,2)
                AND NOT EXISTS(SELECT 1 FROM media_file_refs WHERE file_id=OLD.file_id)
                AND NOT EXISTS(SELECT 1 FROM outgoing_attachment_uploads WHERE file_id=OLD.file_id)));
        END;
CREATE TRIGGER media_file_refs_last AFTER DELETE ON media_file_refs
        WHEN NOT EXISTS(SELECT 1 FROM media_file_refs WHERE file_id=OLD.file_id)
            AND NOT EXISTS(SELECT 1 FROM outgoing_attachment_uploads WHERE file_id=OLD.file_id) BEGIN
            DELETE FROM media_files WHERE id=OLD.file_id AND state IN (1,2);
        END;
CREATE TRIGGER avatar_file_refs_ready BEFORE INSERT ON avatar_file_refs
        WHEN (SELECT state = 1 AND category = 2 FROM media_files WHERE id = NEW.file_id)
            IS NOT 1 BEGIN
            SELECT RAISE(ABORT, 'avatar file reference requires a ready cache file');
        END;
CREATE TRIGGER avatar_file_refs_last AFTER DELETE ON avatar_file_refs
        WHEN NOT EXISTS(SELECT 1 FROM avatar_file_refs WHERE file_id = OLD.file_id) BEGIN
            DELETE FROM media_files WHERE id = OLD.file_id AND category = 2 AND state IN (1, 2);
        END;
CREATE TRIGGER avatar_file_source_changed BEFORE UPDATE OF token ON avatar_assets
        WHEN OLD.token IS NOT NEW.token BEGIN
            DELETE FROM avatar_file_refs WHERE token = OLD.token;
        END;
CREATE TRIGGER avatar_acquisition_source_changed BEFORE UPDATE OF token ON avatar_assets
        WHEN OLD.token IS NOT NEW.token BEGIN
            DELETE FROM avatar_acquisition WHERE token = OLD.token;
        END;
CREATE TRIGGER avatar_acquisition_repair AFTER UPDATE OF digest ON avatar_assets
        WHEN OLD.digest IS NOT NULL AND NEW.digest IS NULL BEGIN
            UPDATE avatar_acquisition SET state = 1, due = 0, attempt = NULL WHERE token = NEW.token;
        END;
CREATE TRIGGER avatar_identity_evicted AFTER DELETE ON avatar_assets BEGIN
            DELETE FROM avatar_identity_demand WHERE owner_key = OLD.owner_key;
        END;
CREATE TRIGGER avatar_cache_store_reset AFTER UPDATE OF store_epoch ON chat_presentation_meta
        WHEN OLD.store_epoch IS NOT NEW.store_epoch BEGIN
            DELETE FROM avatar_assets;
        END;
CREATE TRIGGER avatar_chat_deleted BEFORE DELETE ON chat_list_rows BEGIN
            DELETE FROM avatar_assets WHERE owner_key = 'chat:' || lower(hex(OLD.presentation_row_epoch))
                OR owner_key IN (SELECT owner_key FROM avatar_identity_demand WHERE group_id_hex = OLD.group_id_hex);
        END;
CREATE TRIGGER account_recovery_attempts_reset
            AFTER UPDATE OF state ON account_recovery_obligations
            WHEN NEW.state != 0 AND (NEW.recovery_attempts != 0 OR NEW.recovery_admitted_high != 0)
        BEGIN
            UPDATE account_recovery_obligations SET recovery_attempts = 0, recovery_admitted_high = 0
            WHERE id = NEW.id;
        END;
CREATE TRIGGER chat_list_keys_chat_list_rows_INSERT
                AFTER INSERT ON chat_list_rows  BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE group_id_hex = NEW.group_id_hex; UPDATE chat_list_rows SET list_pin_ordinal = COALESCE((SELECT ordinal FROM chat_pin_positions WHERE group_id_hex = chat_list_rows.group_id_hex), -1),
        list_pin_position = (SELECT (SELECT count(*) FROM chat_pin_positions earlier WHERE earlier.ordinal < pin.ordinal) FROM chat_pin_positions pin WHERE pin.group_id_hex = chat_list_rows.group_id_hex) WHERE group_id_hex = NEW.group_id_hex; END;
CREATE TRIGGER chat_list_keys_chat_list_rows_UPDATE
                AFTER UPDATE OF group_id_hex, archived, pending_confirmation, self_membership, unread_count, manually_marked_unread ON chat_list_rows WHEN OLD.group_id_hex IS NOT NEW.group_id_hex OR OLD.archived IS NOT NEW.archived OR OLD.pending_confirmation IS NOT NEW.pending_confirmation OR OLD.self_membership IS NOT NEW.self_membership OR OLD.unread_count IS NOT NEW.unread_count OR OLD.manually_marked_unread IS NOT NEW.manually_marked_unread BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE group_id_hex IN (OLD.group_id_hex, NEW.group_id_hex); UPDATE chat_list_rows SET list_pin_ordinal = COALESCE((SELECT ordinal FROM chat_pin_positions WHERE group_id_hex = chat_list_rows.group_id_hex), -1),
        list_pin_position = (SELECT (SELECT count(*) FROM chat_pin_positions earlier WHERE earlier.ordinal < pin.ordinal) FROM chat_pin_positions pin WHERE pin.group_id_hex = chat_list_rows.group_id_hex) WHERE group_id_hex IN (OLD.group_id_hex, NEW.group_id_hex) AND OLD.group_id_hex IS NOT NEW.group_id_hex; END;
CREATE TRIGGER chat_list_keys_account_groups_INSERT
                AFTER INSERT ON account_groups  BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE group_id_hex = NEW.group_id_hex;  END;
CREATE TRIGGER chat_list_keys_account_groups_UPDATE
                AFTER UPDATE OF group_id_hex, archived, pending_confirmation, self_membership ON account_groups WHEN OLD.group_id_hex IS NOT NEW.group_id_hex OR OLD.archived IS NOT NEW.archived OR OLD.pending_confirmation IS NOT NEW.pending_confirmation OR OLD.self_membership IS NOT NEW.self_membership BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE group_id_hex IN (OLD.group_id_hex, NEW.group_id_hex);  END;
CREATE TRIGGER chat_list_keys_account_groups_DELETE
                AFTER DELETE ON account_groups  BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE group_id_hex = OLD.group_id_hex;  END;
CREATE TRIGGER chat_list_keys_cgka_leave_requests_INSERT
                AFTER INSERT ON cgka_leave_requests  BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE lower(group_id_hex) = lower(hex(NEW.group_id));  END;
CREATE TRIGGER chat_list_keys_cgka_leave_requests_UPDATE
                AFTER UPDATE OF group_id, record ON cgka_leave_requests WHEN OLD.group_id IS NOT NEW.group_id OR OLD.record IS NOT NEW.record BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE lower(group_id_hex) IN (lower(hex(OLD.group_id)), lower(hex(NEW.group_id)));  END;
CREATE TRIGGER chat_list_keys_cgka_leave_requests_DELETE
                AFTER DELETE ON cgka_leave_requests  BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE lower(group_id_hex) = lower(hex(OLD.group_id));  END;
CREATE TRIGGER chat_list_keys_cgka_disband_requests_INSERT
                AFTER INSERT ON cgka_disband_requests  BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE lower(group_id_hex) = lower(hex(NEW.group_id));  END;
CREATE TRIGGER chat_list_keys_cgka_disband_requests_UPDATE
                AFTER UPDATE OF group_id, record ON cgka_disband_requests WHEN OLD.group_id IS NOT NEW.group_id OR OLD.record IS NOT NEW.record BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE lower(group_id_hex) IN (lower(hex(OLD.group_id)), lower(hex(NEW.group_id)));  END;
CREATE TRIGGER chat_list_keys_cgka_disband_requests_DELETE
                AFTER DELETE ON cgka_disband_requests  BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE lower(group_id_hex) = lower(hex(OLD.group_id));  END;
CREATE TRIGGER chat_list_keys_cgka_disband_candidates_INSERT
                AFTER INSERT ON cgka_disband_candidates  BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE lower(group_id_hex) = lower(hex(NEW.group_id));  END;
CREATE TRIGGER chat_list_keys_cgka_disband_candidates_UPDATE
                AFTER UPDATE OF group_id, commit_id ON cgka_disband_candidates WHEN OLD.group_id IS NOT NEW.group_id OR OLD.commit_id IS NOT NEW.commit_id BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE lower(group_id_hex) IN (lower(hex(OLD.group_id)), lower(hex(NEW.group_id)));  END;
CREATE TRIGGER chat_list_keys_cgka_disband_candidates_DELETE
                AFTER DELETE ON cgka_disband_candidates  BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE lower(group_id_hex) = lower(hex(OLD.group_id));  END;
CREATE TRIGGER chat_list_keys_cgka_disband_tombstones_INSERT
                AFTER INSERT ON cgka_disband_tombstones  BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE lower(group_id_hex) = lower(hex(NEW.group_id));  END;
CREATE TRIGGER chat_list_keys_cgka_disband_tombstones_UPDATE
                AFTER UPDATE OF group_id ON cgka_disband_tombstones WHEN OLD.group_id IS NOT NEW.group_id BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE lower(group_id_hex) IN (lower(hex(OLD.group_id)), lower(hex(NEW.group_id)));  END;
CREATE TRIGGER chat_list_keys_cgka_disband_tombstones_DELETE
                AFTER DELETE ON cgka_disband_tombstones  BEGIN UPDATE chat_list_rows SET
        list_scope = CASE WHEN COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END) THEN 2 WHEN COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived) != 0 THEN 1 ELSE 0 END,
        list_unread = (COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) WHERE lower(group_id_hex) = lower(hex(OLD.group_id));  END;
CREATE TRIGGER imported_media_file_keys_scrub BEFORE DELETE ON app_events BEGIN
    UPDATE imported_media_file_keys SET file_key = zeroblob(32)
    WHERE group_id_hex = OLD.group_id_hex AND message_id_hex = OLD.message_id_hex;
END;
CREATE TRIGGER reaction_attachment_event_removed AFTER DELETE ON app_events WHEN OLD.kind=7 BEGIN
    DELETE FROM attachment_history WHERE group_id_hex=OLD.group_id_hex AND message_id_hex=OLD.message_id_hex;
END;
CREATE TRIGGER reaction_attachment_kind_changed AFTER UPDATE OF kind ON app_events
WHEN OLD.kind=7 AND NEW.kind<>7 BEGIN
    DELETE FROM attachment_history WHERE group_id_hex=OLD.group_id_hex AND message_id_hex=OLD.message_id_hex;
END;
CREATE TRIGGER reaction_attachment_emoji_changed AFTER UPDATE OF tags_json ON app_events
WHEN NEW.kind=7 AND OLD.tags_json IS NOT NEW.tags_json AND EXISTS (
    SELECT 1 FROM attachment_history WHERE group_id_hex=NEW.group_id_hex
        AND message_id_hex=NEW.message_id_hex AND visible=1
) BEGIN
    UPDATE attachment_history_versions SET revision=revision+1 WHERE group_id_hex=NEW.group_id_hex;
END;
CREATE TRIGGER chat_list_kind_row_inserted AFTER INSERT ON chat_list_rows BEGIN
             UPDATE chat_list_rows SET list_kind = CASE WHEN trim(chat_list_rows.group_name, '	
                  　') != '' THEN 2
         ELSE COALESCE((SELECT CASE
                 WHEN kind_group.member_count IS NULL OR kind_group.member_count < 0 THEN 0
                 WHEN kind_group.member_count = 2 THEN 1
                 ELSE 2 END
             FROM account_groups AS kind_group
             WHERE kind_group.group_id_hex = chat_list_rows.group_id_hex), 0) END WHERE group_id_hex = NEW.group_id_hex;
         END;
CREATE TRIGGER chat_list_kind_row_updated AFTER UPDATE OF group_id_hex, group_name ON chat_list_rows
         WHEN OLD.group_id_hex IS NOT NEW.group_id_hex OR OLD.group_name IS NOT NEW.group_name BEGIN
             UPDATE chat_list_rows SET list_kind = CASE WHEN trim(chat_list_rows.group_name, '	
                  　') != '' THEN 2
         ELSE COALESCE((SELECT CASE
                 WHEN kind_group.member_count IS NULL OR kind_group.member_count < 0 THEN 0
                 WHEN kind_group.member_count = 2 THEN 1
                 ELSE 2 END
             FROM account_groups AS kind_group
             WHERE kind_group.group_id_hex = chat_list_rows.group_id_hex), 0) END WHERE group_id_hex = NEW.group_id_hex;
         END;
CREATE TRIGGER chat_list_kind_group_inserted AFTER INSERT ON account_groups BEGIN
             UPDATE chat_list_rows SET list_kind = CASE WHEN trim(chat_list_rows.group_name, '	
                  　') != '' THEN 2
         ELSE COALESCE((SELECT CASE
                 WHEN kind_group.member_count IS NULL OR kind_group.member_count < 0 THEN 0
                 WHEN kind_group.member_count = 2 THEN 1
                 ELSE 2 END
             FROM account_groups AS kind_group
             WHERE kind_group.group_id_hex = chat_list_rows.group_id_hex), 0) END WHERE group_id_hex = NEW.group_id_hex;
         END;
CREATE TRIGGER chat_list_kind_group_updated AFTER UPDATE OF group_id_hex, member_count ON account_groups
         WHEN OLD.group_id_hex IS NOT NEW.group_id_hex OR OLD.member_count IS NOT NEW.member_count BEGIN
             UPDATE chat_list_rows SET list_kind = CASE WHEN trim(chat_list_rows.group_name, '	
                  　') != '' THEN 2
         ELSE COALESCE((SELECT CASE
                 WHEN kind_group.member_count IS NULL OR kind_group.member_count < 0 THEN 0
                 WHEN kind_group.member_count = 2 THEN 1
                 ELSE 2 END
             FROM account_groups AS kind_group
             WHERE kind_group.group_id_hex = chat_list_rows.group_id_hex), 0) END WHERE group_id_hex IN (OLD.group_id_hex, NEW.group_id_hex);
         END;
CREATE TRIGGER chat_list_kind_group_deleted AFTER DELETE ON account_groups BEGIN
             UPDATE chat_list_rows SET list_kind = CASE WHEN trim(chat_list_rows.group_name, '	
                  　') != '' THEN 2
         ELSE COALESCE((SELECT CASE
                 WHEN kind_group.member_count IS NULL OR kind_group.member_count < 0 THEN 0
                 WHEN kind_group.member_count = 2 THEN 1
                 ELSE 2 END
             FROM account_groups AS kind_group
             WHERE kind_group.group_id_hex = chat_list_rows.group_id_hex), 0) END WHERE group_id_hex = OLD.group_id_hex;
         END;
CREATE TRIGGER chat_presentation_value_changed AFTER UPDATE OF presentation_json ON chat_list_rows
WHEN OLD.presentation_json IS NOT NULL AND NEW.presentation_json IS NULL BEGIN
    UPDATE chat_presentation_meta SET revision = revision + 1 WHERE id = 1;
    DELETE FROM chat_presentation_dependencies WHERE group_id_hex = NEW.group_id_hex;
END;
CREATE TRIGGER chat_presentation_group_changed AFTER UPDATE ON account_groups
WHEN OLD.profile_name IS NOT NEW.profile_name
  OR OLD.profile_description IS NOT NEW.profile_description
  OR OLD.member_count IS NOT NEW.member_count
  OR OLD.self_membership IS NOT NEW.self_membership
  OR OLD.image_hash_hex IS NOT NEW.image_hash_hex
  OR OLD.image_key_hex IS NOT NEW.image_key_hex
  OR OLD.image_nonce_hex IS NOT NEW.image_nonce_hex
  OR OLD.image_upload_key_hex IS NOT NEW.image_upload_key_hex
  OR OLD.image_media_type IS NOT NEW.image_media_type
BEGIN
    UPDATE chat_list_rows SET presentation_json = CASE
            WHEN OLD.member_count IS NOT NEW.member_count OR OLD.self_membership IS NOT NEW.self_membership
              OR (trim(OLD.profile_name) != '' AND trim(NEW.profile_name) = '')
              OR (OLD.image_hash_hex != '' AND coalesce(NEW.image_hash_hex, '') = '')
              OR (OLD.image_key_hex != '' AND coalesce(NEW.image_key_hex, '') = '')
              OR (OLD.image_nonce_hex != '' AND coalesce(NEW.image_nonce_hex, '') = '')
              OR (OLD.image_upload_key_hex != '' AND coalesce(NEW.image_upload_key_hex, '') = '')
            THEN NULL ELSE presentation_json END,
        presentation_source_revision = presentation_source_revision + 1
        WHERE group_id_hex = NEW.group_id_hex;
    DELETE FROM chat_presentation_dependencies WHERE group_id_hex = NEW.group_id_hex
        AND (OLD.member_count IS NOT NEW.member_count OR OLD.self_membership IS NOT NEW.self_membership);
    DELETE FROM chat_presentation_members WHERE group_id_hex = NEW.group_id_hex
        AND (OLD.member_count IS NOT NEW.member_count OR OLD.self_membership IS NOT NEW.self_membership);
END;
CREATE TRIGGER attachment_source_insert AFTER INSERT ON message_timeline
        WHEN NEW.kind IN (9,1111) AND NEW.media_json IS NOT NULL AND NEW.deleted=0 AND NEW.invalidation_status IS NULL
         AND (NEW.source_message_id_hex IS NOT NULL OR EXISTS(
             SELECT 1 FROM app_event_imports i
             WHERE i.group_id_hex=NEW.group_id_hex AND i.message_id_hex=NEW.message_id_hex)) BEGIN
            INSERT INTO attachment_history(group_id_hex,message_id_hex,attachment_index,source_message_id_hex,
                source_epoch,sender,timeline_at,received_at,order_class,order_primary,order_phase,order_at,slot_json,visible)
            SELECT * FROM attachment_history_source WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex;
        END;
CREATE TRIGGER message_draft_attachment_file_released
        AFTER DELETE ON message_draft_attachments WHEN OLD.file_id IS NOT NULL BEGIN
            DELETE FROM media_files WHERE id=OLD.file_id AND state IN (2,3);
        END;
CREATE TRIGGER message_draft_attachment_file_replaced
        AFTER UPDATE OF file_id ON message_draft_attachments
        WHEN OLD.file_id IS NOT NULL AND OLD.file_id IS NOT NEW.file_id BEGIN
            DELETE FROM media_files WHERE id=OLD.file_id AND state IN (2,3);
        END;
CREATE TRIGGER message_draft_group_insert AFTER INSERT ON account_groups BEGIN
            UPDATE message_draft_revision_clock SET revision = revision + 1;
            INSERT INTO message_draft_revisions (group_id_hex, revision, composition)
                SELECT NEW.group_id_hex, revision, revision FROM message_draft_revision_clock;
        END;
CREATE TRIGGER message_draft_composition_ended AFTER DELETE ON message_drafts BEGIN
            UPDATE message_draft_revision_clock SET revision = revision + 1;
            UPDATE message_draft_revisions
               SET composition = (SELECT revision FROM message_draft_revision_clock)
             WHERE group_id_hex = OLD.group_id_hex;
        END;
CREATE TRIGGER attachment_body_removal_bounded AFTER INSERT ON attachment_body_removals BEGIN
            UPDATE attachment_body_removal_meta SET high_water=NEW.sequence WHERE id=1;
            DELETE FROM attachment_body_removals WHERE sequence<=NEW.sequence-4096;
        END;
CREATE TRIGGER attachment_body_removal_reset BEFORE UPDATE OF store_epoch ON chat_presentation_meta
        WHEN OLD.store_epoch IS NOT NEW.store_epoch BEGIN
            DELETE FROM attachment_body_removals;
        END;
CREATE TRIGGER attachment_body_acquisition_removed BEFORE DELETE ON attachment_acquisition
        WHEN OLD.state=3 BEGIN
            INSERT INTO attachment_body_removals(sequence,group_id_hex,message_id_hex,source_message_id_hex,attachment_index,state)
            SELECT (SELECT high_water FROM attachment_body_removal_meta WHERE id=1)+row_number() OVER(),
        q.group_id_hex,q.message_id_hex,q.source_message_id_hex,q.attachment_index,coalesce((SELECT CASE reason WHEN 1 THEN 0 ELSE 1 END
                FROM attachment_removal_suppression s WHERE s.group_id_hex=q.group_id_hex
                AND s.message_id_hex=q.message_id_hex AND s.attachment_index=q.attachment_index),3)
            FROM attachment_acquisition q WHERE q.token=OLD.token AND (EXISTS(SELECT 1 FROM retained_attachment_bytes b WHERE b.token=q.token
        AND NOT EXISTS(SELECT 1 FROM retained_attachment_files f WHERE f.token=q.token AND f.completed=0)) OR EXISTS(SELECT 1 FROM media_file_refs mr JOIN media_files mf ON mf.id=mr.file_id
        WHERE mr.token=q.token AND mf.state=1));
        END;
CREATE TRIGGER attachment_body_source_hidden AFTER UPDATE OF visible ON attachment_history
        WHEN OLD.visible=1 AND NEW.visible=0 BEGIN
            INSERT INTO attachment_body_removals(sequence,group_id_hex,message_id_hex,source_message_id_hex,attachment_index,state)
            SELECT (SELECT high_water FROM attachment_body_removal_meta WHERE id=1)+row_number() OVER(),
        q.group_id_hex,q.message_id_hex,q.source_message_id_hex,q.attachment_index,3 FROM attachment_acquisition q
            WHERE q.group_id_hex=NEW.group_id_hex AND q.message_id_hex=NEW.message_id_hex
                AND q.attachment_index=NEW.attachment_index AND q.state=3 AND (EXISTS(SELECT 1 FROM retained_attachment_bytes b WHERE b.token=q.token
        AND NOT EXISTS(SELECT 1 FROM retained_attachment_files f WHERE f.token=q.token AND f.completed=0)) OR EXISTS(SELECT 1 FROM media_file_refs mr JOIN media_files mf ON mf.id=mr.file_id
        WHERE mr.token=q.token AND mf.state=1));
        END;
CREATE TRIGGER attachment_body_legacy_removed BEFORE DELETE ON retained_attachment_bytes BEGIN
            INSERT INTO attachment_body_removals(sequence,group_id_hex,message_id_hex,source_message_id_hex,attachment_index,state)
            SELECT (SELECT high_water FROM attachment_body_removal_meta WHERE id=1)+row_number() OVER(),
        q.group_id_hex,q.message_id_hex,q.source_message_id_hex,q.attachment_index,3 FROM attachment_acquisition q
            WHERE q.token=OLD.token AND q.state=3 AND EXISTS(SELECT 1 FROM retained_attachment_bytes b WHERE b.token=q.token
        AND NOT EXISTS(SELECT 1 FROM retained_attachment_files f WHERE f.token=q.token AND f.completed=0)) AND NOT EXISTS(SELECT 1 FROM media_file_refs mr JOIN media_files mf ON mf.id=mr.file_id
        WHERE mr.token=q.token AND mf.state=1);
        END;
CREATE TRIGGER attachment_body_file_removed AFTER DELETE ON retained_attachment_files
        WHEN OLD.completed=1 BEGIN
            INSERT INTO attachment_body_removals(sequence,group_id_hex,message_id_hex,source_message_id_hex,attachment_index,state)
            SELECT (SELECT high_water FROM attachment_body_removal_meta WHERE id=1)+row_number() OVER(),
        q.group_id_hex,q.message_id_hex,q.source_message_id_hex,q.attachment_index,3 FROM attachment_acquisition q
            WHERE q.token=OLD.token AND q.state=3
                AND EXISTS(SELECT 1 FROM retained_attachment_bytes b WHERE b.token=q.token)
                AND NOT EXISTS(SELECT 1 FROM media_file_refs mr JOIN media_files mf ON mf.id=mr.file_id
        WHERE mr.token=q.token AND mf.state=1);
        END;
CREATE TRIGGER attachment_body_media_detached BEFORE DELETE ON media_file_refs BEGIN
            INSERT INTO attachment_body_removals(sequence,group_id_hex,message_id_hex,source_message_id_hex,attachment_index,state)
            SELECT (SELECT high_water FROM attachment_body_removal_meta WHERE id=1)+row_number() OVER(),
        q.group_id_hex,q.message_id_hex,q.source_message_id_hex,q.attachment_index,3 FROM attachment_acquisition q
            WHERE q.token=OLD.token AND q.state=3
                AND EXISTS(SELECT 1 FROM media_files mf WHERE mf.id=OLD.file_id AND mf.state=1)
                AND NOT EXISTS(SELECT 1 FROM retained_attachment_bytes b WHERE b.token=q.token
        AND NOT EXISTS(SELECT 1 FROM retained_attachment_files f WHERE f.token=q.token AND f.completed=0));
        END;
CREATE TRIGGER attachment_body_media_lost AFTER UPDATE OF state ON media_files
        WHEN OLD.state=1 AND NEW.state<>1 BEGIN
            INSERT INTO attachment_body_removals(sequence,group_id_hex,message_id_hex,source_message_id_hex,attachment_index,state)
            SELECT (SELECT high_water FROM attachment_body_removal_meta WHERE id=1)+row_number() OVER(),
        q.group_id_hex,q.message_id_hex,q.source_message_id_hex,q.attachment_index,3 FROM media_file_refs mr JOIN attachment_acquisition q ON q.token=mr.token
            WHERE mr.file_id=NEW.id AND q.state=3 AND NOT EXISTS(SELECT 1 FROM retained_attachment_bytes b WHERE b.token=q.token
        AND NOT EXISTS(SELECT 1 FROM retained_attachment_files f WHERE f.token=q.token AND f.completed=0));
        END;
CREATE TRIGGER attachment_body_completed_unretained AFTER UPDATE ON attachment_acquisition
        WHEN (NEW.automatic_history=1 AND NEW.body_completed=1 AND NEW.state NOT IN (1,3)
         AND NEW.cancelled=0 AND NOT (NEW.state=4 AND NEW.storage_blocked_headroom IS NOT NULL)) AND NOT (OLD.automatic_history=1 AND OLD.body_completed=1 AND OLD.state NOT IN (1,3)
         AND OLD.cancelled=0 AND NOT (OLD.state=4 AND OLD.storage_blocked_headroom IS NOT NULL)) BEGIN
            INSERT INTO attachment_body_removals(sequence,group_id_hex,message_id_hex,source_message_id_hex,attachment_index,state)
            SELECT (SELECT high_water FROM attachment_body_removal_meta WHERE id=1)+row_number() OVER(),
        q.group_id_hex,q.message_id_hex,q.source_message_id_hex,q.attachment_index,2 FROM attachment_acquisition q
            WHERE q.token=NEW.token AND NOT EXISTS(SELECT 1 FROM retained_attachment_bytes b WHERE b.token=q.token
        AND NOT EXISTS(SELECT 1 FROM retained_attachment_files f WHERE f.token=q.token AND f.completed=0)) AND NOT EXISTS(SELECT 1 FROM media_file_refs mr JOIN media_files mf ON mf.id=mr.file_id
        WHERE mr.token=q.token AND mf.state=1);
        END;
CREATE INDEX idx_cgka_queued_outbound_group
    ON cgka_queued_outbound (group_id, insert_order);
CREATE INDEX idx_app_events_group_order
    ON app_events (group_id_hex, recorded_at, message_id_hex);
CREATE INDEX idx_message_timeline_order
    ON message_timeline (group_id_hex, timeline_at, message_id_hex);
CREATE INDEX idx_message_timeline_search
    ON message_timeline (group_id_hex, plaintext COLLATE NOCASE);
CREATE INDEX idx_message_timeline_group_kind_order
    ON message_timeline (group_id_hex, kind, timeline_at DESC, message_id_hex DESC);
CREATE INDEX idx_message_timeline_group_kind_unread
    ON message_timeline (group_id_hex, kind, deleted, timeline_at, message_id_hex);
CREATE INDEX idx_message_timeline_account_order
    ON message_timeline (timeline_at DESC, message_id_hex DESC);
CREATE INDEX idx_chat_list_rows_order
    ON chat_list_rows (last_message_timeline_at DESC, group_id_hex);
CREATE INDEX idx_app_events_origin_commit
    ON app_events (origin_commit_id)
    WHERE origin_commit_id IS NOT NULL;
CREATE INDEX idx_app_events_group_kind_order
    ON app_events (group_id_hex, kind, recorded_at, message_id_hex);
CREATE INDEX idx_message_timeline_reply_lookup
    ON message_timeline (group_id_hex, reply_to_message_id_hex, message_id_hex)
    WHERE reply_to_message_id_hex IS NOT NULL;
CREATE INDEX idx_modifier_edges_target
    ON message_modifier_edges (group_id_hex, target_message_id_hex, kind, recorded_at, modifier_message_id_hex);
CREATE INDEX app_pending_welcome_delivery_group_idx
    ON app_pending_welcome_delivery (group_id_hex);
CREATE INDEX idx_app_events_group_retention_expiry
ON app_events(group_id_hex, retention_expires_at)
WHERE retention_expires_at IS NOT NULL;
CREATE INDEX idx_cgka_outbound_fanout_group
    ON cgka_outbound_fanout(group_id, insert_order);
CREATE INDEX idx_media_secret_references_secret
    ON encrypted_media_epoch_secret_references (
        group_id_hex, source_epoch, component_id, message_id_hex
    );
CREATE INDEX pending_push_registration_shares_token_idx
    ON pending_push_registration_shares (
        token_fingerprint, registration_updated_at_ms
    );
CREATE INDEX pending_push_registration_removals_revision_idx
    ON pending_push_registration_removals (
        token_fingerprint, registration_updated_at_ms
    );
CREATE INDEX cgka_maintenance_obligations_group_idx
    ON cgka_maintenance_obligations (group_id, insert_order);
CREATE INDEX cgka_group_evolutions_group_idx
    ON cgka_group_evolutions (group_id, insert_order);
CREATE INDEX cgka_transport_fanout_group_idx
    ON cgka_transport_fanout (group_id, insert_order);
CREATE INDEX idx_chat_list_rows_archived_activity_order
    ON chat_list_rows (archived, activity_sort_at DESC, group_id_hex);
CREATE INDEX idx_chat_pin_positions_order
    ON chat_pin_positions (ordinal, group_id_hex);
CREATE INDEX idx_cgka_group_state_checkpoints_epoch
    ON cgka_group_state_checkpoints(group_id, resulting_epoch);
CREATE INDEX idx_cgka_transport_group_routes_group
    ON cgka_transport_group_routes(group_id, source_epoch);
CREATE INDEX idx_pending_application_events_group
    ON pending_application_events(group_id, message_insert_order);
CREATE INDEX idx_message_timeline_group_canonical_order
    ON message_timeline (
        group_id_hex,
        timeline_order_class,
        timeline_order_primary,
        timeline_order_phase,
        timeline_order_at,
        message_id_hex
    );
CREATE INDEX idx_cgka_messages_group_epoch
    ON cgka_messages (group_id, epoch, insert_order);
CREATE INDEX idx_cgka_messages_group_state_epoch
    ON cgka_messages (group_id, state, epoch);
CREATE INDEX idx_account_groups_pending_invites
    ON account_groups (group_id_hex, welcomer_account_id_hex)
    WHERE pending_confirmation = 1 AND archived = 0;
CREATE INDEX idx_direct_conversation_members_member
    ON direct_conversation_members (member_id_hex, group_id_hex);
CREATE INDEX app_prepared_group_image_upload_state_idx
    ON app_prepared_group_image_upload (state, updated_at, upload_id);
CREATE INDEX transport_reconciliation_items_route_order
    ON transport_reconciliation_items (route_kind, route_id, created_at, event_id);
CREATE INDEX idx_cgka_processed_transport_ids_group
    ON cgka_processed_transport_ids (group_id);
CREATE INDEX idx_chat_list_unread_messages_first
    ON chat_list_unread_messages (
        group_id_hex,
        timeline_order_class,
        timeline_order_primary,
        timeline_order_phase,
        timeline_order_at,
        message_id_hex
    );
CREATE INDEX idx_released_transport_receipts_group
    ON cgka_released_transport_receipts(group_id);
CREATE INDEX idx_transport_reconciliation_event
    ON transport_reconciliation_items(event_id);
CREATE INDEX idx_app_events_group_insert_order
    ON app_events (group_id_hex, insert_order DESC);
CREATE INDEX idx_app_events_accepted_insert_order
    ON app_events (group_id_hex, insert_order DESC)
    WHERE direction != 'sent' OR source_message_id_hex IS NOT NULL;
CREATE INDEX idx_seen_events_recency ON seen_events(seen_at);
CREATE INDEX idx_pending_application_events_order
    ON pending_application_events(message_insert_order, message_id);
CREATE INDEX idx_cgka_messages_legacy_order
    ON cgka_messages(insert_order) WHERE storage_format = 1;
CREATE INDEX idx_disband_tombstones_hex
    ON cgka_disband_tombstones(lower(hex(group_id)));
CREATE INDEX idx_app_events_pending_sent
    ON app_events(group_id_hex)
    WHERE direction = 'sent' AND source_message_id_hex IS NULL AND invalidated = 0;
CREATE INDEX idx_app_events_recency ON app_events(recorded_at, message_id_hex);
CREATE INDEX idx_openmls_values_label
    ON openmls_values(provider_version, label, storage_key);
CREATE INDEX idx_openmls_values_group
    ON openmls_values(provider_version, group_key, label);
CREATE INDEX idx_cgka_messages_group_order ON cgka_messages(group_id, insert_order);
CREATE INDEX cgka_own_commit_intents_group_idx
    ON cgka_own_commit_intents (group_id, insert_order);
CREATE INDEX chat_presentation_pending ON chat_list_rows(group_id_hex)
    WHERE presentation_json IS NULL OR presentation_applied_source_revision != presentation_source_revision;
CREATE INDEX idx_media_secrets_epoch
             ON encrypted_media_epoch_secrets(group_id_hex, source_epoch);
CREATE INDEX idx_message_timeline_group_received
             ON message_timeline(group_id_hex, received_at);
CREATE INDEX idx_chat_list_group_id_lower ON chat_list_rows(lower(group_id_hex));
CREATE INDEX idx_leave_requests_hex ON cgka_leave_requests(lower(hex(group_id)));
CREATE INDEX idx_disband_requests_hex ON cgka_disband_requests(lower(hex(group_id)));
CREATE INDEX idx_disband_candidates_hex ON cgka_disband_candidates(lower(hex(group_id)));
CREATE INDEX idx_chat_list_page ON chat_list_rows(list_scope, list_pin_section, list_pin_order, list_activity_order, group_id_hex);
CREATE INDEX idx_chat_list_unread_page ON chat_list_rows(list_pin_section, list_pin_order, list_activity_order, group_id_hex)
            WHERE list_scope = 0 AND list_unread = 1;
CREATE INDEX idx_chat_list_pin_ordinal ON chat_list_rows(list_pin_ordinal);
CREATE INDEX idx_chat_list_invite_attention ON chat_list_rows(group_id_hex)
            WHERE list_scope = 0 AND list_pending_invite = 1;
CREATE INDEX idx_account_groups_pending_inviter ON account_groups(welcomer_account_id_hex,group_id_hex) WHERE pending_confirmation != 0;
CREATE INDEX avatar_access_lru ON avatar_access(accessed, token);
CREATE INDEX avatar_acquisition_due ON avatar_acquisition(priority DESC, due, token) WHERE due IS NOT NULL;
CREATE INDEX avatar_identity_demand_recency ON avatar_identity_demand(accessed, owner_key);
CREATE INDEX pending_application_authority_group ON pending_application_authority(group_id);
CREATE INDEX content_reports_target ON content_reports(group_id_hex, message_id_hex, report_id_hex);
CREATE INDEX content_report_labels ON message_modifier_edges(group_id_hex, target_message_id_hex, modifier_message_id_hex) WHERE kind=1985;
CREATE INDEX content_report_backfill_candidates ON app_events(insert_order) WHERE kind IN (5,1009,1984,1985,4891);
CREATE INDEX chat_avatar_target_lookup ON chat_list_rows(presentation_row_epoch);
CREATE INDEX idx_attachment_history_page ON attachment_history(
    group_id_hex,order_class,order_primary,order_phase,order_at,message_id_hex,attachment_order
) WHERE visible=1;
CREATE INDEX idx_attachment_history_sender ON attachment_history(sender);
CREATE INDEX attachment_acquisition_due ON attachment_acquisition(due,token) WHERE due IS NOT NULL;
CREATE INDEX attachment_acquisition_expiry ON attachment_acquisition(expires_at,token) WHERE expires_at IS NOT NULL;
CREATE INDEX attachment_acquisition_active ON attachment_acquisition(state,token) WHERE state=1;
CREATE INDEX attachment_acquisition_priority ON attachment_acquisition(explicit_request DESC,due,priority_at DESC,token) WHERE due IS NOT NULL;
CREATE INDEX attachment_history_recent_demand ON attachment_history(received_at DESC,group_id_hex,message_id_hex,attachment_index);
CREATE INDEX attachment_permission_paused ON attachment_acquisition(permission_category,token) WHERE permission_paused=1 AND state=5;
CREATE INDEX local_message_submissions_pending ON local_message_submissions(sequence) WHERE state = 0;
CREATE INDEX idx_attachment_history_outgoing_slot ON attachment_history(group_id_hex,source_epoch,slot_json,message_id_hex,attachment_index);
CREATE INDEX outgoing_attachment_upload_slot ON outgoing_attachment_uploads(group_id_hex,source_epoch,slot_json);
CREATE INDEX outgoing_attachment_upload_expiry ON outgoing_attachment_uploads(expires_at,token);
CREATE INDEX attachment_partial_expiry ON attachment_partial(expires_at,token);
CREATE INDEX retained_attachment_files_nonce ON retained_attachment_files(nonce);
CREATE INDEX outgoing_attachment_upload_files_nonce ON outgoing_attachment_upload_files(nonce);
CREATE INDEX moderation_report_outbox_dedupe_idx
    ON moderation_report_outbox (dedupe_key, created_at_ms);
CREATE INDEX moderation_report_outbox_created_idx
    ON moderation_report_outbox (created_at_ms);
CREATE INDEX idx_account_attachment_retention_expiry ON attachment_history(retention_expires_at) WHERE visible=1 AND retention_expires_at IS NOT NULL;
CREATE INDEX idx_account_attachment_history_page ON attachment_history(
        timeline_at DESC,group_id_hex DESC,message_id_hex DESC,attachment_order DESC) WHERE visible=1;
CREATE INDEX attachment_acquisition_storage_parked
            ON attachment_acquisition(priority_at DESC,token)
            WHERE state=4 AND storage_blocked_headroom IS NOT NULL;
CREATE INDEX media_file_refs_file ON media_file_refs(file_id);
CREATE INDEX idx_cgka_messages_group_state_openmls
    ON cgka_messages (group_id, state, openmls_content, openmls_epoch);
CREATE INDEX idx_cgka_messages_openmls_pending
    ON cgka_messages (insert_order) WHERE openmls_content = -1;
CREATE INDEX outgoing_attachment_upload_file
            ON outgoing_attachment_uploads(file_id) WHERE file_id IS NOT NULL;
CREATE INDEX avatar_file_refs_file ON avatar_file_refs(file_id);
CREATE INDEX account_recovery_pending ON account_recovery_obligations(state, eligibility);
CREATE INDEX account_recovery_group ON account_recovery_obligations(cause, group_id, stalled_epoch);
CREATE INDEX account_recovery_account ON account_recovery_obligations(cause, account_label, marker_token);
CREATE INDEX account_recovery_epoch_order ON account_recovery_obligations(updated_at_ms, group_id) WHERE cause = 1 AND state = 0;
CREATE INDEX group_push_gossip_state_snapshot_owed
            ON group_push_gossip_state(group_id_hex)
            WHERE snapshot_owed_after_epoch IS NOT NULL;
CREATE INDEX group_push_gossip_state_joining
            ON group_push_gossip_state(group_id_hex)
            WHERE joining_since_ms IS NOT NULL;
CREATE INDEX group_push_gossip_state_announce_owed
            ON group_push_gossip_state(group_id_hex)
            WHERE announce_owed_at_ms IS NOT NULL;
CREATE INDEX account_recovery_coverage_until
            ON account_recovery_coverage(until_seconds);
CREATE INDEX account_recovery_coverage_uncovers_generation
            ON account_recovery_coverage_uncovers(generation);
CREATE INDEX account_recovery_staged_order
            ON account_recovery_staged(route_kind, route_id, created_at_seconds, event_id);
CREATE INDEX account_recovery_staged_relay
            ON account_recovery_staged(route_kind, route_id, relay);
CREATE INDEX private_key_packages_received_by_issuer
            ON private_key_packages_received (issuer_slot_hex, not_after);
CREATE INDEX idx_app_sticker_packs_created_at
    ON app_sticker_packs (created_at DESC, event_id_hex ASC);
CREATE INDEX idx_app_stickers_pack_hash
    ON app_stickers (pack_coordinate, sha256);
CREATE INDEX idx_app_sticker_install_operations_order
    ON app_sticker_install_operations (requested_at ASC, pack_coordinate ASC);
CREATE INDEX cgka_roster_tag_keys_by_age
            ON cgka_roster_tag_keys (last_seen_at);
CREATE INDEX account_recovery_copy_routes_by_route
            ON account_recovery_copy_routes (route_kind, route_id);
CREATE INDEX idx_small_state_items_unsent
            ON small_state_items (unsent) WHERE unsent = 1;
CREATE INDEX idx_device_group_messages_message
            ON device_group_messages (group_id_hex, message_id_hex);
CREATE INDEX idx_imported_media_file_keys_ciphertext
    ON imported_media_file_keys (group_id_hex, ciphertext_sha256);
CREATE INDEX history_deliveries_parked_group
            ON history_deliveries_parked(group_id_hex);
CREATE INDEX backup_restore_catalog_by_chat
    ON backup_restore_catalog_chats(chat_id,recovery_key,backup_id);
CREATE INDEX idx_sibling_welcome_resend_carrier ON sibling_welcome_resends(carrier);
CREATE INDEX invitation_decisions_unsent ON invitation_decisions(group_id_hex, generation)
            WHERE unsent = 1;
CREATE INDEX invitation_decisions_work ON invitation_decisions(group_id_hex, generation)
            WHERE apply_owed = 1 OR decline_owed = 1;
CREATE INDEX cgka_group_rejoin_role_idx
    ON cgka_group_rejoin (role, group_id);
CREATE INDEX idx_message_timeline_chat_preview
    ON message_timeline (
        group_id_hex,
        CASE
            WHEN direction = 'sent'
             AND (invalidation_status = 'local_publish_failed'
                  OR recipient_confirmed = 1) THEN 0
            WHEN direction = 'sent'
             AND source_message_id_hex IS NULL
             AND invalidation_status IS NULL THEN 2
            ELSE 1
        END DESC,
        timeline_order_class DESC,
        timeline_order_primary DESC,
        timeline_order_phase DESC,
        timeline_order_at DESC,
        message_id_hex DESC
    );
CREATE INDEX idx_device_group_move_destination ON device_group_moves(destination_id, move_id);
CREATE INDEX idx_app_emoji_sets_created_at
    ON app_emoji_sets (created_at DESC, event_id_hex ASC);
CREATE INDEX content_removal_valid_target ON content_removal_validation(group_id_hex,target_message_id_hex,message_id_hex) WHERE state=2;
CREATE INDEX content_removal_held_target ON content_removal_legacy_holds(group_id_hex,target_message_id_hex,message_id_hex);
CREATE INDEX chat_presentation_by_member
    ON chat_presentation_dependencies(member_id_hex, group_id_hex);
CREATE INDEX idx_cgka_commit_refusals_group ON cgka_commit_refusals(group_id);
CREATE INDEX message_draft_attachment_descriptors ON message_draft_attachments (
            group_id_hex, position, attachment_id, file_name, media_type,
            length(plaintext), dim, thumbhash, duration_seconds, waveform_samples_json, file_id
        );
CREATE INDEX message_draft_attachment_files
            ON message_draft_attachments(file_id) WHERE file_id IS NOT NULL;
CREATE INDEX idx_cgka_changes_not_delivered_group
            ON cgka_changes_not_delivered(group_id);
CREATE UNIQUE INDEX idx_app_events_source_message
    ON app_events (source_message_id_hex)
    WHERE source_message_id_hex IS NOT NULL;
CREATE UNIQUE INDEX attachment_partial_wire_file
            ON attachment_partial(wire_file_id) WHERE wire_file_id IS NOT NULL;
CREATE UNIQUE INDEX media_files_ready_digest
            ON media_files(category,plaintext_digest) WHERE state=1;
CREATE UNIQUE INDEX account_recovery_single_explicit ON account_recovery_obligations(cause) WHERE cause=3;
CREATE UNIQUE INDEX account_recovery_single_replay ON account_recovery_obligations(cause) WHERE cause=7;
CREATE UNIQUE INDEX cgka_group_rejoin_recipient_idx
    ON cgka_group_rejoin (group_id) WHERE role = 0;
CREATE UNIQUE INDEX idx_device_group_move_pending ON device_group_moves((1)) WHERE phase IN (0,1);
PRAGMA writable_schema=OFF;
COMMIT;
