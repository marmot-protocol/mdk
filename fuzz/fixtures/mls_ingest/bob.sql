-- Deterministic synthetic SQLite fixture for marmot-fuzz mls_ingest
PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE account_attachment_history_version(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL,additions INTEGER NOT NULL);
INSERT INTO "account_attachment_history_version" VALUES(1,0,0);
CREATE TABLE account_compromise_warning_baseline (
            id INTEGER PRIMARY KEY NOT NULL CHECK(id = 1),
            device_group_id_hex TEXT NOT NULL,
            taken_at INTEGER NOT NULL CHECK(taken_at >= 0)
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
CREATE TABLE account_group_app_components (
    group_id_hex TEXT NOT NULL,
    component_id INTEGER NOT NULL,
    component_name TEXT NOT NULL,
    component_data_hex TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (group_id_hex, component_id),
    FOREIGN KEY (group_id_hex) REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
);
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
CREATE TABLE account_import_markers (
    name TEXT PRIMARY KEY NOT NULL,
    completed_at_unix_seconds INTEGER NOT NULL
);
CREATE TABLE account_recovery_budget (
            minute INTEGER PRIMARY KEY CHECK (minute >= 0),
            attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
            event_bytes INTEGER NOT NULL DEFAULT 0 CHECK (event_bytes >= 0)
        );
CREATE TABLE account_recovery_conversion_loss (
            account_label TEXT NOT NULL,
            cause INTEGER NOT NULL CHECK (cause IN (0, 1)),
            marker_token INTEGER NOT NULL CHECK (marker_token >= 0),
            observed_count INTEGER NOT NULL CHECK (observed_count >= 0),
            PRIMARY KEY (account_label, cause, marker_token)
        ) WITHOUT ROWID;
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
CREATE TABLE account_recovery_copy_routes (
            group_id BLOB NOT NULL CHECK (typeof(group_id) = 'blob' AND length(group_id) > 0),
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            PRIMARY KEY (group_id, route_kind, route_id)
        ) WITHOUT ROWID;
CREATE TABLE account_recovery_copy_units (
            group_id BLOB NOT NULL CHECK (typeof(group_id) = 'blob' AND length(group_id) > 0),
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            relay TEXT NOT NULL CHECK (length(relay) > 0),
            PRIMARY KEY (group_id, route_kind, route_id, relay)
        ) WITHOUT ROWID;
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
CREATE TABLE account_recovery_coverage_goals (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            since_seconds INTEGER NOT NULL CHECK (since_seconds >= 0), settled_below_seconds
            INTEGER NOT NULL DEFAULT 0 CHECK (settled_below_seconds >= 0),
            PRIMARY KEY (route_kind, route_id)
        ) WITHOUT ROWID;
CREATE TABLE account_recovery_coverage_released (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            second INTEGER NOT NULL CHECK (second >= 0),
            PRIMARY KEY (route_kind, route_id, second)
        ) WITHOUT ROWID;
CREATE TABLE account_recovery_coverage_remainders (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            since_seconds INTEGER NOT NULL CHECK (since_seconds >= 0),
            until_seconds INTEGER NOT NULL CHECK (until_seconds >= since_seconds),
            park_revision INTEGER NOT NULL CHECK (park_revision > 0),
            parked_at_seconds INTEGER NOT NULL CHECK (parked_at_seconds >= 0),
            PRIMARY KEY (route_kind, route_id)
        ) WITHOUT ROWID;
CREATE TABLE account_recovery_coverage_uncover_state (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            generation INTEGER NOT NULL CHECK (generation >= 0),
            pruned_through INTEGER NOT NULL CHECK (pruned_through BETWEEN 0 AND generation)
        );
INSERT INTO "account_recovery_coverage_uncover_state" VALUES(1,0,0);
CREATE TABLE account_recovery_coverage_uncovers (
            generation INTEGER NOT NULL CHECK (generation > 0),
            route_kind INTEGER CHECK (route_kind IN (0, 1)),
            route_id BLOB,
            since_seconds INTEGER NOT NULL CHECK (since_seconds >= 0),
            until_seconds INTEGER CHECK (until_seconds >= since_seconds),
            recorded_at_seconds INTEGER NOT NULL,
            CHECK ((route_kind IS NULL) = (route_id IS NULL))
        );
CREATE TABLE account_recovery_epoch_gaps (
            group_id              BLOB PRIMARY KEY NOT NULL CHECK(length(group_id) > 0),
            id                    BLOB NOT NULL UNIQUE CHECK(length(id) = 16) DEFAULT (randomblob(16)),
            revision              INTEGER NOT NULL DEFAULT 1 CHECK(revision >= 1),
            stalled_epoch         INTEGER NOT NULL CHECK(stalled_epoch >= 0),
            evidence_floor_epoch  INTEGER NOT NULL CHECK(evidence_floor_epoch >= 0 AND evidence_floor_epoch <= stalled_epoch),
            opened_at_ms          INTEGER NOT NULL CHECK(opened_at_ms >= 0),
            updated_at_ms         INTEGER NOT NULL CHECK(updated_at_ms >= 0),
            visits                INTEGER NOT NULL DEFAULT 0 CHECK(visits >= 0),
            in_progress           INTEGER NOT NULL DEFAULT 0 CHECK(in_progress IN (0, 1)),
            visit_until_seconds   INTEGER NOT NULL DEFAULT 0 CHECK(visit_until_seconds >= 0),
            next_retry_at_seconds INTEGER NOT NULL DEFAULT 0 CHECK(next_retry_at_seconds >= 0),
            exhausted             INTEGER NOT NULL DEFAULT 0 CHECK(exhausted IN (0, 1)),
            parked_at_ms          INTEGER CHECK(parked_at_ms IS NULL OR parked_at_ms >= 0),
            retired               INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0, 1))
        );
CREATE TABLE account_recovery_park_revision (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            revision INTEGER NOT NULL CHECK (revision >= 0)
        );
INSERT INTO "account_recovery_park_revision" VALUES(1,0);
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
CREATE TABLE account_recovery_route_budget (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            minute INTEGER NOT NULL CHECK (minute >= 0),
            attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
            event_bytes INTEGER NOT NULL DEFAULT 0 CHECK (event_bytes >= 0),
            PRIMARY KEY (route_kind, route_id, minute)
        ) WITHOUT ROWID;
CREATE TABLE account_recovery_route_pacing (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            slow_streak INTEGER NOT NULL DEFAULT 0 CHECK (slow_streak >= 0),
            backoff_step INTEGER NOT NULL DEFAULT 0 CHECK (backoff_step >= 0),
            next_attempt_at_seconds INTEGER NOT NULL DEFAULT 0
                CHECK (next_attempt_at_seconds >= 0),
            PRIMARY KEY (route_kind, route_id)
        ) WITHOUT ROWID;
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
CREATE TABLE account_recovery_unit_fences (
            route_kind INTEGER NOT NULL CHECK (route_kind IN (0, 1)),
            route_id BLOB NOT NULL,
            relay TEXT NOT NULL CHECK (length(relay) > 0),
            since_seconds INTEGER NOT NULL CHECK (since_seconds >= 0),
            until_seconds INTEGER NOT NULL CHECK (until_seconds >= since_seconds),
            PRIMARY KEY (route_kind, route_id, relay, since_seconds)
        ) WITHOUT ROWID;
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
CREATE TABLE account_sign_in_baseline (
            id INTEGER PRIMARY KEY NOT NULL CHECK(id = 1),
            taken_at INTEGER NOT NULL CHECK(taken_at >= 0)
        , started_fresh_at INTEGER CHECK(started_fresh_at IS NULL OR started_fresh_at >= 0));
CREATE TABLE account_sign_in_baseline_slots (
            slot_id_hex TEXT PRIMARY KEY NOT NULL
        ) WITHOUT ROWID;
CREATE TABLE account_sign_in_removals (
            slot_id_hex TEXT PRIMARY KEY NOT NULL,
            removed_at INTEGER NOT NULL CHECK(removed_at >= 0)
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
CREATE TABLE account_state (
    label TEXT PRIMARY KEY NOT NULL,
    updated_at INTEGER NOT NULL,
    last_transport_timestamp INTEGER
, local_account_id_hex TEXT);
CREATE TABLE agent_item_expired_targets (
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    PRIMARY KEY (group_id_hex, message_id_hex)
);
CREATE TABLE app_emoji_set_entries (
    set_coordinate TEXT NOT NULL,
    shortcode TEXT NOT NULL,
    url TEXT NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (set_coordinate, shortcode),
    FOREIGN KEY (set_coordinate) REFERENCES app_emoji_sets(coordinate) ON DELETE CASCADE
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
CREATE TABLE app_installed_sticker_packs (
    pack_coordinate TEXT PRIMARY KEY NOT NULL,
    position INTEGER NOT NULL
);
CREATE TABLE app_pending_welcome_delivery (
    message_id_hex TEXT PRIMARY KEY,
    group_id_hex   TEXT NOT NULL,
    recipient_hex  TEXT NOT NULL,
    recorded_at    INTEGER NOT NULL
, size_class TEXT);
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
CREATE TABLE app_sticker_install_operations (
    pack_coordinate TEXT PRIMARY KEY NOT NULL,
    installed INTEGER NOT NULL CHECK (installed IN (0, 1)),
    requested_at INTEGER NOT NULL
);
CREATE TABLE app_sticker_install_state (
    singleton INTEGER PRIMARY KEY NOT NULL CHECK (singleton = 1),
    source_event_id_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE app_sticker_outbox_events (
    event_id_hex TEXT PRIMARY KEY NOT NULL,
    kind INTEGER NOT NULL,
    event_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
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
CREATE TABLE attachment_body_removal_meta (
            id INTEGER PRIMARY KEY CHECK(id=1),
            high_water INTEGER NOT NULL DEFAULT 0 CHECK(high_water>=0)
        );
INSERT INTO "attachment_body_removal_meta" VALUES(1,0);
CREATE TABLE attachment_body_removals (
            sequence INTEGER PRIMARY KEY,
            group_id_hex TEXT NOT NULL,
            message_id_hex TEXT NOT NULL,
            source_message_id_hex TEXT NOT NULL,
            attachment_index INTEGER NOT NULL CHECK(attachment_index>=0),
            state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 3)
        );
CREATE TABLE attachment_chunk_bodies (nonce BLOB PRIMARY KEY NOT NULL CHECK(length(nonce)=16));
CREATE TABLE attachment_download_policy (
 id INTEGER PRIMARY KEY CHECK(id=1),
 automatic INTEGER NOT NULL CHECK(automatic IN (0,1)),
 retained_bytes INTEGER NOT NULL CHECK(retained_bytes>0),
 disk_reserve INTEGER NOT NULL CHECK(disk_reserve>=0),
 transfer_limit INTEGER NOT NULL CHECK(transfer_limit BETWEEN 1 AND 536870912)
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
CREATE TABLE attachment_history_versions (
    group_id_hex TEXT PRIMARY KEY,
    generation BLOB NOT NULL DEFAULT (randomblob(16)),
    revision INTEGER NOT NULL DEFAULT 0,
    additions INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE attachment_keep_media (
            id INTEGER PRIMARY KEY CHECK(id=1),
            keep_days INTEGER CHECK(keep_days IS NULL OR keep_days IN (30,183,365))
        );
CREATE TABLE "attachment_partial" (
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
INSERT INTO "attachment_partial_usage" VALUES(1,0);
CREATE TABLE attachment_removal_suppression (
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    attachment_index INTEGER NOT NULL CHECK(attachment_index>=0), reason INTEGER NOT NULL DEFAULT 0 CHECK(reason IN (0,1)),
    PRIMARY KEY(group_id_hex,message_id_hex,attachment_index),
    FOREIGN KEY(group_id_hex,message_id_hex) REFERENCES app_events(group_id_hex,message_id_hex) ON DELETE CASCADE
);
CREATE TABLE attachment_retention_usage (
    id INTEGER PRIMARY KEY CHECK(id=1),
    byte_count INTEGER NOT NULL DEFAULT 0 CHECK(byte_count>=0)
);
INSERT INTO "attachment_retention_usage" VALUES(1,0);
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
CREATE TABLE avatar_access (
            token BLOB PRIMARY KEY NOT NULL REFERENCES avatar_assets(token) ON DELETE CASCADE ON UPDATE CASCADE,
            accessed INTEGER NOT NULL CHECK(typeof(accessed) = 'integer' AND accessed >= 0)
        );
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
CREATE TABLE "avatar_assets" (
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
CREATE TABLE avatar_cache_meta (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            access_seq INTEGER NOT NULL DEFAULT 0
                CHECK(typeof(access_seq) = 'integer' AND access_seq >= 0)
        );
INSERT INTO "avatar_cache_meta" VALUES(1,0);
CREATE TABLE avatar_file_refs (
            token BLOB PRIMARY KEY NOT NULL
                REFERENCES avatar_assets(token) ON DELETE CASCADE,
            file_id BLOB NOT NULL REFERENCES media_files(id) ON DELETE CASCADE
        );
CREATE TABLE avatar_identity_demand (
            owner_key TEXT PRIMARY KEY NOT NULL,
            group_id_hex TEXT NOT NULL REFERENCES chat_list_rows(group_id_hex) ON DELETE CASCADE,
            member_id_hex TEXT NOT NULL,
            profile_epoch BLOB NOT NULL CHECK(typeof(profile_epoch) = 'blob' AND length(profile_epoch) = 16),
            profile_revision INTEGER NOT NULL CHECK(typeof(profile_revision) = 'integer' AND profile_revision >= 0),
            accessed INTEGER NOT NULL CHECK(typeof(accessed) = 'integer' AND accessed >= 0)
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
CREATE TABLE backup_recovery_key (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            public_key BLOB NOT NULL CHECK (length(public_key) BETWEEN 1 AND 255)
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
CREATE TABLE backup_restore_catalog_chats (
    recovery_key BLOB NOT NULL,
    backup_id BLOB NOT NULL,
    chat_id BLOB NOT NULL CHECK (length(chat_id) BETWEEN 1 AND 256),
    PRIMARY KEY (recovery_key, backup_id, chat_id),
    FOREIGN KEY (recovery_key, backup_id) REFERENCES backup_restore_catalog
        (recovery_key, backup_id) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE TABLE backup_run_blobs (
            backup_id BLOB NOT NULL CHECK (length(backup_id) = 16),
            sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
            server TEXT NOT NULL,
            PRIMARY KEY (backup_id, sha256, server)
        );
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
CREATE TABLE blocked_notification_suppressions (group_id TEXT NOT NULL, message_id TEXT NOT NULL, PRIMARY KEY(group_id,message_id));
CREATE TABLE blocked_pending_invites (group_id_hex TEXT PRIMARY KEY);
CREATE TABLE blocked_welcome_dismissals (message_id TEXT PRIMARY KEY);
CREATE TABLE cgka_account_device_history_keys (
    marmot_identity BLOB PRIMARY KEY,
    ciphersuite INTEGER NOT NULL CHECK (ciphersuite BETWEEN 0 AND 65535),
    public_key BLOB NOT NULL,
    private_key BLOB NOT NULL
);
CREATE TABLE cgka_account_device_signers (
    marmot_identity BLOB PRIMARY KEY,
    record BLOB NOT NULL
);
INSERT INTO "cgka_account_device_signers" VALUES(X'5C4E0DEC7215E26833938730E5E505AA62504DA85BA57106A46B5A2404FC9D8E',X'7B226D61726D6F745F6964656E74697479223A5B39322C37382C31332C3233362C3131342C32312C3232362C3130342C35312C3134372C3133352C34382C3232392C3232392C352C3137302C39382C38302C37372C3136382C39312C3136352C3131332C362C3136342C3130372C39302C33362C342C3235322C3135372C3134325D2C226D6C735F7369676E61747572655F7075626C69635F6B6579223A5B322C3130332C3139392C3230362C3138322C34312C3132392C332C3133362C3138352C3135382C32312C3134312C39362C38342C38382C3131342C36362C3231372C33302C37322C3235352C3134332C31352C3133332C3135342C3132302C33352C3132392C37342C3235302C33385D2C226163636F756E745F6964656E746974795F70726F6F66223A5B39322C37382C31332C3233362C3131342C32312C3232362C3130342C35312C3134372C3133352C34382C3232392C3232392C352C3137302C39382C38302C37372C3136382C39312C3136352C3131332C362C3136342C3130372C39302C33362C342C3235322C3135372C3134322C302C302C302C302C3130312C38332C3234312C302C3134392C3137332C3138312C3132392C3139302C36352C36342C38382C35312C3233302C32382C3234352C3131312C3132382C3139372C3135322C3136332C34392C3134352C3134352C38322C33302C3130392C3233342C3232362C3139362C3234362C392C3132302C342C39382C34322C3233392C3133342C3132392C392C3233372C372C38342C3136372C35302C39322C38362C3135352C3230312C3136342C37362C39372C3136352C3133372C35392C37362C3131302C3130302C3231382C3134302C39302C332C3139332C3133362C3234342C3230332C36382C3131345D7D');
CREATE TABLE cgka_changes_not_delivered (
            commit_id BLOB PRIMARY KEY,
            group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            record BLOB NOT NULL
        );
CREATE TABLE cgka_commit_refusals (
            fanout_id BLOB PRIMARY KEY,
            group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            record BLOB NOT NULL
        );
CREATE TABLE cgka_committed_roster_members (
            group_id BLOB NOT NULL
                REFERENCES cgka_committed_rosters(group_id) ON DELETE CASCADE,
            member_id BLOB NOT NULL,
            PRIMARY KEY (group_id, member_id)
        ) WITHOUT ROWID;
INSERT INTO "cgka_committed_roster_members" VALUES(X'DC680A5FB45C6CE1A90AE8F723999FAF',X'57EB3638F51F4DC5C8D5A7324B47DF99E816CFCC5B5EB1245BC8C98029F9E674');
INSERT INTO "cgka_committed_roster_members" VALUES(X'DC680A5FB45C6CE1A90AE8F723999FAF',X'5C4E0DEC7215E26833938730E5E505AA62504DA85BA57106A46B5A2404FC9D8E');
INSERT INTO "cgka_committed_roster_members" VALUES(X'E4DAE01C967C2C887D4BC9CBC1E17A27',X'57EB3638F51F4DC5C8D5A7324B47DF99E816CFCC5B5EB1245BC8C98029F9E674');
INSERT INTO "cgka_committed_roster_members" VALUES(X'E4DAE01C967C2C887D4BC9CBC1E17A27',X'5C4E0DEC7215E26833938730E5E505AA62504DA85BA57106A46B5A2404FC9D8E');
CREATE TABLE cgka_committed_roster_revision (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            last INTEGER NOT NULL CHECK (last >= 0)
        );
INSERT INTO "cgka_committed_roster_revision" VALUES(1,2);
CREATE TABLE cgka_committed_rosters (
            group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
            revision INTEGER NOT NULL CHECK (revision > 0)
        ) WITHOUT ROWID;
INSERT INTO "cgka_committed_rosters" VALUES(X'DC680A5FB45C6CE1A90AE8F723999FAF',2);
INSERT INTO "cgka_committed_rosters" VALUES(X'E4DAE01C967C2C887D4BC9CBC1E17A27',1);
CREATE TABLE cgka_convergence_passes (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    record BLOB NOT NULL
);
CREATE TABLE "cgka_convergence_policies" (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    policy BLOB NOT NULL
);
CREATE TABLE cgka_database_origin (
    id INTEGER PRIMARY KEY CHECK (id = 1)
);
INSERT INTO "cgka_database_origin" VALUES(1);
CREATE TABLE cgka_deferred_peel_generations (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    record BLOB NOT NULL
);
CREATE TABLE cgka_device_group_welcome_expectations (
    group_id BLOB PRIMARY KEY,
    record BLOB NOT NULL
);
CREATE TABLE cgka_disband_candidates (
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    commit_id BLOB NOT NULL,
    record BLOB NOT NULL,
    PRIMARY KEY (group_id, commit_id)
);
CREATE TABLE cgka_disband_requests (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    record BLOB NOT NULL
);
CREATE TABLE cgka_disband_tombstones (
    group_id BLOB PRIMARY KEY,
    record BLOB NOT NULL
);
CREATE TABLE cgka_features (
    feature TEXT PRIMARY KEY,
    requirement BLOB NOT NULL
);
CREATE TABLE cgka_group_evolutions (
    id BLOB PRIMARY KEY,
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    insert_order INTEGER NOT NULL UNIQUE,
    record BLOB NOT NULL
);
CREATE TABLE cgka_group_maintenance (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    record BLOB NOT NULL
);
INSERT INTO "cgka_group_maintenance" VALUES(X'DC680A5FB45C6CE1A90AE8F723999FAF',X'7B2267726F75705F6964223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D2C22656E726F6C6C65645F6174223A313730303030303030302C22706572696F6469635F656E726F6C6C6564223A747275652C226C6173745F6F776E5F6C6561665F726F746174696F6E5F6174223A6E756C6C2C226E6578745F706572696F6469635F726F746174696F6E5F6174223A6E756C6C2C226C6561665F726566726573685F6475655F6174223A6E756C6C2C22706F73745F6A6F696E5F686973746F7279223A7B226F626C69676174696F6E5F6964223A5B3131342C32352C3231372C33372C35302C3136362C3235342C3131392C35392C3235302C3132342C3132382C34312C3231322C3130352C3234362C36322C3230332C3132302C32302C39312C3139342C3230342C3232362C3131302C38332C3134342C3138372C37322C38342C3139382C3137335D2C22646561646C696E655F6174223A6E756C6C2C22636F6D706C6574696F6E223A6E756C6C7D7D');
INSERT INTO "cgka_group_maintenance" VALUES(X'E4DAE01C967C2C887D4BC9CBC1E17A27',X'7B2267726F75705F6964223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D2C22656E726F6C6C65645F6174223A313730303030303030302C22706572696F6469635F656E726F6C6C6564223A747275652C226C6173745F6F776E5F6C6561665F726F746174696F6E5F6174223A6E756C6C2C226E6578745F706572696F6469635F726F746174696F6E5F6174223A6E756C6C2C226C6561665F726566726573685F6475655F6174223A6E756C6C2C22706F73745F6A6F696E5F686973746F7279223A7B226F626C69676174696F6E5F6964223A5B3133302C38312C3131322C3234382C3138312C3138372C3138372C3135312C3132382C3232302C3230332C3234352C3136322C3130382C3135352C3231392C322C3137372C3232302C3130382C33372C3130382C39392C38322C36362C3138392C37382C39312C3131362C3233382C3234352C3131355D2C22646561646C696E655F6174223A6E756C6C2C22636F6D706C6574696F6E223A6E756C6C7D7D');
CREATE TABLE cgka_group_rejoin (
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    role INTEGER NOT NULL CHECK (role IN (0, 1)),
    request_id BLOB NOT NULL CHECK (length(request_id) = 32),
    record BLOB NOT NULL,
    PRIMARY KEY (group_id, role, request_id)
) WITHOUT ROWID;
CREATE TABLE "cgka_group_snapshots" (
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    snapshot BLOB NOT NULL,
    PRIMARY KEY (group_id, name)
);
INSERT INTO "cgka_group_snapshots" VALUES(X'DC680A5FB45C6CE1A90AE8F723999FAF','openmls-retained-anchor-1',X'4D444B53000243897B226964223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D2C226E616D65223A2267726F75702D62222C226465736372697074696F6E223A2266757A7A2067726F75702062222C2265706F6368223A312C226D656D62657273223A5B7B226964223A5B38372C3233352C35342C35362C3234352C33312C37372C3139372C3230302C3231332C3136372C35302C37352C37312C3232332C3135332C3233322C32322C3230372C3230342C39312C39342C3137372C33362C39312C3230302C3230312C3132382C34312C3234392C3233302C3131365D2C2263726564656E7469616C223A5B3137362C3233322C3134362C3138392C3130342C3130342C38392C3134302C3235332C33382C36332C3133322C3133332C3131382C3135312C3230312C32302C3235352C3139392C3138382C34362C34322C342C3130372C37352C34382C34342C3130332C3134312C3136382C3130312C37305D7D2C7B226964223A5B39322C37382C31332C3233362C3131342C32312C3232362C3130342C35312C3134372C3133352C34382C3232392C3232392C352C3137302C39382C38302C37372C3136382C39312C3136352C3131332C362C3136342C3130372C39302C33362C342C3235322C3135372C3134325D2C2263726564656E7469616C223A5B322C3130332C3139392C3230362C3138322C34312C3132392C332C3133362C3138352C3135382C32312C3134312C39362C38342C38382C3131342C36362C3231372C33302C37322C3235352C3134332C31352C3133332C3135342C3132302C33352C3132392C37342C3235302C33385D7D5D2C2272657175697265645F6361706162696C6974696573223A7B2270726F706F73616C73223A5B385D2C22657874656E73696F6E73223A5B365D2C226170705F636F6D706F6E656E7473223A7B22696473223A5B33323736392C33323737312C33323737322C33323737372C33323738305D7D7D2C2270726F746F636F6C5F70726F66696C65223A2263757272656E74222C2272656D6F766564223A66616C73652C22756E7265636F76657261626C65223A66616C73652C226A6F696E5F65706F6368223A312C226C6F63616C5F636F70795F696E7374616C6C5F65706F6368223A312C226C6F63616C5F636F70795F77656C636F6D655F637265617465645F6174223A313730303030303030307D000000000056C90454726565407C6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000454726565000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001404E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D44E800029294929192969191DC00201377CCB91945CC8BCC9FCCECCCB6375D39CCCFCCC1CCE70ECCBE6456CCC02302CCAB121756CC8C4FCCC3CCF44D549191DC0020CCB0CCE8CC92CCBD686859CC8CCCFD263FCC84CC8576CC97CCC914CCFFCCC7CCBC2E2A046B4B302C67CC8DCCA8654692A5426173696391DC002057CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE6749591A54D6C733130910191B14170704461746144696374696F6E61727991AD4170704461746155706461746591A5426173696381A6436F6D6D697491DC00203BCCE7CCB32701CC84CCA01ECC9ECCE0CCC037CCFD63CCD70B063147CCE6633B5517CCFF24CCF424CCB43ECCA774919181B14170704461746144696374696F6E617279919183019201919D0C0001CC8001CC8003CC8004CC8009CC800C029202919100CD800992CD800991DC006857CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE674000000006553CCF100CCEA7211CCE575CCDACCB4CCDACCAFCCDFCCC747CCD5CC88CCD55FCCED7CCC9305CCB46942CCB8CCB1CCEC01CCAF324CCCC7CCDCCC8953186215CCE5CCB4CCBBCCFFCCA9CCDDCC9D54CCEA04244B6ACCDFCCC13DCCC32D257CCCA67FCCAC7109CCC2799191DC0040CCA507CCC7382453CCBA2D7F2B336F64CCB6CCE3CCD1CCF0CCCD685F04CCE4CCF307CCF2CCE65E38CCC1CCF64DCCD2272B66CCB9CC85CCC7CCF5CCA6CC911965226B70CCB77E61CCAACCADCCBECC9205CCCBCC95CCD4CCA32A386312CCB70B9192969191DC00202878CCBE371C3D76360BCC88CC87CC8B08CC95CC9FCCC7CCB2614144393CCCF1CCAFCC8313122333CC9F2A519191DC00200267CCC7CCCECCB629CC8103CC88CCB9CC9E15CC8D6054587242CCD91E48CCFFCC8F0FCC85CC9A7823CC814ACCFA2692A5426173696391DC00205C4E0DCCEC7215CCE26833CC93CC8730CCE5CCE505CCAA62504DCCA85BCCA57106CCA46B5A2404CCFCCC9DCC8E9591A54D6C733130910191B14170704461746144696374696F6E61727991AD4170704461746155706461746591A5426173696381AA4B65795061636B61676592CE6B1150D8CE6B38EBE8919181B14170704461746144696374696F6E617279919183019201919D0C0001CC8001CC8003CC8004CC8009CC800C029202919100CD800992CD800991DC00685C4E0DCCEC7215CCE26833CC93CC8730CCE5CCE505CCAA62504DCCA85BCCA57106CCA46B5A2404CCFCCC9DCC8E000000006553CCF100CC95CCADCCB5CC81CCBE41405833CCE61CCCF56FCC80CCC5CC98CCA331CC91CC91521E6DCCEACCE2CCC4CCF6097804622ACCEFCC86CC8109CCED0754CCA7325C56CC9BCCC9CCA44C61CCA5CC893B4C6E64CCDACC8C5A03CCC1CC88CCF4CCCB44729191DC0040CCE04CCCDF03CC9C21CCCC74344F5230262060520A5D1613CCE7CCDB3015CCF6CCA7CCC9CCE8444C5ACCEECCC1CCFDCCC87CCC964E4B67CCB2CC83CCD377CCAECCF5CCCE04CCF6CC93327E58CCA0CCF67ACC8604CCEECCDA4851CCBC0C9191939191DC0020CC84CCF25BCCECCCBB7ACCAA73317BCCC2CCB827435CCC8DCCD743CC8B54CC9ACCB974CCA7CCD63702CCB22530CCBF7F9190919091C091C0DC0020CCEECCC2782A3076007D6F1E572D5C6ECCB472CC96CCB342CCB16D470C7CCCD05D0ACCF7CCDB0F1B6F0A47726F7570537461746540826D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000A47726F75705374617465000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001404E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0E0002AB4F7065726174696F6E616C0C45706F63685365637265747340846D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000C45706F636853656372657473000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001404E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D410A000295919191DC002004CCAECCACCCCD7641CCE96937CCBC6B5B733FCCC0CCED45541B5A7C42CCB1270708CCB1324DCCDE55CCDA919191DC0020CCE67525CC89CCD92F2BCCF72C6ECCD4CCB0CCC0CCAA55CCA2CCB9CCBF326A00CC85CCDCCC8D7BCCD8CCA6CCDFCCD66ECC89CCF2919191DC0020CC98127615CCAD44480ECC8C0A247CCCF4CCAD2C5D45CC8522CCECCCB40CCCA0CCB7CCEA794ECC94CCF9061B43919191DC00207E5155CC9B17CCEB26CCDECC9769CCA7CCD440CCE4CCAFCCECCCC7CCA31213CCAD4229CCF00E3139CCA3CCDF38CCF1CC93919191DC00204D7F76CC8F1F3ECCCB2ECCF21ECC905D776A43CCC5CCC0795DCCB2CCE0545224CCB223CC980F14CCE5CCE7010C47726F7570436F6E7465787440846D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000C47726F7570436F6E74657874000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001404E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D41EA000297A54D6C733130D92C4D4C535F3132385F44484B454D5832353531395F41455331323847434D5F5348413235365F456432353531399191DC0010CCDC680A5FCCB45C6CCCE1CCA90ACCE8CCF723CC99CC9FCCAF0191DC0020CCEECCC2782A3076007D6F1E572D5C6ECCB472CC96CCB342CCB16D470C7CCCD05D0ACCF7CCDB0F1B6F91DC0020CCEFCCA25DCCCB03CCC8CCBBCCD7CCA6CCCCCCD91BCCC8CCF1CCFCCCB276CCE7CC8ECCC563CCB4CC85CC822212CCAB654655CCB573919281B452657175697265644361706162696C69746965739391B14170704461746144696374696F6E61727991AD417070446174615570646174659081B14170704461746144696374696F6E617279919185019201919B0ACC8001CC8003CC8004CC8009CC800CCD800192CD800191DC00150767726F75702D620C66757A7A2067726F75702062CD800392CD800391DC00212057CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE674CD800492CD800491DC0035CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB214137773733A2F2F72656C61792E6578616D706C65CD800C92CD800C9191000D45706F63684B65795061697273408B6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000D45706F63684B6579506169727300000000000000545B7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D2C312C315D0001404E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D40D1000292929191DC00202878CCBE371C3D76360BCC88CC87CC8B08CC95CC9FCCC7CCB2614144393CCCF1CCAFCC8313122333CC9F2A519191DC0020221415CCAACC944F74CC9028CCCC6C37CCE0CCF455CCB8286226CCBB29286ACC9BCCC712CCFECC8A2DCC84CCADCCD3929191DC0020CC84CCF25BCCECCCBB7ACCAA73317BCCC2CCB827435CCC8DCCD743CC8B54CC9ACCB974CCA7CCD63702CCB22530CCBF7F9191DC00202742CCF4CCDB137ECCB27D5CCC90312E3CCCCF2F02090911CCF9CCCB6C494BCC931ECCE6CCCECCF6CCA15ECC970D526573756D7074696F6E50736B40856D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000D526573756D7074696F6E50736B000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001404E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D060002930090000E4D6573736167655365637265747340866D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000E4D65737361676553656372657473000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001404E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D424E000293059096919191DC00203CCCB4CCC3560D7E63CC8E62CCAD69CC84CCEACC90293F193ACCB5CCABCCEF38CC9137755B2FCC94CCF82A002E919191DC0020CCC7CC9ECCEACCA14F23CCE13FCC9F5ACCD6CCBDCC9578CCF576CC9D6B28CCF44A3FCCB87ECC80CCA858CCB3CCDBCCC2776A919191DC00201E5F69CCC638CC8B61054BCC81CC8C0CCCE55BCCF42DCCB4CCDECC8E1344CCB96D6CCCB6CC94062A1C135E4CDC00F70001000110CCDC680A5FCCB45C6CCCE1CCA90ACCE8CCF723CC99CC9FCCAF000000000000000120CCEECCC2782A3076007D6F1E572D5C6ECCB472CC96CCB342CCB16D470C7CCCD05D0ACCF7CCDB0F1B6F20CCEFCCA25DCCCB03CCC8CCBBCCD7CCA6CCCCCCD91BCCC8CCF1CCFCCCB276CCE7CC8ECCC563CCB4CC85CC822212CCAB654655CCB57340CC9600030702000602000800000640CC8840CC8600010B0ACC8001CC8003CC8004CC8009CC800CCC8001150767726F75702D620C66757A7A2067726F75702062CC8003212057CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE674CC800435CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB214137773733A2F2F72656C61792E6578616D706C65CC800C0100960192C0C092919191DC0020146BCC8CCCAE50CC81CCD50ACCD3CCCB31CCCFCC9A505D5E00773DCCD4CCCD5370673ECCB44BCC9D14CCB9CCEA13C092C0C092C0C00392CE6B115EE8CE385A60580F436F6E6669726D6174696F6E54616740876D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000F436F6E6669726D6174696F6E546167000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001404E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D3800029191DC0020CCE9CC8424CC956A270372CCA7CCFF58CCCF0710CCDC65CCACCC94CC8ACC8026CCAF40CCAC3162CCFECCF414CC9F27CCB9104F776E4C6561664E6F6465496E64657840886D646B2E6F70656E6D6C732E76616C75652D6B65792E763100000000000000104F776E4C6561664E6F6465496E646578000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001404E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D03000201124D6C7347726F75704A6F696E436F6E666967408A6D646B2E6F70656E6D6C732E76616C75652D6B65792E763100000000000000124D6C7347726F75704A6F696E436F6E666967000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001404E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D2D00029692AF416C77617973506C61696E74657874AF416C77617973506C61696E74657874000500C39264CD03E8154170706C69636174696F6E4578706F727454726565408D6D646B2E6F70656E6D6C732E76616C75652D6B65792E763100000000000000154170706C69636174696F6E4578706F727454726565000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001404E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D2F0002929192920000C420C8640CF00F63398636BC54AF02D59ACBB28D09C34E4402EAB485171EF1786837CE0001000015496E746572696D5472616E73637269707448617368408D6D646B2E6F70656E6D6C732E76616C75652D6B65792E76310000000000000015496E746572696D5472616E73637269707448617368000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001404E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D360002DC0020CC9A38CC9436CC807B5754CCCBCCA6CCA8CCB31C5022CC9F25CCB70460CC9F04CCF16CCCC3CCC7CCE3387FCC8FCCC8CCCA');
INSERT INTO "cgka_group_snapshots" VALUES(X'E4DAE01C967C2C887D4BC9CBC1E17A27','openmls-retained-anchor-1',X'4D444B530002438A7B226964223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D2C226E616D65223A2267726F75702D61222C226465736372697074696F6E223A2266757A7A2067726F75702061222C2265706F6368223A312C226D656D62657273223A5B7B226964223A5B38372C3233352C35342C35362C3234352C33312C37372C3139372C3230302C3231332C3136372C35302C37352C37312C3232332C3135332C3233322C32322C3230372C3230342C39312C39342C3137372C33362C39312C3230302C3230312C3132382C34312C3234392C3233302C3131365D2C2263726564656E7469616C223A5B3137362C3233322C3134362C3138392C3130342C3130342C38392C3134302C3235332C33382C36332C3133322C3133332C3131382C3135312C3230312C32302C3235352C3139392C3138382C34362C34322C342C3130372C37352C34382C34342C3130332C3134312C3136382C3130312C37305D7D2C7B226964223A5B39322C37382C31332C3233362C3131342C32312C3232362C3130342C35312C3134372C3133352C34382C3232392C3232392C352C3137302C39382C38302C37372C3136382C39312C3136352C3131332C362C3136342C3130372C39302C33362C342C3235322C3135372C3134325D2C2263726564656E7469616C223A5B322C3130332C3139392C3230362C3138322C34312C3132392C332C3133362C3138352C3135382C32312C3134312C39362C38342C38382C3131342C36362C3231372C33302C37322C3235352C3134332C31352C3133332C3135342C3132302C33352C3132392C37342C3235302C33385D7D5D2C2272657175697265645F6361706162696C6974696573223A7B2270726F706F73616C73223A5B385D2C22657874656E73696F6E73223A5B365D2C226170705F636F6D706F6E656E7473223A7B22696473223A5B33323736392C33323737312C33323737322C33323737372C33323738305D7D7D2C2270726F746F636F6C5F70726F66696C65223A2263757272656E74222C2272656D6F766564223A66616C73652C22756E7265636F76657261626C65223A66616C73652C226A6F696E5F65706F6368223A312C226C6F63616C5F636F70795F696E7374616C6C5F65706F6368223A312C226C6F63616C5F636F70795F77656C636F6D655F637265617465645F6174223A313730303030303030307D000000000057060454726565407D6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000454726565000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001404F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D44F400029294929192969191DC0020CCF725CC89CC8D653E6DCCB91957CCDD5561CCEDCCB741601E01662C50CCF35D5D621DCCDA017816539191DC0020CCB0CCE8CC92CCBD686859CC8CCCFD263FCC84CC8576CC97CCC914CCFFCCC7CCBC2E2A046B4B302C67CC8DCCA8654692A5426173696391DC002057CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE6749591A54D6C733130910191B14170704461746144696374696F6E61727991AD4170704461746155706461746591A5426173696381A6436F6D6D697491DC00202F5B7406562ECCDC2052CCFC6CCCE00ACC8722CCBCCCAFCCE3CCE6CCB146CC8E36CCCFCCBF6431CCE4511155CCB6919181B14170704461746144696374696F6E617279919183019201919D0C0001CC8001CC8003CC8004CC8009CC800C029202919100CD800992CD800991DC006857CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE674000000006553CCF100CCEA7211CCE575CCDACCB4CCDACCAFCCDFCCC747CCD5CC88CCD55FCCED7CCC9305CCB46942CCB8CCB1CCEC01CCAF324CCCC7CCDCCC8953186215CCE5CCB4CCBBCCFFCCA9CCDDCC9D54CCEA04244B6ACCDFCCC13DCCC32D257CCCA67FCCAC7109CCC2799191DC0040CCF01E764D79CCD847CCBFCCD2CC8B420C5439CC96CCFA23CC985B7A1700CCDCCCE5476D6E0DCCD4CCAC16CC883B28CCB4CC81430DCCBC6BCC887CCCA33ACCDCCCFA5ACCF05DCCF21C5D647DCCA3CCA7CCCACCDDCCC27BCCA5CCB6CCE3039192969191DC00200F6FCC8A0DCCE1CCCF44CC8CCC93CCF2011BCCF1542958CCE90E39CCDD69CCA15C1405CC85CCFDCC8FCCCB0753599191DC00200267CCC7CCCECCB629CC8103CC88CCB9CC9E15CC8D6054587242CCD91E48CCFFCC8F0FCC85CC9A7823CC814ACCFA2692A5426173696391DC00205C4E0DCCEC7215CCE26833CC93CC8730CCE5CCE505CCAA62504DCCA85BCCA57106CCA46B5A2404CCFCCC9DCC8E9591A54D6C733130910191B14170704461746144696374696F6E61727991AD4170704461746155706461746591A5426173696381AA4B65795061636B61676592CE6B1150D8CE6B38EBE8919181B14170704461746144696374696F6E617279919183019201919D0C0001CC8001CC8003CC8004CC8009CC800C029202919100CD800992CD800991DC00685C4E0DCCEC7215CCE26833CC93CC8730CCE5CCE505CCAA62504DCCA85BCCA57106CCA46B5A2404CCFCCC9DCC8E000000006553CCF100CC95CCADCCB5CC81CCBE41405833CCE61CCCF56FCC80CCC5CC98CCA331CC91CC91521E6DCCEACCE2CCC4CCF6097804622ACCEFCC86CC8109CCED0754CCA7325C56CC9BCCC9CCA44C61CCA5CC893B4C6E64CCDACC8C5A03CCC1CC88CCF4CCCB44729191DC00403E4C046ECC83787C291267CC82CC991308CCD6CCE1CCDD42CCAFCCAECCBECCD26033CCE439CCD654CC904FCCFACCC4CCA3CCC83762CCB5CC93CCC303CCE448CC972FCCC92DCCE121CCEC736ACCFB39CCE3CC8C3ACCBDCCA95A1ECCF9CCFDCC82039191939191DC0020CCBECCF0CCD775CCA2CCC8CCF4CC8F4A02CC910320704ACC9547CCA5CCBF1BCCD4CC9B7ACCCACCB17A1CCCC6CC813CCC83079190919091C091C0DC0020CC830ACCC6672554CCA6CC99CCD4CCA5CC92CCD9CCD13DCCFD25CCD4CCA2CCDC1BCCBC091203CCF6CC8FCCC1CCA54176CC93760A47726F7570537461746540836D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000A47726F75705374617465000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001404F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0E0002AB4F7065726174696F6E616C0C45706F63685365637265747340856D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000C45706F636853656372657473000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001404F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D410A000295919191DC0020301658CCB4CCED0D1ECCD166163BCC9E3A753C712922577225CCACCCBFCCA62BCCBC1ECCC3CCCDCC8644CC82919191DC00207BCCF953CCF0CCF86DCC81546BCCACCCFC3ACCDE0BCCDDCCF8CCCDCCDDCC8055CCE5CCB4CCD9082E28CCBB54CCDCCCBE4410919191DC0020CC8B30CCB0CCAD083FCCB3CCCF216D28CCD6CC97CC82CC9044CCCFCCD8CCA3CCBDCCFFCCD050CCEACCC37259CCF046661DCCCB919191DC0020CCEE6FCCCFCCEB03CC9B5B51CCB6CCF3CCDA53CCB8CCEE0B0DCCFB3204CCA46DCCD255CCF445CC873853CCE9CCCE4B07919191DC0020CCE32A0A75380A287400744D735FCCF516CCA01B3A0E250F7807301762CCA1CC83CC88CCBFCC9B5C0C47726F7570436F6E7465787440856D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000C47726F7570436F6E74657874000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001404F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D41F2000297A54D6C733130D92C4D4C535F3132385F44484B454D5832353531395F41455331323847434D5F5348413235365F456432353531399191DC0010CCE4CCDACCE01CCC967C2CCC887D4BCCC9CCCBCCC1CCE17A270191DC0020CC830ACCC6672554CCA6CC99CCD4CCA5CC92CCD9CCD13DCCFD25CCD4CCA2CCDC1BCCBC091203CCF6CC8FCCC1CCA54176CC937691DC002039CCF9CCE3CC814A19CCCD2CCCC61A6BCC84CCC2CCB1CCE943CCD3CCEB03CC8B2C23CCE1CCA4457E24CC9ACC9DCCC9CCD6CCFB919281B452657175697265644361706162696C69746965739391B14170704461746144696374696F6E61727991AD417070446174615570646174659081B14170704461746144696374696F6E617279919185019201919B0ACC8001CC8003CC8004CC8009CC800CCD800192CD800191DC00150767726F75702D610C66757A7A2067726F75702061CD800392CD800391DC00212057CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE674CD800492CD800491DC0035CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA114137773733A2F2F72656C61792E6578616D706C65CD800C92CD800C9191000D45706F63684B65795061697273408C6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000D45706F63684B6579506169727300000000000000555B7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D2C312C315D0001404F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D40D6000292929191DC00200F6FCC8A0DCCE1CCCF44CC8CCC93CCF2011BCCF1542958CCE90E39CCDD69CCA15C1405CC85CCFDCC8FCCCB0753599191DC00201D3F17CC93CCB2402D75CC99CC80CCFECCDCCCC6CCED4D09CCCC6B230155291E23CC83CCEACCF62F32CCB63ACCF7929191DC0020CCBECCF0CCD775CCA2CCC8CCF4CC8F4A02CC910320704ACC9547CCA5CCBF1BCCD4CC9B7ACCCACCB17A1CCCC6CC813CCC83079191DC0020CCCE4339CCD807CCB063CCCFCCAA2D1C3569CCCA4BCCB9CCCA21341ECCA8CCE4CCC4CC8E084ECC9BCCC36B0ACCE27B0D526573756D7074696F6E50736B40866D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000D526573756D7074696F6E50736B000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001404F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D060002930090000E4D6573736167655365637265747340876D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000E4D65737361676553656372657473000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001404F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D425D000293059096919191DC0020794E5C48CCE7CCF9CC8D7207CCF4390FCCEA0B35CCA022CCF4CCB7CCD73C1ECC84CCE0CCF94269CCB4CCFD6F2DCC9D919191DC002056CCDC09CC977B11CCCDCCD402CCD84ACC8ACCA4CCB2CC8761CCA77C5A71CC94683BCCEECCBE0D675FCCA3CCE1CCAE49919191DC00207ACCF0CCF03A32CCD6CCC87DCCEBCCF6CC87CCD7CCF130CC9F76CCA6CC94CCE53D26CC8540CC9915CCE84DCCAA52CCB40CCCA6DC00F70001000110CCE4CCDACCE01CCC967C2CCC887D4BCCC9CCCBCCC1CCE17A27000000000000000120CC830ACCC6672554CCA6CC99CCD4CCA5CC92CCD9CCD13DCCFD25CCD4CCA2CCDC1BCCBC091203CCF6CC8FCCC1CCA54176CC93762039CCF9CCE3CC814A19CCCD2CCCC61A6BCC84CCC2CCB1CCE943CCD3CCEB03CC8B2C23CCE1CCA4457E24CC9ACC9DCCC9CCD6CCFB40CC9600030702000602000800000640CC8840CC8600010B0ACC8001CC8003CC8004CC8009CC800CCC8001150767726F75702D610C66757A7A2067726F75702061CC8003212057CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE674CC800435CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA114137773733A2F2F72656C61792E6578616D706C65CC800C0100960192C0C092919191DC0020CCFB06CC9A40CCA2CCE907CCAA19517E61CCE5CCE507CCF8CCB92400186DCCAF65CCDDCCE656CCABCCA7350F726BC092C0C092C0C00392CE6B115EE8CE373804500F436F6E6669726D6174696F6E54616740886D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000F436F6E6669726D6174696F6E546167000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001404F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D3600029191DC002051CCFACC820FCCCBCCF446CC97CCA7671B3442CCAF30CCD756CCAE271DCCC0CCD54CCCDCCCA9CCAD662A6FCCF53D7E104F776E4C6561664E6F6465496E64657840896D646B2E6F70656E6D6C732E76616C75652D6B65792E763100000000000000104F776E4C6561664E6F6465496E646578000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001404F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D03000201124D6C7347726F75704A6F696E436F6E666967408B6D646B2E6F70656E6D6C732E76616C75652D6B65792E763100000000000000124D6C7347726F75704A6F696E436F6E666967000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001404F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D2D00029692AF416C77617973506C61696E74657874AF416C77617973506C61696E74657874000500C39264CD03E8154170706C69636174696F6E4578706F727454726565408E6D646B2E6F70656E6D6C732E76616C75652D6B65792E763100000000000000154170706C69636174696F6E4578706F727454726565000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001404F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D2F0002929192920000C420E6FF4C4BE1BE56477D81817D7B9466D2C6D36C76707EFE6CFC2A2888DE23264ECE0001000015496E746572696D5472616E73637269707448617368408E6D646B2E6F70656E6D6C732E76616C75652D6B65792E76310000000000000015496E746572696D5472616E73637269707448617368000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001404F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D350002DC0020CCA3CCB2CCDA09CC81CCC502CCF3CCFFCCDC1A2ECCCDCCB7475F1ECC8E2E693578662626CCF819CCEF0CCC95CC9ACC96');
CREATE TABLE cgka_group_state_checkpoints (
    group_id BLOB NOT NULL,
    checkpoint_id TEXT NOT NULL,
    resulting_epoch INTEGER NOT NULL,
    checkpoint BLOB NOT NULL,
    PRIMARY KEY (group_id, checkpoint_id),
    FOREIGN KEY (group_id) REFERENCES cgka_groups(id) ON DELETE CASCADE
);
CREATE TABLE cgka_groups (
    id BLOB PRIMARY KEY,
    epoch INTEGER NOT NULL,
    record BLOB NOT NULL
, sibling_resend_after_epoch INTEGER DEFAULT -1);
INSERT INTO "cgka_groups" VALUES(X'DC680A5FB45C6CE1A90AE8F723999FAF',1,X'7B226964223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D2C226E616D65223A2267726F75702D62222C226465736372697074696F6E223A2266757A7A2067726F75702062222C2265706F6368223A312C226D656D62657273223A5B7B226964223A5B38372C3233352C35342C35362C3234352C33312C37372C3139372C3230302C3231332C3136372C35302C37352C37312C3232332C3135332C3233322C32322C3230372C3230342C39312C39342C3137372C33362C39312C3230302C3230312C3132382C34312C3234392C3233302C3131365D2C2263726564656E7469616C223A5B3137362C3233322C3134362C3138392C3130342C3130342C38392C3134302C3235332C33382C36332C3133322C3133332C3131382C3135312C3230312C32302C3235352C3139392C3138382C34362C34322C342C3130372C37352C34382C34342C3130332C3134312C3136382C3130312C37305D7D2C7B226964223A5B39322C37382C31332C3233362C3131342C32312C3232362C3130342C35312C3134372C3133352C34382C3232392C3232392C352C3137302C39382C38302C37372C3136382C39312C3136352C3131332C362C3136342C3130372C39302C33362C342C3235322C3135372C3134325D2C2263726564656E7469616C223A5B322C3130332C3139392C3230362C3138322C34312C3132392C332C3133362C3138352C3135382C32312C3134312C39362C38342C38382C3131342C36362C3231372C33302C37322C3235352C3134332C31352C3133332C3135342C3132302C33352C3132392C37342C3235302C33385D7D5D2C2272657175697265645F6361706162696C6974696573223A7B2270726F706F73616C73223A5B385D2C22657874656E73696F6E73223A5B365D2C226170705F636F6D706F6E656E7473223A7B22696473223A5B33323736392C33323737312C33323737322C33323737372C33323738305D7D7D2C2270726F746F636F6C5F70726F66696C65223A2263757272656E74222C2272656D6F766564223A66616C73652C22756E7265636F76657261626C65223A66616C73652C226A6F696E5F65706F6368223A312C226C6F63616C5F636F70795F696E7374616C6C5F65706F6368223A312C226C6F63616C5F636F70795F77656C636F6D655F637265617465645F6174223A313730303030303030307D',-1);
INSERT INTO "cgka_groups" VALUES(X'E4DAE01C967C2C887D4BC9CBC1E17A27',1,X'7B226964223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D2C226E616D65223A2267726F75702D61222C226465736372697074696F6E223A2266757A7A2067726F75702061222C2265706F6368223A312C226D656D62657273223A5B7B226964223A5B38372C3233352C35342C35362C3234352C33312C37372C3139372C3230302C3231332C3136372C35302C37352C37312C3232332C3135332C3233322C32322C3230372C3230342C39312C39342C3137372C33362C39312C3230302C3230312C3132382C34312C3234392C3233302C3131365D2C2263726564656E7469616C223A5B3137362C3233322C3134362C3138392C3130342C3130342C38392C3134302C3235332C33382C36332C3133322C3133332C3131382C3135312C3230312C32302C3235352C3139392C3138382C34362C34322C342C3130372C37352C34382C34342C3130332C3134312C3136382C3130312C37305D7D2C7B226964223A5B39322C37382C31332C3233362C3131342C32312C3232362C3130342C35312C3134372C3133352C34382C3232392C3232392C352C3137302C39382C38302C37372C3136382C39312C3136352C3131332C362C3136342C3130372C39302C33362C342C3235322C3135372C3134325D2C2263726564656E7469616C223A5B322C3130332C3139392C3230362C3138322C34312C3132392C332C3133362C3138352C3135382C32312C3134312C39362C38342C38382C3131342C36362C3231372C33302C37322C3235352C3134332C31352C3133332C3135342C3132302C33352C3132392C37342C3235302C33385D7D5D2C2272657175697265645F6361706162696C6974696573223A7B2270726F706F73616C73223A5B385D2C22657874656E73696F6E73223A5B365D2C226170705F636F6D706F6E656E7473223A7B22696473223A5B33323736392C33323737312C33323737322C33323737372C33323738305D7D7D2C2270726F746F636F6C5F70726F66696C65223A2263757272656E74222C2272656D6F766564223A66616C73652C22756E7265636F76657261626C65223A66616C73652C226A6F696E5F65706F6368223A312C226C6F63616C5F636F70795F696E7374616C6C5F65706F6368223A312C226C6F63616C5F636F70795F77656C636F6D655F637265617465645F6174223A313730303030303030307D',-1);
CREATE TABLE cgka_ingress_dedup (
    insert_order INTEGER PRIMARY KEY AUTOINCREMENT,
    id BLOB NOT NULL UNIQUE
);
INSERT INTO "cgka_ingress_dedup" VALUES(1,X'E350017AD51DCE1DBC1FD43A7A6E00955493E9FBEEAC118908BA84B6A7608C48');
INSERT INTO "cgka_ingress_dedup" VALUES(2,X'4E7AAE3126D83C3D6826858F593069F0583EC09CAB0A234681E618B4394268A4');
INSERT INTO "cgka_ingress_dedup" VALUES(3,X'960F5E6B60CC93990C2E69B680A10AE03D89DD5F862085B1F438655863A42665');
INSERT INTO "cgka_ingress_dedup" VALUES(4,X'AA8C8DEC5AADF3CB71029B61E265C9AB80CDE6BFD982B4ECBC5CC32A69C449B9');
CREATE TABLE cgka_invitation_admissions (
            group_id BLOB PRIMARY KEY NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            generation BLOB NOT NULL CHECK(length(generation) = 32),
            created_locally INTEGER NOT NULL CHECK(created_locally IN (0, 1)),
            via_welcome BLOB,
            CHECK((created_locally = 1 AND via_welcome IS NULL)
                OR (created_locally = 0 AND via_welcome IS NOT NULL))
        );
INSERT INTO "cgka_invitation_admissions" VALUES(X'DC680A5FB45C6CE1A90AE8F723999FAF',X'367D3476E6CA1B1D411DD19E0CBAE658CB43E0967F16534F449E1944D709658D',0,X'960F5E6B60CC93990C2E69B680A10AE03D89DD5F862085B1F438655863A42665');
INSERT INTO "cgka_invitation_admissions" VALUES(X'E4DAE01C967C2C887D4BC9CBC1E17A27',X'201BE880AC0A086DBF2DD3DB4DE0B360A77AB783E5F9FBED4D986BD1B6BEAF47',0,X'E350017AD51DCE1DBC1FD43A7A6E00955493E9FBEEAC118908BA84B6A7608C48');
CREATE TABLE cgka_key_package_lifecycle (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    record BLOB NOT NULL
);
INSERT INTO "cgka_key_package_lifecycle" VALUES(1,X'7B22737461626C655F736C6F745F6964223A22222C227068617365223A22636F6D706C657465222C2263757272656E745F6B65795F7061636B616765223A6E756C6C2C2263757272656E745F6B65795F7061636B6167655F726566223A6E756C6C2C2263757272656E745F6E6F745F6265666F7265223A6E756C6C2C2263757272656E745F6E6F745F6166746572223A6E756C6C2C22617574686F7265645F6576656E745F6964223A6E756C6C2C22617574686F7265645F6576656E745F637265617465645F6174223A6E756C6C2C22617574686F7265645F7369676E65645F6576656E74223A6E756C6C2C227075626C69636174696F6E5F74617267657473223A5B5D2C22726566726573685F6174223A6E756C6C2C22757067726164655F726F746174696F6E5F7265636F72646564223A66616C73652C2267656E65726174696F6E5F7265766973696F6E223A302C226C6173745F636F6E73756D65645F6B65795F7061636B6167655F726566223A6E756C6C2C226C6173745F636F6E73756D65645F6174223A6E756C6C2C2272657461696E65645F707269766174655F6D6174657269616C223A5B5D2C2270656E64696E675F7265706C6163656D656E74223A6E756C6C2C22756E757361626C655F61727469666163745F7265706C616365645F6279223A6E756C6C2C22736C6F745F77697468647261776E5F6174223A6E756C6C7D');
CREATE TABLE cgka_leave_requests (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    record BLOB NOT NULL
);
CREATE TABLE cgka_maintenance_obligations (
    id BLOB PRIMARY KEY,
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    insert_order INTEGER NOT NULL UNIQUE,
    record BLOB NOT NULL
);
INSERT INTO "cgka_maintenance_obligations" VALUES(X'7219D92532A6FE773BFA7C8029D469F63ECB78145BC2CCE26E5390BB4854C6AD',X'DC680A5FB45C6CE1A90AE8F723999FAF',2,X'7B226964223A5B3131342C32352C3231372C33372C35302C3136362C3235342C3131392C35392C3235302C3132342C3132382C34312C3231322C3130352C3234362C36322C3230332C3132302C32302C39312C3139342C3230342C3232362C3131302C38332C3134342C3138372C37322C38342C3139382C3137335D2C2267726F75705F6964223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D2C2274726967676572223A22706F73745F6A6F696E222C227068617365223A2263617463685F7570222C22637265617465645F6174223A313730303030303030302C226F7065726174696F6E616C5F7461726765745F6174223A313730303038363430302C226F766572647565223A66616C73652C22656F73655F646561646C696E655F6174223A6E756C6C2C2267726163655F756E74696C223A6E756C6C2C2271756965745F73696E6365223A6E756C6C2C226F776E5F6C6561665F626173656C696E655F68617368223A5B3235342C3138332C3232352C3130322C3232312C3233392C3134322C35352C36322C3132372C34382C3135342C3132362C39332C38352C34342C3235332C3135372C32302C38312C35312C3138302C3233352C3135352C34382C3135322C32382C3234302C3131312C31352C3233352C3235315D2C2273616D706C65645F6A69747465725F6D73223A343639382C226E6F745F6265666F7265223A6E756C6C2C22617474656D70745F636F756E74223A302C2273656D616E7469635F726561726D5F636F756E74223A302C226C6173745F6661696C7572655F636F6465223A6E756C6C7D');
INSERT INTO "cgka_maintenance_obligations" VALUES(X'825170F8B5BBBB9780DCCBF5A26C9BDB02B1DC6C256C635242BD4E5B74EEF573',X'E4DAE01C967C2C887D4BC9CBC1E17A27',1,X'7B226964223A5B3133302C38312C3131322C3234382C3138312C3138372C3138372C3135312C3132382C3232302C3230332C3234352C3136322C3130382C3135352C3231392C322C3137372C3232302C3130382C33372C3130382C39392C38322C36362C3138392C37382C39312C3131362C3233382C3234352C3131355D2C2267726F75705F6964223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D2C2274726967676572223A22706F73745F6A6F696E222C227068617365223A2263617463685F7570222C22637265617465645F6174223A313730303030303030302C226F7065726174696F6E616C5F7461726765745F6174223A313730303038363430302C226F766572647565223A66616C73652C22656F73655F646561646C696E655F6174223A6E756C6C2C2267726163655F756E74696C223A6E756C6C2C2271756965745F73696E6365223A6E756C6C2C226F776E5F6C6561665F626173656C696E655F68617368223A5B3230322C3139332C39382C35342C32392C3138392C3134302C34392C37302C3232352C38312C32332C3131302C3130342C33362C3233312C34392C39322C3233322C3133342C32392C39332C3131342C3134332C38372C3139392C3132382C3130392C37352C34312C3130312C37375D2C2273616D706C65645F6A69747465725F6D73223A32363632342C226E6F745F6265666F7265223A6E756C6C2C22617474656D70745F636F756E74223A302C2273656D616E7469635F726561726D5F636F756E74223A302C226C6173745F6661696C7572655F636F6465223A6E756C6C7D');
CREATE TABLE cgka_maintenance_settings (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    periodic_policy INTEGER NOT NULL
);
INSERT INTO "cgka_maintenance_settings" VALUES(1,1);
CREATE TABLE cgka_member_validation_cache (
    group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
    marker BLOB NOT NULL
);
CREATE TABLE "cgka_messages" (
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
INSERT INTO "cgka_messages" VALUES(1,X'E350017AD51DCE1DBC1FD43A7A6E00955493E9FBEEAC118908BA84B6A7608C48',X'E4DAE01C967C2C887D4BC9CBC1E17A27',1,2,2,NULL,X'4D444B4D5000020020E350017AD51DCE1DBC1FD43A7A6E00955493E9FBEEAC118908BA84B6A7608C4844F0000100030001409820AD251B188E488CEA49D131F9378CDA16FB16B0A829FA9D2AAFD517C68084A7562009E8700609FD04E8F6BF2D287F9F400A2079B3BE275CEE16AE1C7B92B9B5962640549E6D011D35FE16636946EFD4B54CAE4B140EDCEED9917D24D925A81E0ED78711B5F890905D2FB44C6E6915840358D49411BDFD02F11E2C0497F650FB89E9FBC890C4BAA53FFD7D21B7F4C44F95B65DC9BBAD4BF8444E284177844696DB44DB23E7A4D612FFC51FD42A0AF4797AE9626CFD83265C3F0F0D8ED9DFD4A65224642BCF2036EA7BF5B10A0438FB26FF681E083BD3A572A435B175F5BDC233412E8509D9305B0A29A3FBB835D70BF689F7045B18C8A6B9A71144364C5C03F632A2147ECC4097CCCBA5B265264350F1FEE58E5D7197FC2B11A5C697C55C944337372D2364E387DC19900B6D20F82DE7E8E2178B603F631593D8D48F3BF8476D27CE3B123CAEE1157DA9D35619821F038794388E5F15B4C2B6316C7F1185BB0373FFB861EBE2A491C411D41CE86ECC89474933F459E13EA59738AC7ECEF73F5C0045FFEA7EA7048C89CF54BB3E9B027009F181DAE1AF8B6C6540F5D89510AF94F0B0578DB680195C61F0474ADA42A27683EBFE4844E99F2C766F752B65EF5FE9049514FCFA2737DCBFC15425F3A91097251EE0DD504DCD58976EFFEAE58111873FAB454F84BD2C6AD9200E8BC4FC8548660B527D726ECAF5F636E13E3DB57210DF3CA6439D5B7FD063FAFFBE2C73CB7A5D1CD1743BC567B4F311934E6B549927329DAC56250C6993CE8FDA9C63243B671EB639451A4A56EC1F8EF293CD475B6AF694E47538A3A6C81DDC99D3D1F6BDCE7A7E4B8601FF8FA57055FC62EB2B50F57E50070CB1FAF8EB130967513D5B547AFE3EF42138FD3470D6B676B108A9EF601345ACAFEA75ECB42864088BE747A571AC66CF3E32356D47EB25FD345328ADA218B269519761BD028EEBA1B1CE465579BF31743E7DCB70D702583E4C8C529AC15C9AEFCA7D0BCF41EDA1220B39AB98ED7183302679F66BC90DBCFB62A247A54C428D4AD26B31526395593CA7694EBC1732D2E1652E0A8087D68AB37FADB7F361A0290453BB43C1D3EDBBAEC4FD3A2BDA609E7AF4C4B49D1D1FFE11565A95C250133813C42945D6D7E9D22A9B87E23039B74B0DED07D5E88B2E68E5FCB9DBD9E87C667A9A5A0CDA17E9F0208FDBD3A8CD8061100D986C6CB8FA3488B8FBCC68AB411E681EE0238C19C61FC6DC557AF832C60E010161C870EC2CD3668BCF5697459850E197694DAE782D923119899F30461AFE9F5787720A0C12080E7327C2F4700E2D07C8657577F57AD983E7F2B9655FCDC4AAA9102D6D0DBB04C8BA5A6DB76049FB83457A2864087570FB7CD0CF498A26EAA0191AD9A6E2FAE1153E83643C5233B1220DE2E92C2B437D81BBD757A40A0BD2F848B3996272EDD572985212D53199B3579C8EE25C6AFE785BDB3D34F55A7243DD6206F9C7ACC0F54DCD0EEB00BA9DC278BE490F90CDC75470876A275225B852592570AFD69083DD68670EED7FA02CCC6A95AF2546B1AFCECCFBCB90E785AD3703B374312DC5FACFC5DCF7708EB6E03E66FF3DB62EA355E63933BCCF89E97914ECD6C8551692D92BE73AD8D9FB7828ABB89ABC1B8161D7735C1959644B0D5E037D499A816C8780C6FDF237B6001F869F5024A661F6C2BD4FB89042780295064D7225CD010833B257699F3222A24D5E82BB3647D91BDF139DC38EB76DB998644178285B0FD2FB585A860C3EB608633F1974E53954472C000000006553F10000097261772D696E626F7801205C4E0DEC7215E26833938730E5E505AA62504DA85BA57106A46B5A2404FC9D8E',NULL,0,NULL);
INSERT INTO "cgka_messages" VALUES(2,X'960F5E6B60CC93990C2E69B680A10AE03D89DD5F862085B1F438655863A42665',X'DC680A5FB45C6CE1A90AE8F723999FAF',1,2,2,NULL,X'4D444B4D5000020020960F5E6B60CC93990C2E69B680A10AE03D89DD5F862085B1F438655863A4266544F00001000300014098209FAF9B3DA540C7763D2D618B363EAA271BFEC6BD84CA0516031F215FF743A64320929BA1F3CD48151CBC09C3A74670BFDCA9D781EE18414BB6E6636C890D7ADD7040547988079E7C764493E5583D6761178EA98428BDB247BD1C9F19C8403B73C70B341D6AC723C9559651164915AF4188A01082C83EE7E3477E3A6827A90529061E7D529C6144962BB6B18BC71ED2787E51930AB48175444EA25E3E574CC07A965CE818DBC1C96E116FA3CCA3C92CFF86757DF8E9681995F496B97C5A860A6876617BF9FEEB26F8C8D4F6DFB4F22E1AE414BA0C82AC230C8C8278FE7CC50D0F0224D3DF7CD817BC36DCDA301A88C35293C67CE0E64602039E43251DC92CF1778EB837E39082F06A07E2D8E263F65CC9919AB4CA893D3CFE388CE0C9827A27E43A75416FCF1D9D3499461F33C39BC265B806ED3C94790989F7AE30E394D07245F789D594D2964D6D3393D9C872311A521C84D69AD13AA9DA8735677AE57C050675BDC1E9F128E36E170CEF3AEB2EAD19B9BC41C1DC59BADF857188EBE74E62E9E54964D317D3D82DDFA0657FEBC8FE48826B3C5579A4FF45B9D48E2EFB8DD38B3D979B8C3B7F84F140A354E27659E8AC2CDCDEEE659B63D363552063D93A14ACBAB996F42CF83F9F478D770B950AD07DF8C5432D37832D85D9546546480143DC140B68E46F26D7A0A4E6A075F59BAEF92BBAC8A3A502380AB687395B59EE883AF5F59A58D88538F302BD9F5C4AA87EE141FB80D54D984CF130CE052F37B51E43A2D27739E3818FA202E6D051BF8726C7E03E34973AE43A4862E0D280D3AEB0BE8C072289282A7006E637DA88F2A14F9DEFF7CB233220B0C16261246713A27E5C6A4AA23F5360A49C4C3EED0DEE77BA338A612D7F997CDEA2018213E2FA104CF59128FCA125A64934E818A7B8784ABB34E5BDBE685ED7E083580E98715CADE12A3C890705A0DE327310F6743BE5DC0236E3FCA72A1E24DB29883462E423D1C29F5D83BAAA98D37643FBFD9B775C8F797BFE90FEBDA76BED5A06C5CC28F99A934A4BA414F87056A736C87A08972E8C74E6856DA7B21CBEF8CDDB8667010A9D97EF9CC0E49703B3EE37C8F3EE9BFEEA3E940397D6CAA3FC83AD46E5A935E3B052FC93C7B1CDFB2EC6BA46C9485BFB617960274B1A9EE8843CE36B012C234D524D8F55FB1ECBE0357865D9FDA03F2722B80CF48DF2DE3E0F456B23570C011E1D08084E797BC7FC6936CB146A055C89E6B44B6A008D155C8F55009187C54C8858ABC68D6BC548DB397B2B0C34DDE95C6DCC23FB0E856DA58FACD4821AFC09879D3BC8DB79ED0C8AFF3871804E338A07921E4CF7A8E00055CFC8A2A501754C7B8F0536F152C15B4A6B66EA683EFFCA783E70C43A6E146142883C8A454147716F7E026CC6527DBB707F46D75B8C3B2A080E5BE9EE0B66FA1C4336AD8974FC6C164D401F18E2D2175B6CD22988326B060596F65F78D2CDE669EDEFAD98453BD82349D89DBE860F4D40D8D7CBED7C0577684F7808CCBCDA7DA09E81A49ED66237E29A6C55797DBC77868264A8DF8FBD045CD25970AC02D28AEC094148D74D0FAA4DBF7B9382E4BDAF5FACFD171BE2B0A0AEAD5DDB88F1F1F9E28D9FB66DA4B56F773918D61D002938271713CCCEA5AFC700B4164DACA1BA5F7234151EE5DF4DB5F03815B45116EDE2AE0B371AA24F483AF84F02D9682D4BE6CE27B05AD77B56EA9AE3349F54A48C0F0BEB80B03AF6C2E24E31536B289244212A8D5AC43F53BE83F88BDAE70218639D627236000000006553F10000097261772D696E626F7801205C4E0DEC7215E26833938730E5E505AA62504DA85BA57106A46B5A2404FC9D8E',NULL,0,NULL);
CREATE TABLE cgka_openmls_write_epoch (
             singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
             generation INTEGER NOT NULL
         );
INSERT INTO "cgka_openmls_write_epoch" VALUES(1,31);
CREATE TABLE cgka_outbound_fanout (
    insert_order INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id BLOB NOT NULL UNIQUE,
    group_id BLOB,
    record BLOB NOT NULL,
    FOREIGN KEY(group_id) REFERENCES cgka_groups(id) ON DELETE CASCADE
);
CREATE TABLE cgka_own_commit_intents (
    commit_id BLOB PRIMARY KEY,
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    insert_order INTEGER NOT NULL UNIQUE,
    record BLOB NOT NULL
);
CREATE TABLE cgka_pending_ref_watermark (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            high_water BLOB NOT NULL CHECK (typeof(high_water) = 'blob' AND length(high_water) = 8)
        );
INSERT INTO "cgka_pending_ref_watermark" VALUES(1,X'0000000000000000');
CREATE TABLE cgka_private_key_packages (
            key_package_ref BLOB PRIMARY KEY NOT NULL,
            issued_at INTEGER NOT NULL CHECK(issued_at >= 0),
            record BLOB NOT NULL
        );
CREATE TABLE cgka_processed_transport_ids (
    id       BLOB PRIMARY KEY,
    group_id BLOB NOT NULL
             REFERENCES cgka_groups(id) ON DELETE CASCADE
, content_id BLOB, source_observed_order INTEGER, source_epoch INTEGER, source_observed_at_ms INTEGER, source_proof BLOB, source_identity BLOB, source_application_id BLOB, source_has_leaf INTEGER, source_slot_hint BLOB, source_resolved INTEGER, qualified_slot BLOB, qualified_tag_key BLOB);
CREATE TABLE "cgka_queued_outbound" (
    insert_order INTEGER PRIMARY KEY AUTOINCREMENT,
    id BLOB NOT NULL UNIQUE,
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    created_at_ms INTEGER NOT NULL,
    record BLOB NOT NULL
);
CREATE TABLE cgka_released_transport_receipts (
    id BLOB PRIMARY KEY,
    group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL CHECK (epoch >= 0)
, inventory_invalidated INTEGER NOT NULL DEFAULT 0 CHECK(inventory_invalidated IN (0,1)), stall_evidence
         INTEGER NOT NULL DEFAULT 1 CHECK (stall_evidence IN (0,1)));
CREATE TABLE cgka_roster_tag_keys (
            group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            slot BLOB NOT NULL CHECK(length(slot) = 32),
            tag_signature_key BLOB NOT NULL,
            last_seen_at INTEGER NOT NULL CHECK(last_seen_at >= 0),
            seen_seq INTEGER NOT NULL CHECK(seen_seq > 0),
            held_as_removed INTEGER NOT NULL CHECK(held_as_removed IN (0, 1)),
            PRIMARY KEY (group_id, slot, tag_signature_key)
        );
CREATE TABLE cgka_schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at_unix_seconds INTEGER NOT NULL
);
INSERT INTO "cgka_schema_migrations" VALUES(1,'0001_initial_schema',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(10,'0010_encrypted_media_epoch_secrets',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(100,'0100_attachment_explicit_priority',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(101,'0101_outgoing_attachment_uploads',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(102,'0102_attachment_emoji_role',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(103,'0103_outgoing_attachment_upload_bodies',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(104,'0104_file_attachment_retention',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(105,'0105_file_attachment_partials',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(106,'0106_retained_attachment_chunks',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(107,'0107_moderation_report_outbox',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(108,'0108_account_attachment_history',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(109,'0109_attachment_storage_block',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(11,'0011_chat_list_avatar_url',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(110,'0110_media_files',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(111,'0111_message_openmls_content',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(112,'0112_wire_partials',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(113,'0113_staged_media',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(114,'0114_avatar_media_files',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(115,'0115_recovery_replay_admission',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(116,'0116_attachment_keep_media',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(117,'0117_push_token_reshare_repair',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(118,'0118_push_token_gossip_state',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(119,'0119_push_snapshot_owed',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(12,'0012_app_event_origin_commit',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(120,'0120_member_count_accounts',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(121,'0121_drop_member_capabilities',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(122,'0122_push_join_window',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(123,'0123_recovery_coverage_ledger',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(124,'0124_recovery_attempt_cap',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(125,'0125_device_groups',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(126,'0126_recovery_coverage_uncovers',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(127,'0127_recovery_units',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(128,'0128_loss_evidence_routes',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(129,'0129_device_group_welcome_expectations',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(13,'0013_app_event_kind_order_index',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(130,'0130_recovery_coverage_remainders',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(131,'0131_account_sign_ins',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(132,'0132_loss_import_revision',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(133,'0133_device_links',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(134,'0134_recovery_recheck_revision',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(135,'0135_recovery_unit_fences',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(136,'0136_recovery_conversion',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(137,'0137_device_renames',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(138,'0138_account_device_history_keys',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(139,'0139_app_event_imports',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(14,'0014_message_timeline_reply_lookup_index',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(140,'0140_private_key_packages',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(141,'0141_sonar_stickers',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(142,'0142_sticker_asset_history',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(143,'0143_device_activity',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(144,'0144_announced_key_packages',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(145,'0145_roster_tag_keys',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(146,'0146_device_removals',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(147,'0147_device_removed_membership',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(148,'0148_compromise_warning',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(149,'0149_history_deliveries',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(15,'0015_member_validation_cache',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(150,'0150_epoch_gap_retries',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(151,'0151_recovery_unit_saturated_second',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(152,'0152_reopened_epoch_gaps',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(153,'0153_recovery_copies',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(16,'0016_leave_requests',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(160,'0160_sibling_welcomes',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(161,'0161_small_state',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(162,'0162_imported_media_file_keys',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(163,'0163_backup_recovery_key',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(164,'0164_backup_ledger',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(165,'0165_drop_announced_key_packages',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(166,'0166_blossom_history_deliveries',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(167,'0167_reaction_attachment_sources',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(168,'0168_backup_restore',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(169,'0169_sibling_welcome_resends',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(17,'0017_notification_settings_default_on',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(170,'0170_invitation_decisions',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(171,'0171_device_edit_settings',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(172,'0172_group_rejoin',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(173,'0173_recipient_confirmed_sends',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(174,'0174_heartbeat_welcome_repair',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(175,'0175_pending_ref_watermark',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(176,'0176_device_group_moves',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(177,'0177_welcome_failure_size_class',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(178,'0178_emoji_sets',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(179,'0179_chat_list_kind',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(18,'0018_account_group_self_membership',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(180,'0180_removal_validation',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(19,'0019_chat_list_unread_mention_count',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(2,'0002_account_device_signers',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(20,'0020_message_modifier_edges',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(200,'0200_chat_list_search_text',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(201,'0201_device_inactivity_clock',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(202,'0202_sticker_pack_relays',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(203,'0203_prepared_group_member_outcomes',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(204,'0204_deleted_failed_sends',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(205,'0205_attachment_storage_readmitted',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(206,'0206_committed_rosters',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(207,'0207_commit_refusals',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(208,'0208_nip22_comments',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(209,'0209_file_backed_draft_attachments',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(21,'0021_push_token_owner_signatures',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(210,'0210_changes_not_delivered',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(211,'0211_sign_in_removals',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(212,'0212_attachment_body_removals',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(213,'0213_epoch_gap_visit_window',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(214,'0214_link_chat_progress',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(215,'0215_released_receipt_stall_evidence',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(216,'0216_welcome_key_package_event_id',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(217,'0217_untyped_thread_messages',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(218,'0218_retired_agent_text_streams',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(219,'0219_agent_item_order',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(22,'0022_chat_list_self_membership',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(220,'0220_chat_activity_creation_fallback',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(221,'0221_agent_item_expired_targets',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(222,'0222_small_state_broadcast_devices',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(223,'0223_local_deletion_invitation',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(224,'0224_epoch_gap_evidence_floor',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(225,'0225_welcome_delivery_ledger',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(226,'0226_local_submission_refused',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(227,'0227_welcome_expiry_mark',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(228,'0228_canonicalize_group_id_hex',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(229,'0229_unsealed_welcome',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(23,'0023_chat_list_projection_version',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(230,'0230_recovery_hot_path_indexes',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(231,'0231_link_chat_closed_count',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(232,'0232_epoch_gap_gen3',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(233,'0233_drop_gen2_recovery_tables',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(234,'0234_chat_list_unread_mentions',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(235,'0235_openmls_write_epoch',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(236,'0236_recovery_route_pacing',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(24,'0024_pending_welcome_delivery',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(25,'0025_chat_notification_settings',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(26,'0026_message_drafts',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(27,'0027_app_event_moderation_grant',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(28,'0028_ingress_dedup',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(29,'0029_app_event_retention_decision',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(3,'0003_group_foreign_keys',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(30,'0030_prior_nostr_routes',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(31,'0031_outbound_fanout',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(32,'0032_encrypted_media_secret_references',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(33,'0033_push_registration_gossip_outbox',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(34,'0034_maintenance_publication',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(35,'0035_durable_convergence_passes',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(36,'0036_agent_stream_publisher_sequences',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(37,'0037_chat_list_semantic_timestamps',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(38,'0038_chat_list_interaction_state',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(39,'0039_chat_pin_positions',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(4,'0004_app_timeline',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(40,'0040_disband_requests',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(41,'0041_secure_delete_checkpoint_intents',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(42,'0042_group_state_checkpoints',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(43,'0043_transport_group_routes',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(44,'0044_local_group_deletion_frontiers',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(45,'0045_timeline_canonical_order',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(46,'0046_message_group_state_epoch_index',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(47,'0047_normalized_message_records',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(48,'0048_deferred_peel_generations',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(49,'0049_pending_invite_index',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(5,'0005_account_projection',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(50,'0050_direct_conversation_members',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(51,'0051_prepared_group_image_uploads',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(52,'0052_epoch_backfill_intents',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(53,'0053_account_delivery_recovery',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(54,'0054_transport_reconciliation_items',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(55,'0055_epoch_stall_evidence',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(56,'0056_chat_list_accepted_activity_high_water',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(57,'0057_openmls_values_msgpack',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(58,'0058_processed_transport_ids',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(59,'0059_chat_list_unread_membership',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(6,'0006_chat_list_projection',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(60,'0060_released_transport_receipts',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(61,'0061_transport_reconciliation_replay_cursor',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(62,'0062_chat_list_preview_indexes',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(63,'0063_query_indexes',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(64,'0064_own_commit_intents',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(65,'0065_chat_presentation',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(66,'0066_chat_presentation_maintenance',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(67,'0067_invitation_recovery',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(68,'0068_media_epoch_index',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(69,'0069_chat_readiness_index',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(7,'0007_timeline_projection_indexes',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(70,'0070_forgotten_groups',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(71,'0071_group_reset_cutoff',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(72,'0072_chat_list_pages',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(73,'0073_message_draft_revisions',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(74,'0074_chat_list_invite_attention',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(75,'0075_user_blocks',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(76,'0076_accepted_edits',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(77,'0077_avatar_cache',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(78,'0078_avatar_acquisition',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(79,'0079_content_reports',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(8,'0008_timeline_invalidation_status',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(80,'0080_avatar_target_lookup',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(81,'0081_attachment_history',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(82,'0082_deletion_provenance',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(83,'0083_attachment_acquisition',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(84,'0084_attachment_worker_demand',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(85,'0085_attachment_partials',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(86,'0086_attachment_controls',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(87,'0087_attachment_automatic_history',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(88,'0088_draft_attachment_descriptors',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(89,'0089_local_submissions',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(9,'0009_app_event_source_epoch',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(90,'0090_poll_response_edges',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(91,'0091_account_local_identity',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(92,'0092_account_recovery_owner',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(93,'0093_recovery_route_snapshot',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(94,'0094_qualified_stall_observations',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(95,'0095_recovery_comparison',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(96,'0096_account_delivery_spill',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(97,'0097_loss_created_at_bound',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(98,'0098_recovery_history_notices',1796300520);
INSERT INTO "cgka_schema_migrations" VALUES(99,'0099_attachment_preparation_deferrals',1796300520);
CREATE TABLE cgka_sibling_adds (
            group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            slot BLOB NOT NULL CHECK(length(slot) = 32),
            added_at INTEGER NOT NULL CHECK(added_at >= 0),
            PRIMARY KEY (group_id, slot)
        ) WITHOUT ROWID;
CREATE TABLE cgka_transport_fanout (
    id BLOB PRIMARY KEY,
    group_id BLOB REFERENCES cgka_groups(id) ON DELETE CASCADE,
    insert_order INTEGER NOT NULL UNIQUE,
    record BLOB NOT NULL
);
CREATE TABLE cgka_transport_group_routes (
    transport_group_id BLOB PRIMARY KEY,
    group_id BLOB NOT NULL,
    source_epoch INTEGER NOT NULL,
    FOREIGN KEY (group_id) REFERENCES cgka_groups(id) ON DELETE CASCADE
);
INSERT INTO "cgka_transport_group_routes" VALUES(X'A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1',X'E4DAE01C967C2C887D4BC9CBC1E17A27',1);
INSERT INTO "cgka_transport_group_routes" VALUES(X'B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2',X'DC680A5FB45C6CE1A90AE8F723999FAF',1);
CREATE TABLE cgka_welcome_delivery_ledger (
            welcome_id BLOB PRIMARY KEY,
            group_id BLOB NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            record BLOB NOT NULL
        );
CREATE TABLE cgka_welcomes (
    message_id BLOB PRIMARY KEY,
    group_id BLOB NOT NULL,
    record BLOB NOT NULL
);
CREATE TABLE chat_list_navigation_meta (
             id INTEGER PRIMARY KEY CHECK(id = 1),
             revision INTEGER NOT NULL DEFAULT 0
                 CHECK(typeof(revision) = 'integer' AND revision >= 0),
             pin_rewrite_in_progress INTEGER NOT NULL DEFAULT 0
                 CHECK(pin_rewrite_in_progress IN (0, 1))
         );
INSERT INTO "chat_list_navigation_meta" VALUES(1,0,0);
CREATE TABLE chat_list_projection_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mention_counts_version INTEGER NOT NULL DEFAULT 0
);
INSERT INTO "chat_list_projection_meta" VALUES(1,0);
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
CREATE TABLE chat_list_unread_dirty_messages (
    group_id_hex   TEXT NOT NULL
                   REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
    message_id_hex TEXT NOT NULL,
    PRIMARY KEY (group_id_hex, message_id_hex)
);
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
CREATE TABLE chat_notification_settings (
    group_id_hex TEXT PRIMARY KEY NOT NULL,
    muted_until_ms INTEGER,
    updated_at_ms INTEGER NOT NULL,
    FOREIGN KEY (group_id_hex) REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
);
CREATE TABLE chat_pin_positions (
    group_id_hex TEXT PRIMARY KEY NOT NULL,
    ordinal INTEGER NOT NULL UNIQUE CHECK (ordinal >= 0),
    FOREIGN KEY (group_id_hex) REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
);
CREATE TABLE chat_presentation_checkpoint (
        id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL DEFAULT 0
            CHECK(typeof(generation)='integer' AND generation>=0), state BLOB);
INSERT INTO "chat_presentation_checkpoint" VALUES(1,0,NULL);
CREATE TABLE "chat_presentation_dependencies" (
    group_id_hex TEXT NOT NULL REFERENCES chat_list_rows(group_id_hex) ON DELETE CASCADE,
    member_id_hex TEXT NOT NULL,
    roles INTEGER NOT NULL CHECK(roles BETWEEN 1 AND 7),
    PRIMARY KEY(group_id_hex, member_id_hex)
);
CREATE TABLE chat_presentation_members (
    group_id_hex TEXT NOT NULL REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
    member_id_hex TEXT NOT NULL,
    PRIMARY KEY(group_id_hex, member_id_hex)
);
CREATE TABLE chat_presentation_meta (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    store_epoch BLOB NOT NULL CHECK(length(store_epoch) = 16),
    revision INTEGER NOT NULL DEFAULT 0 CHECK(typeof(revision) = 'integer' AND revision >= 0)
);
INSERT INTO "chat_presentation_meta" VALUES(1,X'D4908838964D72527743E6CA64E4487D',0);
CREATE TABLE chat_presentation_row_work (
            group_id_hex TEXT PRIMARY KEY REFERENCES account_groups(group_id_hex) ON DELETE CASCADE);
CREATE TABLE content_expired_targets (group_id_hex TEXT NOT NULL, message_id_hex TEXT NOT NULL, PRIMARY KEY(group_id_hex,message_id_hex));
CREATE TABLE content_pruned_controls (group_id_hex TEXT NOT NULL, message_id_hex TEXT NOT NULL, PRIMARY KEY(group_id_hex,message_id_hex));
CREATE TABLE content_removal_legacy_holds (
        group_id_hex TEXT NOT NULL, message_id_hex TEXT NOT NULL, target_message_id_hex TEXT NOT NULL,
        PRIMARY KEY(group_id_hex,message_id_hex,target_message_id_hex),
        FOREIGN KEY(group_id_hex,message_id_hex) REFERENCES content_removal_validation(group_id_hex,message_id_hex) ON DELETE CASCADE
    );
CREATE TABLE content_removal_validation (
        group_id_hex TEXT NOT NULL, message_id_hex TEXT NOT NULL,
        state INTEGER NOT NULL CHECK(state IN (0,1,2)), target_message_id_hex TEXT,
        CHECK((state=2 AND target_message_id_hex IS NOT NULL) OR (state!=2 AND target_message_id_hex IS NULL)),
        PRIMARY KEY(group_id_hex,message_id_hex),
        FOREIGN KEY(group_id_hex,message_id_hex) REFERENCES app_events(group_id_hex,message_id_hex) ON DELETE CASCADE
    );
CREATE TABLE content_report_backfill (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1), after_order INTEGER NOT NULL, through_order INTEGER NOT NULL
);
INSERT INTO "content_report_backfill" VALUES(1,0,0);
CREATE TABLE content_reports (
    group_id_hex TEXT NOT NULL, report_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL, message_author TEXT NOT NULL,
    reporter TEXT NOT NULL, reason TEXT NOT NULL, reported_at INTEGER NOT NULL,
    PRIMARY KEY(group_id_hex, report_id_hex),
    FOREIGN KEY(group_id_hex, report_id_hex) REFERENCES app_events(group_id_hex, message_id_hex) ON DELETE CASCADE
);
CREATE TABLE conversation_read_state (
    group_id_hex TEXT PRIMARY KEY NOT NULL,
    last_read_message_id_hex TEXT,
    last_read_timeline_at INTEGER,
    initialized_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL, manually_marked_unread INTEGER NOT NULL DEFAULT 0, last_read_order_class INTEGER, last_read_order_primary INTEGER, last_read_order_phase INTEGER, last_read_order_at INTEGER,
    FOREIGN KEY (group_id_hex) REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
);
CREATE TABLE device_activity (
            slot_id_hex TEXT PRIMARY KEY NOT NULL,
            linked_at INTEGER NOT NULL,
            first_seen_at INTEGER NOT NULL,
            last_active_at INTEGER
        , clock_from INTEGER, marked_inactive INTEGER NOT NULL DEFAULT 0
            CHECK(marked_inactive IN (0, 1))) WITHOUT ROWID;
CREATE TABLE device_group_joins (
            group_id_hex TEXT PRIMARY KEY NOT NULL,
            joined_at INTEGER NOT NULL CHECK(joined_at >= 0)
        );
CREATE TABLE device_group_messages (
            group_id_hex TEXT NOT NULL,
            app_event_id TEXT NOT NULL,
            message_id_hex TEXT,
            kind INTEGER NOT NULL CHECK(kind >= 0),
            recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0),
            PRIMARY KEY (group_id_hex, app_event_id)
        );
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
CREATE TABLE device_groups (
            group_id_hex TEXT PRIMARY KEY NOT NULL,
            trust TEXT NOT NULL CHECK(trust IN (
                'creating', 'created', 'awaiting_welcome', 'linked', 'untrusted'
            )),
            key_package_ref_hex TEXT,
            recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0),
            CHECK((trust = 'untrusted') = (key_package_ref_hex IS NULL))
        );
CREATE TABLE device_heartbeat_sent (
            singleton INTEGER PRIMARY KEY NOT NULL CHECK(singleton = 1),
            group_id_hex TEXT NOT NULL,
            sent_at INTEGER NOT NULL
        );
CREATE TABLE device_inactivity_clock (
            singleton INTEGER PRIMARY KEY NOT NULL CHECK(singleton = 1),
            caught_up_at INTEGER NOT NULL,
            restarted_at INTEGER NOT NULL
        );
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
CREATE TABLE device_removals (
            group_id_hex TEXT NOT NULL,
            slot_hex TEXT NOT NULL,
            requested_at INTEGER NOT NULL CHECK(requested_at >= 0),
            slot_withdrawn_at INTEGER CHECK(slot_withdrawn_at IS NULL OR slot_withdrawn_at >= 0),
            PRIMARY KEY (group_id_hex, slot_hex)
        );
CREATE TABLE device_renames (
            slot_id_hex TEXT PRIMARY KEY NOT NULL,
            label TEXT NOT NULL,
            written BLOB NOT NULL CHECK(length(written) > 0 AND length(written) % 16 = 0),
            replaced BLOB NOT NULL CHECK(length(replaced) > 0 AND length(replaced) % 17 = 0)
        , settings INTEGER
         CHECK(settings IS NULL OR settings BETWEEN 0 AND 7)) WITHOUT ROWID;
CREATE TABLE direct_conversation_members (
    group_id_hex TEXT NOT NULL,
    member_id_hex TEXT NOT NULL,
    PRIMARY KEY (group_id_hex, member_id_hex),
    FOREIGN KEY (group_id_hex) REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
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
CREATE TABLE encrypted_media_epoch_secrets (
    group_id_hex TEXT NOT NULL,
    component_id INTEGER NOT NULL,
    source_epoch INTEGER NOT NULL,
    secret BLOB NOT NULL,
    created_at_unix_seconds INTEGER NOT NULL, retention_managed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (group_id_hex, component_id, source_epoch)
);
CREATE TABLE group_push_gossip_state (
            group_id_hex TEXT PRIMARY KEY
                REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
            joined_at_ms INTEGER,
            last_announced_at_ms INTEGER
        , snapshot_owed_after_epoch INTEGER
            CHECK(snapshot_owed_after_epoch >= 0), joining_since_ms INTEGER, join_window_counted_ms INTEGER NOT NULL DEFAULT 0, announce_owed_at_ms INTEGER);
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
CREATE TABLE "history_deliveries_parked" (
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
CREATE TABLE history_delivery_sends (
            app_event_id TEXT PRIMARY KEY NOT NULL,
            group_id_hex TEXT NOT NULL,
            receiver_slot_hex TEXT NOT NULL,
            recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0)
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
CREATE TABLE kept_recipient_receipts (
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    PRIMARY KEY (group_id_hex, message_id_hex),
    FOREIGN KEY (group_id_hex, message_id_hex)
        REFERENCES app_events (group_id_hex, message_id_hex) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE TABLE link_chat_report_pages (
            group_id TEXT NOT NULL, link_ref TEXT NOT NULL, revision INTEGER NOT NULL,
            page INTEGER NOT NULL, total INTEGER NOT NULL, expires_at INTEGER NOT NULL,
            tokens BLOB NOT NULL, message_id BLOB, closed INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(group_id, page)
         );
CREATE TABLE link_chat_reports (
            group_id TEXT NOT NULL, slot TEXT NOT NULL, link_ref TEXT NOT NULL,
            digest BLOB NOT NULL, revision INTEGER NOT NULL, total INTEGER NOT NULL,
            remaining INTEGER NOT NULL, expires_at INTEGER NOT NULL, closed INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(group_id, slot)
         );
CREATE TABLE local_group_deletion_frontiers (
    group_id_hex TEXT PRIMARY KEY NOT NULL,
    message_insert_order INTEGER NOT NULL CHECK(message_insert_order >= 0),
    prior_nostr_routes_json TEXT NOT NULL DEFAULT '[]'
, pending_confirmation INTEGER CHECK(pending_confirmation IN (0, 1)), welcomer_account_id_hex TEXT, via_welcome_message_id_hex TEXT);
CREATE TABLE "local_message_submissions" (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id_hex TEXT NOT NULL REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
            client_token TEXT NOT NULL CHECK(length(client_token) BETWEEN 1 AND 128),
            message_id_hex TEXT NOT NULL,
            request_hash BLOB NOT NULL CHECK(length(request_hash) = 32),
            payload_hash BLOB NOT NULL CHECK(length(payload_hash) = 32),
            payload BLOB,
            request_json TEXT,
            state INTEGER NOT NULL DEFAULT 0 CHECK(state IN (0, 1, 3, 4)),
            outcome_json TEXT,
            UNIQUE(group_id_hex, client_token),
            UNIQUE(group_id_hex, message_id_hex)
        );
CREATE TABLE locally_forgotten_groups (group_id BLOB PRIMARY KEY NOT NULL, forgotten_at INTEGER NOT NULL DEFAULT 0 CHECK(forgotten_at >= 0), awaiting_welcome INTEGER NOT NULL DEFAULT 1 CHECK(awaiting_welcome IN (0, 1)));
CREATE TABLE media_file_refs (
            token BLOB PRIMARY KEY NOT NULL
                REFERENCES attachment_acquisition(token) ON DELETE CASCADE,
            file_id BLOB NOT NULL REFERENCES media_files(id)
        );
CREATE TABLE "media_files" (
            id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=16),
            file_key BLOB NOT NULL CHECK(length(file_key)=32),
            state INTEGER NOT NULL CHECK(state IN (0,1,2,3)),
            category INTEGER NOT NULL CHECK(category IN (1,2)),
            byte_len INTEGER NOT NULL CHECK(byte_len>=0),
            plaintext_digest BLOB NOT NULL CHECK(length(plaintext_digest)=32),
            created_at INTEGER NOT NULL CHECK(created_at>=0),
            last_used_at INTEGER NOT NULL CHECK(last_used_at>=0)
        );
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
CREATE TABLE message_draft_revision_clock (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            revision INTEGER NOT NULL CHECK(typeof(revision) = 'integer' AND revision >= 0)
        );
INSERT INTO "message_draft_revision_clock" VALUES(1,0);
CREATE TABLE message_draft_revisions (
            group_id_hex TEXT PRIMARY KEY REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
            revision INTEGER NOT NULL CHECK(revision > 0)
        , composition INTEGER NOT NULL DEFAULT 0);
CREATE TABLE message_draft_submissions (
            group_id_hex TEXT PRIMARY KEY REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
            revision INTEGER NOT NULL,
            app_event_id TEXT NOT NULL,
            payload_hash BLOB NOT NULL CHECK(length(payload_hash) = 32)
        );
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
) VIRTUAL, edit_json TEXT, deletion_source TEXT NOT NULL DEFAULT 'unknown', recipient_confirmed INTEGER NOT NULL DEFAULT 0, timeline_order_seq INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (group_id_hex, message_id_hex)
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
CREATE TABLE "notification_settings" (
    account_label TEXT PRIMARY KEY NOT NULL,
    account_id_hex TEXT NOT NULL,
    local_notifications_enabled INTEGER NOT NULL DEFAULT 1,
    native_push_enabled INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE openmls_values (
    provider_version INTEGER NOT NULL,
    label BLOB NOT NULL,
    storage_key BLOB NOT NULL,
    group_key BLOB,
    value BLOB NOT NULL,
    PRIMARY KEY (provider_version, storage_key)
);
INSERT INTO "openmls_values" VALUES(1,X'4170706C69636174696F6E4578706F727454726565',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E763100000000000000154170706C69636174696F6E4578706F727454726565000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D',X'0002929192920000C420C8640CF00F63398636BC54AF02D59ACBB28D09C34E4402EAB485171EF1786837CE00010000');
INSERT INTO "openmls_values" VALUES(1,X'4170706C69636174696F6E4578706F727454726565',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E763100000000000000154170706C69636174696F6E4578706F727454726565000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D',X'0002929192920000C420E6FF4C4BE1BE56477D81817D7B9466D2C6D36C76707EFE6CFC2A2888DE23264ECE00010000');
INSERT INTO "openmls_values" VALUES(1,X'436F6E6669726D6174696F6E546167',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000F436F6E6669726D6174696F6E546167000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D',X'00029191DC0020CCE9CC8424CC956A270372CCA7CCFF58CCCF0710CCDC65CCACCC94CC8ACC8026CCAF40CCAC3162CCFECCF414CC9F27CCB9');
INSERT INTO "openmls_values" VALUES(1,X'436F6E6669726D6174696F6E546167',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000F436F6E6669726D6174696F6E546167000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D',X'00029191DC002051CCFACC820FCCCBCCF446CC97CCA7671B3442CCAF30CCD756CCAE271DCCC0CCD54CCCDCCCA9CCAD662A6FCCF53D7E');
INSERT INTO "openmls_values" VALUES(1,X'45706F63684B65795061697273',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000D45706F63684B6579506169727300000000000000545B7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D2C312C315D0001',X'7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D',X'000292929191DC00202878CCBE371C3D76360BCC88CC87CC8B08CC95CC9FCCC7CCB2614144393CCCF1CCAFCC8313122333CC9F2A519191DC0020221415CCAACC944F74CC9028CCCC6C37CCE0CCF455CCB8286226CCBB29286ACC9BCCC712CCFECC8A2DCC84CCADCCD3929191DC0020CC84CCF25BCCECCCBB7ACCAA73317BCCC2CCB827435CCC8DCCD743CC8B54CC9ACCB974CCA7CCD63702CCB22530CCBF7F9191DC00202742CCF4CCDB137ECCB27D5CCC90312E3CCCCF2F02090911CCF9CCCB6C494BCC931ECCE6CCCECCF6CCA15ECC97');
INSERT INTO "openmls_values" VALUES(1,X'45706F63684B65795061697273',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000D45706F63684B6579506169727300000000000000555B7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D2C312C315D0001',X'7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D',X'000292929191DC00200F6FCC8A0DCCE1CCCF44CC8CCC93CCF2011BCCF1542958CCE90E39CCDD69CCA15C1405CC85CCFDCC8FCCCB0753599191DC00201D3F17CC93CCB2402D75CC99CC80CCFECCDCCCC6CCED4D09CCCC6B230155291E23CC83CCEACCF62F32CCB63ACCF7929191DC0020CCBECCF0CCD775CCA2CCC8CCF4CC8F4A02CC910320704ACC9547CCA5CCBF1BCCD4CC9B7ACCCACCB17A1CCCC6CC813CCC83079191DC0020CCCE4339CCD807CCB063CCCFCCAA2D1C3569CCCA4BCCB9CCCA21341ECCA8CCE4CCC4CC8E084ECC9BCCC36B0ACCE27B');
INSERT INTO "openmls_values" VALUES(1,X'45706F636853656372657473',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000C45706F636853656372657473000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D',X'000295919191DC002004CCAECCACCCCD7641CCE96937CCBC6B5B733FCCC0CCED45541B5A7C42CCB1270708CCB1324DCCDE55CCDA919191DC0020CCE67525CC89CCD92F2BCCF72C6ECCD4CCB0CCC0CCAA55CCA2CCB9CCBF326A00CC85CCDCCC8D7BCCD8CCA6CCDFCCD66ECC89CCF2919191DC0020CC98127615CCAD44480ECC8C0A247CCCF4CCAD2C5D45CC8522CCECCCB40CCCA0CCB7CCEA794ECC94CCF9061B43919191DC00207E5155CC9B17CCEB26CCDECC9769CCA7CCD440CCE4CCAFCCECCCC7CCA31213CCAD4229CCF00E3139CCA3CCDF38CCF1CC93919191DC00204D7F76CC8F1F3ECCCB2ECCF21ECC905D776A43CCC5CCC0795DCCB2CCE0545224CCB223CC980F14CCE5CCE701');
INSERT INTO "openmls_values" VALUES(1,X'45706F636853656372657473',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000C45706F636853656372657473000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D',X'000295919191DC0020301658CCB4CCED0D1ECCD166163BCC9E3A753C712922577225CCACCCBFCCA62BCCBC1ECCC3CCCDCC8644CC82919191DC00207BCCF953CCF0CCF86DCC81546BCCACCCFC3ACCDE0BCCDDCCF8CCCDCCDDCC8055CCE5CCB4CCD9082E28CCBB54CCDCCCBE4410919191DC0020CC8B30CCB0CCAD083FCCB3CCCF216D28CCD6CC97CC82CC9044CCCFCCD8CCA3CCBDCCFFCCD050CCEACCC37259CCF046661DCCCB919191DC0020CCEE6FCCCFCCEB03CC9B5B51CCB6CCF3CCDA53CCB8CCEE0B0DCCFB3204CCA46DCCD255CCF445CC873853CCE9CCCE4B07919191DC0020CCE32A0A75380A287400744D735FCCF516CCA01B3A0E250F7807301762CCA1CC83CC88CCBFCC9B5C');
INSERT INTO "openmls_values" VALUES(1,X'47726F7570436F6E74657874',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000C47726F7570436F6E74657874000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D',X'000297A54D6C733130D92C4D4C535F3132385F44484B454D5832353531395F41455331323847434D5F5348413235365F456432353531399191DC0010CCDC680A5FCCB45C6CCCE1CCA90ACCE8CCF723CC99CC9FCCAF0191DC0020CCEECCC2782A3076007D6F1E572D5C6ECCB472CC96CCB342CCB16D470C7CCCD05D0ACCF7CCDB0F1B6F91DC0020CCEFCCA25DCCCB03CCC8CCBBCCD7CCA6CCCCCCD91BCCC8CCF1CCFCCCB276CCE7CC8ECCC563CCB4CC85CC822212CCAB654655CCB573919281B452657175697265644361706162696C69746965739391B14170704461746144696374696F6E61727991AD417070446174615570646174659081B14170704461746144696374696F6E617279919185019201919B0ACC8001CC8003CC8004CC8009CC800CCD800192CD800191DC00150767726F75702D620C66757A7A2067726F75702062CD800392CD800391DC00212057CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE674CD800492CD800491DC0035CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB214137773733A2F2F72656C61792E6578616D706C65CD800C92CD800C919100');
INSERT INTO "openmls_values" VALUES(1,X'47726F7570436F6E74657874',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000C47726F7570436F6E74657874000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D',X'000297A54D6C733130D92C4D4C535F3132385F44484B454D5832353531395F41455331323847434D5F5348413235365F456432353531399191DC0010CCE4CCDACCE01CCC967C2CCC887D4BCCC9CCCBCCC1CCE17A270191DC0020CC830ACCC6672554CCA6CC99CCD4CCA5CC92CCD9CCD13DCCFD25CCD4CCA2CCDC1BCCBC091203CCF6CC8FCCC1CCA54176CC937691DC002039CCF9CCE3CC814A19CCCD2CCCC61A6BCC84CCC2CCB1CCE943CCD3CCEB03CC8B2C23CCE1CCA4457E24CC9ACC9DCCC9CCD6CCFB919281B452657175697265644361706162696C69746965739391B14170704461746144696374696F6E61727991AD417070446174615570646174659081B14170704461746144696374696F6E617279919185019201919B0ACC8001CC8003CC8004CC8009CC800CCD800192CD800191DC00150767726F75702D610C66757A7A2067726F75702061CD800392CD800391DC00212057CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE674CD800492CD800491DC0035CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA114137773733A2F2F72656C61792E6578616D706C65CD800C92CD800C919100');
INSERT INTO "openmls_values" VALUES(1,X'47726F75705374617465',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000A47726F75705374617465000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D',X'0002AB4F7065726174696F6E616C');
INSERT INTO "openmls_values" VALUES(1,X'47726F75705374617465',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000A47726F75705374617465000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D',X'0002AB4F7065726174696F6E616C');
INSERT INTO "openmls_values" VALUES(1,X'496E746572696D5472616E73637269707448617368',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E76310000000000000015496E746572696D5472616E73637269707448617368000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D',X'0002DC0020CC9A38CC9436CC807B5754CCCBCCA6CCA8CCB31C5022CC9F25CCB70460CC9F04CCF16CCCC3CCC7CCE3387FCC8FCCC8CCCA');
INSERT INTO "openmls_values" VALUES(1,X'496E746572696D5472616E73637269707448617368',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E76310000000000000015496E746572696D5472616E73637269707448617368000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D',X'0002DC0020CCA3CCB2CCDA09CC81CCC502CCF3CCFFCCDC1A2ECCCDCCB7475F1ECC8E2E693578662626CCF819CCEF0CCC95CC9ACC96');
INSERT INTO "openmls_values" VALUES(1,X'4B65795061636B616765',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000A4B65795061636B61676500000000000000807B2276616C7565223A7B22766563223A5B3135392C3137352C3135352C36312C3136352C36342C3139392C3131382C36312C34352C39372C3133392C35342C36322C3137302C33392C32372C3235342C3139382C3138392C3133322C3230322C352C32322C332C33312C33332C39352C3234372C36372C3136362C36375D7D7D0001',NULL,X'7B226B65795F7061636B616765223A7B227061796C6F6164223A7B2270726F746F636F6C5F76657273696F6E223A224D6C733130222C226369706865727375697465223A224D4C535F3132385F44484B454D5832353531395F41455331323847434D5F5348413235365F45643235353139222C22696E69745F6B6579223A7B226B6579223A7B22766563223A5B38382C36362C3137392C3138352C36342C32312C3132342C3138312C3130362C37312C3138322C3138302C3135332C3138352C3139362C3138332C312C34342C312C38352C31302C3132352C3133312C3235352C31332C3230342C3132342C36322C33382C3138332C3134312C32325D7D7D2C226C6561665F6E6F6465223A7B227061796C6F6164223A7B22656E6372797074696F6E5F6B6579223A7B226B6579223A7B22766563223A5B34302C3132302C3139302C35352C32382C36312C3131382C35342C31312C3133362C3133352C3133392C382C3134392C3135392C3139392C3137382C39372C36352C36382C35372C36302C3234312C3137352C3133312C31392C31382C33352C35312C3135392C34322C38315D7D7D2C227369676E61747572655F6B6579223A7B2276616C7565223A7B22766563223A5B322C3130332C3139392C3230362C3138322C34312C3132392C332C3133362C3138352C3135382C32312C3134312C39362C38342C38382C3131342C36362C3231372C33302C37322C3235352C3134332C31352C3133332C3135342C3132302C33352C3132392C37342C3235302C33385D7D7D2C2263726564656E7469616C223A7B2263726564656E7469616C5F74797065223A224261736963222C2273657269616C697A65645F63726564656E7469616C5F636F6E74656E74223A7B22766563223A5B39322C37382C31332C3233362C3131342C32312C3232362C3130342C35312C3134372C3133352C34382C3232392C3232392C352C3137302C39382C38302C37372C3136382C39312C3136352C3131332C362C3136342C3130372C39302C33362C342C3235322C3135372C3134325D7D7D2C226361706162696C6974696573223A7B2276657273696F6E73223A5B224D6C733130225D2C22636970686572737569746573223A5B315D2C22657874656E73696F6E73223A5B224170704461746144696374696F6E617279225D2C2270726F706F73616C73223A5B2241707044617461557064617465225D2C2263726564656E7469616C73223A5B224261736963225D7D2C226C6561665F6E6F64655F736F75726365223A7B224B65795061636B616765223A7B226E6F745F6265666F7265223A313739363239363932302C226E6F745F6166746572223A313739383839323532307D7D2C22657874656E73696F6E73223A7B22756E69717565223A5B7B224170704461746144696374696F6E617279223A7B2264696374696F6E617279223A7B22636F6D706F6E656E745F64617461223A7B2231223A7B22636F6D706F6E656E745F6964223A312C2264617461223A7B22766563223A5B31322C302C312C3132382C312C3132382C332C3132382C342C3132382C392C3132382C31325D7D7D2C2232223A7B22636F6D706F6E656E745F6964223A322C2264617461223A7B22766563223A5B305D7D7D2C223332373737223A7B22636F6D706F6E656E745F6964223A33323737372C2264617461223A7B22766563223A5B39322C37382C31332C3233362C3131342C32312C3232362C3130342C35312C3134372C3133352C34382C3232392C3232392C352C3137302C39382C38302C37372C3136382C39312C3136352C3131332C362C3136342C3130372C39302C33362C342C3235322C3135372C3134322C302C302C302C302C3130312C38332C3234312C302C3134392C3137332C3138312C3132392C3139302C36352C36342C38382C35312C3233302C32382C3234352C3131312C3132382C3139372C3135322C3136332C34392C3134352C3134352C38322C33302C3130392C3233342C3232362C3139362C3234362C392C3132302C342C39382C34322C3233392C3133342C3132392C392C3233372C372C38342C3136372C35302C39322C38362C3135352C3230312C3136342C37362C39372C3136352C3133372C35392C37362C3131302C3130302C3231382C3134302C39302C332C3139332C3133362C3234342C3230332C36382C3131345D7D7D7D7D7D7D5D7D7D2C227369676E6174757265223A7B2276616C7565223A7B22766563223A5B3232342C37362C3232332C332C3135362C33332C3230342C3131362C35322C37392C38322C34382C33382C33322C39362C38322C31302C39332C32322C31392C3233312C3231392C34382C32312C3234362C3136372C3230312C3233322C36382C37362C39302C3233382C3139332C3235332C3230302C3132342C3135302C37382C37352C3130332C3137382C3133312C3231312C3131392C3137342C3234352C3230362C342C3234362C3134372C35302C3132362C38382C3136302C3234362C3132322C3133342C342C3233382C3231382C37322C38312C3138382C31325D7D7D7D2C22657874656E73696F6E73223A7B22756E69717565223A5B7B224170704461746144696374696F6E617279223A7B2264696374696F6E617279223A7B22636F6D706F6E656E745F64617461223A7B2234223A7B22636F6D706F6E656E745F6964223A342C2264617461223A7B22766563223A5B5D7D7D7D7D7D7D5D7D7D2C227369676E6174757265223A7B2276616C7565223A7B22766563223A5B38342C3134372C3233392C3137362C3132322C3134372C3133372C322C3138312C3137332C32332C3138362C3134362C38312C39382C39342C3138382C3133382C3132332C38382C34342C3232312C3131372C32392C3133382C3230382C3234332C3233352C3133322C3231362C3138352C3132352C37302C36372C3131392C36382C3135362C3231312C39302C3130392C3131332C37332C34322C3132312C3230382C3231312C36392C3135382C3138332C36322C38362C3133332C3136302C3130322C3138332C3130332C3131312C3231392C38372C3134382C3231332C3232302C3136302C375D7D7D7D2C22707269766174655F696E69745F6B6579223A7B22766563223A5B35352C3130302C34372C3230312C38332C3133392C34312C3134342C3139342C332C3131342C37392C3231352C3132362C3136372C3233382C3139372C33392C3233342C3134302C3138392C33332C33322C3139382C3139372C3139302C3132342C36372C32382C36332C3233322C3231395D7D2C22707269766174655F656E6372797074696F6E5F6B6579223A7B226B6579223A7B22766563223A5B33342C32302C32312C3137302C3134382C37392C3131362C3134342C34302C3230342C3130382C35352C3232342C3234342C38352C3138342C34302C39382C33382C3138372C34312C34302C3130362C3135352C3139392C31382C3235342C3133382C34352C3133322C3137332C3231315D7D7D7D');
INSERT INTO "openmls_values" VALUES(1,X'4B65795061636B616765',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000A4B65795061636B61676500000000000000867B2276616C7565223A7B22766563223A5B3137332C33372C32372C32342C3134322C37322C3134302C3233342C37332C3230392C34392C3234392C35352C3134302C3231382C32322C3235312C32322C3137362C3136382C34312C3235302C3135372C34322C3137352C3231332C32332C3139382C3132382C3133322C3136372C38365D7D7D0001',NULL,X'7B226B65795F7061636B616765223A7B227061796C6F6164223A7B2270726F746F636F6C5F76657273696F6E223A224D6C733130222C226369706865727375697465223A224D4C535F3132385F44484B454D5832353531395F41455331323847434D5F5348413235365F45643235353139222C22696E69745F6B6579223A7B226B6579223A7B22766563223A5B3134392C36342C3130312C3137302C3234342C3133302C3231352C3131322C3130392C3231382C3134392C3131332C38382C36342C39342C3132362C3133302C38352C3139362C31392C39312C3132372C3135352C3137302C33322C3132322C39382C3133312C37332C3230392C3231382C31335D7D7D2C226C6561665F6E6F6465223A7B227061796C6F6164223A7B22656E6372797074696F6E5F6B6579223A7B226B6579223A7B22766563223A5B31352C3131312C3133382C31332C3232352C3230372C36382C3134302C3134372C3234322C312C32372C3234312C38342C34312C38382C3233332C31342C35372C3232312C3130352C3136312C39322C32302C352C3133332C3235332C3134332C3230332C372C38332C38395D7D7D2C227369676E61747572655F6B6579223A7B2276616C7565223A7B22766563223A5B322C3130332C3139392C3230362C3138322C34312C3132392C332C3133362C3138352C3135382C32312C3134312C39362C38342C38382C3131342C36362C3231372C33302C37322C3235352C3134332C31352C3133332C3135342C3132302C33352C3132392C37342C3235302C33385D7D7D2C2263726564656E7469616C223A7B2263726564656E7469616C5F74797065223A224261736963222C2273657269616C697A65645F63726564656E7469616C5F636F6E74656E74223A7B22766563223A5B39322C37382C31332C3233362C3131342C32312C3232362C3130342C35312C3134372C3133352C34382C3232392C3232392C352C3137302C39382C38302C37372C3136382C39312C3136352C3131332C362C3136342C3130372C39302C33362C342C3235322C3135372C3134325D7D7D2C226361706162696C6974696573223A7B2276657273696F6E73223A5B224D6C733130225D2C22636970686572737569746573223A5B315D2C22657874656E73696F6E73223A5B224170704461746144696374696F6E617279225D2C2270726F706F73616C73223A5B2241707044617461557064617465225D2C2263726564656E7469616C73223A5B224261736963225D7D2C226C6561665F6E6F64655F736F75726365223A7B224B65795061636B616765223A7B226E6F745F6265666F7265223A313739363239363932302C226E6F745F6166746572223A313739383839323532307D7D2C22657874656E73696F6E73223A7B22756E69717565223A5B7B224170704461746144696374696F6E617279223A7B2264696374696F6E617279223A7B22636F6D706F6E656E745F64617461223A7B2231223A7B22636F6D706F6E656E745F6964223A312C2264617461223A7B22766563223A5B31322C302C312C3132382C312C3132382C332C3132382C342C3132382C392C3132382C31325D7D7D2C2232223A7B22636F6D706F6E656E745F6964223A322C2264617461223A7B22766563223A5B305D7D7D2C223332373737223A7B22636F6D706F6E656E745F6964223A33323737372C2264617461223A7B22766563223A5B39322C37382C31332C3233362C3131342C32312C3232362C3130342C35312C3134372C3133352C34382C3232392C3232392C352C3137302C39382C38302C37372C3136382C39312C3136352C3131332C362C3136342C3130372C39302C33362C342C3235322C3135372C3134322C302C302C302C302C3130312C38332C3234312C302C3134392C3137332C3138312C3132392C3139302C36352C36342C38382C35312C3233302C32382C3234352C3131312C3132382C3139372C3135322C3136332C34392C3134352C3134352C38322C33302C3130392C3233342C3232362C3139362C3234362C392C3132302C342C39382C34322C3233392C3133342C3132392C392C3233372C372C38342C3136372C35302C39322C38362C3135352C3230312C3136342C37362C39372C3136352C3133372C35392C37362C3131302C3130302C3231382C3134302C39302C332C3139332C3133362C3234342C3230332C36382C3131345D7D7D7D7D7D7D5D7D7D2C227369676E6174757265223A7B2276616C7565223A7B22766563223A5B36322C37362C342C3131302C3133312C3132302C3132342C34312C31382C3130332C3133302C3135332C31392C382C3231342C3232352C3232312C36362C3137352C3137342C3139302C3231302C39362C35312C3232382C35372C3231342C38342C3134342C37392C3235302C3139362C3136332C3230302C35352C39382C3138312C3134372C3139352C332C3232382C37322C3135312C34372C3230312C34352C3232352C33332C3233362C3131352C3130362C3235312C35372C3232372C3134302C35382C3138392C3136392C39302C33302C3234392C3235332C3133302C335D7D7D7D2C22657874656E73696F6E73223A7B22756E69717565223A5B7B224170704461746144696374696F6E617279223A7B2264696374696F6E617279223A7B22636F6D706F6E656E745F64617461223A7B2234223A7B22636F6D706F6E656E745F6964223A342C2264617461223A7B22766563223A5B5D7D7D7D7D7D7D5D7D7D2C227369676E6174757265223A7B2276616C7565223A7B22766563223A5B3131362C3134352C34362C32342C3231302C3134342C3131382C3230332C31362C37302C3139362C32322C32332C3130382C35332C3232302C3133372C37332C33302C3230302C3133332C3131382C3136302C3130302C36392C33302C352C3232382C3132322C3133392C32302C3135352C3231392C3139392C3233372C3130352C35382C35332C3137362C3138382C34342C3138372C3235332C32352C3131362C3235352C3139312C3133322C3130372C3134372C3131372C3133342C3138392C3131372C39372C382C39322C3233382C392C3230302C31312C362C3137362C31325D7D7D7D2C22707269766174655F696E69745F6B6579223A7B22766563223A5B3130312C37372C35382C3138392C36382C3134312C3134342C3234342C3138382C302C3135322C3130352C39342C3232322C31322C33302C3135352C3235322C37332C33372C3136312C38322C3138302C3233392C3132332C32362C36352C382C32392C3132332C3131352C35345D7D2C22707269766174655F656E6372797074696F6E5F6B6579223A7B226B6579223A7B22766563223A5B32392C36332C32332C3134372C3137382C36342C34352C3131372C3135332C3132382C3235342C3232302C3139382C3233372C37372C392C3230342C3130372C33352C312C38352C34312C33302C33352C3133312C3233342C3234362C34372C35302C3138322C35382C3234375D7D7D7D');
INSERT INTO "openmls_values" VALUES(1,X'4D65737361676553656372657473',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000E4D65737361676553656372657473000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D',X'000293059096919191DC00203CCCB4CCC3560D7E63CC8E62CCAD69CC84CCEACC90293F193ACCB5CCABCCEF38CC9137755B2FCC94CCF82A002E919191DC0020CCC7CC9ECCEACCA14F23CCE13FCC9F5ACCD6CCBDCC9578CCF576CC9D6B28CCF44A3FCCB87ECC80CCA858CCB3CCDBCCC2776A919191DC00201E5F69CCC638CC8B61054BCC81CC8C0CCCE55BCCF42DCCB4CCDECC8E1344CCB96D6CCCB6CC94062A1C135E4CDC00F70001000110CCDC680A5FCCB45C6CCCE1CCA90ACCE8CCF723CC99CC9FCCAF000000000000000120CCEECCC2782A3076007D6F1E572D5C6ECCB472CC96CCB342CCB16D470C7CCCD05D0ACCF7CCDB0F1B6F20CCEFCCA25DCCCB03CCC8CCBBCCD7CCA6CCCCCCD91BCCC8CCF1CCFCCCB276CCE7CC8ECCC563CCB4CC85CC822212CCAB654655CCB57340CC9600030702000602000800000640CC8840CC8600010B0ACC8001CC8003CC8004CC8009CC800CCC8001150767726F75702D620C66757A7A2067726F75702062CC8003212057CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE674CC800435CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB2CCB214137773733A2F2F72656C61792E6578616D706C65CC800C0100960192C0C092919191DC0020146BCC8CCCAE50CC81CCD50ACCD3CCCB31CCCFCC9A505D5E00773DCCD4CCCD5370673ECCB44BCC9D14CCB9CCEA13C092C0C092C0C00392CE6B115EE8CE385A6058');
INSERT INTO "openmls_values" VALUES(1,X'4D65737361676553656372657473',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000E4D65737361676553656372657473000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D',X'000293059096919191DC0020794E5C48CCE7CCF9CC8D7207CCF4390FCCEA0B35CCA022CCF4CCB7CCD73C1ECC84CCE0CCF94269CCB4CCFD6F2DCC9D919191DC002056CCDC09CC977B11CCCDCCD402CCD84ACC8ACCA4CCB2CC8761CCA77C5A71CC94683BCCEECCBE0D675FCCA3CCE1CCAE49919191DC00207ACCF0CCF03A32CCD6CCC87DCCEBCCF6CC87CCD7CCF130CC9F76CCA6CC94CCE53D26CC8540CC9915CCE84DCCAA52CCB40CCCA6DC00F70001000110CCE4CCDACCE01CCC967C2CCC887D4BCCC9CCCBCCC1CCE17A27000000000000000120CC830ACCC6672554CCA6CC99CCD4CCA5CC92CCD9CCD13DCCFD25CCD4CCA2CCDC1BCCBC091203CCF6CC8FCCC1CCA54176CC93762039CCF9CCE3CC814A19CCCD2CCCC61A6BCC84CCC2CCB1CCE943CCD3CCEB03CC8B2C23CCE1CCA4457E24CC9ACC9DCCC9CCD6CCFB40CC9600030702000602000800000640CC8840CC8600010B0ACC8001CC8003CC8004CC8009CC800CCC8001150767726F75702D610C66757A7A2067726F75702061CC8003212057CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE674CC800435CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA1CCA114137773733A2F2F72656C61792E6578616D706C65CC800C0100960192C0C092919191DC0020CCFB06CC9A40CCA2CCE907CCAA19517E61CCE5CCE507CCF8CCB92400186DCCAF65CCDDCCE656CCABCCA7350F726BC092C0C092C0C00392CE6B115EE8CE37380450');
INSERT INTO "openmls_values" VALUES(1,X'4D6C7347726F75704A6F696E436F6E666967',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E763100000000000000124D6C7347726F75704A6F696E436F6E666967000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D',X'00029692AF416C77617973506C61696E74657874AF416C77617973506C61696E74657874000500C39264CD03E8');
INSERT INTO "openmls_values" VALUES(1,X'4D6C7347726F75704A6F696E436F6E666967',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E763100000000000000124D6C7347726F75704A6F696E436F6E666967000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D',X'00029692AF416C77617973506C61696E74657874AF416C77617973506C61696E74657874000500C39264CD03E8');
INSERT INTO "openmls_values" VALUES(1,X'4F776E4C6561664E6F6465496E646578',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E763100000000000000104F776E4C6561664E6F6465496E646578000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D',X'000201');
INSERT INTO "openmls_values" VALUES(1,X'4F776E4C6561664E6F6465496E646578',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E763100000000000000104F776E4C6561664E6F6465496E646578000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D',X'000201');
INSERT INTO "openmls_values" VALUES(1,X'526573756D7074696F6E50736B',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000D526573756D7074696F6E50736B000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D',X'000293009000');
INSERT INTO "openmls_values" VALUES(1,X'526573756D7074696F6E50736B',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000D526573756D7074696F6E50736B000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D',X'000293009000');
INSERT INTO "openmls_values" VALUES(1,X'5369676E61747572654B657950616972',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E763100000000000000105369676E61747572654B65795061697200000000000000D27B2276616C7565223A5B322C3130332C3139392C3230362C3138322C34312C3132392C332C3133362C3138352C3135382C32312C3134312C39362C38342C38382C3131342C36362C3231372C33302C37322C3235352C3134332C31352C3133332C3135342C3132302C33352C3132392C37342C3235302C33382C38322C3131372C3131352C3131362C36372C3131342C3132312C3131322C3131362C3131312C38332C3130352C3130332C3131302C39372C3131362C3131372C3131342C3130312C37352C3130312C3132312C382C375D7D0001',NULL,X'000293DC0020CCFC7F3ECCE8CCB358CCA1CCDD64380246796ECC89CCE8CC83CCF816CCE3407D56CCCF2519CC81CCB325CC97CCD4CC9ADC00200267CCC7CCCECCB629CC8103CC88CCB9CC9E15CC8D6054587242CCD91E48CCFFCC8F0FCC85CC9A7823CC814ACCFA26A745443235353139');
INSERT INTO "openmls_values" VALUES(1,X'54726565',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000454726565000000000000004E7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D7D7D',X'00029294929192969191DC00201377CCB91945CC8BCC9FCCECCCB6375D39CCCFCCC1CCE70ECCBE6456CCC02302CCAB121756CC8C4FCCC3CCF44D549191DC0020CCB0CCE8CC92CCBD686859CC8CCCFD263FCC84CC8576CC97CCC914CCFFCCC7CCBC2E2A046B4B302C67CC8DCCA8654692A5426173696391DC002057CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE6749591A54D6C733130910191B14170704461746144696374696F6E61727991AD4170704461746155706461746591A5426173696381A6436F6D6D697491DC00203BCCE7CCB32701CC84CCA01ECC9ECCE0CCC037CCFD63CCD70B063147CCE6633B5517CCFF24CCF424CCB43ECCA774919181B14170704461746144696374696F6E617279919183019201919D0C0001CC8001CC8003CC8004CC8009CC800C029202919100CD800992CD800991DC006857CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE674000000006553CCF100CCEA7211CCE575CCDACCB4CCDACCAFCCDFCCC747CCD5CC88CCD55FCCED7CCC9305CCB46942CCB8CCB1CCEC01CCAF324CCCC7CCDCCC8953186215CCE5CCB4CCBBCCFFCCA9CCDDCC9D54CCEA04244B6ACCDFCCC13DCCC32D257CCCA67FCCAC7109CCC2799191DC0040CCA507CCC7382453CCBA2D7F2B336F64CCB6CCE3CCD1CCF0CCCD685F04CCE4CCF307CCF2CCE65E38CCC1CCF64DCCD2272B66CCB9CC85CCC7CCF5CCA6CC911965226B70CCB77E61CCAACCADCCBECC9205CCCBCC95CCD4CCA32A386312CCB70B9192969191DC00202878CCBE371C3D76360BCC88CC87CC8B08CC95CC9FCCC7CCB2614144393CCCF1CCAFCC8313122333CC9F2A519191DC00200267CCC7CCCECCB629CC8103CC88CCB9CC9E15CC8D6054587242CCD91E48CCFFCC8F0FCC85CC9A7823CC814ACCFA2692A5426173696391DC00205C4E0DCCEC7215CCE26833CC93CC8730CCE5CCE505CCAA62504DCCA85BCCA57106CCA46B5A2404CCFCCC9DCC8E9591A54D6C733130910191B14170704461746144696374696F6E61727991AD4170704461746155706461746591A5426173696381AA4B65795061636B61676592CE6B1150D8CE6B38EBE8919181B14170704461746144696374696F6E617279919183019201919D0C0001CC8001CC8003CC8004CC8009CC800C029202919100CD800992CD800991DC00685C4E0DCCEC7215CCE26833CC93CC8730CCE5CCE505CCAA62504DCCA85BCCA57106CCA46B5A2404CCFCCC9DCC8E000000006553CCF100CC95CCADCCB5CC81CCBE41405833CCE61CCCF56FCC80CCC5CC98CCA331CC91CC91521E6DCCEACCE2CCC4CCF6097804622ACCEFCC86CC8109CCED0754CCA7325C56CC9BCCC9CCA44C61CCA5CC893B4C6E64CCDACC8C5A03CCC1CC88CCF4CCCB44729191DC0040CCE04CCCDF03CC9C21CCCC74344F5230262060520A5D1613CCE7CCDB3015CCF6CCA7CCC9CCE8444C5ACCEECCC1CCFDCCC87CCC964E4B67CCB2CC83CCD377CCAECCF5CCCE04CCF6CC93327E58CCA0CCF67ACC8604CCEECCDA4851CCBC0C9191939191DC0020CC84CCF25BCCECCCBB7ACCAA73317BCCC2CCB827435CCC8DCCD743CC8B54CC9ACCB974CCA7CCD63702CCB22530CCBF7F9190919091C091C0DC0020CCEECCC2782A3076007D6F1E572D5C6ECCB472CC96CCB342CCB16D470C7CCCD05D0ACCF7CCDB0F1B6F');
INSERT INTO "openmls_values" VALUES(1,X'54726565',X'6D646B2E6F70656E6D6C732E76616C75652D6B65792E7631000000000000000454726565000000000000004F7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D0001',X'7B2276616C7565223A7B22766563223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D7D7D',X'00029294929192969191DC0020CCF725CC89CC8D653E6DCCB91957CCDD5561CCEDCCB741601E01662C50CCF35D5D621DCCDA017816539191DC0020CCB0CCE8CC92CCBD686859CC8CCCFD263FCC84CC8576CC97CCC914CCFFCCC7CCBC2E2A046B4B302C67CC8DCCA8654692A5426173696391DC002057CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE6749591A54D6C733130910191B14170704461746144696374696F6E61727991AD4170704461746155706461746591A5426173696381A6436F6D6D697491DC00202F5B7406562ECCDC2052CCFC6CCCE00ACC8722CCBCCCAFCCE3CCE6CCB146CC8E36CCCFCCBF6431CCE4511155CCB6919181B14170704461746144696374696F6E617279919183019201919D0C0001CC8001CC8003CC8004CC8009CC800C029202919100CD800992CD800991DC006857CCEB3638CCF51F4DCCC5CCC8CCD5CCA7324B47CCDFCC99CCE816CCCFCCCC5B5ECCB1245BCCC8CCC9CC8029CCF9CCE674000000006553CCF100CCEA7211CCE575CCDACCB4CCDACCAFCCDFCCC747CCD5CC88CCD55FCCED7CCC9305CCB46942CCB8CCB1CCEC01CCAF324CCCC7CCDCCC8953186215CCE5CCB4CCBBCCFFCCA9CCDDCC9D54CCEA04244B6ACCDFCCC13DCCC32D257CCCA67FCCAC7109CCC2799191DC0040CCF01E764D79CCD847CCBFCCD2CC8B420C5439CC96CCFA23CC985B7A1700CCDCCCE5476D6E0DCCD4CCAC16CC883B28CCB4CC81430DCCBC6BCC887CCCA33ACCDCCCFA5ACCF05DCCF21C5D647DCCA3CCA7CCCACCDDCCC27BCCA5CCB6CCE3039192969191DC00200F6FCC8A0DCCE1CCCF44CC8CCC93CCF2011BCCF1542958CCE90E39CCDD69CCA15C1405CC85CCFDCC8FCCCB0753599191DC00200267CCC7CCCECCB629CC8103CC88CCB9CC9E15CC8D6054587242CCD91E48CCFFCC8F0FCC85CC9A7823CC814ACCFA2692A5426173696391DC00205C4E0DCCEC7215CCE26833CC93CC8730CCE5CCE505CCAA62504DCCA85BCCA57106CCA46B5A2404CCFCCC9DCC8E9591A54D6C733130910191B14170704461746144696374696F6E61727991AD4170704461746155706461746591A5426173696381AA4B65795061636B61676592CE6B1150D8CE6B38EBE8919181B14170704461746144696374696F6E617279919183019201919D0C0001CC8001CC8003CC8004CC8009CC800C029202919100CD800992CD800991DC00685C4E0DCCEC7215CCE26833CC93CC8730CCE5CCE505CCAA62504DCCA85BCCA57106CCA46B5A2404CCFCCC9DCC8E000000006553CCF100CC95CCADCCB5CC81CCBE41405833CCE61CCCF56FCC80CCC5CC98CCA331CC91CC91521E6DCCEACCE2CCC4CCF6097804622ACCEFCC86CC8109CCED0754CCA7325C56CC9BCCC9CCA44C61CCA5CC893B4C6E64CCDACC8C5A03CCC1CC88CCF4CCCB44729191DC00403E4C046ECC83787C291267CC82CC991308CCD6CCE1CCDD42CCAFCCAECCBECCD26033CCE439CCD654CC904FCCFACCC4CCA3CCC83762CCB5CC93CCC303CCE448CC972FCCC92DCCE121CCEC736ACCFB39CCE3CC8C3ACCBDCCA95A1ECCF9CCFDCC82039191939191DC0020CCBECCF0CCD775CCA2CCC8CCF4CC8F4A02CC910320704ACC9547CCA5CCBF1BCCD4CC9B7ACCCACCB17A1CCCC6CC813CCC83079190919091C091C0DC0020CC830ACCC6672554CCA6CC99CCD4CCA5CC92CCD9CCD13DCCFD25CCD4CCA2CCDC1BCCBC091203CCF6CC8FCCC1CCA54176CC9376');
CREATE TABLE outgoing_attachment_recovery_cursor (
        id INTEGER PRIMARY KEY CHECK(id=1),
        group_id_hex TEXT NOT NULL DEFAULT '',
        message_id_hex TEXT NOT NULL DEFAULT '',
        upload_token BLOB NOT NULL DEFAULT x''
    );
INSERT INTO "outgoing_attachment_recovery_cursor" VALUES(1,'','',X'');
CREATE TABLE outgoing_attachment_upload_bodies (
        token BLOB PRIMARY KEY NOT NULL REFERENCES outgoing_attachment_uploads(token) ON DELETE CASCADE,
        byte_len INTEGER NOT NULL CHECK(byte_len>0 AND byte_len<=943718400),
        bytes BLOB NOT NULL CHECK(typeof(bytes)='blob' AND length(bytes)=byte_len)
    );
CREATE TABLE outgoing_attachment_upload_files (
            token BLOB PRIMARY KEY NOT NULL REFERENCES outgoing_attachment_uploads(token) ON DELETE CASCADE,
            nonce BLOB NOT NULL REFERENCES attachment_chunk_bodies(nonce),
            byte_len INTEGER NOT NULL CHECK(byte_len BETWEEN 1 AND 943718400),
            completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN(0,1))
        );
CREATE TABLE outgoing_attachment_upload_owners (
        token BLOB NOT NULL REFERENCES outgoing_attachment_uploads(token) ON DELETE CASCADE,
        group_id_hex TEXT NOT NULL,
        message_id_hex TEXT NOT NULL,
        PRIMARY KEY(token,group_id_hex,message_id_hex),
        FOREIGN KEY(group_id_hex,message_id_hex) REFERENCES app_events(group_id_hex,message_id_hex) ON DELETE CASCADE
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
CREATE TABLE pending_application_authority (message_id BLOB PRIMARY KEY, group_id BLOB NOT NULL, record BLOB NOT NULL);
CREATE TABLE pending_application_events (
    message_id BLOB PRIMARY KEY NOT NULL,
    group_id BLOB NOT NULL,
    message_insert_order INTEGER NOT NULL CHECK(message_insert_order >= 0),
    record BLOB NOT NULL
);
INSERT INTO "pending_application_events" VALUES(X'960F5E6B60CC93990C2E69B680A10AE03D89DD5F862085B1F438655863A42665',X'DC680A5FB45C6CE1A90AE8F723999FAF',2,X'7B2247726F75704A6F696E6564223A7B2267726F75705F6964223A5B3232302C3130342C31302C39352C3138302C39322C3130382C3232352C3136392C31302C3233322C3234372C33352C3135332C3135392C3137355D2C227669615F77656C636F6D65223A5B3135302C31352C39342C3130372C39362C3230342C3134372C3135332C31322C34362C3130352C3138322C3132382C3136312C31302C3232342C36312C3133372C3232312C39352C3133342C33322C3133332C3137372C3234342C35362C3130312C38382C39392C3136342C33382C3130315D2C2277656C636F6D6572223A5B38372C3233352C35342C35362C3234352C33312C37372C3139372C3230302C3231332C3136372C35302C37352C37312C3232332C3135332C3233322C32322C3230372C3230342C39312C39342C3137372C33362C39312C3230302C3230312C3132382C34312C3234392C3233302C3131365D7D7D');
INSERT INTO "pending_application_events" VALUES(X'E350017AD51DCE1DBC1FD43A7A6E00955493E9FBEEAC118908BA84B6A7608C48',X'E4DAE01C967C2C887D4BC9CBC1E17A27',1,X'7B2247726F75704A6F696E6564223A7B2267726F75705F6964223A5B3232382C3231382C3232342C32382C3135302C3132342C34342C3133362C3132352C37352C3230312C3230332C3139332C3232352C3132322C33395D2C227669615F77656C636F6D65223A5B3232372C38302C312C3132322C3231332C32392C3230362C32392C3138382C33312C3231322C35382C3132322C3131302C302C3134392C38342C3134372C3233332C3235312C3233382C3137322C31372C3133372C382C3138362C3133322C3138322C3136372C39362C3134302C37325D2C2277656C636F6D6572223A5B38372C3233352C35342C35362C3234352C33312C37372C3139372C3230302C3231332C3136372C35302C37352C37312C3232332C3135332C3233322C32322C3230372C3230342C39312C39342C3137372C33362C39312C3230302C3230312C3132382C34312C3234392C3233302C3131365D7D7D');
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
CREATE TABLE pending_push_registration_shares (
    group_id_hex TEXT PRIMARY KEY
        REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
    token_fingerprint TEXT NOT NULL,
    registration_updated_at_ms INTEGER NOT NULL,
    queued_at_ms INTEGER NOT NULL,
    last_attempted_at_ms INTEGER
);
CREATE TABLE private_key_package_requests (
            issuer_slot_hex TEXT PRIMARY KEY NOT NULL,
            need INTEGER NOT NULL CHECK(need BETWEEN 1 AND 100),
            requested_at INTEGER CHECK(requested_at >= 0)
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
CREATE TABLE retained_attachment_bytes (
    token BLOB PRIMARY KEY NOT NULL REFERENCES attachment_acquisition(token) ON DELETE CASCADE,
    bytes BLOB NOT NULL CHECK(typeof(bytes)='blob' AND length(bytes)<=536870912)
, byte_len INTEGER NOT NULL DEFAULT -1);
CREATE TABLE retained_attachment_chunks (
            token BLOB NOT NULL REFERENCES attachment_chunk_bodies(nonce) ON DELETE CASCADE,
            offset INTEGER NOT NULL CHECK(offset>=0),
            bytes BLOB NOT NULL CHECK(typeof(bytes)='blob' AND length(bytes) BETWEEN 1 AND 65536),
            PRIMARY KEY(token,offset)
        ) WITHOUT ROWID;
CREATE TABLE retained_attachment_files (
            token BLOB PRIMARY KEY NOT NULL REFERENCES retained_attachment_bytes(token) ON DELETE CASCADE,
            nonce BLOB NOT NULL REFERENCES attachment_chunk_bodies(nonce),
            attempt BLOB NOT NULL CHECK(length(attempt)=16),
            byte_len INTEGER NOT NULL CHECK(byte_len BETWEEN 0 AND 943718400),
            completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN(0,1))
        );
CREATE TABLE secure_delete_checkpoint_intents (
    operation_kind TEXT NOT NULL,
    scope TEXT NOT NULL,
    intent_nonce BLOB NOT NULL,
    result_json TEXT NOT NULL,
    PRIMARY KEY (operation_kind, scope)
);
CREATE TABLE seen_events (
    event_id TEXT PRIMARY KEY NOT NULL,
    seen_at INTEGER NOT NULL
);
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
CREATE TABLE sibling_welcomes_received (
            message_id_hex TEXT PRIMARY KEY NOT NULL,
            content BLOB NOT NULL,
            created_at INTEGER NOT NULL CHECK(created_at >= 0),
            received_at INTEGER NOT NULL CHECK(received_at >= 0),
            held_group_id_hex TEXT
        );
CREATE TABLE small_state_broadcast_devices (
            slot BLOB PRIMARY KEY CHECK(length(slot) = 32),
            linked_at INTEGER NOT NULL CHECK(linked_at >= 0)
        ) WITHOUT ROWID;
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
CREATE TABLE small_state_sync (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            started_at INTEGER NOT NULL CHECK(started_at >= 0),
            broadcast_at INTEGER CHECK(broadcast_at IS NULL OR broadcast_at >= 0),
            broadcast_tip INTEGER CHECK(broadcast_tip IS NULL OR broadcast_tip >= 0),
            request_owed INTEGER NOT NULL CHECK(request_owed IN (0, 1)),
            answer_owed INTEGER NOT NULL CHECK(answer_owed IN (0, 1)),
            CHECK((broadcast_at IS NULL) = (broadcast_tip IS NULL))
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
INSERT INTO "user_block_list" VALUES(1,0,'',0,'[]','[]','',0);
CREATE TABLE user_block_publication (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            target TEXT NOT NULL,
            blocked INTEGER NOT NULL,
            event_json TEXT NOT NULL
        );
CREATE TABLE user_blocks (
            public_key TEXT PRIMARY KEY,
            is_private INTEGER NOT NULL CHECK(is_private IN (0, 1)),
            created_at_ms INTEGER NOT NULL
        );
DELETE FROM sqlite_sequence;
INSERT INTO sqlite_sequence(name, seq) VALUES('cgka_ingress_dedup',4);
INSERT INTO sqlite_sequence(name, seq) VALUES('cgka_messages',2);
INSERT INTO sqlite_sequence(name, seq) VALUES('cgka_queued_outbound',0);
INSERT INTO sqlite_sequence(name, seq) VALUES('local_message_submissions',0);
CREATE INDEX account_recovery_copy_routes_by_route
            ON account_recovery_copy_routes (route_kind, route_id);
CREATE INDEX account_recovery_coverage_uncovers_generation
            ON account_recovery_coverage_uncovers(generation);
CREATE INDEX account_recovery_coverage_until
            ON account_recovery_coverage(until_seconds);
CREATE INDEX account_recovery_epoch_gaps_parked
            ON account_recovery_epoch_gaps(parked_at_ms, id)
            WHERE retired = 0 AND exhausted = 1;
CREATE INDEX account_recovery_staged_order
            ON account_recovery_staged(route_kind, route_id, created_at_seconds, event_id);
CREATE INDEX account_recovery_staged_relay
            ON account_recovery_staged(route_kind, route_id, relay);
CREATE INDEX account_recovery_units_broken
             ON account_recovery_units(route_kind, route_id, relay)
             WHERE state = 1;
CREATE INDEX account_recovery_units_pending_probes
             ON account_recovery_units(next_attempt_at_seconds)
             WHERE state = 1 AND probe = 0;
CREATE INDEX account_recovery_units_saturated
             ON account_recovery_units(relay)
             WHERE saturated_second IS NOT NULL;
CREATE INDEX app_pending_welcome_delivery_group_idx
    ON app_pending_welcome_delivery (group_id_hex);
CREATE INDEX app_prepared_group_image_upload_state_idx
    ON app_prepared_group_image_upload (state, updated_at, upload_id);
CREATE INDEX attachment_acquisition_active ON attachment_acquisition(state,token) WHERE state=1;
CREATE INDEX attachment_acquisition_due ON attachment_acquisition(due,token) WHERE due IS NOT NULL;
CREATE INDEX attachment_acquisition_expiry ON attachment_acquisition(expires_at,token) WHERE expires_at IS NOT NULL;
CREATE INDEX attachment_acquisition_priority ON attachment_acquisition(explicit_request DESC,due,priority_at DESC,token) WHERE due IS NOT NULL;
CREATE INDEX attachment_acquisition_storage_parked
            ON attachment_acquisition(priority_at DESC,token)
            WHERE state=4 AND storage_blocked_headroom IS NOT NULL;
CREATE INDEX attachment_history_recent_demand ON attachment_history(received_at DESC,group_id_hex,message_id_hex,attachment_index);
CREATE INDEX attachment_partial_expiry ON attachment_partial(expires_at,token);
CREATE UNIQUE INDEX attachment_partial_wire_file
            ON attachment_partial(wire_file_id) WHERE wire_file_id IS NOT NULL;
CREATE INDEX attachment_permission_paused ON attachment_acquisition(permission_category,token) WHERE permission_paused=1 AND state=5;
CREATE INDEX avatar_access_lru ON avatar_access(accessed, token);
CREATE INDEX avatar_acquisition_due ON avatar_acquisition(priority DESC, due, token) WHERE due IS NOT NULL;
CREATE INDEX avatar_file_refs_file ON avatar_file_refs(file_id);
CREATE INDEX avatar_identity_demand_recency ON avatar_identity_demand(accessed, owner_key);
CREATE INDEX backup_restore_catalog_by_chat
    ON backup_restore_catalog_chats(chat_id,recovery_key,backup_id);
CREATE INDEX cgka_group_evolutions_group_idx
    ON cgka_group_evolutions (group_id, insert_order);
CREATE UNIQUE INDEX cgka_group_rejoin_recipient_idx
    ON cgka_group_rejoin (group_id) WHERE role = 0;
CREATE INDEX cgka_group_rejoin_role_idx
    ON cgka_group_rejoin (role, group_id);
CREATE INDEX cgka_maintenance_obligations_group_idx
    ON cgka_maintenance_obligations (group_id, insert_order);
CREATE INDEX cgka_own_commit_intents_group_idx
    ON cgka_own_commit_intents (group_id, insert_order);
CREATE INDEX cgka_roster_tag_keys_by_age
            ON cgka_roster_tag_keys (last_seen_at);
CREATE INDEX cgka_transport_fanout_group_idx
    ON cgka_transport_fanout (group_id, insert_order);
CREATE INDEX chat_avatar_target_lookup ON chat_list_rows(presentation_row_epoch);
CREATE INDEX chat_presentation_by_member
    ON chat_presentation_dependencies(member_id_hex, group_id_hex);
CREATE INDEX chat_presentation_pending ON chat_list_rows(group_id_hex)
    WHERE presentation_json IS NULL OR presentation_applied_source_revision != presentation_source_revision;
CREATE INDEX content_removal_held_target ON content_removal_legacy_holds(group_id_hex,target_message_id_hex,message_id_hex);
CREATE INDEX content_removal_valid_target ON content_removal_validation(group_id_hex,target_message_id_hex,message_id_hex) WHERE state=2;
CREATE INDEX content_report_backfill_candidates ON app_events(insert_order) WHERE kind IN (5,1009,1984,1985,4891);
CREATE INDEX content_report_labels ON message_modifier_edges(group_id_hex, target_message_id_hex, modifier_message_id_hex) WHERE kind=1985;
CREATE INDEX content_reports_target ON content_reports(group_id_hex, message_id_hex, report_id_hex);
CREATE INDEX group_push_gossip_state_announce_owed
            ON group_push_gossip_state(group_id_hex)
            WHERE announce_owed_at_ms IS NOT NULL;
CREATE INDEX group_push_gossip_state_joining
            ON group_push_gossip_state(group_id_hex)
            WHERE joining_since_ms IS NOT NULL;
CREATE INDEX group_push_gossip_state_snapshot_owed
            ON group_push_gossip_state(group_id_hex)
            WHERE snapshot_owed_after_epoch IS NOT NULL;
CREATE INDEX history_deliveries_parked_group
            ON history_deliveries_parked(group_id_hex);
CREATE INDEX idx_account_attachment_history_page ON attachment_history(
        timeline_at DESC,group_id_hex DESC,message_id_hex DESC,attachment_order DESC) WHERE visible=1;
CREATE INDEX idx_account_attachment_retention_expiry ON attachment_history(retention_expires_at) WHERE visible=1 AND retention_expires_at IS NOT NULL;
CREATE INDEX idx_account_groups_pending_inviter ON account_groups(welcomer_account_id_hex,group_id_hex) WHERE pending_confirmation != 0;
CREATE INDEX idx_account_groups_pending_invites
    ON account_groups (group_id_hex, welcomer_account_id_hex)
    WHERE pending_confirmation = 1 AND archived = 0;
CREATE INDEX idx_app_emoji_sets_created_at
    ON app_emoji_sets (created_at DESC, event_id_hex ASC);
CREATE INDEX idx_app_events_accepted_insert_order
    ON app_events (group_id_hex, insert_order DESC)
    WHERE direction != 'sent' OR source_message_id_hex IS NOT NULL;
CREATE INDEX idx_app_events_group_insert_order
    ON app_events (group_id_hex, insert_order DESC);
CREATE INDEX idx_app_events_group_kind_order
    ON app_events (group_id_hex, kind, recorded_at, message_id_hex);
CREATE INDEX idx_app_events_group_order
    ON app_events (group_id_hex, recorded_at, message_id_hex);
CREATE INDEX idx_app_events_group_retention_expiry
ON app_events(group_id_hex, retention_expires_at)
WHERE retention_expires_at IS NOT NULL;
CREATE INDEX idx_app_events_origin_commit
    ON app_events (origin_commit_id)
    WHERE origin_commit_id IS NOT NULL;
CREATE INDEX idx_app_events_pending_sent
    ON app_events(group_id_hex)
    WHERE direction = 'sent' AND source_message_id_hex IS NULL AND invalidated = 0;
CREATE INDEX idx_app_events_recency ON app_events(recorded_at, message_id_hex);
CREATE UNIQUE INDEX idx_app_events_source_message
    ON app_events (source_message_id_hex)
    WHERE source_message_id_hex IS NOT NULL;
CREATE INDEX idx_app_sticker_install_operations_order
    ON app_sticker_install_operations (requested_at ASC, pack_coordinate ASC);
CREATE INDEX idx_app_sticker_packs_created_at
    ON app_sticker_packs (created_at DESC, event_id_hex ASC);
CREATE INDEX idx_app_stickers_pack_hash
    ON app_stickers (pack_coordinate, sha256);
CREATE INDEX idx_attachment_history_outgoing_slot ON attachment_history(group_id_hex,source_epoch,slot_json,message_id_hex,attachment_index);
CREATE INDEX idx_attachment_history_page ON attachment_history(
    group_id_hex,order_class,order_primary,order_phase,order_at,message_id_hex,attachment_order
) WHERE visible=1;
CREATE INDEX idx_attachment_history_sender ON attachment_history(sender);
CREATE INDEX idx_cgka_changes_not_delivered_group
            ON cgka_changes_not_delivered(group_id);
CREATE INDEX idx_cgka_commit_refusals_group ON cgka_commit_refusals(group_id);
CREATE INDEX idx_cgka_group_state_checkpoints_epoch
    ON cgka_group_state_checkpoints(group_id, resulting_epoch);
CREATE INDEX idx_cgka_messages_group_epoch
    ON cgka_messages (group_id, epoch, insert_order);
CREATE INDEX idx_cgka_messages_group_order ON cgka_messages(group_id, insert_order);
CREATE INDEX idx_cgka_messages_group_state_epoch
    ON cgka_messages (group_id, state, epoch);
CREATE INDEX idx_cgka_messages_group_state_openmls
    ON cgka_messages (group_id, state, openmls_content, openmls_epoch);
CREATE INDEX idx_cgka_messages_legacy_order
    ON cgka_messages(insert_order) WHERE storage_format = 1;
CREATE INDEX idx_cgka_messages_openmls_pending
    ON cgka_messages (insert_order) WHERE openmls_content = -1;
CREATE INDEX idx_cgka_outbound_fanout_group
    ON cgka_outbound_fanout(group_id, insert_order);
CREATE INDEX idx_cgka_processed_transport_ids_group
    ON cgka_processed_transport_ids (group_id);
CREATE INDEX idx_cgka_queued_outbound_group
    ON cgka_queued_outbound (group_id, insert_order);
CREATE INDEX idx_cgka_transport_group_routes_group
    ON cgka_transport_group_routes(group_id, source_epoch);
CREATE INDEX idx_cgka_welcome_delivery_ledger_group
            ON cgka_welcome_delivery_ledger(group_id);
CREATE INDEX idx_chat_list_group_id_lower ON chat_list_rows(lower(group_id_hex));
CREATE INDEX idx_chat_list_invite_attention ON chat_list_rows(group_id_hex)
            WHERE list_scope = 0 AND list_pending_invite = 1;
CREATE INDEX idx_chat_list_page ON chat_list_rows(list_scope, list_pin_section, list_pin_order, list_activity_order, group_id_hex);
CREATE INDEX idx_chat_list_pin_ordinal ON chat_list_rows(list_pin_ordinal);
CREATE INDEX idx_chat_list_rows_archived_activity_order
    ON chat_list_rows (archived, activity_sort_at DESC, group_id_hex);
CREATE INDEX idx_chat_list_rows_order
    ON chat_list_rows (last_message_timeline_at DESC, group_id_hex);
CREATE INDEX idx_chat_list_unread_mentions
         ON chat_list_unread_messages (group_id_hex, message_id_hex)
         WHERE mentions_local = 1;
CREATE INDEX idx_chat_list_unread_messages_first
    ON chat_list_unread_messages (
        group_id_hex,
        timeline_order_class,
        timeline_order_primary,
        timeline_order_phase,
        timeline_order_at,
        message_id_hex
    );
CREATE INDEX idx_chat_list_unread_page ON chat_list_rows(list_pin_section, list_pin_order, list_activity_order, group_id_hex)
            WHERE list_scope = 0 AND list_unread = 1;
CREATE INDEX idx_chat_pin_positions_order
    ON chat_pin_positions (ordinal, group_id_hex);
CREATE INDEX idx_device_group_messages_message
            ON device_group_messages (group_id_hex, message_id_hex);
CREATE INDEX idx_device_group_move_destination ON device_group_moves(destination_id, move_id);
CREATE UNIQUE INDEX idx_device_group_move_pending ON device_group_moves((1)) WHERE phase IN (0,1);
CREATE INDEX idx_direct_conversation_members_member
    ON direct_conversation_members (member_id_hex, group_id_hex);
CREATE INDEX idx_disband_candidates_hex ON cgka_disband_candidates(lower(hex(group_id)));
CREATE INDEX idx_disband_requests_hex ON cgka_disband_requests(lower(hex(group_id)));
CREATE INDEX idx_disband_tombstones_hex
    ON cgka_disband_tombstones(lower(hex(group_id)));
CREATE INDEX idx_imported_media_file_keys_ciphertext
    ON imported_media_file_keys (group_id_hex, ciphertext_sha256);
CREATE INDEX idx_leave_requests_hex ON cgka_leave_requests(lower(hex(group_id)));
CREATE INDEX idx_media_secret_references_secret
    ON encrypted_media_epoch_secret_references (
        group_id_hex, source_epoch, component_id, message_id_hex
    );
CREATE INDEX idx_media_secrets_epoch
             ON encrypted_media_epoch_secrets(group_id_hex, source_epoch);
CREATE INDEX idx_message_timeline_account_order
    ON message_timeline (timeline_at DESC, message_id_hex DESC);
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
CREATE INDEX idx_message_timeline_group_canonical_order
    ON message_timeline (
        group_id_hex,
        timeline_order_class,
        timeline_order_primary,
        timeline_order_phase,
        timeline_order_at,
        timeline_order_seq,
        message_id_hex
    );
CREATE INDEX idx_message_timeline_group_kind_order
    ON message_timeline (group_id_hex, kind, timeline_at DESC, message_id_hex DESC);
CREATE INDEX idx_message_timeline_group_kind_unread
    ON message_timeline (group_id_hex, kind, deleted, timeline_at, message_id_hex);
CREATE INDEX idx_message_timeline_group_received
             ON message_timeline(group_id_hex, received_at);
CREATE INDEX idx_message_timeline_order
    ON message_timeline (group_id_hex, timeline_at, message_id_hex);
CREATE INDEX idx_message_timeline_reply_lookup
    ON message_timeline (group_id_hex, reply_to_message_id_hex, message_id_hex)
    WHERE reply_to_message_id_hex IS NOT NULL;
CREATE INDEX idx_message_timeline_search
    ON message_timeline (group_id_hex, plaintext COLLATE NOCASE);
CREATE INDEX idx_modifier_edges_target
    ON message_modifier_edges (group_id_hex, target_message_id_hex, kind, recorded_at, modifier_message_id_hex);
CREATE INDEX idx_openmls_values_group
    ON openmls_values(provider_version, group_key, label);
CREATE INDEX idx_openmls_values_label
    ON openmls_values(provider_version, label, storage_key);
CREATE INDEX idx_pending_application_events_group
    ON pending_application_events(group_id, message_insert_order);
CREATE INDEX idx_pending_application_events_order
    ON pending_application_events(message_insert_order, message_id);
CREATE INDEX idx_released_transport_receipts_group
    ON cgka_released_transport_receipts(group_id);
CREATE INDEX idx_seen_events_recency ON seen_events(seen_at);
CREATE INDEX idx_sibling_welcome_resend_carrier ON sibling_welcome_resends(carrier);
CREATE INDEX idx_small_state_items_unsent
            ON small_state_items (unsent) WHERE unsent = 1;
CREATE INDEX idx_transport_reconciliation_event
    ON transport_reconciliation_items(event_id);
CREATE INDEX invitation_decisions_unsent ON invitation_decisions(group_id_hex, generation)
            WHERE unsent = 1;
CREATE INDEX invitation_decisions_work ON invitation_decisions(group_id_hex, generation)
            WHERE apply_owed = 1 OR decline_owed = 1;
CREATE INDEX local_message_submissions_pending ON local_message_submissions(sequence) WHERE state = 0;
CREATE INDEX local_message_submissions_refused ON local_message_submissions(group_id_hex) WHERE state = 4;
CREATE INDEX media_file_refs_file ON media_file_refs(file_id);
CREATE UNIQUE INDEX media_files_ready_digest
            ON media_files(category,plaintext_digest) WHERE state=1;
CREATE INDEX message_draft_attachment_descriptors ON message_draft_attachments (
            group_id_hex, position, attachment_id, file_name, media_type,
            length(plaintext), dim, thumbhash, duration_seconds, waveform_samples_json, file_id
        );
CREATE INDEX message_draft_attachment_files
            ON message_draft_attachments(file_id) WHERE file_id IS NOT NULL;
CREATE INDEX moderation_report_outbox_created_idx
    ON moderation_report_outbox (created_at_ms);
CREATE INDEX moderation_report_outbox_dedupe_idx
    ON moderation_report_outbox (dedupe_key, created_at_ms);
CREATE INDEX outgoing_attachment_upload_expiry ON outgoing_attachment_uploads(expires_at,token);
CREATE INDEX outgoing_attachment_upload_file
            ON outgoing_attachment_uploads(file_id) WHERE file_id IS NOT NULL;
CREATE INDEX outgoing_attachment_upload_files_nonce ON outgoing_attachment_upload_files(nonce);
CREATE INDEX outgoing_attachment_upload_slot ON outgoing_attachment_uploads(group_id_hex,source_epoch,slot_json);
CREATE INDEX pending_application_authority_group ON pending_application_authority(group_id);
CREATE INDEX pending_push_registration_removals_revision_idx
    ON pending_push_registration_removals (
        token_fingerprint, registration_updated_at_ms
    );
CREATE INDEX pending_push_registration_shares_token_idx
    ON pending_push_registration_shares (
        token_fingerprint, registration_updated_at_ms
    );
CREATE INDEX private_key_packages_received_by_issuer
            ON private_key_packages_received (issuer_slot_hex, not_after);
CREATE INDEX retained_attachment_files_nonce ON retained_attachment_files(nonce);
CREATE INDEX transport_reconciliation_items_route_order
    ON transport_reconciliation_items (route_kind, route_id, created_at, event_id);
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
CREATE TRIGGER account_attachment_retention_added AFTER INSERT ON attachment_history BEGIN
            UPDATE attachment_history SET retention_expires_at=(SELECT a.retention_expires_at FROM app_events a WHERE a.group_id_hex=NEW.group_id_hex AND a.message_id_hex=NEW.message_id_hex)
            WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex AND attachment_index=NEW.attachment_index;
        END;
CREATE TRIGGER account_attachment_retention_changed AFTER UPDATE OF retention_expires_at ON app_events
        WHEN OLD.retention_expires_at IS NOT NEW.retention_expires_at AND EXISTS(SELECT 1 FROM attachment_history h
            WHERE h.group_id_hex=NEW.group_id_hex AND h.message_id_hex=NEW.message_id_hex) BEGIN
            UPDATE attachment_history SET retention_expires_at=NEW.retention_expires_at WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex;
            UPDATE account_attachment_history_version SET revision=revision+1 WHERE id=1;
        END;
CREATE TRIGGER agent_item_expired_targets_group_deleted AFTER DELETE ON account_groups BEGIN
    DELETE FROM agent_item_expired_targets WHERE group_id_hex = OLD.group_id_hex;
END;
CREATE TRIGGER attachment_acquisition_priority_insert AFTER INSERT ON attachment_acquisition BEGIN
 UPDATE attachment_acquisition SET priority_at=COALESCE((SELECT received_at FROM attachment_history
 WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex AND attachment_index=NEW.attachment_index),0) WHERE token=NEW.token;
END;
CREATE TRIGGER attachment_acquisition_priority_update AFTER UPDATE OF received_at ON attachment_history BEGIN
            UPDATE attachment_acquisition SET priority_at=NEW.received_at
            WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex
                AND attachment_index=NEW.attachment_index AND explicit_request=0;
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
CREATE TRIGGER attachment_acquisition_store_reset AFTER UPDATE OF store_epoch ON chat_presentation_meta
WHEN OLD.store_epoch IS NOT NEW.store_epoch BEGIN
    DELETE FROM attachment_acquisition;
    DELETE FROM attachment_removal_suppression;
END;
CREATE TRIGGER attachment_block_added AFTER INSERT ON user_blocks BEGIN
    UPDATE attachment_history SET visible=0 WHERE sender=NEW.public_key;
END;
CREATE TRIGGER attachment_block_changed AFTER UPDATE OF public_key ON user_blocks BEGIN
    UPDATE attachment_history SET visible=(sender NOT IN (SELECT public_key FROM user_blocks)
        AND group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites))
    WHERE sender IN (OLD.public_key,NEW.public_key);
END;
CREATE TRIGGER attachment_block_removed AFTER DELETE ON user_blocks BEGIN
    UPDATE attachment_history SET visible=(group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites))
    WHERE sender=OLD.public_key;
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
CREATE TRIGGER attachment_body_legacy_removed BEFORE DELETE ON retained_attachment_bytes BEGIN
            INSERT INTO attachment_body_removals(sequence,group_id_hex,message_id_hex,source_message_id_hex,attachment_index,state)
            SELECT (SELECT high_water FROM attachment_body_removal_meta WHERE id=1)+row_number() OVER(),
        q.group_id_hex,q.message_id_hex,q.source_message_id_hex,q.attachment_index,3 FROM attachment_acquisition q
            WHERE q.token=OLD.token AND q.state=3 AND EXISTS(SELECT 1 FROM retained_attachment_bytes b WHERE b.token=q.token
        AND NOT EXISTS(SELECT 1 FROM retained_attachment_files f WHERE f.token=q.token AND f.completed=0)) AND NOT EXISTS(SELECT 1 FROM media_file_refs mr JOIN media_files mf ON mf.id=mr.file_id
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
CREATE TRIGGER attachment_body_removal_bounded AFTER INSERT ON attachment_body_removals BEGIN
            UPDATE attachment_body_removal_meta SET high_water=NEW.sequence WHERE id=1;
            DELETE FROM attachment_body_removals WHERE sequence<=NEW.sequence-4096;
        END;
CREATE TRIGGER attachment_body_removal_reset BEFORE UPDATE OF store_epoch ON chat_presentation_meta
        WHEN OLD.store_epoch IS NOT NEW.store_epoch BEGIN
            DELETE FROM attachment_body_removals;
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
CREATE TRIGGER attachment_emoji_tags_changed AFTER UPDATE OF tags_json ON message_timeline
        WHEN OLD.tags_json IS NOT NEW.tags_json AND EXISTS (
            SELECT 1 FROM attachment_history WHERE group_id_hex=NEW.group_id_hex
                AND message_id_hex=NEW.message_id_hex AND visible=1
        ) BEGIN
            UPDATE attachment_history_versions SET revision=revision+1 WHERE group_id_hex=NEW.group_id_hex;
        END;
CREATE TRIGGER attachment_file_chunk_delete_immutable BEFORE DELETE ON retained_attachment_chunks
        WHEN EXISTS(SELECT 1 FROM retained_attachment_files WHERE nonce=OLD.token AND completed=1)
            OR EXISTS(SELECT 1 FROM outgoing_attachment_upload_files WHERE nonce=OLD.token AND completed=1) BEGIN
            SELECT RAISE(ABORT,'verified file chunks are immutable');
        END;
CREATE TRIGGER attachment_file_chunk_insert_immutable BEFORE INSERT ON retained_attachment_chunks
        WHEN EXISTS(SELECT 1 FROM retained_attachment_files WHERE nonce=NEW.token AND completed=1)
            OR EXISTS(SELECT 1 FROM outgoing_attachment_upload_files WHERE nonce=NEW.token AND completed=1) BEGIN
            SELECT RAISE(ABORT,'verified file chunks are immutable');
        END;
CREATE TRIGGER attachment_file_chunk_update_immutable BEFORE UPDATE ON retained_attachment_chunks
        WHEN EXISTS(SELECT 1 FROM retained_attachment_files WHERE nonce=OLD.token AND completed=1)
            OR EXISTS(SELECT 1 FROM outgoing_attachment_upload_files WHERE nonce=OLD.token AND completed=1) BEGIN
            SELECT RAISE(ABORT,'verified file chunks are immutable');
        END;
CREATE TRIGGER attachment_group_deleted AFTER DELETE ON account_groups BEGIN
    -- Snapshot reconciliation may drop account_groups while retaining the
    -- timeline. Preserve that source's index, but fence handles across the group
    -- lifecycle boundary. Ordinary local deletion removes the timeline first.
    UPDATE attachment_history_versions SET generation=randomblob(16),revision=revision+1
    WHERE group_id_hex=OLD.group_id_hex;
    DELETE FROM attachment_history_versions WHERE group_id_hex=OLD.group_id_hex
        AND NOT EXISTS(SELECT 1 FROM attachment_history WHERE group_id_hex=OLD.group_id_hex);
END;
CREATE TRIGGER attachment_history_added AFTER INSERT ON attachment_history BEGIN
    -- Even wholly hidden groups need a version row for a later unblock.
    -- Additions advertise a refresh without invalidating a stable older-page seek.
    INSERT INTO attachment_history_versions(group_id_hex,additions) VALUES(NEW.group_id_hex,NEW.visible)
    ON CONFLICT(group_id_hex) DO UPDATE SET additions=additions+NEW.visible;
END;
CREATE TRIGGER attachment_history_removed AFTER DELETE ON attachment_history
WHEN OLD.visible=1 BEGIN
    UPDATE attachment_history_versions SET revision=revision+1 WHERE group_id_hex=OLD.group_id_hex;
END;
CREATE TRIGGER attachment_history_visibility AFTER UPDATE OF visible ON attachment_history
WHEN OLD.visible IS NOT NEW.visible BEGIN
    UPDATE attachment_history_versions SET revision=revision+1 WHERE group_id_hex=NEW.group_id_hex;
END;
CREATE TRIGGER attachment_invite_blocked AFTER INSERT ON blocked_pending_invites BEGIN
    UPDATE attachment_history SET visible=0 WHERE group_id_hex=NEW.group_id_hex;
END;
CREATE TRIGGER attachment_invite_unblocked AFTER DELETE ON blocked_pending_invites BEGIN
    UPDATE attachment_history SET visible=(sender NOT IN (SELECT public_key FROM user_blocks)) WHERE group_id_hex=OLD.group_id_hex;
END;
CREATE TRIGGER attachment_partial_terminal AFTER UPDATE OF state ON attachment_acquisition
        WHEN NEW.state=3 OR (NEW.state=5 AND NEW.permission_paused=0)
            OR (NEW.state=4 AND NEW.cancelled=0 AND NEW.storage_blocked_headroom IS NULL) BEGIN
            DELETE FROM attachment_partial WHERE token=NEW.token;
        END;
CREATE TRIGGER attachment_source_delete AFTER DELETE ON message_timeline
WHEN OLD.media_json IS NOT NULL BEGIN
    DELETE FROM attachment_history WHERE group_id_hex=OLD.group_id_hex AND message_id_hex=OLD.message_id_hex;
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
CREATE TRIGGER attachment_worker_accept_INSERT AFTER INSERT ON account_groups
WHEN NEW.pending_confirmation=0 BEGIN
    INSERT INTO attachment_worker_demand
        SELECT *,randomblob(16) FROM attachment_worker_eligible
        WHERE group_id_hex=NEW.group_id_hex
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
CREATE TRIGGER attachment_worker_source_INSERT AFTER INSERT ON attachment_history BEGIN
    INSERT INTO attachment_worker_demand
        SELECT *,randomblob(16) FROM attachment_worker_eligible
        WHERE group_id_hex=NEW.group_id_hex AND message_id_hex=NEW.message_id_hex
          AND attachment_index=NEW.attachment_index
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
CREATE TRIGGER attachment_worker_store_reset AFTER UPDATE OF store_epoch ON chat_presentation_meta
WHEN OLD.store_epoch IS NOT NEW.store_epoch BEGIN
    DELETE FROM attachment_worker_demand;
    INSERT INTO attachment_worker_demand SELECT *,randomblob(16) FROM attachment_worker_eligible;
END;
CREATE TRIGGER avatar_acquisition_repair AFTER UPDATE OF digest ON avatar_assets
        WHEN OLD.digest IS NOT NULL AND NEW.digest IS NULL BEGIN
            UPDATE avatar_acquisition SET state = 1, due = 0, attempt = NULL WHERE token = NEW.token;
        END;
CREATE TRIGGER avatar_acquisition_source_changed BEFORE UPDATE OF token ON avatar_assets
        WHEN OLD.token IS NOT NEW.token BEGIN
            DELETE FROM avatar_acquisition WHERE token = OLD.token;
        END;
CREATE TRIGGER avatar_cache_store_reset AFTER UPDATE OF store_epoch ON chat_presentation_meta
        WHEN OLD.store_epoch IS NOT NEW.store_epoch BEGIN
            DELETE FROM avatar_assets;
        END;
CREATE TRIGGER avatar_chat_deleted BEFORE DELETE ON chat_list_rows BEGIN
            DELETE FROM avatar_assets WHERE owner_key = 'chat:' || lower(hex(OLD.presentation_row_epoch))
                OR owner_key IN (SELECT owner_key FROM avatar_identity_demand WHERE group_id_hex = OLD.group_id_hex);
        END;
CREATE TRIGGER avatar_file_refs_last AFTER DELETE ON avatar_file_refs
        WHEN NOT EXISTS(SELECT 1 FROM avatar_file_refs WHERE file_id = OLD.file_id) BEGIN
            DELETE FROM media_files WHERE id = OLD.file_id AND category = 2 AND state IN (1, 2);
        END;
CREATE TRIGGER avatar_file_refs_ready BEFORE INSERT ON avatar_file_refs
        WHEN (SELECT state = 1 AND category = 2 FROM media_files WHERE id = NEW.file_id)
            IS NOT 1 BEGIN
            SELECT RAISE(ABORT, 'avatar file reference requires a ready cache file');
        END;
CREATE TRIGGER avatar_file_source_changed BEFORE UPDATE OF token ON avatar_assets
        WHEN OLD.token IS NOT NEW.token BEGIN
            DELETE FROM avatar_file_refs WHERE token = OLD.token;
        END;
CREATE TRIGGER avatar_identity_evicted AFTER DELETE ON avatar_assets BEGIN
            DELETE FROM avatar_identity_demand WHERE owner_key = OLD.owner_key;
        END;
CREATE TRIGGER avatar_identity_store_reset AFTER UPDATE OF store_epoch ON chat_presentation_meta
        WHEN OLD.store_epoch IS NOT NEW.store_epoch BEGIN
            DELETE FROM avatar_identity_demand;
            DELETE FROM avatar_acquisition_bootstrap;
        END;
CREATE TRIGGER block_invite_deleted AFTER DELETE ON account_groups BEGIN
            DELETE FROM blocked_pending_invites WHERE group_id_hex=OLD.group_id_hex;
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
CREATE TRIGGER block_inviter_added AFTER INSERT ON user_blocks BEGIN
            INSERT OR IGNORE INTO blocked_pending_invites
            SELECT group_id_hex FROM account_groups WHERE pending_confirmation != 0 AND welcomer_account_id_hex=NEW.public_key;
        END;
CREATE TRIGGER block_inviter_removed AFTER DELETE ON user_blocks BEGIN
            DELETE FROM blocked_pending_invites WHERE group_id_hex IN (
                SELECT group_id_hex FROM account_groups WHERE pending_confirmation != 0 AND welcomer_account_id_hex=OLD.public_key);
        END;
CREATE TRIGGER chat_list_invite_account_groups_DELETE AFTER DELETE ON account_groups 
                 BEGIN UPDATE chat_list_rows SET list_pending_invite =
        COALESCE((SELECT pending_confirmation FROM account_groups
            WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) != 0 WHERE group_id_hex = OLD.group_id_hex; END;
CREATE TRIGGER chat_list_invite_account_groups_INSERT AFTER INSERT ON account_groups 
                 BEGIN UPDATE chat_list_rows SET list_pending_invite =
        COALESCE((SELECT pending_confirmation FROM account_groups
            WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) != 0 WHERE group_id_hex = NEW.group_id_hex; END;
CREATE TRIGGER chat_list_invite_account_groups_UPDATE AFTER UPDATE OF group_id_hex, pending_confirmation ON account_groups WHEN OLD.group_id_hex IS NOT NEW.group_id_hex OR OLD.pending_confirmation IS NOT NEW.pending_confirmation
                 BEGIN UPDATE chat_list_rows SET list_pending_invite =
        COALESCE((SELECT pending_confirmation FROM account_groups
            WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) != 0 WHERE group_id_hex IN (OLD.group_id_hex, NEW.group_id_hex); END;
CREATE TRIGGER chat_list_invite_chat_list_rows_INSERT AFTER INSERT ON chat_list_rows 
                 BEGIN UPDATE chat_list_rows SET list_pending_invite =
        COALESCE((SELECT pending_confirmation FROM account_groups
            WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) != 0 WHERE group_id_hex = NEW.group_id_hex; END;
CREATE TRIGGER chat_list_invite_chat_list_rows_UPDATE AFTER UPDATE OF group_id_hex, pending_confirmation ON chat_list_rows WHEN OLD.group_id_hex IS NOT NEW.group_id_hex OR OLD.pending_confirmation IS NOT NEW.pending_confirmation
                 BEGIN UPDATE chat_list_rows SET list_pending_invite =
        COALESCE((SELECT pending_confirmation FROM account_groups
            WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation) != 0 WHERE group_id_hex IN (OLD.group_id_hex, NEW.group_id_hex); END;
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
CREATE TRIGGER chat_list_keys_chat_pin_positions_DELETE
                AFTER DELETE ON chat_pin_positions WHEN (SELECT pin_rewrite_in_progress = 0 FROM chat_list_navigation_meta WHERE id = 1) BEGIN  UPDATE chat_list_rows SET list_pin_ordinal = COALESCE((SELECT ordinal FROM chat_pin_positions WHERE group_id_hex = chat_list_rows.group_id_hex), -1),
        list_pin_position = (SELECT (SELECT count(*) FROM chat_pin_positions earlier WHERE earlier.ordinal < pin.ordinal) FROM chat_pin_positions pin WHERE pin.group_id_hex = chat_list_rows.group_id_hex) WHERE group_id_hex = OLD.group_id_hex; END;
CREATE TRIGGER chat_list_keys_chat_pin_positions_INSERT
                AFTER INSERT ON chat_pin_positions WHEN (SELECT pin_rewrite_in_progress = 0 FROM chat_list_navigation_meta WHERE id = 1) BEGIN  UPDATE chat_list_rows SET list_pin_ordinal = COALESCE((SELECT ordinal FROM chat_pin_positions WHERE group_id_hex = chat_list_rows.group_id_hex), -1),
        list_pin_position = (SELECT (SELECT count(*) FROM chat_pin_positions earlier WHERE earlier.ordinal < pin.ordinal) FROM chat_pin_positions pin WHERE pin.group_id_hex = chat_list_rows.group_id_hex) WHERE group_id_hex = NEW.group_id_hex; END;
CREATE TRIGGER chat_list_keys_chat_pin_positions_UPDATE
                AFTER UPDATE OF group_id_hex, ordinal ON chat_pin_positions WHEN (SELECT pin_rewrite_in_progress = 0 FROM chat_list_navigation_meta WHERE id = 1) AND (OLD.group_id_hex IS NOT NEW.group_id_hex OR OLD.ordinal IS NOT NEW.ordinal) BEGIN  UPDATE chat_list_rows SET list_pin_ordinal = COALESCE((SELECT ordinal FROM chat_pin_positions WHERE group_id_hex = chat_list_rows.group_id_hex), -1),
        list_pin_position = (SELECT (SELECT count(*) FROM chat_pin_positions earlier WHERE earlier.ordinal < pin.ordinal) FROM chat_pin_positions pin WHERE pin.group_id_hex = chat_list_rows.group_id_hex) WHERE group_id_hex IN (OLD.group_id_hex, NEW.group_id_hex); END;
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
CREATE TRIGGER chat_list_pin_rank_delete AFTER DELETE ON chat_pin_positions
        WHEN (SELECT pin_rewrite_in_progress = 0 FROM chat_list_navigation_meta WHERE id = 1) BEGIN
            UPDATE chat_list_rows SET list_pin_position = list_pin_position - 1
                WHERE list_pin_ordinal > OLD.ordinal AND group_id_hex != OLD.group_id_hex;
        END;
CREATE TRIGGER chat_list_pin_rank_insert AFTER INSERT ON chat_pin_positions
        WHEN (SELECT pin_rewrite_in_progress = 0 FROM chat_list_navigation_meta WHERE id = 1) BEGIN
            UPDATE chat_list_rows SET list_pin_position = list_pin_position + 1
                WHERE list_pin_ordinal > NEW.ordinal AND group_id_hex != NEW.group_id_hex;
        END;
CREATE TRIGGER chat_list_pin_rank_update AFTER UPDATE OF ordinal ON chat_pin_positions
        WHEN (SELECT pin_rewrite_in_progress = 0 FROM chat_list_navigation_meta WHERE id = 1) BEGIN
            UPDATE chat_list_rows SET list_pin_position = list_pin_position - 1
                WHERE list_pin_ordinal > OLD.ordinal AND group_id_hex != NEW.group_id_hex;
            UPDATE chat_list_rows SET list_pin_position = list_pin_position + 1
                WHERE list_pin_ordinal > NEW.ordinal AND group_id_hex != NEW.group_id_hex;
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
CREATE TRIGGER chat_presentation_avatar_DELETE AFTER DELETE ON account_group_app_components
             WHEN OLD.component_id = 32775 BEGIN
                UPDATE chat_list_rows SET presentation_json = CASE WHEN OLD.component_data_hex NOT IN ('', '000000') THEN NULL ELSE presentation_json END,
                    presentation_source_revision = presentation_source_revision + 1
                    WHERE group_id_hex = OLD.group_id_hex;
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
CREATE TRIGGER chat_presentation_group_created AFTER INSERT ON account_groups BEGIN
            INSERT OR IGNORE INTO chat_presentation_row_work VALUES(NEW.group_id_hex);
        END;
CREATE TRIGGER chat_presentation_row_created AFTER INSERT ON chat_list_rows BEGIN
    UPDATE chat_list_rows SET presentation_row_epoch = randomblob(16)
        WHERE group_id_hex = NEW.group_id_hex;
END;
CREATE TRIGGER chat_presentation_row_prepared AFTER INSERT ON chat_list_rows BEGIN
            DELETE FROM chat_presentation_row_work WHERE group_id_hex=NEW.group_id_hex;
        END;
CREATE TRIGGER chat_presentation_value_changed AFTER UPDATE OF presentation_json ON chat_list_rows
WHEN OLD.presentation_json IS NOT NULL AND NEW.presentation_json IS NULL BEGIN
    UPDATE chat_presentation_meta SET revision = revision + 1 WHERE id = 1;
    DELETE FROM chat_presentation_dependencies WHERE group_id_hex = NEW.group_id_hex;
END;
CREATE TRIGGER chat_presentation_value_removed AFTER DELETE ON chat_list_rows
WHEN OLD.presentation_json IS NOT NULL BEGIN
    UPDATE chat_presentation_meta SET revision = revision + 1 WHERE id = 1;
END;
CREATE TRIGGER content_reports_group_deleted AFTER DELETE ON account_groups BEGIN
    DELETE FROM content_expired_targets WHERE group_id_hex = OLD.group_id_hex;
    DELETE FROM content_pruned_controls WHERE group_id_hex = OLD.group_id_hex;
    DELETE FROM content_reports WHERE group_id_hex = OLD.group_id_hex;
END;
CREATE TRIGGER imported_media_file_keys_scrub BEFORE DELETE ON app_events BEGIN
    UPDATE imported_media_file_keys SET file_key = zeroblob(32)
    WHERE group_id_hex = OLD.group_id_hex AND message_id_hex = OLD.message_id_hex;
END;
CREATE TRIGGER local_submission_source_deleted AFTER DELETE ON app_events BEGIN
            DELETE FROM local_message_submissions
            WHERE group_id_hex = OLD.group_id_hex AND message_id_hex = OLD.message_id_hex;
        END;
CREATE TRIGGER media_file_refs_last AFTER DELETE ON media_file_refs
        WHEN NOT EXISTS(SELECT 1 FROM media_file_refs WHERE file_id=OLD.file_id)
            AND NOT EXISTS(SELECT 1 FROM outgoing_attachment_uploads WHERE file_id=OLD.file_id) BEGIN
            DELETE FROM media_files WHERE id=OLD.file_id AND state IN (1,2);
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
CREATE TRIGGER message_draft_attachment_file_released
        AFTER DELETE ON message_draft_attachments WHEN OLD.file_id IS NOT NULL BEGIN
            DELETE FROM media_files WHERE id=OLD.file_id AND state IN (2,3);
        END;
CREATE TRIGGER message_draft_attachment_file_replaced
        AFTER UPDATE OF file_id ON message_draft_attachments
        WHEN OLD.file_id IS NOT NULL AND OLD.file_id IS NOT NEW.file_id BEGIN
            DELETE FROM media_files WHERE id=OLD.file_id AND state IN (2,3);
        END;
CREATE TRIGGER message_draft_attachments_revision_DELETE AFTER DELETE ON message_draft_attachments BEGIN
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
CREATE TRIGGER message_draft_composition_ended AFTER DELETE ON message_drafts BEGIN
            UPDATE message_draft_revision_clock SET revision = revision + 1;
            UPDATE message_draft_revisions
               SET composition = (SELECT revision FROM message_draft_revision_clock)
             WHERE group_id_hex = OLD.group_id_hex;
        END;
CREATE TRIGGER message_draft_group_insert AFTER INSERT ON account_groups BEGIN
            UPDATE message_draft_revision_clock SET revision = revision + 1;
            INSERT INTO message_draft_revisions (group_id_hex, revision, composition)
                SELECT NEW.group_id_hex, revision, revision FROM message_draft_revision_clock;
        END;
CREATE TRIGGER message_drafts_revision_DELETE AFTER DELETE ON message_drafts BEGIN
                    UPDATE message_draft_revision_clock SET revision = revision + 1;
                    UPDATE message_draft_revisions SET revision =
                        (SELECT revision FROM message_draft_revision_clock)
                        WHERE group_id_hex = OLD.group_id_hex;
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
CREATE TRIGGER outgoing_file_added AFTER INSERT ON outgoing_attachment_upload_files BEGIN
            UPDATE attachment_retention_usage SET byte_count=byte_count+NEW.byte_len WHERE id=1;
        END;
CREATE TRIGGER outgoing_file_identity_immutable BEFORE UPDATE OF token,nonce,byte_len ON outgoing_attachment_upload_files BEGIN
            SELECT RAISE(ABORT,'outgoing file identity is immutable');
        END;
CREATE TRIGGER outgoing_file_removed AFTER DELETE ON outgoing_attachment_upload_files BEGIN
            UPDATE attachment_retention_usage SET byte_count=byte_count-OLD.byte_len WHERE id=1;
            DELETE FROM attachment_chunk_bodies WHERE nonce=OLD.nonce
                AND NOT EXISTS(SELECT 1 FROM retained_attachment_files WHERE nonce=OLD.nonce)
                AND NOT EXISTS(SELECT 1 FROM outgoing_attachment_upload_files WHERE nonce=OLD.nonce);
        END;
CREATE TRIGGER outgoing_upload_body_added AFTER INSERT ON outgoing_attachment_upload_bodies BEGIN
        UPDATE attachment_retention_usage SET byte_count=byte_count+NEW.byte_len WHERE id=1;
    END;
CREATE TRIGGER outgoing_upload_body_immutable BEFORE UPDATE ON outgoing_attachment_upload_bodies BEGIN
        SELECT RAISE(ABORT,'outgoing upload body is immutable');
    END;
CREATE TRIGGER outgoing_upload_body_removed AFTER DELETE ON outgoing_attachment_upload_bodies BEGIN
        UPDATE attachment_retention_usage SET byte_count=byte_count-OLD.byte_len WHERE id=1;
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
CREATE TRIGGER prune_blocked_notification AFTER DELETE ON app_events BEGIN
            DELETE FROM blocked_notification_suppressions
            WHERE group_id=OLD.group_id_hex AND message_id=OLD.message_id_hex;
        END;
CREATE TRIGGER prune_group_blocked_notifications AFTER DELETE ON account_groups BEGIN
            DELETE FROM blocked_notification_suppressions WHERE group_id=OLD.group_id_hex;
        END;
CREATE TRIGGER reaction_attachment_emoji_changed AFTER UPDATE OF tags_json ON app_events
WHEN NEW.kind=7 AND OLD.tags_json IS NOT NEW.tags_json AND EXISTS (
    SELECT 1 FROM attachment_history WHERE group_id_hex=NEW.group_id_hex
        AND message_id_hex=NEW.message_id_hex AND visible=1
) BEGIN
    UPDATE attachment_history_versions SET revision=revision+1 WHERE group_id_hex=NEW.group_id_hex;
END;
CREATE TRIGGER reaction_attachment_event_removed AFTER DELETE ON app_events WHEN OLD.kind=7 BEGIN
    DELETE FROM attachment_history WHERE group_id_hex=OLD.group_id_hex AND message_id_hex=OLD.message_id_hex;
END;
CREATE TRIGGER reaction_attachment_kind_changed AFTER UPDATE OF kind ON app_events
WHEN OLD.kind=7 AND NEW.kind<>7 BEGIN
    DELETE FROM attachment_history WHERE group_id_hex=OLD.group_id_hex AND message_id_hex=OLD.message_id_hex;
END;
CREATE TRIGGER reject_forgotten_group_insert BEFORE INSERT ON cgka_groups
         WHEN EXISTS(SELECT 1 FROM locally_forgotten_groups
                     WHERE group_id = NEW.id AND awaiting_welcome = 1)
         BEGIN SELECT RAISE(ABORT, 'group awaiting fresh welcome'); END;
CREATE TRIGGER retained_file_added AFTER INSERT ON retained_attachment_files BEGIN
            UPDATE attachment_retention_usage SET byte_count=byte_count+NEW.byte_len WHERE id=1;
        END;
CREATE TRIGGER retained_file_identity_immutable BEFORE UPDATE OF token,nonce,attempt,byte_len ON retained_attachment_files BEGIN
            SELECT RAISE(ABORT,'retained file identity is immutable');
        END;
CREATE TRIGGER retained_file_removed AFTER DELETE ON retained_attachment_files BEGIN
            UPDATE attachment_retention_usage SET byte_count=byte_count-OLD.byte_len WHERE id=1;
            DELETE FROM attachment_chunk_bodies WHERE nonce=OLD.nonce
                AND NOT EXISTS(SELECT 1 FROM retained_attachment_files WHERE nonce=OLD.nonce)
                AND NOT EXISTS(SELECT 1 FROM outgoing_attachment_upload_files WHERE nonce=OLD.nonce);
        END;
CREATE TRIGGER suppress_blocked_notifications AFTER INSERT ON app_events
        WHEN NEW.sender IN (SELECT public_key FROM user_blocks) BEGIN
            INSERT OR IGNORE INTO blocked_notification_suppressions VALUES (NEW.group_id_hex,NEW.message_id_hex);
        END;
CREATE TRIGGER trg_cgka_group_snapshots_write_epoch_delete
         AFTER DELETE ON cgka_group_snapshots
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
CREATE TRIGGER trg_cgka_group_snapshots_write_epoch_insert
         AFTER INSERT ON cgka_group_snapshots
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
CREATE TRIGGER trg_cgka_group_snapshots_write_epoch_update
         AFTER UPDATE ON cgka_group_snapshots
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
CREATE TRIGGER trg_cgka_group_state_checkpoints_write_epoch_delete
         AFTER DELETE ON cgka_group_state_checkpoints
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
CREATE TRIGGER trg_cgka_group_state_checkpoints_write_epoch_insert
         AFTER INSERT ON cgka_group_state_checkpoints
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
CREATE TRIGGER trg_cgka_group_state_checkpoints_write_epoch_update
         AFTER UPDATE ON cgka_group_state_checkpoints
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
CREATE TRIGGER trg_cgka_groups_write_epoch_delete
         AFTER DELETE ON cgka_groups
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
CREATE TRIGGER trg_cgka_groups_write_epoch_insert
         AFTER INSERT ON cgka_groups
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
CREATE TRIGGER trg_cgka_groups_write_epoch_update
         AFTER UPDATE ON cgka_groups
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
CREATE TRIGGER trg_openmls_values_write_epoch_delete
         AFTER DELETE ON openmls_values
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
CREATE TRIGGER trg_openmls_values_write_epoch_insert
         AFTER INSERT ON openmls_values
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
CREATE TRIGGER trg_openmls_values_write_epoch_update
         AFTER UPDATE ON openmls_values
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
CREATE TRIGGER unfinished_file_attempt_changed AFTER UPDATE OF state,attempt ON attachment_acquisition
        WHEN NEW.state<>1 OR NEW.attempt IS NOT OLD.attempt BEGIN
            DELETE FROM retained_attachment_bytes WHERE token=NEW.token AND EXISTS(
                SELECT 1 FROM retained_attachment_files f WHERE f.token=NEW.token AND f.completed=0);
        END;
CREATE TRIGGER unpin_chat_when_archived
AFTER UPDATE OF archived ON account_groups
WHEN NEW.archived = 1
BEGIN
    DELETE FROM chat_pin_positions WHERE group_id_hex = NEW.group_id_hex;
END;
CREATE VIEW attachment_history_source AS
SELECT * FROM chat_attachment_history_source UNION ALL SELECT * FROM reaction_attachment_history_source;
CREATE VIEW attachment_worker_eligible AS
    SELECT h.group_id_hex,h.message_id_hex,h.attachment_index FROM attachment_history h
    JOIN account_groups g USING(group_id_hex)
    JOIN app_events a USING(group_id_hex,message_id_hex)
    WHERE h.visible=1 AND h.source_epoch>=0 AND g.pending_confirmation=0;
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
        AND e.kind=5 AND d.invalidated=0 AND d.sender=a.sender);
CREATE VIEW visible_chat_list_rows AS SELECT * FROM chat_list_rows
            WHERE group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites);
CREATE VIEW visible_message_timeline AS SELECT * FROM message_timeline
            WHERE sender NOT IN (SELECT public_key FROM user_blocks)
            AND group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites);
COMMIT;
PRAGMA foreign_keys=ON;
