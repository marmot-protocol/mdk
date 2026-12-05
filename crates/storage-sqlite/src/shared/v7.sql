-- Secondary indexes for key-package evidence stale cleanup and retention pruning
-- so pruning avoids full-table scans and temp B-tree sorts under SQLCipher's
-- process-global cipher_memory_security allocator.

CREATE INDEX idx_directory_key_package_replacements_stale
    ON directory_key_package_replacements (event_created_at);

CREATE INDEX idx_directory_key_package_replacements_account_retention
    ON directory_key_package_replacements (
        account_id_hex,
        observed_at DESC,
        event_created_at DESC,
        event_id_hex ASC,
        key_package_id ASC
    );

CREATE INDEX idx_directory_key_package_replacements_global_retention
    ON directory_key_package_replacements (
        observed_at DESC,
        event_created_at DESC,
        event_id_hex ASC,
        account_id_hex ASC,
        key_package_id ASC
    );

CREATE INDEX idx_public_key_package_barriers_stale_deleted
    ON public_key_package_barriers (observed_at)
    WHERE deleted_event_id IS NOT NULL;

CREATE INDEX idx_public_key_package_barriers_stale_slot
    ON public_key_package_barriers (event_created_at)
    WHERE deleted_event_id IS NULL;

CREATE INDEX idx_public_key_package_barriers_account_retention
    ON public_key_package_barriers (
        account_id_hex,
        observed_at DESC,
        event_created_at DESC,
        event_id_hex ASC,
        key_package_id ASC,
        deleted_event_id ASC,
        kind ASC
    );

CREATE INDEX idx_public_key_package_barriers_global_retention
    ON public_key_package_barriers (
        observed_at DESC,
        event_created_at DESC,
        event_id_hex ASC,
        account_id_hex ASC,
        key_package_id ASC,
        deleted_event_id ASC,
        kind ASC
    );

CREATE INDEX idx_public_key_package_eviction_watermarks_stale_exact
    ON public_key_package_eviction_watermarks (evicted_at)
    WHERE kind = 'exact_deletion';

CREATE INDEX idx_public_key_package_eviction_watermarks_stale_other
    ON public_key_package_eviction_watermarks (event_created_at)
    WHERE kind <> 'exact_deletion';

CREATE INDEX idx_public_key_package_eviction_watermarks_retention
    ON public_key_package_eviction_watermarks (
        evicted_at DESC,
        event_created_at DESC,
        event_id_hex ASC,
        account_id_hex ASC,
        kind ASC
    );
