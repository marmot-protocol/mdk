//! The local-forget wipe: one transaction that deletes a group's app data and,
//! when the engine forgets the group, its engine rows and forget marker. A
//! local delete must be atomic, so it spans both sides. `GroupStorage`'s
//! `forget_group_local` (protocol) and `delete_local_group_data` (app) both
//! call it.

use crate::app::account_projection::{
    SECURE_DELETE_LOCAL_GROUP_OPERATION, finish_secure_delete_checkpoint_intent,
    merge_local_group_delete_intent_tx, run_with_secure_delete_immediate_tx,
};
use crate::base::connection::CachedSql;
use crate::{
    SqliteAccountStorage, SqliteResultExt, app::account_projection::DeleteLocalGroupDataResult,
    app::encrypted_media_secrets::retire_all_encrypted_media_secrets_for_group_tx, u64_to_i64,
};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{OptionalExtension, params};

impl SqliteAccountStorage {
    /// Transactionally removes all app-local data for one group without touching
    /// the stored MLS/OpenMLS group state. This is the storage primitive for the
    /// local delete/wipe UX: it drops the chat-list/account projection, plaintext
    /// app events, timeline rows, cached encrypted-media epoch secrets, and group push-token and gossip-state rows keyed by
    /// `group_id_hex`. A metadata-only media-secret retirement barrier remains
    /// because protocol/MLS state is intentionally retained; without it that
    /// state could immediately rederive wiped key bytes. `seen_events` and
    /// protocol/MLS tables are left intact for active groups. A durable local
    /// deletion frontier distinguishes the intentionally absent projection from
    /// a torn write, suppressing historical relay replay while allowing a
    /// causally newer chat message to re-create it. A terminal group is
    /// different: its live MLS state is already erased, so this transaction also
    /// removes the full `cgka_groups` row and retains only
    /// `cgka_disband_tombstones` or `cgka_group_reinit_lineage` as the
    /// permanent anti-resurrection / anti-rollback guard (explicit
    /// `forget_group_local_data` clears this group's own disband tombstone and
    /// outgoing lineage edge; incoming edges from a wiped predecessor are
    /// retained). For a stitched `ReInit` chain in
    /// `app_group_reinit_continuity`, wiping or forgetting a head group also
    /// wipes all stitched predecessors (preserving `cgka_group_reinit_lineage` on
    /// non-forget local wipes), while wiping or forgetting a predecessor
    /// detaches its prefix and re-anchors the surviving head's read order
    /// class. The
    /// logical wipe and a durable WAL checkpoint intent commit together under
    /// `secure_delete = ON`. If `wal_checkpoint(TRUNCATE)` is blocked by a reader,
    /// the committed result is returned with `erasure_pending`; a retry recovers
    /// the accumulated result from the intent and attempts truncation again. When
    /// called inside an enclosing `with_secure_delete_transaction`, checkpoint
    /// completion is deferred via `SharedConnection::after_commit` so truncation
    /// runs immediately after the outer transaction commits (and is discarded on
    /// rollback).
    pub fn delete_local_group_data(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<DeleteLocalGroupDataResult> {
        self.delete_local_group_data_inner(group_id_hex, None)
    }

    pub(crate) fn forget_group_local_data(
        &self,
        group_id_hex: &str,
        at: cgka_traits::Timestamp,
    ) -> StorageResult<bool> {
        use cgka_traits::storage::GroupStorage;
        let id = cgka_traits::GroupId::new(
            hex::decode(group_id_hex)
                .map_err(|_| StorageError::Serialization("invalid local group id".into()))?,
        );
        let already_forgotten = self.is_group_forgotten(&id)?;
        self.delete_local_group_data_inner(group_id_hex, Some(at))?;
        Ok(!already_forgotten)
    }

    pub(crate) fn delete_local_group_data_inner(
        &self,
        group_id_hex: &str,
        forgotten_at: Option<cgka_traits::Timestamp>,
    ) -> StorageResult<DeleteLocalGroupDataResult> {
        let forget = forgotten_at.is_some();
        if group_id_hex.trim().is_empty() {
            return Err(StorageError::Backend(
                "local group delete id must not be empty".to_owned(),
            ));
        }
        let group_id = hex::decode(group_id_hex).map_err(|error| {
            StorageError::Serialization(format!("invalid local group id: {error}"))
        })?;
        // Normalize once to canonical lowercase hex; migration 0228 and write
        // boundary canonicalization keep every group-scoped table lowercase so
        // every read and delete below uses plain indexed `group_id_hex = ?1`.
        let group_id_hex = hex::encode(&group_id);
        let group_id_hex = group_id_hex.as_str();

        let newly_deleted = run_with_secure_delete_immediate_tx(&self.connection, |tx| {
            // Read the old trust/lifecycle before any deletion. Only an
            // explicit abandonment of an active trusted device group owns
            // the account-local device-sync preparations below.
            let reset_device_sync =
                forget && active_trusted_device_group_forget(tx, group_id_hex, &group_id)?;
            let mut deleted = 0usize;
            // The row is the only record of the chat's invitation standing.
            // The frontier keeps it so a newer message that recreates the
            // chat does not turn an unanswered invitation into an
            // accepted one (mdk#3555).
            let (
                account_group_existed,
                prior_nostr_routes_json,
                mut pending_confirmation,
                mut welcomer_account_id_hex,
                mut via_welcome_message_id_hex,
            ) = tx
                .query_row_cached(
                    "SELECT prior_nostr_routes_json, pending_confirmation,
                                welcomer_account_id_hex, via_welcome_message_id_hex
                         FROM account_groups
                         WHERE group_id_hex = ?1",
                    params![group_id_hex],
                    |row| {
                        Ok((
                            true,
                            row.get::<_, String>(0)?,
                            Some(row.get::<_, bool>(1)?),
                            row.get::<_, Option<String>>(2)?,
                            row.get::<_, Option<String>>(3)?,
                        ))
                    },
                )
                .optional()
                .storage()?
                .unwrap_or_else(|| (false, "[]".to_owned(), None, None, None));
            // A replacement Welcome (generated or un-generated) can commit
            // in MLS while its app checkpoint fails, leaving `account_groups`
            // on the old copy's standing until the queued `GroupJoined`
            // drains. Read any queued `GroupJoined` before wiping the
            // outbox so the frontier records the current Welcome's standing
            // (matching `observe_event`'s `GroupConfirmationProjection::Welcome`)
            // instead of copying a stale acceptance or inviter (mdk#3555).
            if !forget {
                let queued_events = {
                    let mut stmt = tx
                        .prepare_cached(
                            "SELECT record
                                 FROM pending_application_events
                                 WHERE group_id = ?1
                                 ORDER BY message_insert_order, message_id",
                        )
                        .storage()?;
                    stmt.query_map(params![&group_id], |row| row.get::<_, Vec<u8>>(0))
                        .storage()?
                        .collect::<Result<Vec<_>, _>>()
                        .storage()?
                };
                for record in queued_events {
                    if let cgka_traits::engine::GroupEvent::GroupJoined {
                        via_welcome,
                        welcomer,
                        explicitly_confirmed,
                        forwarded,
                        ..
                    } = crate::base::codec::deserialize(&record)?
                    {
                        let welcome_hex = hex::encode(via_welcome.as_slice());
                        // Match `AppGroupRecord::apply_confirmation_state`:
                        // a replay of an already-resolved Welcome keeps it
                        // accepted; any new Welcome supersedes the old row.
                        if pending_confirmation == Some(false)
                            && via_welcome_message_id_hex.as_deref() == Some(welcome_hex.as_str())
                        {
                            continue;
                        }
                        pending_confirmation = Some(!explicitly_confirmed);
                        welcomer_account_id_hex =
                            forwarded.inviter.map(hex::encode).or_else(|| {
                                welcomer
                                    .as_ref()
                                    .map(|member_id| hex::encode(member_id.as_slice()))
                            });
                        via_welcome_message_id_hex = Some(welcome_hex);
                    }
                }
            }
            deleted = deleted.saturating_add(wipe_hop_app_tables_tx(
                tx,
                group_id_hex,
                &group_id,
                account_group_existed,
            )?);
            let (
                    disbanded_or_lineage_predecessor,
                    group_record,
                    message_insert_order,
                    has_any_continuity,
                ) = tx
                    .query_row_cached(
                        "SELECT
                            EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE group_id = ?1)
                                OR EXISTS(SELECT 1 FROM cgka_group_reinit_lineage WHERE predecessor_group_id = ?1),
                            (SELECT record FROM cgka_groups WHERE id = ?1),
                            COALESCE(
                                (SELECT MAX(insert_order) FROM cgka_messages WHERE group_id = ?1),
                                0
                            ),
                            EXISTS(SELECT 1 FROM app_group_reinit_continuity)",
                        params![&group_id],
                        |row| {
                            Ok((
                                row.get::<_, i64>(0)? != 0,
                                row.get::<_, Option<Vec<u8>>>(1)?,
                                row.get::<_, i64>(2)?,
                                row.get::<_, i64>(3)? != 0,
                            ))
                        },
                    )
                    .storage()?;
            let (has_continuity_predecessor, has_continuity_successor) = if has_any_continuity {
                tx.query_row_cached(
                        "SELECT
                            EXISTS(SELECT 1 FROM app_group_reinit_continuity WHERE successor_group_id_hex = ?1),
                            EXISTS(SELECT 1 FROM app_group_reinit_continuity WHERE predecessor_group_id_hex = ?1)",
                        params![group_id_hex],
                        |row| Ok((row.get::<_, i64>(0)? != 0, row.get::<_, i64>(1)? != 0)),
                    )
                    .storage()?
            } else {
                (false, false)
            };
            let active = group_record.is_some();
            let group_reinitialized = group_record.as_deref().is_some_and(|record| {
                crate::protocol::storage::record_codec::decode_group(record)
                    .is_ok_and(|group| group.reinitialized.is_some())
            });
            let terminal = disbanded_or_lineage_predecessor || group_reinitialized;
            if active && !terminal && !forget {
                tx.execute_cached(
                    "INSERT INTO local_group_deletion_frontiers (
                            group_id_hex, message_insert_order, prior_nostr_routes_json,
                            pending_confirmation, welcomer_account_id_hex,
                            via_welcome_message_id_hex
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                         ON CONFLICT(group_id_hex) DO UPDATE SET
                            message_insert_order = MAX(
                                local_group_deletion_frontiers.message_insert_order,
                                excluded.message_insert_order
                            ),
                            prior_nostr_routes_json = CASE
                                WHEN excluded.prior_nostr_routes_json = '[]'
                                    THEN local_group_deletion_frontiers.prior_nostr_routes_json
                                ELSE excluded.prior_nostr_routes_json
                            END,
                            -- A repeat delete with no row keeps the standing
                            -- the first delete recorded, as a unit.
                            welcomer_account_id_hex = CASE
                                WHEN excluded.pending_confirmation IS NULL
                                    THEN local_group_deletion_frontiers.welcomer_account_id_hex
                                ELSE excluded.welcomer_account_id_hex
                            END,
                            via_welcome_message_id_hex = CASE
                                WHEN excluded.pending_confirmation IS NULL
                                    THEN local_group_deletion_frontiers.via_welcome_message_id_hex
                                ELSE excluded.via_welcome_message_id_hex
                            END,
                            pending_confirmation = COALESCE(
                                excluded.pending_confirmation,
                                local_group_deletion_frontiers.pending_confirmation
                            )",
                    params![
                        group_id_hex,
                        message_insert_order,
                        prior_nostr_routes_json,
                        pending_confirmation,
                        welcomer_account_id_hex,
                        via_welcome_message_id_hex
                    ],
                )
                .storage()?;
            }
            if terminal && !forget {
                deleted = deleted.saturating_add(wipe_terminal_hop_state_tx(
                    tx,
                    group_id_hex,
                    &group_id,
                )?);
                let is_lineage_predecessor = group_reinitialized
                        || tx
                            .query_row_cached(
                                "SELECT EXISTS(SELECT 1 FROM cgka_group_reinit_lineage WHERE predecessor_group_id = ?1)",
                                params![&group_id],
                                |row| row.get::<_, i64>(0),
                            )
                            .storage()?
                            != 0;
                if is_lineage_predecessor {
                    mark_reinit_predecessor_detached_tx(tx, group_id_hex)?;
                }
            }
            let (full_chain_before, surviving_head) = if has_continuity_successor {
                let chain =
                    crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex)?;
                let head = chain
                    .last()
                    .filter(|head| head.as_str() != group_id_hex)
                    .cloned();
                (chain, head)
            } else {
                (Vec::new(), None)
            };
            if !forget && has_continuity_predecessor {
                let chain =
                    crate::app::reinit_lineage::reinit_predecessors_up_to_hex_tx(tx, group_id_hex)?;
                for hop_hex in &chain {
                    if hop_hex == group_id_hex {
                        continue;
                    }
                    let hop_bytes = hex::decode(hop_hex).map_err(|error| {
                        StorageError::Serialization(format!("invalid local group id: {error}"))
                    })?;
                    deleted = deleted
                        .saturating_add(wipe_hop_app_tables_tx(tx, hop_hex, &hop_bytes, true)?);
                    let (hop_disbanded_or_predecessor, hop_record) = tx
                            .query_row_cached(
                                "SELECT
                                    EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE group_id = ?1)
                                        OR EXISTS(SELECT 1 FROM cgka_group_reinit_lineage WHERE predecessor_group_id = ?1),
                                    (SELECT record FROM cgka_groups WHERE id = ?1)",
                                params![&hop_bytes],
                                |row| {
                                    Ok((
                                        row.get::<_, i64>(0)? != 0,
                                        row.get::<_, Option<Vec<u8>>>(1)?,
                                    ))
                                },
                            )
                            .storage()?;
                    let hop_terminal = hop_disbanded_or_predecessor
                        || hop_record.as_deref().is_some_and(|record| {
                            crate::protocol::storage::record_codec::decode_group(record)
                                .is_ok_and(|group| group.reinitialized.is_some())
                        });
                    if hop_terminal {
                        deleted = deleted
                            .saturating_add(wipe_terminal_hop_state_tx(tx, hop_hex, &hop_bytes)?);
                    }
                }
                for hop_hex in &chain {
                    if hop_hex != group_id_hex {
                        mark_reinit_predecessor_detached_tx(tx, hop_hex)?;
                    }
                    cleanup_hop_continuity_tx(tx, hop_hex)?;
                }
            } else if !forget && has_continuity_successor {
                mark_reinit_predecessor_detached_tx(tx, group_id_hex)?;
                cleanup_hop_continuity_tx(tx, group_id_hex)?;
            }
            if let Some(at) = forgotten_at {
                self.connection.note_openmls_write();
                self.connection.note_cgka_message_write();
                let forget_hops = collect_forget_hops_tx(tx, group_id_hex, &group_id)?;
                for (hop_hex, hop_bytes) in &forget_hops {
                    deleted +=
                        forget_single_hop_tx(tx, at, hop_hex, hop_bytes, hop_hex != group_id_hex)?;
                }
                if reset_device_sync {
                    retire_device_sync_preparations(tx, at)?;
                }
            }
            if let Some(head_hex) = surviving_head.as_deref() {
                let new_chain =
                    crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, head_hex)?;
                if new_chain != full_chain_before {
                    reanchor_surviving_head_read_state_after_prefix_detach_tx(
                        tx,
                        head_hex,
                        &full_chain_before,
                        &new_chain,
                    )?;
                    crate::app::chat_list::reconcile_chat_list_row_after_prefix_detach_tx(
                        tx,
                        head_hex,
                        &full_chain_before,
                        &new_chain,
                    )?;
                }
            }
            if deleted > 0 {
                merge_local_group_delete_intent_tx(tx, group_id_hex, deleted)?;
            }
            Ok(deleted)
        })?;

        if self.connection.is_current_thread_transaction_owner() {
            let storage = self.app_storage();
            let scope = group_id_hex.to_owned();
            self.connection.after_commit(move || {
                if finish_secure_delete_checkpoint_intent::<DeleteLocalGroupDataResult>(
                    &storage,
                    SECURE_DELETE_LOCAL_GROUP_OPERATION,
                    &scope,
                )
                .is_err()
                {
                    tracing::warn!(
                        target: "storage_sqlite::cross::wipe",
                        method = "delete_local_group_data",
                        "secure-delete checkpoint cleanup remains pending after committed local deletion"
                    );
                }
            });
            return Ok(DeleteLocalGroupDataResult {
                deleted_rows: newly_deleted,
                completed_pending_checkpoint: false,
                erasure_pending: true,
            });
        }

        let finish = match finish_secure_delete_checkpoint_intent::<DeleteLocalGroupDataResult>(
            &self.app_storage(),
            SECURE_DELETE_LOCAL_GROUP_OPERATION,
            group_id_hex,
        ) {
            Ok(finish) => finish,
            Err(_) => {
                // The logical deletion and its checkpoint intent committed before
                // this best-effort finish step. Report that committed outcome and
                // leave the durable intent for a later retry instead of inviting
                // the caller to restore projection state that was already erased.
                tracing::warn!(
                    target: "storage_sqlite::cross::wipe",
                    method = "delete_local_group_data",
                    "secure-delete checkpoint cleanup remains pending after committed local deletion"
                );
                return Ok(DeleteLocalGroupDataResult {
                    deleted_rows: newly_deleted,
                    completed_pending_checkpoint: false,
                    erasure_pending: true,
                });
            }
        };
        match finish.result {
            Some(mut result) => {
                result.completed_pending_checkpoint =
                    newly_deleted == 0 && result.deleted_rows > 0 && !finish.erasure_pending;
                result.erasure_pending = finish.erasure_pending;
                Ok(result)
            }
            // Another process may have checkpointed and consumed this intent
            // after our logical deletion committed. In that case erasure is
            // complete, and this caller must still report its locally known
            // deletion instead of incorrectly returning "nothing existed".
            None => Ok(DeleteLocalGroupDataResult {
                deleted_rows: newly_deleted,
                completed_pending_checkpoint: false,
                erasure_pending: false,
            }),
        }
    }
}

/// Removal/failed-link cleanup is terminal; a Move has already cut old
/// trust. Neither owns this deliberate active-copy reset's extra cleanup.
fn active_trusted_device_group_forget(
    tx: &rusqlite::Connection,
    group_hex: &str,
    group_id: &[u8],
) -> StorageResult<bool> {
    let record: Option<Vec<u8>> = tx
        .query_row_cached(
            "SELECT g.record FROM cgka_groups g JOIN device_groups d ON d.group_id_hex = ?2
             WHERE g.id = ?1 AND d.trust IN ('created','linked')",
            params![group_id, group_hex],
            |row| row.get(0),
        )
        .optional()
        .storage()?;
    let Some(record) = record else {
        return Ok(false);
    };
    // An unreadable record cannot authorize extra reset cleanup. Ordinary
    // forget must still be able to discard that unusable local copy.
    let Ok(group) = crate::protocol::storage::record_codec::decode_group(&record) else {
        return Ok(false);
    };
    if group.is_terminal() {
        return Ok(false);
    }
    let moving: bool = tx
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM device_group_moves WHERE phase != 3
         AND (original_id = ?1 OR destination_id = ?1))",
            params![group_id],
            |row| row.get(0),
        )
        .storage()?;
    Ok(!moving)
}

/// These are local preparations sourced solely from the old trusted device
/// group. Keep ordinary-chat admitted work, issued private key material,
/// consumed-reference tombstones and all shared values/security decisions.
fn retire_device_sync_preparations(
    tx: &rusqlite::Connection,
    at: cgka_traits::Timestamp,
) -> StorageResult<()> {
    tx.execute_batch(
        "DELETE FROM device_renames;
        DELETE FROM private_key_packages_received WHERE taken_at IS NULL;
        DELETE FROM private_key_package_requests;
        DELETE FROM private_key_package_deferred_requests;
        DELETE FROM private_key_package_hand_off_events;
        DELETE FROM sibling_welcomes_received;
        DELETE FROM sibling_recovery_auto_state;
        DELETE FROM sibling_recovery_episodes;
        DELETE FROM sibling_recovery_coordinator_state;
        DELETE FROM sibling_recovery_group_commits;
        DELETE FROM sibling_recovery_welcomes_stashed;
        DELETE FROM held_ratchet_tree_welcomes WHERE kind = 'sibling';
        DELETE FROM expired_ratchet_tree_invites WHERE kind = 'sibling';
        DELETE FROM cgka_sibling_adds;
        DELETE FROM history_deliveries_owed;
        DELETE FROM history_deliveries_parked;
        DELETE FROM history_delivery_sends;
        DELETE FROM sibling_welcome_resends;
        DELETE FROM device_activity;
        DELETE FROM device_heartbeat_sent;
        DELETE FROM device_inactivity_clock;
        UPDATE small_state_items SET unsent = 1 WHERE unsent = 0;
        UPDATE invitation_decisions SET unsent = 1 WHERE unsent = 0;",
    )
    .storage()?;
    tx.execute_cached(
        "INSERT INTO small_state_sync(id,started_at,request_owed,answer_owed)
         VALUES(1,?1,1,1) ON CONFLICT(id) DO UPDATE SET started_at=excluded.started_at,
         broadcast_at=NULL,broadcast_tip=NULL,request_owed=1,answer_owed=1",
        params![u64_to_i64(at.0)?],
    )
    .storage()?;
    Ok(())
}

fn wipe_hop_app_tables_tx(
    tx: &rusqlite::Connection,
    hop_hex: &str,
    hop_bytes: &[u8],
    include_account_groups: bool,
) -> StorageResult<usize> {
    let mut deleted = retire_all_encrypted_media_secrets_for_group_tx(tx, hop_hex)?;
    deleted = deleted.saturating_add(
        tx.execute_cached(
            "DELETE FROM pending_application_events WHERE group_id = ?1",
            params![hop_bytes],
        )
        .storage()?,
    );
    for table in [
        "app_events",
        "message_timeline",
        "conversation_read_state",
        "chat_list_rows",
        "account_group_app_components",
        "group_push_tokens",
        "group_push_token_tombstones",
        "group_push_tokens_v2",
        "group_push_token_tombstones_v2",
        "pending_push_registration_shares",
        "group_push_gossip_state",
        "group_leaf_pq_keys",
        "group_pq_key_scans",
        "peer_pq_key_alerts",
        "chat_notification_settings",
        "encrypted_media_epoch_secret_references",
        "encrypted_media_epoch_secrets",
    ] {
        deleted = deleted.saturating_add(
            tx.execute_cached(
                &format!("DELETE FROM {table} WHERE group_id_hex = ?1"),
                params![hop_hex],
            )
            .storage()?,
        );
    }
    // `chat_notification_modes` has no DELETE above: its foreign key cascades
    // from `account_groups` (deleted below whenever the row exists), which keeps
    // local wipes within the query-work budget.
    // Skip the redundant DELETE when the preceding `SELECT` already proved no
    // `account_groups` row exists so local wipes stay within `replay_query_work`'s
    // 450-VM-step budget.
    if include_account_groups {
        deleted = deleted.saturating_add(
            tx.execute_cached(
                "DELETE FROM account_groups WHERE group_id_hex = ?1",
                params![hop_hex],
            )
            .storage()?,
        );
    }
    Ok(deleted)
}

fn wipe_terminal_hop_state_tx(
    tx: &rusqlite::Connection,
    hop_hex: &str,
    hop_bytes: &[u8],
) -> StorageResult<usize> {
    let mut deleted = 0usize;
    let hop_group_id = cgka_traits::GroupId::new(hop_bytes.to_vec());
    super::sibling_welcome_resends::delete_group_resends(tx, &hop_group_id)?;
    super::routes::delete_group_recovery_state(tx, hop_bytes)?;
    crate::protocol::storage::ratchet_tree_custody::condemn_group_blobs_tx(
        tx,
        hop_bytes,
        "group_wiped",
        0,
    )?;
    for table in [
        "app_invite_plans",
        "sibling_recovery_auto_state",
        "sibling_recovery_episodes",
        "sibling_recovery_coordinator_state",
        "sibling_recovery_group_commits",
        "sibling_recovery_welcomes_stashed",
    ] {
        deleted = deleted.saturating_add(
            tx.execute_cached(
                &format!("DELETE FROM {table} WHERE group_id_hex = ?1"),
                params![hop_hex],
            )
            .storage()?,
        );
    }
    tx.execute_cached(
        "DELETE FROM local_group_deletion_frontiers WHERE group_id_hex = ?1",
        params![hop_hex],
    )
    .storage()?;
    // Keep `cgka_group_reinit_lineage` intact across terminal local wipes: like
    // `cgka_disband_tombstones`, it acts as the permanent anti-rollback guard
    // and is removed only by explicit `forget_group_local_data` of its
    // predecessor.
    deleted = deleted.saturating_add(
        tx.execute_cached("DELETE FROM cgka_groups WHERE id = ?1", params![hop_bytes])
            .storage()?,
    );
    Ok(deleted)
}

fn collect_forget_hops_tx(
    tx: &rusqlite::Connection,
    group_id_hex: &str,
    group_id: &[u8],
) -> StorageResult<Vec<(String, Vec<u8>)>> {
    // Walk only app-side continuity edges (`app_group_reinit_continuity`):
    // forgetting an unstitched successor must preserve incoming
    // `cgka_group_reinit_lineage` anti-rollback guards from wiped predecessors.
    let mut visited = std::collections::HashSet::from([group_id_hex.to_owned()]);
    let mut cursor = group_id_hex.to_owned();
    let mut predecessors = Vec::new();
    while let Some(prev_hex) =
        crate::app::reinit_lineage::continuity_predecessor_hex_tx(tx, &cursor)?
    {
        if !visited.insert(prev_hex.clone()) {
            return Err(StorageError::Corruption(
                "cycle detected in app_group_reinit_continuity".into(),
            ));
        }
        let prev_bytes = hex::decode(&prev_hex).map_err(|error| {
            StorageError::Serialization(format!("invalid local group id: {error}"))
        })?;
        predecessors.push((prev_hex.clone(), prev_bytes));
        cursor = prev_hex;
    }
    predecessors.reverse();
    predecessors.push((group_id_hex.to_owned(), group_id.to_vec()));
    Ok(predecessors)
}

fn forget_single_hop_tx(
    tx: &rusqlite::Connection,
    at: cgka_traits::Timestamp,
    hop_hex: &str,
    hop_bytes: &[u8],
    wipe_app_tables: bool,
) -> StorageResult<usize> {
    let mut deleted = 0usize;
    if wipe_app_tables {
        deleted = deleted.saturating_add(wipe_hop_app_tables_tx(tx, hop_hex, hop_bytes, true)?);
    }
    deleted += tx
        .execute_cached(
            "INSERT INTO locally_forgotten_groups(group_id, forgotten_at, awaiting_welcome)
             VALUES (?1, ?2, 1) ON CONFLICT(group_id) DO UPDATE SET
             forgotten_at = MAX(locally_forgotten_groups.forgotten_at, excluded.forgotten_at),
             awaiting_welcome = 1 WHERE locally_forgotten_groups.awaiting_welcome = 0",
            params![hop_bytes, u64_to_i64(at.0)?],
        )
        .storage()?;
    let hop_group_id = cgka_traits::GroupId::new(hop_bytes.to_vec());
    crate::protocol::storage::groups::delete_group_tx(tx, &hop_group_id)?;
    deleted = deleted.saturating_add(
        crate::protocol::storage::private_key_packages::delete_reinit_offers_for_group_tx(
            tx,
            &hop_group_id,
        )?,
    );
    for table in ["cgka_welcomes", "cgka_disband_tombstones"] {
        tx.execute_cached(
            &format!("DELETE FROM {table} WHERE group_id = ?1"),
            params![hop_bytes],
        )
        .storage()?;
    }
    // Only delete outgoing lineage edges where this group is the predecessor:
    // forgetting an unstitched successor must preserve any wiped predecessor's
    // `G_old -> G_new` anti-rollback guard.
    tx.execute_cached(
        "DELETE FROM cgka_group_reinit_lineage
         WHERE predecessor_group_id = ?1",
        params![hop_bytes],
    )
    .storage()?;
    tx.execute_cached(
        "DELETE FROM app_group_reinit_detached
         WHERE predecessor_group_id_hex = ?1",
        params![hop_hex],
    )
    .storage()?;
    cleanup_hop_continuity_tx(tx, hop_hex)?;
    // `small_state_items` and `invitation_decisions` stay intact on non-forget
    // local wipes (for example, `decline_group_invite` calls
    // `delete_local_group_data` so `unsent = 1` declines still replicate to
    // siblings). Explicit `forget_group_local_data` irreversibly purges them
    // (including `unsent = 1` rows, which single-device accounts never clear).
    for table in [
        "local_group_deletion_frontiers",
        "device_groups",
        "device_links",
        "device_removals",
        "device_group_joins",
        "device_group_messages",
        "private_key_package_deferred_requests",
        "private_key_package_hand_off_events",
        "history_deliveries_owed",
        "history_deliveries_parked",
        "history_delivery_sends",
        "sibling_recovery_auto_state",
        "sibling_recovery_episodes",
        "sibling_recovery_coordinator_state",
        "sibling_recovery_group_commits",
        "sibling_recovery_welcomes_stashed",
        "app_invite_plans",
        "app_pending_welcome_delivery",
        "pending_push_registration_removals",
        "message_drafts",
        "app_prepared_group_image_upload",
        "chat_pin_positions",
        "small_state_items",
        "invitation_decisions",
    ] {
        deleted = deleted.saturating_add(
            tx.execute_cached(
                &format!("DELETE FROM {table} WHERE group_id_hex = ?1"),
                params![hop_hex],
            )
            .storage()?,
        );
    }
    // Runs after `wipe_hop_app_tables_tx` so both pre-existing rows and entries
    // inserted by the `attachment_acquisition` delete trigger are detected.
    // Removing only this hop's rows would hide its removals from hosts whose
    // persisted cursor sits at or after an older surviving group's journal row
    // (`attachment_removals` only sets `reset_required=true` when the cursor
    // falls below the oldest remaining row). Clearing the whole journal while
    // keeping `attachment_body_removal_meta.high_water` erases every forgotten
    // group id and forces every cursor strictly below `high_water` to perform
    // one full derivative-cache reconciliation.
    let has_body_removals: bool = tx
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM attachment_body_removals WHERE group_id_hex = ?1)",
            params![hop_hex],
            |row| row.get(0),
        )
        .storage()?;
    if has_body_removals {
        deleted = deleted.saturating_add(
            tx.execute_cached("DELETE FROM attachment_body_removals", [])
                .storage()?,
        );
    }
    Ok(deleted)
}

fn mark_reinit_predecessor_detached_tx(
    tx: &rusqlite::Connection,
    pred_hex: &str,
) -> StorageResult<()> {
    tx.execute_cached(
        "INSERT OR IGNORE INTO app_group_reinit_detached (predecessor_group_id_hex)
         VALUES (?1)",
        params![pred_hex],
    )
    .storage()?;
    Ok(())
}

fn cleanup_hop_continuity_tx(tx: &rusqlite::Connection, hop_hex: &str) -> StorageResult<()> {
    tx.execute_cached(
        "DELETE FROM app_group_reinit_continuity
         WHERE predecessor_group_id_hex = ?1 OR successor_group_id_hex = ?1",
        params![hop_hex],
    )
    .storage()?;
    Ok(())
}

fn reanchor_surviving_head_read_state_after_prefix_detach_tx(
    tx: &rusqlite::Connection,
    head_hex: &str,
    chain_before: &[String],
    chain_after: &[String],
) -> StorageResult<()> {
    tx.execute_cached(
        "DELETE FROM chat_list_unread_ready_groups WHERE group_id_hex = ?1",
        params![head_hex],
    )
    .storage()?;
    let read_state: Option<(Option<String>, Option<i64>)> = tx
        .query_row_cached(
            "SELECT last_read_message_id_hex, last_read_order_class
             FROM conversation_read_state
             WHERE group_id_hex = ?1",
            params![head_hex],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .storage()?;
    let Some((Some(last_read_msg_hex), Some(old_class))) = read_state else {
        return Ok(());
    };
    let hop_index =
        crate::app::reinit_lineage::read_marker_origin_hop_tx(tx, chain_after, &last_read_msg_hex)?;
    let stride = i64::from(crate::app::reinit_lineage::REINIT_HOP_ORDER_CLASS_STRIDE);
    let hop_offset = |idx: usize| i64::from(crate::app::reinit_lineage::hop_class_offset(idx));
    if let Some(new_hop) = hop_index {
        let new_class = hop_offset(new_hop).saturating_add(old_class.rem_euclid(stride));
        if new_class != old_class {
            tx.execute_cached(
                "UPDATE conversation_read_state
                 SET last_read_order_class = ?2
                 WHERE group_id_hex = ?1",
                params![head_hex, new_class],
            )
            .storage()?;
        }
        return Ok(());
    }
    let removed_prefix_hops = chain_after
        .first()
        .and_then(|root| chain_before.iter().position(|hop| hop == root))
        .unwrap_or(0);
    let old_hop = usize::try_from(old_class.div_euclid(stride).max(0)).unwrap_or(0);
    if old_hop >= removed_prefix_hops {
        let new_class =
            hop_offset(old_hop - removed_prefix_hops).saturating_add(old_class.rem_euclid(stride));
        if new_class != old_class {
            tx.execute_cached(
                "UPDATE conversation_read_state
                 SET last_read_order_class = ?2
                 WHERE group_id_hex = ?1",
                params![head_hex, new_class],
            )
            .storage()?;
        }
    } else {
        // The marker belonged to a wiped/forgotten predecessor hop: reset its
        // canonical order floor below any surviving message in the head.
        tx.execute_cached(
            "UPDATE conversation_read_state
             SET last_read_order_class = 0,
                 last_read_order_primary = 0,
                 last_read_order_phase = 0,
                 last_read_order_at = 0
             WHERE group_id_hex = ?1",
            params![head_hex],
        )
        .storage()?;
    }
    Ok(())
}
