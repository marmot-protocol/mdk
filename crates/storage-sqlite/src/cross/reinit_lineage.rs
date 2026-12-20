//! Cross-side MLS `ReInit` lineage stitching and continuity carry-over
//! (`marmot-protocol/mdk#3976` PR 2.3b).
//!
//! Bridges authenticated protocol lineage (`cgka_group_reinit_lineage`, `Side::Protocol`)
//! into the app continuity ledger (`app_group_reinit_continuity`, `Side::App`) and
//! atomically carries over conversation state (archive, pin, mute, drafts + file-backed
//! attachments, read state, chat age, and unread dirty markers) once `G_new` is projected.

use crate::base::connection::CachedSql;
use crate::protocol::storage::reinit_lineage::row_to_lineage_edge;
use crate::{SqliteAccountStorage, SqliteResultExt};
use cgka_traits::group::GroupReInitLineageEdge;
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, HashSet};

/// One authenticated `G_old -> G_new` continuity edge newly stitched into
/// `app_group_reinit_continuity`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StitchedReInitEdge {
    pub predecessor_group_id_hex: String,
    pub successor_group_id_hex: String,
    pub old_group_epoch: u64,
    pub new_ciphersuite: u16,
    pub stitched_at: i64,
}

fn sort_edges_oldest_to_newest(
    mut edges: Vec<GroupReInitLineageEdge>,
) -> Vec<GroupReInitLineageEdge> {
    if edges.len() <= 1 {
        return edges;
    }
    edges.sort_by(|a, b| {
        (
            a.authenticated_at,
            a.predecessor_group_id.as_slice(),
            a.successor_group_id.as_slice(),
        )
            .cmp(&(
                b.authenticated_at,
                b.predecessor_group_id.as_slice(),
                b.successor_group_id.as_slice(),
            ))
    });
    let mut succ_set: HashSet<&[u8]> = HashSet::with_capacity(edges.len());
    let mut by_pred: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
    for (idx, edge) in edges.iter().enumerate() {
        succ_set.insert(edge.successor_group_id.as_slice());
        by_pred
            .entry(edge.predecessor_group_id.as_slice())
            .or_default()
            .push(idx);
    }

    let mut ordered_indices = Vec::with_capacity(edges.len());
    let mut visited = vec![false; edges.len()];
    for (root_idx, root_edge) in edges.iter().enumerate() {
        if succ_set.contains(root_edge.predecessor_group_id.as_slice()) || visited[root_idx] {
            continue;
        }
        let mut next_idx = Some(root_idx);
        while let Some(idx) = next_idx {
            if visited[idx] {
                break;
            }
            visited[idx] = true;
            ordered_indices.push(idx);
            let succ = edges[idx].successor_group_id.as_slice();
            next_idx = by_pred
                .get(succ)
                .and_then(|indices| indices.iter().copied().find(|&cand| !visited[cand]));
        }
    }
    for (idx, seen) in visited.into_iter().enumerate() {
        if !seen {
            ordered_indices.push(idx);
        }
    }
    let mut slots: Vec<Option<GroupReInitLineageEdge>> = edges.into_iter().map(Some).collect();
    ordered_indices
        .into_iter()
        .filter_map(|idx| slots[idx].take())
        .collect()
}

fn lineage_edge_error_kind(err: &StorageError) -> &'static str {
    match err {
        StorageError::NotFound => "not_found",
        StorageError::AlreadyExists => "already_exists",
        StorageError::SnapshotMissing(_) => "snapshot_missing",
        StorageError::TimelineCursorExpired => "timeline_cursor_expired",
        StorageError::InvalidAttachmentBody(_) => "invalid_attachment_body",
        StorageError::Busy(_) => "busy",
        StorageError::Corruption(_) => "corruption",
        StorageError::Capacity(_) => "capacity",
        StorageError::Closed(_) => "closed",
        StorageError::UnsupportedSchemaVersion { .. } => "unsupported_schema_version",
        StorageError::Backend(_) => "backend",
        StorageError::Serialization(_) => "serialization",
    }
}

impl SqliteAccountStorage {
    /// Record and stitch `old -> new` as one authenticated `ReInit` hop, adding
    /// both chats' `account_groups` rows when missing.
    #[cfg(test)]
    pub(crate) fn stitch_reinit_chat_for_test(&self, old: &str, new: &str) {
        use cgka_traits::storage::GroupStorage;
        for group in [old, new] {
            self.lock()
                .unwrap()
                .execute(
                    "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES(?1,'',0)
                     ON CONFLICT DO NOTHING",
                    [group],
                )
                .unwrap();
        }
        self.record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: cgka_traits::types::GroupId::new(hex::decode(old).unwrap()),
            successor_group_id: cgka_traits::types::GroupId::new(hex::decode(new).unwrap()),
            old_group_epoch: cgka_traits::types::EpochId(4),
            new_ciphersuite: 0x0021,
            authenticated_at: cgka_traits::transport::Timestamp(20),
        })
        .unwrap();
        assert_eq!(
            self.stitch_all_pending_reinit_continuity(20, "", &|_, _| false)
                .unwrap()
                .len(),
            1
        );
    }

    /// Reconcile every pending `cgka_group_reinit_lineage` edge whose successor is
    /// already projected into `account_groups`.
    ///
    /// Returns immediately before opening any write transaction when no pending
    /// edges remain, orders edges topologically oldest-to-newest so multi-hop
    /// state never strands on intermediate groups, and isolates per-edge invariant
    /// failures so a bad edge cannot wedge subsequent sync checkpoints.
    /// Supplies the local account id and mention classifier so any newly
    /// admitted unread messages on a stitched head are classified immediately
    /// inside the stitch transaction (mdk#4517).
    pub fn stitch_all_pending_reinit_continuity(
        &self,
        stitched_at: i64,
        local_account_id_hex: &str,
        mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
    ) -> StorageResult<Vec<StitchedReInitEdge>> {
        let pending = {
            let conn = self.lock()?;
            let edges = list_stitch_candidate_edges_tx(&conn)?;
            let mut pending = Vec::new();
            for edge in edges {
                if !edge_needs_stitch_tx(&conn, &edge)? {
                    continue;
                }
                pending.push(edge);
            }
            pending
        };
        if pending.is_empty() {
            return Ok(Vec::new());
        }

        let ordered = sort_edges_oldest_to_newest(pending);
        let mut newly_stitched = Vec::new();
        for edge in ordered {
            let result = self.app_storage().with_immediate_tx(|conn| {
                stitch_single_edge_tx(
                    conn,
                    &edge,
                    stitched_at,
                    local_account_id_hex,
                    mention_classifier,
                )
            });
            match result {
                Ok(Some(stitched)) => newly_stitched.push(stitched),
                Ok(None) => {}
                Err(
                    err @ (StorageError::Closed(_)
                    | StorageError::Busy(_)
                    | StorageError::Capacity(_)
                    | StorageError::UnsupportedSchemaVersion { .. }),
                ) => {
                    // Already-committed edges are no longer pending, so a retry would
                    // skip them: hand them back and leave the rest for the next pass.
                    if newly_stitched.is_empty() {
                        return Err(err);
                    }
                    tracing::warn!(
                        target: "storage_sqlite::cross::reinit_lineage",
                        method = "stitch_all_pending_reinit_continuity",
                        error_kind = lineage_edge_error_kind(&err),
                        stitched = newly_stitched.len(),
                        "reinit lineage stitch batch interrupted; remaining edges stay pending"
                    );
                    break;
                }
                Err(err) => {
                    tracing::warn!(
                        target: "storage_sqlite::cross::reinit_lineage",
                        method = "stitch_all_pending_reinit_continuity",
                        error_kind = lineage_edge_error_kind(&err),
                        old_group_epoch = edge.old_group_epoch.0,
                        new_ciphersuite = edge.new_ciphersuite,
                        "skipping invalid or conflicting reinit lineage edge"
                    );
                }
            }
        }
        Ok(newly_stitched)
    }

    /// Register a hidden reinitialized predecessor stub + continuity edge when an
    /// authenticated history bundle or backup restore imports pre-upgrade events for
    /// `predecessor_group_id_hex -> successor_group_id_hex`.
    ///
    /// Keeps `predecessor_group_id_hex` hidden (`reinitialized = 1`, `list_scope = 3`)
    /// so it never surfaces as a duplicate dead chat while its imported messages stitch
    /// into the canonical head conversation. Supplies `(local_account_id_hex,
    /// mention_classifier)` so any newly admitted unread messages on a stitched
    /// head are classified immediately inside the stitch transaction (mdk#4517).
    /// Returns `true` when a new continuity edge was inserted and `false` when
    /// the identical edge was already stored (replaying an existing edge still
    /// ensures the hidden predecessor row and its suppressed metadata exist,
    /// clears any predecessor unread dirty markers, and invalidates head unread
    /// readiness when doing so).
    pub fn ensure_hidden_reinit_predecessor_for_import(
        &self,
        predecessor_group_id_hex: &str,
        successor_group_id_hex: &str,
        old_group_epoch: u64,
        new_ciphersuite: u16,
        stitched_at: i64,
        mention_context: (&str, &crate::app::chat_list::MentionClassifier<'_>),
    ) -> StorageResult<bool> {
        let (local_account_id_hex, mention_classifier) = mention_context;
        let pred_bytes = hex::decode(predecessor_group_id_hex).map_err(|err| {
            StorageError::Serialization(format!("invalid predecessor hex id: {err}"))
        })?;
        let succ_bytes = hex::decode(successor_group_id_hex).map_err(|err| {
            StorageError::Serialization(format!("invalid successor hex id: {err}"))
        })?;
        if pred_bytes.is_empty() || succ_bytes.is_empty() || pred_bytes == succ_bytes {
            return Err(StorageError::Backend(
                "invalid reinit predecessor/successor pair for import".into(),
            ));
        }
        let pred_hex = hex::encode(&pred_bytes);
        let succ_hex = hex::encode(&succ_bytes);

        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            validate_continuity_endpoints_tx(
                &conn,
                &pred_hex,
                &succ_hex,
                "invalid reinit predecessor/successor pair for import",
            )?;
            let succ_exists: bool = conn
                .query_row_cached(
                    "SELECT EXISTS(SELECT 1 FROM account_groups WHERE group_id_hex = ?1)",
                    params![&succ_hex],
                    |row| row.get(0),
                )
                .storage()?;
            if !succ_exists {
                return Err(StorageError::NotFound);
            }

            let pred_existed: bool = conn
                .query_row_cached(
                    "SELECT EXISTS(SELECT 1 FROM account_groups WHERE group_id_hex = ?1)",
                    params![&pred_hex],
                    |row| row.get(0),
                )
                .storage()?;

            let source_chain_before = capture_source_chain_before_tx(&conn, &pred_hex, &succ_hex)?;

            conn.execute_cached(
                "INSERT INTO account_groups (
                    group_id_hex, endpoint, self_membership, reinitialized, updated_at
                 ) VALUES (?1, '', 'member', 1, ?2)
                 ON CONFLICT(group_id_hex) DO UPDATE SET
                    reinitialized = 1,
                    updated_at = MAX(account_groups.updated_at, excluded.updated_at)",
                params![&pred_hex, stitched_at],
            )
            .storage()?;

            conn.execute_cached(
                "DELETE FROM app_group_reinit_detached WHERE predecessor_group_id_hex = ?1",
                params![&pred_hex],
            )
            .storage()?;

            let inserted = insert_app_continuity_edge_tx(
                &conn,
                &pred_hex,
                &succ_hex,
                old_group_epoch,
                new_ciphersuite,
                stitched_at,
            )?;

            // Carry over predecessor unread state (when newly inserted) before
            // suppressing the predecessor row so neither path loses carried
            // unread rows or commits a stale preview/unread count on the head.
            let (head_hex, unread_preconditions) = if inserted {
                let head_hex =
                    crate::app::reinit_lineage::resolve_reinit_head_hex_tx(&conn, &succ_hex)?;
                let preconditions =
                    capture_stitch_unread_preconditions_tx(&conn, &pred_hex, &succ_hex, &head_hex)?;
                let copy_unread_rows =
                    preconditions.can_possibly_reuse_carried_unread() && pred_existed;
                carry_over_unread_messages_tx(
                    &conn,
                    &pred_hex,
                    &head_hex,
                    preconditions.split,
                    copy_unread_rows,
                )?;
                (Some(head_hex), Some(preconditions))
            } else {
                (None, None)
            };
            let discarded_dirty = suppress_predecessor_chat_list_row_tx(&conn, &pred_hex)?;
            if inserted {
                let head_hex = head_hex.expect("resolved when inserted");
                let preconditions = unread_preconditions.expect("captured when inserted");
                if pred_existed {
                    carry_over_conversation_state_tx(&conn, &pred_hex, &head_hex)?;
                }
                carry_over_versioned_settings_and_small_state_tx(
                    &conn,
                    &pred_hex,
                    &head_hex,
                    pred_existed,
                )?;
                prune_superseded_chain_read_items_tx(&conn, &head_hex)?;
                let reprojected =
                    reproject_stitched_chain_if_needed_tx(&conn, &succ_hex, &head_hex)?;
                let marker_repositioned =
                    reanchor_head_read_order_class_tx(&conn, &head_hex, &source_chain_before)?;
                crate::app::chat_list::refresh_stitched_head_chat_list_row_tx(
                    &conn,
                    &head_hex,
                    preconditions.can_reuse_carried_unread(reprojected, marker_repositioned)
                        && pred_existed,
                    preconditions.all_hops_have_account_group,
                    local_account_id_hex,
                    mention_classifier,
                )?;
            } else if !pred_existed || discarded_dirty {
                let head_hex =
                    crate::app::reinit_lineage::resolve_reinit_head_hex_tx(&conn, &succ_hex)?;
                let chain =
                    crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(&conn, &head_hex)?;
                let all_hops =
                    crate::app::chat_list::all_chain_hops_have_account_group_tx(&conn, &chain)?;
                crate::app::chat_list::refresh_stitched_head_chat_list_row_tx(
                    &conn,
                    &head_hex,
                    false,
                    all_hops,
                    local_account_id_hex,
                    mention_classifier,
                )?;
            }
            Ok(inserted)
        })
    }
}

fn capture_source_chain_before_tx(
    conn: &Connection,
    pred_hex: &str,
    succ_hex: &str,
) -> StorageResult<Vec<String>> {
    let head_before = crate::app::reinit_lineage::resolve_reinit_head_hex_tx(conn, succ_hex)?;
    let head_had_read_state: bool = conn
        .query_row_cached(
            "SELECT EXISTS(
                SELECT 1 FROM conversation_read_state
                WHERE group_id_hex = ?1 AND last_read_message_id_hex IS NOT NULL
             )",
            params![&head_before],
            |row| row.get(0),
        )
        .storage()?;
    if head_had_read_state {
        crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, &head_before)
    } else {
        crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, pred_hex)
    }
}

/// Re-anchor `head_hex`'s read marker across the newly stitched `chain`,
/// synchronizing the full canonical order key whenever `last_read_message_id_hex`
/// resolves to a surviving row in `message_timeline` (matching
/// `synchronize_read_marker_tx`), and returning `true` when the resolved
/// canonical key differs from the expected shifted cursor so callers disable
/// carried-unread reuse and rebuild unread membership from `message_timeline`.
fn reanchor_head_read_order_class_tx(
    conn: &Connection,
    head_hex: &str,
    source_chain_before: &[String],
) -> StorageResult<bool> {
    type ReadCursorRow = (
        Option<String>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
    );
    let read_state: Option<ReadCursorRow> = conn
        .query_row_cached(
            "SELECT last_read_message_id_hex, last_read_timeline_at,
                    last_read_order_class, last_read_order_primary,
                    last_read_order_phase, last_read_order_at
             FROM conversation_read_state
             WHERE group_id_hex = ?1",
            params![head_hex],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .storage()?;
    let Some((Some(last_read_msg_hex), old_timeline_at, old_class, old_primary, old_phase, old_at)) =
        read_state
    else {
        return Ok(false);
    };
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, head_hex)?;
    let delta = source_chain_before
        .first()
        .and_then(|root| chain.iter().position(|hop| hop == root))
        .unwrap_or(0);
    let max_hop = chain.len().saturating_sub(1);
    let expected_class = old_class.map(|old_class| {
        let old_hop = usize::try_from(old_class.div_euclid(4).max(0)).unwrap_or(0);
        let expected_hop = old_hop.saturating_add(delta).min(max_hop);
        i64::from(crate::app::reinit_lineage::hop_class_offset(expected_hop))
            .saturating_add(old_class.rem_euclid(4))
    });

    let hop_index =
        crate::app::reinit_lineage::read_marker_origin_hop_tx(conn, &chain, &last_read_msg_hex)?;
    if let Some(hop_index) = hop_index
        && let Some(hop_hex) = chain.get(hop_index)
    {
        let timeline_row: Option<(i64, i64, i64, i64, i64)> = conn
            .query_row_cached(
                "SELECT timeline_at, timeline_order_class, timeline_order_primary,
                        timeline_order_phase, timeline_order_at
                 FROM message_timeline
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![hop_hex, &last_read_msg_hex],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .storage()?;
        if let Some((row_timeline_at, row_class, row_primary, row_phase, row_at)) = timeline_row {
            let new_class = i64::from(crate::app::reinit_lineage::hop_class_offset(hop_index))
                .saturating_add(row_class);
            if old_timeline_at != Some(row_timeline_at)
                || old_class != Some(new_class)
                || old_primary != Some(row_primary)
                || old_phase != Some(row_phase)
                || old_at != Some(row_at)
            {
                conn.execute_cached(
                    "UPDATE conversation_read_state
                     SET last_read_timeline_at = ?2,
                         last_read_order_class = ?3,
                         last_read_order_primary = ?4,
                         last_read_order_phase = ?5,
                         last_read_order_at = ?6
                     WHERE group_id_hex = ?1",
                    params![
                        head_hex,
                        row_timeline_at,
                        new_class,
                        row_primary,
                        row_phase,
                        row_at,
                    ],
                )
                .storage()?;
            }
            let repositioned = (
                Some(new_class),
                Some(row_primary),
                Some(row_phase),
                Some(row_at),
            ) != (expected_class, old_primary, old_phase, old_at);
            return Ok(repositioned);
        }
        if let Some(old_class_val) = old_class {
            let new_class = i64::from(crate::app::reinit_lineage::hop_class_offset(hop_index))
                .saturating_add(old_class_val.rem_euclid(4));
            if new_class != old_class_val {
                conn.execute_cached(
                    "UPDATE conversation_read_state
                     SET last_read_order_class = ?2
                     WHERE group_id_hex = ?1",
                    params![head_hex, new_class],
                )
                .storage()?;
            }
            return Ok(Some(new_class) != expected_class);
        }
        return Ok(false);
    }

    if let (Some(old_class_val), Some(expected_class_val)) = (old_class, expected_class)
        && expected_class_val != old_class_val
    {
        conn.execute_cached(
            "UPDATE conversation_read_state
             SET last_read_order_class = ?2
             WHERE group_id_hex = ?1",
            params![head_hex, expected_class_val],
        )
        .storage()?;
    }
    Ok(false)
}

fn suppress_predecessor_chat_list_row_tx(conn: &Connection, pred_hex: &str) -> StorageResult<bool> {
    conn.execute_cached(
        "DELETE FROM chat_list_unread_messages WHERE group_id_hex = ?1",
        params![pred_hex],
    )
    .storage()?;
    let discarded_dirty = conn
        .execute_cached(
            "DELETE FROM chat_list_unread_dirty_messages WHERE group_id_hex = ?1",
            params![pred_hex],
        )
        .storage()?
        > 0;
    let pred_exists: bool = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM account_groups WHERE group_id_hex = ?1)",
            params![pred_hex],
            |row| row.get(0),
        )
        .storage()?;
    if !pred_exists {
        return Ok(discarded_dirty);
    }
    conn.execute_cached(
        "INSERT INTO chat_list_rows (
             group_id_hex, archived, pending_confirmation, title, group_name,
             avatar_url,
             avatar_image_hash_hex, avatar_image_key_hex, avatar_image_nonce_hex,
             avatar_image_upload_key_hex, avatar_media_type,
             conversation_created_at, updated_at, self_membership,
             list_scope, list_unread
         )
         SELECT
             ag.group_id_hex,
             ag.archived,
             ag.pending_confirmation,
             CASE WHEN trim(ag.profile_name) = '' THEN ag.group_id_hex ELSE ag.profile_name END,
             ag.profile_name,
             NULL,
             ag.image_hash_hex,
             ag.image_key_hex,
             ag.image_nonce_hex,
             ag.image_upload_key_hex,
             ag.image_media_type,
             ag.conversation_created_at,
             MAX(
                 ag.updated_at,
                 COALESCE((
                     SELECT MAX(c.updated_at)
                     FROM account_group_app_components AS c
                     WHERE c.group_id_hex = ag.group_id_hex
                 ), 0)
             ),
             CASE ag.self_membership
                 WHEN 'left' THEN 'left'
                 WHEN 'removed' THEN 'removed'
                 WHEN 'device_removed' THEN 'device_removed'
                 ELSE 'member'
             END,
             3,
             0
         FROM account_groups AS ag
         WHERE ag.group_id_hex = ?1
         ON CONFLICT(group_id_hex) DO UPDATE SET
            archived = excluded.archived,
            pending_confirmation = excluded.pending_confirmation,
            title = excluded.title,
            group_name = excluded.group_name,
            avatar_url = NULL,
            avatar_image_hash_hex = excluded.avatar_image_hash_hex,
            avatar_image_key_hex = excluded.avatar_image_key_hex,
            avatar_image_nonce_hex = excluded.avatar_image_nonce_hex,
            avatar_image_upload_key_hex = excluded.avatar_image_upload_key_hex,
            avatar_media_type = excluded.avatar_media_type,
            conversation_created_at = excluded.conversation_created_at,
            updated_at = MAX(chat_list_rows.updated_at, excluded.updated_at),
            self_membership = excluded.self_membership,
            list_scope = 3,
            list_unread = 0,
            unread_count = 0,
            unread_mention_count = 0,
            first_unread_message_id_hex = NULL,
            last_message_id_hex = NULL,
            last_message_sender = NULL,
            last_message_preview = NULL,
            last_message_kind = NULL,
            last_message_timeline_at = NULL,
            last_message_media_json = '[]',
            last_message_tags_json = '[]',
            last_message_deleted = 0,
            last_message_deletion_source = 'unknown',
            last_message_delivery_state = 'not_applicable'",
        params![pred_hex],
    )
    .storage()?;
    conn.execute_cached(
        "DELETE FROM chat_presentation_row_work WHERE group_id_hex = ?1",
        params![pred_hex],
    )
    .storage()?;
    conn.execute_cached(
        "INSERT INTO chat_list_unread_ready_groups (group_id_hex)
         SELECT ?1 WHERE EXISTS (SELECT 1 FROM account_groups WHERE group_id_hex = ?1)
         ON CONFLICT(group_id_hex) DO NOTHING",
        params![pred_hex],
    )
    .storage()?;
    Ok(discarded_dirty)
}

fn is_device_group_hex_tx(conn: &Connection, group_id_hex: &str) -> StorageResult<bool> {
    conn.query_row_cached(
        "SELECT EXISTS(SELECT 1 FROM device_groups WHERE group_id_hex = ?1)",
        params![group_id_hex],
        |row| row.get(0),
    )
    .storage()
}

fn is_reinit_predecessor_detached_tx(conn: &Connection, pred_hex: &str) -> StorageResult<bool> {
    conn.query_row_cached(
        "SELECT EXISTS(SELECT 1 FROM app_group_reinit_detached WHERE predecessor_group_id_hex = ?1)",
        params![pred_hex],
        |row| row.get(0),
    )
    .storage()
}

fn continuity_endpoints_eligible_tx(
    conn: &Connection,
    pred_hex: &str,
    succ_hex: &str,
    invalid_endpoints_msg: &'static str,
) -> StorageResult<Result<(), &'static str>> {
    if pred_hex.is_empty() || succ_hex.is_empty() || pred_hex == succ_hex {
        return Ok(Err(invalid_endpoints_msg));
    }
    if is_device_group_hex_tx(conn, pred_hex)? || is_device_group_hex_tx(conn, succ_hex)? {
        return Ok(Err("reinit continuity excludes device groups"));
    }
    Ok(Ok(()))
}

fn validate_continuity_endpoints_tx(
    conn: &Connection,
    pred_hex: &str,
    succ_hex: &str,
    invalid_endpoints_msg: &'static str,
) -> StorageResult<()> {
    continuity_endpoints_eligible_tx(conn, pred_hex, succ_hex, invalid_endpoints_msg)?
        .map_err(|msg| StorageError::Backend(msg.into()))
}

fn would_form_continuity_cycle_tx(
    conn: &Connection,
    pred_hex: &str,
    succ_hex: &str,
) -> StorageResult<bool> {
    let mut visited = HashSet::new();
    let mut cursor = succ_hex.to_owned();
    visited.insert(cursor.clone());
    while let Some(next) = conn
        .query_row_cached(
            "SELECT successor_group_id_hex FROM app_group_reinit_continuity
             WHERE predecessor_group_id_hex = ?1",
            params![&cursor],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .storage()?
    {
        if next == pred_hex {
            return Ok(true);
        }
        if !visited.insert(next.clone()) {
            return Err(StorageError::Corruption(
                "existing cycle in app_group_reinit_continuity".into(),
            ));
        }
        cursor = next;
    }
    Ok(false)
}

/// The lineage edges a stitch pass might still have work for: those whose
/// successor is projected and whose predecessor either has no continuity edge
/// yet or is not yet flagged reinitialized. A superset of
/// [`edge_needs_stitch_tx`], read in one query, so a checkpoint where every
/// edge is already stitched does no per-edge work.
fn list_stitch_candidate_edges_tx(conn: &Connection) -> StorageResult<Vec<GroupReInitLineageEdge>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT lineage.predecessor_group_id, lineage.successor_group_id,
                    lineage.old_group_epoch, lineage.new_ciphersuite, lineage.authenticated_at
             FROM cgka_group_reinit_lineage AS lineage
             WHERE EXISTS (
                     SELECT 1 FROM account_groups
                     WHERE group_id_hex = lower(hex(lineage.successor_group_id))
                   )
               AND (
                     NOT EXISTS (
                       SELECT 1 FROM app_group_reinit_continuity
                       WHERE predecessor_group_id_hex = lower(hex(lineage.predecessor_group_id))
                     )
                     OR EXISTS (
                       SELECT 1 FROM account_groups
                       WHERE group_id_hex = lower(hex(lineage.predecessor_group_id))
                         AND reinitialized = 0
                     )
                   )
             ORDER BY lineage.authenticated_at ASC, lineage.predecessor_group_id ASC",
        )
        .storage()?;
    stmt.query_map([], row_to_lineage_edge)
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()
}

fn edge_needs_stitch_tx(conn: &Connection, edge: &GroupReInitLineageEdge) -> StorageResult<bool> {
    let pred_hex = hex::encode(edge.predecessor_group_id.as_slice());
    let succ_hex = hex::encode(edge.successor_group_id.as_slice());
    if continuity_endpoints_eligible_tx(
        conn,
        &pred_hex,
        &succ_hex,
        "invalid reinit lineage edge endpoints",
    )?
    .is_err()
        || is_reinit_predecessor_detached_tx(conn, &pred_hex)?
    {
        return Ok(false);
    }
    let succ_projected: bool = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM account_groups WHERE group_id_hex = ?1)",
            params![&succ_hex],
            |row| row.get(0),
        )
        .storage()?;
    if !succ_projected {
        return Ok(false);
    }
    let Ok(old_epoch_i64) = i64::try_from(edge.old_group_epoch.0) else {
        return Ok(false);
    };
    let existing: Option<(String, i64, i64)> = conn
        .query_row_cached(
            "SELECT successor_group_id_hex, old_group_epoch, new_ciphersuite
             FROM app_group_reinit_continuity
             WHERE predecessor_group_id_hex = ?1",
            params![&pred_hex],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .storage()?;
    let Some((existing_succ, existing_epoch, existing_suite)) = existing else {
        let succ_conflicts: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM app_group_reinit_continuity WHERE successor_group_id_hex = ?1)",
                params![&succ_hex],
                |row| row.get(0),
            )
            .storage()?;
        if succ_conflicts || would_form_continuity_cycle_tx(conn, &pred_hex, &succ_hex)? {
            return Ok(false);
        }
        return Ok(true);
    };
    let suite_i64 = i64::from(edge.new_ciphersuite);
    if existing_succ != succ_hex || existing_epoch != old_epoch_i64 || existing_suite != suite_i64 {
        // Permanently conflicting continuity edges cannot reconcile on retry;
        // skip them before opening a write transaction on every checkpoint.
        return Ok(false);
    }
    let pred_needs_flag: bool = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM account_groups WHERE group_id_hex = ?1 AND reinitialized = 0)",
            params![&pred_hex],
            |row| row.get(0),
        )
        .storage()?;
    Ok(pred_needs_flag)
}

fn stitch_single_edge_tx(
    conn: &Connection,
    edge: &GroupReInitLineageEdge,
    stitched_at: i64,
    local_account_id_hex: &str,
    mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
) -> StorageResult<Option<StitchedReInitEdge>> {
    let pred_hex = hex::encode(edge.predecessor_group_id.as_slice());
    let succ_hex = hex::encode(edge.successor_group_id.as_slice());
    validate_continuity_endpoints_tx(
        conn,
        &pred_hex,
        &succ_hex,
        "invalid reinit lineage edge endpoints",
    )?;
    if is_reinit_predecessor_detached_tx(conn, &pred_hex)? {
        return Ok(None);
    }
    let succ_projected: bool = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM account_groups WHERE group_id_hex = ?1)",
            params![&succ_hex],
            |row| row.get(0),
        )
        .storage()?;
    if !succ_projected {
        return Ok(None);
    }

    let source_chain_before = capture_source_chain_before_tx(conn, &pred_hex, &succ_hex)?;
    let pred_projected: bool = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM account_groups WHERE group_id_hex = ?1)",
            params![&pred_hex],
            |row| row.get(0),
        )
        .storage()?;
    let updated_pred_flag = if pred_projected {
        conn.execute_cached(
            "UPDATE account_groups SET reinitialized = 1 WHERE group_id_hex = ?1 AND reinitialized = 0",
            params![&pred_hex],
        )
        .storage()?
    } else {
        0
    };
    // Retire the predecessor's push state with its flag: a crash before the
    // app layer's post-stitch pass must not leave a share owed to it, such as
    // the one an earlier edge of the same pass queued while it was the head.
    crate::app::account_projection::retire_group_push_state_tx(conn, &pred_hex)?;

    let inserted = insert_app_continuity_edge_tx(
        conn,
        &pred_hex,
        &succ_hex,
        edge.old_group_epoch.0,
        edge.new_ciphersuite,
        stitched_at,
    )?;
    if !inserted {
        if updated_pred_flag > 0 && suppress_predecessor_chat_list_row_tx(conn, &pred_hex)? {
            let head_hex = crate::app::reinit_lineage::resolve_reinit_head_hex_tx(conn, &succ_hex)?;
            let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, &head_hex)?;
            let all_hops =
                crate::app::chat_list::all_chain_hops_have_account_group_tx(conn, &chain)?;
            crate::app::chat_list::refresh_stitched_head_chat_list_row_tx(
                conn,
                &head_hex,
                false,
                all_hops,
                local_account_id_hex,
                mention_classifier,
            )?;
        }
        return Ok(None);
    }

    // Carry state directly to the current lineage head so an edge stitched
    // after a downstream hop never strands drafts/settings on hidden intermediates.
    let head_hex = crate::app::reinit_lineage::resolve_reinit_head_hex_tx(conn, &succ_hex)?;
    let preconditions =
        capture_stitch_unread_preconditions_tx(conn, &pred_hex, &succ_hex, &head_hex)?;

    carry_over_conversation_state_tx(conn, &pred_hex, &head_hex)?;
    let copy_unread_rows = preconditions.can_possibly_reuse_carried_unread();
    carry_over_unread_messages_tx(
        conn,
        &pred_hex,
        &head_hex,
        preconditions.split,
        copy_unread_rows,
    )?;
    if pred_projected {
        let _ = suppress_predecessor_chat_list_row_tx(conn, &pred_hex)?;
    }
    carry_over_versioned_settings_and_small_state_tx(conn, &pred_hex, &head_hex, pred_projected)?;
    prune_superseded_chain_read_items_tx(conn, &head_hex)?;
    let reprojected = reproject_stitched_chain_if_needed_tx(conn, &succ_hex, &head_hex)?;

    let marker_repositioned =
        reanchor_head_read_order_class_tx(conn, &head_hex, &source_chain_before)?;
    crate::app::chat_list::refresh_stitched_head_chat_list_row_tx(
        conn,
        &head_hex,
        preconditions.can_reuse_carried_unread(reprojected, marker_repositioned),
        preconditions.all_hops_have_account_group,
        local_account_id_hex,
        mention_classifier,
    )?;
    // Queue the head's push share with the edge, so a crash before the app
    // layer's post-stitch pass cannot lose it.
    crate::app::account_projection::queue_push_registration_share_for_group_tx(
        conn,
        None,
        &head_hex,
        stitched_at.saturating_mul(1000),
    )?;

    Ok(Some(StitchedReInitEdge {
        predecessor_group_id_hex: pred_hex,
        successor_group_id_hex: succ_hex,
        old_group_epoch: edge.old_group_epoch.0,
        new_ciphersuite: edge.new_ciphersuite,
        stitched_at,
    }))
}

#[derive(Clone, Copy)]
enum StitchReadStateShape {
    Absent,
    InitializedOnly(i64),
    Marked,
    LegacyTimestampOnly,
}

fn load_stitch_read_state_shape_tx(
    conn: &Connection,
    group_id_hex: &str,
) -> StorageResult<StitchReadStateShape> {
    let row: Option<(Option<String>, Option<i64>, i64)> = conn
        .query_row_cached(
            "SELECT last_read_message_id_hex, last_read_timeline_at, initialized_at
             FROM conversation_read_state
             WHERE group_id_hex = ?1",
            params![group_id_hex],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .storage()?;
    Ok(match row {
        None => StitchReadStateShape::Absent,
        Some((Some(_), _, _)) => StitchReadStateShape::Marked,
        Some((None, Some(_), _)) => StitchReadStateShape::LegacyTimestampOnly,
        Some((None, None, initialized_at)) => StitchReadStateShape::InitializedOnly(initialized_at),
    })
}

struct StitchUnreadPreconditions {
    split: usize,
    chain_len: usize,
    pred_was_ready: bool,
    head_was_ready: bool,
    all_hops_have_account_group: bool,
    has_dirty_unread: bool,
    pred_read_state: StitchReadStateShape,
    head_read_state: StitchReadStateShape,
    pred_has_timeline: bool,
    succ_has_timeline: bool,
}

impl StitchUnreadPreconditions {
    fn hop_offsets_saturate(&self) -> bool {
        self.chain_len
            .saturating_sub(1)
            .checked_mul(usize::from(
                crate::app::reinit_lineage::REINIT_HOP_ORDER_CLASS_STRIDE,
            ))
            .is_none_or(|max_offset| max_offset > 252)
    }

    fn can_possibly_reuse_carried_unread(&self) -> bool {
        if !(self.pred_was_ready
            && self.head_was_ready
            && self.all_hops_have_account_group
            && !self.has_dirty_unread
            && !self.hop_offsets_saturate())
        {
            return false;
        }
        match (self.pred_read_state, self.head_read_state) {
            (StitchReadStateShape::LegacyTimestampOnly, _)
            | (_, StitchReadStateShape::LegacyTimestampOnly) => false,
            // When `head` already has a read marker, `carry_over_conversation_state_tx`
            // keeps `head`'s marker (re-anchored to hop >= split, pruning `pred`;
            // non-canonical legacy markers fall through to rebuild in
            // `refresh_stitched_head_chat_list_row_tx`).
            (_, StitchReadStateShape::Marked) => true,
            // `head` had no read marker: carrying `pred`'s marker or lowering
            // `initialized_at` can widen `succ`'s unread set whenever `succ`
            // already has timeline rows.
            (StitchReadStateShape::Marked, _) => !self.succ_has_timeline,
            (StitchReadStateShape::InitializedOnly(_), StitchReadStateShape::Absent) => {
                !self.succ_has_timeline
            }
            (StitchReadStateShape::Absent, StitchReadStateShape::InitializedOnly(_)) => {
                !self.pred_has_timeline
            }
            (
                StitchReadStateShape::InitializedOnly(pred_init),
                StitchReadStateShape::InitializedOnly(head_init),
            ) => {
                (pred_init >= head_init || !self.succ_has_timeline)
                    && (head_init >= pred_init || !self.pred_has_timeline)
            }
            (StitchReadStateShape::Absent, StitchReadStateShape::Absent) => true,
        }
    }

    fn can_reuse_carried_unread(&self, reprojected: bool, marker_repositioned: bool) -> bool {
        self.can_possibly_reuse_carried_unread() && !reprojected && !marker_repositioned
    }
}

fn capture_stitch_unread_preconditions_tx(
    conn: &Connection,
    pred_hex: &str,
    succ_hex: &str,
    head_hex: &str,
) -> StorageResult<StitchUnreadPreconditions> {
    let pred_read_state = load_stitch_read_state_shape_tx(conn, pred_hex)?;
    let head_read_state = load_stitch_read_state_shape_tx(conn, head_hex)?;
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, head_hex)?;
    let split = chain.iter().position(|hop| hop == succ_hex).unwrap_or(0);
    let pred_was_ready = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM chat_list_unread_ready_groups WHERE group_id_hex = ?1)",
            params![pred_hex],
            |row| row.get::<_, bool>(0),
        )
        .storage()?;
    let head_was_ready = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM chat_list_unread_ready_groups WHERE group_id_hex = ?1)",
            params![head_hex],
            |row| row.get::<_, bool>(0),
        )
        .storage()?;
    let all_hops_have_account_group = if chain.is_empty() {
        false
    } else {
        let placeholders = crate::in_placeholders(chain.len());
        let projected_count: i64 = conn
            .prepare_cached(&format!(
                "SELECT COUNT(*) FROM account_groups WHERE group_id_hex IN ({placeholders})"
            ))
            .storage()?
            .query_row(
                rusqlite::params_from_iter(chain.iter().map(String::as_str)),
                |row| row.get(0),
            )
            .storage()?;
        usize::try_from(projected_count).ok() == Some(chain.len())
    };
    let has_dirty_unread = if chain.is_empty() {
        false
    } else {
        let placeholders = crate::in_placeholders(chain.len());
        conn.prepare_cached(&format!(
            "SELECT EXISTS(
                 SELECT 1 FROM chat_list_unread_dirty_messages
                 WHERE group_id_hex IN ({placeholders})
             )"
        ))
        .storage()?
        .query_row(
            rusqlite::params_from_iter(chain.iter().map(String::as_str)),
            |row| row.get::<_, bool>(0),
        )
        .storage()?
    };
    let pred_has_timeline =
        bounded_table_count_tx(conn, "message_timeline", &chain[..split], 1)? > 0;
    let succ_has_timeline =
        bounded_table_count_tx(conn, "message_timeline", &chain[split..], 1)? > 0;
    Ok(StitchUnreadPreconditions {
        split,
        chain_len: chain.len(),
        pred_was_ready,
        head_was_ready,
        all_hops_have_account_group,
        has_dirty_unread,
        pred_read_state,
        head_read_state,
        pred_has_timeline,
        succ_has_timeline,
    })
}

fn carry_over_unread_messages_tx(
    conn: &Connection,
    pred_hex: &str,
    head_hex: &str,
    split: usize,
    copy_unread_rows: bool,
) -> StorageResult<()> {
    if !copy_unread_rows || pred_hex == head_hex {
        return Ok(());
    }
    let head_exists: bool = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM account_groups WHERE group_id_hex = ?1)",
            params![head_hex],
            |row| row.get(0),
        )
        .storage()?;
    if !head_exists {
        return Ok(());
    }
    let head_has_unread: bool = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM chat_list_unread_messages WHERE group_id_hex = ?1)",
            params![head_hex],
            |row| row.get(0),
        )
        .storage()?;
    if !head_has_unread {
        conn.execute_cached(
            "UPDATE chat_list_unread_messages
             SET group_id_hex = ?2
             WHERE group_id_hex = ?1",
            params![pred_hex, head_hex],
        )
        .storage()?;
    } else {
        let shift = i64::from(crate::app::reinit_lineage::hop_class_offset(split));
        if shift > 0 {
            conn.execute_cached(
                "UPDATE chat_list_unread_messages
                 SET timeline_order_class = timeline_order_class + ?2
                 WHERE group_id_hex = ?1",
                params![head_hex, shift],
            )
            .storage()?;
        }
        conn.execute_cached(
            "INSERT OR IGNORE INTO chat_list_unread_messages (
                 group_id_hex, message_id_hex, mentions_local,
                 timeline_order_class, timeline_order_primary,
                 timeline_order_phase, timeline_order_at
             )
             SELECT ?2, message_id_hex, mentions_local,
                    timeline_order_class, timeline_order_primary,
                    timeline_order_phase, timeline_order_at
             FROM chat_list_unread_messages
             WHERE group_id_hex = ?1",
            params![pred_hex, head_hex],
        )
        .storage()?;
    }
    Ok(())
}

fn reproject_stitched_chain_if_needed_tx(
    conn: &Connection,
    succ_hex: &str,
    head_hex: &str,
) -> StorageResult<bool> {
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, head_hex)?;
    let Some(split) = chain.iter().position(|hop| hop == succ_hex) else {
        return Ok(false);
    };
    if split == 0 || split >= chain.len() {
        return Ok(false);
    }
    if chain_split_needs_reprojection_tx(conn, &chain[..split], &chain[split..])? {
        crate::app::timeline::rebuild_message_timeline_preserving_recovered_tags_tx(
            conn, head_hex,
        )?;
        return Ok(true);
    }
    Ok(false)
}

fn bounded_table_count_tx(
    conn: &Connection,
    table: &str,
    hops: &[String],
    cap: i64,
) -> StorageResult<i64> {
    if hops.is_empty() || cap <= 0 {
        return Ok(0);
    }
    let placeholders = crate::in_placeholders(hops.len());
    let mut values: Vec<rusqlite::types::Value> = hops
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Integer(cap));
    conn.prepare_cached(&format!(
        "SELECT count(*) FROM (
            SELECT 1 FROM {table} WHERE group_id_hex IN ({placeholders}) LIMIT ?
         )"
    ))
    .storage()?
    .query_row(rusqlite::params_from_iter(values.iter()), |row| row.get(0))
    .storage()
}

/// Compare two table slices' cardinalities in `O(min(|A|, |B|))` using
/// exponentially growing bounded `LIMIT` probes so a 100k-row side is never
/// scanned just to prove it is larger than a small side (mdk#4517).
fn table_count_le_other_tx(
    conn: &Connection,
    table_a: &str,
    hops_a: &[String],
    table_b: &str,
    hops_b: &[String],
) -> StorageResult<bool> {
    let mut cap: i64 = 65;
    loop {
        let count_a = bounded_table_count_tx(conn, table_a, hops_a, cap)?;
        let count_b = bounded_table_count_tx(conn, table_b, hops_b, cap)?;
        if count_a < cap || count_b < cap {
            return Ok(count_a <= count_b);
        }
        match cap.checked_mul(4) {
            Some(next) => cap = next,
            None => return Ok(true),
        }
    }
}

fn cross_split_exists_tx(
    conn: &Connection,
    sql: &str,
    a: &[String],
    b: &[String],
) -> StorageResult<bool> {
    let values: Vec<rusqlite::types::Value> = a
        .iter()
        .chain(b.iter())
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    conn.prepare_cached(sql)
        .storage()?
        .query_row(rusqlite::params_from_iter(values.iter()), |row| row.get(0))
        .storage()
}

/// Check whether any `agent_item_expired_targets` row in `expired_hops` matches
/// an `app_events` or `message_modifier_edges` row in `other_hops`, driving
/// each probe from whichever relation is smaller in `O(min(|expired|, |other|))`.
fn expired_targets_cross_split_tx(
    conn: &Connection,
    expired_hops: &[String],
    other_hops: &[String],
) -> StorageResult<bool> {
    if bounded_table_count_tx(conn, "agent_item_expired_targets", expired_hops, 1)? == 0 {
        return Ok(false);
    }
    let exp_in = crate::in_placeholders(expired_hops.len());
    let other_in = crate::in_placeholders(other_hops.len());
    let matches_events = if table_count_le_other_tx(
        conn,
        "agent_item_expired_targets",
        expired_hops,
        "app_events",
        other_hops,
    )? {
        cross_split_exists_tx(
            conn,
            &format!(
                "SELECT EXISTS(
                    SELECT 1
                    FROM agent_item_expired_targets AS e
                    CROSS JOIN app_events AS a
                      ON a.message_id_hex = e.message_id_hex
                    WHERE e.group_id_hex IN ({exp_in})
                      AND a.group_id_hex IN ({other_in})
                 )"
            ),
            expired_hops,
            other_hops,
        )?
    } else {
        cross_split_exists_tx(
            conn,
            &format!(
                "SELECT EXISTS(
                    SELECT 1
                    FROM app_events AS a
                    CROSS JOIN agent_item_expired_targets AS e
                      ON e.message_id_hex = a.message_id_hex
                    WHERE a.group_id_hex IN ({other_in})
                      AND e.group_id_hex IN ({exp_in})
                 )"
            ),
            other_hops,
            expired_hops,
        )?
    };
    if matches_events {
        return Ok(true);
    }
    if table_count_le_other_tx(
        conn,
        "agent_item_expired_targets",
        expired_hops,
        "message_modifier_edges",
        other_hops,
    )? {
        cross_split_exists_tx(
            conn,
            &format!(
                "SELECT EXISTS(
                    SELECT 1
                    FROM agent_item_expired_targets AS e
                    CROSS JOIN message_modifier_edges AS m
                      ON m.target_message_id_hex = e.message_id_hex
                    WHERE e.group_id_hex IN ({exp_in})
                      AND m.group_id_hex IN ({other_in})
                 )"
            ),
            expired_hops,
            other_hops,
        )
    } else {
        cross_split_exists_tx(
            conn,
            &format!(
                "SELECT EXISTS(
                    SELECT 1
                    FROM message_modifier_edges AS m
                    CROSS JOIN agent_item_expired_targets AS e
                      ON e.message_id_hex = m.target_message_id_hex
                    WHERE m.group_id_hex IN ({other_in})
                      AND e.group_id_hex IN ({exp_in})
                 )"
            ),
            other_hops,
            expired_hops,
        )
    }
}

/// Check whether any `message_modifier_edges` row in `modifier_hops` targets an
/// `app_events` row in `event_hops`, choosing the driving relation by comparing
/// actual edge count against event count in `O(min(|edges|, |events|))`.
fn modifier_edges_vs_events_cross_split_tx(
    conn: &Connection,
    modifier_hops: &[String],
    event_hops: &[String],
) -> StorageResult<bool> {
    if bounded_table_count_tx(conn, "message_modifier_edges", modifier_hops, 1)? == 0 {
        return Ok(false);
    }
    let mod_in = crate::in_placeholders(modifier_hops.len());
    let ev_in = crate::in_placeholders(event_hops.len());
    if table_count_le_other_tx(
        conn,
        "message_modifier_edges",
        modifier_hops,
        "app_events",
        event_hops,
    )? {
        cross_split_exists_tx(
            conn,
            &format!(
                "SELECT EXISTS(
                    SELECT 1
                    FROM message_modifier_edges AS m
                    CROSS JOIN app_events AS a
                      ON a.message_id_hex = m.target_message_id_hex
                    WHERE m.group_id_hex IN ({mod_in})
                      AND a.group_id_hex IN ({ev_in})
                 )"
            ),
            modifier_hops,
            event_hops,
        )
    } else {
        cross_split_exists_tx(
            conn,
            &format!(
                "SELECT EXISTS(
                    SELECT 1
                    FROM app_events AS a
                    CROSS JOIN message_modifier_edges AS m
                      ON m.target_message_id_hex = a.message_id_hex
                    WHERE a.group_id_hex IN ({ev_in})
                      AND m.group_id_hex IN ({mod_in})
                 )"
            ),
            event_hops,
            modifier_hops,
        )
    }
}

/// Check whether `message_modifier_edges` on `left` and `right` share any
/// `target_message_id_hex` (e.g. held agent items whose edits span hops),
/// short-circuiting when either side has zero edges and driving from the side
/// with fewer edges in `O(min(|edges_left|, |edges_right|))`.
fn modifier_edges_vs_modifier_edges_cross_split_tx(
    conn: &Connection,
    left: &[String],
    right: &[String],
) -> StorageResult<bool> {
    if bounded_table_count_tx(conn, "message_modifier_edges", left, 1)? == 0
        || bounded_table_count_tx(conn, "message_modifier_edges", right, 1)? == 0
    {
        return Ok(false);
    }
    let (small_mod, large_mod) = if table_count_le_other_tx(
        conn,
        "message_modifier_edges",
        right,
        "message_modifier_edges",
        left,
    )? {
        (right, left)
    } else {
        (left, right)
    };
    let small_in = crate::in_placeholders(small_mod.len());
    let large_in = crate::in_placeholders(large_mod.len());
    cross_split_exists_tx(
        conn,
        &format!(
            "SELECT EXISTS(
                SELECT 1
                FROM message_modifier_edges AS s
                CROSS JOIN message_modifier_edges AS l
                  ON l.target_message_id_hex = s.target_message_id_hex
                WHERE s.group_id_hex IN ({small_in})
                  AND l.group_id_hex IN ({large_in})
             )"
        ),
        small_mod,
        large_mod,
    )
}

/// Whether stitching `left` and `right` can change any projected timeline,
/// report, or attachment row compared to the two halves projected independently.
///
/// Only cross-split references (modifier edges targeting an event or sharing a
/// target across the split, duplicate `message_id_hex` rows across the split,
/// or cross-split expired-agent tombstones or moderation removals) can alter an
/// already-projected hop. Skipping the full chain rebuild when none exist avoids
/// deleting and re-inserting thousands of predecessor rows on every `ReInit`
/// join (mdk#4517).
fn chain_split_needs_reprojection_tx(
    conn: &Connection,
    left: &[String],
    right: &[String],
) -> StorageResult<bool> {
    if left.is_empty() || right.is_empty() {
        return Ok(false);
    }
    let left_has_events = bounded_table_count_tx(conn, "app_events", left, 1)? > 0;
    let right_has_events = bounded_table_count_tx(conn, "app_events", right, 1)? > 0;
    if !left_has_events && !right_has_events {
        return Ok(false);
    }

    // Even when retention has emptied one side's `app_events`, its durable
    // `agent_item_expired_targets` tombstones can still suppress a held agent
    // item edited on the opposite side.
    if !left_has_events {
        return expired_targets_cross_split_tx(conn, left, right);
    }
    if !right_has_events {
        return expired_targets_cross_split_tx(conn, right, left);
    }

    // Drive event/removal joins from the smaller `app_events` side, chosen via
    // exponentially bounded probes in `O(min(|left|, |right|))`.
    let (small, large) = if table_count_le_other_tx(conn, "app_events", right, "app_events", left)?
    {
        (right, left)
    } else {
        (left, right)
    };
    let small_in = crate::in_placeholders(small.len());
    let large_in = crate::in_placeholders(large.len());

    // 1. Duplicate message_id_hex across the split (also covers cross-split
    //    content_scrubbed rows and kept_recipient_receipts, whose composite FK
    //    references app_events(group_id_hex, message_id_hex)).
    if cross_split_exists_tx(
        conn,
        &format!(
            "SELECT EXISTS(
                SELECT 1
                FROM app_events AS s
                CROSS JOIN app_events AS l
                  ON l.message_id_hex = s.message_id_hex
                WHERE s.group_id_hex IN ({small_in})
                  AND l.group_id_hex IN ({large_in})
             )"
        ),
        small,
        large,
    )? {
        return Ok(true);
    }

    // 2. Modifier edges on either side targeting an app_events row on the
    //    opposite side, or opposite-side modifiers sharing a target (e.g. held
    //    agent items whose edits span hops). Each join independently picks the
    //    smaller relation because a single multi-target delete can emit many edges.
    if modifier_edges_vs_events_cross_split_tx(conn, small, large)?
        || modifier_edges_vs_events_cross_split_tx(conn, large, small)?
        || modifier_edges_vs_modifier_edges_cross_split_tx(conn, small, large)?
    {
        return Ok(true);
    }

    // 3. Cross-split expired agent-item tombstones (driving relation chosen
    //    independently of surviving event count) and validated/legacy-held
    //    moderation removals (whose FK bounds them by `app_events` size).
    if expired_targets_cross_split_tx(conn, small, large)?
        || expired_targets_cross_split_tx(conn, large, small)?
        || cross_split_exists_tx(
            conn,
            &format!(
                "SELECT EXISTS(
                    SELECT 1
                    FROM content_removal_validation AS v
                    CROSS JOIN app_events AS a
                      ON a.message_id_hex = v.target_message_id_hex
                    WHERE v.group_id_hex IN ({small_in})
                      AND v.state = 2
                      AND a.group_id_hex IN ({large_in})
                 )"
            ),
            small,
            large,
        )?
        || cross_split_exists_tx(
            conn,
            &format!(
                "SELECT EXISTS(
                    SELECT 1
                    FROM app_events AS a
                    CROSS JOIN content_removal_validation AS v
                      ON v.target_message_id_hex = a.message_id_hex
                    WHERE a.group_id_hex IN ({small_in})
                      AND v.group_id_hex IN ({large_in})
                      AND v.state = 2
                 )"
            ),
            small,
            large,
        )?
        || cross_split_exists_tx(
            conn,
            &format!(
                "SELECT EXISTS(
                    SELECT 1
                    FROM content_removal_legacy_holds AS h
                    CROSS JOIN app_events AS a
                      ON a.message_id_hex = h.target_message_id_hex
                    WHERE h.group_id_hex IN ({small_in})
                      AND a.group_id_hex IN ({large_in})
                 )"
            ),
            small,
            large,
        )?
        || cross_split_exists_tx(
            conn,
            &format!(
                "SELECT EXISTS(
                    SELECT 1
                    FROM app_events AS a
                    CROSS JOIN content_removal_legacy_holds AS h
                      ON h.target_message_id_hex = a.message_id_hex
                    WHERE a.group_id_hex IN ({small_in})
                      AND h.group_id_hex IN ({large_in})
                 )"
            ),
            small,
            large,
        )?
    {
        return Ok(true);
    }
    Ok(false)
}

fn insert_app_continuity_edge_tx(
    conn: &Connection,
    pred_hex: &str,
    succ_hex: &str,
    old_group_epoch: u64,
    new_ciphersuite: u16,
    stitched_at: i64,
) -> StorageResult<bool> {
    validate_continuity_endpoints_tx(
        conn,
        pred_hex,
        succ_hex,
        "invalid app continuity hex endpoints",
    )?;
    let existing_for_pred: Option<(String, i64, i64)> = conn
        .query_row_cached(
            "SELECT successor_group_id_hex, old_group_epoch, new_ciphersuite
             FROM app_group_reinit_continuity
             WHERE predecessor_group_id_hex = ?1",
            params![pred_hex],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .storage()?;
    let old_epoch_i64 = i64::try_from(old_group_epoch)
        .map_err(|_| StorageError::Serialization("old_group_epoch overflow".into()))?;
    let suite_i64 = i64::from(new_ciphersuite);

    if let Some((existing_succ, existing_epoch, existing_suite)) = existing_for_pred {
        if existing_succ == succ_hex
            && existing_epoch == old_epoch_i64
            && existing_suite == suite_i64
        {
            return Ok(false);
        }
        return Err(StorageError::AlreadyExists);
    }

    let existing_for_succ: Option<String> = conn
        .query_row_cached(
            "SELECT predecessor_group_id_hex
             FROM app_group_reinit_continuity
             WHERE successor_group_id_hex = ?1",
            params![succ_hex],
            |row| row.get(0),
        )
        .optional()
        .storage()?;
    if existing_for_succ.is_some() {
        return Err(StorageError::AlreadyExists);
    }

    if would_form_continuity_cycle_tx(conn, pred_hex, succ_hex)? {
        return Err(StorageError::Backend(
            "cycle detected in app_group_reinit_continuity".into(),
        ));
    }

    conn.execute_cached(
        "INSERT INTO app_group_reinit_continuity (
            predecessor_group_id_hex,
            successor_group_id_hex,
            old_group_epoch,
            new_ciphersuite,
            stitched_at
         ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![pred_hex, succ_hex, old_epoch_i64, suite_i64, stitched_at],
    )
    .storage()?;
    Ok(true)
}

fn carry_over_conversation_state_tx(
    conn: &Connection,
    pred_hex: &str,
    succ_hex: &str,
) -> StorageResult<()> {
    // 1. Preserve earliest conversation_created_at when an `account_groups` row
    //    exists for the predecessor (archive, pin, and mute carry over alongside
    //    versioned `small_state_items` in `carry_over_versioned_settings_and_small_state_tx`).
    let pred_created_at: Option<i64> = conn
        .query_row_cached(
            "SELECT conversation_created_at FROM account_groups WHERE group_id_hex = ?1",
            params![pred_hex],
            |row| row.get(0),
        )
        .optional()
        .storage()?;
    let pred_in_account_groups = pred_created_at.is_some();
    if let Some(pred_created_at) = pred_created_at {
        conn.execute_cached(
            "UPDATE account_groups SET
                conversation_created_at = CASE
                    WHEN conversation_created_at <= 0 THEN ?2
                    WHEN ?2 <= 0 THEN conversation_created_at
                    ELSE MIN(conversation_created_at, ?2)
                END
             WHERE group_id_hex = ?1",
            params![succ_hex, pred_created_at],
        )
        .storage()?;
    }

    // 2. Drafts + file-backed attachments.
    // Move `message_draft_attachments` via UPDATE (never DELETE+INSERT) before deleting
    // the old `message_drafts` row so migration 0209's `AFTER DELETE` trigger does NOT
    // release `media_files`!
    let pred_has_draft: bool = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM message_drafts WHERE group_id_hex = ?1)",
            params![pred_hex],
            |row| row.get(0),
        )
        .storage()?;
    if pred_has_draft {
        let succ_has_draft: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM message_drafts WHERE group_id_hex = ?1)",
                params![succ_hex],
                |row| row.get(0),
            )
            .storage()?;
        if !succ_has_draft {
            conn.execute_cached(
                "INSERT INTO message_drafts (
                    group_id_hex, content, reply_to_message_id_hex, created_at_ms, updated_at_ms
                 )
                 SELECT ?2, content, reply_to_message_id_hex, created_at_ms, updated_at_ms
                 FROM message_drafts
                 WHERE group_id_hex = ?1",
                params![pred_hex, succ_hex],
            )
            .storage()?;
            conn.execute_cached(
                "UPDATE message_draft_attachments SET group_id_hex = ?2 WHERE group_id_hex = ?1",
                params![pred_hex, succ_hex],
            )
            .storage()?;
            conn.execute_cached(
                "DELETE FROM message_drafts WHERE group_id_hex = ?1",
                params![pred_hex],
            )
            .storage()?;
            conn.execute_cached(
                "INSERT INTO message_draft_revisions (group_id_hex, revision, composition)
                 VALUES (
                    ?2,
                    COALESCE((SELECT revision FROM message_draft_revisions WHERE group_id_hex = ?1), 1),
                    COALESCE((SELECT composition FROM message_draft_revisions WHERE group_id_hex = ?1), 0)
                 )
                 ON CONFLICT(group_id_hex) DO UPDATE SET
                    revision = MAX(message_draft_revisions.revision + 1, excluded.revision)",
                params![pred_hex, succ_hex],
            )
            .storage()?;
            conn.execute_cached(
                "INSERT INTO message_draft_submissions (group_id_hex, revision, app_event_id, payload_hash)
                 SELECT ?2,
                        COALESCE((SELECT revision FROM message_draft_revisions WHERE group_id_hex = ?2), revision),
                        app_event_id,
                        payload_hash
                 FROM message_draft_submissions
                 WHERE group_id_hex = ?1
                 ON CONFLICT(group_id_hex) DO NOTHING",
                params![pred_hex, succ_hex],
            )
            .storage()?;
            conn.execute_cached(
                "DELETE FROM message_draft_submissions WHERE group_id_hex = ?1",
                params![pred_hex],
            )
            .storage()?;
        } else {
            // Successor already holds its own draft: remove the superseded predecessor draft
            // and attachments explicitly so migration 0209 triggers release orphaned `media_files`.
            conn.execute_cached(
                "DELETE FROM message_draft_attachments WHERE group_id_hex = ?1",
                params![pred_hex],
            )
            .storage()?;
            conn.execute_cached(
                "DELETE FROM message_draft_submissions WHERE group_id_hex = ?1",
                params![pred_hex],
            )
            .storage()?;
            conn.execute_cached(
                "DELETE FROM message_drafts WHERE group_id_hex = ?1",
                params![pred_hex],
            )
            .storage()?;
        }
    }
    // Bump predecessor's draft revision even when empty so a pre-stitch revision token cannot
    // strand a newly saved draft onto the hidden predecessor (`message_draft_revisions` has an
    // FK onto `account_groups`, so skip when the predecessor is unprojected).
    if pred_in_account_groups {
        conn.execute_cached(
            "INSERT INTO message_draft_revisions (group_id_hex, revision, composition)
             VALUES (?1, 1, 1)
             ON CONFLICT(group_id_hex) DO UPDATE SET
                revision = message_draft_revisions.revision + 1,
                composition = message_draft_revisions.composition + 1",
            params![pred_hex],
        )
        .storage()?;
    }

    // 3. Read state & manually-marked-unread standing.
    struct PredReadState {
        last_read_msg: Option<String>,
        last_read_at: Option<i64>,
        initialized_at: i64,
        updated_at: i64,
        manually_marked_unread: i64,
        order_class: Option<i64>,
        order_primary: Option<i64>,
        order_phase: Option<i64>,
        order_at: Option<i64>,
    }
    let pred_read = conn
        .query_row_cached(
            "SELECT last_read_message_id_hex, last_read_timeline_at, initialized_at, updated_at,
                    manually_marked_unread, last_read_order_class, last_read_order_primary,
                    last_read_order_phase, last_read_order_at
             FROM conversation_read_state
             WHERE group_id_hex = ?1",
            params![pred_hex],
            |row| {
                Ok(PredReadState {
                    last_read_msg: row.get(0)?,
                    last_read_at: row.get(1)?,
                    initialized_at: row.get(2)?,
                    updated_at: row.get(3)?,
                    manually_marked_unread: row.get(4)?,
                    order_class: row.get(5)?,
                    order_primary: row.get(6)?,
                    order_phase: row.get(7)?,
                    order_at: row.get(8)?,
                })
            },
        )
        .optional()
        .storage()?;
    if let Some(PredReadState {
        last_read_msg,
        last_read_at,
        initialized_at,
        updated_at,
        manually_marked_unread,
        order_class,
        order_primary,
        order_phase,
        order_at,
    }) = pred_read
    {
        conn.execute_cached(
            "INSERT INTO conversation_read_state (
                group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                initialized_at, updated_at, manually_marked_unread,
                last_read_order_class, last_read_order_primary, last_read_order_phase,
                last_read_order_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(group_id_hex) DO UPDATE SET
                last_read_message_id_hex = CASE
                    WHEN conversation_read_state.last_read_message_id_hex IS NULL
                    THEN excluded.last_read_message_id_hex
                    ELSE conversation_read_state.last_read_message_id_hex
                END,
                last_read_timeline_at = CASE
                    WHEN conversation_read_state.last_read_message_id_hex IS NULL
                    THEN excluded.last_read_timeline_at
                    ELSE conversation_read_state.last_read_timeline_at
                END,
                initialized_at = MIN(conversation_read_state.initialized_at, excluded.initialized_at),
                manually_marked_unread = MAX(
                    conversation_read_state.manually_marked_unread,
                    excluded.manually_marked_unread
                ),
                last_read_order_class = CASE
                    WHEN conversation_read_state.last_read_message_id_hex IS NULL
                    THEN excluded.last_read_order_class
                    ELSE conversation_read_state.last_read_order_class
                END,
                last_read_order_primary = CASE
                    WHEN conversation_read_state.last_read_message_id_hex IS NULL
                    THEN excluded.last_read_order_primary
                    ELSE conversation_read_state.last_read_order_primary
                END,
                last_read_order_phase = CASE
                    WHEN conversation_read_state.last_read_message_id_hex IS NULL
                    THEN excluded.last_read_order_phase
                    ELSE conversation_read_state.last_read_order_phase
                END,
                last_read_order_at = CASE
                    WHEN conversation_read_state.last_read_message_id_hex IS NULL
                    THEN excluded.last_read_order_at
                    ELSE conversation_read_state.last_read_order_at
                END,
                updated_at = MAX(conversation_read_state.updated_at, excluded.updated_at)",
            params![
                succ_hex,
                last_read_msg,
                last_read_at,
                initialized_at,
                updated_at,
                manually_marked_unread,
                order_class,
                order_primary,
                order_phase,
                order_at
            ],
        )
        .storage()?;
        if manually_marked_unread != 0 {
            conn.execute_cached(
                "UPDATE chat_list_rows SET manually_marked_unread = 1
                 WHERE group_id_hex = ?1 AND manually_marked_unread = 0",
                params![succ_hex],
            )
            .storage()?;
        }
        conn.execute_cached(
            "DELETE FROM conversation_read_state WHERE group_id_hex = ?1",
            params![pred_hex],
        )
        .storage()?;
    }

    // 4. Merge chat_activity_anchors onto successor so pruned/historical sort floors remain accurate.
    let pred_anchor: Option<(i64, i64)> = conn
        .query_row_cached(
            "SELECT retained_activity_sort_at, accepted_activity_insert_order
             FROM chat_activity_anchors
             WHERE group_id_hex = ?1",
            params![pred_hex],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .storage()?;
    if let Some((retained_sort_at, accepted_insert_order)) = pred_anchor {
        conn.execute_cached(
            "INSERT INTO chat_activity_anchors (
                group_id_hex, retained_activity_sort_at, accepted_activity_insert_order
             ) VALUES (?1, ?2, ?3)
             ON CONFLICT(group_id_hex) DO UPDATE SET
                retained_activity_sort_at = MAX(
                    chat_activity_anchors.retained_activity_sort_at,
                    excluded.retained_activity_sort_at
                ),
                accepted_activity_insert_order = MAX(
                    chat_activity_anchors.accepted_activity_insert_order,
                    excluded.accepted_activity_insert_order
                )",
            params![succ_hex, retained_sort_at, accepted_insert_order],
        )
        .storage()?;
    }

    Ok(())
}

#[derive(Clone, Debug)]
struct StoredVersionedSmallState {
    version: i64,
    change_id: Vec<u8>,
    flag: i64,
    mute_until: Option<i64>,
    observed: Option<String>,
    unsent: i64,
    updated_at: i64,
}

fn load_versioned_small_state_tx(
    conn: &Connection,
    group_id_hex: &str,
    item: &str,
) -> StorageResult<Option<StoredVersionedSmallState>> {
    conn.query_row_cached(
        "SELECT version, change_id, flag, mute_until, observed, unsent, updated_at
         FROM small_state_items
         WHERE group_id_hex = ?1 AND item = ?2",
        params![group_id_hex, item],
        |row| {
            Ok(StoredVersionedSmallState {
                version: row.get::<_, Option<i64>>(0)?.unwrap_or(0),
                change_id: row.get::<_, Option<Vec<u8>>>(1)?.unwrap_or_default(),
                flag: row.get::<_, Option<i64>>(2)?.unwrap_or(0),
                mute_until: row.get(3)?,
                observed: row.get(4)?,
                unsent: row.get(5)?,
                updated_at: row.get(6)?,
            })
        },
    )
    .optional()
    .storage()
}

fn upsert_versioned_small_state_tx(
    conn: &Connection,
    group_id_hex: &str,
    item: &str,
    value: &StoredVersionedSmallState,
    observed: Option<&str>,
    updated_at: i64,
) -> StorageResult<()> {
    conn.execute_cached(
        "INSERT INTO small_state_items (
            group_id_hex, item, version, change_id, flag, mute_until,
            read_epoch, read_at, read_message_id_hex, observed, unsent, updated_at
         )
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, NULL, ?7, ?8, ?9)
         ON CONFLICT(group_id_hex, item) DO UPDATE SET
            version = excluded.version,
            change_id = excluded.change_id,
            flag = excluded.flag,
            mute_until = excluded.mute_until,
            observed = excluded.observed,
            unsent = excluded.unsent,
            updated_at = excluded.updated_at",
        params![
            group_id_hex,
            item,
            value.version,
            &value.change_id,
            value.flag,
            value.mute_until,
            observed,
            value.unsent,
            updated_at,
        ],
    )
    .storage()?;
    Ok(())
}

fn pred_wins_versioned(pred: &StoredVersionedSmallState, head: &StoredVersionedSmallState) -> bool {
    (pred.version, std::cmp::Reverse(pred.change_id.as_slice()))
        > (head.version, std::cmp::Reverse(head.change_id.as_slice()))
}

fn set_head_archived_tx(conn: &Connection, head_hex: &str, archived: bool) -> StorageResult<()> {
    let archived_i64 = i64::from(archived);
    conn.execute_cached(
        "UPDATE account_groups SET archived = ?2 WHERE group_id_hex = ?1",
        params![head_hex, archived_i64],
    )
    .storage()?;
    conn.execute_cached(
        "UPDATE chat_list_rows SET archived = ?2 WHERE group_id_hex = ?1",
        params![head_hex, archived_i64],
    )
    .storage()?;
    Ok(())
}

fn apply_mute_row_to_head_tx(
    conn: &Connection,
    head_hex: &str,
    mute: Option<(Option<i64>, i64)>,
) -> StorageResult<()> {
    match mute {
        None => conn.execute_cached(
            "DELETE FROM chat_notification_settings WHERE group_id_hex = ?1",
            params![head_hex],
        ),
        Some((muted_until_ms, updated_at_ms)) => conn.execute_cached(
            "INSERT INTO chat_notification_settings (group_id_hex, muted_until_ms, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(group_id_hex) DO UPDATE SET
                muted_until_ms = excluded.muted_until_ms,
                updated_at_ms = excluded.updated_at_ms",
            params![head_hex, muted_until_ms, updated_at_ms],
        ),
    }
    .storage()?;
    Ok(())
}

fn carry_over_versioned_settings_and_small_state_tx(
    conn: &Connection,
    pred_hex: &str,
    head_hex: &str,
    pred_existed: bool,
) -> StorageResult<()> {
    let pred_archive_item = load_versioned_small_state_tx(conn, pred_hex, "archive")?;
    let head_archive_item = load_versioned_small_state_tx(conn, head_hex, "archive")?;
    let pred_mute_item = load_versioned_small_state_tx(conn, pred_hex, "mute")?;
    let head_mute_item = load_versioned_small_state_tx(conn, head_hex, "mute")?;
    let pred_pin_item = load_versioned_small_state_tx(conn, pred_hex, "pin")?;
    let head_pin_item = load_versioned_small_state_tx(conn, head_hex, "pin")?;

    let initial_head_archived: bool = conn
        .query_row_cached(
            "SELECT archived != 0 FROM account_groups WHERE group_id_hex = ?1",
            params![head_hex],
            |row| row.get(0),
        )
        .storage()?;
    let pred_archived = if pred_existed {
        conn.query_row_cached(
            "SELECT archived != 0 FROM account_groups WHERE group_id_hex = ?1",
            params![pred_hex],
            |row| row.get(0),
        )
        .optional()
        .storage()?
        .unwrap_or(false)
    } else {
        false
    };
    let pred_mute: Option<(Option<i64>, i64)> = if pred_existed {
        conn.query_row_cached(
            "SELECT muted_until_ms, updated_at_ms
             FROM chat_notification_settings WHERE group_id_hex = ?1",
            params![pred_hex],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .storage()?
    } else {
        None
    };
    let pred_pinned: bool = if pred_existed {
        conn.query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM chat_pin_positions WHERE group_id_hex = ?1)",
            params![pred_hex],
            |row| row.get(0),
        )
        .storage()?
    } else {
        false
    };
    let head_pinned: bool = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM chat_pin_positions WHERE group_id_hex = ?1)",
            params![head_hex],
            |row| row.get(0),
        )
        .storage()?;

    conn.execute_cached(
        "DELETE FROM small_state_items WHERE group_id_hex = ?1 AND item != 'read'",
        params![pred_hex],
    )
    .storage()?;

    // 1. Archive: decide winner and target `account_groups.archived` first because Pin depends on it.
    let mut final_head_archived = initial_head_archived;
    match (pred_archive_item.as_ref(), head_archive_item.as_ref()) {
        (None, None) => {
            if pred_existed && pred_archived && !initial_head_archived {
                final_head_archived = true;
                set_head_archived_tx(conn, head_hex, true)?;
            }
        }
        (None, Some(_)) => {}
        (Some(p), Some(h)) if !pred_wins_versioned(p, h) => {}
        (Some(p), maybe_h) => {
            let updated_at = maybe_h.map_or(p.updated_at, |h| h.updated_at.max(p.updated_at));
            let new_obs = if p.observed.is_none() || !pred_existed {
                None
            } else {
                let pred_flag_str = if pred_archived { "1" } else { "0" };
                if p.observed.as_deref() == Some(pred_flag_str) {
                    final_head_archived = p.flag != 0;
                    if final_head_archived != initial_head_archived {
                        set_head_archived_tx(conn, head_hex, final_head_archived)?;
                    }
                    Some(if p.flag != 0 { "1" } else { "0" }.to_owned())
                } else {
                    final_head_archived = pred_archived;
                    if final_head_archived != initial_head_archived {
                        set_head_archived_tx(conn, head_hex, final_head_archived)?;
                    }
                    p.observed.clone()
                }
            };
            upsert_versioned_small_state_tx(
                conn,
                head_hex,
                "archive",
                p,
                new_obs.as_deref(),
                updated_at,
            )?;
        }
    }

    // 2. Mute: keep local `chat_notification_settings` synchronized with winning item.
    match (pred_mute_item.as_ref(), head_mute_item.as_ref()) {
        (None, None) => {
            if pred_existed && let Some((muted_until_ms, updated_at_ms)) = pred_mute {
                conn.execute_cached(
                    "INSERT INTO chat_notification_settings (group_id_hex, muted_until_ms, updated_at_ms)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(group_id_hex) DO NOTHING",
                    params![head_hex, muted_until_ms, updated_at_ms],
                )
                .storage()?;
            }
        }
        (None, Some(_)) => {}
        (Some(p), Some(h)) if !pred_wins_versioned(p, h) => {}
        (Some(p), maybe_h) => {
            let updated_at = maybe_h.map_or(p.updated_at, |h| h.updated_at.max(p.updated_at));
            let new_obs = if p.observed.is_none() || !pred_existed {
                None
            } else {
                apply_mute_row_to_head_tx(conn, head_hex, pred_mute)?;
                p.observed.clone()
            };
            upsert_versioned_small_state_tx(
                conn,
                head_hex,
                "mute",
                p,
                new_obs.as_deref(),
                updated_at,
            )?;
        }
    }

    // 3. Pin: enforce archived+unpinned invariant and align `chat_pin_positions` with winner.
    if final_head_archived {
        conn.execute_cached(
            "DELETE FROM chat_pin_positions WHERE group_id_hex IN (?1, ?2)",
            params![pred_hex, head_hex],
        )
        .storage()?;
    }
    match (pred_pin_item.as_ref(), head_pin_item.as_ref()) {
        (None, None) => {
            if pred_existed && pred_pinned && !final_head_archived && !head_pinned {
                conn.execute_cached(
                    "UPDATE chat_pin_positions SET group_id_hex = ?2 WHERE group_id_hex = ?1",
                    params![pred_hex, head_hex],
                )
                .storage()?;
            }
        }
        (None, Some(h)) => {
            if final_head_archived && h.flag != 0 && h.observed.is_some() {
                conn.execute_cached(
                    "UPDATE small_state_items SET observed = NULL
                     WHERE group_id_hex = ?1 AND item = 'pin'",
                    params![head_hex],
                )
                .storage()?;
            }
        }
        (Some(p), Some(h)) if !pred_wins_versioned(p, h) => {
            if final_head_archived && h.flag != 0 && h.observed.is_some() {
                conn.execute_cached(
                    "UPDATE small_state_items SET observed = NULL
                     WHERE group_id_hex = ?1 AND item = 'pin'",
                    params![head_hex],
                )
                .storage()?;
            }
        }
        (Some(p), maybe_h) => {
            let updated_at = maybe_h.map_or(p.updated_at, |h| h.updated_at.max(p.updated_at));
            let new_obs: Option<String> = if final_head_archived {
                if p.flag != 0 {
                    None
                } else if p.observed.is_some() {
                    Some("0".to_owned())
                } else {
                    None
                }
            } else if p.observed.is_none() || !pred_existed {
                None
            } else {
                if pred_pinned {
                    if !head_pinned {
                        conn.execute_cached(
                            "UPDATE chat_pin_positions SET group_id_hex = ?2 WHERE group_id_hex = ?1",
                            params![pred_hex, head_hex],
                        )
                        .storage()?;
                    }
                } else {
                    conn.execute_cached(
                        "DELETE FROM chat_pin_positions WHERE group_id_hex = ?1",
                        params![head_hex],
                    )
                    .storage()?;
                }
                p.observed.clone()
            };
            upsert_versioned_small_state_tx(
                conn,
                head_hex,
                "pin",
                p,
                new_obs.as_deref(),
                updated_at,
            )?;
        }
    }
    conn.execute_cached(
        "DELETE FROM chat_pin_positions WHERE group_id_hex = ?1",
        params![pred_hex],
    )
    .storage()?;

    Ok(())
}

fn prune_superseded_chain_read_items_tx(conn: &Connection, head_hex: &str) -> StorageResult<()> {
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, head_hex)?;
    if chain.len() <= 1 {
        return Ok(());
    }
    let mut highest_with_read = None;
    for (hop_idx, hop_hex) in chain.iter().enumerate() {
        let has_read: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM small_state_items WHERE group_id_hex = ?1 AND item = 'read')",
                params![hop_hex],
                |row| row.get(0),
            )
            .storage()?;
        if has_read {
            highest_with_read = Some(hop_idx);
        }
    }
    if let Some(keep_idx) = highest_with_read {
        for hop_hex in &chain[..keep_idx] {
            conn.execute_cached(
                "DELETE FROM small_state_items WHERE group_id_hex = ?1 AND item = 'read'",
                params![hop_hex],
            )
            .storage()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::SqliteAccountStorage;
    use crate::base::test_support::gid;
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::{GroupStorage, StorageError};
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::EpochId;
    use rusqlite::{OptionalExtension, params};

    #[test]
    fn stitch_reinit_continuity_carries_state_and_preserves_file_backed_drafts() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g1 = gid(1);
        let g2 = gid(2);
        let g1_hex = hex::encode(g1.as_slice());
        let g2_hex = hex::encode(g2.as_slice());
        let file_id = [0x44u8; 16];

        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, archived, pending_confirmation, conversation_created_at, updated_at)
                 VALUES ('{g1_hex}', '', 1, 0, 111, 200);
                 INSERT INTO chat_list_rows(group_id_hex, archived, pending_confirmation, unread_count, updated_at)
                 VALUES ('{g1_hex}', 1, 0, 2, 200);
                 INSERT INTO chat_pin_positions(group_id_hex, ordinal) VALUES ('{g1_hex}', 0);
                 INSERT INTO chat_notification_settings(group_id_hex, muted_until_ms, updated_at_ms)
                 VALUES ('{g1_hex}', 99999, 200);
                 INSERT INTO conversation_read_state(group_id_hex, last_read_message_id_hex, last_read_timeline_at, initialized_at, updated_at, manually_marked_unread, last_read_order_class, last_read_order_primary, last_read_order_phase, last_read_order_at)
                 VALUES ('{g1_hex}', '{}', 50, 10, 200, 1, 1, 100, 0, 50);
                 INSERT INTO media_files(id, file_key, state, category, byte_len, plaintext_digest, created_at, last_used_at)
                 VALUES (x'{}', zeroblob(32), 2, 1, 12, zeroblob(32), 200, 200);
                 INSERT INTO message_drafts(group_id_hex, content, reply_to_message_id_hex, created_at_ms, updated_at_ms)
                 VALUES ('{g1_hex}', 'half written msg', NULL, 100, 200);
                 INSERT INTO message_draft_attachments(group_id_hex, position, attachment_id, file_name, media_type, plaintext, file_id)
                 VALUES ('{g1_hex}', 0, 'att-1', 'pic.png', 'image/png', x'', x'{}');
                 INSERT INTO account_groups(group_id_hex, endpoint, archived, pending_confirmation, conversation_created_at, updated_at)
                 VALUES ('{g2_hex}', '', 0, 0, 300, 300);
                 INSERT INTO chat_list_rows(group_id_hex, archived, pending_confirmation, unread_count, updated_at)
                 VALUES ('{g2_hex}', 0, 0, 0, 300);",
                "ab".repeat(32),
                hex::encode(file_id),
                hex::encode(file_id),
            ))
            .unwrap();
        }

        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g1.clone(),
                successor_group_id: g2.clone(),
                old_group_epoch: EpochId(4),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();

        let stitched = store
            .stitch_all_pending_reinit_continuity(500, "", &|_, _| false)
            .unwrap();
        assert_eq!(stitched.len(), 1);
        assert_eq!(stitched[0].predecessor_group_id_hex, g1_hex);
        assert_eq!(stitched[0].successor_group_id_hex, g2_hex);

        // Idempotent replay
        assert!(
            store
                .stitch_all_pending_reinit_continuity(501, "", &|_, _| false)
                .unwrap()
                .is_empty()
        );

        let conn = store.lock().unwrap();
        let (pred_reinit, pred_scope, pred_unread): (i64, i64, i64) = conn
            .query_row(
                "SELECT ag.reinitialized, clr.list_scope, clr.list_unread
                 FROM account_groups ag JOIN chat_list_rows clr ON clr.group_id_hex = ag.group_id_hex
                 WHERE ag.group_id_hex = ?1",
                params![&g1_hex],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((pred_reinit, pred_scope, pred_unread), (1, 3, 0));

        let (succ_archived, succ_created, succ_pin, succ_mute, succ_manual_unread, draft_content): (
            i64,
            i64,
            Option<i64>,
            Option<i64>,
            i64,
            String,
        ) = conn
            .query_row(
                "SELECT ag.archived, ag.conversation_created_at,
                        (SELECT ordinal FROM chat_pin_positions WHERE group_id_hex = ag.group_id_hex),
                        (SELECT muted_until_ms FROM chat_notification_settings WHERE group_id_hex = ag.group_id_hex),
                        (SELECT manually_marked_unread FROM conversation_read_state WHERE group_id_hex = ag.group_id_hex),
                        (SELECT content FROM message_drafts WHERE group_id_hex = ag.group_id_hex)
                 FROM account_groups ag WHERE ag.group_id_hex = ?1",
                params![&g2_hex],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .unwrap();
        assert_eq!(succ_archived, 1);
        assert_eq!(succ_created, 111);
        assert_eq!(succ_pin, None);
        assert_eq!(succ_mute, Some(99999));
        assert_eq!(succ_manual_unread, 1);
        assert_eq!(draft_content, "half written msg");

        // File-backed draft attachment moved without triggering media_files deletion!
        let media_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM media_files WHERE id = ?1)",
                params![file_id.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert!(media_exists);
        let moved_att: String = conn
            .query_row(
                "SELECT group_id_hex FROM message_draft_attachments WHERE attachment_id = 'att-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(moved_att, g2_hex);
    }

    #[test]
    fn stitch_with_unprojected_predecessor_and_superseded_draft_cleanup() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        // 1. Predecessor has no `account_groups` row (unprojected) when stitched.
        let unproj_pred = gid(150);
        let unproj_succ = gid(151);
        let unproj_pred_hex = hex::encode(unproj_pred.as_slice());
        let unproj_succ_hex = hex::encode(unproj_succ.as_slice());
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at)
                 VALUES ('{unproj_succ_hex}', '', 200);
                 INSERT INTO app_events(group_id_hex, message_id_hex, direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
                 VALUES ('{unproj_pred_hex}', 'msg-unproj', 'received', 'peer', 'hi', 9, '[]', 100, 100);"
            ))
            .unwrap();
        }
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: unproj_pred.clone(),
                successor_group_id: unproj_succ.clone(),
                old_group_epoch: EpochId(1),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(200),
            })
            .unwrap();
        let stitched = store
            .stitch_all_pending_reinit_continuity(250, "", &|_, _| false)
            .unwrap();
        assert_eq!(stitched.len(), 1);
        let continuity_count: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM app_group_reinit_continuity",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(continuity_count, 1);

        // 2. When successor already holds a draft, predecessor's superseded draft and its
        //    orphaned `media_files` attachment are cleaned up instead of leaking.
        let g1 = gid(152);
        let g2 = gid(153);
        let g1_hex = hex::encode(g1.as_slice());
        let g2_hex = hex::encode(g2.as_slice());
        let pred_file_id = [0x99u8; 16];
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at)
                 VALUES ('{g1_hex}', '', 100), ('{g2_hex}', '', 200);
                 INSERT INTO media_files(id, file_key, state, category, byte_len, plaintext_digest, created_at, last_used_at)
                 VALUES (x'{}', zeroblob(32), 2, 1, 12, zeroblob(32), 100, 100);
                 INSERT INTO message_drafts(group_id_hex, content, reply_to_message_id_hex, created_at_ms, updated_at_ms)
                 VALUES ('{g1_hex}', 'old superseded draft', NULL, 100, 100),
                        ('{g2_hex}', 'newer successor draft', NULL, 200, 200);
                 INSERT INTO message_draft_attachments(group_id_hex, position, attachment_id, file_name, media_type, plaintext, file_id)
                 VALUES ('{g1_hex}', 0, 'att-stale', 'old.png', 'image/png', x'', x'{}');",
                hex::encode(pred_file_id),
                hex::encode(pred_file_id),
            ))
            .unwrap();
        }
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g1,
                successor_group_id: g2,
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();
        assert_eq!(
            store
                .stitch_all_pending_reinit_continuity(350, "", &|_, _| false)
                .unwrap()
                .len(),
            1
        );
        let conn = store.lock().unwrap();
        let pred_drafts: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM message_drafts WHERE group_id_hex = ?1",
                params![&g1_hex],
                |r| r.get(0),
            )
            .unwrap();
        let media_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM media_files WHERE id = ?1)",
                params![pred_file_id.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        let succ_draft: String = conn
            .query_row(
                "SELECT content FROM message_drafts WHERE group_id_hex = ?1",
                params![&g2_hex],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(pred_drafts, 0);
        assert!(
            !media_exists,
            "orphaned predecessor draft media must be released"
        );
        assert_eq!(succ_draft, "newer successor draft");
    }

    #[test]
    fn stitch_all_pending_recovers_crash_and_rejects_device_groups() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g1 = gid(10);
        let g2 = gid(11);
        let g1_hex = hex::encode(g1.as_slice());
        let g2_hex = hex::encode(g2.as_slice());

        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g1.clone(),
                successor_group_id: g2.clone(),
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(100),
            })
            .unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES ('{g1_hex}', '', 0);
                 INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES ('{g2_hex}', '', 0);"
            ))
            .unwrap();
        }
        let stitched = store
            .stitch_all_pending_reinit_continuity(200, "", &|_, _| false)
            .unwrap();
        assert_eq!(stitched.len(), 1);

        // Device group exclusion
        let dg1 = gid(20);
        let dg2 = gid(21);
        let dg1_hex = hex::encode(dg1.as_slice());
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: dg1.clone(),
                successor_group_id: dg2.clone(),
                old_group_epoch: EpochId(1),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO device_groups(group_id_hex, trust, key_package_ref_hex, recorded_at)
                 VALUES (?1, 'created', 'aa', 0)",
                params![dg1_hex],
            )
            .unwrap();
        assert!(
            store
                .stitch_all_pending_reinit_continuity(400, "", &|_, _| false)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            crate::app::reinit_lineage::resolve_reinit_head_hex_tx(
                &store.lock().unwrap(),
                &dg1_hex
            )
            .unwrap(),
            dg1_hex
        );
        assert!(matches!(
            store.ensure_hidden_reinit_predecessor_for_import(
                &dg1_hex,
                &hex::encode(dg2.as_slice()),
                1,
                0x0021,
                400,
                ("", &|_, _| false),
            ),
            Err(StorageError::Backend(_))
        ));
    }

    #[test]
    fn wipe_on_head_clears_full_chain_and_import_reanchors_read_order_class() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g1 = gid(30);
        let g2 = gid(31);
        let g1_hex = hex::encode(g1.as_slice());
        let g2_hex = hex::encode(g2.as_slice());
        let g2_msg = "cc".repeat(32);

        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES ('{g2_hex}', '', 500);
                 INSERT INTO conversation_read_state(group_id_hex, last_read_message_id_hex, last_read_timeline_at, initialized_at, updated_at, manually_marked_unread, last_read_order_class, last_read_order_primary, last_read_order_phase, last_read_order_at)
                 VALUES ('{g2_hex}', '{g2_msg}', 100, 10, 500, 0, 1, 2, 1, 100);"
            ))
            .unwrap();
        }
        store
            .ensure_hidden_reinit_predecessor_for_import(
                &g1_hex,
                &g2_hex,
                4,
                0x0021,
                600,
                ("", &|_, _| false),
            )
            .unwrap();

        let shifted_class: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT last_read_order_class FROM conversation_read_state WHERE group_id_hex = ?1",
                params![&g2_hex],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(shifted_class, 5);

        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g1.clone(),
                successor_group_id: g2.clone(),
                old_group_epoch: EpochId(4),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();
        let state = store
            .app_storage()
            .account_group_state(&g1_hex)
            .unwrap()
            .unwrap();
        assert!(state.reinitialized);

        store.delete_local_group_data(&g2_hex).unwrap();
        assert!(
            store
                .app_storage()
                .account_group_state(&g1_hex)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .app_storage()
                .account_group_state(&g2_hex)
                .unwrap()
                .is_none()
        );
        let remaining_continuity: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM app_group_reinit_continuity",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining_continuity, 0);
    }

    #[test]
    fn forget_on_head_forgets_and_clears_full_multihop_chain() {
        use crate::base::test_support::sample_group;
        use cgka_traits::storage::GroupStorage as _;

        let store = SqliteAccountStorage::in_memory().unwrap();
        let g1 = gid(40);
        let g2 = gid(41);
        let g3 = gid(42);
        let g1_hex = hex::encode(g1.as_slice());
        let g2_hex = hex::encode(g2.as_slice());
        let g3_hex = hex::encode(g3.as_slice());

        store.put_group(&sample_group(g1.clone(), 1, 1)).unwrap();
        store.put_group(&sample_group(g2.clone(), 2, 1)).unwrap();
        store.put_group(&sample_group(g3.clone(), 3, 1)).unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES
                    ('{g1_hex}', '', 100),
                    ('{g2_hex}', '', 200),
                    ('{g3_hex}', '', 300);
                 INSERT INTO message_drafts(group_id_hex, content, created_at_ms, updated_at_ms)
                    VALUES ('{g1_hex}', 'old draft', 100, 100);"
            ))
            .unwrap();
        }
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g1.clone(),
                successor_group_id: g2.clone(),
                old_group_epoch: EpochId(1),
                new_ciphersuite: 0x0020,
                authenticated_at: Timestamp(200),
            })
            .unwrap();
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g2.clone(),
                successor_group_id: g3.clone(),
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();
        store
            .stitch_all_pending_reinit_continuity(400, "", &|_, _| false)
            .unwrap();

        assert!(store.forget_group_local(&g3, Timestamp(500)).unwrap());
        for (hop, hop_hex) in [(&g1, &g1_hex), (&g2, &g2_hex), (&g3, &g3_hex)] {
            assert!(store.is_group_forgotten(hop).unwrap());
            assert!(matches!(store.get_group(hop), Err(StorageError::NotFound)));
            assert!(
                store
                    .app_storage()
                    .account_group_state(hop_hex)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(store.list_group_reinit_lineage().unwrap().is_empty());
        let remaining_continuity: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM app_group_reinit_continuity",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining_continuity, 0);
    }

    #[test]
    fn stitch_all_pending_orders_multihop_topologically_even_with_equal_timestamps_and_reversed_ids()
     {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g1 = cgka_traits::types::GroupId::new(vec![0xff; 16]);
        let g2 = cgka_traits::types::GroupId::new(vec![0x02; 16]);
        let g3 = cgka_traits::types::GroupId::new(vec![0x01; 16]);
        let g1_hex = hex::encode(g1.as_slice());
        let g2_hex = hex::encode(g2.as_slice());
        let g3_hex = hex::encode(g3.as_slice());
        let file_id = [0x55u8; 16];

        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, archived, pending_confirmation, conversation_created_at, updated_at)
                 VALUES
                    ('{g1_hex}', '', 1, 0, 111, 200),
                    ('{g2_hex}', '', 0, 0, 200, 300),
                    ('{g3_hex}', '', 0, 0, 300, 400);
                 INSERT INTO chat_list_rows(group_id_hex, archived, pending_confirmation, unread_count, updated_at)
                 VALUES
                    ('{g1_hex}', 1, 0, 2, 200),
                    ('{g2_hex}', 0, 0, 0, 300),
                    ('{g3_hex}', 0, 0, 0, 400);
                 INSERT INTO chat_pin_positions(group_id_hex, ordinal) VALUES ('{g1_hex}', 0);
                 INSERT INTO chat_notification_settings(group_id_hex, muted_until_ms, updated_at_ms)
                 VALUES ('{g1_hex}', 88888, 200);
                 INSERT INTO conversation_read_state(group_id_hex, last_read_message_id_hex, last_read_timeline_at, initialized_at, updated_at, manually_marked_unread, last_read_order_class, last_read_order_primary, last_read_order_phase, last_read_order_at)
                 VALUES ('{g1_hex}', '{}', 50, 10, 200, 1, 1, 100, 0, 50);
                 INSERT INTO media_files(id, file_key, state, category, byte_len, plaintext_digest, created_at, last_used_at)
                 VALUES (x'{}', zeroblob(32), 2, 1, 12, zeroblob(32), 200, 200);
                 INSERT INTO message_drafts(group_id_hex, content, reply_to_message_id_hex, created_at_ms, updated_at_ms)
                 VALUES ('{g1_hex}', 'multihop carried draft', NULL, 100, 200);
                 INSERT INTO message_draft_attachments(group_id_hex, position, attachment_id, file_name, media_type, plaintext, file_id)
                 VALUES ('{g1_hex}', 0, 'att-mh', 'mh.png', 'image/png', x'', x'{}');",
                "ab".repeat(32),
                hex::encode(file_id),
                hex::encode(file_id),
            ))
            .unwrap();
        }
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g2.clone(),
                successor_group_id: g3.clone(),
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(1000),
            })
            .unwrap();
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g1.clone(),
                successor_group_id: g2.clone(),
                old_group_epoch: EpochId(1),
                new_ciphersuite: 0x0020,
                authenticated_at: Timestamp(1000),
            })
            .unwrap();

        let stitched = store
            .stitch_all_pending_reinit_continuity(1500, "", &|_, _| false)
            .unwrap();
        assert_eq!(stitched.len(), 2);
        assert_eq!(stitched[0].predecessor_group_id_hex, g1_hex);
        assert_eq!(stitched[0].successor_group_id_hex, g2_hex);
        assert_eq!(stitched[1].predecessor_group_id_hex, g2_hex);
        assert_eq!(stitched[1].successor_group_id_hex, g3_hex);

        let conn = store.lock().unwrap();
        let (g3_archived, g3_created, g3_pin, g3_mute, g3_unread, g3_draft, g3_att_count): (
            i64,
            i64,
            Option<i64>,
            Option<i64>,
            i64,
            Option<String>,
            i64,
        ) = conn
            .query_row(
                "SELECT ag.archived, ag.conversation_created_at,
                        (SELECT ordinal FROM chat_pin_positions WHERE group_id_hex = ag.group_id_hex),
                        (SELECT muted_until_ms FROM chat_notification_settings WHERE group_id_hex = ag.group_id_hex),
                        (SELECT manually_marked_unread FROM conversation_read_state WHERE group_id_hex = ag.group_id_hex),
                        (SELECT content FROM message_drafts WHERE group_id_hex = ag.group_id_hex),
                        (SELECT COUNT(*) FROM message_draft_attachments WHERE group_id_hex = ag.group_id_hex)
                 FROM account_groups ag
                 WHERE ag.group_id_hex = ?1",
                params![&g3_hex],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            (
                g3_archived,
                g3_created,
                g3_pin,
                g3_mute,
                g3_unread,
                g3_draft.as_deref(),
                g3_att_count
            ),
            (
                1,
                111,
                None,
                Some(88888),
                1,
                Some("multihop carried draft"),
                1
            )
        );

        let g2_draft_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM message_drafts WHERE group_id_hex = ?1",
                params![&g2_hex],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(g2_draft_count, 0, "draft must not strand on hidden G2");
        drop(conn);

        // Unarchived 3-hop chain preserves explicit chat_pin_positions through G1 -> G2 -> G3.
        let ug1 = gid(0xfa);
        let ug2 = gid(0x05);
        let ug3 = gid(0x04);
        let ug1_hex = hex::encode(ug1.as_slice());
        let ug2_hex = hex::encode(ug2.as_slice());
        let ug3_hex = hex::encode(ug3.as_slice());
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, archived, pending_confirmation, conversation_created_at, updated_at)
                 VALUES
                    ('{ug1_hex}', '', 0, 0, 120, 210),
                    ('{ug2_hex}', '', 0, 0, 210, 310),
                    ('{ug3_hex}', '', 0, 0, 310, 410);
                 INSERT INTO chat_list_rows(group_id_hex, archived, pending_confirmation, unread_count, updated_at)
                 VALUES
                    ('{ug1_hex}', 0, 0, 0, 210),
                    ('{ug2_hex}', 0, 0, 0, 310),
                    ('{ug3_hex}', 0, 0, 0, 410);
                 INSERT INTO chat_pin_positions(group_id_hex, ordinal) VALUES ('{ug1_hex}', 0);"
            ))
            .unwrap();
        }
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: ug2.clone(),
                successor_group_id: ug3.clone(),
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(1100),
            })
            .unwrap();
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: ug1,
                successor_group_id: ug2,
                old_group_epoch: EpochId(1),
                new_ciphersuite: 0x0020,
                authenticated_at: Timestamp(1100),
            })
            .unwrap();
        let ug_stitched = store
            .stitch_all_pending_reinit_continuity(1600, "", &|_, _| false)
            .unwrap();
        assert_eq!(ug_stitched.len(), 2);
        let ug3_pin: Option<i64> = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT ordinal FROM chat_pin_positions WHERE group_id_hex = ?1",
                params![&ug3_hex],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        assert_eq!(
            ug3_pin,
            Some(0),
            "unarchived 3-hop chain preserves explicit pin"
        );
    }

    #[test]
    fn stitch_without_chat_list_row_and_prefix_wipe_reanchors_head_read_state() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g1 = gid(0x61);
        let g2 = gid(0x62);
        let g1_hex = hex::encode(g1.as_slice());
        let g2_hex = hex::encode(g2.as_slice());
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES ('{g1_hex}', '', 'member', 100), ('{g2_hex}', '', 'member', 200);
                 INSERT INTO chat_list_rows(group_id_hex, updated_at) VALUES ('{g2_hex}', 200);
                 INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex, source_epoch, direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
                 VALUES ('{g1_hex}', 'm-g1', 'src-g1', 1, 'received', 'bob', 'hi', 9, '[]', 10, 10),
                        ('{g2_hex}', 'm-g2', 'src-g2', 1, 'received', 'bob', 'yo', 9, '[]', 20, 20);
                 INSERT INTO conversation_read_state(group_id_hex, last_read_message_id_hex, last_read_timeline_at, initialized_at, updated_at, last_read_order_class, last_read_order_primary, last_read_order_phase, last_read_order_at)
                 VALUES ('{g1_hex}', 'm-g1', 10, 10, 100, 1, 10, 0, 10);"
            ))
            .unwrap();
        }
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g1.clone(),
                successor_group_id: g2.clone(),
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(250),
            })
            .unwrap();
        let stitched = store
            .stitch_all_pending_reinit_continuity(300, "", &|_, _| false)
            .unwrap();
        assert_eq!(stitched.len(), 1);
        // Deleting local data on G1 detaches G1 from continuity and reanchors G2's read order class from stale m-g1.
        store.delete_local_group_data(&g1_hex).unwrap();
        let (msg_id, class): (Option<String>, Option<i64>) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT last_read_message_id_hex, last_read_order_class
                 FROM conversation_read_state WHERE group_id_hex = ?1",
                params![&g2_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(msg_id.as_deref(), Some("m-g1"));
        assert_eq!(class, Some(0));
        let ready: bool = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM chat_list_unread_ready_groups WHERE group_id_hex = ?1)",
                params![&g2_hex],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!ready);
        assert!(
            store
                .stitch_all_pending_reinit_continuity(400, "", &|_, _| false)
                .unwrap()
                .is_empty()
        );
        let continuity_count: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM app_group_reinit_continuity",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(continuity_count, 0);
    }

    #[test]
    fn stitch_all_pending_skips_conflicting_edge_without_blocking_healthy_chain() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let bad_pred = gid(70);
        let bad_succ = gid(71);
        let bad_other = gid(72);
        let good_pred = gid(80);
        let good_succ = gid(81);

        {
            let conn = store.lock().unwrap();
            for group in [&bad_pred, &bad_succ, &bad_other, &good_pred, &good_succ] {
                let ghex = hex::encode(group.as_slice());
                conn.execute(
                    "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES (?1, '', 100)",
                    params![ghex],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO app_group_reinit_continuity (
                    predecessor_group_id_hex, successor_group_id_hex,
                    old_group_epoch, new_ciphersuite, stitched_at
                 ) VALUES (?1, ?2, 1, 32, 100)",
                params![
                    hex::encode(bad_pred.as_slice()),
                    hex::encode(bad_other.as_slice())
                ],
            )
            .unwrap();
        }

        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: bad_pred,
                successor_group_id: bad_succ,
                old_group_epoch: EpochId(1),
                new_ciphersuite: 0x0020,
                authenticated_at: Timestamp(200),
            })
            .unwrap();
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: good_pred.clone(),
                successor_group_id: good_succ.clone(),
                old_group_epoch: EpochId(1),
                new_ciphersuite: 0x0020,
                authenticated_at: Timestamp(201),
            })
            .unwrap();

        let stitched = store
            .stitch_all_pending_reinit_continuity(300, "", &|_, _| false)
            .unwrap();
        assert_eq!(stitched.len(), 1);
        assert_eq!(
            stitched[0].predecessor_group_id_hex,
            hex::encode(good_pred.as_slice())
        );
        assert_eq!(
            stitched[0].successor_group_id_hex,
            hex::encode(good_succ.as_slice())
        );
        // Repeating reconciliation skips the permanently conflicting edge via `edge_needs_stitch_tx`.
        assert!(
            store
                .stitch_all_pending_reinit_continuity(301, "", &|_, _| false)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn repeated_import_admission_does_not_advance_pruned_read_order_class_and_append_preserves_origin_hop()
     {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g0 = gid(90);
        let g1 = gid(91);
        let g2 = gid(92);
        let g3 = gid(93);
        let g0_hex = hex::encode(g0.as_slice());
        let g1_hex = hex::encode(g1.as_slice());
        let g2_hex = hex::encode(g2.as_slice());
        let g3_hex = hex::encode(g3.as_slice());
        let pruned_anchor = "11".repeat(32);

        // 1. Pruned `last_read_message_id_hex` on G2 (`last_read_order_class = 1`).
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES ('{g2_hex}', '', 'member', 500);
                 INSERT INTO conversation_read_state(
                    group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                    initialized_at, updated_at, manually_marked_unread,
                    last_read_order_class, last_read_order_primary, last_read_order_phase, last_read_order_at
                 ) VALUES ('{g2_hex}', '{pruned_anchor}', 100, 10, 500, 0, 1, 2, 1, 100);"
            ))
            .unwrap();
        }
        assert!(
            store
                .ensure_hidden_reinit_predecessor_for_import(
                    &g1_hex,
                    &g2_hex,
                    1,
                    0x0020,
                    600,
                    ("", &|_, _| false)
                )
                .unwrap(),
            "the first admission links G1 to G2"
        );
        let read_class = |head_hex: &str| -> i64 {
            store
                .lock()
                .unwrap()
                .query_row(
                    "SELECT last_read_order_class FROM conversation_read_state WHERE group_id_hex = ?1",
                    params![head_hex],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(read_class(&g2_hex), 5);

        // Repeat admission of G1 -> G2 is idempotent and must NOT advance 5 -> 9 -> 13.
        for stitched_at in [601, 602] {
            assert!(
                !store
                    .ensure_hidden_reinit_predecessor_for_import(
                        &g1_hex,
                        &g2_hex,
                        1,
                        0x0020,
                        stitched_at,
                        ("", &|_, _| false)
                    )
                    .unwrap(),
                "a repeated admission links nothing new"
            );
        }
        assert_eq!(read_class(&g2_hex), 5);

        // Newer message arriving in G2 (`hop 1 -> order_class = 5`, `epoch 3 > 2`) counts as unread.
        store
            .app_storage()
            .record_app_event(&crate::StoredAppEvent {
                group_id_hex: g2_hex.clone(),
                message_id_hex: "22".repeat(32),
                source_message_id_hex: Some("22".repeat(32)),
                source_epoch: Some(3),
                direction: "received".to_owned(),
                sender: "peer".to_owned(),
                plaintext: "new in g2".to_owned(),
                kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                recorded_at: 200,
                received_at: 200,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        store
            .app_storage()
            .refresh_chat_list_row("local", &g2_hex, &|_, _| false)
            .unwrap();
        let row_g2 = store.app_storage().chat_list_row(&g2_hex).unwrap().unwrap();
        assert_eq!(row_g2.unread_count, 1);

        // 2. Appending G2 -> G3 carries G2's pruned marker at hop 1 (`class = 5`),
        //    so a message in G3 (hop 2, order_class >= 8) still counts as unread.
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES (?1, '', 'member', 700)",
                params![&g3_hex],
            )
            .unwrap();
        }
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g2.clone(),
                successor_group_id: g3.clone(),
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(700),
            })
            .unwrap();
        assert_eq!(
            store
                .stitch_all_pending_reinit_continuity(700, "", &|_, _| false)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(read_class(&g3_hex), 5);
        store
            .app_storage()
            .record_app_event(&crate::StoredAppEvent {
                group_id_hex: g3_hex.clone(),
                message_id_hex: "33".repeat(32),
                source_message_id_hex: Some("33".repeat(32)),
                source_epoch: Some(1),
                direction: "received".to_owned(),
                sender: "peer".to_owned(),
                plaintext: "new in g3".to_owned(),
                kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                recorded_at: 250,
                received_at: 250,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        store
            .app_storage()
            .refresh_chat_list_row("local", &g3_hex, &|_, _| false)
            .unwrap();
        let row_g3 = store.app_storage().chat_list_row(&g3_hex).unwrap().unwrap();
        assert_eq!(row_g3.unread_count, 2);

        // 3. Prepending G0 -> G1 shifts the pruned marker (`5 -> 9`), and repeating
        //    admission leaves it at `9`.
        store
            .ensure_hidden_reinit_predecessor_for_import(
                &g0_hex,
                &g1_hex,
                1,
                0x0020,
                800,
                ("", &|_, _| false),
            )
            .unwrap();
        assert_eq!(read_class(&g3_hex), 9);
        store
            .ensure_hidden_reinit_predecessor_for_import(
                &g0_hex,
                &g1_hex,
                1,
                0x0020,
                801,
                ("", &|_, _| false),
            )
            .unwrap();
        assert_eq!(read_class(&g3_hex), 9);
    }

    #[test]
    fn stitch_and_recovery_reproject_preexisting_cross_hop_modifiers_immediately() {
        use cgka_traits::app_event::{
            MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_EDIT, MARMOT_APP_EVENT_KIND_REACTION,
        };

        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();

        let make_event = |group_hex: &str,
                          msg_hex: &str,
                          kind: u64,
                          sender: &str,
                          plaintext: &str,
                          tags: Vec<Vec<String>>,
                          recorded_at: u64,
                          moderation_grant: bool| crate::StoredAppEvent {
            group_id_hex: group_hex.to_owned(),
            message_id_hex: msg_hex.to_owned(),
            source_message_id_hex: Some(format!("src-{msg_hex}")),
            source_epoch: Some(1),
            direction: "received".to_owned(),
            sender: sender.to_owned(),
            plaintext: plaintext.to_owned(),
            kind,
            tags,
            recorded_at,
            received_at: recorded_at,
            origin_commit_id: None,
            moderation_grant,
        };

        // Part A: Ordinary continuity stitch reprojects pre-existing G2 modifiers over G1 targets.
        let g1 = gid(101);
        let g2 = gid(102);
        let g1_hex = hex::encode(g1.as_slice());
        let g2_hex = hex::encode(g2.as_slice());
        let author = "aa".repeat(32);
        let reactor = "bb".repeat(32);
        let moderator = "cc".repeat(32);
        let m_edit = "11".repeat(32);
        let m_react = "22".repeat(32);
        let m_del = "33".repeat(32);
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES ('{g1_hex}', '', 'member', 100), ('{g2_hex}', '', 'member', 200);"
            ))
            .unwrap();
        }
        app.record_app_event(&make_event(
            &g1_hex,
            &m_edit,
            MARMOT_APP_EVENT_KIND_CHAT,
            &author,
            "before edit",
            Vec::new(),
            10,
            false,
        ))
        .unwrap();
        app.record_app_event(&make_event(
            &g1_hex,
            &m_react,
            MARMOT_APP_EVENT_KIND_CHAT,
            &author,
            "react target",
            Vec::new(),
            11,
            false,
        ))
        .unwrap();
        app.record_app_event(&make_event(
            &g1_hex,
            &m_del,
            MARMOT_APP_EVENT_KIND_CHAT,
            &author,
            "delete target",
            Vec::new(),
            12,
            false,
        ))
        .unwrap();

        // Store cross-hop edit, reaction, and moderator removal on G2 BEFORE continuity exists.
        app.record_app_event(&make_event(
            &g2_hex,
            &"e1".repeat(32),
            MARMOT_APP_EVENT_KIND_EDIT,
            &author,
            "after edit",
            vec![vec!["e".into(), m_edit.clone()]],
            20,
            false,
        ))
        .unwrap();
        app.record_app_event(&make_event(
            &g2_hex,
            &"r1".repeat(32),
            MARMOT_APP_EVENT_KIND_REACTION,
            &reactor,
            "🔥",
            vec![vec!["e".into(), m_react.clone()]],
            21,
            false,
        ))
        .unwrap();
        app.record_app_event_with_source(
            &make_event(
                &g2_hex,
                &"d1".repeat(32),
                4891,
                &moderator,
                r#"{"v":1,"action":"remove"}"#,
                vec![vec!["e".into(), m_del.clone()]],
                22,
                true,
            ),
            None,
            Some(cgka_traits::app_event::AppMessageAuthority {
                source_context: [42; 32],
                moderation_grant: true,
            }),
        )
        .unwrap();

        assert_eq!(
            app.timeline_message(&g1_hex, &m_edit)
                .unwrap()
                .unwrap()
                .plaintext,
            "before edit"
        );
        assert!(
            app.timeline_message(&g1_hex, &m_react)
                .unwrap()
                .unwrap()
                .reactions
                .by_emoji
                .is_empty()
        );
        assert!(
            !app.timeline_message(&g1_hex, &m_del)
                .unwrap()
                .unwrap()
                .deleted
        );

        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g1,
                successor_group_id: g2,
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();
        assert_eq!(
            store
                .stitch_all_pending_reinit_continuity(300, "", &|_, _| false)
                .unwrap()
                .len(),
            1
        );

        // First read after stitch must reflect all cross-hop modifiers immediately without another event write.
        let edited_row = app.timeline_message(&g2_hex, &m_edit).unwrap().unwrap();
        assert_eq!(edited_row.plaintext, "after edit");
        assert!(edited_row.edit.is_some());
        let reacted_row = app.timeline_message(&g2_hex, &m_react).unwrap().unwrap();
        assert!(reacted_row.reactions.by_emoji.contains_key("🔥"));
        let deleted_row = app.timeline_message(&g2_hex, &m_del).unwrap().unwrap();
        assert!(deleted_row.deleted);

        // Part B: Recovery continuity admission (`ensure_hidden_reinit_predecessor_for_import`)
        // also reprojects pre-existing modifiers and refreshes any existing head chat_list_rows row immediately.
        let g3 = gid(103);
        let g4 = gid(104);
        let g3_hex = hex::encode(g3.as_slice());
        let g4_hex = hex::encode(g4.as_slice());
        let m3 = "44".repeat(32);
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES ('{g3_hex}', '', 'member', 100), ('{g4_hex}', '', 'member', 200);
                 INSERT INTO chat_list_rows(group_id_hex, updated_at)
                 VALUES ('{g4_hex}', 200);"
            ))
            .unwrap();
        }
        app.record_app_event(&make_event(
            &g3_hex,
            &m3,
            MARMOT_APP_EVENT_KIND_CHAT,
            &author,
            "recovery before edit",
            Vec::new(),
            10,
            false,
        ))
        .unwrap();
        app.record_app_event(&make_event(
            &g4_hex,
            &"e3".repeat(32),
            MARMOT_APP_EVENT_KIND_EDIT,
            &author,
            "recovery after edit",
            vec![vec!["e".into(), m3.clone()]],
            20,
            false,
        ))
        .unwrap();
        app.record_app_event(&make_event(
            &g4_hex,
            &"r3".repeat(32),
            MARMOT_APP_EVENT_KIND_REACTION,
            &reactor,
            "✅",
            vec![vec!["e".into(), m3.clone()]],
            21,
            false,
        ))
        .unwrap();
        assert!(
            app.chat_list_row(&g4_hex)
                .unwrap()
                .unwrap()
                .last_message
                .is_none()
        );

        store
            .ensure_hidden_reinit_predecessor_for_import(
                &g3_hex,
                &g4_hex,
                1,
                0x0020,
                400,
                ("", &|_, _| false),
            )
            .unwrap();
        let rec_row = app.timeline_message(&g4_hex, &m3).unwrap().unwrap();
        assert_eq!(rec_row.plaintext, "recovery after edit");
        assert!(rec_row.edit.is_some());
        assert!(rec_row.reactions.by_emoji.contains_key("✅"));
        assert_eq!(
            app.chat_list_row(&g4_hex)
                .unwrap()
                .unwrap()
                .last_message
                .expect("chat list preview refreshed on stitch")
                .plaintext,
            "recovery after edit"
        );
    }

    #[test]
    fn a_checkpoint_with_every_lineage_edge_stitched_reads_no_edge_by_edge() {
        // mdk#4181: every sync checkpoint runs the stitch pass. Once every
        // edge is stitched the pass finds nothing to do in one query, rather
        // than re-validating each edge with several lookups.
        // 64 stitched chats: one candidate query costs about 2,000 VM steps;
        // validating each edge on its own cost about 7,200.
        use crate::base::query_work_test_support::{QUERY_MEASUREMENT, measured};
        let _measurement = QUERY_MEASUREMENT.lock().unwrap();
        let store = SqliteAccountStorage::in_memory().unwrap();
        for chat in 0..64u8 {
            store.stitch_reinit_chat_for_test(
                &hex::encode([chat; 16]),
                &hex::encode([chat.wrapping_add(128); 16]),
            );
        }
        let stitched = measured(&store, "steady-state stitch pass", 3_000, || {
            store
                .stitch_all_pending_reinit_continuity(30, "", &|_, _| false)
                .unwrap()
        });
        assert!(stitched.is_empty());
    }

    #[test]
    fn stitch_without_cross_hop_references_skips_predecessor_timeline_rebuild() {
        // mdk#4517: when predecessor and successor have independent messages
        // with no cross-split references, stitching must not DELETE + re-insert
        // the predecessor's message_timeline rows, while a cross-split report
        // still triggers full reprojection.
        use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_REPORT};

        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let make_event = |group_hex: &str,
                          msg_hex: &str,
                          kind: u64,
                          sender: &str,
                          plaintext: &str,
                          tags: Vec<Vec<String>>,
                          recorded_at: u64,
                          moderation_grant: bool| crate::StoredAppEvent {
            group_id_hex: group_hex.to_owned(),
            message_id_hex: msg_hex.to_owned(),
            source_message_id_hex: Some(format!("src-{msg_hex}")),
            source_epoch: Some(1),
            direction: "received".to_owned(),
            sender: sender.to_owned(),
            plaintext: plaintext.to_owned(),
            kind,
            tags,
            recorded_at,
            received_at: recorded_at,
            origin_commit_id: None,
            moderation_grant,
        };
        let g1 = gid(201);
        let g2 = gid(202);
        let g1_hex = hex::encode(g1.as_slice());
        let g2_hex = hex::encode(g2.as_slice());
        let author = "aa".repeat(32);
        let m1 = "a1".repeat(32);
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES ('{g1_hex}', '', 'member', 100), ('{g2_hex}', '', 'member', 200);"
            ))
            .unwrap();
        }
        app.initialize_chat_read_state("local", &g1_hex, &|_, _| false)
            .unwrap();
        app.record_app_event(&make_event(
            &g1_hex,
            &m1,
            MARMOT_APP_EVENT_KIND_CHAT,
            &author,
            "predecessor message",
            Vec::new(),
            10,
            false,
        ))
        .unwrap();
        // Pre-materialize an empty chat_list_rows row for g2 (having only an
        // unrelated reaction with no local target) so stitching g1 -> g2 must
        // refresh g2's preview from g1 even while skipping g1's timeline rebuild.
        let g2_react = "a9".repeat(32);
        app.record_app_event(&make_event(
            &g2_hex,
            &g2_react,
            cgka_traits::app_event::MARMOT_APP_EVENT_KIND_REACTION,
            &author,
            "👍",
            vec![vec!["e".into(), "ff".repeat(32)]],
            15,
            false,
        ))
        .unwrap();
        let initial_g2_row = app
            .refresh_chat_list_row(&author, &g2_hex, &|_, _| false)
            .unwrap()
            .expect("g2 chat list row materialized before stitch");
        assert!(
            initial_g2_row.last_message.is_none(),
            "g2 starts with an empty preview before stitching"
        );

        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "CREATE TEMP TRIGGER forbid_pred_timeline_delete
                 BEFORE DELETE ON message_timeline
                 WHEN OLD.group_id_hex = '{g1_hex}'
                 BEGIN
                     SELECT RAISE(ABORT, 'predecessor timeline must not be rebuilt without cross-split references');
                 END;"
            ))
            .unwrap();
        }
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g1,
                successor_group_id: g2,
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();
        assert_eq!(
            store
                .stitch_all_pending_reinit_continuity(300, "", &|_, _| false)
                .unwrap()
                .len(),
            1
        );
        // Stitching refreshes the merged preview and unread membership together
        // right inside the stitch transaction, so even before any explicit app
        // refresh the head row shows `m1` WITH `unread_count == 1` (never 0).
        let row_after_stitch = app
            .chat_list_row(&g2_hex)
            .unwrap()
            .expect("head chat list row remains present after stitch");
        assert_eq!(
            row_after_stitch
                .last_message
                .as_ref()
                .expect("stitched head preview populated immediately")
                .message_id_hex,
            m1
        );
        assert_eq!(
            row_after_stitch.unread_count, 1,
            "stitched head row must carry the predecessor's unread count immediately after stitch"
        );
        let refreshed = app
            .refresh_chat_list_row("local", &g2_hex, &|_, _| false)
            .unwrap()
            .expect("post-stitch head refresh");
        assert_eq!(
            refreshed
                .last_message
                .expect("predecessor chat message populates head preview after refresh")
                .message_id_hex,
            m1
        );
        assert_eq!(refreshed.unread_count, 1);
        assert_eq!(
            app.timeline_message(&g2_hex, &m1)
                .unwrap()
                .expect("predecessor message remains readable via head")
                .plaintext,
            "predecessor message"
        );

        // Cross-split report on successor targeting predecessor message MUST still reproject.
        let g3 = gid(203);
        let g4 = gid(204);
        let g3_hex = hex::encode(g3.as_slice());
        let g4_hex = hex::encode(g4.as_slice());
        let m3 = "a3".repeat(32);
        let reporter = "bb".repeat(32);
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES ('{g3_hex}', '', 'member', 100), ('{g4_hex}', '', 'member', 200);"
            ))
            .unwrap();
        }
        app.record_app_event(&make_event(
            &g3_hex,
            &m3,
            MARMOT_APP_EVENT_KIND_CHAT,
            &author,
            "reported predecessor message",
            Vec::new(),
            10,
            false,
        ))
        .unwrap();
        // Use a report whose `p` tag does NOT match `m3`'s sender: before the
        // stitch, `g4` cannot see `m3` so `refresh_in_chain` skips author
        // verification and inserts a `content_reports` row on `g4`. Only a real
        // reprojection during stitch re-checks `m3`'s author across `[g3, g4]`
        // and drops the mismatched report row.
        let wrong_author = "33".repeat(32);
        app.record_app_event(&make_event(
            &g4_hex,
            &"r9".repeat(32),
            MARMOT_APP_EVENT_KIND_REPORT,
            &reporter,
            "spam",
            vec![
                vec!["e".into(), m3.clone(), "spam".into()],
                vec!["p".into(), wrong_author],
            ],
            20,
            false,
        ))
        .unwrap();
        assert_eq!(
            app.content_reports(&g4_hex, None, None, 10)
                .unwrap()
                .reports
                .len(),
            1,
            "pre-stitch report on g4 must be stored before m3 is reachable"
        );
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g3,
                successor_group_id: g4,
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();
        assert_eq!(
            store
                .stitch_all_pending_reinit_continuity(300, "", &|_, _| false)
                .unwrap()
                .len(),
            1
        );
        assert!(
            app.content_reports(&g4_hex, None, None, 10)
                .unwrap()
                .reports
                .is_empty(),
            "cross-split report must trigger reprojection during stitch and drop mismatched-author report"
        );
        assert!(
            !app.timeline_message(&g4_hex, &m3)
                .unwrap()
                .unwrap()
                .has_reports
        );

        // Retention-emptied predecessor (0 app_events, 1 agent_item_expired_targets
        // tombstone) stitched to a successor holding a valid agent-item edit MUST
        // still reproject and suppress the held item.
        let g5 = gid(205);
        let g6 = gid(206);
        let g5_hex = hex::encode(g5.as_slice());
        let g6_hex = hex::encode(g6.as_slice());
        let expired_agent_item = "e5".repeat(32);
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES ('{g5_hex}', '', 'member', 100), ('{g6_hex}', '', 'member', 200);
                 INSERT INTO agent_item_expired_targets(group_id_hex, message_id_hex)
                 VALUES ('{g5_hex}', '{expired_agent_item}');"
            ))
            .unwrap();
        }
        app.record_app_event(&make_event(
            &g6_hex,
            &"ed".repeat(32),
            cgka_traits::app_event::MARMOT_APP_EVENT_KIND_EDIT,
            &author,
            "held item body",
            vec![
                vec!["e".into(), expired_agent_item.clone()],
                vec!["v".into(), "2".into()],
                vec!["state".into(), "done".into()],
                vec!["title".into(), "Plan".into()],
                vec!["harness".into(), "test".into()],
                vec!["item_id".into(), "item-1".into()],
                vec!["seq".into(), "1".into()],
                vec!["fields".into(), r#"{"type":"plan"}"#.into()],
            ],
            25,
            false,
        ))
        .unwrap();
        assert!(
            app.timeline_message(&g6_hex, &expired_agent_item)
                .unwrap()
                .is_some(),
            "before stitching, successor edit creates a visible held agent item"
        );
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g5,
                successor_group_id: g6,
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();
        assert_eq!(
            store
                .stitch_all_pending_reinit_continuity(300, "", &|_, _| false)
                .unwrap()
                .len(),
            1
        );
        assert!(
            app.timeline_message(&g6_hex, &expired_agent_item)
                .unwrap()
                .is_none(),
            "expired agent-item tombstone on event-empty predecessor must suppress successor held item"
        );
    }

    #[test]
    fn chain_split_needs_reprojection_stays_bounded_on_skewed_histories() {
        // mdk#4517: exponentially bounded probes must select the smaller side
        // in O(min(|left|, |right|)) — never scanning a 10,000-row larger side —
        // across all three shapes:
        // 1. Both sides saturate 65 events (65 vs 10,000 + populated auxiliary tables).
        // 2. Event-empty side with 1 tombstone vs 10,000 events, and 10,000 tombstones vs 1 event.
        // 3. 1 surviving event + 10,000 tombstones vs 2 surviving events.
        use crate::base::query_work_test_support::{QUERY_MEASUREMENT, measured};
        let _measurement = QUERY_MEASUREMENT.lock().unwrap();

        let store = SqliteAccountStorage::in_memory().unwrap();
        let small_hex = hex::encode(gid(210).as_slice());
        let large_hex = hex::encode(gid(211).as_slice());
        let empty_one_exp_hex = hex::encode(gid(212).as_slice());
        let empty_many_exp_hex = hex::encode(gid(213).as_slice());
        let one_event_hex = hex::encode(gid(214).as_slice());
        let one_event_many_exp_hex = hex::encode(gid(215).as_slice());
        let two_events_hex = hex::encode(gid(216).as_slice());
        let many_mod_edges_hex = hex::encode(gid(217).as_slice());
        let plain_66_hex = hex::encode(gid(218).as_slice());
        {
            let conn = store.lock().unwrap();
            conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
            for g in [
                &small_hex,
                &large_hex,
                &empty_one_exp_hex,
                &empty_many_exp_hex,
                &one_event_hex,
                &one_event_many_exp_hex,
                &two_events_hex,
                &many_mod_edges_hex,
                &plain_66_hex,
            ] {
                conn.execute(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES (?1, '', 'member', 100)",
                    params![g],
                )
                .unwrap();
            }
            for i in 0..65u32 {
                conn.execute(
                    "INSERT INTO app_events(
                        group_id_hex, message_id_hex, direction, sender, plaintext,
                        kind, tags_json, recorded_at, received_at
                     ) VALUES (?1, ?2, 'received', 'aa', 'hi', 9, '[]', 10, 10)",
                    params![&small_hex, format!("small-msg-{i:04}")],
                )
                .unwrap();
            }
            for i in 0..10_000u32 {
                let msg_id = format!("large-msg-{i:05}");
                conn.execute(
                    "INSERT INTO app_events(
                        group_id_hex, message_id_hex, direction, sender, plaintext,
                        kind, tags_json, recorded_at, received_at
                     ) VALUES (?1, ?2, 'received', 'aa', 'hi', 9, '[]', 10, 10)",
                    params![&large_hex, &msg_id],
                )
                .unwrap();
                if i < 500 {
                    conn.execute(
                        "INSERT INTO agent_item_expired_targets(group_id_hex, message_id_hex)
                         VALUES (?1, ?2)",
                        params![&large_hex, format!("large-exp-{i:04}")],
                    )
                    .unwrap();
                    conn.execute(
                        "INSERT INTO content_removal_validation(
                            group_id_hex, message_id_hex, state, target_message_id_hex
                         ) VALUES (?1, ?2, 2, ?3)",
                        params![&large_hex, &msg_id, format!("large-rem-{i:04}")],
                    )
                    .unwrap();
                }
                conn.execute(
                    "INSERT INTO agent_item_expired_targets(group_id_hex, message_id_hex)
                     VALUES (?1, ?2)",
                    params![&empty_many_exp_hex, format!("em-exp-{i:05}")],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO agent_item_expired_targets(group_id_hex, message_id_hex)
                     VALUES (?1, ?2)",
                    params![&one_event_many_exp_hex, format!("oem-exp-{i:05}")],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO agent_item_expired_targets(group_id_hex, message_id_hex)
                 VALUES (?1, 'single-exp-0001')",
                params![&empty_one_exp_hex],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO app_events(
                    group_id_hex, message_id_hex, direction, sender, plaintext,
                    kind, tags_json, recorded_at, received_at
                 ) VALUES (?1, 'single-ev-0001', 'received', 'aa', 'hi', 9, '[]', 10, 10)",
                params![&one_event_hex],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO app_events(
                    group_id_hex, message_id_hex, direction, sender, plaintext,
                    kind, tags_json, recorded_at, received_at
                 ) VALUES (?1, 'oem-ev-0001', 'received', 'aa', 'hi', 9, '[]', 10, 10)",
                params![&one_event_many_exp_hex],
            )
            .unwrap();
            for i in 0..2u32 {
                conn.execute(
                    "INSERT INTO app_events(
                        group_id_hex, message_id_hex, direction, sender, plaintext,
                        kind, tags_json, recorded_at, received_at
                     ) VALUES (?1, ?2, 'received', 'aa', 'hi', 9, '[]', 10, 10)",
                    params![&two_events_hex, format!("two-ev-{i:04}")],
                )
                .unwrap();
            }
            // Multi-target deletion fixture: 65 events emitting 64 modifier
            // edges each (4,160 edges) vs 66 ordinary events with 0 edges.
            for i in 0..65u32 {
                let del_id = format!("mmod-del-{i:04}");
                conn.execute(
                    "INSERT INTO app_events(
                        group_id_hex, message_id_hex, direction, sender, plaintext,
                        kind, tags_json, recorded_at, received_at
                     ) VALUES (?1, ?2, 'received', 'aa', '', 5, '[]', 10, 10)",
                    params![&many_mod_edges_hex, &del_id],
                )
                .unwrap();
                for t in 0..64u32 {
                    conn.execute(
                        "INSERT INTO message_modifier_edges(
                            group_id_hex, modifier_message_id_hex, target_message_id_hex,
                            kind, sender, recorded_at
                         ) VALUES (?1, ?2, ?3, 5, 'aa', 10)",
                        params![
                            &many_mod_edges_hex,
                            &del_id,
                            format!("mmod-tgt-{i:04}-{t:02}")
                        ],
                    )
                    .unwrap();
                }
            }
            for i in 0..66u32 {
                conn.execute(
                    "INSERT INTO app_events(
                        group_id_hex, message_id_hex, direction, sender, plaintext,
                        kind, tags_json, recorded_at, received_at
                     ) VALUES (?1, ?2, 'received', 'aa', 'hi', 9, '[]', 10, 10)",
                    params![&plain_66_hex, format!("plain66-ev-{i:04}")],
                )
                .unwrap();
            }
            conn.execute_batch("COMMIT;").unwrap();
        }

        let small_side = vec![small_hex];
        let large_side = vec![large_hex];
        let empty_one_exp = vec![empty_one_exp_hex];
        let empty_many_exp = vec![empty_many_exp_hex];
        let one_event = vec![one_event_hex];
        let one_event_many_exp = vec![one_event_many_exp_hex];
        let two_events = vec![two_events_hex];
        let many_mod_edges = vec![many_mod_edges_hex];
        let plain_66 = vec![plain_66_hex];
        for (label, left, right, budget) in [
            (
                "65 vs 10,000 events (small-left)",
                &small_side,
                &large_side,
                12_000,
            ),
            (
                "10,000 vs 65 events (small-right)",
                &large_side,
                &small_side,
                12_000,
            ),
            (
                "1 tombstone (empty events) vs 10,000 events",
                &empty_one_exp,
                &large_side,
                2_500,
            ),
            (
                "10,000 tombstones (empty events) vs 1 event",
                &empty_many_exp,
                &one_event,
                2_500,
            ),
            (
                "1 event + 10,000 tombstones vs 2 events",
                &one_event_many_exp,
                &two_events,
                3_500,
            ),
            (
                "65 events / 4,160 modifier edges vs 66 ordinary events",
                &many_mod_edges,
                &plain_66,
                12_000,
            ),
            (
                "66 ordinary events vs 65 events / 4,160 modifier edges",
                &plain_66,
                &many_mod_edges,
                12_000,
            ),
        ] {
            let needs = measured(&store, label, budget, || {
                let conn = store.lock().unwrap();
                super::chain_split_needs_reprojection_tx(&conn, left, right).unwrap()
            });
            assert!(!needs, "{label} has no cross-split references");
        }
    }

    #[test]
    fn stitch_skip_matches_forced_full_rebuild_oracle_across_all_relations() {
        use cgka_traits::app_event::{
            MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_EDIT, MARMOT_APP_EVENT_KIND_REPORT,
        };
        use cgka_traits::group::GroupReInitLineageEdge;

        #[derive(Debug, PartialEq, Eq)]
        struct ChainSnapshot {
            timeline: Vec<String>,
            reports: Vec<String>,
            attachments: Vec<String>,
            modifier_edges: Vec<String>,
            unread_messages: Vec<String>,
            head_chat_list_row: Vec<String>,
        }
        let snapshot_chain = |conn: &rusqlite::Connection, chain: &[String]| -> ChainSnapshot {
            let placeholders = crate::in_placeholders(chain.len());
            let head_hex = chain.last().expect("non-empty chain");
            let timeline: Vec<String> = conn
                .prepare(&format!(
                    "SELECT group_id_hex || '|' || message_id_hex || '|' || COALESCE(source_message_id_hex, '') || '|' ||
                            direction || '|' || sender || '|' || plaintext || '|' || kind || '|' || tags_json || '|' ||
                            timeline_at || '|' || received_at || '|' || COALESCE(reply_to_message_id_hex, '') || '|' ||
                            COALESCE(media_json, '') || '|' || reactions_json || '|' || deleted || '|' ||
                            COALESCE(deleted_by_message_id_hex, '') || '|' || COALESCE(invalidation_status, '') || '|' ||
                            COALESCE(source_epoch, -1) || '|' || COALESCE(edit_json, '') || '|' || deletion_source || '|' ||
                            recipient_confirmed || '|' || timeline_order_seq
                     FROM message_timeline
                     WHERE group_id_hex IN ({placeholders})
                     ORDER BY group_id_hex, message_id_hex"
                ))
                .unwrap()
                .query_map(
                    rusqlite::params_from_iter(chain.iter().map(String::as_str)),
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let reports: Vec<String> = conn
                .prepare(&format!(
                    "SELECT group_id_hex || '|' || report_id_hex || '|' || message_id_hex || '|' ||
                            message_author || '|' || reporter || '|' || reason || '|' || reported_at
                     FROM content_reports
                     WHERE group_id_hex IN ({placeholders})
                     ORDER BY group_id_hex, report_id_hex, message_id_hex"
                ))
                .unwrap()
                .query_map(
                    rusqlite::params_from_iter(chain.iter().map(String::as_str)),
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let attachments: Vec<String> = conn
                .prepare(&format!(
                    "SELECT group_id_hex || '|' || message_id_hex || '|' || attachment_index || '|' ||
                            source_message_id_hex || '|' || COALESCE(source_epoch, -1) || '|' ||
                            sender || '|' || timeline_at || '|' || received_at || '|' ||
                            order_class || '|' || order_primary || '|' || order_phase || '|' ||
                            order_at || '|' || slot_json || '|' || visible || '|' ||
                            COALESCE(retention_expires_at, -1)
                     FROM attachment_history
                     WHERE group_id_hex IN ({placeholders})
                     ORDER BY group_id_hex, message_id_hex, attachment_index"
                ))
                .unwrap()
                .query_map(
                    rusqlite::params_from_iter(chain.iter().map(String::as_str)),
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let modifier_edges: Vec<String> = conn
                .prepare(&format!(
                    "SELECT group_id_hex || '|' || target_message_id_hex || '|' ||
                            modifier_message_id_hex || '|' || kind || '|' || sender || '|' || recorded_at
                     FROM message_modifier_edges
                     WHERE group_id_hex IN ({placeholders})
                     ORDER BY group_id_hex, target_message_id_hex, modifier_message_id_hex"
                ))
                .unwrap()
                .query_map(
                    rusqlite::params_from_iter(chain.iter().map(String::as_str)),
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let unread_messages: Vec<String> = conn
                .prepare(&format!(
                    "SELECT group_id_hex || '|' || message_id_hex || '|' || mentions_local || '|' ||
                            timeline_order_class || '|' || timeline_order_primary || '|' ||
                            timeline_order_phase || '|' || timeline_order_at
                     FROM chat_list_unread_messages
                     WHERE group_id_hex IN ({placeholders})
                     ORDER BY group_id_hex, message_id_hex"
                ))
                .unwrap()
                .query_map(
                    rusqlite::params_from_iter(chain.iter().map(String::as_str)),
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let head_chat_list_row: Vec<String> = conn
                .prepare(
                    "SELECT group_id_hex || '|' || archived || '|' || pending_confirmation || '|' ||
                            self_membership || '|' || list_scope || '|' || list_unread || '|' ||
                            unread_count || '|' || unread_mention_count || '|' ||
                            COALESCE(first_unread_message_id_hex, '') || '|' ||
                            COALESCE(last_message_id_hex, '') || '|' ||
                            COALESCE(last_message_sender, '') || '|' ||
                            COALESCE(last_message_preview, '') || '|' ||
                            COALESCE(last_message_kind, -1) || '|' ||
                            COALESCE(last_message_timeline_at, -1) || '|' ||
                            last_message_deleted || '|' ||
                            last_message_deletion_source || '|' ||
                            last_message_delivery_state
                     FROM chat_list_rows
                     WHERE group_id_hex = ?1",
                )
                .unwrap()
                .query_map(params![head_hex], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            ChainSnapshot {
                timeline,
                reports,
                attachments,
                modifier_edges,
                unread_messages,
                head_chat_list_row,
            }
        };

        let local = "00".repeat(32);
        let author = "11".repeat(32);
        let reporter = "22".repeat(32);
        let make_event = |group_hex: &str,
                          msg_hex: &str,
                          kind: u64,
                          sender: &str,
                          plaintext: &str,
                          tags: Vec<Vec<String>>,
                          ts: u64| {
            crate::StoredAppEvent {
                group_id_hex: group_hex.to_owned(),
                message_id_hex: msg_hex.to_owned(),
                source_message_id_hex: Some(format!("{group_hex}-{msg_hex}")),
                direction: "received".to_owned(),
                sender: sender.to_owned(),
                plaintext: plaintext.to_owned(),
                kind,
                tags,
                recorded_at: ts,
                received_at: ts,
                source_epoch: None,
                origin_commit_id: None,
                moderation_grant: false,
            }
        };

        let assert_oracle =
            |label: &str,
             setup: &dyn Fn(&SqliteAccountStorage, &str, &str),
             after_stitch_check: &dyn Fn(&SqliteAccountStorage, &str, &str)| {
                let store = SqliteAccountStorage::in_memory().unwrap();
                let app = store.app_storage();
                let pred = gid(210);
                let succ = gid(211);
                let pred_hex = hex::encode(pred.as_slice());
                let succ_hex = hex::encode(succ.as_slice());
                {
                    let conn = store.lock().unwrap();
                    conn.execute_batch(&format!(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES ('{pred_hex}', '', 'member', 100), ('{succ_hex}', '', 'member', 200);"
                ))
                    .unwrap();
                }
                app.initialize_chat_read_state(&local, &pred_hex, &|_, _| false)
                    .unwrap();
                app.initialize_chat_read_state(&local, &succ_hex, &|_, _| false)
                    .unwrap();
                setup(&store, &pred_hex, &succ_hex);
                app.refresh_chat_list_row(&local, &pred_hex, &|_, _| false)
                    .unwrap();
                app.refresh_chat_list_row(&local, &succ_hex, &|_, _| false)
                    .unwrap();
                store
                    .record_group_reinit_lineage(&GroupReInitLineageEdge {
                        predecessor_group_id: pred,
                        successor_group_id: succ,
                        old_group_epoch: EpochId(2),
                        new_ciphersuite: 0x0021,
                        authenticated_at: Timestamp(300),
                    })
                    .unwrap();
                assert_eq!(
                    store
                        .stitch_all_pending_reinit_continuity(300, &local, &|_, _| false)
                        .unwrap()
                        .len(),
                    1,
                    "{label}: stitch must succeed"
                );
                after_stitch_check(&store, &pred_hex, &succ_hex);
                let chain = vec![pred_hex, succ_hex.clone()];
                let after_stitch = {
                    let conn = store.lock().unwrap();
                    snapshot_chain(&conn, &chain)
                };
                {
                    let conn = store.lock().unwrap();
                    crate::app::timeline::rebuild_message_timeline_preserving_recovered_tags_tx(
                        &conn, &succ_hex,
                    )
                    .unwrap();
                }
                app.refresh_chat_list_row(&local, &succ_hex, &|_, _| false)
                    .unwrap();
                let after_forced_rebuild = {
                    let conn = store.lock().unwrap();
                    snapshot_chain(&conn, &chain)
                };
                assert_eq!(
                    after_stitch, after_forced_rebuild,
                    "{label}: stitch state must exactly match forced full rebuild across all derived relations"
                );
            };

        // 1. Disjoint split (chat + attachment on pred, distinct chat on succ).
        assert_oracle(
            "disjoint hops",
            &|store, pred_hex, succ_hex| {
                let app = store.app_storage();
                app.record_app_event(&make_event(
                    pred_hex,
                    &"10".repeat(32),
                    MARMOT_APP_EVENT_KIND_CHAT,
                    &author,
                    "pred message",
                    vec![vec![
                        "imeta".into(),
                        "url https://blossom.example/abc".into(),
                        "m image/png".into(),
                        format!("x {}", "aa".repeat(32)),
                        format!("n {}", "bb".repeat(12)),
                        "filename photo.png".into(),
                        "v mip04-v2".into(),
                    ]],
                    10,
                ))
                .unwrap();
                app.record_app_event(&make_event(
                    succ_hex,
                    &"11".repeat(32),
                    MARMOT_APP_EVENT_KIND_CHAT,
                    &author,
                    "succ message",
                    Vec::new(),
                    20,
                ))
                .unwrap();
            },
            &|_, _, _| {},
        );

        // 2. Duplicate message ID across split.
        assert_oracle(
            "duplicate message id",
            &|store, pred_hex, succ_hex| {
                let app = store.app_storage();
                let dup = "20".repeat(32);
                app.record_app_event(&make_event(
                    pred_hex,
                    &dup,
                    MARMOT_APP_EVENT_KIND_CHAT,
                    &author,
                    "pred copy",
                    Vec::new(),
                    10,
                ))
                .unwrap();
                app.record_app_event(&make_event(
                    succ_hex,
                    &dup,
                    MARMOT_APP_EVENT_KIND_CHAT,
                    &author,
                    "succ copy",
                    Vec::new(),
                    20,
                ))
                .unwrap();
            },
            &|_, _, _| {},
        );

        // 3. Cross-split modifier edge (edit + mismatched report).
        assert_oracle(
            "cross-split modifier edge",
            &|store, pred_hex, succ_hex| {
                let app = store.app_storage();
                let target = "30".repeat(32);
                app.record_app_event(&make_event(
                    pred_hex,
                    &target,
                    MARMOT_APP_EVENT_KIND_CHAT,
                    &author,
                    "original",
                    Vec::new(),
                    10,
                ))
                .unwrap();
                app.record_app_event(&make_event(
                    succ_hex,
                    &"31".repeat(32),
                    MARMOT_APP_EVENT_KIND_EDIT,
                    &author,
                    "edited across split",
                    vec![vec!["e".into(), target.clone()]],
                    20,
                ))
                .unwrap();
                app.record_app_event(&make_event(
                    succ_hex,
                    &"32".repeat(32),
                    MARMOT_APP_EVENT_KIND_REPORT,
                    &reporter,
                    "mismatched report",
                    vec![
                        vec!["e".into(), target, "spam".into()],
                        vec!["p".into(), "99".repeat(32)],
                    ],
                    21,
                ))
                .unwrap();
            },
            &|_, _, _| {},
        );

        // 4. Cross-split expired agent-item tombstone (full valid AgentItem tags so
        //    the successor edit creates a real held item before stitch and disappears
        //    once stitching merges the predecessor's `agent_item_expired_targets`).
        let expired_agent = "40".repeat(32);
        assert_oracle(
            "cross-split expired agent item",
            &|store, pred_hex, succ_hex| {
                let app = store.app_storage();
                store
                    .lock()
                    .unwrap()
                    .execute(
                        "INSERT INTO agent_item_expired_targets(group_id_hex, message_id_hex)
                         VALUES (?1, ?2)",
                        params![pred_hex, &expired_agent],
                    )
                    .unwrap();
                app.record_app_event(&make_event(
                    succ_hex,
                    &"41".repeat(32),
                    MARMOT_APP_EVENT_KIND_EDIT,
                    &author,
                    "held agent item",
                    vec![
                        vec!["e".into(), expired_agent.clone()],
                        vec!["v".into(), "2".into()],
                        vec!["state".into(), "done".into()],
                        vec!["title".into(), "Plan".into()],
                        vec!["harness".into(), "test".into()],
                        vec!["item_id".into(), "item-1".into()],
                        vec!["seq".into(), "1".into()],
                        vec!["fields".into(), r#"{"type":"plan"}"#.into()],
                    ],
                    20,
                ))
                .unwrap();
                assert!(
                    app.timeline_message(succ_hex, &expired_agent)
                        .unwrap()
                        .is_some(),
                    "precondition: successor edit must create a visible held agent item before stitch"
                );
            },
            &|store, _pred_hex, succ_hex| {
                assert!(
                    store
                        .app_storage()
                        .timeline_message(succ_hex, &expired_agent)
                        .unwrap()
                        .is_none(),
                    "postcondition: stitch must drop the expired held agent item"
                );
            },
        );

        // 5. Cross-split validated moderation removal (`MARMOT_APP_EVENT_KIND_REMOVE`
        //    with no `e` tag so no `message_modifier_edges` row exists — only
        //    `content_removal_validation` state = 2 links it to the predecessor target).
        let validated_removed = "50".repeat(32);
        assert_oracle(
            "cross-split validated moderation removal",
            &|store, pred_hex, succ_hex| {
                let app = store.app_storage();
                let removal_id = "51".repeat(32);
                app.record_app_event(&make_event(
                    pred_hex,
                    &validated_removed,
                    MARMOT_APP_EVENT_KIND_CHAT,
                    &author,
                    "to be removed",
                    Vec::new(),
                    10,
                ))
                .unwrap();
                let mut removal_ev = make_event(
                    succ_hex,
                    &removal_id,
                    cgka_traits::app_event::MARMOT_APP_EVENT_KIND_REMOVE,
                    &reporter,
                    "",
                    Vec::new(),
                    20,
                );
                removal_ev.moderation_grant = true;
                app.record_app_event(&removal_ev).unwrap();
                store
                    .lock()
                    .unwrap()
                    .execute(
                        "INSERT INTO content_removal_validation(
                             group_id_hex, message_id_hex, state, target_message_id_hex
                         ) VALUES (?1, ?2, 2, ?3)
                         ON CONFLICT(group_id_hex, message_id_hex) DO UPDATE SET
                             state = 2,
                             target_message_id_hex = excluded.target_message_id_hex",
                        params![succ_hex, &removal_id, &validated_removed],
                    )
                    .unwrap();
                assert!(
                    !app.timeline_message(pred_hex, &validated_removed)
                        .unwrap()
                        .expect("target exists before stitch")
                        .deleted,
                    "precondition: predecessor message must not be deleted before stitch"
                );
            },
            &|store, pred_hex, _succ_hex| {
                assert!(
                    store
                        .app_storage()
                        .timeline_message(pred_hex, &validated_removed)
                        .unwrap()
                        .expect("target row stays present as tombstone")
                        .deleted,
                    "postcondition: stitch must apply validated moderation removal across split"
                );
            },
        );

        // 6. Cross-split legacy-held moderation removal (`MARMOT_APP_EVENT_KIND_REMOVE`
        //    with no `e` tag, `content_removal_validation` state = 0, and
        //    `content_removal_legacy_holds` targeting the predecessor message).
        let legacy_removed = "60".repeat(32);
        assert_oracle(
            "cross-split legacy-held moderation removal",
            &|store, pred_hex, succ_hex| {
                let app = store.app_storage();
                let removal_id = "61".repeat(32);
                app.record_app_event(&make_event(
                    pred_hex,
                    &legacy_removed,
                    MARMOT_APP_EVENT_KIND_CHAT,
                    &author,
                    "legacy held removal target",
                    Vec::new(),
                    10,
                ))
                .unwrap();
                let mut removal_ev = make_event(
                    succ_hex,
                    &removal_id,
                    cgka_traits::app_event::MARMOT_APP_EVENT_KIND_REMOVE,
                    &reporter,
                    "",
                    Vec::new(),
                    20,
                );
                removal_ev.moderation_grant = true;
                app.record_app_event(&removal_ev).unwrap();
                {
                    let conn = store.lock().unwrap();
                    conn.execute(
                        "INSERT INTO content_removal_validation(
                             group_id_hex, message_id_hex, state, target_message_id_hex
                         ) VALUES (?1, ?2, 0, NULL)
                         ON CONFLICT(group_id_hex, message_id_hex) DO UPDATE SET
                             state = 0,
                             target_message_id_hex = NULL",
                        params![succ_hex, &removal_id],
                    )
                    .unwrap();
                    conn.execute(
                        "INSERT INTO content_removal_legacy_holds(
                             group_id_hex, message_id_hex, target_message_id_hex
                         ) VALUES (?1, ?2, ?3)",
                        params![succ_hex, &removal_id, &legacy_removed],
                    )
                    .unwrap();
                }
                assert!(
                    !app.timeline_message(pred_hex, &legacy_removed)
                        .unwrap()
                        .expect("legacy target exists before stitch")
                        .deleted,
                    "precondition: predecessor message must not be deleted before stitch"
                );
            },
            &|store, pred_hex, _succ_hex| {
                assert!(
                    store
                        .app_storage()
                        .timeline_message(pred_hex, &legacy_removed)
                        .unwrap()
                        .expect("legacy target row stays present as tombstone")
                        .deleted,
                    "postcondition: stitch must apply legacy-held moderation removal across split"
                );
            },
        );

        // 7. Cross-split modifiers sharing an absent target (`modifier_edges`
        //    on both hops targeting the same missing original event — exercises
        //    `modifier_edges_vs_modifier_edges_cross_split_tx`): valid versions
        //    2 and 3 of the same held agent item on opposite hops must collapse
        //    into one held row carrying version 3.
        let shared_held_target = "70".repeat(32);
        assert_oracle(
            "cross-split modifiers sharing absent target",
            &|store, pred_hex, succ_hex| {
                let app = store.app_storage();
                app.record_app_event(&make_event(
                    pred_hex,
                    &"71".repeat(32),
                    MARMOT_APP_EVENT_KIND_EDIT,
                    &author,
                    "held body v2",
                    vec![
                        vec!["e".into(), shared_held_target.clone()],
                        vec!["v".into(), "2".into()],
                        vec!["state".into(), "running".into()],
                        vec!["title".into(), "Plan v2".into()],
                        vec!["harness".into(), "test".into()],
                        vec!["item_id".into(), "item-shared".into()],
                        vec!["seq".into(), "2".into()],
                        vec!["fields".into(), r#"{"type":"plan"}"#.into()],
                    ],
                    10,
                ))
                .unwrap();
                app.record_app_event(&make_event(
                    succ_hex,
                    &"72".repeat(32),
                    MARMOT_APP_EVENT_KIND_EDIT,
                    &author,
                    "held body v3",
                    vec![
                        vec!["e".into(), shared_held_target.clone()],
                        vec!["v".into(), "3".into()],
                        vec!["state".into(), "done".into()],
                        vec!["title".into(), "Plan v3".into()],
                        vec!["harness".into(), "test".into()],
                        vec!["item_id".into(), "item-shared".into()],
                        vec!["seq".into(), "3".into()],
                        vec!["fields".into(), r#"{"type":"plan"}"#.into()],
                    ],
                    20,
                ))
                .unwrap();
                assert!(
                    app.timeline_message(pred_hex, &shared_held_target)
                        .unwrap()
                        .is_some()
                        && app
                            .timeline_message(succ_hex, &shared_held_target)
                            .unwrap()
                            .is_some(),
                    "precondition: both hops hold independent rows before stitch"
                );
            },
            &|store, pred_hex, succ_hex| {
                let groups: Vec<String> = store
                    .lock()
                    .unwrap()
                    .prepare(
                        "SELECT group_id_hex FROM message_timeline
                         WHERE group_id_hex IN (?1, ?2) AND message_id_hex = ?3",
                    )
                    .unwrap()
                    .query_map(params![pred_hex, succ_hex, &shared_held_target], |row| {
                        row.get(0)
                    })
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                assert_eq!(
                    groups.len(),
                    1,
                    "postcondition: stitch must collapse both held rows into one: {groups:?}"
                );
                let surviving = store
                    .app_storage()
                    .timeline_message(&groups[0], &shared_held_target)
                    .unwrap()
                    .expect("surviving held row");
                let item = surviving
                    .agent_item
                    .expect("surviving row must decode as AgentItem");
                assert_eq!(
                    item.version, 3,
                    "postcondition: surviving held row must carry version 3"
                );
                assert_eq!(item.title, "Plan v3");
                assert_eq!(surviving.plaintext, "held body v3");
            },
        );
    }

    #[test]
    fn measured_reinit_welcome_join_checkpoint_and_stitch_beats_full_rebuild() {
        use crate::base::query_work_test_support::{QUERY_MEASUREMENT, measure};
        use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT;
        use cgka_traits::group::GroupReInitLineageEdge;

        let _measurement = QUERY_MEASUREMENT.lock().unwrap();
        let seed_account = |tag: &str| {
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join(format!("{tag}.sqlite3"));
            let key = crate::SqlCipherKey::raw([0x51; 32]);
            let options = crate::SqliteStorageOptions {
                cipher_memory_security: crate::base::connection::strict_storage_test_enabled(),
                ..crate::SqliteStorageOptions::default()
            };
            let store =
                SqliteAccountStorage::open_encrypted_with_options(&db_path, &key, options).unwrap();
            let pred = gid(220);
            let succ = gid(221);
            let pred_hex = hex::encode(pred.as_slice());
            let succ_hex = hex::encode(succ.as_slice());
            let author = "11".repeat(32);
            let make_group =
                |group_id_hex: String,
                 profile_name: String,
                 member_count: u64,
                 welcomer: Option<String>,
                 welcome_id: Option<String>| crate::StoredAccountGroup {
                    group_id_hex,
                    endpoint: "wss://relay.example".to_owned(),
                    profile_name,
                    profile_description: String::new(),
                    image_hash_hex: String::new(),
                    image_key_hex: String::new(),
                    image_nonce_hex: String::new(),
                    image_upload_key_hex: String::new(),
                    image_media_type: None,
                    admin_keys_hex: String::new(),
                    archived: false,
                    pending_confirmation: false,
                    welcomer_account_id_hex: welcomer,
                    via_welcome_message_id_hex: welcome_id,
                    self_membership: crate::SelfMembership::Member,
                    nostr_routing_last_epoch: 0,
                    prior_nostr_routes: Vec::new(),
                    member_count: Some(member_count),
                    direct_member_ids_hex: None,
                    presentation_member_ids_hex: None,
                    reinitialized: false,
                    components: Vec::new(),
                };
            let mut groups = Vec::with_capacity(21);
            groups.push(make_group(
                pred_hex.clone(),
                "Large Predecessor".to_owned(),
                4,
                None,
                None,
            ));
            for idx in 1..=20u8 {
                groups.push(make_group(
                    hex::encode([idx + 10; 16]),
                    format!("Sibling Chat {idx}"),
                    3,
                    None,
                    None,
                ));
            }
            let app = store.app_storage();
            app.save_account_projection_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
                &crate::StoredAccountState {
                    label: "alice".to_owned(),
                    seen_events: Vec::new(),
                    last_transport_timestamp: Some(100),
                    groups,
                },
                32,
                300,
                &[],
                &[],
            )
            .unwrap();
            // Seed 2,000 chat messages on the predecessor and 100 on each sibling.
            {
                let conn = store.lock().unwrap();
                conn.execute_batch("BEGIN IMMEDIATE").unwrap();
                let mut ev = conn
                    .prepare(
                        "INSERT INTO app_events (
                             group_id_hex, message_id_hex, source_message_id_hex, direction,
                             sender, plaintext, kind, tags_json, recorded_at, received_at,
                             source_epoch
                         ) VALUES (?1, ?2, ?2, 'received', ?3, ?4, ?5, '[]', ?6, ?6, 1)",
                    )
                    .unwrap();
                let mut tl = conn
                    .prepare(
                        "INSERT INTO message_timeline (
                             group_id_hex, message_id_hex, source_message_id_hex, direction,
                             sender, plaintext, kind, tags_json, timeline_at, received_at,
                             reactions_json, source_epoch, recipient_confirmed
                         ) VALUES (?1, ?2, ?2, 'received', ?3, ?4, ?5, '[]', ?6, ?6, '{}', 1, 0)",
                    )
                    .unwrap();
                let kind_i64 = i64::try_from(MARMOT_APP_EVENT_KIND_CHAT).unwrap();
                for n in 1..=2_000i64 {
                    let msg_id = format!("pred-msg-{n:05}");
                    let body = format!("message {n}");
                    ev.execute(params![
                        &pred_hex,
                        &msg_id,
                        &author,
                        &body,
                        kind_i64,
                        1000 + n
                    ])
                    .unwrap();
                    tl.execute(params![
                        &pred_hex,
                        &msg_id,
                        &author,
                        &body,
                        kind_i64,
                        1000 + n
                    ])
                    .unwrap();
                }
                for idx in 1..=20u8 {
                    let sib_hex = hex::encode([idx + 10; 16]);
                    for n in 1..=100i64 {
                        let msg_id = format!("sib-{idx:02}-{n:04}");
                        ev.execute(params![
                            &sib_hex,
                            &msg_id,
                            &author,
                            "hi",
                            kind_i64,
                            1000 + n
                        ])
                        .unwrap();
                        tl.execute(params![
                            &sib_hex,
                            &msg_id,
                            &author,
                            "hi",
                            kind_i64,
                            1000 + n
                        ])
                        .unwrap();
                    }
                }
                drop(ev);
                drop(tl);
                conn.execute_batch("COMMIT").unwrap();
            }
            app.refresh_chat_list_rows("local", &|_, _| false).unwrap();
            // Mark predecessor and sibling chats read through their penultimate
            // message (realistic active account with initialized read state).
            app.mark_timeline_message_read("local", &pred_hex, "pred-msg-01999", &|_, _| false)
                .unwrap();
            for idx in 1..=20u8 {
                let sib_hex = hex::encode([idx + 10; 16]);
                app.mark_timeline_message_read(
                    "local",
                    &sib_hex,
                    &format!("sib-{idx:02}-0099"),
                    &|_, _| false,
                )
                .unwrap();
            }
            (dir, store, pred, succ, pred_hex, succ_hex)
        };

        let make_succ_delta = |succ_hex: &str| crate::StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(3005),
            groups: vec![crate::StoredAccountGroup {
                group_id_hex: succ_hex.to_owned(),
                endpoint: "wss://relay.example".to_owned(),
                profile_name: "Large Predecessor".to_owned(),
                profile_description: String::new(),
                image_hash_hex: String::new(),
                image_key_hex: String::new(),
                image_nonce_hex: String::new(),
                image_upload_key_hex: String::new(),
                image_media_type: None,
                admin_keys_hex: String::new(),
                archived: false,
                pending_confirmation: false,
                welcomer_account_id_hex: Some("11".repeat(32)),
                via_welcome_message_id_hex: Some("w1".repeat(32)),
                self_membership: crate::SelfMembership::Member,
                nostr_routing_last_epoch: 0,
                prior_nostr_routes: Vec::new(),
                member_count: Some(4),
                direct_member_ids_hex: None,
                presentation_member_ids_hex: None,
                reinitialized: false,
                components: Vec::new(),
            }],
        };

        let seed_unrelated_successor_event = |store: &SqliteAccountStorage, succ_hex: &str| {
            store
                .app_storage()
                .record_app_event(&crate::StoredAppEvent {
                    group_id_hex: succ_hex.to_owned(),
                    message_id_hex: "succ-msg-00001".to_owned(),
                    source_message_id_hex: Some(format!("{succ_hex}-succ-msg-00001")),
                    direction: "received".to_owned(),
                    sender: "22".repeat(32),
                    plaintext: "successor chat message".to_owned(),
                    kind: MARMOT_APP_EVENT_KIND_CHAT,
                    tags: Vec::new(),
                    recorded_at: 3006,
                    received_at: 3006,
                    source_epoch: None,
                    origin_commit_id: None,
                    moderation_grant: false,
                })
                .unwrap();
        };

        // 1. Disjoint non-empty successor stitch + `sync_chat_list_row` + first
        //    chat-list read (the production path after `stitch_reinit_continuity_and_sync`)
        //    vs pre-PR full timeline rebuild + full-account chat-list rebuild.
        let (_dir1, opt_nonempty, pred, succ, _pred_hex, succ_hex) = seed_account("opt-nonempty");
        opt_nonempty
            .app_storage()
            .save_account_projection_delta_and_refresh_dirty_chat_list_rows(
                &make_succ_delta(&succ_hex),
                32,
                300,
                &[],
                &[],
                "local",
                &|_, _| false,
            )
            .unwrap();
        seed_unrelated_successor_event(&opt_nonempty, &succ_hex);
        opt_nonempty
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: pred.clone(),
                successor_group_id: succ.clone(),
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(3005),
            })
            .unwrap();
        let ((opt_nonempty_row, opt_nonempty_list_len), opt_nonempty_steps) =
            measure(&opt_nonempty, || {
                let app = opt_nonempty.app_storage();
                let stitched = opt_nonempty
                    .stitch_all_pending_reinit_continuity(3005, "local", &|_, _| false)
                    .unwrap();
                assert_eq!(stitched.len(), 1);
                let row = app
                    .sync_chat_list_row("local", &succ_hex, &|_, _| false)
                    .unwrap()
                    .expect("stitched head chat list row");
                let rows = app
                    .chat_list_rows(crate::ChatListQuery {
                        include_archived: true,
                    })
                    .unwrap();
                (row, rows.len())
            });
        assert_eq!(opt_nonempty_list_len, 21);
        assert_eq!(
            opt_nonempty_row
                .last_message
                .as_ref()
                .expect("stitched head preview")
                .message_id_hex,
            "succ-msg-00001"
        );
        assert_eq!(opt_nonempty_row.unread_count, 2);

        let (_dir2, base_nonempty, pred, succ, _pred_hex, succ_hex) = seed_account("base-nonempty");
        base_nonempty
            .app_storage()
            .save_account_projection_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
                &make_succ_delta(&succ_hex),
                32,
                300,
                &[],
                &[],
            )
            .unwrap();
        seed_unrelated_successor_event(&base_nonempty, &succ_hex);
        base_nonempty
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: pred,
                successor_group_id: succ,
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(3005),
            })
            .unwrap();
        let (_, base_nonempty_steps) = measure(&base_nonempty, || {
            let app = base_nonempty.app_storage();
            let stitched = base_nonempty
                .stitch_all_pending_reinit_continuity(3005, "local", &|_, _| false)
                .unwrap();
            assert_eq!(stitched.len(), 1);
            {
                let conn = base_nonempty.lock().unwrap();
                crate::app::timeline::rebuild_message_timeline_preserving_recovered_tags_tx(
                    &conn, &succ_hex,
                )
                .unwrap();
            }
            app.refresh_chat_list_row("local", &succ_hex, &|_, _| false)
                .unwrap()
                .expect("stitched head chat list row");
            app.refresh_chat_list_rows("local", &|_, _| false).unwrap();
            app.chat_list_rows(crate::ChatListQuery {
                include_archived: true,
            })
            .unwrap()
        });
        assert!(
            opt_nonempty_steps * 5 < base_nonempty_steps,
            "disjoint-successor stitch + sync + read must cut VM work by >5x vs full rebuild: opt={opt_nonempty_steps}, baseline={base_nonempty_steps}"
        );

        // 2. Empty-successor Welcome join + stitch + `sync_chat_list_row` +
        //    first chat-list read vs pre-PR invalidation + full-account rebuild.
        let (_dir3, opt_empty, pred, succ, _pred_hex, succ_hex) = seed_account("opt-empty");
        opt_empty
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: pred.clone(),
                successor_group_id: succ.clone(),
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(3005),
            })
            .unwrap();
        let ((opt_empty_row, opt_empty_list_len), opt_empty_steps) = measure(&opt_empty, || {
            let app = opt_empty.app_storage();
            app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
                &make_succ_delta(&succ_hex),
                32,
                300,
                &[],
                &[],
                "local",
                &|_, _| false,
            )
            .unwrap();
            let stitched = opt_empty
                .stitch_all_pending_reinit_continuity(3005, "local", &|_, _| false)
                .unwrap();
            assert_eq!(stitched.len(), 1);
            let row = app
                .sync_chat_list_row("local", &succ_hex, &|_, _| false)
                .unwrap()
                .expect("stitched head chat list row");
            let rows = app
                .chat_list_rows(crate::ChatListQuery {
                    include_archived: true,
                })
                .unwrap();
            (row, rows.len())
        });
        assert_eq!(opt_empty_list_len, 21);
        assert_eq!(
            opt_empty_row
                .last_message
                .as_ref()
                .expect("stitched head preview")
                .message_id_hex,
            "pred-msg-02000"
        );
        assert_eq!(opt_empty_row.unread_count, 1);

        let (_dir4, base_empty, pred, succ, _pred_hex, succ_hex) = seed_account("base-empty");
        base_empty
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: pred,
                successor_group_id: succ,
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(3005),
            })
            .unwrap();
        let (_, base_empty_steps) = measure(&base_empty, || {
            let app = base_empty.app_storage();
            app.save_account_projection_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
                &make_succ_delta(&succ_hex),
                32,
                300,
                &[],
                &[],
            )
            .unwrap();
            let stitched = base_empty
                .stitch_all_pending_reinit_continuity(3005, "local", &|_, _| false)
                .unwrap();
            assert_eq!(stitched.len(), 1);
            app.refresh_chat_list_row("local", &succ_hex, &|_, _| false)
                .unwrap()
                .expect("stitched head chat list row");
            app.refresh_chat_list_rows("local", &|_, _| false).unwrap();
            app.chat_list_rows(crate::ChatListQuery {
                include_archived: true,
            })
            .unwrap()
        });
        assert!(
            opt_empty_steps * 3 < base_empty_steps,
            "empty-successor welcome-join stitch + sync + read must stay >3x below full-account rebuild: opt={opt_empty_steps}, baseline={base_empty_steps}"
        );

        // 3. Ordinary non-stitch delta checkpoint + first chat-list read across
        //    21 chats: dirty-only refresh vs full-account `refresh_chat_list_rows`.
        let sibling_hex = hex::encode([11u8; 16]);
        let make_sibling_delta = || crate::StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(3010),
            groups: vec![crate::StoredAccountGroup {
                group_id_hex: sibling_hex.clone(),
                endpoint: "wss://relay.example".to_owned(),
                profile_name: "Sibling Chat 1 (updated)".to_owned(),
                profile_description: String::new(),
                image_hash_hex: String::new(),
                image_key_hex: String::new(),
                image_nonce_hex: String::new(),
                image_upload_key_hex: String::new(),
                image_media_type: None,
                admin_keys_hex: String::new(),
                archived: false,
                pending_confirmation: false,
                welcomer_account_id_hex: None,
                via_welcome_message_id_hex: None,
                self_membership: crate::SelfMembership::Member,
                nostr_routing_last_epoch: 0,
                prior_nostr_routes: Vec::new(),
                member_count: Some(3),
                direct_member_ids_hex: None,
                presentation_member_ids_hex: None,
                reinitialized: false,
                components: Vec::new(),
            }],
        };
        let (_dir5, delta_opt, ..) = seed_account("delta-opt");
        let (_, delta_opt_steps) = measure(&delta_opt, || {
            let app = delta_opt.app_storage();
            app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
                &make_sibling_delta(),
                32,
                300,
                &[],
                &[],
                "local",
                &|_, _| false,
            )
            .unwrap();
            app.chat_list_rows(crate::ChatListQuery {
                include_archived: true,
            })
            .unwrap()
        });
        let (_dir6, delta_base, ..) = seed_account("delta-base");
        let (_, delta_base_steps) = measure(&delta_base, || {
            let app = delta_base.app_storage();
            app.save_account_projection_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
                &make_sibling_delta(),
                32,
                300,
                &[],
                &[],
            )
            .unwrap();
            app.refresh_chat_list_rows("local", &|_, _| false).unwrap();
            app.chat_list_rows(crate::ChatListQuery {
                include_archived: true,
            })
            .unwrap()
        });
        assert!(
            delta_opt_steps * 3 < delta_base_steps,
            "dirty-only delta checkpoint + read must cut VM work by >3x vs full-account chat-list rebuild: opt={delta_opt_steps}, baseline={delta_base_steps}"
        );
    }

    #[test]
    fn stitch_commits_merged_preview_and_unread_count_immediately_for_pending_send_and_cross_split_reaction()
     {
        use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_REACTION};
        use cgka_traits::group::GroupReInitLineageEdge;

        // Case A: pending successor send displaced by a later accepted
        // predecessor chat (distinct IDs, so timeline reprojection is skipped).
        // Immediately after stitch — before any explicit app refresh — the
        // head `chat_list_row` must replace the displaced pending send with the
        // accepted predecessor chat AND keep its unread count.
        {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            let pred = gid(230);
            let succ = gid(231);
            let pred_hex = hex::encode(pred.as_slice());
            let succ_hex = hex::encode(succ.as_slice());
            let author = "aa".repeat(32);
            let local = "bb".repeat(32);
            {
                let conn = store.lock().unwrap();
                conn.execute_batch(&format!(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES ('{pred_hex}', '', 'member', 100), ('{succ_hex}', '', 'member', 200);"
                ))
                .unwrap();
            }
            app.initialize_chat_read_state(&local, &pred_hex, &|_, _| false)
                .unwrap();
            // First record the pending send on `succ` (`source_message_id_hex: None`, lower insert_order).
            let pending_id = "c1".repeat(32);
            app.record_app_event(&crate::StoredAppEvent {
                group_id_hex: succ_hex.clone(),
                message_id_hex: pending_id.clone(),
                source_message_id_hex: None,
                direction: "sent".to_owned(),
                sender: local.clone(),
                plaintext: "pending successor send".to_owned(),
                kind: MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                recorded_at: 10,
                received_at: 10,
                source_epoch: None,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
            let pre_succ_row = app
                .refresh_chat_list_row(&local, &succ_hex, &|_, _| false)
                .unwrap()
                .expect("succ row materialized with pending send");
            assert_eq!(
                pre_succ_row.last_message.as_ref().unwrap().message_id_hex,
                pending_id
            );

            // Then record a later accepted chat message on `pred` (higher insert_order).
            let pred_msg = "c2".repeat(32);
            app.record_app_event(&crate::StoredAppEvent {
                group_id_hex: pred_hex.clone(),
                message_id_hex: pred_msg.clone(),
                source_message_id_hex: Some("src-pred-accepted".to_owned()),
                direction: "received".to_owned(),
                sender: author,
                plaintext: "later accepted predecessor message".to_owned(),
                kind: MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                recorded_at: 20,
                received_at: 20,
                source_epoch: None,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
            app.refresh_chat_list_row(&local, &pred_hex, &|_, _| false)
                .unwrap();

            store
                .record_group_reinit_lineage(&GroupReInitLineageEdge {
                    predecessor_group_id: pred,
                    successor_group_id: succ,
                    old_group_epoch: EpochId(2),
                    new_ciphersuite: 0x0021,
                    authenticated_at: Timestamp(300),
                })
                .unwrap();
            assert_eq!(
                store
                    .stitch_all_pending_reinit_continuity(300, &local, &|_, _| false)
                    .unwrap()
                    .len(),
                1
            );

            // Direct `chat_list_row` read BEFORE any explicit app refresh.
            let head_row = app
                .chat_list_row(&succ_hex)
                .unwrap()
                .expect("head row exists immediately after stitch");
            assert_eq!(
                head_row
                    .last_message
                    .as_ref()
                    .expect("accepted pred message must displace pending send")
                    .message_id_hex,
                pred_msg,
                "stitch must refresh head preview when merged accepted insert_order displaces a pending successor send"
            );
            assert_eq!(
                head_row.unread_count, 1,
                "stitched head row must retain predecessor unread count immediately"
            );
        }

        // Case B: successor reaction targets the unread predecessor message
        // (reprojection runs while predecessor had unsettled/dirty unread state).
        // Immediately after stitch — before any explicit app refresh — the head
        // row must commit the predecessor preview WITH `unread_count == 1`.
        {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            let pred = gid(232);
            let succ = gid(233);
            let pred_hex = hex::encode(pred.as_slice());
            let succ_hex = hex::encode(succ.as_slice());
            let author = "aa".repeat(32);
            let local = "bb".repeat(32);
            let pred_msg = "d1".repeat(32);
            {
                let conn = store.lock().unwrap();
                conn.execute_batch(&format!(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES ('{pred_hex}', '', 'member', 100), ('{succ_hex}', '', 'member', 200);"
                ))
                .unwrap();
            }
            app.initialize_chat_read_state(&local, &pred_hex, &|_, _| false)
                .unwrap();
            app.record_app_event(&crate::StoredAppEvent {
                group_id_hex: pred_hex.clone(),
                message_id_hex: pred_msg.clone(),
                source_message_id_hex: Some("src-pred-unread".to_owned()),
                direction: "received".to_owned(),
                sender: author.clone(),
                plaintext: "unread predecessor message".to_owned(),
                kind: MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                recorded_at: 10,
                received_at: 10,
                source_epoch: None,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
            app.record_app_event(&crate::StoredAppEvent {
                group_id_hex: succ_hex.clone(),
                message_id_hex: "d2".repeat(32),
                source_message_id_hex: Some("src-succ-react".to_owned()),
                direction: "received".to_owned(),
                sender: author,
                plaintext: "👍".to_owned(),
                kind: MARMOT_APP_EVENT_KIND_REACTION,
                tags: vec![vec!["e".into(), pred_msg.clone()]],
                recorded_at: 15,
                received_at: 15,
                source_epoch: None,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
            app.refresh_chat_list_row(&local, &succ_hex, &|_, _| false)
                .unwrap();

            store
                .record_group_reinit_lineage(&GroupReInitLineageEdge {
                    predecessor_group_id: pred,
                    successor_group_id: succ,
                    old_group_epoch: EpochId(2),
                    new_ciphersuite: 0x0021,
                    authenticated_at: Timestamp(300),
                })
                .unwrap();
            assert_eq!(
                store
                    .stitch_all_pending_reinit_continuity(300, &local, &|_, _| false)
                    .unwrap()
                    .len(),
                1
            );

            // Direct `chat_list_row` read BEFORE any explicit app refresh.
            let head_row = app
                .chat_list_row(&succ_hex)
                .unwrap()
                .expect("head row exists immediately after stitch");
            assert_eq!(
                head_row
                    .last_message
                    .as_ref()
                    .expect("pred preview must be present")
                    .message_id_hex,
                pred_msg
            );
            assert_eq!(
                head_row.unread_count, 1,
                "cross-split reprojection must not commit unread predecessor preview with unread_count == 0"
            );
        }
    }

    #[test]
    fn stitch_rebuilds_unread_for_missing_hop_widened_read_state_and_unmaterialized_head_mentions()
    {
        use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_DELETE};
        use cgka_traits::group::GroupReInitLineageEdge;

        let author = "aa".repeat(32);
        let local = "bb".repeat(32);
        let make_chat =
            |group_hex: &str, msg_hex: &str, body: &str, ts: u64| crate::StoredAppEvent {
                group_id_hex: group_hex.to_owned(),
                message_id_hex: msg_hex.to_owned(),
                source_message_id_hex: Some(format!("{group_hex}-{msg_hex}")),
                direction: "received".to_owned(),
                sender: author.clone(),
                plaintext: body.to_owned(),
                kind: MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                recorded_at: ts,
                received_at: ts,
                source_epoch: None,
                origin_commit_id: None,
                moderation_grant: false,
            };

        // 1. Missing earlier hop in `account_groups` (`A -> B -> C` where `A`
        //    is absent from `account_groups`, so recording a message on `A`
        //    skips `chat_list_unread_dirty_messages`): tested for BOTH
        //    `stitch_all_pending_reinit_continuity` and
        //    `ensure_hidden_reinit_predecessor_for_import`.
        for use_import_stitch in [false, true] {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            let ga = gid(240);
            let gb = gid(241);
            let gc = gid(242);
            let ga_hex = hex::encode(ga.as_slice());
            let gb_hex = hex::encode(gb.as_slice());
            let gc_hex = hex::encode(gc.as_slice());
            {
                let conn = store.lock().unwrap();
                conn.execute_batch(&format!(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES ('{gb_hex}', '', 'member', 100), ('{gc_hex}', '', 'member', 200);"
                ))
                .unwrap();
            }
            store
                .record_group_reinit_lineage(&GroupReInitLineageEdge {
                    predecessor_group_id: ga,
                    successor_group_id: gb.clone(),
                    old_group_epoch: EpochId(1),
                    new_ciphersuite: 0x0021,
                    authenticated_at: Timestamp(110),
                })
                .unwrap();
            assert_eq!(
                store
                    .stitch_all_pending_reinit_continuity(110, &local, &|_, _| false)
                    .unwrap()
                    .len(),
                1
            );
            app.initialize_chat_read_state(&local, &gb_hex, &|_, _| false)
                .unwrap();
            app.refresh_chat_list_row(&local, &gb_hex, &|_, _| false)
                .unwrap();
            app.refresh_chat_list_row(&local, &gc_hex, &|_, _| false)
                .unwrap();

            // Record received chat on `A` (absent from `account_groups` -> no dirty marker).
            let a_msg = "e1".repeat(32);
            app.record_app_event(&make_chat(&ga_hex, &a_msg, "from unprojected hop A", 120))
                .unwrap();

            if use_import_stitch {
                assert!(
                    store
                        .ensure_hidden_reinit_predecessor_for_import(
                            &gb_hex,
                            &gc_hex,
                            2,
                            0x0021,
                            300,
                            (&local, &|_, _| false)
                        )
                        .unwrap()
                );
            } else {
                store
                    .record_group_reinit_lineage(&GroupReInitLineageEdge {
                        predecessor_group_id: gb,
                        successor_group_id: gc,
                        old_group_epoch: EpochId(2),
                        new_ciphersuite: 0x0021,
                        authenticated_at: Timestamp(300),
                    })
                    .unwrap();
                assert_eq!(
                    store
                        .stitch_all_pending_reinit_continuity(300, &local, &|_, _| false)
                        .unwrap()
                        .len(),
                    1
                );
            }

            let head_row = app
                .chat_list_row(&gc_hex)
                .unwrap()
                .expect("head row exists immediately after stitch");
            assert_eq!(
                head_row.unread_count, 1,
                "missing account_groups hop must force unread rebuild (import={use_import_stitch})"
            );
            assert_eq!(
                head_row.first_unread_message_id_hex.as_deref(),
                Some(a_msg.as_str()),
                "first_unread_message_id_hex must point to hop A's message (import={use_import_stitch})"
            );
        }

        // 2. Canonical read marker on `pred` + initialized-only `head`
        //    (`last_read_message_id_hex IS NULL`, `initialized_at = 500`) with
        //    a `succ` message at `timeline_at = 400 <= 500`. Under the merged
        //    read state, `succ` is `AfterMarker` so `m_h` becomes unread.
        {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            let pred = gid(243);
            let succ = gid(244);
            let pred_hex = hex::encode(pred.as_slice());
            let succ_hex = hex::encode(succ.as_slice());
            {
                let conn = store.lock().unwrap();
                conn.execute_batch(&format!(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES ('{pred_hex}', '', 'member', 100), ('{succ_hex}', '', 'member', 200);"
                ))
                .unwrap();
            }
            let pred_read = "f1".repeat(32);
            let succ_msg = "f2".repeat(32);
            app.record_app_event(&make_chat(&pred_hex, &pred_read, "read on pred", 100))
                .unwrap();
            app.mark_timeline_message_read(&local, &pred_hex, &pred_read, &|_, _| false)
                .unwrap();
            app.record_app_event(&make_chat(&succ_hex, &succ_msg, "earlier succ msg", 400))
                .unwrap();
            {
                let conn = store.lock().unwrap();
                conn.execute(
                    "INSERT INTO conversation_read_state (
                         group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                         initialized_at, updated_at, manually_marked_unread
                     ) VALUES (?1, NULL, NULL, 500, 500, 0)",
                    params![&succ_hex],
                )
                .unwrap();
            }
            app.refresh_chat_list_row(&local, &pred_hex, &|_, _| false)
                .unwrap();
            let pre_succ = app
                .refresh_chat_list_row(&local, &succ_hex, &|_, _| false)
                .unwrap()
                .unwrap();
            assert_eq!(pre_succ.unread_count, 0);

            store
                .record_group_reinit_lineage(&GroupReInitLineageEdge {
                    predecessor_group_id: pred,
                    successor_group_id: succ,
                    old_group_epoch: EpochId(2),
                    new_ciphersuite: 0x0021,
                    authenticated_at: Timestamp(600),
                })
                .unwrap();
            assert_eq!(
                store
                    .stitch_all_pending_reinit_continuity(600, &local, &|_, _| false)
                    .unwrap()
                    .len(),
                1
            );
            let head_row = app.chat_list_row(&succ_hex).unwrap().unwrap();
            assert_eq!(
                head_row.unread_count, 1,
                "canonical pred marker replacing initialized-only head must surface succ message <= T_h"
            );
            assert_eq!(
                head_row.first_unread_message_id_hex.as_deref(),
                Some(succ_msg.as_str())
            );
        }

        // 3. Unequal `initialized_at` on two initialized-only hops (`t_p = 100`,
        //    `t_h = 500`) with a `succ` message at `timeline_at = 300`: merging
        //    lowers `initialized_at` to `100`, making the `succ` message unread.
        {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            let pred = gid(245);
            let succ = gid(246);
            let pred_hex = hex::encode(pred.as_slice());
            let succ_hex = hex::encode(succ.as_slice());
            {
                let conn = store.lock().unwrap();
                conn.execute_batch(&format!(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES ('{pred_hex}', '', 'member', 100), ('{succ_hex}', '', 'member', 200);
                     INSERT INTO conversation_read_state (
                         group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                         initialized_at, updated_at, manually_marked_unread
                     ) VALUES
                         ('{pred_hex}', NULL, NULL, 100, 100, 0),
                         ('{succ_hex}', NULL, NULL, 500, 500, 0);"
                ))
                .unwrap();
            }
            let succ_msg = "f3".repeat(32);
            app.record_app_event(&make_chat(&succ_hex, &succ_msg, "between init times", 300))
                .unwrap();
            app.refresh_chat_list_row(&local, &pred_hex, &|_, _| false)
                .unwrap();
            let pre_succ = app
                .refresh_chat_list_row(&local, &succ_hex, &|_, _| false)
                .unwrap()
                .unwrap();
            assert_eq!(pre_succ.unread_count, 0);

            store
                .record_group_reinit_lineage(&GroupReInitLineageEdge {
                    predecessor_group_id: pred,
                    successor_group_id: succ,
                    old_group_epoch: EpochId(2),
                    new_ciphersuite: 0x0021,
                    authenticated_at: Timestamp(600),
                })
                .unwrap();
            assert_eq!(
                store
                    .stitch_all_pending_reinit_continuity(600, &local, &|_, _| false)
                    .unwrap()
                    .len(),
                1
            );
            let head_row = app.chat_list_row(&succ_hex).unwrap().unwrap();
            assert_eq!(
                head_row.unread_count, 1,
                "lowering initialized_at across initialized-only hops must rebuild unread membership"
            );
            assert_eq!(
                head_row.first_unread_message_id_hex.as_deref(),
                Some(succ_msg.as_str())
            );
        }

        // 4. Unmaterialized head (`head` in `account_groups`, NO `chat_list_rows`
        //    row yet) carrying a cross-split `kind = 5` delete targeting a
        //    predecessor unread mention (`mentions_local = 1`): `folder_unread_mentions`
        //    must return empty immediately after stitch.
        {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            let pred = gid(247);
            let succ = gid(248);
            let pred_hex = hex::encode(pred.as_slice());
            let succ_hex = hex::encode(succ.as_slice());
            {
                let conn = store.lock().unwrap();
                conn.execute_batch(&format!(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES ('{pred_hex}', '', 'member', 100), ('{succ_hex}', '', 'member', 200);"
                ))
                .unwrap();
            }
            app.initialize_chat_read_state(&local, &pred_hex, &|_, _| false)
                .unwrap();
            let mention_msg = "f4".repeat(32);
            let mut mention_ev = make_chat(&pred_hex, &mention_msg, "hey @local", 100);
            mention_ev.tags = vec![vec!["p".into(), local.clone()]];
            app.record_app_event(&mention_ev).unwrap();
            let pred_row = app
                .refresh_chat_list_row(&local, &pred_hex, &|text, _| text.contains("@local"))
                .unwrap()
                .unwrap();
            assert_eq!(pred_row.unread_mention_count, 1);
            let has_p_mention =
                |tags: &[Vec<String>]| tags.iter().any(|tag| tag.first().is_some_and(|k| k == "p"));
            assert_eq!(
                app.folder_unread_mentions(has_p_mention).unwrap(),
                vec![pred_hex.clone()]
            );

            // Record cross-split kind=5 delete on `succ`, leaving `succ` WITHOUT a `chat_list_rows` row.
            app.record_app_event(&crate::StoredAppEvent {
                group_id_hex: succ_hex.clone(),
                message_id_hex: "f5".repeat(32),
                source_message_id_hex: Some("src-del-mention".to_owned()),
                direction: "received".to_owned(),
                sender: author.clone(),
                plaintext: String::new(),
                kind: MARMOT_APP_EVENT_KIND_DELETE,
                tags: vec![vec!["e".into(), mention_msg]],
                recorded_at: 200,
                received_at: 200,
                source_epoch: None,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
            assert!(app.chat_list_row(&succ_hex).unwrap().is_none());

            store
                .record_group_reinit_lineage(&GroupReInitLineageEdge {
                    predecessor_group_id: pred,
                    successor_group_id: succ,
                    old_group_epoch: EpochId(2),
                    new_ciphersuite: 0x0021,
                    authenticated_at: Timestamp(300),
                })
                .unwrap();
            assert_eq!(
                store
                    .stitch_all_pending_reinit_continuity(300, &local, &|_, _| false)
                    .unwrap()
                    .len(),
                1
            );
            assert!(
                app.folder_unread_mentions(has_p_mention)
                    .unwrap()
                    .is_empty(),
                "deleted predecessor mention must not remain in chat_list_unread_messages even when head lacks chat_list_rows"
            );
        }

        // 5. Pruned read marker resolving onto the opposite hop (BOTH directions)
        //    through BOTH `stitch_all_pending_reinit_continuity` and
        //    `ensure_hidden_reinit_predecessor_for_import`.
        let make_epoch_chat = |group_hex: &str, msg_hex: &str, body: &str, epoch: u64, ts: u64| {
            crate::StoredAppEvent {
                group_id_hex: group_hex.to_owned(),
                message_id_hex: msg_hex.to_owned(),
                source_message_id_hex: Some(format!("{group_hex}-{msg_hex}")),
                direction: "received".to_owned(),
                sender: author.clone(),
                plaintext: body.to_owned(),
                kind: MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                recorded_at: ts,
                received_at: ts,
                source_epoch: Some(epoch),
                origin_commit_id: None,
                moderation_grant: false,
            }
        };
        for use_import_stitch in [false, true] {
            for legacy_null_order_cols in [false, true] {
                // (5a) Pruned pred marker resolves onto succ copy with lower epoch
                //      (including legacy NULL canonical order columns where `Y` has
                //      timestamp 105 < marker timestamp 110 so only canonical key
                //      synchronization keeps `Y` unread).
                {
                    let store = SqliteAccountStorage::in_memory().unwrap();
                    let app = store.app_storage();
                    let pred = gid(249);
                    let succ = gid(250);
                    let pred_hex = hex::encode(pred.as_slice());
                    let succ_hex = hex::encode(succ.as_slice());
                    {
                        let conn = store.lock().unwrap();
                        conn.execute_batch(&format!(
                            "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                             VALUES ('{pred_hex}', '', 'member', 100), ('{succ_hex}', '', 'member', 200);"
                        ))
                        .unwrap();
                    }
                    let marker_x = "aa".repeat(32);
                    let unrelated_p = "ab".repeat(32);
                    let msg_y = "ac".repeat(32);
                    app.record_app_event(&make_epoch_chat(&pred_hex, &unrelated_p, "stay", 7, 100))
                        .unwrap();
                    app.record_app_event(&make_epoch_chat(&pred_hex, &marker_x, "old x", 8, 110))
                        .unwrap();
                    app.mark_timeline_message_read(&local, &pred_hex, &marker_x, &|_, _| false)
                        .unwrap();
                    {
                        let conn = store.lock().unwrap();
                        conn.execute(
                            "DELETE FROM message_timeline WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                            params![&pred_hex, &marker_x],
                        )
                        .unwrap();
                        conn.execute(
                            "DELETE FROM app_events WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                            params![&pred_hex, &marker_x],
                        )
                        .unwrap();
                        if legacy_null_order_cols {
                            conn.execute(
                                "UPDATE conversation_read_state
                                 SET last_read_order_class = NULL,
                                     last_read_order_primary = NULL,
                                     last_read_order_phase = NULL,
                                     last_read_order_at = NULL
                                 WHERE group_id_hex = ?1",
                                params![&pred_hex],
                            )
                            .unwrap();
                        }
                    }
                    app.refresh_chat_list_row(&local, &pred_hex, &|_, _| false)
                        .unwrap();

                    app.record_app_event(&make_epoch_chat(&succ_hex, &marker_x, "succ x", 1, 110))
                        .unwrap();
                    app.record_app_event(&make_epoch_chat(&succ_hex, &msg_y, "succ y", 2, 105))
                        .unwrap();
                    app.refresh_chat_list_row(&local, &succ_hex, &|_, _| false)
                        .unwrap();

                    if use_import_stitch {
                        assert!(
                            store
                                .ensure_hidden_reinit_predecessor_for_import(
                                    &pred_hex,
                                    &succ_hex,
                                    8,
                                    0x0021,
                                    300,
                                    (&local, &|_, _| false)
                                )
                                .unwrap()
                        );
                    } else {
                        store
                            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                                predecessor_group_id: pred,
                                successor_group_id: succ,
                                old_group_epoch: EpochId(8),
                                new_ciphersuite: 0x0021,
                                authenticated_at: Timestamp(300),
                            })
                            .unwrap();
                        assert_eq!(
                            store
                                .stitch_all_pending_reinit_continuity(300, &local, &|_, _| false)
                                .unwrap()
                                .len(),
                            1
                        );
                    }
                    let head_row = app.chat_list_row(&succ_hex).unwrap().unwrap();
                    assert_eq!(
                        head_row.unread_count, 1,
                        "pruned pred marker resolving onto succ epoch 1 must leave succ epoch 2 Y unread (import={use_import_stitch}, legacy={legacy_null_order_cols})"
                    );
                    assert_eq!(
                        head_row.first_unread_message_id_hex.as_deref(),
                        Some(msg_y.as_str())
                    );
                    let refreshed = app
                        .refresh_chat_list_row(&local, &succ_hex, &|_, _| false)
                        .unwrap()
                        .unwrap();
                    assert_eq!(refreshed.unread_count, 1);
                    assert_eq!(
                        refreshed.first_unread_message_id_hex.as_deref(),
                        Some(msg_y.as_str())
                    );
                }

                // (5b) Pruned succ marker resolves onto pred copy below `split`
                //      (with both canonical and legacy NULL order columns).
                {
                    let store = SqliteAccountStorage::in_memory().unwrap();
                    let app = store.app_storage();
                    let pred = gid(251);
                    let succ = gid(252);
                    let pred_hex = hex::encode(pred.as_slice());
                    let succ_hex = hex::encode(succ.as_slice());
                    {
                        let conn = store.lock().unwrap();
                        conn.execute_batch(&format!(
                            "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                             VALUES ('{pred_hex}', '', 'member', 100), ('{succ_hex}', '', 'member', 200);"
                        ))
                        .unwrap();
                    }
                    let marker_x = "ba".repeat(32);
                    let msg_y = "bb".repeat(32);
                    app.record_app_event(&make_epoch_chat(&pred_hex, &marker_x, "pred x", 1, 100))
                        .unwrap();
                    app.refresh_chat_list_row(&local, &pred_hex, &|_, _| false)
                        .unwrap();

                    app.record_app_event(&make_epoch_chat(&succ_hex, &msg_y, "succ y", 2, 200))
                        .unwrap();
                    app.record_app_event(&make_epoch_chat(&succ_hex, &marker_x, "succ x", 8, 210))
                        .unwrap();
                    app.mark_timeline_message_read(&local, &succ_hex, &marker_x, &|_, _| false)
                        .unwrap();
                    {
                        let conn = store.lock().unwrap();
                        conn.execute(
                            "DELETE FROM message_timeline WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                            params![&succ_hex, &marker_x],
                        )
                        .unwrap();
                        conn.execute(
                            "DELETE FROM app_events WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                            params![&succ_hex, &marker_x],
                        )
                        .unwrap();
                        if legacy_null_order_cols {
                            conn.execute(
                                "UPDATE conversation_read_state
                                 SET last_read_order_class = NULL,
                                     last_read_order_primary = NULL,
                                     last_read_order_phase = NULL,
                                     last_read_order_at = NULL
                                 WHERE group_id_hex = ?1",
                                params![&succ_hex],
                            )
                            .unwrap();
                        }
                    }
                    let pre_succ = app
                        .refresh_chat_list_row(&local, &succ_hex, &|_, _| false)
                        .unwrap()
                        .unwrap();
                    assert_eq!(pre_succ.unread_count, 0);

                    if use_import_stitch {
                        assert!(
                            store
                                .ensure_hidden_reinit_predecessor_for_import(
                                    &pred_hex,
                                    &succ_hex,
                                    1,
                                    0x0021,
                                    300,
                                    (&local, &|_, _| false)
                                )
                                .unwrap()
                        );
                    } else {
                        store
                            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                                predecessor_group_id: pred,
                                successor_group_id: succ,
                                old_group_epoch: EpochId(1),
                                new_ciphersuite: 0x0021,
                                authenticated_at: Timestamp(300),
                            })
                            .unwrap();
                        assert_eq!(
                            store
                                .stitch_all_pending_reinit_continuity(300, &local, &|_, _| false)
                                .unwrap()
                                .len(),
                            1
                        );
                    }
                    let head_row = app.chat_list_row(&succ_hex).unwrap().unwrap();
                    assert_eq!(
                        head_row.unread_count, 1,
                        "pruned succ marker moving below split onto pred must make succ Y unread immediately (import={use_import_stitch}, legacy={legacy_null_order_cols})"
                    );
                    assert_eq!(
                        head_row.first_unread_message_id_hex.as_deref(),
                        Some(msg_y.as_str())
                    );
                }
            }
        }

        // 6a. Classifier-backed stitch (`_with_mentions` on BOTH entry points):
        //     inline-only `@local` mention (NO `p` tag!) proves the supplied
        //     classifier ran rather than `tags_have_p_mention`, plus a separate
        //     `p`-tagged message for `folder_unread_mentions`.
        for use_import_stitch in [false, true] {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            let pred = gid(253);
            let succ = gid(254);
            let pred_hex = hex::encode(pred.as_slice());
            let succ_hex = hex::encode(succ.as_slice());
            app.ensure_account_projection_with_identity("alice", &local)
                .unwrap();
            {
                let conn = store.lock().unwrap();
                conn.execute_batch(&format!(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES ('{pred_hex}', '', 'member', 100), ('{succ_hex}', '', 'member', 200);"
                ))
                .unwrap();
            }
            let pred_read = "ca".repeat(32);
            let inline_mention = "cb".repeat(32);
            let p_tag_mention = "cc".repeat(32);
            app.record_app_event(&make_chat(&pred_hex, &pred_read, "read on pred", 100))
                .unwrap();
            app.mark_timeline_message_read(&local, &pred_hex, &pred_read, &|_, _| false)
                .unwrap();
            app.record_app_event(&make_chat(&succ_hex, &inline_mention, "ping @local", 400))
                .unwrap();
            let mut tagged_ev = make_chat(&succ_hex, &p_tag_mention, "tagged only", 410);
            tagged_ev.tags = vec![vec!["p".into(), local.clone()]];
            app.record_app_event(&tagged_ev).unwrap();
            {
                let conn = store.lock().unwrap();
                conn.execute(
                    "INSERT INTO conversation_read_state (
                         group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                         initialized_at, updated_at, manually_marked_unread
                     ) VALUES (?1, NULL, NULL, 500, 500, 0)",
                    params![&succ_hex],
                )
                .unwrap();
            }
            app.refresh_chat_list_row(&local, &pred_hex, &|_, _| false)
                .unwrap();
            let pre_succ = app
                .refresh_chat_list_row(&local, &succ_hex, &|_, _| false)
                .unwrap()
                .unwrap();
            assert_eq!(pre_succ.unread_count, 0);
            assert_eq!(pre_succ.unread_mention_count, 0);

            let classifier = |text: &str, tags: &[Vec<String>]| {
                text.contains("@local")
                    || tags.iter().any(|t| {
                        t.first().is_some_and(|k| k == "p") && t.get(1).is_some_and(|v| v == &local)
                    })
            };
            if use_import_stitch {
                assert!(
                    store
                        .ensure_hidden_reinit_predecessor_for_import(
                            &pred_hex,
                            &succ_hex,
                            2,
                            0x0021,
                            600,
                            (&local, &classifier),
                        )
                        .unwrap()
                );
            } else {
                store
                    .record_group_reinit_lineage(&GroupReInitLineageEdge {
                        predecessor_group_id: pred,
                        successor_group_id: succ,
                        old_group_epoch: EpochId(2),
                        new_ciphersuite: 0x0021,
                        authenticated_at: Timestamp(600),
                    })
                    .unwrap();
                assert_eq!(
                    store
                        .stitch_all_pending_reinit_continuity(600, &local, &classifier)
                        .unwrap()
                        .len(),
                    1
                );
            }
            let head_row = app.chat_list_row(&succ_hex).unwrap().unwrap();
            assert_eq!(head_row.unread_count, 2);
            assert_eq!(
                head_row.unread_mention_count, 2,
                "both inline-only and p-tagged mentions must be classified by supplied classifier (import={use_import_stitch})"
            );
            assert_eq!(
                app.folder_unread_mentions(|tags| {
                    tags.iter().any(|tag| tag.first().is_some_and(|k| k == "p"))
                })
                .unwrap(),
                vec![succ_hex],
                "folder_unread_mentions must include the stitched head immediately (import={use_import_stitch})"
            );
        }

        // 7. Hop-offset saturation boundary (65-hop chain: prepend 1 hop onto a
        //    ready, clean 64-hop successor chain with read marker at hop 62
        //    epoch 8 -> becomes hop 63 offset 252, and message at hop 63 epoch 2
        //    -> becomes hop 64 saturated offset 252). Carried reuse must be
        //    disabled so committed unread membership matches forced rebuild.
        {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            let hops: Vec<cgka_traits::GroupId> = (0u8..65u8)
                .map(|idx| cgka_traits::GroupId::new(vec![0x70, idx, idx.wrapping_mul(3), 0x01]))
                .collect();
            let hop_hex: Vec<String> = hops.iter().map(|g| hex::encode(g.as_slice())).collect();
            {
                let conn = store.lock().unwrap();
                conn.execute_batch("BEGIN IMMEDIATE").unwrap();
                for (idx, h) in hop_hex.iter().enumerate() {
                    conn.execute(
                        "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                         VALUES (?1, '', 'member', ?2)",
                        params![h, i64::try_from(idx + 1).unwrap()],
                    )
                    .unwrap();
                }
                for idx in 1..64usize {
                    conn.execute(
                        "INSERT INTO app_group_reinit_continuity (
                             predecessor_group_id_hex, successor_group_id_hex,
                             old_group_epoch, new_ciphersuite, stitched_at
                         ) VALUES (?1, ?2, 1, 33, 100)",
                        params![&hop_hex[idx], &hop_hex[idx + 1]],
                    )
                    .unwrap();
                    conn.execute(
                        "UPDATE account_groups SET reinitialized = 1 WHERE group_id_hex = ?1",
                        params![&hop_hex[idx]],
                    )
                    .unwrap();
                }
                conn.execute_batch("COMMIT").unwrap();
            }
            let head_hex = &hop_hex[64];
            let penult_hex = &hop_hex[63];
            let marker_id = "da".repeat(32);
            let tail_msg_id = "db".repeat(32);
            app.record_app_event(&make_epoch_chat(penult_hex, &marker_id, "read e8", 8, 100))
                .unwrap();
            app.record_app_event(&make_epoch_chat(head_hex, &tail_msg_id, "tail e2", 2, 200))
                .unwrap();
            app.mark_timeline_message_read(&local, head_hex, &marker_id, &|_, _| false)
                .unwrap();
            app.refresh_chat_list_row(&local, &hop_hex[0], &|_, _| false)
                .unwrap();
            let pre_head = app
                .refresh_chat_list_row(&local, head_hex, &|_, _| false)
                .unwrap()
                .unwrap();
            assert_eq!(pre_head.unread_count, 1);

            store
                .record_group_reinit_lineage(&GroupReInitLineageEdge {
                    predecessor_group_id: hops[0].clone(),
                    successor_group_id: hops[1].clone(),
                    old_group_epoch: EpochId(1),
                    new_ciphersuite: 0x0021,
                    authenticated_at: Timestamp(300),
                })
                .unwrap();
            assert_eq!(
                store
                    .stitch_all_pending_reinit_continuity(300, &local, &|_, _| false)
                    .unwrap()
                    .len(),
                1
            );
            let after_stitch = app.chat_list_row(head_hex).unwrap().unwrap();
            let unread_after_stitch: Vec<(String, i64)> = store
                .lock()
                .unwrap()
                .prepare(
                    "SELECT message_id_hex, timeline_order_class
                     FROM chat_list_unread_messages
                     WHERE group_id_hex = ?1
                     ORDER BY message_id_hex",
                )
                .unwrap()
                .query_map(params![head_hex], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();

            let after_forced = app
                .refresh_chat_list_row(&local, head_hex, &|_, _| false)
                .unwrap()
                .unwrap();
            let unread_after_forced: Vec<(String, i64)> = store
                .lock()
                .unwrap()
                .prepare(
                    "SELECT message_id_hex, timeline_order_class
                     FROM chat_list_unread_messages
                     WHERE group_id_hex = ?1
                     ORDER BY message_id_hex",
                )
                .unwrap()
                .query_map(params![head_hex], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(
                unread_after_stitch, unread_after_forced,
                "65-hop saturation boundary must match forced full unread rebuild"
            );
            assert_eq!(after_stitch.unread_count, after_forced.unread_count);
            assert_eq!(
                after_stitch.first_unread_message_id_hex,
                after_forced.first_unread_message_id_hex
            );
            assert_eq!(
                after_stitch.unread_count, 0,
                "at saturated offset 252, epoch 2 on hop 64 is <= epoch 8 on hop 63"
            );
        }
    }

    #[test]
    fn multi_edge_reinit_stitch_preserves_readiness_and_avoids_redundant_unread_rebuilds() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let local = "11".repeat(32);
        let peer = "22".repeat(32);
        let gid = |b: u8| cgka_traits::GroupId::new(vec![0x77, b, b, b]);
        let make_chat = |group_hex: &str, msg_hex: &str, body: &str, at: u64| {
            crate::app::timeline::StoredAppEvent {
                group_id_hex: group_hex.to_owned(),
                message_id_hex: msg_hex.to_owned(),
                source_message_id_hex: Some(format!("src-{msg_hex}")),
                source_epoch: Some(1),
                direction: "received".to_owned(),
                sender: peer.clone(),
                plaintext: body.to_owned(),
                kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                recorded_at: at,
                received_at: at,
                origin_commit_id: None,
                moderation_grant: false,
            }
        };
        let is_ready = |store: &SqliteAccountStorage, group_hex: &str| -> bool {
            store
                .lock()
                .unwrap()
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM chat_list_unread_ready_groups WHERE group_id_hex = ?1)",
                    params![group_hex],
                    |row| row.get(0),
                )
                .unwrap()
        };

        const UNREAD_MESSAGES: usize = 400;
        const MENTION_EVERY: usize = 20;
        let expected_mentions = (UNREAD_MESSAGES / MENTION_EVERY) as u64;

        // 1. Ready, clean `A -> B -> C -> D` chain with 400 unread messages on
        //    `A` and empty ready successors `B`, `C`, `D` with matching
        //    `initialized_at = 100`:
        //    - Stitching all 3 edges executes 0 classifier calls and keeps `D`
        //      ready with bounded SQLite row changes (move only, no delete+rebuild).
        //    - Recording missing kind-1210 dividers on `A`, `B`, `C` with
        //      incremental `refresh_chat_list_row_for_messages` executes 0
        //      classifier calls and O(1) SQLite row changes.
        //    - Final head synchronization via `sync_chat_list_row` reuses the
        //      prepared ready head with 0 classifier calls and O(1) SQLite work.
        {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            app.install_caches(&crate::CacheRebuildContext {
                local_account_id_hex: &local,
                mention_classifier: &|_, _| false,
            })
            .unwrap();

            let ga = gid(1);
            let gb = gid(2);
            let gc = gid(3);
            let gd = gid(4);
            let ga_hex = hex::encode(ga.as_slice());
            let gb_hex = hex::encode(gb.as_slice());
            let gc_hex = hex::encode(gc.as_slice());
            let gd_hex = hex::encode(gd.as_slice());
            {
                let conn = store.lock().unwrap();
                conn.execute_batch(&format!(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, profile_name, updated_at)
                     VALUES
                         ('{ga_hex}', '', 'member', 'Team', 100),
                         ('{gb_hex}', '', 'member', 'Team', 200),
                         ('{gc_hex}', '', 'member', 'Team', 300),
                         ('{gd_hex}', '', 'member', 'Team', 400);
                     INSERT INTO conversation_read_state(
                         group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                         initialized_at, updated_at, manually_marked_unread
                     ) VALUES
                         ('{ga_hex}', NULL, NULL, 100, 100, 0),
                         ('{gb_hex}', NULL, NULL, 100, 200, 0),
                         ('{gc_hex}', NULL, NULL, 100, 300, 0),
                         ('{gd_hex}', NULL, NULL, 100, 400, 0);"
                ))
                .unwrap();
            }
            for i in 0..UNREAD_MESSAGES {
                let msg_hex = format!("{:064x}", i + 1);
                let body = if (i + 1) % MENTION_EVERY == 0 {
                    format!("msg {i} @local")
                } else {
                    format!("msg {i}")
                };
                app.record_app_event(&make_chat(&ga_hex, &msg_hex, &body, 1_000 + i as u64))
                    .unwrap();
            }
            app.refresh_chat_list_rows(&local, &|text, _| text.contains("@local"))
                .unwrap();
            for hop in [&ga_hex, &gb_hex, &gc_hex, &gd_hex] {
                assert!(is_ready(&store, hop));
            }

            for (pred, succ, ts) in [(&ga, &gb, 500u64), (&gb, &gc, 600), (&gc, &gd, 700)] {
                store
                    .record_group_reinit_lineage(&GroupReInitLineageEdge {
                        predecessor_group_id: pred.clone(),
                        successor_group_id: succ.clone(),
                        old_group_epoch: EpochId(1),
                        new_ciphersuite: 0x0021,
                        authenticated_at: Timestamp(ts),
                    })
                    .unwrap();
            }

            let calls = AtomicUsize::new(0);
            let counting_classifier = |text: &str, _: &[Vec<String>]| {
                calls.fetch_add(1, Ordering::Relaxed);
                text.contains("@local")
            };

            let changes_before_stitch = store.lock().unwrap().total_changes();
            let stitched = store
                .stitch_all_pending_reinit_continuity(700, &local, &counting_classifier)
                .unwrap();
            let stitch_changes = store.lock().unwrap().total_changes() - changes_before_stitch;
            assert_eq!(stitched.len(), 3);
            assert_eq!(
                calls.load(Ordering::Relaxed),
                0,
                "ready multi-edge A->B->C->D stitch must not reclassify carried unread messages"
            );
            assert!(
                is_ready(&store, &gd_hex),
                "head D must remain ready across consecutive reconciled stitches"
            );
            // Each of the 3 edges moves 400 unread rows + 20 fingerprints via
            // in-place UPDATE plus small metadata writes; a buggy copy+delete+rebuild
            // would exceed 3 * 3 * 400 = 3,600 row writes.
            assert!(
                stitch_changes < (UNREAD_MESSAGES as u64) * 4,
                "multi-edge stitch performed excessive SQLite row changes ({stitch_changes}), indicating redundant copy/delete/rebuild"
            );

            // Simulate post-stitch missing kind-1210 dividers on A, B, C followed
            // by incremental `refresh_chat_list_row_for_messages` (the exact path
            // `ensure_stitched_reinit_system_row` runs).
            let divider_tags = vec![vec![
                cgka_traits::app_event::GROUP_SYSTEM_TYPE_TAG.to_owned(),
                cgka_traits::app_event::GROUP_SYSTEM_TYPE_GROUP_REINITIALIZED.to_owned(),
            ]];
            let changes_before_dividers = store.lock().unwrap().total_changes();
            for (idx, pred_hex) in [&ga_hex, &gb_hex, &gc_hex].iter().enumerate() {
                let div_id = format!("{:064x}", 10_000 + idx);
                app.record_app_event(&crate::app::timeline::StoredAppEvent {
                    group_id_hex: (*pred_hex).clone(),
                    message_id_hex: div_id.clone(),
                    source_message_id_hex: Some(format!("src-{div_id}")),
                    source_epoch: Some(2),
                    direction: "received".to_owned(),
                    sender: peer.clone(),
                    plaintext: "reinitialized".to_owned(),
                    kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
                    tags: divider_tags.clone(),
                    recorded_at: 2_000 + idx as u64,
                    received_at: 2_000 + idx as u64,
                    origin_commit_id: None,
                    moderation_grant: false,
                })
                .unwrap();
                app.refresh_chat_list_row_for_messages(
                    &local,
                    pred_hex,
                    &[div_id],
                    &counting_classifier,
                )
                .unwrap();
            }
            let divider_changes = store.lock().unwrap().total_changes() - changes_before_dividers;
            assert_eq!(
                calls.load(Ordering::Relaxed),
                0,
                "kind-1210 divider writes on ready head must reconcile incrementally without full rebuild"
            );
            assert!(
                divider_changes < 100,
                "divider writes must perform O(1) SQLite row changes, got {divider_changes}"
            );

            // Final head synchronization (`projection.rs:1463` path).
            let changes_before_sync = store.lock().unwrap().total_changes();
            let synced = app
                .sync_chat_list_row(&local, &gd_hex, &counting_classifier)
                .unwrap()
                .expect("synced head row");
            let sync_changes = store.lock().unwrap().total_changes() - changes_before_sync;
            assert_eq!(
                calls.load(Ordering::Relaxed),
                0,
                "sync_chat_list_row must reuse prepared ready head with zero classifier calls"
            );
            assert!(
                sync_changes < 20,
                "sync_chat_list_row must perform O(1) SQLite row changes, got {sync_changes}"
            );
            assert!(is_ready(&store, &gd_hex));

            let forced = app
                .refresh_chat_list_row(&local, &gd_hex, &|text, _| text.contains("@local"))
                .unwrap()
                .expect("forced head row");
            assert_eq!(synced.unread_count, forced.unread_count);
            assert_eq!(synced.unread_mention_count, expected_mentions);
            assert_eq!(synced.unread_mention_count, forced.unread_mention_count);
            assert_eq!(
                synced.first_unread_message_id_hex,
                forced.first_unread_message_id_hex
            );
        }

        // 2. Unready predecessor `A` on `A -> B -> C -> D`: edge `A -> B` must
        //    skip copying `A`'s unread rows, rebuild ONCE (400 classifier calls),
        //    and mark `B` ready so `B -> C`, `C -> D`, and `sync_chat_list_row`
        //    execute 0 additional classifier calls.
        {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            app.install_caches(&crate::CacheRebuildContext {
                local_account_id_hex: &local,
                mention_classifier: &|_, _| false,
            })
            .unwrap();

            let ga = gid(11);
            let gb = gid(12);
            let gc = gid(13);
            let gd = gid(14);
            let ga_hex = hex::encode(ga.as_slice());
            let gb_hex = hex::encode(gb.as_slice());
            let gc_hex = hex::encode(gc.as_slice());
            let gd_hex = hex::encode(gd.as_slice());
            {
                let conn = store.lock().unwrap();
                conn.execute_batch(&format!(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES
                         ('{ga_hex}', '', 'member', 100),
                         ('{gb_hex}', '', 'member', 200),
                         ('{gc_hex}', '', 'member', 300),
                         ('{gd_hex}', '', 'member', 400);
                     INSERT INTO conversation_read_state(
                         group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                         initialized_at, updated_at, manually_marked_unread
                     ) VALUES
                         ('{ga_hex}', NULL, NULL, 100, 100, 0),
                         ('{gb_hex}', NULL, NULL, 100, 200, 0),
                         ('{gc_hex}', NULL, NULL, 100, 300, 0),
                         ('{gd_hex}', NULL, NULL, 100, 400, 0);"
                ))
                .unwrap();
            }
            for i in 0..UNREAD_MESSAGES {
                let msg_hex = format!("{:064x}", 20_000 + i);
                let body = if (i + 1) % MENTION_EVERY == 0 {
                    format!("msg {i} @local")
                } else {
                    format!("msg {i}")
                };
                app.record_app_event(&make_chat(&ga_hex, &msg_hex, &body, 1_000 + i as u64))
                    .unwrap();
            }
            app.refresh_chat_list_rows(&local, &|text, _| text.contains("@local"))
                .unwrap();
            // Mark `A` unready (while `A` still holds 400 rows in
            // `chat_list_unread_messages` so a wasted copy would show up in
            // row changes).
            store
                .lock()
                .unwrap()
                .execute(
                    "DELETE FROM chat_list_unread_ready_groups WHERE group_id_hex = ?1",
                    params![&ga_hex],
                )
                .unwrap();

            for (pred, succ, ts) in [(&ga, &gb, 500u64), (&gb, &gc, 600), (&gc, &gd, 700)] {
                store
                    .record_group_reinit_lineage(&GroupReInitLineageEdge {
                        predecessor_group_id: pred.clone(),
                        successor_group_id: succ.clone(),
                        old_group_epoch: EpochId(1),
                        new_ciphersuite: 0x0021,
                        authenticated_at: Timestamp(ts),
                    })
                    .unwrap();
            }

            let calls = AtomicUsize::new(0);
            let counting_classifier = |text: &str, _: &[Vec<String>]| {
                calls.fetch_add(1, Ordering::Relaxed);
                text.contains("@local")
            };
            let changes_before_unready_stitch = store.lock().unwrap().total_changes();
            let stitched = store
                .stitch_all_pending_reinit_continuity(700, &local, &counting_classifier)
                .unwrap();
            let unready_stitch_changes =
                store.lock().unwrap().total_changes() - changes_before_unready_stitch;
            assert_eq!(stitched.len(), 3);
            assert_eq!(
                calls.load(Ordering::Relaxed),
                UNREAD_MESSAGES,
                "unready A must classify exactly once on A->B, not again on B->C or C->D"
            );
            // Skipping the wasted 400-row copy on `A -> B` keeps total row writes
            // across all 3 edges to ~1,750 (delete 400 on A + insert 400 on B +
            // 20 fingerprints + 2 * 420 in-place moves + small metadata); restoring
            // the wasted copy adds >= 800 extra writes (> 2,500).
            assert!(
                unready_stitch_changes < (UNREAD_MESSAGES as u64) * 5,
                "unready A->B->C->D stitch performed excessive SQLite row changes ({unready_stitch_changes}), indicating a wasted carry before rebuild"
            );
            let synced = app
                .sync_chat_list_row(&local, &gd_hex, &counting_classifier)
                .unwrap()
                .expect("synced head row");
            assert_eq!(
                calls.load(Ordering::Relaxed),
                UNREAD_MESSAGES,
                "sync_chat_list_row must not reclassify after reconciled stitch"
            );
            assert_eq!(synced.unread_count, UNREAD_MESSAGES as u64);
            assert_eq!(synced.unread_mention_count, expected_mentions);
            assert!(is_ready(&store, &gd_hex));
        }

        // 3. Unprojected predecessor (`A` absent from `account_groups`): even a
        //    classifier-backed stitch must leave `B` unready; after final sync
        //    (`sync_chat_list_row`) materializes `B`, subsequent inserts,
        //    edits/updates, and deletes on unprojected `A` must immediately
        //    invalidate `B`'s readiness so `conversation_open(B)` never trusts
        //    a stale count and incremental refresh / `sync_chat_list_row`
        //    matches a forced rebuild.
        {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            let inline_classifier = |text: &str, _: &[Vec<String>]| text.contains("@local");
            app.install_caches(&crate::CacheRebuildContext {
                local_account_id_hex: &local,
                mention_classifier: &|_, _| false,
            })
            .unwrap();
            let ga = gid(21);
            let gb = gid(22);
            let ga_hex = hex::encode(ga.as_slice());
            let gb_hex = hex::encode(gb.as_slice());
            store
                .lock()
                .unwrap()
                .execute_batch(&format!(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES ('{gb_hex}', '', 'member', 200);
                     INSERT INTO conversation_read_state(
                         group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                         initialized_at, updated_at, manually_marked_unread
                     ) VALUES ('{gb_hex}', NULL, NULL, 100, 200, 0);"
                ))
                .unwrap();
            app.refresh_chat_list_row(&local, &gb_hex, &|_, _| false)
                .unwrap();
            let a_msg_1 = "f1".repeat(32);
            let a_msg_2 = "f2".repeat(32);
            let b_msg_1 = "f3".repeat(32);
            let a_del = "f4".repeat(32);
            app.record_app_event(&make_chat(&ga_hex, &a_msg_1, "hi @local", 150))
                .unwrap();
            store
                .record_group_reinit_lineage(&GroupReInitLineageEdge {
                    predecessor_group_id: ga,
                    successor_group_id: gb,
                    old_group_epoch: EpochId(1),
                    new_ciphersuite: 0x0021,
                    authenticated_at: Timestamp(300),
                })
                .unwrap();
            assert_eq!(
                store
                    .stitch_all_pending_reinit_continuity(300, &local, &inline_classifier,)
                    .unwrap()
                    .len(),
                1
            );
            assert!(
                !is_ready(&store, &gb_hex),
                "head with an unprojected predecessor hop must remain unready"
            );

            // Final sync (`projection.rs:1463` path) rebuilds and marks `B` ready.
            let synced_1 = app
                .sync_chat_list_row(&local, &gb_hex, &inline_classifier)
                .unwrap()
                .expect("synced B");
            assert_eq!(synced_1.unread_count, 1);
            assert_eq!(synced_1.unread_mention_count, 1);
            let open_1 = app
                .conversation_open(&gb_hex, crate::ConversationOpenQuery::default())
                .expect("conversation_open(B) succeeds after final sync");
            assert_eq!(open_1.read_state.unread_count, 1);

            // Insert a second received message on unprojected `A`: must clear
            // `B`'s readiness so `conversation_open(B)` rejects the stale count
            // and an unrelated incremental refresh on `B` does not miss `a_msg_2`.
            app.record_app_event(&make_chat(&ga_hex, &a_msg_2, "second on A", 160))
                .unwrap();
            assert!(
                !is_ready(&store, &gb_hex),
                "inserting on unprojected predecessor A must invalidate head B readiness"
            );
            assert!(matches!(
                app.conversation_open(&gb_hex, crate::ConversationOpenQuery::default()),
                Err(crate::ConversationOpenError::ReadStateNotReady)
            ));
            app.record_app_event(&make_chat(&gb_hex, &b_msg_1, "message on B", 250))
                .unwrap();
            let after_inc = app
                .refresh_chat_list_row_for_messages(
                    &local,
                    &gb_hex,
                    std::slice::from_ref(&b_msg_1),
                    &inline_classifier,
                )
                .unwrap()
                .expect("refreshed B");
            assert_eq!(after_inc.unread_count, 3);
            assert_eq!(
                app.conversation_open(&gb_hex, crate::ConversationOpenQuery::default())
                    .expect("conversation_open(B) succeeds immediately after incremental refresh fallback")
                    .read_state
                    .unread_count,
                3
            );
            let forced_after_inc = app
                .refresh_chat_list_row(&local, &gb_hex, &inline_classifier)
                .unwrap()
                .expect("forced B");
            assert_eq!(after_inc.unread_count, forced_after_inc.unread_count);
            assert_eq!(
                after_inc.unread_mention_count,
                forced_after_inc.unread_mention_count
            );

            // Update/replace `a_msg_1` on unprojected `A` to drop `@local`:
            // must invalidate `B`'s readiness so `conversation_open(B)` rejects
            // stale mention state and `sync_chat_list_row(B)` matches forced rebuild.
            app.record_app_event(&make_chat(&ga_hex, &a_msg_1, "plain now", 150))
                .unwrap();
            assert!(!is_ready(&store, &gb_hex));
            assert!(matches!(
                app.conversation_open(&gb_hex, crate::ConversationOpenQuery::default()),
                Err(crate::ConversationOpenError::ReadStateNotReady)
            ));
            let synced_after_update = app
                .sync_chat_list_row(&local, &gb_hex, &inline_classifier)
                .unwrap()
                .expect("synced B after update");
            assert_eq!(synced_after_update.unread_count, 3);
            assert_eq!(synced_after_update.unread_mention_count, 0);
            assert_eq!(
                app.conversation_open(&gb_hex, crate::ConversationOpenQuery::default())
                    .expect("conversation_open(B) succeeds immediately after update sync")
                    .read_state
                    .unread_mention_count,
                0
            );
            let forced_after_update = app
                .refresh_chat_list_row(&local, &gb_hex, &inline_classifier)
                .unwrap()
                .expect("forced B after update");
            assert_eq!(
                synced_after_update.unread_mention_count,
                forced_after_update.unread_mention_count
            );

            // Delete `a_msg_2` on unprojected `A` (kind = 5): must invalidate
            // `B`'s readiness so `conversation_open(B)` rejects stale count `3`
            // and `sync_chat_list_row(B)` matches forced rebuild (`2`).
            app.record_app_event(&crate::app::timeline::StoredAppEvent {
                group_id_hex: ga_hex.clone(),
                message_id_hex: a_del,
                source_message_id_hex: Some("src-del-a2".to_owned()),
                source_epoch: Some(1),
                direction: "received".to_owned(),
                sender: peer.clone(),
                plaintext: String::new(),
                kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_DELETE,
                tags: vec![vec![
                    cgka_traits::app_event::EVENT_REF_TAG.to_owned(),
                    a_msg_2,
                ]],
                recorded_at: 170,
                received_at: 170,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
            assert!(!is_ready(&store, &gb_hex));
            assert!(matches!(
                app.conversation_open(&gb_hex, crate::ConversationOpenQuery::default()),
                Err(crate::ConversationOpenError::ReadStateNotReady)
            ));
            let synced_after_del = app
                .sync_chat_list_row(&local, &gb_hex, &inline_classifier)
                .unwrap()
                .expect("synced B after delete");
            assert_eq!(synced_after_del.unread_count, 2);
            assert_eq!(
                app.conversation_open(&gb_hex, crate::ConversationOpenQuery::default())
                    .expect("conversation_open(B) reflects deletion immediately after sync")
                    .read_state
                    .unread_count,
                2
            );
            let forced_after_del = app
                .refresh_chat_list_row(&local, &gb_hex, &inline_classifier)
                .unwrap()
                .expect("forced B after delete");
            assert_eq!(synced_after_del.unread_count, forced_after_del.unread_count);

            // Insert-only `rebuild_message_timeline_for_group_tx` (`deleted_rows == 0`
            // with replacement rows from `app_events` on an unprojected predecessor)
            // must still invalidate `B`'s readiness once.
            {
                let a_msg_3 = "f5".repeat(32);
                let conn = store.lock().unwrap();
                conn.execute("DELETE FROM message_timeline", []).unwrap();
                conn.execute("DELETE FROM chat_list_unread_dirty_messages", [])
                    .unwrap();
                conn.execute(
                    "INSERT INTO app_events(
                         group_id_hex, message_id_hex, direction, kind, sender,
                         plaintext, tags_json, source_epoch, recorded_at, received_at
                     ) VALUES (?1, ?2, 'received', 9, ?3, 'rebuilt row', '[]', 1, 180, 180)",
                    params![&ga_hex, &a_msg_3, &peer],
                )
                .unwrap();
                conn.execute(
                    "INSERT OR IGNORE INTO chat_list_unread_ready_groups(group_id_hex) VALUES (?1)",
                    params![&gb_hex],
                )
                .unwrap();
                crate::app::timeline::rebuild_message_timeline_for_group_tx(&conn, &gb_hex)
                    .unwrap();
            }
            assert!(
                !is_ready(&store, &gb_hex),
                "insert-only timeline rebuild (deleted_rows == 0) on unprojected lineage must invalidate head readiness"
            );
            assert!(matches!(
                app.conversation_open(&gb_hex, crate::ConversationOpenQuery::default()),
                Err(crate::ConversationOpenError::ReadStateNotReady)
            ));
            let synced_after_rebuild = app
                .sync_chat_list_row(&local, &gb_hex, &inline_classifier)
                .unwrap()
                .expect("synced B after insert-only rebuild");
            assert_eq!(synced_after_rebuild.unread_count, 3);
            assert_eq!(
                app.conversation_open(&gb_hex, crate::ConversationOpenQuery::default())
                    .expect("conversation_open(B) recovers after insert-only rebuild sync")
                    .read_state
                    .unread_count,
                3
            );
        }
    }
}
